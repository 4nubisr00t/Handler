//! Unified Swarm Orchestrator (`design-v0-6-5.md` §5.1, H-01 + Codex 6 Primitives + `fork_turns`).
//!
//! Single authoritative orchestration engine shared identically by Desktop (`TauriEventSink`)
//! and CLI (`CliEventSink`), owning:
//! - Session tree (`Root -> Subagent`) with explicit `ForkTurnsPolicy` (`All` | `None`) and
//!   hard anti-bias isolation (`Observer` / cross-reviewer / JEV `judge` forced to `None`)
//! - Six Codex-grade collaboration primitives (`spawn_agent`, `send_message`, `followup_task`,
//!   `wait_agent`, `interrupt_agent`, `list_agents`) plus explicit hard reclaim (`close_agent`)
//! - Strict `PermissionCeiling` propagation (`H-07`) and Cluster-only external CLI gate
//! - Real process-tree exit confirmation state machine (`H-06`)
//! - Truthful `LaneOutcome` terminal aggregation (`H-04`)
//! - Hash-bound JEV verification tracking (`H-05`) and `VisitedSurfaceCache` deduplication

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use handler_core::{
    enforce_anti_bias_fork_policy, evaluate_verification_state, AgentMode, ExecutionStatus,
    ExternalAgentCapabilityMatrix, ForkTurnsPolicy, HostExecContext, JevVerdictBinding,
    LaneOutcome, LaneOutcomeCounts, PermissionCeiling, ProcessLifecycleState,
    ProcessTerminationRecord, VerificationState,
};
use handler_store::{GraphStore, PersistedLaneOutcomeRecord};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;

use crate::scheduler::VisitedSurfaceCache;
use crate::types::{SwarmEvent, TaskStreamEvent};

/// Session lifecycle state supporting keep-alive reuse (`Idle`), soft-interrupt (`Interrupting -> Idle`),
/// and confirmed hard shutdown (`Stopping -> Stopped | Unknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSessionState {
    Running,
    Idle,
    Interrupting,
    Stopping,
    Stopped,
    Unknown,
}

impl AgentSessionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Idle => "idle",
            Self::Interrupting => "interrupting",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Unknown => "unknown",
        }
    }

    pub fn to_process_lifecycle(self) -> ProcessLifecycleState {
        match self {
            Self::Running | Self::Idle | Self::Interrupting => ProcessLifecycleState::Running,
            Self::Stopping => ProcessLifecycleState::Stopping,
            Self::Stopped => ProcessLifecycleState::Stopped,
            Self::Unknown => ProcessLifecycleState::Unknown,
        }
    }

    pub fn is_terminal_or_idle(self) -> bool {
        matches!(self, Self::Idle | Self::Stopped | Self::Unknown)
    }
}

/// Event-driven wait strategy for `wait_agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitMode {
    Any,
    All,
}

/// Single turn stored inside an in-process agent session thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTurn {
    pub role: String, // "user" | "assistant" | "system" | "inbox"
    pub content: String,
    pub timestamp: String,
}

/// Passive cue/constraint message delivered via `send_message` WITHOUT triggering a new turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInboxMessage {
    pub id: String,
    pub from_agent: String,
    pub content: String,
    pub delivered_at: String,
}

/// Context passed into an agent turn executor callback (`spawn_agent` / `followup_task`).
#[derive(Debug, Clone)]
pub struct AgentTurnContext {
    pub agent_id: String,
    pub parent_id: Option<String>,
    pub role: String,
    pub task: String,
    pub fork_turns: ForkTurnsPolicy,
    /// Conversation history visible to this turn:
    /// - Under `ForkTurnsPolicy::All`: parent turns up to spawn + this agent's prior turns.
    /// - Under `ForkTurnsPolicy::None`: strictly empty of parent turns (zero confirmation bias).
    pub history: Vec<AgentTurn>,
    /// Queued `send_message` cues drained at the start of this turn.
    pub drained_inbox: Vec<AgentInboxMessage>,
    /// Explicit evidence paths provided to the agent (always visible even under `ForkTurnsPolicy::None`).
    pub evidence_paths: Vec<String>,
    pub host_ctx: Option<HostExecContext>,
    pub permission_ceiling: PermissionCeiling,
    /// Cancelled by `interrupt_agent` (soft) or `close_agent` (hard).
    pub turn_cancel: CancellationToken,
}

/// Result produced by a single turn execution of an agent.
#[derive(Debug, Clone)]
pub struct AgentTurnResult {
    pub response_text: String,
    pub outcome: LaneOutcome,
    /// Optional partial turns/clues produced before soft-interrupt so they are preserved on `Idle`.
    pub extra_turns: Vec<AgentTurn>,
    /// When set, records whether an external hard-close lost its OS exit receipt (`H-06`).
    pub termination_override: Option<ProcessTerminationRecord>,
}

/// Boxed async turn executor trait for both production LLM/CLI workers and deterministic offline mocks.
pub type AgentTurnFuture = Pin<Box<dyn Future<Output = AgentTurnResult> + Send>>;
pub type AgentTurnExecutor = Arc<dyn Fn(AgentTurnContext) -> AgentTurnFuture + Send + Sync>;

/// Parameters for `spawn_agent`.
#[derive(Debug, Clone)]
pub struct SpawnAgentRequest {
    pub agent_id: Option<String>,
    pub parent_id: Option<String>,
    pub role: String,
    pub task: String,
    pub fork_turns: ForkTurnsPolicy,
    pub host_ctx: Option<HostExecContext>,
    pub permission_ceiling: PermissionCeiling,
    pub evidence_paths: Vec<String>,
    /// When `Some`, requests dispatching an external CLI (ONLY permitted in `AgentMode::Cluster`!).
    pub external_cli: Option<String>,
    /// Optional H-02 capability matrix for external CLI session-resume eligibility.
    pub external_capability: Option<ExternalAgentCapabilityMatrix>,
    /// Optional `(method, endpoint, hypothesis)` tuple for `VisitedSurfaceCache` dedup.
    pub surface_dedup_key: Option<(String, String, String)>,
}

/// Read-only snapshot returned by `list_agents` and `wait_agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAgentSnapshot {
    pub agent_id: String,
    pub parent_id: Option<String>,
    pub role: String,
    pub task: String,
    pub state: AgentSessionState,
    pub fork_turns: ForkTurnsPolicy,
    pub host_kind: Option<String>,
    pub workspace_exec_path: Option<String>,
    pub permission_ceiling: PermissionCeiling,
    pub external_cli: Option<String>,
    pub turns_executed: u64,
    pub history_len: usize,
    pub inbox_pending: usize,
    pub outcome: LaneOutcome,
    pub ended_at: Option<String>,
    pub last_confirmed_at: String,
    pub verification_state: Option<VerificationState>,
}

/// Thin UI/CLI shell abstraction eliminating Desktop <-> CLI scheduling drift (`H-01`).
pub trait OrchestratorEventSink: Send + Sync {
    fn on_agent_state_changed(&self, _snapshot: &ManagedAgentSnapshot) {}
    fn on_agent_message(&self, _agent_id: &str, _message: &AgentInboxMessage) {}
    fn on_swarm_event(&self, _event: SwarmEvent) {}
    fn on_stream_event(&self, _event: TaskStreamEvent) {}
}

/// Default CLI shell event sink printing concise structured status lines and recording final snapshots.
#[derive(Default)]
pub struct CliEventSink {
    pub snapshots: StdMutex<HashMap<String, ManagedAgentSnapshot>>,
    pub verbose: bool,
}

impl CliEventSink {
    pub fn new(verbose: bool) -> Self {
        Self {
            snapshots: StdMutex::new(HashMap::new()),
            verbose,
        }
    }

    pub fn final_snapshots(&self) -> HashMap<String, ManagedAgentSnapshot> {
        self.snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl OrchestratorEventSink for CliEventSink {
    fn on_agent_state_changed(&self, snapshot: &ManagedAgentSnapshot) {
        if self.verbose {
            let exit_disp = snapshot
                .outcome
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            tracing::info!(
                agent_id = %snapshot.agent_id,
                role = %snapshot.role,
                state = %snapshot.state.as_str(),
                outcome = %snapshot.outcome.status.as_str(),
                exit_code = %exit_disp,
                "cli_orchestrator_agent_state"
            );
        }
        self.snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(snapshot.agent_id.clone(), snapshot.clone());
    }
}

/// Deterministic recording sink for tests & Desktop/CLI parity replay (`T09`).
#[derive(Default)]
pub struct RecordingEventSink {
    pub state_transitions: StdMutex<Vec<ManagedAgentSnapshot>>,
    pub delivered_messages: StdMutex<Vec<(String, AgentInboxMessage)>>,
    pub swarm_events: StdMutex<Vec<SwarmEvent>>,
    pub stream_events: StdMutex<Vec<TaskStreamEvent>>,
}

impl RecordingEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn latest_by_agent(&self) -> HashMap<String, ManagedAgentSnapshot> {
        let mut map = HashMap::new();
        for s in self
            .state_transitions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            map.insert(s.agent_id.clone(), s.clone());
        }
        map
    }
}

impl OrchestratorEventSink for RecordingEventSink {
    fn on_agent_state_changed(&self, snapshot: &ManagedAgentSnapshot) {
        self.state_transitions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(snapshot.clone());
    }

    fn on_agent_message(&self, agent_id: &str, message: &AgentInboxMessage) {
        self.delivered_messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((agent_id.to_string(), message.clone()));
    }

    fn on_swarm_event(&self, event: SwarmEvent) {
        self.swarm_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }

    fn on_stream_event(&self, event: TaskStreamEvent) {
        self.stream_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }
}

struct ManagedAgentEntry {
    agent_id: String,
    parent_id: Option<String>,
    role: String,
    task: String,
    state: AgentSessionState,
    fork_turns: ForkTurnsPolicy,
    host_ctx: Option<HostExecContext>,
    permission_ceiling: PermissionCeiling,
    evidence_paths: Vec<String>,
    external_cli: Option<String>,
    external_capability: Option<ExternalAgentCapabilityMatrix>,
    turns: Vec<AgentTurn>,
    inbox: VecDeque<AgentInboxMessage>,
    turns_executed: u64,
    outcome: LaneOutcome,
    ended_at: Option<String>,
    last_confirmed_at: String,
    verification_state: Option<VerificationState>,
    turn_cancel: Option<CancellationToken>,
    /// Set true when `interrupt_agent` was requested so turn completion lands cleanly in `Idle`.
    soft_interrupt_requested: bool,
    /// Set true when `close_agent` was requested so completion lands in `Stopped` | `Unknown`.
    hard_close_requested: bool,
}

impl ManagedAgentEntry {
    fn snapshot(&self) -> ManagedAgentSnapshot {
        ManagedAgentSnapshot {
            agent_id: self.agent_id.clone(),
            parent_id: self.parent_id.clone(),
            role: self.role.clone(),
            task: self.task.clone(),
            state: self.state,
            fork_turns: self.fork_turns,
            host_kind: self.host_ctx.as_ref().map(|h| h.host_kind.label()),
            workspace_exec_path: self
                .host_ctx
                .as_ref()
                .map(|h| h.workspace_exec_path.clone()),
            permission_ceiling: self.permission_ceiling,
            external_cli: self.external_cli.clone(),
            turns_executed: self.turns_executed,
            history_len: self.turns.len(),
            inbox_pending: self.inbox.len(),
            outcome: self.outcome.clone(),
            ended_at: self.ended_at.clone(),
            last_confirmed_at: self.last_confirmed_at.clone(),
            verification_state: self.verification_state,
        }
    }

    fn to_persisted_outcome(&self, run_id: &str) -> PersistedLaneOutcomeRecord {
        PersistedLaneOutcomeRecord {
            lane_id: self.agent_id.clone(),
            run_id: run_id.to_string(),
            agent_id: self.agent_id.clone(),
            parent_agent_id: self.parent_id.clone(),
            fork_turns: self.fork_turns,
            lifecycle_state: self.state.to_process_lifecycle(),
            outcome: self.outcome.clone(),
            host_kind: self.host_ctx.as_ref().map(|h| h.host_kind.label()),
            permission_ceiling: self.permission_ceiling,
            ended_at: self.ended_at.clone(),
            last_confirmed_at: self.last_confirmed_at.clone(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Single unified orchestrator replacing separate Desktop & CLI schedulers (`H-01`).
#[derive(Clone)]
pub struct UnifiedSwarmOrchestrator {
    run_id: String,
    mode: AgentMode,
    root_ceiling: PermissionCeiling,
    agents: Arc<StdMutex<HashMap<String, ManagedAgentEntry>>>,
    visited_surfaces: Arc<VisitedSurfaceCache>,
    sink: Arc<dyn OrchestratorEventSink>,
    store: Option<Arc<Mutex<GraphStore>>>,
    change_tx: broadcast::Sender<String>,
    seq: Arc<AtomicU64>,
}

impl UnifiedSwarmOrchestrator {
    pub fn new(
        run_id: impl Into<String>,
        mode: AgentMode,
        root_ceiling: PermissionCeiling,
        sink: Arc<dyn OrchestratorEventSink>,
        store: Option<Arc<Mutex<GraphStore>>>,
    ) -> Self {
        let (change_tx, _) = broadcast::channel(256);
        let run_id_s = run_id.into();
        let mut initial = HashMap::new();
        let now = Utc::now().to_rfc3339();
        initial.insert(
            "root".to_string(),
            ManagedAgentEntry {
                agent_id: "root".to_string(),
                parent_id: None,
                role: "commander".to_string(),
                task: "Primary Engagement Session".to_string(),
                state: AgentSessionState::Running,
                fork_turns: ForkTurnsPolicy::All,
                host_ctx: None,
                permission_ceiling: root_ceiling,
                evidence_paths: Vec::new(),
                external_cli: None,
                external_capability: None,
                turns: Vec::new(),
                inbox: VecDeque::new(),
                turns_executed: 0,
                outcome: LaneOutcome::unknown("running", None, Vec::new()),
                ended_at: None,
                last_confirmed_at: now,
                verification_state: None,
                turn_cancel: None,
                soft_interrupt_requested: false,
                hard_close_requested: false,
            },
        );
        Self {
            run_id: run_id_s,
            mode,
            root_ceiling,
            agents: Arc::new(StdMutex::new(initial)),
            visited_surfaces: Arc::new(VisitedSurfaceCache::new()),
            sink,
            store,
            change_tx,
            seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn mode(&self) -> AgentMode {
        self.mode
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn visited_surfaces(&self) -> Arc<VisitedSurfaceCache> {
        Arc::clone(&self.visited_surfaces)
    }

    /// Appends a turn to the root (or any named) agent's session history so `fork_turns = All`
    /// inherits it while `fork_turns = None` remains 100% isolated.
    pub fn record_agent_turn(
        &self,
        agent_id: &str,
        role: impl Into<String>,
        content: impl Into<String>,
    ) {
        let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.get_mut(agent_id) {
            entry.turns.push(AgentTurn {
                role: role.into(),
                content: content.into(),
                timestamp: Utc::now().to_rfc3339(),
            });
        }
    }

    /// Returns a copy of an agent's accumulated conversation history.
    pub fn agent_history(&self, agent_id: &str) -> Option<Vec<AgentTurn>> {
        self.agents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(agent_id)
            .map(|e| e.turns.clone())
    }

    /// Primitive 1: `spawn_agent` — creates a managed subagent session thread with explicit
    /// `fork_turns` inheritance, anti-bias isolation, `PermissionCeiling` restriction, and Cluster-only external CLI gate.
    pub fn spawn_agent(
        &self,
        req: SpawnAgentRequest,
        executor: AgentTurnExecutor,
    ) -> Result<ManagedAgentSnapshot, String> {
        // Module 2 (§3.1): External CLI subagents are ONLY allowed in Cluster mode!
        if req.external_cli.is_some() && self.mode != AgentMode::Cluster {
            return Err(format!(
                "EXTERNAL_AGENT_CLUSTER_ONLY: 当前运行模式 `{}` 禁止拉起外部 CLI Agent（仅集群 Cluster 模式允许）。",
                self.mode.as_str()
            ));
        }
        // Solo mode disallows spawning subagents altogether (HarnessTax §3.1).
        if matches!(self.mode, AgentMode::Solo | AgentMode::Quick) {
            return Err(format!(
                "SUBAGENT_DISALLOWED_IN_MODE: 当前模式 `{}` 仅限单兵执行，禁止派发子智能体。",
                self.mode.as_str()
            ));
        }

        if let Some((ref method, ref endpoint, ref hyp)) = req.surface_dedup_key {
            if !self.visited_surfaces.try_claim(method, endpoint, hyp) {
                return Err(format!(
                    "SURFACE_ALREADY_CLAIMED: ({method} {endpoint} / {hyp}) 已由其他子智能体认领"
                ));
            }
        }

        // Anti-bias rule: Observer / cross-reviewer / JEV judge ALWAYS forced to `ForkTurnsPolicy::None`.
        let effective_fork = enforce_anti_bias_fork_policy(&req.role, req.fork_turns);

        let parent_id = req.parent_id.unwrap_or_else(|| "root".to_string());
        let (parent_ceiling, inherited_turns) = {
            let g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let parent = g.get(&parent_id);
            let p_ceil = parent
                .map(|p| p.permission_ceiling)
                .unwrap_or(self.root_ceiling);
            let turns = match effective_fork {
                ForkTurnsPolicy::All => parent.map(|p| p.turns.clone()).unwrap_or_default(),
                ForkTurnsPolicy::None => Vec::new(),
            };
            (p_ceil, turns)
        };

        // H-07 monotonic permission narrowing (Observer ALWAYS locked to ReadOnly).
        let mut effective_ceiling = parent_ceiling.restrict(req.permission_ceiling);
        if let Some(ref hc) = req.host_ctx {
            effective_ceiling = effective_ceiling.restrict(hc.permission_ceiling);
        }
        if req.role.to_ascii_lowercase().contains("observer") {
            effective_ceiling = PermissionCeiling::ReadOnly;
        }

        // If external CLI requested, enforce H-07 external CLI ceiling check immediately.
        if req.external_cli.is_some() {
            let check = effective_ceiling.evaluate_action(
                handler_core::ToolActionCategory::ExternalCli,
                None,
                None,
            );
            if !check.allowed {
                return Err(format!(
                    "PERMISSION_CEILING_DENIED: {}",
                    check.reason
                ));
            }
        }

        let seq_n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let agent_id = req.agent_id.unwrap_or_else(|| {
            format!(
                "agent-{}-{}",
                seq_n,
                req.role
                    .trim()
                    .to_ascii_lowercase()
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
            )
        });
        let turn_cancel = CancellationToken::new();
        let now = Utc::now().to_rfc3339();

        let entry = ManagedAgentEntry {
            agent_id: agent_id.clone(),
            parent_id: Some(parent_id.clone()),
            role: req.role.clone(),
            task: req.task.clone(),
            state: AgentSessionState::Running,
            fork_turns: effective_fork,
            host_ctx: req.host_ctx.clone(),
            permission_ceiling: effective_ceiling,
            evidence_paths: req.evidence_paths.clone(),
            external_cli: req.external_cli.clone(),
            external_capability: req.external_capability.clone(),
            turns: inherited_turns.clone(),
            inbox: VecDeque::new(),
            turns_executed: 0,
            outcome: LaneOutcome::unknown("running", None, req.evidence_paths.clone()),
            ended_at: None,
            last_confirmed_at: now,
            verification_state: None,
            turn_cancel: Some(turn_cancel.clone()),
            soft_interrupt_requested: false,
            hard_close_requested: false,
        };
        let snap = entry.snapshot();
        {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(agent_id.clone(), entry);
        }
        self.sink.on_agent_state_changed(&snap);
        let _ = self.change_tx.send(agent_id.clone());

        let ctx = AgentTurnContext {
            agent_id: agent_id.clone(),
            parent_id: Some(parent_id),
            role: req.role,
            task: req.task,
            fork_turns: effective_fork,
            history: inherited_turns,
            drained_inbox: Vec::new(),
            evidence_paths: req.evidence_paths,
            host_ctx: req.host_ctx,
            permission_ceiling: effective_ceiling,
            turn_cancel,
        };
        self.launch_turn_task(agent_id, ctx, executor);
        Ok(snap)
    }

    /// Primitive 2: `send_message` — delivers a supplementary cue/constraint into an existing
    /// agent's inbox WITHOUT triggering a new LLM inference round (`design-v0-6-5.md` §5.1.1).
    pub fn send_message(
        &self,
        agent_id: &str,
        from_agent: impl Into<String>,
        content: impl Into<String>,
    ) -> Result<usize, String> {
        let clean = content.into();
        if clean.trim().is_empty() {
            return Err("message content cannot be empty".to_string());
        }
        let msg = AgentInboxMessage {
            id: format!("msg_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            from_agent: from_agent.into(),
            content: clean,
            delivered_at: Utc::now().to_rfc3339(),
        };
        let pending_count = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            if matches!(entry.state, AgentSessionState::Stopped | AgentSessionState::Unknown) {
                return Err(format!(
                    "agent `{agent_id}` is closed (`{}`) and cannot accept inbox messages",
                    entry.state.as_str()
                ));
            }
            entry.inbox.push_back(msg.clone());
            entry.inbox.len()
        };
        self.sink.on_agent_message(agent_id, &msg);
        let _ = self.change_tx.send(agent_id.to_string());
        Ok(pending_count)
    }

    /// Primitive 3: `followup_task` — wakes an `Idle` agent preserving its FULL existing conversation
    /// context and absorbing all queued `send_message` cues (`design-v0-6-5.md` §5.1.1).
    /// External CLIs are ONLY allowed to reuse sessions if their H-02 capability matrix marks them resumable.
    pub fn followup_task(
        &self,
        agent_id: &str,
        next_task: impl Into<String>,
        executor: AgentTurnExecutor,
    ) -> Result<ManagedAgentSnapshot, String> {
        let task_s = next_task.into();
        if task_s.trim().is_empty() {
            return Err("followup task cannot be empty".to_string());
        }
        let turn_cancel = CancellationToken::new();
        let (snap, ctx) = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            if entry.state != AgentSessionState::Idle {
                return Err(format!(
                    "agent `{agent_id}` is `{}` (must be `idle` before `followup_task`; call `interrupt_agent` first if running)",
                    entry.state.as_str()
                ));
            }
            // H-02 guard: ephemeral or unverified external CLI sessions cannot be resumed via followup_task.
            if entry.external_cli.is_some() {
                let resumable = entry
                    .external_capability
                    .as_ref()
                    .is_some_and(ExternalAgentCapabilityMatrix::can_followup_resume);
                if !resumable {
                    return Err(format!(
                        "EXTERNAL_CLI_NOT_RESUMABLE: 外部 CLI `{}` 未经 H-02 验证支持会话恢复或属于临时会话（ephemeral），禁止 `followup_task` 复用。",
                        entry.external_cli.as_deref().unwrap_or("unknown")
                    ));
                }
            }
            let drained_inbox: Vec<AgentInboxMessage> = entry.inbox.drain(..).collect();
            for m in &drained_inbox {
                entry.turns.push(AgentTurn {
                    role: "inbox".to_string(),
                    content: format!("[from {}] {}", m.from_agent, m.content),
                    timestamp: m.delivered_at.clone(),
                });
            }
            entry.task = task_s.clone();
            entry.state = AgentSessionState::Running;
            entry.soft_interrupt_requested = false;
            entry.turn_cancel = Some(turn_cancel.clone());
            let ctx = AgentTurnContext {
                agent_id: entry.agent_id.clone(),
                parent_id: entry.parent_id.clone(),
                role: entry.role.clone(),
                task: task_s,
                fork_turns: entry.fork_turns,
                history: entry.turns.clone(),
                drained_inbox,
                evidence_paths: entry.evidence_paths.clone(),
                host_ctx: entry.host_ctx.clone(),
                permission_ceiling: entry.permission_ceiling,
                turn_cancel,
            };
            (entry.snapshot(), ctx)
        };
        self.sink.on_agent_state_changed(&snap);
        let _ = self.change_tx.send(agent_id.to_string());
        self.launch_turn_task(agent_id.to_string(), ctx, executor);
        Ok(snap)
    }

    /// Primitive 4: `wait_agent` — event-driven wait on `agent_ids` (`Any` | `All`) with bounded timeout.
    pub async fn wait_agent(
        &self,
        agent_ids: &[String],
        mode: WaitMode,
        timeout_secs: u64,
    ) -> Vec<ManagedAgentSnapshot> {
        let mut rx = self.change_tx.subscribe();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));

        let is_satisfied = |snaps: &[ManagedAgentSnapshot]| -> bool {
            if snaps.is_empty() {
                return true;
            }
            match mode {
                WaitMode::Any => snaps.iter().any(|s| s.state.is_terminal_or_idle()),
                WaitMode::All => snaps.iter().all(|s| s.state.is_terminal_or_idle()),
            }
        };

        loop {
            let current = self.snapshots_for_ids(agent_ids);
            if is_satisfied(&current) {
                return current;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return current;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(_changed_id)) => continue,
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                    return self.snapshots_for_ids(agent_ids);
                }
            }
        }
    }

    /// Primitive 5: `interrupt_agent` — SOFT-interrupts the currently running turn/tool call,
    /// transitioning `Running -> Interrupting -> Idle` WITHOUT destroying session memory/clues!
    pub fn interrupt_agent(&self, agent_id: &str, reason: &str) -> Result<ManagedAgentSnapshot, String> {
        let snap = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            match entry.state {
                AgentSessionState::Running => {
                    entry.state = AgentSessionState::Interrupting;
                    entry.soft_interrupt_requested = true;
                    entry.outcome.termination_reason = Some(format!("soft_interrupt: {reason}"));
                    if let Some(ref tok) = entry.turn_cancel {
                        tok.cancel();
                    }
                    entry.snapshot()
                }
                AgentSessionState::Interrupting | AgentSessionState::Idle => entry.snapshot(),
                AgentSessionState::Stopping
                | AgentSessionState::Stopped
                | AgentSessionState::Unknown => {
                    return Err(format!(
                        "agent `{agent_id}` is already closing/closed (`{}`)",
                        entry.state.as_str()
                    ));
                }
            }
        };
        self.sink.on_agent_state_changed(&snap);
        let _ = self.change_tx.send(agent_id.to_string());
        Ok(snap)
    }

    /// Primitive 6: `list_agents` — returns the complete agent tree (`Root -> Subagent`),
    /// real-time state, `fork_turns`, host binding, and truthful `LaneOutcome`.
    pub fn list_agents(&self) -> Vec<ManagedAgentSnapshot> {
        let g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ManagedAgentSnapshot> = g.values().map(ManagedAgentEntry::snapshot).collect();
        out.sort_by(|a, b| {
            let a_root = a.agent_id == "root";
            let b_root = b.agent_id == "root";
            b_root.cmp(&a_root).then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        out
    }

    /// Explicit hard reclaim (`close_agent`) strictly following H-06:
    /// - Transitions to `Stopping` immediately (idempotent on repeated calls).
    /// - If idle (no running OS/async turn), confirms `Stopped` + `ended_at` right away.
    /// - If a running turn is active, cancels it and waits for `confirm_agent_closed` (or turn task receipt).
    pub fn close_agent(&self, agent_id: &str, reason: &str) -> Result<ManagedAgentSnapshot, String> {
        let (snap, changed) = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            match entry.state {
                AgentSessionState::Idle => {
                    let now = Utc::now().to_rfc3339();
                    entry.state = AgentSessionState::Stopped;
                    entry.hard_close_requested = true;
                    entry.ended_at = Some(now.clone());
                    entry.last_confirmed_at = now;
                    entry.outcome.termination_reason = Some(reason.to_string());
                    (entry.snapshot(), true)
                }
                AgentSessionState::Running | AgentSessionState::Interrupting => {
                    entry.state = AgentSessionState::Stopping;
                    entry.hard_close_requested = true;
                    entry.ended_at = None; // H-06: NEVER write ended_at until confirmed exit!
                    entry.outcome.termination_reason = Some(reason.to_string());
                    if let Some(ref tok) = entry.turn_cancel {
                        tok.cancel();
                    }
                    (entry.snapshot(), true)
                }
                AgentSessionState::Stopping
                | AgentSessionState::Stopped
                | AgentSessionState::Unknown => {
                    // Strictly idempotent — do not emit contradictory state records.
                    (entry.snapshot(), false)
                }
            }
        };
        if changed {
            self.sink.on_agent_state_changed(&snap);
            let _ = self.change_tx.send(agent_id.to_string());
        }
        Ok(snap)
    }

    /// Records a real process termination receipt (`Stopped` or `Unknown`) onto a closing agent (`H-06`).
    pub fn confirm_agent_closed(
        &self,
        agent_id: &str,
        rec: ProcessTerminationRecord,
    ) -> Result<ManagedAgentSnapshot, String> {
        let (snap, persisted) = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            entry.state = match rec.state {
                ProcessLifecycleState::Stopped => AgentSessionState::Stopped,
                ProcessLifecycleState::Stopping => AgentSessionState::Stopping,
                ProcessLifecycleState::Running => AgentSessionState::Running,
                ProcessLifecycleState::Unknown => AgentSessionState::Unknown,
            };
            entry.ended_at = if entry.state == AgentSessionState::Stopped {
                rec.ended_at.or_else(|| Some(Utc::now().to_rfc3339()))
            } else {
                None
            };
            entry.last_confirmed_at = rec.last_confirmed_at;
            entry.outcome.exit_code = rec.exit_code;
            if rec.termination_reason.is_some() {
                entry.outcome.termination_reason = rec.termination_reason;
            }
            if entry.state == AgentSessionState::Unknown {
                entry.outcome.status = ExecutionStatus::Unknown;
                entry.outcome.exit_code = None;
            } else if entry.state == AgentSessionState::Stopped
                && entry.outcome.status == ExecutionStatus::Unknown
            {
                entry.outcome.status = ExecutionStatus::Cancelled;
            }
            (entry.snapshot(), entry.to_persisted_outcome(&self.run_id))
        };
        if let Some(ref store) = self.store {
            let store_c = Arc::clone(store);
            tokio::spawn(async move {
                let g = store_c.lock().await;
                let _ = g.upsert_lane_outcome(&persisted);
            });
        }
        self.sink.on_agent_state_changed(&snap);
        let _ = self.change_tx.send(agent_id.to_string());
        Ok(snap)
    }

    /// Binds a hash-verified JEV verdict onto a managed agent's output (`H-05`).
    pub fn apply_jev_verdict(
        &self,
        agent_id: &str,
        evidence_path: &str,
        binding: Option<&JevVerdictBinding>,
    ) -> Result<VerificationState, String> {
        let (vs, _sha) = evaluate_verification_state(evidence_path, binding);
        let snap = {
            let mut g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = g.get_mut(agent_id) else {
                return Err(format!("agent `{agent_id}` not found"));
            };
            entry.verification_state = Some(vs);
            entry.snapshot()
        };
        self.sink.on_agent_state_changed(&snap);
        Ok(vs)
    }

    /// Truthful terminal counts across all spawned non-root subagents (`H-04`).
    pub fn outcome_counts(&self) -> LaneOutcomeCounts {
        let g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        let statuses: Vec<ExecutionStatus> = g
            .values()
            .filter(|e| e.agent_id != "root")
            .map(|e| e.outcome.status)
            .collect();
        LaneOutcomeCounts::from_statuses(statuses.iter())
    }

    fn snapshots_for_ids(&self, ids: &[String]) -> Vec<ManagedAgentSnapshot> {
        let g = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        ids.iter()
            .filter_map(|id| g.get(id).map(ManagedAgentEntry::snapshot))
            .collect()
    }

    fn launch_turn_task(
        &self,
        agent_id: String,
        ctx: AgentTurnContext,
        executor: AgentTurnExecutor,
    ) {
        let agents_ref = Arc::clone(&self.agents);
        let sink_ref = Arc::clone(&self.sink);
        let store_ref = self.store.clone();
        let change_tx = self.change_tx.clone();
        let run_id = self.run_id.clone();

        tokio::spawn(async move {
            let task_text = ctx.task.clone();
            let result = (executor)(ctx).await;
            let now = Utc::now().to_rfc3339();

            let (snap, persisted) = {
                let mut g = agents_ref.lock().unwrap_or_else(|e| e.into_inner());
                let Some(entry) = g.get_mut(&agent_id) else {
                    return;
                };
                entry.turns_executed = entry.turns_executed.saturating_add(1);
                entry.turns.push(AgentTurn {
                    role: "user".to_string(),
                    content: task_text,
                    timestamp: now.clone(),
                });
                for extra in result.extra_turns {
                    entry.turns.push(extra);
                }
                if !result.response_text.trim().is_empty() {
                    entry.turns.push(AgentTurn {
                        role: "assistant".to_string(),
                        content: result.response_text,
                        timestamp: now.clone(),
                    });
                }
                entry.outcome = result.outcome;
                entry.turn_cancel = None;
                entry.last_confirmed_at = now.clone();

                if entry.hard_close_requested {
                    if let Some(term) = result.termination_override {
                        entry.state = match term.state {
                            ProcessLifecycleState::Stopped => AgentSessionState::Stopped,
                            ProcessLifecycleState::Unknown => AgentSessionState::Unknown,
                            ProcessLifecycleState::Stopping => AgentSessionState::Stopping,
                            ProcessLifecycleState::Running => AgentSessionState::Running,
                        };
                        entry.ended_at = term.ended_at;
                        entry.outcome.exit_code = term.exit_code;
                        if entry.state == AgentSessionState::Unknown {
                            entry.outcome.status = ExecutionStatus::Unknown;
                        }
                    } else {
                        entry.state = AgentSessionState::Stopped;
                        entry.ended_at = Some(now.clone());
                        if entry.outcome.status == ExecutionStatus::Unknown {
                            entry.outcome.status = ExecutionStatus::Cancelled;
                        }
                    }
                } else {
                    // Normal completion OR confirmed soft-interrupt: return to `Idle` preserving session memory!
                    entry.soft_interrupt_requested = false;
                    entry.state = AgentSessionState::Idle;
                }
                (entry.snapshot(), entry.to_persisted_outcome(&run_id))
            };

            if let Some(store) = store_ref {
                let g = store.lock().await;
                let _ = g.upsert_lane_outcome(&persisted);
            }
            sink_ref.on_agent_state_changed(&snap);
            let _ = change_tx.send(agent_id);
        });
    }
}

/// Canonical event stream item for Desktop <-> CLI identical state replay (`H-01` / `T09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalOrchestratorEvent {
    NormalSuccess {
        agent_id: String,
        role: String,
        exit_code: i32,
        evidence_path: Option<String>,
        verdict_binding: Option<JevVerdictBinding>,
    },
    PermissionDenied {
        agent_id: String,
        role: String,
        reason: String,
    },
    ModelApiError {
        agent_id: String,
        role: String,
        error: String,
    },
    CliTimeoutWithPartial {
        agent_id: String,
        role: String,
        partial_output: String,
    },
    UserCancelledConfirmed {
        agent_id: String,
        role: String,
        exit_code: Option<i32>,
    },
    ExitReceiptLost {
        agent_id: String,
        role: String,
        reason: String,
    },
}

/// Replays a canonical sequence of events through `UnifiedSwarmOrchestrator` with ANY `OrchestratorEventSink`
/// (Desktop `TauriEventSink` or CLI `CliEventSink`), guaranteeing 100% identical terminal status,
/// exit code, lifecycle state, and verification state across both clients (`H-01` / `T09`).
pub async fn replay_canonical_events(
    run_id: &str,
    events: &[CanonicalOrchestratorEvent],
    sink: Arc<dyn OrchestratorEventSink>,
    store: Option<Arc<Mutex<GraphStore>>>,
) -> Vec<ManagedAgentSnapshot> {
    let orch = UnifiedSwarmOrchestrator::new(
        run_id,
        AgentMode::Cluster,
        PermissionCeiling::Turbo,
        sink,
        store,
    );

    let mut ids = Vec::new();
    for ev in events {
        match ev.clone() {
            CanonicalOrchestratorEvent::NormalSuccess {
                agent_id,
                role,
                exit_code,
                evidence_path,
                verdict_binding,
            } => {
                let ev_paths: Vec<String> = evidence_path.iter().cloned().collect();
                let exec: AgentTurnExecutor = Arc::new(move |_| {
                    let paths = ev_paths.clone();
                    Box::pin(async move {
                        AgentTurnResult {
                            response_text: "completed".to_string(),
                            outcome: LaneOutcome::succeeded(Some(exit_code), paths),
                            extra_turns: Vec::new(),
                            termination_override: None,
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_normal".to_string(),
                        fork_turns: ForkTurnsPolicy::All,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::Turbo,
                        evidence_paths: evidence_path.iter().cloned().collect(),
                        external_cli: None,
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                if let Some(ref ep) = evidence_path {
                    let _ = orch.apply_jev_verdict(&agent_id, ep, verdict_binding.as_ref());
                }
                ids.push(agent_id);
            }
            CanonicalOrchestratorEvent::PermissionDenied {
                agent_id,
                role,
                reason,
            } => {
                let r = reason.clone();
                let exec: AgentTurnExecutor = Arc::new(move |_| {
                    let rr = r.clone();
                    Box::pin(async move {
                        AgentTurnResult {
                            response_text: format!("Denied: {rr}"),
                            outcome: LaneOutcome::failed(None, rr, None, Vec::new()),
                            extra_turns: Vec::new(),
                            termination_override: None,
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_denied".to_string(),
                        fork_turns: ForkTurnsPolicy::None,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::ReadOnly,
                        evidence_paths: Vec::new(),
                        external_cli: None,
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                ids.push(agent_id);
            }
            CanonicalOrchestratorEvent::ModelApiError {
                agent_id,
                role,
                error,
            } => {
                let e_msg = error.clone();
                let exec: AgentTurnExecutor = Arc::new(move |_| {
                    let em = e_msg.clone();
                    Box::pin(async move {
                        AgentTurnResult {
                            response_text: format!("API error: {em}"),
                            outcome: LaneOutcome::failed(None, em, None, Vec::new()),
                            extra_turns: Vec::new(),
                            termination_override: None,
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_api_error".to_string(),
                        fork_turns: ForkTurnsPolicy::None,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::ReadOnly,
                        evidence_paths: Vec::new(),
                        external_cli: None,
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                ids.push(agent_id);
            }
            CanonicalOrchestratorEvent::CliTimeoutWithPartial {
                agent_id,
                role,
                partial_output,
            } => {
                let po = partial_output.clone();
                let exec: AgentTurnExecutor = Arc::new(move |_| {
                    let p = po.clone();
                    Box::pin(async move {
                        AgentTurnResult {
                            response_text: p.clone(),
                            outcome: LaneOutcome::timed_out(
                                "cli_timeout",
                                Some(p),
                                Vec::new(),
                            ),
                            extra_turns: Vec::new(),
                            termination_override: None,
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_timeout".to_string(),
                        fork_turns: ForkTurnsPolicy::All,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::Turbo,
                        evidence_paths: Vec::new(),
                        external_cli: Some("codex".to_string()),
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                ids.push(agent_id);
            }
            CanonicalOrchestratorEvent::UserCancelledConfirmed {
                agent_id,
                role,
                exit_code,
            } => {
                let exec: AgentTurnExecutor = Arc::new(move |ctx| {
                    Box::pin(async move {
                        ctx.turn_cancel.cancelled().await;
                        AgentTurnResult {
                            response_text: "cancelled".to_string(),
                            outcome: LaneOutcome::cancelled(
                                exit_code,
                                "user_cancelled",
                                None,
                                Vec::new(),
                            ),
                            extra_turns: Vec::new(),
                            termination_override: Some(
                                ProcessTerminationRecord::confirmed_stopped(
                                    exit_code,
                                    "user_cancelled",
                                ),
                            ),
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_cancel".to_string(),
                        fork_turns: ForkTurnsPolicy::All,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::Turbo,
                        evidence_paths: Vec::new(),
                        external_cli: None,
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch.close_agent(&agent_id, "user_cancelled");
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                ids.push(agent_id);
            }
            CanonicalOrchestratorEvent::ExitReceiptLost {
                agent_id,
                role,
                reason,
            } => {
                let r = reason.clone();
                let exec: AgentTurnExecutor = Arc::new(move |ctx| {
                    let rr = r.clone();
                    Box::pin(async move {
                        ctx.turn_cancel.cancelled().await;
                        AgentTurnResult {
                            response_text: String::new(),
                            outcome: LaneOutcome::unknown(rr.clone(), None, Vec::new()),
                            extra_turns: Vec::new(),
                            termination_override: Some(
                                ProcessTerminationRecord::unknown_timeout(rr),
                            ),
                        }
                    })
                });
                let _ = orch.spawn_agent(
                    SpawnAgentRequest {
                        agent_id: Some(agent_id.clone()),
                        parent_id: Some("root".to_string()),
                        role,
                        task: "replay_receipt_lost".to_string(),
                        fork_turns: ForkTurnsPolicy::All,
                        host_ctx: None,
                        permission_ceiling: PermissionCeiling::Turbo,
                        evidence_paths: Vec::new(),
                        external_cli: None,
                        external_capability: None,
                        surface_dedup_key: None,
                    },
                    exec,
                );
                let _ = orch.close_agent(&agent_id, "stop_requested");
                let _ = orch
                    .wait_agent(std::slice::from_ref(&agent_id), WaitMode::All, 5)
                    .await;
                ids.push(agent_id);
            }
        }
    }
    orch.snapshots_for_ids(&ids)
}
