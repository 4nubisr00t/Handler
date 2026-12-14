//! Codex-style Non-Blocking Async Swarm Lanes (`spawn_agent_lane` / `poll_agent_lanes` /
//! `send_lane_directive` / `close_agent_lane`) with per-lane autonomous JEV verification loop.
//!
//! Architecture:
//! - Main Agent spawns independent attack-surface lines onto installed external CLI agents
//!   (`codex`, `claude`, `grok`, `cyberstrike`, `opencode`) or built-in specialists in <10ms
//!   without blocking its own ReAct loop.
//! - Each lane runs autonomously in a bounded `tokio::sync::Semaphore` pool (max 16), deduplicated
//!   globally via `handler_swarm::VisitedSurfaceCache`.
//! - Every lane runs an end-to-end JEV verification cycle (`run_jev_finding_validation`): if initial
//!   output yields `NeedsMoreEvidence`, the lane automatically absorbs pending Master directives
//!   and executes focused follow-up round(s) until a JEV-verified verdict (`Confirmed` / `Refuted`)
//!   is reached.
//! - Completed/verified lanes push reactive Codex-style notifications drained automatically at the
//!   start of each Main Agent turn, while `poll_agent_lanes(wait_secs)` supports instant snapshots
//!   (`wait_secs = 0`) or event-driven bounded waits (`notify_tx`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use handler_core::{
    AgentMode, CoreStateBlock, ExecutionMode, ForkTurnsPolicy, GlobalConfig, HostExecContext,
    LaneOutcome, PermissionCeiling, Verdict, Workspace,
};
use handler_store::GraphStore;
use handler_swarm::{
    AgentInboxMessage, AgentTurnContext, AgentTurnExecutor, AgentTurnResult, ManagedAgentSnapshot,
    OrchestratorEventSink, SpawnAgentRequest, SwarmEvent, TaskStreamEvent,
    UnifiedSwarmOrchestrator, VisitedSurfaceCache, WaitMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::agent::ResolvedLlmTarget;
use crate::agent_modes::{
    detect_flag_candidate, execute_master_worker_delegation, extract_surface_dedup_tuple,
    list_available_external_cli_agents, run_jev_finding_validation,
};
use crate::state::DesktopState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsyncLaneSnapshot {
    pub lane_id: String,
    pub agent: String,
    pub objective: String,
    pub status: String,      // "queued" | "running" | "completed" | "failed" | "closed"
    pub jev_verdict: String, // "Pending" | "Confirmed" | "Refuted" | "NeedsMoreEvidence"
    pub jev_rationale: Option<String>,
    pub rounds_completed: usize,
    pub max_rounds: usize,
    pub elapsed_ms: u64,
    pub summary: String,
    pub evidence_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LaneNotification {
    pub lane_id: String,
    pub agent: String,
    pub status: String,
    pub jev_verdict: String,
    pub summary: String,
    pub evidence_path: Option<String>,
}

struct AsyncLaneEntry {
    snapshot: AsyncLaneSnapshot,
    cancel: CancellationToken,
    directives: VecDeque<String>,
    started_at: Instant,
}

/// Desktop Tauri shell event sink plugging into `handler_swarm::UnifiedSwarmOrchestrator` (`H-01`).
pub struct TauriEventSink {
    state: DesktopState,
}

impl TauriEventSink {
    pub fn new(state: DesktopState) -> Self {
        Self { state }
    }
}

impl OrchestratorEventSink for TauriEventSink {
    fn on_agent_state_changed(&self, snapshot: &ManagedAgentSnapshot) {
        self.state.emit_app_event(
            "handler://task-stream",
            TaskStreamEvent::narration(
                &snapshot.agent_id,
                format!(
                    "[Agent `{}` ({}) -> {} | fork_turns={} | outcome={}]",
                    snapshot.agent_id,
                    snapshot.role,
                    snapshot.state.as_str(),
                    snapshot.fork_turns.as_str(),
                    snapshot.outcome.status.as_str()
                ),
            ),
        );
    }

    fn on_agent_message(&self, agent_id: &str, message: &AgentInboxMessage) {
        self.state.emit_app_event(
            "handler://task-stream",
            TaskStreamEvent::narration(
                agent_id,
                format!(
                    "[Inbox -> `{agent_id}` from `{}`] {}",
                    message.from_agent,
                    message.content.chars().take(120).collect::<String>()
                ),
            ),
        );
    }

    fn on_swarm_event(&self, event: SwarmEvent) {
        self.state.emit_app_event("handler://swarm-event", event);
    }

    fn on_stream_event(&self, event: TaskStreamEvent) {
        self.state.emit_app_event("handler://task-stream", event);
    }
}

#[derive(Clone)]
pub struct AsyncLaneManager {
    run_id: String,
    exec_mode: ExecutionMode,
    max_concurrency: usize,
    sem: Arc<Semaphore>,
    visited_cache: Arc<VisitedSurfaceCache>,
    parent_cancel: CancellationToken,
    lanes: Arc<StdMutex<HashMap<String, AsyncLaneEntry>>>,
    notifications: Arc<StdMutex<Vec<LaneNotification>>>,
    notify_tx: broadcast::Sender<String>,
    seq: Arc<std::sync::atomic::AtomicUsize>,
    orchestrator: Option<UnifiedSwarmOrchestrator>,
}

impl AsyncLaneManager {
    pub fn new(run_id: &str, max_concurrency: usize, run_cancel: &CancellationToken) -> Self {
        Self::new_with_mode(run_id, ExecutionMode::Swarm, max_concurrency, run_cancel, None, None)
    }

    pub fn new_with_mode(
        run_id: &str,
        exec_mode: ExecutionMode,
        max_concurrency: usize,
        run_cancel: &CancellationToken,
        state: Option<&DesktopState>,
        store: Option<Arc<Mutex<GraphStore>>>,
    ) -> Self {
        let cap = max_concurrency.clamp(2, 16);
        let (notify_tx, _) = broadcast::channel(64);
        let agent_mode = match exec_mode {
            ExecutionMode::Fast => AgentMode::Quick,
            ExecutionMode::Solo => AgentMode::Solo,
            ExecutionMode::MasterWorker => AgentMode::MasterWorker,
            ExecutionMode::Swarm => AgentMode::Cluster,
        };
        let orchestrator = state.map(|st| {
            let ceiling = PermissionCeiling::from_jev_guard_mode(
                st.get_effective_jev_guard_mode(run_id),
            );
            UnifiedSwarmOrchestrator::new(
                run_id,
                agent_mode,
                ceiling,
                Arc::new(TauriEventSink::new(st.clone_lightweight_for_swarm())),
                store,
            )
        });
        Self {
            run_id: run_id.to_string(),
            exec_mode,
            max_concurrency: cap,
            sem: Arc::new(Semaphore::new(cap)),
            visited_cache: Arc::new(VisitedSurfaceCache::new()),
            parent_cancel: run_cancel.child_token(),
            lanes: Arc::new(StdMutex::new(HashMap::new())),
            notifications: Arc::new(StdMutex::new(Vec::new())),
            notify_tx,
            seq: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            orchestrator,
        }
    }

    pub fn orchestrator(&self) -> Option<&UnifiedSwarmOrchestrator> {
        self.orchestrator.as_ref()
    }

    pub fn exec_mode(&self) -> ExecutionMode {
        self.exec_mode
    }

    /// Codex primitive `send_message`: delivers passive cue to agent inbox WITHOUT waking a new inference turn.
    pub fn send_message_primitive(&self, agent_id: &str, content: &str) -> Result<Value, String> {
        if let Some(ref orch) = self.orchestrator {
            if let Ok(pending) = orch.send_message(agent_id, "commander", content) {
                return Ok(json!({
                    "ok": true,
                    "agent_id": agent_id,
                    "queued_messages": pending,
                    "triggered_new_turn": false
                }));
            }
        }
        self.send_directive(agent_id, content)
    }

    /// Codex primitive `interrupt_agent`: soft-interrupts active turn returning agent to `Idle` while preserving context.
    pub fn interrupt_agent_primitive(&self, agent_id: &str, reason: &str) -> Result<Value, String> {
        if let Some(ref orch) = self.orchestrator {
            if let Ok(snap) = orch.interrupt_agent(agent_id, reason) {
                return Ok(json!({
                    "ok": true,
                    "agent_id": snap.agent_id,
                    "state": snap.state.as_str(),
                    "history_preserved": true,
                    "history_len": snap.history_len
                }));
            }
        }
        self.close_lane(agent_id, Some(reason))
    }

    /// Codex primitive `list_agents`: returns full agent tree (`Root -> Subagent`), fork_turns, host binding, and LaneOutcome.
    pub fn list_agents_primitive(&self) -> Value {
        let orch_agents = self
            .orchestrator
            .as_ref()
            .map(UnifiedSwarmOrchestrator::list_agents)
            .unwrap_or_default();
        let legacy_lanes = self.snapshot_lanes(None);
        json!({
            "mode": self.exec_mode.as_v06_str(),
            "agents": orch_agents,
            "lanes": legacy_lanes
        })
    }

    /// Codex primitive `wait_agent`: event-driven wait (`Any` | `All`) on specified agent IDs.
    pub async fn wait_agent_primitive(
        &self,
        agent_ids: &[String],
        wait_all: bool,
        timeout_secs: u64,
    ) -> Value {
        if let Some(ref orch) = self.orchestrator {
            let existing: Vec<String> = orch
                .list_agents()
                .into_iter()
                .filter(|a| {
                    a.agent_id != "root"
                        && (agent_ids.is_empty() || agent_ids.iter().any(|id| id == &a.agent_id))
                })
                .map(|a| a.agent_id)
                .collect();
            if !existing.is_empty() {
                let mode = if wait_all { WaitMode::All } else { WaitMode::Any };
                let snaps = orch.wait_agent(&existing, mode, timeout_secs.clamp(1, 60)).await;
                return json!({
                    "wait_mode": if wait_all { "all" } else { "any" },
                    "agents": snaps,
                    "outcome_counts": orch.outcome_counts()
                });
            }
        }
        let filter = if agent_ids.is_empty() { None } else { Some(agent_ids) };
        self.poll_lanes(filter, timeout_secs).await
    }

    /// Codex primitive `followup_task`: wakes an `Idle` agent preserving full conversation context + drained inbox.
    #[allow(clippy::too_many_arguments)]
    pub fn followup_task_primitive(
        &self,
        state: &DesktopState,
        ws: &Workspace,
        store: &Arc<Mutex<GraphStore>>,
        cfg: &GlobalConfig,
        target: &ResolvedLlmTarget,
        host_env: &str,
        agent_id: &str,
        next_task: &str,
        task_started: Instant,
    ) -> Result<Value, String> {
        let Some(ref orch) = self.orchestrator else {
            return Err("UnifiedSwarmOrchestrator not initialized for this run".to_string());
        };
        let executor = build_desktop_turn_executor(
            state.clone_lightweight_for_swarm(),
            ws.clone(),
            Arc::clone(store),
            self.run_id.clone(),
            cfg.clone(),
            target.clone(),
            host_env.to_string(),
            task_started,
        );
        let snap = orch.followup_task(agent_id, next_task, executor)?;
        Ok(json!({
            "ok": true,
            "agent_id": snap.agent_id,
            "state": snap.state.as_str(),
            "reused_session": true,
            "history_len": snap.history_len
        }))
    }

    /// Codex primitive `spawn_agent` backed by `UnifiedSwarmOrchestrator` with explicit `fork_turns` & Cluster-only external CLI gate.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_agent_primitive(
        &self,
        state: &DesktopState,
        ws: &Workspace,
        store: &Arc<Mutex<GraphStore>>,
        cfg: &GlobalConfig,
        target: &ResolvedLlmTarget,
        host_env: &str,
        role: &str,
        task: &str,
        fork_turns: ForkTurnsPolicy,
        external_cli: Option<String>,
        evidence_paths: Vec<String>,
        host_ctx: Option<HostExecContext>,
        task_started: Instant,
    ) -> Result<Value, String> {
        // Hard Mode Gate (Module 2 §3.1): External CLI allowed ONLY in Cluster (Swarm) mode!
        let is_ext_cli = external_cli.is_some() || is_known_external_cli_name(role);
        if is_ext_cli && self.exec_mode != ExecutionMode::Swarm {
            return Err("EXTERNAL_AGENT_CLUSTER_ONLY: 仅集群（Cluster）模式允许调用外部 CLI Agent。".to_string());
        }
        let Some(ref orch) = self.orchestrator else {
            return Err("UnifiedSwarmOrchestrator not initialized for this run".to_string());
        };
        let ceiling = PermissionCeiling::from_jev_guard_mode(
            state.get_effective_jev_guard_mode(&self.run_id),
        );
        let ext_cli_opt = external_cli.or_else(|| {
            if is_known_external_cli_name(role) {
                Some(role.trim().to_ascii_lowercase())
            } else {
                None
            }
        });
        let ext_cap = ext_cli_opt.as_deref().and_then(|cid| {
            state
                .detect_external_agents()
                .into_iter()
                .find(|a| a.id.eq_ignore_ascii_case(cid))
                .and_then(|a| a.capability_matrix)
        });
        let executor = build_desktop_turn_executor(
            state.clone_lightweight_for_swarm(),
            ws.clone(),
            Arc::clone(store),
            self.run_id.clone(),
            cfg.clone(),
            target.clone(),
            host_env.to_string(),
            task_started,
        );
        let snap = orch.spawn_agent(
            SpawnAgentRequest {
                agent_id: None,
                parent_id: Some("root".to_string()),
                role: role.to_string(),
                task: task.to_string(),
                fork_turns,
                host_ctx,
                permission_ceiling: ceiling,
                evidence_paths,
                external_cli: ext_cli_opt,
                external_capability: ext_cap,
                surface_dedup_key: None,
            },
            executor,
        )?;
        Ok(json!({
            "spawned": true,
            "agent_id": snap.agent_id,
            "role": snap.role,
            "fork_turns": snap.fork_turns.as_str(),
            "permission_ceiling": snap.permission_ceiling.as_str(),
            "state": snap.state.as_str()
        }))
    }

    pub fn close_agent_primitive(&self, agent_id: &str, reason: &str) -> Result<Value, String> {
        if let Some(ref orch) = self.orchestrator {
            if let Ok(snap) = orch.close_agent(agent_id, reason) {
                return Ok(json!({
                    "ok": true,
                    "agent_id": snap.agent_id,
                    "state": snap.state.as_str(),
                    "ended_at": snap.ended_at
                }));
            }
        }
        self.close_lane(agent_id, Some(reason))
    }

    pub fn active_count(&self) -> usize {
        self.lanes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| matches!(e.snapshot.status.as_str(), "queued" | "running"))
            .count()
    }

    pub fn total_count(&self) -> usize {
        self.lanes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn drain_notifications(&self) -> Vec<LaneNotification> {
        let mut guard = self.notifications.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    pub fn cancel_all(&self) {
        self.parent_cancel.cancel();
        let mut guard = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        for entry in guard.values_mut() {
            entry.cancel.cancel();
            if matches!(entry.snapshot.status.as_str(), "queued" | "running") {
                entry.snapshot.status = "closed".to_string();
                entry.snapshot.elapsed_ms = entry.started_at.elapsed().as_millis() as u64;
            }
        }
    }

    pub fn send_directive(&self, lane_id: &str, directive: &str) -> Result<Value, String> {
        let clean = directive.trim();
        if clean.is_empty() {
            return Err("directive 不能为空".to_string());
        }
        let mut guard = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(lane_id.trim()) else {
            return Err(format!("未找到异步子 Agent 航道 `{lane_id}`"));
        };
        if !matches!(entry.snapshot.status.as_str(), "queued" | "running") {
            return Err(format!(
                "航道 `{lane_id}` 当前状态为 `{}`，无法追加指令",
                entry.snapshot.status
            ));
        }
        entry.directives.push_back(clean.to_string());
        Ok(json!({
            "ok": true,
            "lane_id": lane_id,
            "queued_directives": entry.directives.len(),
            "status": entry.snapshot.status
        }))
    }

    pub fn close_lane(&self, lane_id: &str, reason: Option<&str>) -> Result<Value, String> {
        let mut guard = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(lane_id.trim()) else {
            return Err(format!("未找到异步子 Agent 航道 `{lane_id}`"));
        };
        entry.cancel.cancel();
        if matches!(entry.snapshot.status.as_str(), "queued" | "running") {
            entry.snapshot.status = "closed".to_string();
            entry.snapshot.elapsed_ms = entry.started_at.elapsed().as_millis() as u64;
            if let Some(r) = reason.filter(|s| !s.trim().is_empty()) {
                entry.snapshot.summary = format!("已由主 Agent 关闭：{r}");
            }
        }
        let _ = self.notify_tx.send(lane_id.to_string());
        Ok(json!({
            "ok": true,
            "lane_id": lane_id,
            "status": entry.snapshot.status
        }))
    }

    pub fn snapshot_lanes(&self, filter_ids: Option<&[String]>) -> Vec<AsyncLaneSnapshot> {
        let guard = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AsyncLaneSnapshot> = guard
            .values()
            .filter(|e| {
                filter_ids
                    .map(|ids| ids.is_empty() || ids.iter().any(|i| i == &e.snapshot.lane_id))
                    .unwrap_or(true)
            })
            .map(|e| {
                let mut s = e.snapshot.clone();
                if matches!(s.status.as_str(), "queued" | "running") {
                    s.elapsed_ms = e.started_at.elapsed().as_millis() as u64;
                }
                s
            })
            .collect();
        out.sort_by(|a, b| a.lane_id.cmp(&b.lane_id));
        out
    }

    /// Event-driven poll: `wait_secs == 0` returns immediately; `wait_secs > 0` waits up to
    /// `wait_secs` (clamped to 60s) until any target lane completes or state changes.
    pub async fn poll_lanes(
        &self,
        filter_ids: Option<&[String]>,
        wait_secs: u64,
    ) -> Value {
        let bounded_wait = wait_secs.min(60);
        if bounded_wait > 0 {
            let has_running = self
                .snapshot_lanes(filter_ids)
                .iter()
                .any(|s| matches!(s.status.as_str(), "queued" | "running"));
            if has_running {
                let mut rx = self.notify_tx.subscribe();
                let deadline = Instant::now() + Duration::from_secs(bounded_wait);
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    tokio::select! {
                        _ = self.parent_cancel.cancelled() => break,
                        res = tokio::time::timeout(rem, rx.recv()) => {
                            match res {
                                Ok(Ok(changed_id)) => {
                                    let matches_filter = filter_ids
                                        .map(|ids| ids.is_empty() || ids.iter().any(|i| i == &changed_id))
                                        .unwrap_or(true);
                                    if matches_filter {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                }
            }
        }

        let lanes = self.snapshot_lanes(filter_ids);
        let active = lanes
            .iter()
            .filter(|s| matches!(s.status.as_str(), "queued" | "running"))
            .count();
        let confirmed = lanes
            .iter()
            .filter(|s| s.jev_verdict == "Confirmed")
            .count();
        json!({
            "active_lanes": active,
            "confirmed_lanes": confirmed,
            "total_lanes": lanes.len(),
            "lanes": lanes,
        })
    }

    /// Spawns a non-blocking autonomous external CLI / specialist lane that executes its line
    /// all the way through JEV verification (`Confirmed` / `Refuted` / `NeedsMoreEvidence`).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_lane(
        &self,
        state: &DesktopState,
        ws: &Workspace,
        store: &Arc<Mutex<GraphStore>>,
        cfg: &GlobalConfig,
        target: &ResolvedLlmTarget,
        host_env: &str,
        core_state: &CoreStateBlock,
        agent: &str,
        objective: &str,
        surface_key: Option<&str>,
        jev_required: bool,
        max_followup_rounds: usize,
        task_started: Instant,
    ) -> Value {
        // Module 2 (§3.1): External CLI agents are STRICTLY restricted to Cluster (Swarm) mode!
        if is_known_external_cli_name(agent) && self.exec_mode != ExecutionMode::Swarm {
            return json!({
                "spawned": false,
                "error_code": "EXTERNAL_AGENT_CLUSTER_ONLY",
                "error": format!("EXTERNAL_AGENT_CLUSTER_ONLY: 仅集群（Cluster）模式允许调用外部 CLI `{agent}`；当前模式 `{}` 请使用内置专家（recon_scout/web_auditor/crypto_decoder/pwn_reverse/exploit_builder/forensics_observer/ai_security_auditor）。", self.exec_mode.as_v06_str()),
                "active_lanes": self.active_count(),
            });
        }
        let dedup_src = surface_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(objective);
        let (method, endpoint, hyp) = extract_surface_dedup_tuple(dedup_src);
        if !self.visited_cache.try_claim(&method, &endpoint, &hyp) {
            return json!({
                "spawned": false,
                "dedup_skipped": true,
                "reason": format!("目标攻击面 ({method} {endpoint} / {hyp}) 已由另一条异步航道认领，自动去重避免重复消耗。"),
                "active_lanes": self.active_count(),
                "max_concurrency": self.max_concurrency,
            });
        }

        let seq_num = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let clean_agent = agent.trim();
        let effective_agent = if clean_agent.is_empty() {
            "web_auditor"
        } else {
            clean_agent
        };
        let lane_id = format!("lane-{seq_num}-{}", effective_agent.to_ascii_lowercase());
        let lane_cancel = self.parent_cancel.child_token();
        let max_rounds = 1 + max_followup_rounds.min(3);
        let started_at = Instant::now();

        let initial_snapshot = AsyncLaneSnapshot {
            lane_id: lane_id.clone(),
            agent: effective_agent.to_string(),
            objective: objective.to_string(),
            status: "queued".to_string(),
            jev_verdict: "Pending".to_string(),
            jev_rationale: None,
            rounds_completed: 0,
            max_rounds,
            elapsed_ms: 0,
            summary: format!("已派发给 `{effective_agent}`，准备独立推进并执行 JEV 验证..."),
            evidence_path: None,
        };

        {
            let mut guard = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                lane_id.clone(),
                AsyncLaneEntry {
                    snapshot: initial_snapshot,
                    cancel: lane_cancel.clone(),
                    directives: VecDeque::new(),
                    started_at,
                },
            );
        }

        // Emit immediate UI narration that this async lane was launched
        state.emit_app_event(
            "handler://task-stream",
            TaskStreamEvent::narration(
                &self.run_id,
                format!(
                    "🚀 异步集群航道 `{lane_id}` 已拉起（执行体：`{effective_agent}`，自动 JEV 闭环），主 Agent 可继续并行推进其他攻击面。"
                ),
            ),
        );

        let sem = Arc::clone(&self.sem);
        let lanes_ref = Arc::clone(&self.lanes);
        let notif_ref = Arc::clone(&self.notifications);
        let notify_tx = self.notify_tx.clone();
        let st = state.clone_lightweight_for_swarm();
        let ws_c = ws.clone();
        let store_c = Arc::clone(store);
        let run_c = self.run_id.clone();
        let cfg_c = cfg.clone();
        let tgt_c = target.clone();
        let host_c = host_env.to_string();
        let core_c = core_state.clone();
        let agent_owned = effective_agent.to_string();
        let base_obj = objective.to_string();
        let lane_id_owned = lane_id.clone();

        tokio::spawn(async move {
            let _permit = match sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            if lane_cancel.is_cancelled() {
                return;
            }

            {
                let mut guard = lanes_ref.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&lane_id_owned) {
                    entry.snapshot.status = "running".to_string();
                }
            }

            let mut current_obj = base_obj.clone();
            let mut final_summary = String::new();
            let mut final_evidence: Option<String> = None;
            let mut final_jev = "NeedsMoreEvidence".to_string();
            let mut final_rationale: Option<String> = None;
            let mut rounds_done = 0usize;
            let mut had_error = false;

            for round in 0..max_rounds {
                if lane_cancel.is_cancelled() {
                    break;
                }
                // Drain any Master directives queued for this lane
                let extra_directives: Vec<String> = {
                    let mut guard = lanes_ref.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .get_mut(&lane_id_owned)
                        .map(|e| e.directives.drain(..).collect())
                        .unwrap_or_default()
                };
                if !extra_directives.is_empty() {
                    current_obj.push_str("\n\n[Master Agent 实时补充情报/指令]\n");
                    for d in extra_directives {
                        current_obj.push_str(&format!("- {d}\n"));
                    }
                }

                let st_ev = st.clone_lightweight_for_swarm();
                let mut on_swarm = move |ev: SwarmEvent| {
                    st_ev.emit_app_event("handler://swarm-event", ev);
                };
                let st_stream = st.clone_lightweight_for_swarm();
                let mut on_stream = move |ev: TaskStreamEvent| {
                    st_stream.emit_app_event("handler://task-stream", ev);
                };

                let (sum, step_item) = execute_master_worker_delegation(
                    &st,
                    &ws_c,
                    &store_c,
                    &run_c,
                    &cfg_c,
                    &tgt_c,
                    &host_c,
                    Some(agent_owned.as_str()),
                    Some(agent_owned.as_str()),
                    &core_c,
                    &current_obj,
                    None,
                    true,
                    &lane_cancel,
                    task_started,
                    &mut on_swarm,
                    &mut on_stream,
                )
                .await;

                rounds_done = round + 1;
                final_summary = sum.clone();
                if step_item.evidence_path.is_some() {
                    final_evidence = step_item.evidence_path.clone();
                }
                if step_item.status.as_deref() == Some("error") {
                    had_error = true;
                }

                // Autonomous JEV Verification Gate on this lane's output & artifact
                let ev_path_str = final_evidence
                    .clone()
                    .unwrap_or_else(|| format!("artifacts/{run_c}/{lane_id_owned}.log"));
                let has_flag = detect_flag_candidate(&sum).is_some();

                if jev_required {
                    let jev_opt = run_jev_finding_validation(
                        &st,
                        &ws_c,
                        &store_c,
                        &run_c,
                        &lane_id_owned,
                        &cfg_c,
                        &base_obj,
                        &format!("async_lane:{agent_owned}"),
                        &sum,
                        &ev_path_str,
                    )
                    .await;

                    if let Some(v) = jev_opt {
                        match v {
                            Verdict::Confirmed { summary, .. } => {
                                final_jev = "Confirmed".to_string();
                                final_rationale = Some(summary);
                                break;
                            }
                            Verdict::Rejected { reason } => {
                                final_jev = "Refuted".to_string();
                                final_rationale = Some(reason);
                                break;
                            }
                            Verdict::NeedsVerify { next_probe_hint, .. } => {
                                final_rationale = Some(next_probe_hint.clone());
                                if has_flag {
                                    final_jev = "Confirmed".to_string();
                                    break;
                                }
                                final_jev = "NeedsMoreEvidence".to_string();
                                if round + 1 < max_rounds && !lane_cancel.is_cancelled() {
                                    current_obj = format!(
                                        "【JEV 验证未闭环，请立即补齐决定性证据（第 {}/{} 轮）】\n原始目标：{base_obj}\n上一轮输出摘要：{}\nJEV 缺失说明与下一步探测建议：{next_probe_hint}\n请只做针对性复现/提取可验证证据（HTTP 响应差分、命令真实输出或 Flag），不要重复无效探测。",
                                        round + 2,
                                        max_rounds,
                                        sum.chars().take(600).collect::<String>(),
                                    );
                                    let mut guard =
                                        lanes_ref.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(entry) = guard.get_mut(&lane_id_owned) {
                                        entry.snapshot.rounds_completed = rounds_done;
                                        entry.snapshot.jev_verdict = "NeedsMoreEvidence".to_string();
                                        entry.snapshot.jev_rationale = final_rationale.clone();
                                    }
                                }
                            }
                        }
                    } else if has_flag {
                        final_jev = "Confirmed".to_string();
                        final_rationale = Some("检测到有效 Flag 捕获证据".to_string());
                        break;
                    } else {
                        break;
                    }
                } else {
                    final_jev = if has_flag {
                        "Confirmed".to_string()
                    } else {
                        "Completed".to_string()
                    };
                    break;
                }
            }

            let final_status = if lane_cancel.is_cancelled() {
                "closed".to_string()
            } else if had_error && final_jev != "Confirmed" {
                "failed".to_string()
            } else {
                "completed".to_string()
            };

            let short_sum: String = final_summary.chars().take(1200).collect();
            {
                let mut guard = lanes_ref.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&lane_id_owned) {
                    entry.snapshot.status = final_status.clone();
                    entry.snapshot.jev_verdict = final_jev.clone();
                    entry.snapshot.jev_rationale = final_rationale.clone();
                    entry.snapshot.rounds_completed = rounds_done;
                    entry.snapshot.elapsed_ms = entry.started_at.elapsed().as_millis() as u64;
                    entry.snapshot.summary = short_sum.clone();
                    entry.snapshot.evidence_path = final_evidence.clone();
                }
            }

            {
                let mut nguard = notif_ref.lock().unwrap_or_else(|e| e.into_inner());
                nguard.push(LaneNotification {
                    lane_id: lane_id_owned.clone(),
                    agent: agent_owned.clone(),
                    status: final_status.clone(),
                    jev_verdict: final_jev.clone(),
                    summary: short_sum.clone(),
                    evidence_path: final_evidence.clone(),
                });
            }

            st.emit_app_event(
                "handler://task-stream",
                TaskStreamEvent::narration(
                    &run_c,
                    format!(
                        "✅ 异步航道 `{lane_id_owned}` ({agent_owned}) 已收口：status={final_status} | JEV={final_jev}"
                    ),
                ),
            );
            let _ = notify_tx.send(lane_id_owned);
        });

        json!({
            "spawned": true,
            "dedup_skipped": false,
            "lane_id": lane_id,
            "agent": effective_agent,
            "status": "running",
            "jev_required": jev_required,
            "max_rounds": max_rounds,
            "active_lanes": self.active_count(),
            "max_concurrency": self.max_concurrency,
            "hint": "航道已在后台并发运行并自动执行 JEV 闭环验证。你无需阻塞等待，可立即推进你自己的攻击面或继续派发其他航道；航道完成后系统会自动回传 JEV 结论，也可随时调用 poll_agent_lanes / send_lane_directive。"
        })
    }
}

pub fn is_known_external_cli_name(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "codex"
            | "codex_cli"
            | "claude"
            | "claude_code"
            | "claude_desktop"
            | "grok"
            | "gork"
            | "grok_cli"
            | "grok-cli"
            | "cyberstrike"
            | "cyberstrike_cli"
            | "cyberstrike-cli"
            | "opencode"
            | "gemini"
            | "gemini_cli"
            | "antigravity_cli"
            | "agy"
            | "openclaw"
            | "pi"
            | "hermes"
            | "deepseek_harness"
            | "vscode"
    )
}

#[allow(clippy::too_many_arguments)]
fn build_desktop_turn_executor(
    state: DesktopState,
    ws: Workspace,
    store: Arc<Mutex<GraphStore>>,
    run_id: String,
    cfg: GlobalConfig,
    target: ResolvedLlmTarget,
    host_env: String,
    task_started: Instant,
) -> AgentTurnExecutor {
    Arc::new(move |ctx: AgentTurnContext| {
        let st = state.clone_lightweight_for_swarm();
        let ws_c = ws.clone();
        let store_c = Arc::clone(&store);
        let run_c = run_id.clone();
        let cfg_c = cfg.clone();
        let tgt_c = target.clone();
        let host_c = host_env.clone();
        Box::pin(async move {
            let mut history_md = String::new();
            if ctx.fork_turns == ForkTurnsPolicy::None {
                history_md.push_str(
                    "[Anti-Bias Isolation: fork_turns=none — rely strictly on the specified target and evidence files.]\n",
                );
            } else if !ctx.history.is_empty() {
                history_md.push_str("## Inherited Session Turns\n");
                for t in ctx.history.iter().rev().take(8).rev() {
                    history_md.push_str(&format!("- [{}] {}\n", t.role, t.content));
                }
            }
            if !ctx.drained_inbox.is_empty() {
                history_md.push_str("\n## Queued Inbox Directives\n");
                for m in &ctx.drained_inbox {
                    history_md.push_str(&format!("- [from {}] {}\n", m.from_agent, m.content));
                }
            }
            if !ctx.evidence_paths.is_empty() {
                history_md.push_str(&format!(
                    "\n## Bound Evidence Paths\n{}\n",
                    ctx.evidence_paths.join(", ")
                ));
            }
            let mut swarm_cb = |ev: SwarmEvent| {
                st.emit_app_event("handler://swarm-event", ev);
            };
            let (summary, _steps, ev_opt, outcome) = crate::agent_modes::run_scoped_worker_subloop(
                &st,
                &ws_c,
                &store_c,
                &run_c,
                &cfg_c,
                &tgt_c,
                &host_c,
                &ctx.agent_id,
                &ctx.role,
                &format!(
                    "Role `{}` | fork_turns={} | ceiling={}",
                    ctx.role,
                    ctx.fork_turns.as_str(),
                    ctx.permission_ceiling.as_str()
                ),
                &ctx.task,
                &history_md,
                &ctx.turn_cancel,
                task_started,
                &mut swarm_cb,
            )
            .await;
            let mut final_outcome = outcome;
            if let Some(ev) = ev_opt {
                if !final_outcome.artifact_paths.contains(&ev) {
                    final_outcome.artifact_paths.push(ev);
                }
            }
            AgentTurnResult {
                response_text: summary,
                outcome: final_outcome,
                extra_turns: Vec::new(),
                termination_override: None,
            }
        })
    })
}

/// Returns concise Codex-grade 6 collaboration primitives + `close_agent`, strictly gated by `ExecutionMode`:
/// - `Fast` / `Solo`: returns empty (`[]`, zero subagent HarnessTax).
/// - `MasterWorker`: built-in 7 specialists ONLY (external CLIs strictly hidden).
/// - `Swarm` (Cluster): built-in 7 specialists + installed external CLIs.
pub fn async_lane_extra_tools_for_state(
    state: &DesktopState,
    exec_mode: ExecutionMode,
) -> Vec<Value> {
    if !matches!(exec_mode, ExecutionMode::MasterWorker | ExecutionMode::Swarm) {
        return Vec::new();
    }
    let allow_external_cli = exec_mode == ExecutionMode::Swarm;
    let agent_choices = if allow_external_cli {
        let clis = list_available_external_cli_agents(state);
        if clis.is_empty() {
            "Built-in: recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor".to_string()
        } else {
            let ext: Vec<String> = clis.iter().map(|(id, _, _)| id.clone()).collect();
            format!(
                "External CLIs (Cluster): {} | Built-in: recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor",
                ext.join(", ")
            )
        }
    } else {
        "Built-in ONLY (MasterWorker): recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor".to_string()
    };

    let mut tools = vec![
        json!({
            "type": "function",
            "function": {
                "name": "spawn_agent",
                "description": format!("Spawn a managed subagent session ({agent_choices}). Use `fork_turns='all'` for same-surface deep dive or `'none'` for zero-bias review/audit."),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "role": { "type": "string", "description": "Specialist role or (Cluster-only) external CLI id." },
                        "task": { "type": "string", "description": "Concrete objective, target coordinates, and JEV criteria." },
                        "fork_turns": { "type": "string", "enum": ["all", "none"], "description": "'all' inherits history; 'none' starts clean (forced for Observer/Judge)." },
                        "evidence_paths": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["role", "task"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "send_message",
                "description": "Deliver a passive clue/constraint into an existing agent's inbox without triggering an extra LLM turn.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "content": { "type": "string" }
                    },
                    "required": ["agent_id", "content"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "followup_task",
                "description": "Wake an Idle subagent for a follow-up task, reusing its full conversation context and queued inbox clues.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "task": { "type": "string" }
                    },
                    "required": ["agent_id", "task"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "wait_agent",
                "description": "Event-driven wait until specified agent(s) settle (`any` or `all`) or timeout elapses (1-60s).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent_ids": { "type": "array", "items": { "type": "string" } },
                        "mode": { "type": "string", "enum": ["any", "all"] },
                        "timeout_secs": { "type": "integer" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "interrupt_agent",
                "description": "Soft-interrupt a running subagent's current turn so it returns to Idle while keeping its memory for `followup_task`.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["agent_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_agents",
                "description": "List the full agent tree (`Root -> Subagent`), states, `fork_turns`, host binding, and terminal `LaneOutcome`.",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "close_agent",
                "description": "Hard-reclaim a subagent session with real process-tree exit confirmation (H-06).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["agent_id"]
                }
            }
        }),
    ];

    // Keep compact non-blocking lane alias in Cluster mode for full backwards compatibility
    if allow_external_cli {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "spawn_agent_lane",
                "description": format!("Cluster async lane launcher with autonomous JEV loop ({agent_choices}); returns immediately (<10ms)."),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "agent": { "type": "string" },
                        "objective": { "type": "string" },
                        "surface_key": { "type": "string" },
                        "jev_required": { "type": "boolean" },
                        "max_followup_rounds": { "type": "integer" }
                    },
                    "required": ["agent", "objective"]
                }
            }
        }));
    }
    tools
}
