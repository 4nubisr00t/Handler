use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::trust::VerificationState;
use crate::verdict::{Verdict, VerdictStatus};

/// Execution mode for a Handler run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    OfflineSolo,
    ClusterSrc,
}

impl RunMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OfflineSolo => "offline_solo",
            Self::ClusterSrc => "cluster_src",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "offline_solo" => Some(Self::OfflineSolo),
            "cluster_src" => Some(Self::ClusterSrc),
            _ => None,
        }
    }
}

/// Lifecycle status of a run in SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Completed,
    Aborted,
}

impl RunStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Node category in the scientific research-flow / TDG causal attack graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    Hypothesis,
    MicroTask,
    Action,
    Evidence,
    Verdict,
    Lesson,
    Capability,
    Surface,
    Finding,
}

impl NodeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hypothesis => "hypothesis",
            Self::MicroTask => "micro_task",
            Self::Action => "action",
            Self::Evidence => "evidence",
            Self::Verdict => "verdict",
            Self::Lesson => "lesson",
            Self::Capability => "capability",
            Self::Surface => "surface",
            Self::Finding => "finding",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "hypothesis" => Some(Self::Hypothesis),
            "micro_task" => Some(Self::MicroTask),
            "action" => Some(Self::Action),
            "evidence" => Some(Self::Evidence),
            "verdict" => Some(Self::Verdict),
            "lesson" => Some(Self::Lesson),
            "capability" => Some(Self::Capability),
            "surface" => Some(Self::Surface),
            "finding" => Some(Self::Finding),
            _ => None,
        }
    }
}

/// Directed edge semantics in the scientific research-flow / TDG causal attack graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRelation {
    Derives,
    Tests,
    Produces,
    JudgedBy,
    BranchesTo,
    Unlocks,
    Requires,
    Verifies,
}

impl EdgeRelation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Derives => "derives",
            Self::Tests => "tests",
            Self::Produces => "produces",
            Self::JudgedBy => "judged_by",
            Self::BranchesTo => "branches_to",
            Self::Unlocks => "unlocks",
            Self::Requires => "requires",
            Self::Verifies => "verifies",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "derives" => Some(Self::Derives),
            "tests" => Some(Self::Tests),
            "produces" => Some(Self::Produces),
            "judged_by" => Some(Self::JudgedBy),
            "branches_to" => Some(Self::BranchesTo),
            "unlocks" => Some(Self::Unlocks),
            "requires" => Some(Self::Requires),
            "verifies" => Some(Self::Verifies),
            _ => None,
        }
    }
}

/// Typed step category for structured execution timeline (`design-v0-6-1.md` §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Plan,
    Recon,
    #[default]
    Action,
    Exploit,
    Verify,
    Pivot,
    Verdict,
}

impl StepKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Recon => "recon",
            Self::Action => "action",
            Self::Exploit => "exploit",
            Self::Verify => "verify",
            Self::Pivot => "pivot",
            Self::Verdict => "verdict",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plan" => Some(Self::Plan),
            "recon" | "explore" | "surface" | "surface_discovery" => Some(Self::Recon),
            "action" | "command" | "bash" | "edit" | "tool" | "mcp" | "subagent" => Some(Self::Action),
            "exploit" | "exploitation" | "exploitation_chain" => Some(Self::Exploit),
            "verify" | "verification" => Some(Self::Verify),
            "pivot" | "lesson" => Some(Self::Pivot),
            "verdict" | "confirmed" | "finding" => Some(Self::Verdict),
            _ => None,
        }
    }
}

/// Typed capability category for Capabilities Backpack (`design-v0-6-1.md` §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    Credential,
    FileRead,
    FileWrite,
    #[default]
    Endpoint,
    Secret,
    Rce,
}

impl CapabilityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::FileRead => "file_read",
            Self::FileWrite => "file_write",
            Self::Endpoint => "endpoint",
            Self::Secret => "secret",
            Self::Rce => "rce",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "credential" | "cred" | "token" | "jwt" | "cookie" | "auth" => Some(Self::Credential),
            "file_read" | "lfi" | "read" | "arbitrary_file_read" => Some(Self::FileRead),
            "file_write" | "upload" | "write" => Some(Self::FileWrite),
            "endpoint" | "surface" | "api" | "ssrf" | "internal" => Some(Self::Endpoint),
            "secret" | "key" | "sign" | "crypto" | "flag" => Some(Self::Secret),
            "rce" | "shell" | "exec" | "cmd" => Some(Self::Rce),
            _ => None,
        }
    }
}

/// Persisted capability entry in `session_capabilities` (`design-v0-6-1.md` §8 & `design-v0-6-5.md` §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCapabilityRecord {
    pub id: String,
    pub session_id: String,
    pub kind: CapabilityKind,
    pub label: String,
    pub detail_json: String,
    #[serde(default)]
    pub source_step_id: Option<String>,
    pub evidence_path: String,
    #[serde(default)]
    pub verified_by_jev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jev_verdict_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub verification_state: VerificationState,
    pub created_at: i64,
}

impl SessionCapabilityRecord {
    pub fn new(
        session_id: impl Into<String>,
        kind: CapabilityKind,
        label: impl Into<String>,
        detail_json: impl Into<String>,
        evidence_path: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("cap_{}", &Uuid::new_v4().simple().to_string()[..12]),
            session_id: session_id.into(),
            kind,
            label: label.into(),
            detail_json: detail_json.into(),
            source_step_id: None,
            evidence_path: evidence_path.into(),
            verified_by_jev: false,
            evidence_sha256: None,
            jev_verdict_id: None,
            verified_at: None,
            verification_state: VerificationState::Reported,
            created_at: Utc::now().timestamp(),
        }
    }
}

/// Structured execution step persisted in `execution_steps` (`design-v0-6-1.md` §5.2 & `design-v0-6-5.md` §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStepRecord {
    pub id: String,
    pub run_id: String,
    pub global_seq: i64,
    pub phase: String,
    pub step_kind: StepKind,
    pub title: String,
    pub detail: String,
    pub status: String,
    #[serde(default)]
    pub evidence_path: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub elapsed_ms: Option<u64>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub termination_reason: Option<String>,
    pub created_at: String,
}

/// Six-dimensional session configuration persisted per run (`design-v0-6-1.md` §6.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionModelState {
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub subagent_model_id: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub context_tier: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub jev_guard_mode: Option<String>,
}

/// Top-level assessment/CTF run record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: String,
    pub target: String,
    pub goal: String,
    pub mode: RunMode,
    pub model_profile: String,
    pub status: RunStatus,
    pub created_at: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub sort_order: i64,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub subagent_model_id: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub context_tier: Option<String>,
    #[serde(default)]
    pub execution_mode: Option<String>,
    #[serde(default)]
    pub jev_guard_mode: Option<String>,
}

impl RunRecord {
    pub fn new(
        target: impl Into<String>,
        goal: impl Into<String>,
        mode: RunMode,
        model_profile: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("run_{}", Uuid::new_v4().simple()),
            target: target.into(),
            goal: goal.into(),
            mode,
            model_profile: model_profile.into(),
            status: RunStatus::Running,
            created_at: Utc::now().to_rfc3339(),
            title: None,
            pinned: false,
            sort_order: 0,
            model_id: None,
            subagent_model_id: None,
            effort: None,
            context_tier: None,
            execution_mode: None,
            jev_guard_mode: None,
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }
}

fn default_revision() -> u32 {
    1
}

/// Node in the three-layer (title / summary / evidence_path) graph with Gatyusha revision & TDG causal tracking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub run_id: String,
    pub node_type: NodeType,
    pub title: String,
    pub summary: String,
    pub evidence_path: Option<String>,
    pub verdict_status: Option<VerdictStatus>,
    pub confidence: Option<f32>,
    pub metadata_json: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u32,
    #[serde(default)]
    pub is_stale: bool,
    #[serde(default)]
    pub stale_reason: Option<String>,
    #[serde(default)]
    pub parent_node_ids: Vec<String>,
    #[serde(default)]
    pub capability_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jev_verdict_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_state: Option<VerificationState>,
    pub created_at: String,
}

impl GraphNode {
    pub fn new(
        run_id: impl Into<String>,
        node_type: NodeType,
        title: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("node_{}", Uuid::new_v4().simple()),
            run_id: run_id.into(),
            node_type,
            title: title.into(),
            summary: summary.into(),
            evidence_path: None,
            verdict_status: None,
            confidence: None,
            metadata_json: None,
            revision: 1,
            is_stale: false,
            stale_reason: None,
            parent_node_ids: Vec::new(),
            capability_id: None,
            evidence_sha256: None,
            jev_verdict_id: None,
            verified_at: None,
            verification_state: None,
            created_at: Utc::now().to_rfc3339(),
        }
    }

    pub fn with_parent_nodes(mut self, parents: Vec<String>) -> Self {
        self.parent_node_ids = parents;
        self
    }

    pub fn with_capability_id(mut self, cap_id: impl Into<String>) -> Self {
        self.capability_id = Some(cap_id.into());
        self
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    pub fn with_evidence_path(mut self, path: impl Into<String>) -> Self {
        self.evidence_path = Some(path.into());
        self
    }

    pub fn with_verdict(mut self, verdict: &Verdict) -> Self {
        self.verdict_status = Some(verdict.status());
        self.confidence = Some(verdict.confidence());
        if let Some(path) = verdict.evidence_path() {
            self.evidence_path = Some(path.to_string());
        }
        self
    }

    pub fn with_metadata_json(mut self, metadata_json: impl Into<String>) -> Self {
        self.metadata_json = Some(metadata_json.into());
        self
    }

    pub fn with_stale(mut self, reason: impl Into<String>) -> Self {
        self.is_stale = true;
        self.stale_reason = Some(reason.into());
        self
    }

    pub fn is_confirmed(&self) -> bool {
        self.verdict_status == Some(VerdictStatus::Confirmed) && !self.is_stale
    }
}

/// Directed edge linking two nodes within a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub run_id: String,
    pub from_node: String,
    pub to_node: String,
    pub relation: EdgeRelation,
    pub created_at: String,
}

impl GraphEdge {
    pub fn new(
        run_id: impl Into<String>,
        from_node: impl Into<String>,
        to_node: impl Into<String>,
        relation: EdgeRelation,
    ) -> Self {
        Self {
            id: format!("edge_{}", Uuid::new_v4().simple()),
            run_id: run_id.into(),
            from_node: from_node.into(),
            to_node: to_node.into(),
            relation,
            created_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Complete materialized research-flow graph for a single run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResearchGraph {
    pub run: RunRecord,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl ResearchGraph {
    /// Returns only confirmed, non-stale nodes eligible for downstream L1/L2 prompt injection.
    pub fn confirmed_nodes(&self) -> Vec<&GraphNode> {
        self.nodes.iter().filter(|n| n.is_confirmed()).collect()
    }
}

/// Structured handoff checkpoint summarizing active capabilities, pending hypotheses, and stale nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityCheckpoint {
    pub run_id: String,
    pub created_at: String,
    pub capabilities: Vec<GraphNode>,
    pub active_hypotheses: Vec<GraphNode>,
    pub confirmed_evidence_ids: Vec<String>,
    pub stale_node_ids: Vec<String>,
}

impl CapabilityCheckpoint {
    pub fn render_handoff_markdown(&self) -> String {
        let mut out = format!(
            "## Capability Handoff Checkpoint ({})\n- Run ID: `{}`\n- Generated: {}\n",
            self.capabilities.len(),
            self.run_id,
            self.created_at
        );
        if !self.capabilities.is_empty() {
            out.push_str("\n### Acquired Capabilities\n");
            for cap in &self.capabilities {
                out.push_str(&format!("- **{}**: {}\n", cap.title, cap.summary));
            }
        }
        if !self.active_hypotheses.is_empty() {
            out.push_str("\n### Active Unclosed Hypotheses\n");
            for hyp in &self.active_hypotheses {
                out.push_str(&format!("- [{}] {}\n", hyp.id, hyp.title));
            }
        }
        if !self.confirmed_evidence_ids.is_empty() {
            out.push_str(&format!(
                "\n### Confirmed Evidence IDs\n- {}\n",
                self.confirmed_evidence_ids.join(", ")
            ));
        }
        if !self.stale_node_ids.is_empty() {
            out.push_str(&format!(
                "\n### Stale Nodes Requiring Re-check\n- {}\n",
                self.stale_node_ids.join(", ")
            ));
        }
        out
    }
}

/// Graph-anchored lossless compaction checkpoint persisted in SQLite (`compaction_anchors`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompactionAnchor {
    pub id: String,
    pub run_id: String,
    pub created_at: String,
    pub before_tokens: usize,
    pub after_tokens: usize,
    pub folded_node_ids: Vec<String>,
    pub preserved_confirmed_ids: Vec<String>,
    pub preserved_capability_ids: Vec<String>,
    pub retained_recent_ids: Vec<String>,
    pub anchor_markdown: String,
}

impl CompactionAnchor {
    pub fn new(
        run_id: impl Into<String>,
        before_tokens: usize,
        after_tokens: usize,
        folded_node_ids: Vec<String>,
        preserved_confirmed_ids: Vec<String>,
        preserved_capability_ids: Vec<String>,
        retained_recent_ids: Vec<String>,
        anchor_markdown: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("cmp_{}", &Uuid::new_v4().simple().to_string()[..12]),
            run_id: run_id.into(),
            created_at: Utc::now().to_rfc3339(),
            before_tokens,
            after_tokens,
            folded_node_ids,
            preserved_confirmed_ids,
            preserved_capability_ids,
            retained_recent_ids,
            anchor_markdown: anchor_markdown.into(),
        }
    }
}

/// Real-time token context usage & compaction telemetry for a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunContextUsage {
    pub run_id: String,
    pub used_tokens: usize,
    pub max_ctx: usize,
    pub usage_ratio: f32,
    pub main_model_tokens: usize,
    pub jev_tokens: usize,
    pub mcp_tokens: usize,
    pub compaction_count: usize,
    pub last_compacted_at: Option<String>,
    pub auto_compact_threshold: f32,
    #[serde(default)]
    pub cumulative_tokens: usize,
    #[serde(default)]
    pub spilled_artifact_bytes: usize,
    #[serde(default)]
    pub active_message_count: usize,
    #[serde(default)]
    pub folded_message_count: usize,
    #[serde(default)]
    pub core_state_tokens: usize,
}

/// Persisted L1 session message for LLM context continuity (`session_messages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMessageRecord {
    pub id: String,
    pub run_id: String,
    pub seq: i64,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub tool_calls_json: Option<String>,
    #[serde(default)]
    pub compacted: bool,
    pub created_at: String,
}

impl SessionMessageRecord {
    pub fn new(
        run_id: impl Into<String>,
        role: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("smsg_{}", &Uuid::new_v4().simple().to_string()[..12]),
            run_id: run_id.into(),
            seq: 0,
            role: role.into(),
            content: content.into(),
            tool_calls_json: None,
            compacted: false,
            created_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Atomic evidence-backed anchor preserved inside the L2 Core State Block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateAnchor {
    pub node_id: String,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub evidence_path: Option<String>,
}

/// L2 self-editing Core State Block (`core_state_blocks`), strictly bounded to <= 2,000 tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStateBlock {
    pub run_id: String,
    pub target: String,
    pub phase: String,
    #[serde(default)]
    pub confirmed_anchors: Vec<StateAnchor>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub active_hypotheses: Vec<String>,
    #[serde(default)]
    pub dead_ends: Vec<String>,
    #[serde(default)]
    pub created_scripts: Vec<String>,
    #[serde(default)]
    pub executed_scripts: Vec<String>,
    pub updated_at: String,
}

impl CoreStateBlock {
    pub fn new(run_id: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            target: target.into(),
            phase: "scope_recon".to_string(),
            confirmed_anchors: Vec::new(),
            capabilities: Vec::new(),
            active_hypotheses: Vec::new(),
            dead_ends: Vec::new(),
            created_scripts: Vec::new(),
            executed_scripts: Vec::new(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }

    pub fn unexecuted_scripts(&self) -> Vec<String> {
        self.created_scripts
            .iter()
            .filter(|s| !self.executed_scripts.iter().any(|e| e == *s))
            .cloned()
            .collect()
    }

    /// Renders a compact Markdown block strictly capped at <= 6,000 chars (~2,000 tokens),
    /// pruning oldest non-confirmed entries if needed.
    pub fn render_prompt_markdown(&self) -> String {
        let mut anchors = self.confirmed_anchors.clone();
        let mut caps = self.capabilities.clone();
        let mut hyps = self.active_hypotheses.clone();
        let mut deads = self.dead_ends.clone();

        loop {
            let mut out = String::new();
            out.push_str("## L2 Core State Block\n");
            out.push_str(&format!(
                "- **Target**: {}\n- **CyberStrike Phase**: `{}`\n",
                if self.target.trim().is_empty() {
                    "(unspecified)"
                } else {
                    self.target.trim()
                },
                self.phase
            ));
            if !caps.is_empty() {
                out.push_str("- **Valid Capabilities**: ");
                out.push_str(&caps.join(" | "));
                out.push('\n');
            }
            if !anchors.is_empty() {
                out.push_str("- **Confirmed Anchors**:\n");
                for a in &anchors {
                    let ev = a.evidence_path.as_deref().unwrap_or("-");
                    out.push_str(&format!(
                        "  - `{}` {} — {} [evidence: `{}`]\n",
                        a.node_id, a.title, a.summary, ev
                    ));
                }
            }
            if !hyps.is_empty() {
                out.push_str("- **Active Hypotheses**: ");
                out.push_str(&hyps.join(" ; "));
                out.push('\n');
            }
            if !deads.is_empty() {
                out.push_str("- **Confirmed Dead Ends (Do NOT retry)**:\n");
                for d in &deads {
                    out.push_str(&format!("  - {d}\n"));
                }
            }
            let unexec = self.unexecuted_scripts();
            if !unexec.is_empty() {
                out.push_str(&format!(
                    "- **Pending Unexecuted Scripts**: {}\n",
                    unexec.join(", ")
                ));
            }
            if out.chars().count() <= 6_000 {
                return out;
            }
            if deads.len() > 2 {
                deads.remove(0);
            } else if hyps.len() > 2 {
                hyps.remove(0);
            } else if caps.len() > 3 {
                caps.remove(0);
            } else if anchors.len() > 2 {
                anchors.remove(0);
            } else {
                let truncated: String = out.chars().take(5_980).collect();
                return format!("{truncated}\n...(capped)");
            }
        }
    }
}

/// L3 Multi-Agent Mailbox message (`agent_messages`) for MasterWorker & Swarm coordination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMessageRecord {
    pub id: String,
    pub run_id: String,
    pub from_agent: String,
    pub to_agent: String,
    pub kind: String,
    pub payload_json: String,
    #[serde(default)]
    pub read_flag: bool,
    pub created_at: String,
}

impl AgentMessageRecord {
    pub fn new(
        run_id: impl Into<String>,
        from_agent: impl Into<String>,
        to_agent: impl Into<String>,
        kind: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("amsg_{}", &Uuid::new_v4().simple().to_string()[..12]),
            run_id: run_id.into(),
            from_agent: from_agent.into(),
            to_agent: to_agent.into(),
            kind: kind.into(),
            payload_json: payload_json.into(),
            read_flag: false,
            created_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Persisted multi-turn user/assistant chat message within a run (`chat_messages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessageRecord {
    pub id: String,
    pub run_id: String,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub thinking: Option<String>,
    #[serde(default)]
    pub steps_json: Option<String>,
    #[serde(default)]
    pub model_used: Option<String>,
    #[serde(default)]
    pub elapsed_ms: Option<u64>,
    pub created_at: String,
}

impl ChatMessageRecord {
    pub fn new(
        run_id: impl Into<String>,
        role: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("msg_{}", &Uuid::new_v4().simple().to_string()[..12]),
            run_id: run_id.into(),
            role: role.into(),
            content: content.into(),
            thinking: None,
            steps_json: None,
            model_used: None,
            elapsed_ms: None,
            created_at: Utc::now().to_rfc3339(),
        }
    }
}
