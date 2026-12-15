use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::Path;

use chrono::Utc;
use handler_core::{
    evaluate_verification_state, AgentMessageRecord, CapabilityCheckpoint, CapabilityKind,
    CapabilityProbeState, ChatMessageRecord, CompactionAnchor, CoreStateBlock, EdgeRelation,
    ExecutionStatus, ExecutionStepRecord, ExternalAgentCapabilityMatrix, ForkTurnsPolicy,
    GraphEdge, GraphNode, JevVerdictBinding, LaneOutcome, NodeType, PermissionCeiling,
    ProcessLifecycleState, ResearchGraph, RunContextUsage, RunMode, RunRecord, RunStatus,
    SessionCapabilityRecord, SessionMessageRecord, SessionModelState, StepKind, Verdict,
    VerdictStatus, VerificationState,
};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::{StoreError, StoreResult};
use crate::events::GraphEvent;
use crate::schema::INIT_SQL;

/// Persisted record of a Skill name requested by an Agent but missing from `SkillRegistry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingSkillRecord {
    pub name: String,
    pub first_run_id: String,
    pub last_run_id: String,
    pub hit_count: u64,
    pub updated_at: String,
}

/// Archived JEV verdict entry stored when a capability/finding's evidence hash changes (`H-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedJevVerdictRecord {
    pub id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub session_id: String,
    pub label: String,
    pub evidence_path: String,
    pub evidence_sha256: String,
    pub jev_verdict_id: String,
    pub judge_source: String,
    pub verdict_summary: String,
    pub verified_at: String,
    pub archived_at: String,
    pub archive_reason: String,
}

/// Persisted lane/subagent lifecycle & terminal outcome record (`H-04` + `H-06` + `H-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedLaneOutcomeRecord {
    pub lane_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub parent_agent_id: Option<String>,
    pub fork_turns: ForkTurnsPolicy,
    pub lifecycle_state: ProcessLifecycleState,
    pub outcome: LaneOutcome,
    pub host_kind: Option<String>,
    pub permission_ceiling: PermissionCeiling,
    pub ended_at: Option<String>,
    pub last_confirmed_at: String,
    pub updated_at: String,
}

/// SQLite-backed persistence layer for Handler research-flow graphs.
pub struct GraphStore {
    conn: Connection,
    event_tx: Option<broadcast::Sender<GraphEvent>>,
}

impl GraphStore {
    /// Opens (or initializes) a workspace SQLite database at `db_path`.
    pub fn open(db_path: &Path) -> StoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| StoreError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let conn = Connection::open(db_path)?;
        Self::configure_and_init(conn)
    }

    /// Opens an isolated in-memory SQLite database for tests.
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_and_init(conn)
    }

    fn configure_and_init(conn: Connection) -> StoreResult<Self> {
        let _ = conn.busy_timeout(std::time::Duration::from_secs(15));
        conn.execute_batch(
            "PRAGMA busy_timeout = 15000;\nPRAGMA foreign_keys = ON;\nPRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;\nPRAGMA mmap_size = 67108864;\nPRAGMA temp_store = MEMORY;\n",
        )?;
        conn.execute_batch(INIT_SQL)?;
        migrate_v03_schema(&conn)?;
        migrate_v04_runs_schema(&conn)?;
        migrate_v05_compaction_schema(&conn)?;
        migrate_v05_chat_messages_schema(&conn)?;
        migrate_v051_memory_schema(&conn)?;
        migrate_v061_schema(&conn)?;
        migrate_v065_schema(&conn)?;
        Ok(Self {
            conn,
            event_tx: None,
        })
    }

    /// Returns a reference to the underlying SQLite connection.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Enables a live broadcast event stream on this store and returns an initial subscriber.
    pub fn enable_event_stream(&mut self, capacity: usize) -> broadcast::Receiver<GraphEvent> {
        let (tx, rx) = broadcast::channel(capacity.max(16));
        self.event_tx = Some(tx);
        rx
    }

    /// Attaches an external broadcast sender for real-time graph event streaming.
    pub fn with_event_sender(mut self, tx: broadcast::Sender<GraphEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    /// Subscribes to live graph events if an event stream has been enabled.
    pub fn subscribe_events(&self) -> Option<broadcast::Receiver<GraphEvent>> {
        self.event_tx.as_ref().map(|tx| tx.subscribe())
    }

    fn emit(&self, event: GraphEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(event);
        }
    }

    pub fn create_run(&self, run: &RunRecord) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO runs (id, target, goal, mode, model_profile, status, created_at, title, pinned, sort_order, model_id, subagent_model_id, effort, context_tier, execution_mode, jev_guard_mode)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                run.id,
                run.target,
                run.goal,
                run.mode.as_str(),
                run.model_profile,
                run.status.as_str(),
                run.created_at,
                run.title,
                if run.pinned { 1i64 } else { 0i64 },
                run.sort_order,
                run.model_id,
                run.subagent_model_id,
                run.effort,
                run.context_tier,
                run.execution_mode,
                run.jev_guard_mode.as_deref().unwrap_or("request_review"),
            ],
        )?;
        self.emit(GraphEvent::RunCreated { run: run.clone() });
        Ok(())
    }

    pub fn update_run_session_params(
        &self,
        run_id: &str,
        state: &SessionModelState,
    ) -> StoreResult<()> {
        let changed = self.conn.execute(
            "UPDATE runs
             SET model_id = COALESCE(?1, model_id),
                 subagent_model_id = COALESCE(?2, subagent_model_id),
                 effort = COALESCE(?3, effort),
                 context_tier = COALESCE(?4, context_tier),
                 execution_mode = COALESCE(?5, execution_mode),
                 jev_guard_mode = COALESCE(?6, jev_guard_mode)
             WHERE id = ?7",
            params![
                state.model_id,
                state.subagent_model_id,
                state.effort,
                state.context_tier,
                state.mode,
                state.jev_guard_mode,
                run_id,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        Ok(())
    }

    pub fn get_run(&self, run_id: &str) -> StoreResult<RunRecord> {
        self.conn
            .query_row(
                "SELECT id, target, goal, mode, model_profile, status, created_at, title, pinned, sort_order, model_id, subagent_model_id, effort, context_tier, execution_mode, jev_guard_mode
                 FROM runs WHERE id = ?1",
                params![run_id],
                row_to_run,
            )
            .optional()?
            .ok_or_else(|| StoreError::RunNotFound(run_id.to_string()))
    }

    pub fn list_runs(&self) -> StoreResult<Vec<RunRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target, goal, mode, model_profile, status, created_at, title, pinned, sort_order, model_id, subagent_model_id, effort, context_tier, execution_mode, jev_guard_mode
             FROM runs ORDER BY pinned DESC, sort_order ASC, created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], row_to_run)?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row?);
        }
        Ok(runs)
    }

    pub fn rename_run(&self, run_id: &str, title: &str) -> StoreResult<()> {
        let trimmed = title.trim();
        let next_title = if trimmed.is_empty() { None } else { Some(trimmed) };
        let changed = self.conn.execute(
            "UPDATE runs SET title = ?1 WHERE id = ?2",
            params![next_title, run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        Ok(())
    }

    pub fn set_run_pinned(&self, run_id: &str, pinned: bool) -> StoreResult<()> {
        let changed = self.conn.execute(
            "UPDATE runs SET pinned = ?1 WHERE id = ?2",
            params![if pinned { 1i64 } else { 0i64 }, run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        Ok(())
    }

    pub fn delete_run(&self, run_id: &str) -> StoreResult<()> {
        let exists: Option<String> = self
            .conn
            .query_row("SELECT id FROM runs WHERE id = ?1", params![run_id], |row| row.get(0))
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        self.conn
            .execute("DELETE FROM execution_steps WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM session_capabilities WHERE session_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM agent_messages WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM core_state_blocks WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM session_messages WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM chat_messages WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM compaction_anchors WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM graph_edges WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM graph_nodes WHERE run_id = ?1", params![run_id])?;
        self.conn
            .execute("DELETE FROM runs WHERE id = ?1", params![run_id])?;
        Ok(())
    }

    pub fn reorder_runs(&self, ordered_ids: &[String]) -> StoreResult<()> {
        for (idx, run_id) in ordered_ids.iter().enumerate() {
            self.conn.execute(
                "UPDATE runs SET sort_order = ?1 WHERE id = ?2",
                params![idx as i64, run_id],
            )?;
        }
        Ok(())
    }

    pub fn update_run_status(&self, run_id: &str, status: RunStatus) -> StoreResult<()> {
        let changed = self.conn.execute(
            "UPDATE runs SET status = ?1 WHERE id = ?2",
            params![status.as_str(), run_id],
        )?;
        if changed == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        self.emit(GraphEvent::RunStatusUpdated {
            run_id: run_id.to_string(),
            status,
        });
        Ok(())
    }

    /// Inserts a node after enforcing the Zero-Schrödinger invariant:
    /// any node marked `Confirmed` must reference a non-empty `evidence_path`.
    pub fn insert_node(&self, node: &GraphNode) -> StoreResult<()> {
        validate_node_invariants(node)?;
        let parent_json = serde_json::to_string(&node.parent_node_ids)?;
        self.conn.execute(
            "INSERT INTO graph_nodes
             (id, run_id, node_type, title, summary, evidence_path, verdict_status, confidence, metadata_json, revision, is_stale, stale_reason, parent_node_ids_json, capability_id, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                node.id,
                node.run_id,
                node.node_type.as_str(),
                node.title,
                node.summary,
                node.evidence_path,
                node.verdict_status.map(|s| s.as_str()),
                node.confidence.map(f64::from),
                node.metadata_json,
                i64::from(node.revision.max(1)),
                if node.is_stale { 1i64 } else { 0i64 },
                node.stale_reason,
                parent_json,
                node.capability_id,
                node.created_at,
                node.evidence_sha256,
                node.jev_verdict_id,
                node.verified_at,
                node.verification_state.map(|s| s.as_str()),
            ],
        )?;
        self.emit(GraphEvent::NodeInserted { node: node.clone() });
        Ok(())
    }

    pub fn get_node(&self, node_id: &str) -> StoreResult<GraphNode> {
        self.conn
            .query_row(
                "SELECT id, run_id, node_type, title, summary, evidence_path, verdict_status, confidence, metadata_json, revision, is_stale, stale_reason, parent_node_ids_json, capability_id, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state
                 FROM graph_nodes WHERE id = ?1",
                params![node_id],
                row_to_node,
            )
            .optional()?
            .ok_or_else(|| StoreError::NodeNotFound(node_id.to_string()))
    }

    /// Updates mutable canvas fields (`title`, `summary`, `metadata_json`, `parent_node_ids`)
    /// on an existing `GraphNode` without touching verdict or revision state.
    pub fn update_node_content(
        &self,
        node_id: &str,
        title: Option<&str>,
        summary: Option<&str>,
        metadata_json: Option<&str>,
        parent_node_ids: Option<&[String]>,
    ) -> StoreResult<GraphNode> {
        let mut updated = self.get_node(node_id)?;
        if let Some(t) = title {
            updated.title = t.to_string();
        }
        if let Some(s) = summary {
            updated.summary = s.to_string();
        }
        if let Some(m) = metadata_json {
            updated.metadata_json = Some(m.to_string());
        }
        if let Some(parents) = parent_node_ids {
            updated.parent_node_ids = parents.to_vec();
        }
        validate_node_invariants(&updated)?;
        let parent_json = serde_json::to_string(&updated.parent_node_ids)?;
        self.conn.execute(
            "UPDATE graph_nodes
             SET title = ?1, summary = ?2, metadata_json = ?3, parent_node_ids_json = ?4
             WHERE id = ?5",
            params![
                updated.title,
                updated.summary,
                updated.metadata_json,
                parent_json,
                node_id
            ],
        )?;
        self.emit(GraphEvent::NodeInserted {
            node: updated.clone(),
        });
        Ok(updated)
    }

    /// Updates a node's verdict after validating the verdict and enforcing `evidence_path` for `Confirmed`.
    pub fn update_node_verdict(&self, node_id: &str, verdict: &Verdict) -> StoreResult<()> {
        verdict.validate()?;
        let status = verdict.status();
        let confidence = verdict.confidence();

        let existing = self.get_node(node_id)?;
        let merged_evidence = match verdict.evidence_path() {
            Some(path) => Some(path.to_string()),
            None => existing.evidence_path,
        };

        if status == VerdictStatus::Confirmed
            && merged_evidence
                .as_deref()
                .is_none_or(|p| p.trim().is_empty())
        {
            return Err(StoreError::InvariantViolation(format!(
                "node '{node_id}' cannot be marked confirmed without evidence_path"
            )));
        }

        let changed = self.conn.execute(
            "UPDATE graph_nodes
             SET verdict_status = ?1, confidence = ?2, evidence_path = ?3
             WHERE id = ?4",
            params![
                status.as_str(),
                f64::from(confidence),
                merged_evidence,
                node_id,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NodeNotFound(node_id.to_string()));
        }
        self.emit(GraphEvent::VerdictUpdated {
            run_id: existing.run_id,
            node_id: node_id.to_string(),
            verdict: verdict.clone(),
        });
        Ok(())
    }

    /// Gatyusha revision-aware adjudication: revises `node_id` (incrementing `revision`, clearing its own `is_stale`)
    /// and runs a BFS traversal along `graph_edges` to mark all downstream dependent nodes `is_stale = true`.
    /// Returns the list of newly marked stale downstream node IDs.
    pub fn revise_node_and_propagate(
        &self,
        node_id: &str,
        verdict: &Verdict,
        reason: &str,
    ) -> StoreResult<Vec<String>> {
        verdict.validate()?;
        let status = verdict.status();
        let confidence = verdict.confidence();
        let existing = self.get_node(node_id)?;
        let merged_evidence = match verdict.evidence_path() {
            Some(path) => Some(path.to_string()),
            None => existing.evidence_path.clone(),
        };

        if status == VerdictStatus::Confirmed
            && merged_evidence
                .as_deref()
                .is_none_or(|p| p.trim().is_empty())
        {
            return Err(StoreError::InvariantViolation(format!(
                "node '{node_id}' cannot be marked confirmed without evidence_path"
            )));
        }

        let new_revision = existing.revision.saturating_add(1);
        self.conn.execute(
            "UPDATE graph_nodes
             SET verdict_status = ?1, confidence = ?2, evidence_path = ?3,
                 revision = ?4, is_stale = 0, stale_reason = NULL
             WHERE id = ?5",
            params![
                status.as_str(),
                f64::from(confidence),
                merged_evidence,
                i64::from(new_revision),
                node_id,
            ],
        )?;

        self.emit(GraphEvent::VerdictUpdated {
            run_id: existing.run_id.clone(),
            node_id: node_id.to_string(),
            verdict: verdict.clone(),
        });

        let downstream_ids = self.collect_downstream_bfs(&existing.run_id, node_id)?;
        let stale_reason = if reason.trim().is_empty() {
            format!("上游节点 {node_id} 已修订 (rev {new_revision})")
        } else {
            format!("上游节点 {node_id} 已修订: {}", reason.trim())
        };

        for ds_id in &downstream_ids {
            self.conn.execute(
                "UPDATE graph_nodes
                 SET is_stale = 1, stale_reason = ?1, revision = revision + 1
                 WHERE id = ?2",
                params![stale_reason, ds_id],
            )?;
        }

        self.emit(GraphEvent::NodeRevisedStale {
            run_id: existing.run_id,
            root_node_id: node_id.to_string(),
            new_revision,
            stale_node_ids: downstream_ids.clone(),
            reason: stale_reason,
        });

        Ok(downstream_ids)
    }

    /// Marks `node_id` and all BFS downstream dependent nodes as `is_stale = true`.
    pub fn mark_node_stale(&self, node_id: &str, reason: &str) -> StoreResult<Vec<String>> {
        let existing = self.get_node(node_id)?;
        let new_revision = existing.revision.saturating_add(1);
        let root_reason = if reason.trim().is_empty() {
            "手动标记失效重查".to_string()
        } else {
            reason.trim().to_string()
        };

        self.conn.execute(
            "UPDATE graph_nodes
             SET is_stale = 1, stale_reason = ?1, revision = ?2
             WHERE id = ?3",
            params![root_reason, i64::from(new_revision), node_id],
        )?;

        let downstream_ids = self.collect_downstream_bfs(&existing.run_id, node_id)?;
        let ds_reason = format!("上游节点 {node_id} 已标为失效: {root_reason}");
        for ds_id in &downstream_ids {
            self.conn.execute(
                "UPDATE graph_nodes
                 SET is_stale = 1, stale_reason = ?1, revision = revision + 1
                 WHERE id = ?2",
                params![ds_reason, ds_id],
            )?;
        }

        let mut all_stale = Vec::with_capacity(1 + downstream_ids.len());
        all_stale.push(node_id.to_string());
        all_stale.extend(downstream_ids);

        self.emit(GraphEvent::NodeRevisedStale {
            run_id: existing.run_id,
            root_node_id: node_id.to_string(),
            new_revision,
            stale_node_ids: all_stale.clone(),
            reason: root_reason,
        });

        Ok(all_stale)
    }

    /// Marks specific downstream node IDs as stale (used by Peer LAN sync mirror).
    pub fn mark_nodes_stale_by_ids(
        &self,
        run_id: &str,
        node_ids: &[String],
        reason: &str,
    ) -> StoreResult<()> {
        for id in node_ids {
            self.conn.execute(
                "UPDATE graph_nodes
                 SET is_stale = 1, stale_reason = ?1, revision = revision + 1
                 WHERE id = ?2 AND run_id = ?3",
                params![reason, id, run_id],
            )?;
        }
        Ok(())
    }

    fn collect_downstream_bfs(&self, run_id: &str, root_node_id: &str) -> StoreResult<Vec<String>> {
        let edges = self.list_edges(run_id)?;
        let mut adj: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
        for edge in &edges {
            adj.entry(edge.from_node.as_str())
                .or_default()
                .push(edge.to_node.as_str());
        }

        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut downstream = Vec::new();
        visited.insert(root_node_id.to_string());
        queue.push_back(root_node_id.to_string());

        while let Some(curr) = queue.pop_front() {
            if let Some(neighbors) = adj.get(curr.as_str()) {
                for &next in neighbors {
                    if visited.insert(next.to_string()) {
                        downstream.push(next.to_string());
                        queue.push_back(next.to_string());
                    }
                }
            }
        }
        Ok(downstream)
    }

    pub fn list_nodes(&self, run_id: &str) -> StoreResult<Vec<GraphNode>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, node_type, title, summary, evidence_path, verdict_status, confidence, metadata_json, revision, is_stale, stale_reason, parent_node_ids_json, capability_id, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state
             FROM graph_nodes
             WHERE run_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], row_to_node)?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    pub fn list_confirmed_nodes(&self, run_id: &str) -> StoreResult<Vec<GraphNode>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, node_type, title, summary, evidence_path, verdict_status, confidence, metadata_json, revision, is_stale, stale_reason, parent_node_ids_json, capability_id, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state
             FROM graph_nodes
             WHERE run_id = ?1 AND verdict_status = 'confirmed' AND is_stale = 0
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], row_to_node)?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    pub fn list_stale_nodes(&self, run_id: &str) -> StoreResult<Vec<GraphNode>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, node_type, title, summary, evidence_path, verdict_status, confidence, metadata_json, revision, is_stale, stale_reason, parent_node_ids_json, capability_id, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state
             FROM graph_nodes
             WHERE run_id = ?1 AND is_stale = 1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], row_to_node)?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    /// Upserts an unlocked capability into `session_capabilities` (deduped by session_id + kind + label)
    /// enforcing H-05 hash-bound JEV verification invariants:
    /// - Re-reporting the same label with a changed `evidence_sha256` automatically archives the previous
    ///   JEV verdict into `jev_verdict_history` and downgrades the current record to `NeedsReverify`
    ///   (NEVER inheriting `verified_by_jev = true` from an older version!).
    /// - `verified_by_jev` is strictly true ONLY when `verification_state == JevVerified` with a non-empty
    ///   `jev_verdict_id` and `evidence_sha256`.
    pub fn upsert_session_capability(
        &self,
        cap: &SessionCapabilityRecord,
    ) -> StoreResult<SessionCapabilityRecord> {
        let existing: Option<(
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        )> = self
            .conn
            .query_row(
                "SELECT id, evidence_path, evidence_sha256, jev_verdict_id, verified_at, verification_state
                 FROM session_capabilities
                 WHERE session_id = ?1 AND kind = ?2 AND lower(label) = lower(?3)
                 LIMIT 1",
                params![cap.session_id, cap.kind.as_str(), cap.label],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;

        let incoming_valid_jev = cap.verification_state == VerificationState::JevVerified
            && cap
                .jev_verdict_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            && cap
                .evidence_sha256
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

        if let Some((eid, prev_path, prev_sha, prev_vid, prev_vat, prev_state_raw)) = existing {
            let prev_state = VerificationState::parse(&prev_state_raw).unwrap_or(VerificationState::Reported);
            let next_path = if cap.evidence_path.trim().is_empty() {
                prev_path.clone()
            } else {
                cap.evidence_path.clone()
            };
            let sha_changed = match (&prev_sha, &cap.evidence_sha256) {
                (Some(old), Some(new)) => !old.eq_ignore_ascii_case(new),
                (Some(_), None) => !cap.evidence_path.trim().is_empty() && cap.evidence_path != prev_path,
                (None, Some(_)) => prev_vid.is_some(),
                (None, None) => !cap.evidence_path.trim().is_empty() && cap.evidence_path != prev_path && prev_vid.is_some(),
            };

            let (final_state, final_vid, final_vat, final_sha) = if incoming_valid_jev {
                // Archive prior verdict if one existed for a different hash/verdict id.
                if let Some(old_vid) = prev_vid.as_deref().filter(|s| !s.trim().is_empty()) {
                    if cap.jev_verdict_id.as_deref() != Some(old_vid) {
                        let _ = self.archive_jev_verdict(
                            "capability",
                            &eid,
                            &cap.session_id,
                            &cap.label,
                            &prev_path,
                            prev_sha.as_deref().unwrap_or(""),
                            old_vid,
                            "superseded",
                            prev_vat.as_deref().unwrap_or(""),
                            "superseded_by_new_verdict",
                        );
                    }
                }
                (
                    VerificationState::JevVerified,
                    cap.jev_verdict_id.clone(),
                    cap.verified_at.clone().or_else(|| Some(Utc::now().to_rfc3339())),
                    cap.evidence_sha256.clone(),
                )
            } else if sha_changed && (prev_state == VerificationState::JevVerified || prev_vid.is_some()) {
                // H-05: evidence hash changed after a previous verdict -> archive old verdict & downgrade!
                if let Some(old_vid) = prev_vid.as_deref().filter(|s| !s.trim().is_empty()) {
                    let _ = self.archive_jev_verdict(
                        "capability",
                        &eid,
                        &cap.session_id,
                        &cap.label,
                        &prev_path,
                        prev_sha.as_deref().unwrap_or(""),
                        old_vid,
                        "archived",
                        prev_vat.as_deref().unwrap_or(""),
                        "evidence_sha256_changed",
                    );
                }
                (
                    VerificationState::NeedsReverify,
                    None,
                    None,
                    cap.evidence_sha256.clone(),
                )
            } else if prev_state == VerificationState::JevVerified && !sha_changed {
                // Same evidence hash — retain existing verified state.
                (prev_state, prev_vid, prev_vat, prev_sha.or_else(|| cap.evidence_sha256.clone()))
            } else {
                let st = if cap.verification_state == VerificationState::JevVerified {
                    // Reject unbacked JevVerified attempt (missing verdict_id/sha256)
                    if cap.evidence_sha256.is_some() {
                        VerificationState::ArtifactReadable
                    } else {
                        VerificationState::Reported
                    }
                } else {
                    cap.verification_state
                };
                (st, None, None, cap.evidence_sha256.clone().or(prev_sha))
            };

            let final_verified_bool = final_state.is_jev_verified();
            self.conn.execute(
                "UPDATE session_capabilities
                 SET detail_json = ?1,
                     evidence_path = ?2,
                     verified_by_jev = ?3,
                     evidence_sha256 = ?4,
                     jev_verdict_id = ?5,
                     verified_at = ?6,
                     verification_state = ?7
                 WHERE id = ?8",
                params![
                    cap.detail_json,
                    next_path,
                    if final_verified_bool { 1i64 } else { 0i64 },
                    final_sha,
                    final_vid,
                    final_vat,
                    final_state.as_str(),
                    eid
                ],
            )?;
            let mut updated = cap.clone();
            updated.id = eid;
            updated.evidence_path = next_path;
            updated.verified_by_jev = final_verified_bool;
            updated.evidence_sha256 = final_sha;
            updated.jev_verdict_id = final_vid;
            updated.verified_at = final_vat;
            updated.verification_state = final_state;
            return Ok(updated);
        }

        let (init_state, init_vid, init_vat) = if incoming_valid_jev {
            (
                VerificationState::JevVerified,
                cap.jev_verdict_id.clone(),
                cap.verified_at.clone().or_else(|| Some(Utc::now().to_rfc3339())),
            )
        } else if cap.verification_state == VerificationState::JevVerified {
            // H-05 hard guard: refuse to store JevVerified without verdict_id + sha256
            let downgraded = if cap.evidence_sha256.is_some() {
                VerificationState::ArtifactReadable
            } else {
                VerificationState::Reported
            };
            (downgraded, None, None)
        } else {
            (cap.verification_state, None, None)
        };
        let init_verified_bool = init_state.is_jev_verified();

        self.conn.execute(
            "INSERT INTO session_capabilities
             (id, session_id, kind, label, detail_json, source_step_id, evidence_path, verified_by_jev, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                cap.id,
                cap.session_id,
                cap.kind.as_str(),
                cap.label,
                cap.detail_json,
                cap.source_step_id,
                cap.evidence_path,
                if init_verified_bool { 1i64 } else { 0i64 },
                cap.created_at,
                cap.evidence_sha256,
                init_vid,
                init_vat,
                init_state.as_str(),
            ],
        )?;
        let mut stored = cap.clone();
        stored.verified_by_jev = init_verified_bool;
        stored.jev_verdict_id = init_vid;
        stored.verified_at = init_vat;
        stored.verification_state = init_state;
        Ok(stored)
    }

    #[allow(clippy::too_many_arguments)]
    fn archive_jev_verdict(
        &self,
        entity_type: &str,
        entity_id: &str,
        session_id: &str,
        label: &str,
        evidence_path: &str,
        evidence_sha256: &str,
        jev_verdict_id: &str,
        judge_source: &str,
        verified_at: &str,
        archive_reason: &str,
    ) -> StoreResult<()> {
        let hist_id = format!("jevh_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO jev_verdict_history
             (id, entity_type, entity_id, session_id, label, evidence_path, evidence_sha256, jev_verdict_id, judge_source, verdict_summary, verified_at, archived_at, archive_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '', ?10, ?11, ?12)",
            params![
                hist_id,
                entity_type,
                entity_id,
                session_id,
                label,
                evidence_path,
                evidence_sha256,
                jev_verdict_id,
                judge_source,
                verified_at,
                now,
                archive_reason
            ],
        )?;
        Ok(())
    }

    /// Binds an independent JEV verdict to a capability after verifying live evidence SHA-256 matches (`H-05`).
    pub fn bind_capability_jev_verdict(
        &self,
        cap_id: &str,
        binding: &JevVerdictBinding,
    ) -> StoreResult<VerificationState> {
        let (state, live_sha) = evaluate_verification_state(&binding.evidence_path, Some(binding));
        let verified_bool = state.is_jev_verified();
        let (vid, vat) = if verified_bool {
            (Some(binding.jev_verdict_id.clone()), Some(binding.verified_at.clone()))
        } else {
            (None, None)
        };
        let changed = self.conn.execute(
            "UPDATE session_capabilities
             SET evidence_path = ?1,
                 evidence_sha256 = ?2,
                 jev_verdict_id = ?3,
                 verified_at = ?4,
                 verification_state = ?5,
                 verified_by_jev = ?6
             WHERE id = ?7",
            params![
                binding.evidence_path,
                live_sha,
                vid,
                vat,
                state.as_str(),
                if verified_bool { 1i64 } else { 0i64 },
                cap_id,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NodeNotFound(format!("capability '{cap_id}' not found")));
        }
        Ok(state)
    }

    /// Re-checks a capability's live evidence file hash on disk against its stored JEV verdict hash (`H-05`).
    /// If the file was tampered with or deleted after adjudication, downgrades to `NeedsReverify` and archives.
    pub fn reverify_capability_hash(&self, cap_id: &str) -> StoreResult<VerificationState> {
        let row: Option<(String, String, String, Option<String>, Option<String>, Option<String>, String)> = self
            .conn
            .query_row(
                "SELECT session_id, label, evidence_path, evidence_sha256, jev_verdict_id, verified_at, verification_state
                 FROM session_capabilities WHERE id = ?1",
                params![cap_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let Some((session_id, label, ev_path, stored_sha, stored_vid, stored_vat, _state_raw)) = row else {
            return Err(StoreError::NodeNotFound(format!("capability '{cap_id}' not found")));
        };
        let binding = match (&stored_vid, &stored_sha) {
            (Some(vid), Some(sha)) if !vid.trim().is_empty() && !sha.trim().is_empty() => {
                Some(JevVerdictBinding {
                    jev_verdict_id: vid.clone(),
                    evidence_path: ev_path.clone(),
                    evidence_sha256: sha.clone(),
                    verified_at: stored_vat.clone().unwrap_or_default(),
                    judge_source: "stored".to_string(),
                    summary: String::new(),
                })
            }
            _ => None,
        };
        let (next_state, live_sha) = evaluate_verification_state(&ev_path, binding.as_ref());
        if next_state == VerificationState::NeedsReverify {
            if let Some(ref vid) = stored_vid {
                let _ = self.archive_jev_verdict(
                    "capability",
                    cap_id,
                    &session_id,
                    &label,
                    &ev_path,
                    stored_sha.as_deref().unwrap_or(""),
                    vid,
                    "reverify_check",
                    stored_vat.as_deref().unwrap_or(""),
                    "evidence_file_tampered_or_missing",
                );
            }
            self.conn.execute(
                "UPDATE session_capabilities
                 SET evidence_sha256 = ?1, jev_verdict_id = NULL, verified_at = NULL, verification_state = 'needs_reverify', verified_by_jev = 0
                 WHERE id = ?2",
                params![live_sha, cap_id],
            )?;
        }
        Ok(next_state)
    }

    pub fn list_jev_verdict_history(
        &self,
        entity_id: &str,
    ) -> StoreResult<Vec<ArchivedJevVerdictRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, entity_type, entity_id, session_id, label, evidence_path, evidence_sha256, jev_verdict_id, judge_source, verdict_summary, verified_at, archived_at, archive_reason
             FROM jev_verdict_history
             WHERE entity_id = ?1
             ORDER BY archived_at DESC",
        )?;
        let rows = stmt.query_map(params![entity_id], |r| {
            Ok(ArchivedJevVerdictRecord {
                id: r.get(0)?,
                entity_type: r.get(1)?,
                entity_id: r.get(2)?,
                session_id: r.get(3)?,
                label: r.get(4)?,
                evidence_path: r.get(5)?,
                evidence_sha256: r.get(6)?,
                jev_verdict_id: r.get(7)?,
                judge_source: r.get(8)?,
                verdict_summary: r.get(9)?,
                verified_at: r.get(10)?,
                archived_at: r.get(11)?,
                archive_reason: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Lists all unlocked capabilities for a run/session in chronological order.
    pub fn list_session_capabilities(&self, session_id: &str) -> StoreResult<Vec<SessionCapabilityRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, kind, label, detail_json, source_step_id, evidence_path, verified_by_jev, created_at, evidence_sha256, jev_verdict_id, verified_at, verification_state
             FROM session_capabilities
             WHERE session_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let kind_raw: String = row.get(2)?;
            let verified_int: i64 = row.get(7).unwrap_or(0);
            let state_raw: String = row.get(12).unwrap_or_else(|_| "reported".to_string());
            let verification_state = VerificationState::parse(&state_raw).unwrap_or(
                if verified_int != 0 {
                    VerificationState::JevVerified
                } else {
                    VerificationState::Reported
                },
            );
            Ok(SessionCapabilityRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                kind: CapabilityKind::parse(&kind_raw).unwrap_or(CapabilityKind::Endpoint),
                label: row.get(3)?,
                detail_json: row.get(4)?,
                source_step_id: row.get(5)?,
                evidence_path: row.get(6)?,
                verified_by_jev: verification_state.is_jev_verified(),
                evidence_sha256: row.get(9).unwrap_or(None),
                jev_verdict_id: row.get(10).unwrap_or(None),
                verified_at: row.get(11).unwrap_or(None),
                verification_state,
                created_at: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Upserts a truthful terminal `LaneOutcome` + process lifecycle record (`H-04` + `H-06`).
    pub fn upsert_lane_outcome(&self, rec: &PersistedLaneOutcomeRecord) -> StoreResult<()> {
        let arts_json = serde_json::to_string(&rec.outcome.artifact_paths)?;
        self.conn.execute(
            "INSERT INTO lane_outcomes
             (lane_id, run_id, agent_id, parent_agent_id, fork_turns, lifecycle_state, execution_status, exit_code, termination_reason, partial_output, artifact_paths_json, host_kind, permission_ceiling, ended_at, last_confirmed_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(lane_id) DO UPDATE SET
                lifecycle_state = excluded.lifecycle_state,
                execution_status = excluded.execution_status,
                exit_code = excluded.exit_code,
                termination_reason = excluded.termination_reason,
                partial_output = COALESCE(excluded.partial_output, lane_outcomes.partial_output),
                artifact_paths_json = excluded.artifact_paths_json,
                ended_at = excluded.ended_at,
                last_confirmed_at = excluded.last_confirmed_at,
                updated_at = excluded.updated_at",
            params![
                rec.lane_id,
                rec.run_id,
                rec.agent_id,
                rec.parent_agent_id,
                rec.fork_turns.as_str(),
                rec.lifecycle_state.as_str(),
                rec.outcome.status.as_str(),
                rec.outcome.exit_code,
                rec.outcome.termination_reason,
                rec.outcome.partial_output,
                arts_json,
                rec.host_kind,
                rec.permission_ceiling.as_str(),
                rec.ended_at,
                rec.last_confirmed_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_lane_outcomes(&self, run_id: &str) -> StoreResult<Vec<PersistedLaneOutcomeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT lane_id, run_id, agent_id, parent_agent_id, fork_turns, lifecycle_state, execution_status, exit_code, termination_reason, partial_output, artifact_paths_json, host_kind, permission_ceiling, ended_at, last_confirmed_at, updated_at
             FROM lane_outcomes WHERE run_id = ?1 ORDER BY updated_at ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |r| {
            let ft_raw: String = r.get(4)?;
            let lc_raw: String = r.get(5)?;
            let st_raw: String = r.get(6)?;
            let arts_raw: String = r.get(10).unwrap_or_else(|_| "[]".to_string());
            let ceil_raw: String = r.get(12).unwrap_or_else(|_| "request_review".to_string());
            Ok(PersistedLaneOutcomeRecord {
                lane_id: r.get(0)?,
                run_id: r.get(1)?,
                agent_id: r.get(2)?,
                parent_agent_id: r.get(3)?,
                fork_turns: ForkTurnsPolicy::parse(&ft_raw).unwrap_or(ForkTurnsPolicy::All),
                lifecycle_state: ProcessLifecycleState::parse(&lc_raw)
                    .unwrap_or(ProcessLifecycleState::Unknown),
                outcome: LaneOutcome {
                    status: ExecutionStatus::parse(&st_raw).unwrap_or(ExecutionStatus::Unknown),
                    exit_code: r.get(7)?,
                    termination_reason: r.get(8)?,
                    partial_output: r.get(9)?,
                    artifact_paths: serde_json::from_str(&arts_raw).unwrap_or_default(),
                },
                host_kind: r.get(11)?,
                permission_ceiling: PermissionCeiling::parse(&ceil_raw)
                    .unwrap_or(PermissionCeiling::RequestReview),
                ended_at: r.get(13)?,
                last_confirmed_at: r.get(14)?,
                updated_at: r.get(15)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persists an H-02 4D External Agent Capability Matrix bound to `cli_version` and `session_profile`.
    pub fn upsert_external_agent_capability(
        &self,
        agent_id: &str,
        matrix: &ExternalAgentCapabilityMatrix,
    ) -> StoreResult<()> {
        let now = Utc::now().timestamp();
        self.conn.execute(
            "INSERT INTO external_agent_capabilities
             (agent_id, installed, cli_version, routed, authenticated, verified, session_profile, supports_session_resume, supports_approval_passthrough, supports_tool_calls, verified_for_version, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(agent_id) DO UPDATE SET
                installed = excluded.installed,
                cli_version = excluded.cli_version,
                routed = excluded.routed,
                authenticated = excluded.authenticated,
                verified = excluded.verified,
                session_profile = excluded.session_profile,
                supports_session_resume = excluded.supports_session_resume,
                supports_approval_passthrough = excluded.supports_approval_passthrough,
                supports_tool_calls = excluded.supports_tool_calls,
                verified_for_version = excluded.verified_for_version,
                updated_at = excluded.updated_at",
            params![
                agent_id,
                if matrix.installed { 1i64 } else { 0i64 },
                matrix.cli_version,
                if matrix.routed { 1i64 } else { 0i64 },
                matrix.authenticated.as_str(),
                matrix.verified.as_str(),
                matrix.session_profile,
                if matrix.supports_session_resume { 1i64 } else { 0i64 },
                if matrix.supports_approval_passthrough { 1i64 } else { 0i64 },
                if matrix.supports_tool_calls { 1i64 } else { 0i64 },
                matrix.verified_for_version,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn get_external_agent_capability(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<ExternalAgentCapabilityMatrix>> {
        let row = self
            .conn
            .query_row(
                "SELECT installed, cli_version, routed, authenticated, verified, session_profile, supports_session_resume, supports_approval_passthrough, supports_tool_calls, verified_for_version
                 FROM external_agent_capabilities WHERE agent_id = ?1",
                params![agent_id],
                |r| {
                    let parse_probe = |s: String| match s.as_str() {
                        "verified" => CapabilityProbeState::Verified,
                        "auth_required" => CapabilityProbeState::AuthRequired,
                        "unsupported" => CapabilityProbeState::Unsupported,
                        _ => CapabilityProbeState::Unknown,
                    };
                    let auth_s: String = r.get(3)?;
                    let ver_s: String = r.get(4)?;
                    Ok(ExternalAgentCapabilityMatrix {
                        installed: r.get::<_, i64>(0)? != 0,
                        cli_version: r.get(1)?,
                        routed: r.get::<_, i64>(2)? != 0,
                        authenticated: parse_probe(auth_s),
                        verified: parse_probe(ver_s),
                        session_profile: r.get(5)?,
                        supports_session_resume: r.get::<_, i64>(6)? != 0,
                        supports_approval_passthrough: r.get::<_, i64>(7)? != 0,
                        supports_tool_calls: r.get::<_, i64>(8)? != 0,
                        verified_for_version: r.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Returns the next monotonically increasing global step sequence number for a run.
    pub fn next_execution_step_seq(&self, run_id: &str) -> StoreResult<i64> {
        let max_seq: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(global_seq), 0) FROM execution_steps WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(max_seq + 1)
    }

    /// Inserts or updates a structured execution step in `execution_steps`.
    pub fn upsert_execution_step(&self, step: &ExecutionStepRecord) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO execution_steps
             (id, run_id, global_seq, phase, step_kind, title, detail, status, evidence_path, node_id, elapsed_ms, created_at, exit_code, termination_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                phase = excluded.phase,
                step_kind = excluded.step_kind,
                title = excluded.title,
                detail = excluded.detail,
                status = excluded.status,
                evidence_path = COALESCE(excluded.evidence_path, execution_steps.evidence_path),
                node_id = COALESCE(excluded.node_id, execution_steps.node_id),
                elapsed_ms = COALESCE(excluded.elapsed_ms, execution_steps.elapsed_ms),
                exit_code = excluded.exit_code,
                termination_reason = COALESCE(excluded.termination_reason, execution_steps.termination_reason)",
            params![
                step.id,
                step.run_id,
                step.global_seq,
                step.phase,
                step.step_kind.as_str(),
                step.title,
                step.detail,
                step.status,
                step.evidence_path,
                step.node_id,
                step.elapsed_ms.map(|v| v as i64),
                step.created_at,
                step.exit_code,
                step.termination_reason,
            ],
        )?;
        Ok(())
    }

    /// Lists structured execution steps ordered strictly by `global_seq ASC`.
    pub fn list_execution_steps(&self, run_id: &str) -> StoreResult<Vec<ExecutionStepRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, global_seq, phase, step_kind, title, detail, status, evidence_path, node_id, elapsed_ms, created_at, exit_code, termination_reason
             FROM execution_steps
             WHERE run_id = ?1
             ORDER BY global_seq ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let sk_raw: String = row.get(4)?;
            let elapsed_opt: Option<i64> = row.get(10)?;
            Ok(ExecutionStepRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                global_seq: row.get(2)?,
                phase: row.get(3)?,
                step_kind: StepKind::parse(&sk_raw).unwrap_or(StepKind::Action),
                title: row.get(5)?,
                detail: row.get(6)?,
                status: row.get(7)?,
                evidence_path: row.get(8)?,
                node_id: row.get(9)?,
                elapsed_ms: elapsed_opt.map(|v| v.max(0) as u64),
                exit_code: row.get(12).unwrap_or(None),
                termination_reason: row.get(13).unwrap_or(None),
                created_at: row.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Builds a structured `CapabilityCheckpoint` for Master-Worker / Swarm handoff & 85% compaction.
    pub fn build_checkpoint(&self, run_id: &str) -> StoreResult<CapabilityCheckpoint> {
        let _ = self.get_run(run_id)?;
        let nodes = self.list_nodes(run_id)?;
        let mut capabilities: Vec<GraphNode> = nodes
            .iter()
            .filter(|n| n.node_type == NodeType::Capability && !n.is_stale)
            .cloned()
            .collect();
        if let Ok(sess_caps) = self.list_session_capabilities(run_id) {
            for sc in sess_caps {
                let already = capabilities.iter().any(|c| {
                    c.capability_id.as_deref() == Some(sc.id.as_str())
                        || c.title.eq_ignore_ascii_case(&sc.label)
                });
                if !already {
                    let mut synthetic = GraphNode::new(
                        run_id,
                        NodeType::Capability,
                        format!("[{}] {}", sc.kind.as_str(), sc.label),
                        sc.detail_json.clone(),
                    )
                    .with_id(sc.id.clone())
                    .with_capability_id(sc.id.clone());
                    if !sc.evidence_path.trim().is_empty() {
                        synthetic = synthetic.with_evidence_path(sc.evidence_path);
                    }
                    capabilities.push(synthetic);
                }
            }
        }
        let active_hypotheses = nodes
            .iter()
            .filter(|n| {
                n.node_type == NodeType::Hypothesis
                    && !n.is_stale
                    && n.verdict_status.is_none()
            })
            .cloned()
            .collect();
        let confirmed_evidence_ids = nodes
            .iter()
            .filter(|n| n.is_confirmed())
            .map(|n| n.id.clone())
            .collect();
        let stale_node_ids = nodes
            .iter()
            .filter(|n| n.is_stale)
            .map(|n| n.id.clone())
            .collect();

        Ok(CapabilityCheckpoint {
            run_id: run_id.to_string(),
            created_at: Utc::now().to_rfc3339(),
            capabilities,
            active_hypotheses,
            confirmed_evidence_ids,
            stale_node_ids,
        })
    }

    /// Lists persisted lossless compaction anchors for a run in chronological order.
    pub fn list_compaction_anchors(&self, run_id: &str) -> StoreResult<Vec<CompactionAnchor>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, before_tokens, after_tokens, folded_node_ids_json,
                    preserved_confirmed_ids_json, preserved_capability_ids_json,
                    retained_recent_ids_json, anchor_markdown, created_at
             FROM compaction_anchors
             WHERE run_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let folded_raw: String = row.get(4)?;
            let confirmed_raw: String = row.get(5)?;
            let cap_raw: String = row.get(6)?;
            let recent_raw: String = row.get(7)?;
            Ok(CompactionAnchor {
                id: row.get(0)?,
                run_id: row.get(1)?,
                before_tokens: row.get::<_, i64>(2)?.max(0) as usize,
                after_tokens: row.get::<_, i64>(3)?.max(0) as usize,
                folded_node_ids: serde_json::from_str(&folded_raw).unwrap_or_default(),
                preserved_confirmed_ids: serde_json::from_str(&confirmed_raw).unwrap_or_default(),
                preserved_capability_ids: serde_json::from_str(&cap_raw).unwrap_or_default(),
                retained_recent_ids: serde_json::from_str(&recent_raw).unwrap_or_default(),
                anchor_markdown: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Estimates active context token usage, cumulative consumption, and model/JEV/MCP breakdown for a run.
    pub fn estimate_run_context_usage(
        &self,
        run_id: &str,
        max_ctx: usize,
    ) -> StoreResult<RunContextUsage> {
        let _ = self.get_run(run_id)?;
        let effective_max = max_ctx.max(4_096);
        let nodes = self.list_nodes(run_id)?;
        let chat_msgs = self.list_chat_messages(run_id)?;
        let session_msgs = self.list_session_messages(run_id, true)?;
        let anchors = self.list_compaction_anchors(run_id)?;
        let core_block = self.get_core_state_block(run_id)?;
        let core_state_tokens = core_block
            .as_ref()
            .map(|b| approx_text_tokens(&b.render_prompt_markdown()))
            .unwrap_or(0);

        let has_activity =
            !nodes.is_empty() || !chat_msgs.is_empty() || !session_msgs.is_empty() || core_state_tokens > 0;
        let mut main_model_tokens = if has_activity { 480 } else { 0 } + core_state_tokens;
        let mut jev_tokens = 0usize;
        let mut mcp_tokens = 0usize;

        let latest = anchors.last();
        let folded: HashSet<&str> = latest
            .map(|a| a.folded_node_ids.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let preserved: HashSet<&str> = latest
            .map(|a| {
                a.preserved_confirmed_ids
                    .iter()
                    .chain(a.preserved_capability_ids.iter())
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        let recent: HashSet<&str> = latest
            .map(|a| a.retained_recent_ids.iter().map(String::as_str).collect())
            .unwrap_or_default();

        if let Some(a) = latest {
            main_model_tokens += approx_text_tokens(&a.anchor_markdown);
        }

        for n in &nodes {
            let nid = n.id.as_str();
            if latest.is_some() && folded.contains(nid) {
                continue;
            }
            let t = if latest.is_none() || recent.contains(nid) || !preserved.contains(nid) {
                approx_node_tokens(n)
            } else {
                24
            };
            match n.node_type {
                NodeType::Verdict => jev_tokens += t,
                NodeType::Action | NodeType::Evidence => mcp_tokens += t,
                _ => main_model_tokens += t,
            }
        }

        let (active_message_count, folded_message_count) = if !session_msgs.is_empty() {
            let mut active_cnt = 0usize;
            let mut folded_cnt = 0usize;
            for sm in &session_msgs {
                if sm.compacted {
                    folded_cnt += 1;
                    continue;
                }
                active_cnt += 1;
                if sm.role == "tool" {
                    // Only compact summaries of active tool turns enter the active window.
                    mcp_tokens += approx_text_tokens(&sm.content).min(256);
                } else {
                    main_model_tokens += approx_text_tokens(&sm.content)
                        + sm.tool_calls_json
                            .as_deref()
                            .map(|j| approx_text_tokens(j).min(128))
                            .unwrap_or(0)
                        + 12;
                }
            }
            (active_cnt, folded_cnt)
        } else {
            let mut active_cnt = 0usize;
            let mut folded_cnt = 0usize;
            for msg in &chat_msgs {
                if latest.is_some() && folded.contains(msg.id.as_str()) {
                    folded_cnt += 1;
                    continue;
                }
                active_cnt += 1;
                main_model_tokens += approx_text_tokens(&msg.content) + 12;
                if let Some(ref steps) = msg.steps_json {
                    // Bounded step summary tokens; raw spilled outputs never inflate active context.
                    mcp_tokens += approx_text_tokens(steps).min(128);
                }
            }
            (active_cnt, folded_cnt)
        };

        let mut cumulative_tokens = if has_activity { 480 } else { 0 } + core_state_tokens;
        for n in &nodes {
            cumulative_tokens += approx_node_tokens(n);
        }
        if !session_msgs.is_empty() {
            for sm in &session_msgs {
                cumulative_tokens += approx_text_tokens(&sm.content)
                    + sm.tool_calls_json.as_deref().map(approx_text_tokens).unwrap_or(0)
                    + 12;
            }
            for msg in &chat_msgs {
                cumulative_tokens += msg.thinking.as_deref().map(approx_text_tokens).unwrap_or(0);
            }
        } else {
            for msg in &chat_msgs {
                cumulative_tokens += approx_text_tokens(&msg.content)
                    + msg.thinking.as_deref().map(approx_text_tokens).unwrap_or(0)
                    + msg.steps_json.as_deref().map(approx_text_tokens).unwrap_or(0)
                    + 12;
            }
        }

        let spilled_artifact_bytes = estimate_spilled_bytes(&nodes, &chat_msgs);
        let used_tokens = main_model_tokens + jev_tokens + mcp_tokens;
        let usage_ratio = (used_tokens as f32 / effective_max as f32).clamp(0.0, 1.0);

        Ok(RunContextUsage {
            run_id: run_id.to_string(),
            used_tokens,
            max_ctx: effective_max,
            usage_ratio,
            main_model_tokens,
            jev_tokens,
            mcp_tokens,
            compaction_count: anchors.len(),
            last_compacted_at: anchors.last().map(|a| a.created_at.clone()),
            auto_compact_threshold: 0.85,
            cumulative_tokens,
            spilled_artifact_bytes,
            active_message_count,
            folded_message_count,
            core_state_tokens,
        })
    }

    /// Performs graph-anchored lossless context compaction:
    /// 1) Preserves latest `CapabilityCheckpoint` & L2 `CoreStateBlock`,
    /// 2) Preserves all non-stale `Confirmed` nodes (L1/L2 summary + `evidence_path`),
    /// 3) Retains the most recent `recent_turns.max(2)` nodes & active conversation turns verbatim,
    /// 4) Marks older `session_messages` compacted and writes a `CompactionAnchor` without deleting history.
    pub fn compact_run_context(
        &self,
        run_id: &str,
        max_ctx: usize,
        recent_turns: usize,
    ) -> StoreResult<CompactionAnchor> {
        let before_usage = self.estimate_run_context_usage(run_id, max_ctx)?;
        let checkpoint = self.build_checkpoint(run_id)?;
        let core_block = self.get_core_state_block(run_id)?;
        let nodes = self.list_nodes(run_id)?;
        let messages = self.list_chat_messages(run_id)?;
        let session_msgs = self.list_session_messages(run_id, false)?;
        let confirmed = self.list_confirmed_nodes(run_id)?;

        let keep_recent = recent_turns.max(2);
        let recent_start = nodes.len().saturating_sub(keep_recent);
        let mut retained_recent_ids: Vec<String> =
            nodes[recent_start..].iter().map(|n| n.id.clone()).collect();
        let retained_set: HashSet<&str> =
            nodes[recent_start..].iter().map(|n| n.id.as_str()).collect();

        let msg_recent_start = messages.len().saturating_sub(keep_recent * 2);
        let folded_msgs = &messages[..msg_recent_start];
        let retained_msgs = &messages[msg_recent_start..];
        for m in retained_msgs {
            retained_recent_ids.push(m.id.clone());
        }

        // Partition active L1 session_messages: compact tool results older than last 2 turns + older user/assistant turns.
        let mut session_ids_to_compact: Vec<String> = Vec::new();
        let mut session_folded_summaries: Vec<String> = Vec::new();
        if !session_msgs.is_empty() {
            let ua_indices: Vec<usize> = session_msgs
                .iter()
                .enumerate()
                .filter(|(_, m)| m.role == "user" || m.role == "assistant")
                .map(|(i, _)| i)
                .collect();
            let cutoff_idx = if ua_indices.len() > keep_recent * 2 {
                ua_indices[ua_indices.len() - keep_recent * 2]
            } else if session_msgs.len() > keep_recent * 2 {
                session_msgs.len() - keep_recent * 2
            } else {
                0
            };
            for (idx, sm) in session_msgs.iter().enumerate() {
                let is_old_tool = sm.role == "tool" && idx + 2 < session_msgs.len();
                if idx < cutoff_idx || is_old_tool {
                    session_ids_to_compact.push(sm.id.clone());
                    if sm.role != "tool" {
                        session_folded_summaries.push(format!(
                            "- **{}**: {}",
                            sm.role,
                            truncate_chars(&sm.content, 120)
                        ));
                    }
                }
            }
        }

        let preserved_confirmed_ids: Vec<String> =
            confirmed.iter().map(|n| n.id.clone()).collect();
        let preserved_capability_ids: Vec<String> =
            checkpoint.capabilities.iter().map(|n| n.id.clone()).collect();

        let preserved_set: HashSet<&str> = preserved_confirmed_ids
            .iter()
            .chain(preserved_capability_ids.iter())
            .map(String::as_str)
            .collect();

        let mut folded_node_ids: Vec<String> = nodes
            .iter()
            .filter(|n| {
                let id = n.id.as_str();
                !retained_set.contains(id) && !preserved_set.contains(id)
            })
            .map(|n| n.id.clone())
            .collect();
        for m in folded_msgs {
            folded_node_ids.push(m.id.clone());
        }

        let mut md = String::new();
        md.push_str("## Graph-Anchored Compaction Checkpoint\n");
        md.push_str(&format!(
            "- Folded verbose nodes: {} | Folded chat turns: {} | Compacted L1 messages: {}\n",
            folded_node_ids.len().saturating_sub(folded_msgs.len()),
            folded_msgs.len(),
            session_ids_to_compact.len(),
        ));
        md.push_str(&format!(
            "- Preserved confirmed findings: {} | Capabilities: {} | Recent items: {}\n",
            preserved_confirmed_ids.len(),
            preserved_capability_ids.len(),
            retained_recent_ids.len()
        ));

        if let Some(ref block) = core_block {
            md.push('\n');
            md.push_str(&block.render_prompt_markdown());
        }

        if !checkpoint.capabilities.is_empty() {
            md.push_str("\n### CapabilityCheckpoint\n");
            for cap in &checkpoint.capabilities {
                let ev = cap.evidence_path.as_deref().unwrap_or("-");
                md.push_str(&format!(
                    "- **{}** (`{}`): {} [evidence: `{}`]\n",
                    cap.title,
                    cap.id,
                    truncate_chars(&cap.summary, 140),
                    ev
                ));
            }
        }

        if !confirmed.is_empty() {
            md.push_str("\n### Preserved Confirmed Findings (Zero-Loss)\n");
            for c in &confirmed {
                let ev = c.evidence_path.as_deref().unwrap_or("-");
                md.push_str(&format!(
                    "- **{}** (`{}`): {} [evidence: `{}`]\n",
                    c.title,
                    c.id,
                    truncate_chars(&c.summary, 160),
                    ev
                ));
            }
        }

        if !folded_msgs.is_empty() || !session_folded_summaries.is_empty() {
            md.push_str("\n### Folded Conversation Turns\n");
            if !session_folded_summaries.is_empty() {
                for line in session_folded_summaries.iter().take(24) {
                    md.push_str(line);
                    md.push('\n');
                }
            } else {
                for m in folded_msgs {
                    md.push_str(&format!(
                        "- **{}**: {}\n",
                        m.role,
                        truncate_chars(&m.content, 120)
                    ));
                }
            }
        }

        if !checkpoint.stale_node_ids.is_empty() {
            md.push_str(&format!(
                "\n### Stale Nodes\n- {}\n",
                checkpoint.stale_node_ids.join(", ")
            ));
        }

        if !session_ids_to_compact.is_empty() {
            self.mark_session_messages_compacted(run_id, &session_ids_to_compact)?;
        }

        let mut anchor = CompactionAnchor::new(
            run_id,
            before_usage.used_tokens,
            0,
            folded_node_ids,
            preserved_confirmed_ids,
            preserved_capability_ids,
            retained_recent_ids,
            md,
        );

        let folded_json = serde_json::to_string(&anchor.folded_node_ids)?;
        let confirmed_json = serde_json::to_string(&anchor.preserved_confirmed_ids)?;
        let cap_json = serde_json::to_string(&anchor.preserved_capability_ids)?;
        let recent_json = serde_json::to_string(&anchor.retained_recent_ids)?;

        self.conn.execute(
            "INSERT INTO compaction_anchors (
                id, run_id, before_tokens, after_tokens,
                folded_node_ids_json, preserved_confirmed_ids_json,
                preserved_capability_ids_json, retained_recent_ids_json,
                anchor_markdown, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                anchor.id,
                anchor.run_id,
                anchor.before_tokens as i64,
                0i64,
                folded_json,
                confirmed_json,
                cap_json,
                recent_json,
                anchor.anchor_markdown,
                anchor.created_at,
            ],
        )?;

        let after_usage = self.estimate_run_context_usage(run_id, max_ctx)?;
        anchor.after_tokens = after_usage.used_tokens;
        self.conn.execute(
            "UPDATE compaction_anchors SET after_tokens = ?1 WHERE id = ?2",
            params![anchor.after_tokens as i64, anchor.id],
        )?;

        Ok(anchor)
    }

    /// Records a skill requested by an Agent that was not found in `SkillRegistry`.
    pub fn record_missing_skill(&self, skill_name: &str, run_id: &str) -> StoreResult<()> {
        let trimmed = skill_name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO missing_skills (name, first_run_id, last_run_id, hit_count, updated_at)
             VALUES (?1, ?2, ?2, 1, ?3)
             ON CONFLICT(name) DO UPDATE SET
                 last_run_id = excluded.last_run_id,
                 hit_count = missing_skills.hit_count + 1,
                 updated_at = excluded.updated_at",
            params![trimmed, run_id, now],
        )?;
        Ok(())
    }

    pub fn list_missing_skills(&self) -> StoreResult<Vec<MissingSkillRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, first_run_id, last_run_id, hit_count, updated_at
             FROM missing_skills
             ORDER BY hit_count DESC, updated_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MissingSkillRecord {
                name: row.get(0)?,
                first_run_id: row.get(1)?,
                last_run_id: row.get(2)?,
                hit_count: row.get::<_, i64>(3)?.max(0) as u64,
                updated_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_edge(&self, edge: &GraphEdge) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO graph_edges (id, run_id, from_node, to_node, relation, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                edge.id,
                edge.run_id,
                edge.from_node,
                edge.to_node,
                edge.relation.as_str(),
                edge.created_at,
            ],
        )?;
        self.emit(GraphEvent::EdgeInserted { edge: edge.clone() });
        Ok(())
    }

    pub fn list_edges(&self, run_id: &str) -> StoreResult<Vec<GraphEdge>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, from_node, to_node, relation, created_at
             FROM graph_edges
             WHERE run_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], row_to_edge)?;
        let mut edges = Vec::new();
        for row in rows {
            edges.push(row?);
        }
        Ok(edges)
    }

    /// Inserts a multi-turn chat message for a conversation run.
    pub fn insert_chat_message(&self, msg: &ChatMessageRecord) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO chat_messages (id, run_id, role, content, thinking, steps_json, model_used, elapsed_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                msg.id,
                msg.run_id,
                msg.role,
                msg.content,
                msg.thinking,
                msg.steps_json,
                msg.model_used,
                msg.elapsed_ms.map(|v| v as i64),
                msg.created_at,
            ],
        )?;
        Ok(())
    }

    /// Lists persisted multi-turn chat messages for a run in chronological order.
    pub fn list_chat_messages(&self, run_id: &str) -> StoreResult<Vec<ChatMessageRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, role, content, thinking, steps_json, model_used, elapsed_ms, created_at
             FROM chat_messages
             WHERE run_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let elapsed_raw: Option<i64> = row.get(7)?;
            Ok(ChatMessageRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                role: row.get(2)?,
                content: row.get(3)?,
                thinking: row.get(4)?,
                steps_json: row.get(5)?,
                model_used: row.get(6)?,
                elapsed_ms: elapsed_raw.and_then(|v| u64::try_from(v).ok()),
                created_at: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // ---- v0.5.1 Three-Tier Memory (L1 session_messages, L2 core_state_blocks, L3 agent_messages) ----

    /// Appends an L1 session message, assigning a monotonic `seq` per run if `msg.seq <= 0`.
    pub fn append_session_message(&self, msg: &SessionMessageRecord) -> StoreResult<()> {
        let seq = if msg.seq > 0 {
            msg.seq
        } else {
            let max_seq: Option<i64> = self
                .conn
                .query_row(
                    "SELECT MAX(seq) FROM session_messages WHERE run_id = ?1",
                    params![msg.run_id],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            max_seq.unwrap_or(0) + 1
        };
        self.conn.execute(
            "INSERT INTO session_messages (id, run_id, seq, role, content, tool_calls_json, compacted, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                msg.id,
                msg.run_id,
                seq,
                msg.role,
                msg.content,
                msg.tool_calls_json,
                if msg.compacted { 1i64 } else { 0i64 },
                msg.created_at,
            ],
        )?;
        Ok(())
    }

    /// Lists L1 session messages for a run ordered by `seq ASC`.
    pub fn list_session_messages(
        &self,
        run_id: &str,
        include_compacted: bool,
    ) -> StoreResult<Vec<SessionMessageRecord>> {
        let sql = if include_compacted {
            "SELECT id, run_id, seq, role, content, tool_calls_json, compacted, created_at
             FROM session_messages
             WHERE run_id = ?1
             ORDER BY seq ASC, rowid ASC"
        } else {
            "SELECT id, run_id, seq, role, content, tool_calls_json, compacted, created_at
             FROM session_messages
             WHERE run_id = ?1 AND compacted = 0
             ORDER BY seq ASC, rowid ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![run_id], |row| {
            let comp_int: i64 = row.get(6)?;
            Ok(SessionMessageRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                seq: row.get(2)?,
                role: row.get(3)?,
                content: row.get(4)?,
                tool_calls_json: row.get(5)?,
                compacted: comp_int != 0,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Marks specific L1 session messages as compacted (`compacted = 1`).
    pub fn mark_session_messages_compacted(
        &self,
        run_id: &str,
        ids: &[String],
    ) -> StoreResult<usize> {
        let mut updated = 0usize;
        for id in ids {
            updated += self.conn.execute(
                "UPDATE session_messages SET compacted = 1 WHERE run_id = ?1 AND id = ?2 AND compacted = 0",
                params![run_id, id],
            )?;
        }
        Ok(updated)
    }

    /// Retrieves the L2 self-editing Core State Block for `run_id`, if any.
    pub fn get_core_state_block(&self, run_id: &str) -> StoreResult<Option<CoreStateBlock>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT state_json FROM core_state_blocks WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|s| serde_json::from_str::<CoreStateBlock>(&s).ok()))
    }

    /// Upserts the L2 self-editing Core State Block in-place (`core_state_blocks`).
    pub fn upsert_core_state_block(&self, block: &CoreStateBlock) -> StoreResult<()> {
        let json = serde_json::to_string(block)?;
        self.conn.execute(
            "INSERT INTO core_state_blocks (run_id, state_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(run_id) DO UPDATE SET
                state_json = excluded.state_json,
                updated_at = excluded.updated_at",
            params![block.run_id, json, block.updated_at],
        )?;
        Ok(())
    }

    /// Posts a structured L3 Blackboard / AgentMailbox message (`Claim`, `Finding`, `RequestHelp`, `Blocked`, `Handoff`).
    pub fn post_agent_message(&self, msg: &AgentMessageRecord) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO agent_messages (id, run_id, from_agent, to_agent, kind, payload_json, read_flag, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                msg.id,
                msg.run_id,
                msg.from_agent,
                msg.to_agent,
                msg.kind,
                msg.payload_json,
                if msg.read_flag { 1i64 } else { 0i64 },
                msg.created_at,
            ],
        )?;
        Ok(())
    }

    /// Polls unread L3 mailbox messages addressed to `to_agent` (or `"*"` broadcast).
    pub fn poll_agent_messages(
        &self,
        run_id: &str,
        to_agent: &str,
        mark_read: bool,
    ) -> StoreResult<Vec<AgentMessageRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, from_agent, to_agent, kind, payload_json, read_flag, created_at
             FROM agent_messages
             WHERE run_id = ?1 AND (to_agent = ?2 OR to_agent = '*') AND read_flag = 0
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id, to_agent], |row| {
            let rf: i64 = row.get(6)?;
            Ok(AgentMessageRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                from_agent: row.get(2)?,
                to_agent: row.get(3)?,
                kind: row.get(4)?,
                payload_json: row.get(5)?,
                read_flag: rf != 0,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        if mark_read && !out.is_empty() {
            for m in &out {
                self.conn.execute(
                    "UPDATE agent_messages SET read_flag = 1 WHERE id = ?1",
                    params![m.id],
                )?;
            }
        }
        Ok(out)
    }

    /// Lists all L3 mailbox messages for `run_id`.
    pub fn list_agent_messages(&self, run_id: &str) -> StoreResult<Vec<AgentMessageRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, from_agent, to_agent, kind, payload_json, read_flag, created_at
             FROM agent_messages
             WHERE run_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let rf: i64 = row.get(6)?;
            Ok(AgentMessageRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                from_agent: row.get(2)?,
                to_agent: row.get(3)?,
                kind: row.get(4)?,
                payload_json: row.get(5)?,
                read_flag: rf != 0,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Appends a single execution step entry under `metadata_json.execution_trace` on a milestone `GraphNode`.
    pub fn append_node_execution_trace(
        &self,
        node_id: &str,
        trace_entry: serde_json::Value,
    ) -> StoreResult<()> {
        let node = self.get_node(node_id)?;
        let mut meta: serde_json::Value = node
            .metadata_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        if !meta.is_object() {
            meta = serde_json::json!({});
        }
        let arr = meta
            .as_object_mut()
            .unwrap()
            .entry("execution_trace")
            .or_insert_with(|| serde_json::json!([]));
        if let Some(vec) = arr.as_array_mut() {
            vec.push(trace_entry);
            if vec.len() > 80 {
                let overflow = vec.len() - 80;
                vec.drain(..overflow);
            }
        }
        let next_json = serde_json::to_string(&meta)?;
        self.conn.execute(
            "UPDATE graph_nodes SET metadata_json = ?1 WHERE id = ?2",
            params![next_json, node_id],
        )?;
        Ok(())
    }

    /// Loads the complete run record, nodes, and edges into a `ResearchGraph`.
    pub fn load_graph(&self, run_id: &str) -> StoreResult<ResearchGraph> {
        let run = self.get_run(run_id)?;
        let nodes = self.list_nodes(run_id)?;
        let edges = self.list_edges(run_id)?;
        Ok(ResearchGraph { run, nodes, edges })
    }
}

fn validate_node_invariants(node: &GraphNode) -> StoreResult<()> {
    if node.verdict_status == Some(VerdictStatus::Confirmed)
        && node
            .evidence_path
            .as_deref()
            .is_none_or(|p| p.trim().is_empty())
    {
        return Err(StoreError::InvariantViolation(format!(
            "confirmed node '{}' ('{}') must carry a non-empty evidence_path",
            node.id, node.title
        )));
    }
    Ok(())
}

fn migrate_v05_compaction_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS compaction_anchors (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            before_tokens INTEGER NOT NULL,
            after_tokens INTEGER NOT NULL,
            folded_node_ids_json TEXT NOT NULL,
            preserved_confirmed_ids_json TEXT NOT NULL,
            preserved_capability_ids_json TEXT NOT NULL,
            retained_recent_ids_json TEXT NOT NULL,
            anchor_markdown TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_compaction_run ON compaction_anchors(run_id, created_at);",
    )?;
    Ok(())
}

fn migrate_v05_chat_messages_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_messages (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            thinking TEXT,
            steps_json TEXT,
            model_used TEXT,
            elapsed_ms INTEGER,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_chat_messages_run ON chat_messages(run_id, created_at);",
    )?;
    Ok(())
}

fn migrate_v051_memory_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_messages (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            tool_calls_json TEXT,
            compacted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id)
        );
        CREATE TABLE IF NOT EXISTS core_state_blocks (
            run_id TEXT PRIMARY KEY,
            state_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id)
        );
        CREATE TABLE IF NOT EXISTS agent_messages (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            from_agent TEXT NOT NULL,
            to_agent TEXT NOT NULL,
            kind TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            read_flag INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_session_messages_run ON session_messages(run_id, compacted, seq);
        CREATE INDEX IF NOT EXISTS idx_agent_messages_run ON agent_messages(run_id, to_agent, read_flag);",
    )?;
    Ok(())
}

fn estimate_spilled_bytes(nodes: &[GraphNode], chat_msgs: &[ChatMessageRecord]) -> usize {
    let mut total = 0usize;
    for n in nodes {
        if let Some(ref raw) = n.metadata_json {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
                if let Some(arr) = val.get("execution_trace").and_then(|v| v.as_array()) {
                    for entry in arr {
                        total += entry
                            .get("total_bytes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as usize;
                    }
                }
            }
        }
    }
    for m in chat_msgs {
        if let Some(ref steps) = m.steps_json {
            total += steps.len();
        }
    }
    total
}

fn approx_text_tokens(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        (text.len() + 2) / 3
    }
}

fn approx_node_tokens(n: &GraphNode) -> usize {
    let raw_bytes = n.title.len()
        + n.summary.len()
        + n.evidence_path.as_deref().map_or(0, str::len)
        + n.metadata_json.as_deref().map_or(0, str::len);
    (raw_bytes + 2) / 3 + 32
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

fn row_to_run(row: &Row<'_>) -> rusqlite::Result<RunRecord> {
    let mode_raw: String = row.get(3)?;
    let status_raw: String = row.get(5)?;
    let mode = RunMode::parse(&mode_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(StoreError::InvalidEnumValue {
                field: "runs.mode",
                value: mode_raw,
            }),
        )
    })?;
    let status = RunStatus::parse(&status_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(StoreError::InvalidEnumValue {
                field: "runs.status",
                value: status_raw,
            }),
        )
    })?;

    let pinned_int: i64 = row.get(8).unwrap_or(0);
    let sort_order: i64 = row.get(9).unwrap_or(0);
    Ok(RunRecord {
        id: row.get(0)?,
        target: row.get(1)?,
        goal: row.get(2)?,
        mode,
        model_profile: row.get(4)?,
        status,
        created_at: row.get(6)?,
        title: row.get(7).unwrap_or(None),
        pinned: pinned_int != 0,
        sort_order,
        model_id: row.get(10).unwrap_or(None),
        subagent_model_id: row.get(11).unwrap_or(None),
        effort: row.get(12).unwrap_or(None),
        context_tier: row.get(13).unwrap_or(None),
        execution_mode: row.get(14).unwrap_or(None),
        jev_guard_mode: row.get(15).unwrap_or(None),
    })
}

fn row_to_node(row: &Row<'_>) -> rusqlite::Result<GraphNode> {
    let node_type_raw: String = row.get(2)?;
    let node_type = NodeType::parse(&node_type_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            Box::new(StoreError::InvalidEnumValue {
                field: "graph_nodes.node_type",
                value: node_type_raw,
            }),
        )
    })?;

    let verdict_raw: Option<String> = row.get(6)?;
    let verdict_status = match verdict_raw {
        Some(val) => Some(VerdictStatus::parse(&val).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                Box::new(StoreError::InvalidEnumValue {
                    field: "graph_nodes.verdict_status",
                    value: val,
                }),
            )
        })?),
        None => None,
    };

    let confidence_raw: Option<f64> = row.get(7)?;
    let confidence = confidence_raw.map(|v| v as f32);
    let revision: i64 = row.get(9)?;
    let is_stale_int: i64 = row.get(10)?;
    let parent_json: String = row.get(12).unwrap_or_else(|_| "[]".to_string());
    let parent_node_ids: Vec<String> = serde_json::from_str(&parent_json).unwrap_or_default();
    let capability_id: Option<String> = row.get(13).unwrap_or(None);

    Ok(GraphNode {
        id: row.get(0)?,
        run_id: row.get(1)?,
        node_type,
        title: row.get(3)?,
        summary: row.get(4)?,
        evidence_path: row.get(5)?,
        verdict_status,
        confidence,
        metadata_json: row.get(8)?,
        revision: revision.max(1) as u32,
        is_stale: is_stale_int != 0,
        stale_reason: row.get(11)?,
        parent_node_ids,
        capability_id,
        evidence_sha256: row.get(15).unwrap_or(None),
        jev_verdict_id: row.get(16).unwrap_or(None),
        verified_at: row.get(17).unwrap_or(None),
        verification_state: row
            .get::<_, Option<String>>(18)
            .unwrap_or(None)
            .and_then(|s| VerificationState::parse(&s)),
        created_at: row.get(14)?,
    })
}

fn migrate_v065_schema(conn: &Connection) -> StoreResult<()> {
    let add_cols = |table: &str, specs: &[(&str, &str)]| -> StoreResult<()> {
        let existing: HashSet<String> = {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let cols: HashSet<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .filter_map(Result::ok)
                .collect();
            cols
        };
        for (col, ddl) in specs {
            if !existing.contains(*col) {
                if let Err(err) = conn.execute(ddl, []) {
                    let msg = err.to_string().to_ascii_lowercase();
                    if !msg.contains("duplicate column") {
                        return Err(err.into());
                    }
                }
            }
        }
        Ok(())
    };

    add_cols(
        "session_capabilities",
        &[
            ("evidence_sha256", "ALTER TABLE session_capabilities ADD COLUMN evidence_sha256 TEXT"),
            ("jev_verdict_id", "ALTER TABLE session_capabilities ADD COLUMN jev_verdict_id TEXT"),
            ("verified_at", "ALTER TABLE session_capabilities ADD COLUMN verified_at TEXT"),
            (
                "verification_state",
                "ALTER TABLE session_capabilities ADD COLUMN verification_state TEXT NOT NULL DEFAULT 'reported'",
            ),
        ],
    )?;

    add_cols(
        "graph_nodes",
        &[
            ("evidence_sha256", "ALTER TABLE graph_nodes ADD COLUMN evidence_sha256 TEXT"),
            ("jev_verdict_id", "ALTER TABLE graph_nodes ADD COLUMN jev_verdict_id TEXT"),
            ("verified_at", "ALTER TABLE graph_nodes ADD COLUMN verified_at TEXT"),
            ("verification_state", "ALTER TABLE graph_nodes ADD COLUMN verification_state TEXT"),
        ],
    )?;

    add_cols(
        "execution_steps",
        &[
            ("exit_code", "ALTER TABLE execution_steps ADD COLUMN exit_code INTEGER"),
            (
                "termination_reason",
                "ALTER TABLE execution_steps ADD COLUMN termination_reason TEXT",
            ),
        ],
    )?;

    Ok(())
}

fn migrate_v061_schema(conn: &Connection) -> StoreResult<()> {
    let run_cols: HashSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(runs)")?;
        let cols: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        cols
    };
    for (col, ddl) in [
        ("model_id", "ALTER TABLE runs ADD COLUMN model_id TEXT"),
        ("subagent_model_id", "ALTER TABLE runs ADD COLUMN subagent_model_id TEXT"),
        ("effort", "ALTER TABLE runs ADD COLUMN effort TEXT"),
        ("context_tier", "ALTER TABLE runs ADD COLUMN context_tier TEXT"),
        ("execution_mode", "ALTER TABLE runs ADD COLUMN execution_mode TEXT"),
        ("jev_guard_mode", "ALTER TABLE runs ADD COLUMN jev_guard_mode TEXT NOT NULL DEFAULT 'request_review'"),
    ] {
        if !run_cols.contains(col) {
            conn.execute(ddl, [])?;
        }
    }

    let node_cols: HashSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(graph_nodes)")?;
        let cols: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        cols
    };
    if !node_cols.contains("parent_node_ids_json") {
        conn.execute(
            "ALTER TABLE graph_nodes ADD COLUMN parent_node_ids_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    if !node_cols.contains("capability_id") {
        conn.execute("ALTER TABLE graph_nodes ADD COLUMN capability_id TEXT", [])?;
    }

    let mcp_cols: HashSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(mcp_servers_v2)")?;
        let cols: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        cols
    };
    for (col, ddl) in [
        ("notes", "ALTER TABLE mcp_servers_v2 ADD COLUMN notes TEXT NOT NULL DEFAULT ''"),
        (
            "startup_timeout_secs",
            "ALTER TABLE mcp_servers_v2 ADD COLUMN startup_timeout_secs INTEGER NOT NULL DEFAULT 60",
        ),
        ("docker_image", "ALTER TABLE mcp_servers_v2 ADD COLUMN docker_image TEXT"),
        (
            "runtime_mode",
            "ALTER TABLE mcp_servers_v2 ADD COLUMN runtime_mode TEXT NOT NULL DEFAULT 'native'",
        ),
        (
            "last_tools_json",
            "ALTER TABLE mcp_servers_v2 ADD COLUMN last_tools_json TEXT NOT NULL DEFAULT '[]'",
        ),
    ] {
        if !mcp_cols.contains(col) {
            if let Err(err) = conn.execute(ddl, []) {
                let msg = err.to_string().to_ascii_lowercase();
                if !msg.contains("duplicate column") {
                    return Err(err.into());
                }
            }
        }
    }
    Ok(())
}

fn migrate_v03_schema(conn: &Connection) -> StoreResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(graph_nodes)")?;
    let cols: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();

    if !cols.contains("revision") {
        conn.execute(
            "ALTER TABLE graph_nodes ADD COLUMN revision INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    if !cols.contains("is_stale") {
        conn.execute(
            "ALTER TABLE graph_nodes ADD COLUMN is_stale INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.contains("stale_reason") {
        conn.execute("ALTER TABLE graph_nodes ADD COLUMN stale_reason TEXT", [])?;
    }
    Ok(())
}

fn migrate_v04_runs_schema(conn: &Connection) -> StoreResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(runs)")?;
    let cols: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();

    if !cols.contains("title") {
        conn.execute("ALTER TABLE runs ADD COLUMN title TEXT", [])?;
    }
    if !cols.contains("pinned") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.contains("sort_order") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn row_to_edge(row: &Row<'_>) -> rusqlite::Result<GraphEdge> {
    let rel_raw: String = row.get(4)?;
    let relation = EdgeRelation::parse(&rel_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(StoreError::InvalidEnumValue {
                field: "graph_edges.relation",
                value: rel_raw,
            }),
        )
    })?;

    Ok(GraphEdge {
        id: row.get(0)?,
        run_id: row.get(1)?,
        from_node: row.get(2)?,
        to_node: row.get(3)?,
        relation,
        created_at: row.get(5)?,
    })
}
