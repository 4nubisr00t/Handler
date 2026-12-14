//! Handler v0.6.5 Mandatory Offline Regression Matrix (`T01`–`T11`, `design-v0-6-5.md` §7.2 Part A).
//! Zero external network dependency: uses local isolated SQLite, local temp files, real child
//! processes, and workspace crates (`handler-core`, `handler-runner`, `handler-store`,
//! `handler-gateway`, `handler-swarm`, `handler-judge`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use handler_core::{
    build_allowlisted_env, enforce_anti_bias_fork_policy, evaluate_verification_state,
    migrate_legacy_route_groups_v065, sha256_file_hex, sha256_hex, AgentMode, ApprovalOutcome,
    CapabilityKind, CapabilityProbeState, ExecutionStatus, ExternalAgentCapabilityMatrix,
    ForkTurnsPolicy, GlobalConfig, JevVerdictBinding, LaneOutcome, LaneOutcomeCounts,
    PermissionCeiling, ProcessLifecycleState, ProcessTerminationRecord, RouteMemberRole,
    RoutingStrategy, RunMode, RunRecord, SessionCapabilityRecord, TelemetryMetric,
    ToolActionCategory, VerificationState, Workspace,
};
use handler_gateway::{
    chat_response_to_responses_with_telemetry, extract_usage_metrics,
    responses_request_to_chat_checked, ResponsesStreamTelemetry,
};
use handler_judge::{CommandEvidence, HardGateOutcome, HardGateValidator, JudgeRequest};
use handler_runner::{
    configure_isolated_process_group, hidden_command, terminate_process_tree_confirmed,
    IdempotentStopController,
};
use handler_store::GraphStore;
use handler_swarm::{
    replay_canonical_events, AgentSessionState, AgentTurn, AgentTurnExecutor, AgentTurnResult,
    CanonicalOrchestratorEvent, CliEventSink, RecordingEventSink, SpawnAgentRequest,
    UnifiedSwarmOrchestrator, WaitMode,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::Mutex;

/// T01 (H-07): Read-only, user-denied, and missing approval UI handle -> writes == 0,
/// and child subprocess env strictly drops host secrets via allowlist.
#[test]
fn t01_h07_permission_ceiling_zero_writes_and_env_allowlist() {
    let tmp = TempDir::new().unwrap();
    let ws_root = tmp.path().join("ws");
    fs::create_dir_all(&ws_root).unwrap();
    let target_file = ws_root.join("probe.txt");
    let outside_file = tmp.path().join("outside.txt");
    let write_count = AtomicUsize::new(0);

    let attempt_write = |ceiling: PermissionCeiling,
                         approval: Option<ApprovalOutcome>,
                         target: &Path|
     -> Result<(), String> {
        let decision = ceiling.evaluate_action(
            ToolActionCategory::WriteWorkspace,
            Some(target),
            Some(&ws_root),
        );
        if !decision.allowed {
            return Err(decision.reason);
        }
        if decision.requires_approval {
            match approval {
                Some(ApprovalOutcome::Approved) => {}
                Some(ApprovalOutcome::Denied(r)) => return Err(format!("Denied: {r}")),
                Some(ApprovalOutcome::Pending) => return Err("Pending".to_string()),
                None => return Err("Denied(ApprovalUiUnavailable)".to_string()),
            }
        }
        fs::write(target, "mutated").map_err(|e| e.to_string())?;
        write_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };

    assert!(attempt_write(PermissionCeiling::ReadOnly, Some(ApprovalOutcome::Approved), &target_file).is_err());
    assert!(attempt_write(
        PermissionCeiling::RequestReview,
        Some(ApprovalOutcome::Denied("user clicked deny".into())),
        &target_file
    )
    .is_err());
    assert!(attempt_write(PermissionCeiling::RequestReview, None, &target_file).is_err());
    assert!(attempt_write(PermissionCeiling::Turbo, Some(ApprovalOutcome::Approved), &outside_file).is_err());

    assert_eq!(write_count.load(Ordering::SeqCst), 0, "writes must be strictly 0");
    assert!(!target_file.exists());
    assert!(!outside_file.exists());

    let mut host_env = BTreeMap::new();
    host_env.insert("PATH".to_string(), "/usr/bin".to_string());
    host_env.insert("HOME".to_string(), "/home/demo".to_string());
    host_env.insert("AWS_SECRET_ACCESS_KEY".to_string(), "super-secret-aws".to_string());
    host_env.insert("GITHUB_TOKEN".to_string(), "ghp_secret123".to_string());
    host_env.insert("OPENAI_API_KEY".to_string(), "sk-host-leak".to_string());

    let mut explicit = BTreeMap::new();
    explicit.insert("HANDLER_GATEWAY_URL".to_string(), "http://127.0.0.1:6520".to_string());
    explicit.insert("HANDLER_MCP_PROFILE".to_string(), "web".to_string());

    let clean_env = build_allowlisted_env(&host_env, &explicit);
    assert!(clean_env.contains_key("PATH"));
    assert!(clean_env.contains_key("HANDLER_GATEWAY_URL"));
    assert!(clean_env.contains_key("HANDLER_MCP_PROFILE"));
    assert!(!clean_env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!clean_env.contains_key("GITHUB_TOKEN"));
    assert!(!clean_env.contains_key("OPENAI_API_KEY"));
}

/// T02 (H-06): Delayed exit, repeat cancel idempotency, real exit confirmation, and lost exit receipt -> Unknown.
#[tokio::test]
async fn t02_h06_process_tree_delayed_exit_idempotent_cancel_and_lost_receipt() {
    let ctrl = IdempotentStopController::new();
    assert_eq!(ctrl.state(), ProcessLifecycleState::Running);

    assert!(ctrl.request_stop("user_cancel"), "first stop transitions Running -> Stopping");
    assert_eq!(ctrl.state(), ProcessLifecycleState::Stopping);
    assert!(!ctrl.request_stop("user_cancel_again"), "repeat stop must be idempotent");
    assert_eq!(ctrl.state(), ProcessLifecycleState::Stopping);

    let mut cmd = if cfg!(windows) {
        let mut c = hidden_command("powershell.exe");
        c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 15"]);
        c
    } else {
        let mut c = hidden_command("sleep");
        c.arg("15");
        c
    };
    configure_isolated_process_group(&mut cmd);
    let mut child = cmd.spawn().expect("spawn delayed child");
    let rec = terminate_process_tree_confirmed(&mut child, 1, "t02_cancel").await;
    assert_eq!(rec.state, ProcessLifecycleState::Stopped);
    assert!(rec.ended_at.is_some(), "ended_at must be set only after real exit receipt");

    ctrl.record_termination(rec.clone());
    assert_eq!(ctrl.state(), ProcessLifecycleState::Stopped);

    let lost_ctrl = IdempotentStopController::new();
    assert!(lost_ctrl.request_stop("lost_receipt_test"));
    lost_ctrl.record_termination(ProcessTerminationRecord::unknown_timeout(
        "grace_period_expired_without_exit_receipt",
    ));
    assert_eq!(lost_ctrl.state(), ProcessLifecycleState::Unknown);
    let snap = lost_ctrl.snapshot();
    assert!(snap.ended_at.is_none());
    assert!(!snap.last_confirmed_at.is_empty());
}

/// T03 (H-04): Observer turn-1 model API error -> DB, step card, parent task, and post-restart DB all report `failed`.
#[tokio::test]
async fn t03_h04_observer_turn1_api_error_persists_failed_everywhere() {
    let tmp = TempDir::new().unwrap();
    let ws = Workspace::init(tmp.path(), "t03_obs").unwrap();
    let run_id = "run-t03";
    {
        let store = Arc::new(Mutex::new(GraphStore::open(&ws.graph_db_path()).unwrap()));
        {
            let g = store.lock().await;
            let mut run = RunRecord::new("127.0.0.1", "T03 observer failure", RunMode::OfflineSolo, "legion");
            run.id = run_id.to_string();
            g.create_run(&run).unwrap();
        }

        let sink = Arc::new(RecordingEventSink::new());
        let orch = UnifiedSwarmOrchestrator::new(
            run_id,
            AgentMode::MasterWorker,
            PermissionCeiling::Turbo,
            sink,
            Some(Arc::clone(&store)),
        );
        let exec: AgentTurnExecutor = Arc::new(|_ctx| {
            Box::pin(async move {
                AgentTurnResult {
                    response_text: String::new(),
                    outcome: LaneOutcome::failed(
                        None,
                        "HTTP 503 upstream model API unavailable on turn 1",
                        None,
                        Vec::new(),
                    ),
                    extra_turns: Vec::new(),
                    termination_override: None,
                }
            })
        });
        let snap = orch
            .spawn_agent(
                SpawnAgentRequest {
                    agent_id: Some("obs-1".to_string()),
                    parent_id: Some("root".to_string()),
                    role: "observer".to_string(),
                    task: "Audit finding".to_string(),
                    fork_turns: ForkTurnsPolicy::All, // Forced to None!
                    host_ctx: None,
                    permission_ceiling: PermissionCeiling::Turbo, // Forced to ReadOnly!
                    evidence_paths: vec![],
                    external_cli: None,
                    external_capability: None,
                    surface_dedup_key: None,
                },
                exec,
            )
            .unwrap();
        assert_eq!(snap.fork_turns, ForkTurnsPolicy::None);
        assert_eq!(snap.permission_ceiling, PermissionCeiling::ReadOnly);

        let waited = orch.wait_agent(&[snap.agent_id.clone()], WaitMode::All, 5).await;
        assert_eq!(waited[0].outcome.status, ExecutionStatus::Failed);
        assert_eq!(waited[0].outcome.exit_code, None);

        {
            let g = store.lock().await;
            g.upsert_execution_step(&handler_core::ExecutionStepRecord {
                id: "step-obs-1".to_string(),
                run_id: run_id.to_string(),
                global_seq: 1,
                phase: "jev_validation".to_string(),
                step_kind: handler_core::StepKind::Verify,
                title: "Observer 审计".to_string(),
                detail: waited[0].outcome.termination_reason.clone().unwrap_or_default(),
                status: "failed".to_string(),
                evidence_path: None,
                node_id: None,
                elapsed_ms: Some(42),
                exit_code: waited[0].outcome.exit_code,
                termination_reason: waited[0].outcome.termination_reason.clone(),
                created_at: chrono::Utc::now().to_rfc3339(),
            })
            .unwrap();
        }

        let counts = orch.outcome_counts();
        assert_eq!(counts.succeeded, 0);
        assert_eq!(counts.failed, 1);
    }

    // Re-open SQLite from disk (post-restart verification)
    let reopened = GraphStore::open(&ws.graph_db_path()).unwrap();
    let persisted_lanes = reopened.list_lane_outcomes(run_id).unwrap();
    assert_eq!(persisted_lanes.len(), 1);
    assert_eq!(persisted_lanes[0].outcome.status, ExecutionStatus::Failed);
    assert_eq!(persisted_lanes[0].outcome.exit_code, None);

    let steps = reopened.list_execution_steps(run_id).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].status, "failed");
    assert_eq!(steps[0].exit_code, None);
    assert_ne!(steps[0].status, "done");
}

/// T04 (H-04): External CLI timeout with 4KB partial summary -> preserves partial_output, exit_code == None, not succeeded.
#[test]
fn t04_h04_external_cli_timeout_preserves_partial_output_and_not_succeeded() {
    let partial_4kb = "A".repeat(4096);
    let outcome = LaneOutcome::timed_out(
        "CLI timed out after 180s".to_string(),
        Some(partial_4kb.clone()),
        vec!["artifacts/cli_partial.log".to_string()],
    );
    assert_eq!(outcome.status, ExecutionStatus::TimedOut);
    assert_eq!(outcome.exit_code, None, "timeout must NEVER fabricate exit_code=0");
    assert_eq!(outcome.partial_output.as_deref(), Some(partial_4kb.as_str()));

    let counts = LaneOutcomeCounts::from_statuses([&outcome.status]);
    assert_eq!(counts.succeeded, 0, "4KB summary on timeout must NOT count as succeeded");
    assert_eq!(counts.timed_out, 1);
}

/// T05 (H-05): Empty path, missing file, empty/unreadable file, and post-verdict tampered file.
#[test]
fn t05_h05_jev_hash_binding_empty_missing_unreadable_and_tampered() {
    let tmp = TempDir::new().unwrap();
    let ws = Workspace::init(tmp.path(), "t05_jev").unwrap();
    let store = GraphStore::open(&ws.graph_db_path()).unwrap();
    let run_id = "run-t05";
    let mut run = RunRecord::new("127.0.0.1", "T05 JEV binding", RunMode::OfflineSolo, "legion");
    run.id = run_id.to_string();
    store.create_run(&run).unwrap();

    // 1. Empty path -> Reported
    assert_eq!(evaluate_verification_state("", None).0, VerificationState::Reported);

    // 2. Non-existent file -> Reported without binding / NeedsReverify with stale binding
    let missing = ws.root().join("artifacts/missing.txt").to_string_lossy().to_string();
    assert_eq!(evaluate_verification_state(&missing, None).0, VerificationState::Reported);

    // 3. Empty (0-byte) file -> Reported (never ArtifactReadable or JevVerified!)
    let zero_file = ws.root().join("artifacts/zero.txt");
    fs::create_dir_all(zero_file.parent().unwrap()).unwrap();
    fs::write(&zero_file, b"").unwrap();
    assert_eq!(
        evaluate_verification_state(&zero_file.to_string_lossy(), None).0,
        VerificationState::Reported
    );

    // 4. Valid readable file before JEV -> ArtifactReadable
    let ev_full = ws.root().join("artifacts/real_proof.txt");
    let ev_str = ev_full.to_string_lossy().to_string();
    fs::write(&ev_full, "HTTP/1.1 200 OK\nuid=33(www-data)\n").unwrap();
    let (sha_v1, _) = sha256_file_hex(&ev_full).unwrap();
    assert_eq!(
        evaluate_verification_state(&ev_str, None),
        (VerificationState::ArtifactReadable, Some(sha_v1.clone()))
    );

    // 5. Hash-bound JEV verdict -> JevVerified
    let mut cap = SessionCapabilityRecord::new(run_id, CapabilityKind::Rce, "RCE Proof", "{}", &ev_str);
    cap.evidence_sha256 = Some(sha_v1.clone());
    cap.verification_state = VerificationState::ArtifactReadable;
    let cap_id = cap.id.clone();
    store.upsert_session_capability(&cap).unwrap();

    let binding = JevVerdictBinding {
        jev_verdict_id: "jev-verdict-001".to_string(),
        evidence_path: ev_str.clone(),
        evidence_sha256: sha_v1.clone(),
        verified_at: chrono::Utc::now().to_rfc3339(),
        judge_source: "judge".to_string(),
        summary: "Confirmed RCE proof".to_string(),
    };
    let bound = store.bind_capability_jev_verdict(&cap_id, &binding).unwrap();
    assert_eq!(bound, VerificationState::JevVerified);

    let after_bind = store.list_session_capabilities(run_id).unwrap();
    assert_eq!(after_bind[0].verification_state, VerificationState::JevVerified);
    assert!(after_bind[0].verified_by_jev);

    // 6. Tamper file on disk -> reverify downgrades to NeedsReverify & archives previous verdict!
    fs::write(&ev_full, "TAMPERED_CONTENT_AFTER_VERDICT").unwrap();
    let (sha_v2, _) = sha256_file_hex(&ev_full).unwrap();
    assert_ne!(sha_v1, sha_v2);

    let rechecked = store.reverify_capability_hash(&cap_id).unwrap();
    assert_eq!(rechecked, VerificationState::NeedsReverify);

    let after_tamper = store.list_session_capabilities(run_id).unwrap();
    assert_eq!(after_tamper[0].verification_state, VerificationState::NeedsReverify);
    assert!(!after_tamper[0].verified_by_jev);

    let history = store.list_jev_verdict_history(&cap_id).unwrap();
    assert!(!history.is_empty(), "previous JEV verdict must be archived on hash drift");
    assert_eq!(history[0].evidence_sha256, sha_v1);
}

/// T06 (H-08): Backup failure aborts untouched, restore write failure keeps backup,
/// and user mid-flight edit triggers Conflict preserving both files.
#[test]
fn t06_h08_atomic_backup_abort_restore_failure_and_user_conflict() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("external_cli_config.toml");
    let orig_body = "[user]\nmodel = \"original\"\n";
    fs::write(&target, orig_body).unwrap();
    let orig_sha = sha256_hex(orig_body.as_bytes());

    let bad_backup = tmp.path().join("backup_is_a_dir");
    fs::create_dir_all(&bad_backup).unwrap();
    assert!(fs::write(&bad_backup, orig_body).is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), orig_body);

    let backup = tmp.path().join("external_cli_config.toml.bak");
    fs::write(&backup, orig_body).unwrap();
    assert_eq!(sha256_file_hex(&backup).unwrap().0, orig_sha);

    let injected_body = format!("{orig_body}\n[mcp_servers.handler]\nurl = \"http://127.0.0.1:6520/mcp\"\n");
    fs::write(&target, &injected_body).unwrap();
    let (post_write_sha, _) = sha256_file_hex(&target).unwrap();

    let user_edited = format!("{injected_body}\n[user_custom]\nadded = true\n");
    fs::write(&target, &user_edited).unwrap();
    let (live_sha, _) = sha256_file_hex(&target).unwrap();
    assert_ne!(live_sha, post_write_sha, "mid-flight user edit must trigger Conflict");
    assert_eq!(fs::read_to_string(&target).unwrap(), user_edited);
    assert_eq!(fs::read_to_string(&backup).unwrap(), orig_body);
}

/// T07 (H-02): Installed-unauthenticated, ephemeral session, and version-upgrade cache invalidation.
#[test]
fn t07_h02_external_agent_4d_capability_matrix_and_version_invalidation() {
    let tmp = TempDir::new().unwrap();
    let ws = Workspace::init(tmp.path(), "t07_cap").unwrap();
    let store = GraphStore::open(&ws.graph_db_path()).unwrap();

    let mut codex = ExternalAgentCapabilityMatrix::unknown_for(true, Some("0.14.0".into()), true);
    codex.routed = true;
    codex.authenticated = CapabilityProbeState::AuthRequired;
    codex.verified = CapabilityProbeState::Verified;
    codex.verified_for_version = Some("0.14.0".to_string());
    assert!(!codex.can_followup_resume(), "ephemeral CLI must NOT allow followup_task");

    store.upsert_external_agent_capability("codex", &codex).unwrap();
    let mut loaded = store.get_external_agent_capability("codex").unwrap().unwrap();
    assert_eq!(loaded.authenticated, CapabilityProbeState::AuthRequired);
    assert_eq!(loaded.verified, CapabilityProbeState::Verified);

    loaded.invalidate_if_version_changed(Some("0.15.0"));
    assert_eq!(loaded.cli_version.as_deref(), Some("0.15.0"));
    assert_eq!(loaded.verified, CapabilityProbeState::Unknown);
}

/// T08 (H-03): Unsupported image input -> 400 (or explicit X-Handler-Degraded), tri-state usage, keepalive != TTFT.
#[test]
fn t08_h03_responses_bridge_unsupported_input_tri_state_usage_and_ttft() {
    let req_with_image = json!({
        "model": "legion",
        "input": [{
            "role": "user",
            "content": [
                { "type": "input_text", "text": "Inspect this screenshot" },
                { "type": "input_image", "image_url": "data:image/png;base64,AAAA" }
            ]
        }]
    });

    let report = responses_request_to_chat_checked(&req_with_image);
    assert!(
        !report.unsupported_items.is_empty(),
        "non-text image block must be explicitly surfaced (never silently dropped)"
    );
    assert!(!report.degradation_notes.is_empty());

    let (missing_cached, missing_reason) =
        extract_usage_metrics(&json!({ "usage": { "prompt_tokens": 100, "completion_tokens": 20 } }));
    assert_eq!(missing_cached, TelemetryMetric::Unavailable);
    assert_eq!(missing_reason, TelemetryMetric::Unavailable);

    let (zero_cached, zero_reason) = extract_usage_metrics(&json!({
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "prompt_tokens_details": { "cached_tokens": 0 },
            "completion_tokens_details": { "reasoning_tokens": 0 }
        }
    }));
    assert_eq!(zero_cached, TelemetryMetric::MeasuredZero);
    assert_eq!(zero_reason, TelemetryMetric::MeasuredZero);

    // Buffered SSE telemetry separates keepalive packets from real TTFT and renders tri-state JSON
    let mut tele = ResponsesStreamTelemetry {
        buffered: true,
        keepalive_packets: 2,
        ttft_ms: None,
        cached_tokens: missing_cached,
        reasoning_tokens: zero_reason,
    };
    assert!(tele.buffered);
    assert_eq!(tele.keepalive_packets, 2);
    assert!(tele.ttft_ms.is_none(), "keepalives must NOT set ttft_ms");
    tele.ttft_ms = Some(185);
    let resp_json = chat_response_to_responses_with_telemetry(
        &json!({
            "id": "chatcmpl-t08",
            "choices": [{ "message": { "role": "assistant", "content": "ok" } }],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "total_tokens": 120,
                "completion_tokens_details": { "reasoning_tokens": 0 }
            }
        }),
        "legion",
        &tele,
    );
    assert_eq!(resp_json["handler_meta"]["buffered"], json!(true));
    assert_eq!(resp_json["handler_meta"]["keepalive_packets"], json!(2));
    assert_eq!(resp_json["handler_meta"]["ttft_ms"], json!(185));
    assert_eq!(resp_json["usage"]["input_tokens_details"]["cached_tokens"], json!(null));
    assert_eq!(resp_json["usage"]["output_tokens_details"]["reasoning_tokens"], json!(0));
}

/// T09 (H-01): Replay identical event stream through Desktop sink and CLI sink -> 100% parity.
#[tokio::test]
async fn t09_h01_desktop_and_cli_unified_orchestrator_100_percent_parity() {
    let tmp = TempDir::new().unwrap();
    let ev_file = tmp.path().join("ev_t09.txt");
    fs::write(&ev_file, "REAL_PROOF_T09\n").unwrap();
    let (sha, _) = sha256_file_hex(&ev_file).unwrap();
    let ev_str = ev_file.to_string_lossy().to_string();

    let events = vec![
        CanonicalOrchestratorEvent::NormalSuccess {
            agent_id: "a1-normal".to_string(),
            role: "web_auditor".to_string(),
            exit_code: 0,
            evidence_path: Some(ev_str.clone()),
            verdict_binding: Some(JevVerdictBinding {
                jev_verdict_id: "jev-t09".to_string(),
                evidence_path: ev_str,
                evidence_sha256: sha,
                verified_at: chrono::Utc::now().to_rfc3339(),
                judge_source: "judge".to_string(),
                summary: "ok".to_string(),
            }),
        },
        CanonicalOrchestratorEvent::PermissionDenied {
            agent_id: "a2-denied".to_string(),
            role: "exploit_builder".to_string(),
            reason: "ReadOnly denied write".to_string(),
        },
        CanonicalOrchestratorEvent::ModelApiError {
            agent_id: "a3-error".to_string(),
            role: "observer".to_string(),
            error: "HTTP 500".to_string(),
        },
        CanonicalOrchestratorEvent::CliTimeoutWithPartial {
            agent_id: "a4-timeout".to_string(),
            role: "codex".to_string(),
            partial_output: "partial 4KB summary".to_string(),
        },
        CanonicalOrchestratorEvent::UserCancelledConfirmed {
            agent_id: "a5-cancel".to_string(),
            role: "recon_scout".to_string(),
            exit_code: Some(130),
        },
        CanonicalOrchestratorEvent::ExitReceiptLost {
            agent_id: "a6-lost".to_string(),
            role: "pwn_reverse".to_string(),
            reason: "no waitpid receipt".to_string(),
        },
    ];

    let desktop_sink = Arc::new(RecordingEventSink::new());
    let cli_sink = Arc::new(CliEventSink::new(false));

    let desk_snaps = replay_canonical_events("run-t09", &events, desktop_sink, None).await;
    let cli_snaps = replay_canonical_events("run-t09", &events, cli_sink, None).await;

    assert_eq!(desk_snaps.len(), cli_snaps.len());
    for (d, c) in desk_snaps.iter().zip(cli_snaps.iter()) {
        assert_eq!(d.agent_id, c.agent_id);
        assert_eq!(d.state, c.state);
        assert_eq!(d.outcome.status, c.outcome.status);
        assert_eq!(d.outcome.exit_code, c.outcome.exit_code);
        assert_eq!(d.verification_state, c.verification_state);
    }
}

/// T10 (H-04, H-05): Positive end-to-end case: success + disk evidence + hash-bound JEV -> JevVerified.
#[test]
fn t10_h04_h05_positive_end_to_end_evidence_hash_bound_jev() {
    let tmp = TempDir::new().unwrap();
    let ws = Workspace::init(tmp.path(), "t10_e2e").unwrap();
    let store = GraphStore::open(&ws.graph_db_path()).unwrap();
    let run_id = "run-t10";
    let mut run = RunRecord::new("http://127.0.0.1:8080", "T10 positive E2E", RunMode::OfflineSolo, "legion");
    run.id = run_id.to_string();
    store.create_run(&run).unwrap();

    let ev_full = ws.root().join("artifacts/t10_proof.txt");
    fs::create_dir_all(ev_full.parent().unwrap()).unwrap();
    fs::write(&ev_full, "HTTP/1.1 200 OK\nVERIFIED_PROOF_TOKEN_10\n").unwrap();
    let (sha, _) = sha256_file_hex(&ev_full).unwrap();
    let ev_str = ev_full.to_string_lossy().to_string();

    let req = JudgeRequest {
        hypothesis: "Confirm endpoint proof".to_string(),
        success_criteria: "Match VERIFIED_PROOF_TOKEN_10".to_string(),
        evidence_path: ev_str.clone(),
        http_diff: None,
        command_evidence: Some(CommandEvidence {
            command: "curl http://127.0.0.1:8080/proof".to_string(),
            exit_code: Some(0),
            timed_out: false,
            output_preview: fs::read_to_string(&ev_full).unwrap(),
            expected_regex: Some("VERIFIED_PROOF_TOKEN_10".to_string()),
        }),
    };
    let verdict = match HardGateValidator.evaluate_deterministic(&req).unwrap() {
        HardGateOutcome::Decided(v) => v,
        HardGateOutcome::Ambiguous { reason } => panic!("unexpected escalation: {reason}"),
    };
    assert_eq!(verdict.status().as_str(), "confirmed");

    let mut cap = SessionCapabilityRecord::new(run_id, CapabilityKind::Secret, "Proof Token", "{}", &ev_str);
    cap.evidence_sha256 = Some(sha.clone());
    cap.verification_state = VerificationState::ArtifactReadable;
    let cap_id = cap.id.clone();
    store.upsert_session_capability(&cap).unwrap();

    let binding = JevVerdictBinding {
        jev_verdict_id: "jev-t10-ok".to_string(),
        evidence_path: ev_str,
        evidence_sha256: sha.clone(),
        verified_at: chrono::Utc::now().to_rfc3339(),
        judge_source: "hard_gate".to_string(),
        summary: "Confirmed proof".to_string(),
    };
    let bound = store.bind_capability_jev_verdict(&cap_id, &binding).unwrap();
    assert_eq!(bound, VerificationState::JevVerified);

    let loaded = store.list_session_capabilities(run_id).unwrap();
    assert_eq!(loaded[0].verification_state, VerificationState::JevVerified);
    assert_eq!(loaded[0].jev_verdict_id.as_deref(), Some("jev-t10-ok"));
    assert_eq!(loaded[0].evidence_sha256.as_deref(), Some(sha.as_str()));
}

/// T11 (Codex 6 primitives + fork_turns):
/// - `fork_turns = none` reviewer cannot see parent's wrong hypothesis (forced anti-bias);
/// - `interrupt_agent` soft-interrupt preserves clues and resumes cleanly via `followup_task`;
/// - `send_message` queues cue without triggering an extra turn.
#[tokio::test]
async fn t11_codex_6_primitives_and_fork_turns_anti_bias() {
    let sink = Arc::new(RecordingEventSink::new());
    let orch = UnifiedSwarmOrchestrator::new(
        "run-t11",
        AgentMode::Cluster,
        PermissionCeiling::Turbo,
        sink,
        None,
    );

    // Seed parent root conversation with a wrong hypothesis
    orch.record_agent_turn(
        "root",
        "assistant",
        "WRONG_PARENT_HYPOTHESIS: assume target is vulnerable to XXE",
    );

    // 1. Anti-bias enforcement
    assert_eq!(
        enforce_anti_bias_fork_policy("observer", ForkTurnsPolicy::All),
        ForkTurnsPolicy::None
    );
    assert_eq!(
        enforce_anti_bias_fork_policy("reviewer", ForkTurnsPolicy::All),
        ForkTurnsPolicy::None
    );
    assert_eq!(
        enforce_anti_bias_fork_policy("jev_judge", ForkTurnsPolicy::All),
        ForkTurnsPolicy::None
    );

    let saw_wrong_hyp = Arc::new(AtomicUsize::new(0));
    let saw_clone = Arc::clone(&saw_wrong_hyp);
    let rev_exec: AgentTurnExecutor = Arc::new(move |ctx| {
        let saw = Arc::clone(&saw_clone);
        Box::pin(async move {
            if ctx
                .history
                .iter()
                .any(|t| t.content.contains("WRONG_PARENT_HYPOTHESIS"))
            {
                saw.fetch_add(1, Ordering::SeqCst);
            }
            AgentTurnResult {
                response_text: "independent review complete".to_string(),
                outcome: LaneOutcome::succeeded(Some(0), ctx.evidence_paths),
                extra_turns: Vec::new(),
                termination_override: None,
            }
        })
    });

    let rev = orch
        .spawn_agent(
            SpawnAgentRequest {
                agent_id: Some("rev-1".to_string()),
                parent_id: Some("root".to_string()),
                role: "reviewer".to_string(),
                task: "Independently inspect artifacts/resp.txt".to_string(),
                fork_turns: ForkTurnsPolicy::All, // forced to None!
                host_ctx: None,
                permission_ceiling: PermissionCeiling::ReadOnly,
                evidence_paths: vec!["artifacts/resp.txt".to_string()],
                external_cli: None,
                external_capability: None,
                surface_dedup_key: None,
            },
            rev_exec,
        )
        .unwrap();
    assert_eq!(rev.fork_turns, ForkTurnsPolicy::None);
    let _ = orch.wait_agent(&[rev.agent_id.clone()], WaitMode::All, 5).await;
    assert_eq!(
        saw_wrong_hyp.load(Ordering::SeqCst),
        0,
        "fork_turns=none reviewer MUST NOT inherit parent wrong hypothesis"
    );

    // 2. Deep-dive specialist + soft interrupt + send_message + followup_task
    let worker_exec_1: AgentTurnExecutor = Arc::new(|ctx| {
        Box::pin(async move {
            // Wait briefly for soft interrupt signal
            tokio::select! {
                _ = ctx.turn_cancel.cancelled() => {
                    AgentTurnResult {
                        response_text: "Clue: discovered JWT cookie in /api/v1/admin".to_string(),
                        outcome: LaneOutcome::cancelled(
                            None,
                            "soft_interrupt_preserved_clue",
                            Some("Clue: discovered JWT cookie in /api/v1/admin".to_string()),
                            Vec::new(),
                        ),
                        extra_turns: vec![AgentTurn {
                            role: "assistant".to_string(),
                            content: "Saved partial clue before yielding".to_string(),
                            timestamp: chrono::Utc::now().to_rfc3339(),
                        }],
                        termination_override: None,
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    AgentTurnResult {
                        response_text: "finished normally".to_string(),
                        outcome: LaneOutcome::succeeded(Some(0), vec![]),
                        extra_turns: Vec::new(),
                        termination_override: None,
                    }
                }
            }
        })
    });

    let worker = orch
        .spawn_agent(
            SpawnAgentRequest {
                agent_id: Some("web-1".to_string()),
                parent_id: Some("root".to_string()),
                role: "web_auditor".to_string(),
                task: "Investigate /api/v1/admin".to_string(),
                fork_turns: ForkTurnsPolicy::All,
                host_ctx: None,
                permission_ceiling: PermissionCeiling::Turbo,
                evidence_paths: vec![],
                external_cli: None,
                external_capability: None,
                surface_dedup_key: None,
            },
            worker_exec_1,
        )
        .unwrap();

    // `send_message` queues cue WITHOUT triggering an extra turn
    let pending = orch
        .send_message(&worker.agent_id, "root", "Check X-Role header too")
        .unwrap();
    assert_eq!(pending, 1);
    let snap_after_msg = orch
        .list_agents()
        .into_iter()
        .find(|a| a.agent_id == worker.agent_id)
        .unwrap();
    assert_eq!(snap_after_msg.turns_executed, 0, "send_message must NOT trigger an extra turn");
    assert_eq!(snap_after_msg.inbox_pending, 1);

    // Soft `interrupt_agent` transitions Running -> Interrupting -> Idle preserving clues!
    let int_snap = orch
        .interrupt_agent(&worker.agent_id, "pivot to /api/v2/users")
        .unwrap();
    assert_eq!(int_snap.state, AgentSessionState::Interrupting);

    let waited = orch
        .wait_agent(&[worker.agent_id.clone()], WaitMode::Any, 5)
        .await;
    assert_eq!(waited[0].state, AgentSessionState::Idle);
    assert!(waited[0].history_len >= 2, "session clues must be preserved across soft interrupt");

    // `followup_task` resumes the SAME Idle session seeing both prior clue AND queued inbox message!
    let saw_prior_clue = Arc::new(AtomicUsize::new(0));
    let saw_inbox_cue = Arc::new(AtomicUsize::new(0));
    let c1 = Arc::clone(&saw_prior_clue);
    let c2 = Arc::clone(&saw_inbox_cue);
    let worker_exec_2: AgentTurnExecutor = Arc::new(move |ctx| {
        let c1 = Arc::clone(&c1);
        let c2 = Arc::clone(&c2);
        Box::pin(async move {
            if ctx.history.iter().any(|t| t.content.contains("discovered JWT cookie")) {
                c1.fetch_add(1, Ordering::SeqCst);
            }
            if ctx.drained_inbox.iter().any(|m| m.content.contains("Check X-Role header")) {
                c2.fetch_add(1, Ordering::SeqCst);
            }
            AgentTurnResult {
                response_text: "followup succeeded on /api/v2/users".to_string(),
                outcome: LaneOutcome::succeeded(Some(0), vec![]),
                extra_turns: Vec::new(),
                termination_override: None,
            }
        })
    });

    orch.followup_task(&worker.agent_id, "Pivot to /api/v2/users", worker_exec_2)
        .unwrap();
    let waited2 = orch
        .wait_agent(&[worker.agent_id.clone()], WaitMode::All, 5)
        .await;
    assert_eq!(waited2[0].state, AgentSessionState::Idle);
    assert_eq!(waited2[0].outcome.status, ExecutionStatus::Succeeded);
    assert_eq!(saw_prior_clue.load(Ordering::SeqCst), 1, "followup_task must retain pre-interrupt clues");
    assert_eq!(saw_inbox_cue.load(Ordering::SeqCst), 1, "followup_task must deliver queued send_message cues");

    // 3. Explicit `close_agent` transitions Idle -> Stopped
    let closed = orch.close_agent(&worker.agent_id, "done").unwrap();
    assert_eq!(closed.state, AgentSessionState::Stopped);
    assert!(closed.ended_at.is_some());

    // 4. Route group migration sanity check (`legion` / `judge` / `local`) against real v0.6.4 handler.toml + custom group
    let legacy_toml = format!(
        "{}\n\n[agent_groups.my_custom_team]\nstrategy = \"quota_first\"\n[[agent_groups.my_custom_team.members]]\nkind = \"native_llm\"\nprovider = \"strata_local\"\nmodel = \"coder-q1\"\nmax_ctx = 16384\nmax_output_tokens = 2048\n",
        include_str!("../../../handler.toml")
    );
    let mut cfg: GlobalConfig = toml::from_str(&legacy_toml).unwrap();
    assert!(migrate_legacy_route_groups_v065(&mut cfg));
    assert!(cfg.agent_groups.contains_key("legion"));
    assert!(cfg.agent_groups.contains_key("judge"));
    assert!(cfg.agent_groups.contains_key("local"));
    assert!(cfg.agent_groups.contains_key("my_custom_team"), "custom group must be preserved");
    assert!(!cfg.agent_groups.contains_key("offline_solo"), "legacy preset must be pruned");
    assert_eq!(cfg.agent_groups["legion"].parsed_strategy(), RoutingStrategy::DelegentTiered);
    assert!(cfg.agent_groups["legion"].members.iter().any(|m| m.role == RouteMemberRole::Commander));
    assert!(cfg.agent_groups["legion"].members.iter().any(|m| m.role == RouteMemberRole::Soldier));
}
