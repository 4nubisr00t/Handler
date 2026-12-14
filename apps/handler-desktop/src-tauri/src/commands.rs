use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use handler_brain::{
    ExperienceCard, ExportedSkillResult, IndexedSkillRecord, RecalledExperience, SkillLibraryState,
    SkillOptProposal, SkillSearchResult, SkillSyncReport, SyncPackSummary,
};
use handler_collab::{NodeClaimLock, RoomHostInfo, TeamRoomStatus};
use handler_core::{
    CapabilityCheckpoint, ChatMessageRecord, GraphNode, LoadedSkill, McpServerConfig, ResearchGraph,
    RunContextUsage, RunMode, RunRecord, SkillIndexEntry,
};
use handler_gateway::{GroupTelemetry, PortProbeResult};
use handler_llm::PreflightReport;
use handler_runner::{SecurityToolSpec, SecurityToolStatus};
use handler_store::MissingSkillRecord;
use handler_swarm::{SwarmEvent, TaskStreamEvent};
use tauri::{AppHandle, Emitter, State, WebviewWindow};

use crate::state::{
    AboutInfoDto, AgentDispatchResultDto, BranchHypothesisRequest, BranchHypothesisResponse,
    CompactRunResultDto, ConfigureAgentGatewayRequest, CreateCustomSkillRequest,
    DesktopBootstrapState, DesktopState, DistillRunResultDto, EvidencePreviewDto, ExportWriteupDto,
    ExternalAgentStatusDto, FetchProviderModelsResult, GatewayStatusDto, GeneralSettingsDto,
    HostDirEntryDto, JevConfigDto, JudgeChainItemDto, JudgeConnectivityResultDto,
    LaunchTaskRequest, LaunchTaskResultDto, McpProbeResultDto, OnlineSkillCandidateDto, OverrideVerdictRequest, PrivacyConfigDto,
    PrivacyPreviewDto, ProjectMetaDto, ProviderSummaryDto, ReviseNodeRequest, ReviseNodeResultDto,
    RunObservabilityDto, SecretAssetDto, UpdateCheckResultDto, UpdateJevConfigRequest,
    UpdateSessionModelStateRequest, UpdateSkillLibraryConfigRequest,
    UpdaterSettingsDto, UpsertCustomExternalAgentRequest, UpsertJudgeEntryRequest,
    UpsertProviderRequest, UpsertRoutingGroupRequest, WorkspaceFileDto, WorkspaceSummaryDto,
};

fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
pub fn get_bootstrap_state(state: State<'_, DesktopState>) -> Result<DesktopBootstrapState, String> {
    state.bootstrap_state().map_err(err_str)
}

#[tauri::command]
pub fn list_workspaces(state: State<'_, DesktopState>) -> Result<Vec<WorkspaceSummaryDto>, String> {
    state.list_workspaces().map_err(err_str)
}

#[tauri::command]
pub fn create_workspace(
    state: State<'_, DesktopState>,
    slug: String,
    display_name: Option<String>,
    source_dir: Option<String>,
    default_host: Option<String>,
) -> Result<WorkspaceSummaryDto, String> {
    state
        .create_workspace_with_options(&slug, display_name, source_dir, default_host)
        .map_err(err_str)
}

#[tauri::command]
pub fn rename_workspace(
    state: State<'_, DesktopState>,
    workspace_path: String,
    display_name: String,
) -> Result<WorkspaceSummaryDto, String> {
    state
        .rename_workspace(&PathBuf::from(workspace_path), &display_name)
        .map_err(err_str)
}

#[tauri::command]
pub fn update_workspace_basics(
    state: State<'_, DesktopState>,
    workspace_path: String,
    display_name: Option<String>,
    default_host: Option<String>,
) -> Result<WorkspaceSummaryDto, String> {
    state
        .update_workspace_basics(&PathBuf::from(workspace_path), display_name, default_host)
        .map_err(err_str)
}

#[tauri::command]
pub fn set_workspace_hidden(
    state: State<'_, DesktopState>,
    workspace_path: String,
    hidden: bool,
) -> Result<Vec<WorkspaceSummaryDto>, String> {
    state
        .set_workspace_hidden(&PathBuf::from(workspace_path), hidden)
        .map_err(err_str)
}

#[tauri::command]
pub fn delete_workspace(
    state: State<'_, DesktopState>,
    workspace_path: String,
    remove_files: bool,
) -> Result<Vec<WorkspaceSummaryDto>, String> {
    state
        .delete_workspace(&PathBuf::from(workspace_path), remove_files)
        .map_err(err_str)
}

#[tauri::command]
pub fn pick_local_directory(
    state: State<'_, DesktopState>,
    host_id: Option<String>,
    initial_dir: Option<String>,
) -> Result<Option<String>, String> {
    state
        .pick_local_directory(host_id.as_deref(), initial_dir.as_deref())
        .map_err(err_str)
}

#[derive(Debug, serde::Serialize)]
pub struct HostDirListingDto {
    pub current_path: String,
    pub entries: Vec<HostDirEntryDto>,
}

#[tauri::command]
pub fn list_host_directories(
    state: State<'_, DesktopState>,
    host_id: Option<String>,
    path: Option<String>,
) -> Result<HostDirListingDto, String> {
    let (current_path, entries) = state
        .list_host_directories(host_id.as_deref(), path.as_deref())
        .map_err(err_str)?;
    Ok(HostDirListingDto {
        current_path,
        entries,
    })
}

#[tauri::command]
pub fn create_host_directory(
    state: State<'_, DesktopState>,
    host_id: Option<String>,
    path: String,
) -> Result<String, String> {
    state
        .create_host_directory(host_id.as_deref(), &path)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_chat_messages(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<Vec<ChatMessageRecord>, String> {
    state
        .list_chat_messages(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_runs(
    state: State<'_, DesktopState>,
    workspace_path: String,
) -> Result<Vec<RunRecord>, String> {
    state
        .list_runs(&PathBuf::from(workspace_path))
        .map_err(err_str)
}

#[tauri::command]
pub fn reorder_workspaces(
    state: State<'_, DesktopState>,
    ordered_paths: Vec<String>,
) -> Result<Vec<WorkspaceSummaryDto>, String> {
    state.reorder_workspaces(ordered_paths).map_err(err_str)
}

#[tauri::command]
pub fn rename_run(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    title: String,
) -> Result<Vec<RunRecord>, String> {
    state
        .rename_run(&PathBuf::from(workspace_path), &run_id, &title)
        .map_err(err_str)
}

#[tauri::command]
pub fn set_run_pinned(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    pinned: bool,
) -> Result<Vec<RunRecord>, String> {
    state
        .set_run_pinned(&PathBuf::from(workspace_path), &run_id, pinned)
        .map_err(err_str)
}

#[tauri::command]
pub fn delete_run(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<Vec<RunRecord>, String> {
    state
        .delete_run(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn reorder_runs(
    state: State<'_, DesktopState>,
    workspace_path: String,
    ordered_ids: Vec<String>,
) -> Result<Vec<RunRecord>, String> {
    state
        .reorder_runs(&PathBuf::from(workspace_path), ordered_ids)
        .map_err(err_str)
}

#[tauri::command]
pub fn get_graph(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<ResearchGraph, String> {
    state
        .get_graph(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn read_evidence_file(
    state: State<'_, DesktopState>,
    evidence_path: String,
    max_bytes: Option<usize>,
) -> Result<EvidencePreviewDto, String> {
    state
        .read_evidence_file(&PathBuf::from(evidence_path), max_bytes.unwrap_or(65_536))
        .map_err(err_str)
}

#[tauri::command]
pub fn toggle_runtime_mode(
    app: AppHandle,
    state: State<'_, DesktopState>,
    mode: RunMode,
) -> Result<GatewayStatusDto, String> {
    let status = state.set_runtime_mode(mode);
    let _ = app.emit("handler://mode-changed", mode);
    Ok(status)
}

#[tauri::command]
pub fn toggle_egress_lock(
    state: State<'_, DesktopState>,
    locked: bool,
) -> Result<GatewayStatusDto, String> {
    Ok(state.set_egress_lock(locked))
}

#[tauri::command]
pub fn toggle_privacy_masking(
    state: State<'_, DesktopState>,
    enabled: bool,
) -> Result<GatewayStatusDto, String> {
    Ok(state.set_privacy_masking(enabled))
}

#[tauri::command]
pub fn preview_privacy_masking(
    state: State<'_, DesktopState>,
    text: String,
) -> Result<PrivacyPreviewDto, String> {
    Ok(state.preview_privacy_masking(&text))
}

#[tauri::command]
pub fn toggle_judge_chain_entry(
    state: State<'_, DesktopState>,
    name: String,
    enabled: bool,
) -> Result<Vec<JudgeChainItemDto>, String> {
    state
        .set_judge_chain_enabled(&name, enabled)
        .map_err(err_str)
}

#[tauri::command]
pub fn update_group_strategy(
    state: State<'_, DesktopState>,
    group_name: String,
    strategy: String,
) -> Result<Vec<GroupTelemetry>, String> {
    state
        .set_group_strategy(&group_name, &strategy)
        .map_err(err_str)
}

#[tauri::command]
pub async fn run_preflight(
    state: State<'_, DesktopState>,
    timeout_secs: Option<u64>,
) -> Result<PreflightReport, String> {
    Ok(state.run_preflight(timeout_secs.unwrap_or(3)).await)
}

#[tauri::command]
pub fn list_skills(
    state: State<'_, DesktopState>,
    offline_only: bool,
) -> Result<Vec<SkillIndexEntry>, String> {
    state.list_skills(offline_only).map_err(err_str)
}

#[tauri::command]
pub fn show_skill(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<LoadedSkill, String> {
    state.show_skill(&name).map_err(err_str)
}

#[tauri::command]
pub fn override_node_verdict(
    app: AppHandle,
    state: State<'_, DesktopState>,
    request: OverrideVerdictRequest,
) -> Result<GraphNode, String> {
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    let updated = state
        .override_node_verdict(&request, Some(&tx))
        .map_err(err_str)?;
    while let Ok(ev) = rx.try_recv() {
        let _ = app.emit("handler://graph-event", ev);
    }
    Ok(updated)
}

#[tauri::command]
pub fn branch_hypothesis_from_node(
    app: AppHandle,
    state: State<'_, DesktopState>,
    request: BranchHypothesisRequest,
) -> Result<BranchHypothesisResponse, String> {
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    let created = state
        .branch_hypothesis(&request, Some(&tx))
        .map_err(err_str)?;
    while let Ok(ev) = rx.try_recv() {
        let _ = app.emit("handler://graph-event", ev);
    }
    Ok(created)
}

fn flush_coalesced_swarm_events(app: &AppHandle, pending: &Arc<StdMutex<Vec<SwarmEvent>>>) {
    let batch = {
        let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return;
        }
        std::mem::take(&mut *guard)
    };
    let mut merged: Vec<SwarmEvent> = Vec::with_capacity(batch.len());
    for ev in batch {
        match (merged.last_mut(), ev) {
            (
                Some(SwarmEvent::WorkerOutput {
                    worker_id: w1,
                    task_id: t1,
                    chunk: c1,
                }),
                SwarmEvent::WorkerOutput {
                    worker_id: w2,
                    task_id: t2,
                    chunk: c2,
                },
            ) if *w1 == w2 && *t1 == t2 => {
                c1.push_str(&c2);
            }
            (_, other) => merged.push(other),
        }
    }
    for ev in merged {
        let _ = app.emit("handler://swarm-event", ev);
    }
}

fn flush_coalesced_task_stream_events(
    app: &AppHandle,
    pending: &Arc<StdMutex<Vec<TaskStreamEvent>>>,
    seq_counter: &AtomicU64,
) {
    let batch = {
        let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return;
        }
        std::mem::take(&mut *guard)
    };
    let mut merged: Vec<TaskStreamEvent> = Vec::with_capacity(batch.len());
    for ev in batch {
        match (merged.last_mut(), ev) {
            (
                Some(TaskStreamEvent::ThoughtDelta {
                    run_id: r1,
                    text: t1,
                    elapsed_ms: e1,
                    ..
                }),
                TaskStreamEvent::ThoughtDelta {
                    run_id: r2,
                    text: t2,
                    elapsed_ms: e2,
                    ..
                },
            ) if *r1 == r2 => {
                t1.push_str(&t2);
                *e1 = (*e1).max(e2);
            }
            (
                Some(TaskStreamEvent::ContentDelta {
                    run_id: r1,
                    text: t1,
                    ..
                }),
                TaskStreamEvent::ContentDelta {
                    run_id: r2,
                    text: t2,
                    ..
                },
            ) if *r1 == r2 => {
                t1.push_str(&t2);
            }
            (_, other) => merged.push(other),
        }
    }
    for mut ev in merged {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let eid = format!("ev_{}_{}", ev.run_id(), seq);
        ev.set_meta(seq, eid);
        let _ = app.emit("handler://task-stream", ev);
    }
}

#[tauri::command]
pub async fn launch_task(
    app: AppHandle,
    state: State<'_, DesktopState>,
    request: LaunchTaskRequest,
) -> Result<LaunchTaskResultDto, String> {
    let app_g = app.clone();
    let app_s = app.clone();
    let app_t = app.clone();
    let ctx_budget_tokens = request
        .context_budget
        .as_deref()
        .and_then(handler_core::ContextBudget::parse_context_tokens)
        .unwrap_or(262_144);
    let pending_swarm: Arc<StdMutex<Vec<SwarmEvent>>> = Arc::new(StdMutex::new(Vec::new()));
    let pending_push = Arc::clone(&pending_swarm);
    let pending_flush = Arc::clone(&pending_swarm);
    let pending_stream: Arc<StdMutex<Vec<TaskStreamEvent>>> = Arc::new(StdMutex::new(Vec::new()));
    let stream_push = Arc::clone(&pending_stream);
    let stream_flush = Arc::clone(&pending_stream);
    let stream_seq = Arc::new(AtomicU64::new(0));
    let stream_seq_push = Arc::clone(&stream_seq);
    let stream_seq_flush = Arc::clone(&stream_seq);
    let app_ticker = app.clone();
    let done_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_ticker = Arc::clone(&done_flag);

    // 30ms IPC coalescing ticker for high-frequency terminal output, swarm & task-stream events
    let flusher = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(30));
        loop {
            interval.tick().await;
            flush_coalesced_swarm_events(&app_ticker, &pending_flush);
            flush_coalesced_task_stream_events(&app_ticker, &stream_flush, &stream_seq_flush);
            if done_ticker.load(Ordering::Relaxed) {
                break;
            }
        }
    });

    let res = state
        .execute_interactive_task_with_result(
            request,
            move |ev| {
                let _ = app_g.emit("handler://graph-event", ev);
            },
            move |ev| {
                if matches!(ev, SwarmEvent::WorkerOutput { .. }) {
                    pending_push.lock().unwrap_or_else(|e| e.into_inner()).push(ev);
                } else {
                    flush_coalesced_swarm_events(&app_s, &pending_push);
                    let _ = app_s.emit("handler://swarm-event", ev);
                }
            },
            move |mut stream_ev| {
                if matches!(
                    stream_ev,
                    TaskStreamEvent::ThoughtDelta { .. } | TaskStreamEvent::ContentDelta { .. }
                ) {
                    stream_push.lock().unwrap_or_else(|e| e.into_inner()).push(stream_ev);
                } else {
                    flush_coalesced_task_stream_events(&app_t, &stream_push, &stream_seq_push);
                    let seq = stream_seq_push.fetch_add(1, Ordering::Relaxed) + 1;
                    let eid = format!("ev_{}_{}", stream_ev.run_id(), seq);
                    stream_ev.set_meta(seq, eid);
                    let _ = app_t.emit("handler://task-stream", stream_ev);
                }
            },
        )
        .await;

    done_flag.store(true, Ordering::Relaxed);
    let _ = flusher.await;
    flush_coalesced_swarm_events(&app, &pending_swarm);
    flush_coalesced_task_stream_events(&app, &pending_stream, &stream_seq);
    if let Ok(ref dto) = res {
        if let Ok(usage) = state.get_run_context_usage(
            &PathBuf::from(&dto.workspace_path),
            &dto.run_id,
            ctx_budget_tokens,
        ) {
            let _ = app.emit("handler://context-updated", usage);
        }
    }
    res.map_err(err_str)
}

#[tauri::command]
pub async fn cancel_active_task(
    state: State<'_, DesktopState>,
    run_id: Option<String>,
) -> Result<bool, String> {
    Ok(state.cancel_active_task(run_id.as_deref()).await)
}

#[tauri::command]
pub fn distill_run_to_brain(
    app: AppHandle,
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<DistillRunResultDto, String> {
    let (tx, mut rx) = tokio::sync::broadcast::channel(32);
    let res = state
        .distill_run(&PathBuf::from(workspace_path), &run_id, Some(&tx))
        .map_err(err_str)?;
    while let Ok(ev) = rx.try_recv() {
        let _ = app.emit("handler://graph-event", ev);
    }
    Ok(res)
}

#[tauri::command]
pub fn search_brain_experiences(
    state: State<'_, DesktopState>,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<RecalledExperience>, String> {
    state
        .search_brain(&query, limit.unwrap_or(20))
        .map_err(err_str)
}

#[tauri::command]
pub fn export_experience_to_skill(
    state: State<'_, DesktopState>,
    card_id: String,
    skill_name: Option<String>,
    overwrite: Option<bool>,
) -> Result<ExportedSkillResult, String> {
    state
        .export_brain_card_to_skill(&card_id, skill_name, overwrite.unwrap_or(false))
        .map_err(err_str)
}

// ---- v0.3 Window Controls ----

#[tauri::command]
pub fn window_minimize(window: WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(err_str)
}

#[tauri::command]
pub fn window_toggle_maximize(window: WebviewWindow) -> Result<bool, String> {
    let currently_max = window.is_maximized().map_err(err_str)?;
    if currently_max {
        window.unmaximize().map_err(err_str)?;
        Ok(false)
    } else {
        window.maximize().map_err(err_str)?;
        Ok(true)
    }
}

#[tauri::command]
pub fn window_close(window: WebviewWindow) -> Result<(), String> {
    window.close().map_err(err_str)
}

// ---- v0.3 Gatyusha Graph & Capability Commands ----

#[tauri::command]
pub fn revise_node_verdict(
    app: AppHandle,
    state: State<'_, DesktopState>,
    request: ReviseNodeRequest,
) -> Result<ReviseNodeResultDto, String> {
    let (tx, mut rx) = tokio::sync::broadcast::channel(32);
    let res = state
        .revise_node_verdict(&request, Some(&tx))
        .map_err(err_str)?;
    while let Ok(ev) = rx.try_recv() {
        let _ = app.emit("handler://graph-event", ev);
    }
    Ok(res)
}

#[tauri::command]
pub fn mark_node_stale(
    state: State<'_, DesktopState>,
    workspace_path: String,
    node_id: String,
    reason: String,
) -> Result<GraphNode, String> {
    state
        .mark_node_stale(&PathBuf::from(workspace_path), &node_id, &reason)
        .map_err(err_str)
}

#[tauri::command]
pub fn get_capability_checkpoint(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<CapabilityCheckpoint, String> {
    state
        .get_capability_checkpoint(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_missing_skills(
    state: State<'_, DesktopState>,
    workspace_path: Option<String>,
) -> Result<Vec<MissingSkillRecord>, String> {
    let path_buf = workspace_path.map(PathBuf::from);
    state
        .list_missing_skills(path_buf.as_deref())
        .map_err(err_str)
}

// ---- v0.3 Workspace Files & Project Meta ----

#[tauri::command]
pub fn list_workspace_files(
    state: State<'_, DesktopState>,
    workspace_path: String,
) -> Result<Vec<WorkspaceFileDto>, String> {
    state
        .list_workspace_files(&PathBuf::from(workspace_path))
        .map_err(err_str)
}

#[tauri::command]
pub fn get_project_meta(
    state: State<'_, DesktopState>,
    workspace_path: String,
) -> Result<ProjectMetaDto, String> {
    state
        .get_project_meta(&PathBuf::from(workspace_path))
        .map_err(err_str)
}

#[tauri::command]
pub fn save_project_meta(
    state: State<'_, DesktopState>,
    workspace_path: String,
    meta: ProjectMetaDto,
) -> Result<ProjectMetaDto, String> {
    state
        .save_project_meta(&PathBuf::from(workspace_path), meta)
        .map_err(err_str)
}

// ---- v0.3 Brain Retract / Restore & External Agents ----

#[tauri::command]
pub fn list_brain_cards(
    state: State<'_, DesktopState>,
    include_retracted: Option<bool>,
    limit: Option<usize>,
) -> Result<Vec<ExperienceCard>, String> {
    state
        .list_brain_cards(include_retracted.unwrap_or(true), limit.unwrap_or(50))
        .map_err(err_str)
}

#[tauri::command]
pub fn retract_brain_experience(
    state: State<'_, DesktopState>,
    card_id: String,
    reason: String,
) -> Result<ExperienceCard, String> {
    state
        .retract_brain_experience(&card_id, &reason)
        .map_err(err_str)
}

#[tauri::command]
pub fn restore_brain_experience(
    state: State<'_, DesktopState>,
    card_id: String,
) -> Result<ExperienceCard, String> {
    state.restore_brain_experience(&card_id).map_err(err_str)
}

#[tauri::command]
pub fn toggle_external_agent(
    state: State<'_, DesktopState>,
    agent_id: String,
    enabled: bool,
) -> Vec<ExternalAgentStatusDto> {
    state.toggle_external_agent(&agent_id, enabled)
}

// ---- v0.3 Control Plane Settings & Secret Vault ----

#[tauri::command]
pub fn save_secret_key(
    state: State<'_, DesktopState>,
    name: String,
    value: String,
) -> Result<String, String> {
    state.save_secret_key(&name, &value).map_err(err_str)
}

#[tauri::command]
pub async fn probe_gateway_port(
    state: State<'_, DesktopState>,
    port: u16,
) -> Result<PortProbeResult, String> {
    Ok(state.probe_gateway_port(port).await)
}

#[tauri::command]
pub fn update_general_settings(
    state: State<'_, DesktopState>,
    settings: GeneralSettingsDto,
) -> Result<GeneralSettingsDto, String> {
    state.update_general_settings(settings).map_err(err_str)
}

// ---- v0.3 LAN Team Collaboration ----

#[tauri::command]
pub fn host_team_room(
    state: State<'_, DesktopState>,
    workspace_path: String,
    host_name: String,
) -> Result<RoomHostInfo, String> {
    state
        .host_team_room(&PathBuf::from(workspace_path), &host_name)
        .map_err(err_str)
}

#[tauri::command]
pub async fn join_team_room(
    app: AppHandle,
    state: State<'_, DesktopState>,
    host_addr: String,
    invite_code: String,
    member_name: String,
    workspace_path: String,
) -> Result<TeamRoomStatus, String> {
    state
        .join_team_room(
            &host_addr,
            &invite_code,
            &member_name,
            &PathBuf::from(workspace_path),
            Some(app),
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn leave_team_room(state: State<'_, DesktopState>) -> Result<TeamRoomStatus, String> {
    Ok(state.leave_team_room().await)
}

#[tauri::command]
pub async fn get_team_status(state: State<'_, DesktopState>) -> Result<TeamRoomStatus, String> {
    Ok(state.get_team_status().await)
}

#[tauri::command]
pub async fn claim_graph_node(
    state: State<'_, DesktopState>,
    node_id: String,
    member_name: String,
) -> Result<NodeClaimLock, String> {
    state
        .claim_graph_node(&node_id, &member_name)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn release_graph_node(
    state: State<'_, DesktopState>,
    node_id: String,
    member_name: String,
) -> Result<bool, String> {
    state
        .release_graph_node(&node_id, &member_name)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn fetch_team_artifact(
    state: State<'_, DesktopState>,
    artifact_id: String,
) -> Result<String, String> {
    state.fetch_team_artifact(&artifact_id).await.map_err(err_str)
}

// ---- v0.3 Workspace File Upload, Model Provider Manager & JEV Config ----

#[tauri::command]
pub fn upload_workspace_file(
    state: State<'_, DesktopState>,
    workspace_path: String,
    file_name: String,
    content_base64: String,
) -> Result<WorkspaceFileDto, String> {
    state
        .upload_workspace_file(&PathBuf::from(workspace_path), &file_name, &content_base64)
        .map_err(err_str)
}

#[tauri::command]
pub fn upsert_provider(
    state: State<'_, DesktopState>,
    request: UpsertProviderRequest,
) -> Result<Vec<ProviderSummaryDto>, String> {
    state.upsert_provider(request).map_err(err_str)
}

#[tauri::command]
pub fn delete_provider(
    state: State<'_, DesktopState>,
    provider_id: String,
) -> Result<Vec<ProviderSummaryDto>, String> {
    state.delete_provider(&provider_id).map_err(err_str)
}

#[tauri::command]
pub async fn fetch_provider_models(
    state: State<'_, DesktopState>,
    provider_id: String,
) -> Result<FetchProviderModelsResult, String> {
    state.fetch_provider_models(&provider_id).await.map_err(err_str)
}

#[tauri::command]
pub fn update_jev_config(
    state: State<'_, DesktopState>,
    request: UpdateJevConfigRequest,
) -> Result<JevConfigDto, String> {
    state.update_jev_config(request).map_err(err_str)
}

// ---- v0.4 Phase 14-16 Tauri Commands ----

#[tauri::command]
pub fn upsert_judge_entry(
    state: State<'_, DesktopState>,
    request: UpsertJudgeEntryRequest,
) -> Result<Vec<JudgeChainItemDto>, String> {
    state.upsert_judge_entry(request).map_err(err_str)
}

#[tauri::command]
pub fn delete_judge_entry(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<Vec<JudgeChainItemDto>, String> {
    state.delete_judge_entry(&name).map_err(err_str)
}

#[tauri::command]
pub fn reorder_judge_chain(
    state: State<'_, DesktopState>,
    ordered_names: Vec<String>,
) -> Result<Vec<JudgeChainItemDto>, String> {
    state.reorder_judge_chain(ordered_names).map_err(err_str)
}

#[tauri::command]
pub async fn test_judge_entry(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<JudgeConnectivityResultDto, String> {
    state.test_judge_entry(&name).await.map_err(err_str)
}

#[tauri::command]
pub fn configure_agent_gateway(
    state: State<'_, DesktopState>,
    request: ConfigureAgentGatewayRequest,
) -> Result<Vec<ExternalAgentStatusDto>, String> {
    state.configure_agent_gateway(request).map_err(err_str)
}

#[tauri::command]
pub fn upsert_custom_external_agent(
    state: State<'_, DesktopState>,
    request: UpsertCustomExternalAgentRequest,
) -> Result<Vec<ExternalAgentStatusDto>, String> {
    state.upsert_custom_external_agent(request).map_err(err_str)
}

#[tauri::command]
pub fn search_skills_fts(
    state: State<'_, DesktopState>,
    query: String,
    category: Option<String>,
    offline_only: Option<bool>,
    limit: Option<usize>,
) -> Result<SkillSearchResult, String> {
    state
        .search_skills_fts(
            &query,
            category.as_deref(),
            offline_only.unwrap_or(false),
            limit.unwrap_or(80),
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn get_skill_library_state(state: State<'_, DesktopState>) -> SkillLibraryState {
    state.get_skill_library_state()
}

#[tauri::command]
pub fn update_skill_library_config(
    state: State<'_, DesktopState>,
    request: UpdateSkillLibraryConfigRequest,
) -> Result<SkillSyncReport, String> {
    state.update_skill_library_config(request).map_err(err_str)
}

#[tauri::command]
pub fn create_custom_skill(
    state: State<'_, DesktopState>,
    request: CreateCustomSkillRequest,
) -> Result<IndexedSkillRecord, String> {
    state.create_custom_skill(request).map_err(err_str)
}

#[tauri::command]
pub async fn import_skill_source(
    state: State<'_, DesktopState>,
    source_spec: String,
    mirror_prefix: Option<String>,
) -> Result<SyncPackSummary, String> {
    state
        .import_skill_source_async(&source_spec, mirror_prefix.as_deref())
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn cancel_skill_import(state: State<'_, DesktopState>) -> bool {
    state.cancel_skill_import()
}

#[tauri::command]
pub fn update_session_model_state(
    state: State<'_, DesktopState>,
    request: UpdateSessionModelStateRequest,
) -> Result<RunRecord, String> {
    state.update_session_model_state(request).map_err(err_str)
}

#[tauri::command]
pub fn set_default_jev_guard_mode(
    state: State<'_, DesktopState>,
    mode: String,
) -> Result<String, String> {
    state.set_default_jev_guard_mode(&mode).map_err(err_str)
}

#[tauri::command]
pub fn get_run_observability(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<RunObservabilityDto, String> {
    state
        .get_run_observability(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn sync_cyberstrike_pack(
    state: State<'_, DesktopState>,
    source_dir: String,
    link_into_library: Option<bool>,
) -> Result<SyncPackSummary, String> {
    state
        .sync_cyberstrike_pack(&source_dir, link_into_library.unwrap_or(false))
        .map_err(err_str)
}

#[tauri::command]
pub fn list_security_tools(state: State<'_, DesktopState>) -> Vec<SecurityToolStatus> {
    state.list_security_tools()
}

#[tauri::command]
pub async fn refresh_security_tools(
    state: State<'_, DesktopState>,
) -> Result<Vec<SecurityToolStatus>, String> {
    Ok(state.refresh_security_tools().await)
}

#[tauri::command]
pub async fn upsert_custom_tool(
    state: State<'_, DesktopState>,
    spec: SecurityToolSpec,
) -> Result<Vec<SecurityToolStatus>, String> {
    state.upsert_custom_tool(spec).await.map_err(err_str)
}

#[tauri::command]
pub fn list_mcp_templates(state: State<'_, DesktopState>) -> Vec<McpServerConfig> {
    state.list_mcp_templates()
}

#[tauri::command]
pub async fn probe_mcp_server(
    state: State<'_, DesktopState>,
    server: McpServerConfig,
) -> Result<McpProbeResultDto, String> {
    Ok(state.probe_mcp_server(server).await)
}

#[tauri::command]
pub fn upsert_mcp_server(
    state: State<'_, DesktopState>,
    server: McpServerConfig,
) -> Result<Vec<McpServerConfig>, String> {
    state.upsert_mcp_server(server).map_err(err_str)
}

#[tauri::command]
pub fn delete_mcp_server(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<Vec<McpServerConfig>, String> {
    state.delete_mcp_server(&name).map_err(err_str)
}

#[tauri::command]
pub fn propose_skill_opt(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: Option<String>,
    skill_name: String,
    skill_md_path: Option<String>,
) -> Result<SkillOptProposal, String> {
    state
        .propose_skill_opt(
            &PathBuf::from(workspace_path),
            run_id.as_deref(),
            &skill_name,
            skill_md_path.as_deref(),
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn list_skill_opt_proposals(
    state: State<'_, DesktopState>,
    status: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<SkillOptProposal>, String> {
    state
        .list_skill_opt_proposals(status.as_deref(), limit.unwrap_or(50))
        .map_err(err_str)
}

#[tauri::command]
pub fn approve_skill_opt(
    state: State<'_, DesktopState>,
    proposal_id: String,
) -> Result<SkillOptProposal, String> {
    state.approve_skill_opt(&proposal_id).map_err(err_str)
}

#[tauri::command]
pub fn reject_skill_opt(
    state: State<'_, DesktopState>,
    proposal_id: String,
    reason: String,
) -> Result<SkillOptProposal, String> {
    state.reject_skill_opt(&proposal_id, &reason).map_err(err_str)
}

#[tauri::command]
pub async fn search_online_skills(
    state: State<'_, DesktopState>,
    query: String,
) -> Result<Vec<OnlineSkillCandidateDto>, String> {
    Ok(state.search_online_skills(&query).await)
}

#[tauri::command]
pub fn upload_skill_archive(
    state: State<'_, DesktopState>,
    file_name: String,
    content_base64: String,
) -> Result<SyncPackSummary, String> {
    state
        .upload_skill_archive(&file_name, &content_base64)
        .map_err(err_str)
}

#[tauri::command]
pub async fn dispatch_to_agent(
    state: State<'_, DesktopState>,
    agent_id: String,
    prompt: String,
    workspace_path: Option<String>,
    model_override: Option<String>,
) -> Result<AgentDispatchResultDto, String> {
    let ws_pb = workspace_path.map(PathBuf::from);
    state
        .dispatch_to_agent(
            &agent_id,
            &prompt,
            ws_pb.as_deref(),
            model_override.as_deref(),
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn get_run_context_usage(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    max_ctx: Option<usize>,
) -> Result<RunContextUsage, String> {
    state
        .get_run_context_usage(&PathBuf::from(workspace_path), &run_id, max_ctx.unwrap_or(262_144))
        .map_err(err_str)
}

#[tauri::command]
pub fn compact_run_context(
    app: AppHandle,
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    max_ctx: Option<usize>,
) -> Result<CompactRunResultDto, String> {
    let res = state
        .compact_run_context(&PathBuf::from(workspace_path), &run_id, max_ctx.unwrap_or(262_144))
        .map_err(err_str)?;
    let _ = app.emit("handler://context-updated", &res.usage);
    Ok(res)
}

#[tauri::command]
pub fn export_run_writeup(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
) -> Result<ExportWriteupDto, String> {
    state
        .export_run_writeup(&PathBuf::from(workspace_path), &run_id)
        .map_err(err_str)
}

#[tauri::command]
pub fn upsert_routing_group(
    state: State<'_, DesktopState>,
    request: UpsertRoutingGroupRequest,
) -> Result<Vec<GroupTelemetry>, String> {
    state.upsert_routing_group(request).map_err(err_str)
}

#[tauri::command]
pub fn delete_routing_group(
    state: State<'_, DesktopState>,
    group_name: String,
) -> Result<Vec<GroupTelemetry>, String> {
    state.delete_routing_group(&group_name).map_err(err_str)
}

#[tauri::command]
pub fn list_secret_assets(state: State<'_, DesktopState>) -> Vec<SecretAssetDto> {
    state.list_secret_assets()
}

#[tauri::command]
pub fn delete_secret_key(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<Vec<SecretAssetDto>, String> {
    state.delete_secret_key(&name).map_err(err_str)
}

#[tauri::command]
pub fn get_privacy_config(state: State<'_, DesktopState>) -> PrivacyConfigDto {
    state.get_privacy_config()
}

#[tauri::command]
pub fn update_privacy_config(
    state: State<'_, DesktopState>,
    config: PrivacyConfigDto,
) -> Result<PrivacyConfigDto, String> {
    state.update_privacy_config(config).map_err(err_str)
}

#[tauri::command]
pub fn get_about_info(state: State<'_, DesktopState>) -> AboutInfoDto {
    state.get_about_info()
}

#[tauri::command]
pub fn update_updater_settings(
    state: State<'_, DesktopState>,
    settings: UpdaterSettingsDto,
) -> Result<UpdaterSettingsDto, String> {
    state.update_updater_settings(settings).map_err(err_str)
}

#[tauri::command]
pub async fn check_for_updates(
    state: State<'_, DesktopState>,
) -> Result<UpdateCheckResultDto, String> {
    Ok(state.check_for_updates().await)
}

#[tauri::command]
pub async fn download_release_update(
    app: AppHandle,
    state: State<'_, DesktopState>,
    download_url: String,
    asset_name: String,
    version: String,
) -> Result<String, String> {
    state
        .download_release_update(Some(app), &download_url, &asset_name, &version)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn open_local_path(state: State<'_, DesktopState>, path: String) -> Result<(), String> {
    state.open_local_path(&path).map_err(err_str)
}

#[tauri::command]
pub fn open_external_url(state: State<'_, DesktopState>, url: String) -> Result<(), String> {
    state.open_external_url(&url).map_err(err_str)
}

#[tauri::command]
pub fn disconnect_agent_gateway(
    state: State<'_, DesktopState>,
    agent_id: String,
) -> Result<Vec<ExternalAgentStatusDto>, String> {
    state.disconnect_agent_gateway(&agent_id).map_err(err_str)
}

#[tauri::command]
pub fn list_hosts(state: State<'_, DesktopState>) -> Vec<crate::hosts::HostOverviewDto> {
    state.list_hosts()
}

#[tauri::command]
pub fn upsert_ssh_host(
    state: State<'_, DesktopState>,
    request: crate::hosts::UpsertSshHostRequest,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.upsert_ssh_host(request).map_err(err_str)
}

#[tauri::command]
pub async fn delete_ssh_host(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.delete_ssh_host(&host_id).await.map_err(err_str)
}

#[tauri::command]
pub fn set_default_host(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.set_default_host(&host_id).map_err(err_str)
}

#[tauri::command]
pub async fn get_host_telemetry(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<crate::hosts::HostTelemetryDto, String> {
    Ok(state.get_host_telemetry(&host_id).await)
}

#[tauri::command]
pub async fn exec_host_terminal_command(
    state: State<'_, DesktopState>,
    host_id: String,
    command: String,
) -> Result<crate::hosts::HostTerminalExecResultDto, String> {
    state
        .exec_host_terminal_command(&host_id, &command)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn open_host_pty_session(
    app: AppHandle,
    state: State<'_, DesktopState>,
    host_id: String,
    cols: u16,
    rows: u16,
) -> Result<crate::host_pty::HostPtyOpenResultDto, String> {
    let app_out = app.clone();
    let app_exit = app;
    state
        .open_host_pty_session(
            &host_id,
            cols,
            rows,
            move |ev| {
                let _ = app_out.emit("handler://host-pty-output", &ev);
            },
            move |ev| {
                let _ = app_exit.emit("handler://host-pty-exit", &ev);
            },
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn write_host_pty(
    state: State<'_, DesktopState>,
    host_id: String,
    data: String,
) -> Result<(), String> {
    state.write_host_pty(&host_id, &data).map_err(err_str)
}

#[tauri::command]
pub fn resize_host_pty(
    state: State<'_, DesktopState>,
    host_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    state.resize_host_pty(&host_id, cols, rows).map_err(err_str)
}

#[tauri::command]
pub fn close_host_pty_session(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<(), String> {
    state.close_host_pty_session(&host_id).map_err(err_str)
}

#[tauri::command]
pub fn detect_windows_shells(
    state: State<'_, DesktopState>,
) -> Vec<handler_runner::WindowsShellAvailability> {
    state.detect_windows_shells()
}

#[tauri::command]
pub fn get_host_pool_config(state: State<'_, DesktopState>) -> crate::state::HostPoolConfigDto {
    state.get_host_pool_config()
}

#[tauri::command]
pub fn set_windows_shell(
    state: State<'_, DesktopState>,
    shell: String,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.set_windows_shell(&shell).map_err(err_str)
}

#[tauri::command]
pub fn set_wsl_as_host_enabled(
    state: State<'_, DesktopState>,
    enabled: bool,
) -> Result<crate::state::HostPoolConfigDto, String> {
    state.set_wsl_as_host_enabled(enabled).map_err(err_str)
}

#[tauri::command]
pub fn list_wsl_distros(state: State<'_, DesktopState>) -> handler_runner::WslProbeReport {
    state.list_wsl_distros()
}

#[tauri::command]
pub fn upsert_wsl_host(
    state: State<'_, DesktopState>,
    request: crate::hosts::UpsertWslHostRequest,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.upsert_wsl_host(request).map_err(err_str)
}

#[tauri::command]
pub async fn delete_wsl_host(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.delete_wsl_host(&host_id).await.map_err(err_str)
}

#[tauri::command]
pub async fn start_wsl_host(
    state: State<'_, DesktopState>,
    host_id: String,
) -> Result<Vec<crate::hosts::HostOverviewDto>, String> {
    state.start_wsl_host(&host_id).await.map_err(err_str)
}

#[tauri::command]
pub fn kb_get_state(state: State<'_, DesktopState>) -> Result<handler_mcp::KbStateDto, String> {
    state.kb_get_state().map_err(err_str)
}

#[tauri::command]
pub fn kb_set_root(
    state: State<'_, DesktopState>,
    root_path: String,
) -> Result<handler_mcp::KbRebuildReport, String> {
    state.kb_set_root(&root_path).map_err(err_str)
}

#[tauri::command]
pub fn kb_list_entries(
    state: State<'_, DesktopState>,
    category: Option<String>,
    tag: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<handler_mcp::KbEntrySummary>, String> {
    state
        .kb_list_entries(category.as_deref(), tag.as_deref(), limit.unwrap_or(150))
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_search(
    state: State<'_, DesktopState>,
    query: String,
    category: Option<String>,
    tags: Option<Vec<String>>,
    limit: Option<usize>,
) -> Result<Vec<handler_mcp::KbSearchHit>, String> {
    state
        .kb_search(&query, category.as_deref(), tags.as_deref(), limit.unwrap_or(20))
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_read(
    state: State<'_, DesktopState>,
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<handler_mcp::KbReadResult, String> {
    state
        .kb_read(&path, offset.unwrap_or(0), limit.unwrap_or(24_000))
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_create(
    state: State<'_, DesktopState>,
    category: String,
    title: String,
    tags: Vec<String>,
    content: String,
    subpath: Option<String>,
) -> Result<handler_mcp::KbEntrySummary, String> {
    state
        .kb_create(&category, &title, &tags, &content, subpath.as_deref())
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_update(
    state: State<'_, DesktopState>,
    path: String,
    content: Option<String>,
    tags: Option<Vec<String>>,
) -> Result<handler_mcp::KbEntrySummary, String> {
    state
        .kb_update(&path, content.as_deref(), tags.as_deref())
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_delete(
    state: State<'_, DesktopState>,
    path: String,
    soft_delete: Option<bool>,
) -> Result<serde_json::Value, String> {
    state
        .kb_delete(&path, soft_delete.unwrap_or(true))
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_rebuild_index(
    state: State<'_, DesktopState>,
    rebuild_offline_html: Option<bool>,
) -> Result<handler_mcp::KbRebuildReport, String> {
    state
        .kb_rebuild_index(rebuild_offline_html.unwrap_or(false))
        .map_err(err_str)
}

#[tauri::command]
pub fn memory_list(
    state: State<'_, DesktopState>,
    scope: Option<String>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<handler_brain::SharedMemoryRecord>, String> {
    state
        .memory_list(scope.as_deref(), project_id.as_deref(), limit.unwrap_or(50))
        .map_err(err_str)
}

#[tauri::command]
pub async fn memory_search(
    state: State<'_, DesktopState>,
    query: String,
    scope: Option<String>,
    kind: Option<String>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<handler_brain::SharedMemorySearchHit>, String> {
    state
        .memory_search(
            &query,
            scope.as_deref(),
            kind.as_deref(),
            project_id.as_deref(),
            limit.unwrap_or(20),
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn memory_read(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<handler_brain::MemoryReadStatus, String> {
    state.memory_read(&slug).map_err(err_str)
}

#[tauri::command]
pub fn memory_write(
    state: State<'_, DesktopState>,
    request: crate::state::SharedMemoryWriteDto,
) -> Result<handler_brain::SharedMemoryRecord, String> {
    state.memory_write(request).map_err(err_str)
}

#[tauri::command]
pub fn memory_delete(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<bool, String> {
    state.memory_delete(&slug).map_err(err_str)
}

#[tauri::command]
pub fn memory_link(
    state: State<'_, DesktopState>,
    from_slug: String,
    to_slug: String,
) -> Result<Vec<String>, String> {
    state.memory_link(&from_slug, &to_slug).map_err(err_str)
}

#[tauri::command]
pub fn memory_get_embedding_config(
    state: State<'_, DesktopState>,
) -> handler_brain::EmbeddingConfig {
    state.memory_get_embedding_config()
}

#[tauri::command]
pub fn memory_update_embedding_config(
    state: State<'_, DesktopState>,
    config: handler_brain::EmbeddingConfig,
) -> Result<handler_brain::EmbeddingConfig, String> {
    state.memory_update_embedding_config(config).map_err(err_str)
}

#[tauri::command]
pub fn read_project_instructions(
    state: State<'_, DesktopState>,
    workspace_path: String,
) -> Result<crate::state::ProjectInstructionsDto, String> {
    state
        .read_project_instructions(&workspace_path)
        .map_err(err_str)
}

#[tauri::command]
pub fn write_project_instructions(
    state: State<'_, DesktopState>,
    workspace_path: String,
    content: String,
) -> Result<crate::state::ProjectInstructionsDto, String> {
    state
        .write_project_instructions(&workspace_path, &content)
        .map_err(err_str)
}

#[tauri::command]
pub fn answer_permission(
    state: State<'_, DesktopState>,
    request_id: String,
    decision: crate::state::PermissionDecisionKind,
) -> Result<(), String> {
    state
        .answer_permission(&request_id, decision)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_orchestration_runs(
    state: State<'_, DesktopState>,
    limit: Option<usize>,
) -> Result<Vec<handler_core::OrchestrationRun>, String> {
    state
        .list_orchestration_runs(limit.unwrap_or(50))
        .map_err(err_str)
}

#[tauri::command]
pub fn list_subagents(
    state: State<'_, DesktopState>,
    run_id: Option<String>,
) -> Result<Vec<crate::state::SubagentSummaryDto>, String> {
    state.list_subagents(run_id.as_deref()).map_err(err_str)
}

#[tauri::command]
pub fn get_subagent_parts(
    state: State<'_, DesktopState>,
    dispatch_id: String,
) -> Result<crate::state::SubagentPartsDto, String> {
    state.get_subagent_parts(&dispatch_id).map_err(err_str)
}

#[tauri::command]
pub fn list_pending_gates(
    state: State<'_, DesktopState>,
    run_id: Option<String>,
) -> Result<Vec<handler_core::OrchestrationGate>, String> {
    state
        .list_pending_gates(run_id.as_deref())
        .map_err(err_str)
}

#[tauri::command]
pub fn resolve_decision_gate(
    state: State<'_, DesktopState>,
    request: crate::state::ResolveGateRequest,
) -> Result<handler_core::OrchestrationGate, String> {
    state.resolve_decision_gate(request).map_err(err_str)
}

#[tauri::command]
pub fn list_builtin_skill_catalog(
    state: State<'_, DesktopState>,
) -> Vec<crate::state::BuiltinSkillCatalogItem> {
    state.list_builtin_skill_catalog()
}

#[tauri::command]
pub fn signal_frontend_ready(window: WebviewWindow) -> Result<(), String> {
    let _ = window.show();
    let _ = window.set_focus();
    Ok(())
}

// ---- Scoped PTY (Conversation Workspace Terminal + Docker Container Terminal) ----

#[tauri::command]
pub fn open_scoped_pty_session(
    app: AppHandle,
    state: State<'_, DesktopState>,
    session_key: String,
    host_id: String,
    cwd: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<crate::host_pty::HostPtyOpenResultDto, String> {
    let wsl_distro = {
        let cfg = state.config.lock().unwrap_or_else(|e| e.into_inner());
        cfg.shell.wsl_distro.clone()
    };
    let cwd_pb = cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let app_out = app.clone();
    let app_exit = app;
    state
        .host_pty
        .open_scoped_or_attach(
            &session_key,
            &host_id,
            cwd_pb.as_deref(),
            None,
            cols.unwrap_or(100),
            rows.unwrap_or(28),
            &state.handler_home(),
            state.gateway.secrets.as_ref(),
            &wsl_distro,
            move |ev| {
                let _ = app_out.emit("handler://host-pty-output", ev);
            },
            move |ev| {
                let _ = app_exit.emit("handler://host-pty-exit", ev);
            },
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn read_workspace_file(
    state: State<'_, DesktopState>,
    workspace_path: String,
    rel_path: String,
    max_bytes: Option<usize>,
) -> Result<EvidencePreviewDto, String> {
    state
        .read_workspace_file(
            &PathBuf::from(workspace_path),
            &rel_path,
            max_bytes.unwrap_or(131_072),
        )
        .map_err(err_str)
}

// ---- Skills Center v2 Commands ----

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn skills_list(
    state: State<'_, DesktopState>,
    query: Option<String>,
    category: Option<String>,
    stage: Option<String>,
    env_filter: Option<String>,
    installed_only: Option<bool>,
    featured_only: Option<bool>,
    offline_only: Option<bool>,
) -> Result<crate::state::SkillListResponseDto, String> {
    state
        .skills_list_v2(
            query.as_deref(),
            category.as_deref(),
            stage.as_deref(),
            env_filter.as_deref(),
            installed_only.unwrap_or(false),
            featured_only.unwrap_or(false),
            offline_only.unwrap_or(false),
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn skills_get_detail(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<crate::state::SkillDetailDto, String> {
    state.skills_get_detail(&slug).map_err(err_str)
}

#[tauri::command]
pub fn skills_read_file(
    state: State<'_, DesktopState>,
    slug: String,
    rel_path: String,
) -> Result<crate::state::SkillFileContentDto, String> {
    state.skills_read_file(&slug, &rel_path).map_err(err_str)
}

#[tauri::command]
pub fn skills_install(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<crate::state::SkillListItemDto, String> {
    state.skills_install_builtin(&slug).map_err(err_str)
}

#[tauri::command]
pub fn skills_set_enabled(
    state: State<'_, DesktopState>,
    slug: String,
    enabled: bool,
) -> Result<crate::state::SkillListItemDto, String> {
    state.skills_set_enabled(&slug, enabled).map_err(err_str)
}

#[tauri::command]
pub fn skills_uninstall(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<bool, String> {
    state.skills_uninstall(&slug).map_err(err_str)
}

#[tauri::command]
pub fn skills_audit_one(
    state: State<'_, DesktopState>,
    slug: String,
) -> Result<crate::state::SkillSecurityAuditDto, String> {
    state.skills_audit_one(&slug).map_err(err_str)
}

#[tauri::command]
pub async fn skills_sh_search(
    state: State<'_, DesktopState>,
    query: String,
) -> Result<Vec<crate::state::SkillsShCandidateDto>, String> {
    state.skills_sh_search(&query).await.map_err(err_str)
}

#[tauri::command]
pub async fn skills_sh_install(
    state: State<'_, DesktopState>,
    source: String,
    skill_id: String,
    display_name: Option<String>,
) -> Result<crate::state::SkillDetailDto, String> {
    state
        .skills_sh_install(&source, &skill_id, display_name.as_deref())
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn list_kali_tool_packs(
    state: State<'_, DesktopState>,
) -> Vec<crate::state::KaliToolPackDto> {
    state.list_kali_tool_packs()
}

#[tauri::command]
pub async fn install_security_tool(
    state: State<'_, DesktopState>,
    tool_id: String,
    preferred_channel: Option<String>,
) -> Result<crate::state::ToolInstallResultDto, String> {
    state
        .install_security_tool(&tool_id, preferred_channel.as_deref())
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn install_kali_tool_pack(
    state: State<'_, DesktopState>,
    pack_id: String,
    selected_ids: Vec<String>,
) -> Result<crate::state::ToolInstallResultDto, String> {
    state
        .install_kali_tool_pack(&pack_id, selected_ids)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn mcp_bus_get_state(
    state: State<'_, DesktopState>,
) -> Result<crate::state::McpBusStateDto, String> {
    state.mcp_bus_get_state().map_err(err_str)
}

#[tauri::command]
pub fn mcp_router_toggle(
    state: State<'_, DesktopState>,
    enabled: bool,
    mode: Option<String>,
) -> Result<crate::state::McpBusStateDto, String> {
    state
        .mcp_router_toggle(enabled, mode.as_deref())
        .map_err(err_str)
}

#[tauri::command]
pub fn mcp_library_toggle(
    state: State<'_, DesktopState>,
    id: String,
    enabled: bool,
) -> Result<crate::state::McpBusStateDto, String> {
    state.mcp_library_toggle(&id, enabled).map_err(err_str)
}

#[tauri::command]
pub fn mcp_library_set_agents(
    state: State<'_, DesktopState>,
    id: String,
    allowed_agents: Vec<String>,
) -> Result<crate::state::McpBusStateDto, String> {
    state
        .mcp_library_set_agents(&id, allowed_agents)
        .map_err(err_str)
}

#[tauri::command]
pub async fn mcp_library_probe(
    state: State<'_, DesktopState>,
    id: String,
) -> Result<crate::state::McpLibraryProbeResultDto, String> {
    state.mcp_library_probe(&id).await.map_err(err_str)
}

#[tauri::command]
pub fn mcp_library_delete(
    state: State<'_, DesktopState>,
    id: String,
) -> Result<crate::state::McpBusStateDto, String> {
    state.mcp_library_delete(&id).map_err(err_str)
}

#[tauri::command]
pub fn mcp_library_update(
    state: State<'_, DesktopState>,
    req: crate::state::McpLibraryUpdateRequest,
) -> Result<crate::state::McpBusStateDto, String> {
    state.mcp_library_update(req).map_err(err_str)
}

#[tauri::command]
pub async fn mcp_library_switch_docker(
    state: State<'_, DesktopState>,
    id: String,
    use_docker: bool,
    pull_image: Option<bool>,
) -> Result<crate::state::McpBusStateDto, String> {
    state
        .mcp_library_switch_docker(&id, use_docker, pull_image.unwrap_or(true))
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn mcp_preflight_discover(
    state: State<'_, DesktopState>,
    id: String,
) -> Result<crate::state::McpPreflightCheckDto, String> {
    state.mcp_preflight_discover(&id).map_err(err_str)
}

#[tauri::command]
pub async fn mcp_install_discover(
    state: State<'_, DesktopState>,
    req: crate::state::McpInstallDiscoverRequest,
) -> Result<crate::state::McpBusStateDto, String> {
    state.mcp_install_discover(req).await.map_err(err_str)
}

#[tauri::command]
pub fn skills_trigger_opt(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: Option<String>,
    slug: String,
) -> Result<handler_brain::SkillOptProposal, String> {
    let detail = state.skills_get_detail(&slug).map_err(err_str)?;
    state
        .propose_skill_opt(
            &PathBuf::from(workspace_path),
            run_id.as_deref(),
            &detail.item.slug,
            Some(&detail.item.skill_md_path),
        )
        .map_err(err_str)
}

// ---- Docker Workbench Commands ----

#[tauri::command]
pub fn docker_get_overview(
    state: State<'_, DesktopState>,
) -> Result<handler_mcp::DockerOverviewDto, String> {
    state.docker_get_overview().map_err(err_str)
}

#[tauri::command]
pub fn docker_set_work_root(
    state: State<'_, DesktopState>,
    new_root: String,
) -> Result<String, String> {
    state.docker_set_work_root(&new_root).map_err(err_str)
}

#[tauri::command]
pub fn docker_upsert_slot(
    state: State<'_, DesktopState>,
    request: crate::state::DockerUpsertSlotRequest,
) -> Result<Vec<handler_store::DockerToolSlotRecord>, String> {
    state.docker_upsert_slot(request).map_err(err_str)
}

#[tauri::command]
pub async fn docker_pull_slot_image(
    state: State<'_, DesktopState>,
    image_ref: String,
) -> Result<String, String> {
    state
        .docker_pull_slot_image(&image_ref)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn docker_import_archive(
    app: AppHandle,
    state: State<'_, DesktopState>,
    archive_path: String,
) -> Result<handler_mcp::DockerArchiveImportResult, String> {
    let engine = std::sync::Arc::clone(&state.docker_engine);
    let path_pb = PathBuf::from(archive_path.trim());
    let app_clone = app.clone();
    tokio::task::spawn_blocking(move || {
        engine.import_archive_streaming(&path_pb, move |done, total| {
            let pct = if total > 0 {
                ((done.saturating_mul(100)) / total).min(100) as u8
            } else {
                0
            };
            let _ = app_clone.emit(
                "handler://docker-import-progress",
                serde_json::json!({
                    "done_bytes": done,
                    "total_bytes": total,
                    "percent": pct,
                }),
            );
        })
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn docker_session_start(
    state: State<'_, DesktopState>,
    slot_or_image: String,
    workdir_rel: Option<String>,
    network: Option<String>,
) -> Result<handler_store::DockerSessionRecord, String> {
    state
        .docker_session_start(
            &slot_or_image,
            workdir_rel.as_deref().unwrap_or("."),
            network.as_deref(),
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn docker_session_stop(
    state: State<'_, DesktopState>,
    session_id: String,
) -> Result<serde_json::Value, String> {
    state.docker_session_stop(&session_id).await.map_err(err_str)
}

#[tauri::command]
pub fn docker_open_pty(
    app: AppHandle,
    state: State<'_, DesktopState>,
    session_key: String,
    container_id: Option<String>,
    slot_or_image: Option<String>,
    workdir_rel: Option<String>,
    shell: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<crate::host_pty::HostPtyOpenResultDto, String> {
    let target_shell = shell
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sh")
        .to_string();
    let docker_args: Vec<String> = if let Some(cid) = container_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state
            .docker_engine
            .preflight_for_pty(None)
            .map_err(|e| e.to_string())?;
        vec![
            "exec".to_string(),
            "-it".to_string(),
            cid.to_string(),
            target_shell,
        ]
    } else {
        let slot_str = slot_or_image
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "需要提供 container_id 或 slot_or_image".to_string())?;
        let (_slot_id, image, default_shell) = state
            .docker_engine
            .resolve_slot_or_image(slot_str)
            .map_err(|e| e.to_string())?;
        state
            .docker_engine
            .preflight_for_pty(Some(&image))
            .map_err(|e| e.to_string())?;
        let sh = shell
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_shell)
            .to_string();
        let host_work = handler_mcp::resolve_safe_docker_workdir(
            &state.docker_engine.work_root(),
            workdir_rel.as_deref().unwrap_or("."),
        )
        .map_err(|e| e.to_string())?;
        let clean_host = handler_mcp::strip_unc_prefix(&host_work);
        vec![
            "run".to_string(),
            "--rm".to_string(),
            "-it".to_string(),
            "--label".to_string(),
            "handler.managed=true".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "-v".to_string(),
            format!("{}:/work", clean_host.to_string_lossy()),
            "-w".to_string(),
            "/work".to_string(),
            image,
            sh,
        ]
    };

    let wsl_distro = {
        let cfg = state.config.lock().unwrap_or_else(|e| e.into_inner());
        cfg.shell.wsl_distro.clone()
    };
    let app_out = app.clone();
    let app_exit = app;
    state
        .host_pty
        .open_scoped_or_attach(
            &session_key,
            "host_local",
            None,
            Some(docker_args),
            cols.unwrap_or(100),
            rows.unwrap_or(28),
            &state.handler_home(),
            state.gateway.secrets.as_ref(),
            &wsl_distro,
            move |ev| {
                let _ = app_out.emit("handler://host-pty-output", ev);
            },
            move |ev| {
                let _ = app_exit.emit("handler://host-pty-exit", ev);
            },
        )
        .map_err(err_str)
}

#[tauri::command]
pub async fn docker_kill_container(
    state: State<'_, DesktopState>,
    container_id: String,
) -> Result<(), String> {
    state
        .docker_kill_container(&container_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn docker_remove_image(
    state: State<'_, DesktopState>,
    image_ref: String,
) -> Result<(), String> {
    state.docker_remove_image(&image_ref).await.map_err(err_str)
}

// ---- KB v2 & CVE MCP Settings Commands ----

#[tauri::command]
pub fn kb_get_tree(
    state: State<'_, DesktopState>,
    rel_dir: Option<String>,
    depth: Option<usize>,
) -> Result<Vec<handler_mcp::KbTreeNode>, String> {
    state
        .kb_get_tree(rel_dir.as_deref(), depth.unwrap_or(4))
        .map_err(err_str)
}

#[tauri::command]
pub fn kb_paste_image(
    state: State<'_, DesktopState>,
    doc_rel_path: String,
    ext: Option<String>,
    content_base64: String,
) -> Result<String, String> {
    state
        .kb_paste_image(&doc_rel_path, ext.as_deref().unwrap_or("png"), &content_base64)
        .map_err(err_str)
}

#[tauri::command]
pub fn cve_get_settings(state: State<'_, DesktopState>) -> crate::state::CveSettingsDto {
    state.cve_get_settings()
}

#[tauri::command]
pub fn cve_set_settings(
    state: State<'_, DesktopState>,
    request: crate::state::UpdateCveSettingsRequest,
) -> Result<crate::state::CveSettingsDto, String> {
    state.cve_set_settings(request).map_err(err_str)
}

#[tauri::command]
pub fn write_workspace_file(
    state: State<'_, DesktopState>,
    workspace_path: String,
    rel_path: String,
    content: String,
) -> Result<WorkspaceFileDto, String> {
    state
        .write_workspace_file(&PathBuf::from(workspace_path), &rel_path, &content)
        .map_err(err_str)
}

#[tauri::command]
pub fn create_workspace_entry(
    state: State<'_, DesktopState>,
    workspace_path: String,
    rel_path: String,
    is_dir: bool,
) -> Result<WorkspaceFileDto, String> {
    state
        .create_workspace_entry(&PathBuf::from(workspace_path), &rel_path, is_dir)
        .map_err(err_str)
}

#[tauri::command]
pub fn read_about_file(
    state: State<'_, DesktopState>,
    kind: String,
) -> Result<(String, String), String> {
    state.read_about_file(&kind).map_err(err_str)
}

#[tauri::command]
pub fn save_about_file(
    state: State<'_, DesktopState>,
    kind: String,
    content: String,
) -> Result<String, String> {
    state.save_about_file(&kind, &content).map_err(err_str)
}

#[tauri::command]
pub fn update_about_paths(
    state: State<'_, DesktopState>,
    config_dir: Option<String>,
    config_path: Option<String>,
    log_file_path: Option<String>,
) -> Result<AboutInfoDto, String> {
    state
        .update_about_paths(config_dir, config_path, log_file_path)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_run_background_tasks(
    state: State<'_, DesktopState>,
    run_id: String,
) -> Result<Vec<crate::state::BackgroundTaskDto>, String> {
    Ok(state.list_run_background_tasks(&run_id))
}

#[tauri::command]
pub fn start_run_background_task(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    host_env: Option<String>,
    title: Option<String>,
    command: String,
    timeout_secs: Option<u64>,
) -> Result<crate::state::BackgroundTaskDto, String> {
    let ws = handler_core::Workspace::open(&PathBuf::from(&workspace_path)).map_err(err_str)?;
    state
        .spawn_background_shell_task(
            &ws,
            &run_id,
            host_env.as_deref().unwrap_or("wsl_kali"),
            title.as_deref(),
            &command,
            timeout_secs,
        )
        .map_err(err_str)
}

#[tauri::command]
pub fn get_background_task_output(
    state: State<'_, DesktopState>,
    task_id: String,
) -> Result<String, String> {
    state.get_background_task_output(&task_id).map_err(err_str)
}

#[tauri::command]
pub fn cancel_background_task(
    state: State<'_, DesktopState>,
    task_id: String,
) -> Result<(), String> {
    state.cancel_background_task(&task_id).map_err(err_str)
}

#[tauri::command]
pub fn inject_run_user_message(
    state: State<'_, DesktopState>,
    workspace_path: String,
    run_id: String,
    content: String,
) -> Result<crate::state::InjectedUserMessageDto, String> {
    state
        .inject_run_user_message(&PathBuf::from(&workspace_path), &run_id, &content)
        .map_err(err_str)
}

#[tauri::command]
pub fn list_pending_user_injections(
    state: State<'_, DesktopState>,
    run_id: String,
) -> Result<Vec<crate::state::InjectedUserMessageDto>, String> {
    Ok(state.list_pending_user_injections(&run_id))
}
