use std::collections::{BTreeMap, HashMap};

use handler_brain::{
    ExperienceCard, SkillLibraryState, SkillOptProposal, SkillSearchResult, SyncPackSummary,
};
use handler_collab::TeamRoomStatus;
use handler_core::{
    CompactionAnchor, GraphEdge, GraphNode, McpServerConfig, RunContextUsage, RunMode,
    SkillIndexEntry, VerdictStatus,
};
use handler_gateway::{GroupTelemetry, SecretStore};
use handler_judge::HttpDiffEvidence;
use handler_mcp::NamespacedTool;
use handler_runner::{SecurityToolSpec, SecurityToolStatus};
use handler_store::MissingSkillRecord;
use handler_swarm::StepStreamItem;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayStatusDto {
    pub listen: String,
    pub running: bool,
    pub egress_locked: bool,
    pub privacy_masking: bool,
    pub secret_store: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSummaryDto {
    pub slug: String,
    pub display_name: String,
    pub path: String,
    pub source_dir: Option<String>,
    pub default_host: Option<String>,
    pub hidden: bool,
    pub sort_order: i64,
    pub created_at: String,
    pub run_count: usize,
    #[serde(default)]
    pub is_standalone: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneRunItemDto {
    pub run: handler_core::RunRecord,
    pub workspace_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineSkillCandidateDto {
    pub name: String,
    pub full_name: String,
    pub description: String,
    pub url: String,
    pub stars: u64,
    pub category: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDispatchResultDto {
    pub agent_id: String,
    pub command_preview: String,
    pub gateway_endpoint: String,
    pub env_preview: BTreeMap<String, String>,
    pub exit_code: Option<i32>,
    pub output: String,
    pub used_live_cli: bool,
    #[serde(default)]
    pub steps: Vec<StepStreamItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_outcome: Option<handler_core::LaneOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_record: Option<handler_core::ProcessTerminationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEnvironmentDto {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub exec_env: String,
    pub status: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeChainItemDto {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub detail: String,
    pub max_output_tokens: u32,
    pub cross_vote: bool,
    pub api_url: String,
    pub model: String,
    pub api_key_ref: String,
    pub has_secret: bool,
    pub routing_group: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertJudgeEntryRequest {
    pub name: String,
    pub kind: String, // "type_safe_jev" | "general_llm" | "local"
    pub enabled: bool,
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_ref: Option<String>,
    #[serde(default)]
    pub routing_group: String,
    #[serde(default = "default_judge_tokens")]
    pub max_output_tokens: u32,
    #[serde(default)]
    pub cross_vote: bool,
    #[serde(default = "default_local_proto")]
    pub protocol: String,
}

fn default_judge_tokens() -> u32 {
    8192
}

fn default_local_proto() -> String {
    "openai_compat".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeConnectivityResultDto {
    pub name: String,
    pub kind: String,
    pub reachable: bool,
    pub latency_ms: u64,
    pub verdict_sample: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeaponScriptDto {
    pub name: String,
    pub skill_name: String,
    pub category: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalAgentStatusDto {
    pub id: String,
    pub label: String,
    pub binary: String,
    pub installed: bool,
    pub enabled: bool,
    pub exec_env: String,
    pub specialties: Vec<String>,
    pub gateway_capability: String,
    pub gateway_bound: bool,
    pub bound_model: Option<String>,
    pub gateway_endpoint: String,
    pub config_snippet: String,
    pub version: Option<String>,
    pub is_custom: bool,
    #[serde(default)]
    pub wiring_mode: String,
    #[serde(default)]
    pub drift_status: String,
    #[serde(default)]
    pub has_stash: bool,
    #[serde(default)]
    pub magpie_detected: bool,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub install_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_matrix: Option<handler_core::ExternalAgentCapabilityMatrix>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomExternalAgentSpec {
    pub id: String,
    pub label: String,
    pub binary: String,
    pub exec_env: String,
    #[serde(default)]
    pub specialties: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentGatewayBindingDisk {
    pub bound: bool,
    pub model: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub wiring_mode: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentGatewayStateDisk {
    #[serde(default)]
    pub bindings: BTreeMap<String, AgentGatewayBindingDisk>,
    #[serde(default)]
    pub custom_agents: Vec<CustomExternalAgentSpec>,
    #[serde(default)]
    pub custom_tools: Vec<SecurityToolSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigureAgentGatewayRequest {
    pub agent_id: String,
    pub gateway_bound: bool,
    #[serde(default)]
    pub bound_model: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub wiring_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCustomExternalAgentRequest {
    pub id: String,
    pub label: String,
    pub binary: String,
    pub exec_env: String,
    #[serde(default)]
    pub specialties: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpProbeResultDto {
    pub server_name: String,
    pub transport: String,
    pub reachable: bool,
    pub latency_ms: u64,
    pub tools: Vec<NamespacedTool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSkillLibraryConfigRequest {
    pub enable_mode: handler_brain::SkillEnableMode,
    pub router_enabled: bool,
    #[serde(default)]
    pub per_skill_agents: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCustomSkillRequest {
    pub name: String,
    pub category: String,
    pub summary: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub body: String,
    #[serde(default = "default_offline_true")]
    pub offline_ready: bool,
}

fn default_offline_true() -> bool {
    true
}

fn default_work_dir_setting() -> String {
    "~/.handler/workspaces".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralSettingsDto {
    pub gateway_port: u16,
    pub max_concurrency: usize,
    pub default_timeout_secs: u64,
    pub workspace_root: String,
    #[serde(default = "default_work_dir_setting")]
    pub default_work_dir: String,
    pub theme: String,
    pub density: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceFileDto {
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectMetaDto {
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub custom_prompt: String,
    #[serde(default)]
    pub memory_summary: String,
    #[serde(default)]
    pub goal_url: String,
    #[serde(default)]
    pub goal_prompt: String,
    #[serde(default)]
    pub default_model_id: Option<String>,
    #[serde(default)]
    pub default_subagent_model_id: Option<String>,
    #[serde(default)]
    pub default_effort: Option<String>,
    #[serde(default)]
    pub default_context_tier: Option<String>,
    #[serde(default)]
    pub default_mode: Option<String>,
    #[serde(default)]
    pub default_jev_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseNodeRequest {
    pub workspace_path: String,
    pub run_id: String,
    pub node_id: String,
    pub status: VerdictStatus,
    pub reason: String,
    pub confidence: f32,
    pub evidence_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseNodeResultDto {
    pub updated_node: GraphNode,
    pub stale_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSummaryDto {
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    pub protocol: String,
    pub is_local: bool,
    pub api_key_ref: String,
    pub has_secret: bool,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertProviderRequest {
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    #[serde(default)]
    pub protocol: Option<String>,
    pub is_local: bool,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_ref: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchProviderModelsResult {
    pub provider_id: String,
    pub reachable: bool,
    pub latency_ms: u64,
    pub models: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JevConfigDto {
    pub online_jev_enabled: bool,
    pub hard_gate_first: bool,
    pub double_sign_high_severity: bool,
    pub high_severity_score_threshold: f32,
    pub confirm_threshold: f32,
    pub verify_threshold: f32,
    pub api_url: String,
    pub model: String,
    pub api_key_ref: String,
    pub has_api_key: bool,
    pub general_llm_group: String,
    pub general_llm_cross_vote: bool,
    pub local_judge_base_url: String,
    pub local_judge_model: String,
    pub local_judge_protocol: String,
    #[serde(default = "default_jev_guard_mode_str")]
    pub default_jev_guard_mode: String,
}

fn default_jev_guard_mode_str() -> String {
    "request_review".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateJevConfigRequest {
    pub online_jev_enabled: bool,
    pub hard_gate_first: bool,
    pub double_sign_high_severity: bool,
    pub high_severity_score_threshold: f32,
    pub confirm_threshold: f32,
    pub verify_threshold: f32,
    pub api_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_ref: Option<String>,
    pub general_llm_group: String,
    pub general_llm_cross_vote: bool,
    pub local_judge_base_url: String,
    pub local_judge_model: String,
    pub local_judge_protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingGroupMemberInput {
    pub kind: String, // "native_llm" | "cli_agent"
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_member_ctx")]
    pub max_ctx: usize,
    #[serde(default = "default_member_out")]
    pub max_output_tokens: usize,
    #[serde(default)]
    pub adapter: Option<String>,
    #[serde(default)]
    pub exec_env: Option<String>,
    #[serde(default)]
    pub specialties: Vec<String>,
    #[serde(default)]
    pub quota_limit: Option<u64>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub weight: Option<u32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

fn default_member_ctx() -> usize {
    131_072
}

fn default_member_out() -> usize {
    8_192
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertRoutingGroupRequest {
    pub name: String,
    pub strategy: String,
    pub members: Vec<RoutingGroupMemberInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAssetDto {
    pub name: String,
    pub exists_in_vault: bool,
    pub backend: String,
    pub referenced_by: Vec<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfigDto {
    pub enabled: bool,
    pub mask_private_ips: bool,
    pub mask_cookies: bool,
    pub mask_auth_tokens: bool,
    pub mask_private_keys: bool,
    pub mask_internal_domains: bool,
    pub custom_mask_domains: Vec<String>,
    pub custom_mask_terms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopBootstrapState {
    pub runtime_mode: RunMode,
    pub gateway_status: GatewayStatusDto,
    pub workspaces: Vec<WorkspaceSummaryDto>,
    pub skills: Vec<SkillIndexEntry>,
    pub missing_skills: Vec<MissingSkillRecord>,
    pub weapons_scripts: Vec<WeaponScriptDto>,
    pub external_agents: Vec<ExternalAgentStatusDto>,
    pub general_settings: GeneralSettingsDto,
    pub team_status: TeamRoomStatus,
    pub default_execution_mode: String,
    pub default_reasoning_effort: String,
    pub providers: Vec<ProviderSummaryDto>,
    pub jev_config: JevConfigDto,
    pub mcp_servers: Vec<McpServerConfig>,
    pub judge_chain: Vec<JudgeChainItemDto>,
    pub double_sign_high_severity: bool,
    pub routing_groups: Vec<GroupTelemetry>,
    pub host_environments: Vec<HostEnvironmentDto>,
    pub skill_library_state: SkillLibraryState,
    pub total_skills_count: usize,
    pub security_tools: Vec<SecurityToolStatus>,
    pub privacy_config: PrivacyConfigDto,
    pub secret_assets: Vec<SecretAssetDto>,
    pub config_path: String,
    #[serde(default)]
    pub standalone_runs: Vec<StandaloneRunItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidencePreviewDto {
    pub path: String,
    pub exists: bool,
    pub content: String,
    pub truncated: bool,
    pub total_bytes: usize,
    pub http_diff: Option<HttpDiffEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyPreviewDto {
    pub masked: String,
    pub restored: String,
    pub replacements: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverrideVerdictRequest {
    pub workspace_path: String,
    pub run_id: String,
    pub node_id: String,
    pub status: VerdictStatus,
    pub reason: String,
    pub confidence: f32,
    pub evidence_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchHypothesisRequest {
    pub workspace_path: String,
    pub run_id: String,
    pub parent_node_id: String,
    pub title: String,
    pub hypothesis: String,
    pub prompt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchHypothesisResponse {
    pub hypothesis_node: GraphNode,
    pub task_node: GraphNode,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LaunchTaskRequest {
    pub workspace_path: String,
    pub run_id: Option<String>,
    pub target: String,
    pub goal: String,
    pub prompt: String,
    pub group_name: String,
    pub tier: String,
    #[serde(default)]
    pub simulate: bool,
    #[serde(default)]
    pub execution_mode: Option<String>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub subagent: Option<String>,
    #[serde(default)]
    pub context_budget: Option<String>,
    #[serde(default)]
    pub is_standalone: bool,
    #[serde(default)]
    pub client_run_id: Option<String>,
    #[serde(default)]
    pub model_label: Option<String>,
    #[serde(default)]
    pub host_env: Option<String>,
    #[serde(default)]
    pub jev_guard_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchTaskResultDto {
    pub run_id: String,
    pub workspace_path: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDirEntryDto {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistillRunResultDto {
    pub run_id: String,
    pub confirmed_chains_found: usize,
    pub skipped_without_evidence: usize,
    pub cards: Vec<ExperienceCard>,
    pub lesson_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactRunResultDto {
    pub anchor: CompactionAnchor,
    pub usage: RunContextUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportWriteupDto {
    pub writeup_path: String,
    pub markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterSettingsDto {
    pub auto_check: bool,
    pub check_interval_minutes: u32,
    pub channel: String, // "stable" | "prerelease"
    pub auto_download: bool,
    pub mirror_prefix: String,
}

impl Default for UpdaterSettingsDto {
    fn default() -> Self {
        Self {
            auto_check: true,
            check_interval_minutes: 360,
            channel: "stable".to_string(),
            auto_download: false,
            mirror_prefix: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AboutInfoDto {
    pub version: String,
    pub license: String,
    pub repo_url: String,
    pub releases_url: String,
    pub issues_url: String,
    pub config_dir: String,
    pub config_path: String,
    pub log_file_path: String,
    pub gateway_url: String,
    pub updater_settings: UpdaterSettingsDto,
    pub changelog_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResultDto {
    pub status: String, // "up_to_date" | "update_available" | "skipped_offline" | "error"
    pub skipped_offline: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_notes: Option<String>,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub html_url: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDownloadProgressEvent {
    pub version: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: u8,
    pub status: String,
    pub saved_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPoolConfigDto {
    pub windows_shell: String,
    pub wsl_as_host_enabled: bool,
    pub local_hostname: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecisionKind {
    AllowOnce,
    AllowSession,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionRequestEvent {
    pub request_id: String,
    pub run_id: String,
    pub tool_name: String,
    pub preview: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentSummaryDto {
    pub dispatch_id: String,
    pub task_id: String,
    pub run_id: String,
    pub worker_id: Option<String>,
    pub worker_kind: String,
    pub objective: Option<String>,
    pub host_id: String,
    pub model_id: Option<String>,
    pub effort: Option<String>,
    pub status: String,
    pub summary: Option<String>,
    pub duration_ms: i64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentPartsDto {
    pub dispatch_id: String,
    pub worker_id: String,
    pub role: String,
    pub objective: String,
    pub summary: String,
    pub evidence_path: Option<String>,
    pub bounce_count: u8,
    pub steps: Vec<handler_swarm::StepStreamItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveGateRequest {
    pub gate_id: String,
    pub decision: String,
    pub resolver_kind: String,
    pub resolver_actor: String,
    pub note: Option<String>,
    pub evidence_path: Option<String>,
    #[serde(default)]
    pub run_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinSkillCatalogItem {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub requires_bins: Vec<String>,
    #[serde(default)]
    pub missing_bins: Vec<String>,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub installed: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowBoundsDto {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectInstructionsDto {
    pub workspace_path: String,
    pub agents_md_path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedMemoryWriteDto {
    pub slug: Option<String>,
    pub scope: String,
    pub project_id: Option<String>,
    pub agent_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub verdict: Option<String>,
    pub evidence_path: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub human_confirmed: bool,
    #[serde(default)]
    pub strict_gate: bool,
}

// ---- Skills Center v2 DTOs (handler-skill-ui-optimization-guide.md) ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillFileNodeDto {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    #[serde(default)]
    pub children: Vec<SkillFileNodeDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillListItemDto {
    pub slug: String,
    pub title: String,
    pub category: String,
    pub stages: Vec<String>,
    pub summary: String,
    pub triggers: Vec<String>,
    pub source: String, // "builtin" | "local" | "community" | "skills_sh"
    pub author: String,
    #[serde(default)]
    pub author_avatar: Option<String>,
    pub license: String,
    pub version: String,
    pub os_support: Vec<String>,
    pub requires_bins: Vec<String>,
    pub missing_bins: Vec<String>,
    pub examples: Vec<String>,
    pub offline_ready: bool,
    pub installed: bool,
    pub enabled: bool,
    pub featured: bool,
    pub skill_dir: String,
    pub skill_md_path: String,
    pub script_count: usize,
    #[serde(default)]
    pub file_count: usize,
    #[serde(default = "default_audit_status")]
    pub audit_status: String, // "pass" | "warn" | "fail" | "unchecked"
    #[serde(default)]
    pub audit_summary: Option<String>,
}

fn default_audit_status() -> String {
    "unchecked".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillsShCandidateDto {
    pub id: String,
    pub skill_id: String,
    pub name: String,
    pub source: String,
    pub description: String,
    pub installs: u64,
    pub installed: bool,
    pub author_avatar: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillSecurityAuditDto {
    pub slug: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub findings: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillListResponseDto {
    pub items: Vec<SkillListItemDto>,
    pub total_unique: usize,
    pub installed_count: usize,
    pub featured_count: usize,
    pub category_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillDetailDto {
    pub item: SkillListItemDto,
    pub body: String,
    pub file_tree: Vec<SkillFileNodeDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillFileContentDto {
    pub slug: String,
    pub rel_path: String,
    pub content: String,
    pub size_bytes: u64,
    pub language: String,
}

// ---- Docker Workbench & CVE MCP Settings DTOs ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerUpsertSlotRequest {
    pub slot_id: String,
    pub display_name: String,
    pub category: String,
    pub image_ref: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_docker_shell")]
    pub default_shell: String,
    #[serde(default = "default_docker_network")]
    pub default_network: String,
    #[serde(default = "default_true_flag")]
    pub enabled: bool,
}

fn default_docker_shell() -> String {
    "bash".to_string()
}

fn default_docker_network() -> String {
    "none".to_string()
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveSettingsDto {
    pub enabled: bool,
    pub has_nvd_api_key: bool,
    pub has_github_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCveSettingsRequest {
    pub enabled: bool,
    #[serde(default)]
    pub nvd_api_key: Option<String>,
    #[serde(default)]
    pub github_token: Option<String>,
}

// ---- v0.6.1 Skill Import Progress, 6-Dim Session State & Capabilities/Steps DTOs ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillImportProgressEvent {
    pub source: String,
    pub stage: String,
    pub message: String,
    pub percent: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSessionModelStateRequest {
    pub workspace_path: String,
    pub run_id: String,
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
    #[serde(default)]
    pub save_as_project_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDefaultJevModeRequest {
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunObservabilityDto {
    pub run_id: String,
    pub capabilities: Vec<handler_core::SessionCapabilityRecord>,
    pub steps: Vec<handler_core::ExecutionStepRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackgroundTaskDto {
    pub id: String,
    pub run_id: String,
    pub workspace_path: String,
    pub title: String,
    pub kind: String, // "shell" | "subagent" | "mcp" | "docker"
    pub command: String,
    pub status: String, // "running" | "stopping" | "completed" | "stopped" | "failed" | "timed_out" | "unknown"
    pub output_preview: String,
    pub log_path: Option<String>,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_confirmed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackgroundTasksUpdatedEvent {
    pub run_id: String,
    pub tasks: Vec<BackgroundTaskDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentsUpdatedEvent {
    pub run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectedUserMessageDto {
    pub id: String,
    pub run_id: String,
    pub content: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInjectionUpdatedEvent {
    pub run_id: String,
    pub pending: Vec<InjectedUserMessageDto>,
    pub consumed: Option<InjectedUserMessageDto>,
}
