export type RunMode = "offline_solo" | "cluster_src";
export type RunStatus = "running" | "completed" | "aborted";
export type ExecutionMode = "fast" | "solo" | "master_worker" | "swarm";
export type JevGuardMode = "request_review" | "jev_auto_judge" | "turbo";
export type ReasoningEffort = "low" | "medium" | "high" | "xhigh" | "max";
export type ContextWindowSize = "16K" | "32K" | "64K" | "128K" | "256K" | "512K" | "1M";
export type SpaceMode = "personal" | "team";
export type ThemeMode = "dark" | "light" | "system";

export type NodeType =
  | "hypothesis"
  | "micro_task"
  | "action"
  | "evidence"
  | "verdict"
  | "lesson"
  | "capability"
  | "surface"
  | "finding";

export type EdgeRelation =
  | "derives"
  | "tests"
  | "produces"
  | "judged_by"
  | "branches_to"
  | "unlocks"
  | "requires"
  | "verifies";

export type StepKind =
  | "plan"
  | "recon"
  | "action"
  | "exploit"
  | "verify"
  | "pivot"
  | "verdict";

export type CapabilityKind =
  | "credential"
  | "file_read"
  | "file_write"
  | "endpoint"
  | "secret"
  | "rce";

export type VerdictStatus = "confirmed" | "needs_verify" | "rejected";
export type VerificationState =
  | "reported"
  | "artifact_readable"
  | "jev_verified"
  | "needs_reverify";
export type RouteMemberRole = "commander" | "soldier" | "general";
export type ExecutionStatus =
  | "succeeded"
  | "failed"
  | "timed_out"
  | "cancelled"
  | "unknown";
export type CapabilityProbeState = "verified" | "auth_required" | "unsupported" | "unknown";

export interface LaneOutcome {
  status: ExecutionStatus;
  exit_code?: number | null;
  termination_reason?: string | null;
  partial_output?: string | null;
  artifact_paths: string[];
}

export interface ProcessTerminationRecord {
  state: "running" | "stopping" | "stopped" | "unknown";
  exit_code?: number | null;
  ended_at?: string | null;
  last_confirmed_at?: string | null;
  termination_reason?: string | null;
}

export interface ExternalAgentCapabilityMatrix {
  installed: boolean;
  cli_version?: string | null;
  routed: boolean;
  authenticated: CapabilityProbeState;
  verified: CapabilityProbeState;
  session_profile: string;
  supports_session_resume: boolean;
  supports_approval_passthrough: boolean;
  supports_tool_calls: boolean;
  verified_for_version?: string | null;
}

export interface RestoreConfigItem {
  agent_id: string;
  target_path: string;
  backup_path?: string | null;
  status: "restored" | "conflict" | "failed" | string;
  detail: string;
}

export interface McpRestoreReport {
  restored: RestoreConfigItem[];
  conflicts: RestoreConfigItem[];
  failed: RestoreConfigItem[];
}

export interface RunRecord {
  id: string;
  target: string;
  goal: string;
  mode: RunMode;
  model_profile: string;
  status: RunStatus;
  created_at: string;
  title?: string | null;
  pinned?: boolean;
  sort_order?: number;
  model_id?: string | null;
  subagent_model_id?: string | null;
  effort?: string | null;
  context_tier?: string | null;
  execution_mode?: string | null;
  jev_guard_mode?: JevGuardMode | null;
}

export interface GraphNode {
  id: string;
  run_id: string;
  node_type: NodeType;
  title: string;
  summary: string;
  evidence_path?: string | null;
  verdict_status?: VerdictStatus | null;
  confidence?: number | null;
  revision?: number;
  is_stale?: boolean;
  stale_reason?: string | null;
  metadata_json?: string | null;
  parent_node_ids?: string[];
  capability_id?: string | null;
  evidence_sha256?: string | null;
  jev_verdict_id?: string | null;
  verified_at?: string | null;
  verification_state?: VerificationState | null;
  created_at: string;
}

export interface SessionCapabilityRecord {
  id: string;
  session_id: string;
  kind: CapabilityKind;
  label: string;
  detail_json: string;
  source_step_id?: string | null;
  evidence_path: string;
  verified_by_jev: boolean;
  evidence_sha256?: string | null;
  jev_verdict_id?: string | null;
  verified_at?: string | null;
  verification_state?: VerificationState | null;
  created_at: number;
}

export interface ExecutionStepRecord {
  id: string;
  run_id: string;
  global_seq: number;
  phase: string;
  step_kind: StepKind;
  title: string;
  detail: string;
  status: string;
  evidence_path?: string | null;
  node_id?: string | null;
  elapsed_ms?: number | null;
  exit_code?: number | null;
  termination_reason?: string | null;
  created_at: string;
}

export interface RunObservabilityDto {
  run_id: string;
  capabilities: SessionCapabilityRecord[];
  steps: ExecutionStepRecord[];
}

export interface SkillImportProgressEvent {
  source: string;
  stage: string;
  message: string;
  percent: number;
}

export interface UpdateSessionModelStateRequest {
  workspace_path: string;
  run_id: string;
  model_id?: string | null;
  subagent_model_id?: string | null;
  effort?: string | null;
  context_tier?: string | null;
  mode?: string | null;
  jev_guard_mode?: JevGuardMode | null;
  save_as_project_default?: boolean;
}

export interface GraphEdge {
  id: string;
  run_id: string;
  from_node: string;
  to_node: string;
  relation: EdgeRelation;
  created_at: string;
}

export interface CanvasExtractedDatum {
  label: string;
  value: string;
  note?: string;
}

export interface CanvasNodeMeta {
  kind?: "entity" | "data" | "analysis" | "group" | "finding" | "capability" | string;
  original_name?: string;
  semantic_name?: string;
  address?: string;
  raw_pseudocode?: string;
  cleaned_code?: string;
  raw_asm?: string;
  extracted_data?: CanvasExtractedDatum[];
  edge_labels?: Record<string, string>;
  group_id?: string;
  member_ids?: string[];
  collapsed_default?: boolean;
}

export interface ResearchGraph {
  run: RunRecord;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Verdict {
  status: VerdictStatus;
  confidence?: number;
  summary?: string;
  evidence_path?: string;
  next_probe_hint?: string;
  reason?: string;
}

export type GraphEvent =
  | { event: "run_created"; run: RunRecord }
  | { event: "run_status_updated"; run_id: string; status: RunStatus }
  | { event: "node_inserted"; node: GraphNode }
  | {
      event: "verdict_updated";
      run_id: string;
      node_id: string;
      verdict: Verdict;
    }
  | {
      event: "node_revised_stale";
      run_id: string;
      root_node_id: string;
      new_revision: number;
      stale_node_ids: string[];
      reason: string;
    }
  | { event: "edge_inserted"; edge: GraphEdge };

export type SwarmEvent =
  | {
      event: "worker_started";
      worker_id: string;
      task_id: string;
      adapter: string;
      exec_env: string;
    }
  | {
      event: "worker_output";
      worker_id: string;
      task_id: string;
      chunk: string;
    }
  | {
      event: "worker_crashed";
      worker_id: string;
      task_id: string;
      reason: string;
    }
  | {
      event: "worker_restarted";
      worker_id: string;
      task_id: string;
      attempt: number;
      recovery_ms: number;
    }
  | {
      event: "worker_handoff_triggered";
      worker_id: string;
      task_id: string;
      used_tokens: number;
      max_ctx: number;
      handoff_path: string;
    }
  | {
      event: "worker_rate_limited";
      worker_id: string;
      task_id: string;
      from_adapter: string;
      to_adapter: string;
    }
  | {
      event: "task_judged";
      task_id: string;
      run_id: string;
      verdict: Verdict;
      evidence_path: string;
    };

export interface TeamMember {
  member_id: string;
  name: string;
  role: string;
  joined_at: string;
}

export interface NodeClaimLock {
  node_id: string;
  member_name: string;
  locked_at: string;
}

export interface TeamRoomStatus {
  active: boolean;
  room_id?: string | null;
  project_slug?: string | null;
  listen_addr?: string | null;
  invite_code?: string | null;
  host_name?: string | null;
  current_seq: number;
  members: TeamMember[];
  claims: NodeClaimLock[];
}

export interface RoomHostInfo {
  room_id: string;
  project_slug: string;
  listen_addr: string;
  invite_code: string;
  host_token: string;
  host_name: string;
}

export type TeamSyncEvent =
  | {
      kind: "snapshot";
      runs: RunRecord[];
      nodes: GraphNode[];
      edges: GraphEdge[];
      claims: NodeClaimLock[];
      members: TeamMember[];
    }
  | { kind: "run_upserted"; run: RunRecord }
  | { kind: "node_upserted"; node: GraphNode }
  | { kind: "edge_inserted"; edge: GraphEdge }
  | { kind: "verdict_updated"; run_id: string; node_id: string; verdict: Verdict }
  | {
      kind: "node_revised_stale";
      run_id: string;
      root_node_id: string;
      new_revision: number;
      stale_node_ids: string[];
      reason: string;
    }
  | { kind: "claim_locked"; node_id: string; member_name: string; locked_at: string }
  | { kind: "claim_released"; node_id: string; member_name: string }
  | {
      kind: "artifact_summary_shared";
      artifact_id: string;
      run_id: string;
      node_id: string;
      title: string;
      summary: string;
      byte_len: number;
    }
  | { kind: "member_joined"; member: TeamMember }
  | { kind: "member_left"; member_id: string; name: string };

export interface TeamSyncEnvelope {
  seq: number;
  room_id: string;
  actor: string;
  timestamp: string;
  event: TeamSyncEvent;
}

export interface GatewayStatusDto {
  listen: string;
  running: boolean;
  egress_locked: boolean;
  privacy_masking: boolean;
  secret_store: string;
}

export interface WorkspaceSummaryDto {
  slug: string;
  display_name?: string;
  path: string;
  source_dir?: string | null;
  default_host?: string | null;
  hidden?: boolean;
  is_standalone?: boolean;
  sort_order?: number;
  created_at: string;
  run_count: number;
}

export interface StandaloneRunItemDto {
  run: RunRecord;
  workspace_path: string;
}

export interface OnlineSkillCandidateDto {
  name: string;
  full_name: string;
  description: string;
  url: string;
  stars: number;
  category: string;
  source: string;
}

export interface AgentDispatchResultDto {
  agent_id: string;
  command_preview: string;
  gateway_endpoint: string;
  env_preview: Record<string, string>;
  exit_code?: number | null;
  output: string;
  used_live_cli: boolean;
  lane_outcome?: LaneOutcome | null;
  termination_record?: ProcessTerminationRecord | null;
}

export interface HostEnvironmentDto {
  id: string;
  label: string;
  kind: string;
  exec_env: string;
  status: string;
  details: string;
}

export interface JudgeChainItemDto {
  name: string;
  kind: string;
  enabled: boolean;
  detail: string;
  max_output_tokens: number;
  cross_vote: boolean;
  api_url?: string;
  model?: string;
  api_key_ref?: string;
  has_secret?: boolean;
  routing_group?: string;
  protocol?: string;
}

export interface UpsertJudgeEntryRequest {
  name: string;
  kind: "type_safe_jev" | "general_llm" | "local";
  enabled: boolean;
  api_url?: string;
  model?: string;
  api_key?: string | null;
  api_key_ref?: string | null;
  routing_group?: string;
  max_output_tokens?: number;
  cross_vote?: boolean;
  protocol?: string;
}

export interface JudgeConnectivityResultDto {
  name: string;
  kind: string;
  reachable: boolean;
  latency_ms: number;
  verdict_sample?: string | null;
  error?: string | null;
}

export interface MemberTelemetry {
  id: string;
  kind: string;
  provider: string;
  model: string;
  is_local: boolean;
  enabled: boolean;
  specialties: string[];
  quota_limit?: number | null;
  quota_used: number;
  remaining_quota?: number | null;
  p95_latency_ms?: number | null;
  total_requests: number;
  total_errors: number;
  rate_limited_count: number;
  cooling_down: boolean;
  cooldown_remaining_secs: number;
  role?: RouteMemberRole;
  weight?: number;
}

export interface GroupTelemetry {
  name: string;
  display_name?: string | null;
  is_builtin?: boolean;
  strategy: string;
  members: MemberTelemetry[];
}

export interface SkillMetadata {
  name: string;
  category: string;
  triggers: string[];
  summary: string;
  offline_ready: boolean;
  required_mcp_tools?: string[];
}

export interface SkillIndexEntry {
  meta: SkillMetadata;
  dir?: string;
  skill_dir?: string;
  skill_md_path: string;
  scripts: string[];
  source_group?: string | null;
}

export interface LoadedSkill {
  entry: SkillIndexEntry;
  body: string;
}

export interface MissingSkillRecord {
  name: string;
  first_run_id: string;
  last_run_id: string;
  hit_count: number;
  updated_at: string;
}

export interface WeaponScriptDto {
  name: string;
  skill_name: string;
  category: string;
  path: string;
}

export type AgentWiringMode = "env_isolated" | "global_takeover";

export interface ExternalAgentStatusDto {
  id: string;
  label: string;
  binary: string;
  installed: boolean;
  enabled: boolean;
  exec_env: string;
  specialties: string[];
  gateway_capability?: "full_gateway" | "account_only" | "unsupported";
  gateway_bound?: boolean;
  bound_model?: string | null;
  gateway_endpoint?: string;
  config_snippet?: string;
  version?: string | null;
  is_custom?: boolean;
  wiring_mode?: AgentWiringMode | string;
  drift_status?: string;
  has_stash?: boolean;
  magpie_detected?: boolean;
  config_path?: string | null;
  install_command?: string | null;
  capability_matrix?: ExternalAgentCapabilityMatrix | null;
}

export interface ConfigureAgentGatewayRequest {
  agent_id: string;
  gateway_bound: boolean;
  bound_model?: string | null;
  enabled?: boolean | null;
  wiring_mode?: AgentWiringMode;
}

export type HostKind = "wsl_kali" | "windows_host" | "ssh";
export type WindowsShellKind = "power_shell" | "cmd" | "git_bash";

export interface WindowsShellAvailability {
  kind: WindowsShellKind;
  id: string;
  label: string;
  installed: boolean;
  binary_path?: string | null;
  install_hint: string;
}

export interface HostPoolConfigDto {
  windows_shell: WindowsShellKind | string;
  wsl_as_host_enabled: boolean;
  local_hostname: string;
}

export interface WslDistroProbe {
  name: string;
  state: string;
  version: number;
  is_running: boolean;
  is_default: boolean;
}

export interface WslProbeReport {
  wsl_available: boolean;
  distros: WslDistroProbe[];
  error?: string | null;
}

export interface UpsertWslHostRequest {
  distro_name: string;
  default_user?: string | null;
  default_workdir?: string | null;
  connect_on_launch: boolean;
  enabled: boolean;
}

export interface HostOverviewDto {
  id: string;
  alias: string;
  label: string;
  kind: HostKind;
  is_default: boolean;
  username?: string | null;
  host?: string | null;
  port?: number | null;
  notes: string;
  sync_ssh_config: boolean;
  has_private_key: boolean;
  status: string;
  latency_ms?: number | null;
  os_info: string;
  distro_name?: string | null;
  connect_on_launch?: boolean;
  is_running?: boolean;
  enabled?: boolean;
}

export interface HostTelemetryDto {
  host_id: string;
  connected: boolean;
  latency_ms?: number | null;
  cpu_percent?: number | null;
  mem_used_mb?: number | null;
  mem_total_mb?: number | null;
  disk_used_gb?: number | null;
  disk_total_gb?: number | null;
  uptime: string;
  os_info: string;
  error?: string | null;
}

export interface UpsertSshHostRequest {
  id?: string | null;
  alias: string;
  username: string;
  host: string;
  port: number;
  private_key?: string | null;
  sync_ssh_config: boolean;
  notes: string;
}

export interface HostTerminalExecResultDto {
  host_id: string;
  command: string;
  exit_code?: number | null;
  output: string;
  duration_ms: number;
  persistent_session: boolean;
}

export interface HostPtyOpenResultDto {
  host_id: string;
  shell_label: string;
  reused: boolean;
  scrollback_b64: string;
}

export interface HostPtyOutputEvent {
  host_id: string;
  data_b64: string;
}

export interface HostPtyExitEvent {
  host_id: string;
  message: string;
}

export interface UpsertCustomExternalAgentRequest {
  id: string;
  label: string;
  binary: string;
  exec_env: string;
  specialties: string[];
}

export interface GeneralSettingsDto {
  gateway_port: number;
  max_concurrency: number;
  default_timeout_secs: number;
  workspace_root: string;
  default_work_dir: string;
  theme: ThemeMode;
  density: "comfortable" | "compact";
}

export interface WorkspaceFileDto {
  name: string;
  relative_path: string;
  is_dir: boolean;
  size_bytes: number;
}

export interface ProjectMetaDto {
  scope: string;
  custom_prompt: string;
  memory_summary: string;
  goal_url?: string;
  goal_prompt?: string;
  default_model_id?: string | null;
  default_subagent_model_id?: string | null;
  default_effort?: string | null;
  default_context_tier?: string | null;
  default_mode?: string | null;
  default_jev_mode?: JevGuardMode | null;
}

export interface CapabilityCheckpoint {
  run_id: string;
  created_at: string;
  capabilities: GraphNode[];
  active_hypotheses: GraphNode[];
  confirmed_evidence_ids: string[];
  stale_node_ids: string[];
}

export interface ProviderSummaryDto {
  id: string;
  display_name: string;
  base_url: string;
  protocol: string;
  is_local: boolean;
  api_key_ref: string;
  has_secret: boolean;
  models: string[];
}

export interface UpsertProviderRequest {
  id: string;
  display_name: string;
  base_url: string;
  protocol?: string | null;
  is_local: boolean;
  api_key?: string | null;
  api_key_ref?: string | null;
  models: string[];
}

export interface FetchProviderModelsResult {
  provider_id: string;
  reachable: boolean;
  latency_ms: number;
  models: string[];
  error?: string | null;
}

export interface JevConfigDto {
  online_jev_enabled: boolean;
  hard_gate_first: boolean;
  double_sign_high_severity: boolean;
  high_severity_score_threshold: number;
  confirm_threshold: number;
  verify_threshold: number;
  api_url: string;
  model: string;
  api_key_ref: string;
  has_api_key: boolean;
  general_llm_group: string;
  general_llm_cross_vote: boolean;
  local_judge_base_url: string;
  local_judge_model: string;
  local_judge_protocol: string;
  default_jev_guard_mode?: JevGuardMode;
}

export interface UpdateJevConfigRequest {
  online_jev_enabled: boolean;
  hard_gate_first: boolean;
  double_sign_high_severity: boolean;
  high_severity_score_threshold: number;
  confirm_threshold: number;
  verify_threshold: number;
  api_url: string;
  model: string;
  api_key?: string | null;
  api_key_ref?: string | null;
  general_llm_group: string;
  general_llm_cross_vote: boolean;
  local_judge_base_url: string;
  local_judge_model: string;
  local_judge_protocol: string;
  default_jev_guard_mode?: JevGuardMode;
}

export interface ReviseNodeRequest {
  workspace_path: string;
  run_id: string;
  node_id: string;
  status: VerdictStatus;
  reason: string;
  confidence: number;
  evidence_path?: string | null;
}

export interface ReviseNodeResultDto {
  updated_node: GraphNode;
  stale_node_ids: string[];
}

export interface PortProbeResult {
  host: string;
  port: number;
  status: "free" | "handler_gateway" | "occupied";
  suggested_port: number;
  detail: string;
}

export interface McpServerConfig {
  name: string;
  transport: string;
  command?: string | null;
  args: string[];
  url?: string | null;
  env?: Record<string, string>;
  headers?: Record<string, string>;
  offline_safe: boolean;
}

export interface NamespacedTool {
  qualified_name: string;
  server_name: string;
  tool_name: string;
  description?: string | null;
}

export interface McpProbeResultDto {
  server_name: string;
  transport: string;
  reachable: boolean;
  latency_ms: number;
  tools: NamespacedTool[];
  error?: string | null;
}

export type ToolCategory =
  | "recon_asset"
  | "web_enum"
  | "vuln_scan"
  | "auth_crypto"
  | "pwn_binary"
  | "lateral_ad"
  | "traffic_aux";

export interface SecurityToolSpec {
  id: string;
  name: string;
  binary: string;
  category: ToolCategory;
  safe_args_template: string;
  description: string;
  version_flag?: string | null;
  is_custom?: boolean;
}

export interface SecurityToolStatus {
  id: string;
  name: string;
  binary: string;
  category: ToolCategory;
  category_label: string;
  installed: boolean;
  version?: string | null;
  location?: string | null;
  exec_env: string;
  safe_args_template: string;
  description: string;
  is_custom: boolean;
}

export type SkillEnableMode = "symlink" | "copy" | "per_agent";

export interface SkillLibraryState {
  enable_mode: SkillEnableMode;
  router_enabled: boolean;
  router_skill_name: string;
  per_skill_agents: Record<string, string[]>;
  synced_targets: string[];
}

export interface UpdateSkillLibraryConfigRequest {
  enable_mode: SkillEnableMode;
  router_enabled: boolean;
  per_skill_agents?: Record<string, string[]>;
}

export interface CreateCustomSkillRequest {
  name: string;
  category: string;
  summary: string;
  triggers: string[];
  body: string;
  offline_ready: boolean;
}

export interface IndexedSkillRecord {
  name: string;
  category: string;
  source_group: string;
  summary: string;
  triggers: string[];
  required_mcp_tools: string[];
  offline_ready: boolean;
  skill_dir: string;
  skill_md_path: string;
  scripts: string[];
  updated_at: string;
}

export interface SkillSearchResult {
  query: string;
  elapsed_ms: number;
  total_indexed: number;
  hits: IndexedSkillRecord[];
}

export interface SyncPackSummary {
  source_dir: string;
  indexed_count: number;
  total_in_db: number;
  elapsed_ms: number;
  linked_dest?: string | null;
}

export interface SkillSyncReport {
  state: SkillLibraryState;
  router_md_path?: string | null;
  linked_agents: string[];
  total_skills_available: number;
}

export interface DesktopBootstrapState {
  runtime_mode: RunMode;
  gateway_status: GatewayStatusDto;
  workspaces: WorkspaceSummaryDto[];
  standalone_runs?: StandaloneRunItemDto[];
  skills: SkillIndexEntry[];
  missing_skills: MissingSkillRecord[];
  weapons_scripts: WeaponScriptDto[];
  external_agents: ExternalAgentStatusDto[];
  general_settings: GeneralSettingsDto;
  team_status: TeamRoomStatus;
  default_execution_mode: ExecutionMode;
  default_reasoning_effort: ReasoningEffort;
  providers: ProviderSummaryDto[];
  jev_config: JevConfigDto;
  mcp_servers: McpServerConfig[];
  judge_chain: JudgeChainItemDto[];
  double_sign_high_severity: boolean;
  routing_groups: GroupTelemetry[];
  host_environments: HostEnvironmentDto[];
  skill_library_state: SkillLibraryState;
  total_skills_count: number;
  security_tools: SecurityToolStatus[];
  privacy_config: PrivacyConfigDto;
  secret_assets: SecretAssetDto[];
  config_path: string;
}

export interface HttpObservation {
  status_code: number;
  body_len: number;
  duration_ms: number;
  body_sha256: string;
  body_snippet: string;
  regex_matched: boolean;
}

export interface HttpDiffEvidence {
  baseline: HttpObservation;
  attack: HttpObservation;
  status_changed: boolean;
  length_delta: number;
  latency_delta_ms: number;
  similarity_ratio: number;
  gate_hint?: string | null;
}

export interface EvidencePreviewDto {
  path: string;
  exists: boolean;
  content: string;
  truncated: boolean;
  total_bytes: number;
  http_diff?: HttpDiffEvidence | null;
}

export interface PrivacyPreviewDto {
  masked: string;
  restored: string;
  replacements: number;
}

export interface EndpointPreflightResult {
  name: string;
  base_url: string;
  expected_model?: string | null;
  required: boolean;
  reachable: boolean;
  model_loaded: boolean;
  available_models: string[];
  latency_ms: number;
  error?: string | null;
}

export interface PreflightReport {
  all_required_ok: boolean;
  results: EndpointPreflightResult[];
}

export interface OverrideVerdictRequest {
  workspace_path: string;
  run_id: string;
  node_id: string;
  status: VerdictStatus;
  reason: string;
  confidence: number;
  evidence_path?: string | null;
}

export interface BranchHypothesisRequest {
  workspace_path: string;
  run_id: string;
  parent_node_id: string;
  title: string;
  hypothesis: string;
  prompt: string;
}

export interface BranchHypothesisResponse {
  hypothesis_node: GraphNode;
  task_node: GraphNode;
  edges: GraphEdge[];
}

export interface LaunchTaskRequest {
  workspace_path: string;
  run_id?: string | null;
  target: string;
  goal: string;
  prompt: string;
  group_name: string;
  tier: string;
  simulate: boolean;
  execution_mode?: ExecutionMode;
  reasoning_effort?: ReasoningEffort;
  subagent?: string | null;
  context_budget?: ContextWindowSize;
  is_standalone?: boolean;
  client_run_id?: string | null;
  model_label?: string | null;
  host_env?: string | null;
  jev_guard_mode?: JevGuardMode | null;
}

export interface LaunchTaskResultDto {
  run_id: string;
  workspace_path: string;
  title: string;
}

export interface HostDirEntryDto {
  name: string;
  path: string;
  is_dir: boolean;
}

export interface HostDirListingDto {
  current_path: string;
  entries: HostDirEntryDto[];
}

export interface ChatMessageRecord {
  id: string;
  run_id: string;
  role: "user" | "assistant" | string;
  content: string;
  thinking?: string | null;
  steps_json?: string | null;
  model_used?: string | null;
  elapsed_ms?: number | null;
  created_at: string;
}

export type AppSurface =
  | "welcome"
  | "project"
  | "task"
  | "hosts"
  | "kb"
  | "arsenal"
  | "settings";

export interface KbCategoryStat {
  category: string;
  count: number;
}

export interface KbTagStat {
  tag: string;
  count: number;
}

export interface KbStateDto {
  active_root: string;
  mounted_roots: string[];
  total_entries: number;
  categories: KbCategoryStat[];
  tags: KbTagStat[];
}

export interface KbEntrySummary {
  id: string;
  path: string;
  category: string;
  title: string;
  tags: string[];
  mtime_ms: number;
  size_bytes: number;
}

export interface KbSearchHit {
  id: string;
  path: string;
  category: string;
  title: string;
  tags: string[];
  snippet: string;
  offset: number;
  updated_at_ms: number;
  score: number;
  source: Record<string, unknown>;
}

export interface KbReadResult {
  path: string;
  title: string;
  category: string;
  tags: string[];
  content: string;
  offset: number;
  next_offset?: number | null;
  total_chars: number;
  source: Record<string, unknown>;
  untrusted_content: boolean;
}

export interface KbRebuildReport {
  indexed_entries: number;
  duration_ms: number;
  offline_html_rebuilt: boolean;
  writeups_exported: number;
  warnings: string[];
}

export type DrawerTab =
  | "overview"
  | "files"
  | "graph"
  | "terminal"
  | "subagents"
  | "background_tasks";
export type ArsenalTab = "skill" | "tools" | "mcp" | "docker" | "agent";
export type SettingsTab = "general" | "theme" | "models" | "about";

export interface ActivityLogEntry {
  id: string;
  timestamp: string;
  kind: "info" | "graph" | "swarm" | "confirmed" | "error" | "team";
  title: string;
  detail: string;
}

export interface ExperienceCard {
  id: string;
  title: string;
  category: string;
  target_fingerprint: string;
  trigger_condition: string;
  payload_template: string;
  pitfalls: string[];
  tags: string[];
  confidence: number;
  severity?: string | null;
  source_workspace: string;
  source_run_id: string;
  source_node_id: string;
  evidence_path: string;
  causal_chain_summary: string;
  exported_skill_name?: string | null;
  recall_count: number;
  retracted?: boolean;
  retracted_reason?: string | null;
  created_at: string;
  updated_at: string;
}

export interface RecalledExperience {
  card: ExperienceCard;
  score: number;
  matched_via: string;
}

export interface DistillRunResult {
  run_id: string;
  confirmed_chains_found: number;
  skipped_without_evidence: number;
  cards: ExperienceCard[];
  lesson_node_ids: string[];
}

export interface SkillPatchOp {
  op: "add" | "delete" | "replace";
  section: string;
  target_text: string;
  new_text: string;
}

export interface SkillOptProposal {
  id: string;
  skill_name: string;
  skill_md_path: string;
  source_run_id: string;
  rationale: string;
  ops: SkillPatchOp[];
  staged_diff: string;
  proposed_markdown: string;
  token_estimate: number;
  status: "staged" | "approved" | "rejected";
  rejection_reason?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ExportedSkillResult {
  card_id: string;
  skill_name: string;
  skill_dir: string;
  skill_md_path: string;
  category: string;
  triggers: string[];
}

export interface StepStreamItem {
  id: string;
  kind: string;
  title: string;
  detail: string;
  status?: "running" | "done" | "error" | "blocked" | string | null;
  output_preview?: string | null;
  exit_code?: number | null;
  verdict_status?: string | null;
  evidence_path?: string | null;
  elapsed_ms?: number | null;
}

export type TimelineEntry =
  | { kind: "thought"; text: string; elapsed_ms?: number }
  | { kind: "narration"; text: string }
  | {
      kind: "step_group";
      group_id: string;
      category: string;
      label: string;
      items: StepStreamItem[];
    };

export interface PersistedTimelineV2 {
  version: 2;
  elapsed_ms?: number;
  entries: TimelineEntry[];
}

export type TaskStreamEvent =
  | {
      event: "thought_delta";
      run_id: string;
      text: string;
      elapsed_ms: number;
      seq?: number;
      event_id?: string;
    }
  | {
      event: "content_delta";
      run_id: string;
      text: string;
      seq?: number;
      event_id?: string;
    }
  | {
      event: "narration";
      run_id: string;
      text: string;
      seq?: number;
      event_id?: string;
    }
  | {
      event: "step_group_updated";
      run_id: string;
      group_id: string;
      label: string;
      step_count: number;
      items: StepStreamItem[];
      seq?: number;
      event_id?: string;
    }
  | {
      event: "final_report";
      run_id: string;
      markdown: string;
      writeup_path?: string | null;
      seq?: number;
      event_id?: string;
    };

export interface CompactionAnchor {
  id: string;
  run_id: string;
  created_at: string;
  before_tokens: number;
  after_tokens: number;
  folded_node_ids: string[];
  preserved_confirmed_ids: string[];
  preserved_capability_ids: string[];
  retained_recent_ids: string[];
  anchor_markdown: string;
}

export interface RunContextUsage {
  run_id: string;
  used_tokens: number;
  max_ctx: number;
  usage_ratio: number;
  main_model_tokens: number;
  jev_tokens: number;
  mcp_tokens: number;
  compaction_count: number;
  last_compacted_at?: string | null;
  auto_compact_threshold: number;
  cumulative_tokens?: number;
  spilled_artifact_bytes?: number;
  active_message_count?: number;
  folded_message_count?: number;
  core_state_tokens?: number;
}

export interface NodeExecutionTraceEntry {
  id?: string;
  kind?: string;
  title?: string;
  command?: string;
  detail?: string;
  status?: string;
  exit_code?: number | null;
  output_preview?: string | null;
  evidence_path?: string | null;
  elapsed_ms?: number | null;
  total_bytes?: number;
  created_at?: string;
}

export interface CompactRunResultDto {
  anchor: CompactionAnchor;
  usage: RunContextUsage;
}

export interface ExportWriteupDto {
  writeup_path: string;
  markdown: string;
}

export interface RoutingGroupMemberInput {
  kind: "native_llm" | "cli_agent";
  id?: string | null;
  provider: string;
  model: string;
  max_ctx: number;
  max_output_tokens: number;
  adapter?: string | null;
  exec_env?: string | null;
  specialties: string[];
  quota_limit?: number | null;
  role?: RouteMemberRole | string | null;
  weight?: number | null;
  enabled?: boolean | null;
}

export interface UpsertRoutingGroupRequest {
  name: string;
  strategy: string;
  members: RoutingGroupMemberInput[];
}

export interface SecretAssetDto {
  name: string;
  exists_in_vault: boolean;
  backend: string;
  referenced_by: string[];
  updated_at?: string | null;
}

export interface PrivacyConfigDto {
  enabled: boolean;
  mask_private_ips: boolean;
  mask_cookies: boolean;
  mask_auth_tokens: boolean;
  mask_private_keys: boolean;
  mask_internal_domains: boolean;
  custom_mask_domains: string[];
  custom_mask_terms: string[];
}

export interface UpdaterSettingsDto {
  auto_check: boolean;
  check_interval_minutes: number;
  channel: "stable" | "prerelease";
  auto_download: boolean;
  mirror_prefix: string;
}

export interface AboutInfoDto {
  version: string;
  license: string;
  repo_url: string;
  releases_url: string;
  issues_url: string;
  config_dir: string;
  config_path: string;
  log_file_path: string;
  gateway_url: string;
  updater_settings: UpdaterSettingsDto;
  changelog_markdown: string;
}

export interface UpdateCheckResultDto {
  status: "up_to_date" | "update_available" | "skipped_offline" | "error";
  skipped_offline: boolean;
  current_version: string;
  latest_version?: string | null;
  release_notes?: string | null;
  download_url?: string | null;
  asset_name?: string | null;
  html_url?: string | null;
  message: string;
}

export interface UpdateDownloadProgressEvent {
  version: string;
  downloaded_bytes: number;
  total_bytes?: number | null;
  percent: number;
  status: string;
  saved_path?: string | null;
}

export type MemoryScope = "everywhere" | "project" | "agent";
export type MemoryKind = "user" | "feedback" | "project" | "reference" | "finding";
export type MemoryVerdict = "Confirmed" | "Draft";

export interface EmbeddingConfig {
  enabled: boolean;
  base_url: string;
  api_key: string;
  model: string;
}

export interface SharedMemoryRecord {
  slug: string;
  scope: MemoryScope;
  project_id?: string | null;
  agent_id?: string | null;
  kind: MemoryKind;
  title: string;
  file_path: string;
  tags: string[];
  verdict?: MemoryVerdict | null;
  evidence_path?: string | null;
  pinned: boolean;
  strength: number;
  access_count: number;
  updated_at: number;
  last_accessed_at: number;
  links: string[];
  gate_downgraded: boolean;
  gate_note?: string | null;
}

export type MemoryReadStatus =
  | { Ok: { record: SharedMemoryRecord; body: string } }
  | { Unknown: { slug: string; reason: string } };

export interface SharedMemorySearchHit {
  record: SharedMemoryRecord;
  snippet: string;
  score: number;
  via_graph_hop: number;
}

export interface SharedMemoryWriteRequest {
  slug?: string | null;
  scope: MemoryScope;
  project_id?: string | null;
  agent_id?: string | null;
  kind: MemoryKind;
  title: string;
  body: string;
  tags?: string[];
  verdict?: MemoryVerdict | null;
  evidence_path?: string | null;
  pinned?: boolean;
  human_confirmed?: boolean;
  strict_gate?: boolean;
}

export interface ProjectInstructionsDto {
  workspace_path: string;
  agents_md_path: string;
  content: string;
}

export type PermissionDecisionKind = "allow_once" | "allow_session" | "deny";

export interface PermissionRequestEvent {
  request_id: string;
  run_id: string;
  tool_name: string;
  preview: string;
  reason: string;
}

export interface OrchestrationRun {
  id: string;
  session_id: string;
  name: string;
  mode: string;
  status: string;
  created_at: number;
  updated_at: number;
}

export interface OrchestrationGate {
  id: string;
  run_id: string;
  task_id?: string | null;
  kind: string;
  reason: string;
  status: string;
  resolved_by_kind?: string | null;
  resolved_by_actor?: string | null;
  resolution_note?: string | null;
  created_at: number;
  resolved_at?: number | null;
}

export interface SubagentSummaryDto {
  dispatch_id: string;
  task_id: string;
  run_id: string;
  worker_id?: string | null;
  worker_kind: string;
  objective?: string | null;
  host_id: string;
  model_id?: string | null;
  effort?: string | null;
  status: string;
  summary?: string | null;
  duration_ms: number;
  started_at: number;
  finished_at?: number | null;
}

export interface SubagentPartsDto {
  dispatch_id: string;
  worker_id: string;
  role: string;
  objective: string;
  summary: string;
  evidence_path?: string | null;
  bounce_count: number;
  steps: StepStreamItem[];
}

export interface ResolveGateRequest {
  gate_id: string;
  decision: "approved" | "rejected";
  resolver_kind: "human" | "coordinator" | "supervisor" | "jev_verifier";
  resolver_actor: string;
  note?: string | null;
  evidence_path?: string | null;
  run_verified?: boolean;
}

export interface BuiltinSkillCatalogItem {
  slug: string;
  name: string;
  category: string;
  description: string;
  requires_bins: string[];
  missing_bins: string[];
  triggers: string[];
  installed: boolean;
  enabled: boolean;
}

// ---- Skills Center v2 Types ----

export interface SkillFileNodeDto {
  name: string;
  rel_path: string;
  is_dir: boolean;
  size_bytes: number;
  children: SkillFileNodeDto[];
}

export interface SkillListItemDto {
  slug: string;
  title: string;
  category: string;
  stages: string[];
  summary: string;
  triggers: string[];
  source: "builtin" | "local" | "community" | "skills_sh" | string;
  author: string;
  author_avatar?: string | null;
  license: string;
  version: string;
  os_support: string[];
  requires_bins: string[];
  missing_bins: string[];
  examples: string[];
  offline_ready: boolean;
  installed: boolean;
  enabled: boolean;
  featured: boolean;
  skill_dir: string;
  skill_md_path: string;
  script_count: number;
  file_count?: number;
  audit_status?: "pass" | "warn" | "fail" | "unchecked" | string;
  audit_summary?: string | null;
}

export interface SkillsShCandidateDto {
  id: string;
  skill_id: string;
  name: string;
  source: string;
  description: string;
  installs: number;
  installed: boolean;
  author_avatar?: string | null;
}

export interface SkillSecurityAuditDto {
  slug: string;
  status: "pass" | "warn" | "fail" | string;
  findings: string[];
  summary: string;
}

export interface SkillListResponseDto {
  items: SkillListItemDto[];
  total_unique: number;
  installed_count: number;
  featured_count: number;
  category_counts: Record<string, number>;
}

export interface SkillDetailDto {
  item: SkillListItemDto;
  body: string;
  file_tree: SkillFileNodeDto[];
}

export interface SkillFileContentDto {
  slug: string;
  rel_path: string;
  content: string;
  size_bytes: number;
  language: string;
}

// ---- Docker Workbench Types ----

export interface DockerToolSlotRecord {
  slot_id: string;
  display_name: string;
  category: string;
  image_ref: string;
  description: string;
  default_shell: string;
  default_network: string;
  is_builtin: boolean;
  enabled: boolean;
  updated_at: number;
}

export interface DockerSessionRecord {
  session_id: string;
  container_id: string;
  slot_id: string;
  image_ref: string;
  workspace_rel: string;
  network_mode: string;
  status: string;
  started_at: number;
  last_exec_at?: number | null;
}

export interface DockerImageDto {
  id: string;
  repository: string;
  tag: string;
  size: string;
  created_since: string;
  full_ref: string;
  is_slot_image: boolean;
}

export interface DockerContainerDto {
  id: string;
  name: string;
  image: string;
  status: string;
  ports: string;
  managed: boolean;
  session_id?: string | null;
  slot_id?: string | null;
}

export interface DockerSlotStatusDto {
  slot: DockerToolSlotRecord;
  image_present: boolean;
  active_session?: DockerSessionRecord | null;
}

export interface DockerOverviewDto {
  available: boolean;
  version?: string | null;
  error?: string | null;
  work_root: string;
  slots: DockerSlotStatusDto[];
  challenge_images: DockerImageDto[];
  managed_containers: DockerContainerDto[];
  active_sessions: DockerSessionRecord[];
}

export interface DockerArchiveImportResult {
  archive_path: string;
  format: string;
  bytes_processed: number;
  loaded_images: string[];
  stdout: string;
}

export interface DockerUpsertSlotRequest {
  slot_id: string;
  display_name: string;
  category: string;
  image_ref: string;
  description?: string;
  default_shell?: string;
  default_network?: string;
  enabled?: boolean;
}

// ---- KB Tree & CVE Settings Types ----

export interface KbTreeNode {
  name: string;
  path: string;
  is_dir: boolean;
  kind: "dir" | "markdown" | "code" | "image" | "attachment" | string;
  size_bytes: number;
  doc_count: number;
  has_children?: boolean;
  children: KbTreeNode[];
}

export interface CveSettingsDto {
  enabled: boolean;
  has_nvd_api_key: boolean;
  has_github_token: boolean;
}

export interface UpdateCveSettingsRequest {
  enabled: boolean;
  nvd_api_key?: string | null;
  github_token?: string | null;
}

export interface BackgroundTaskDto {
  id: string;
  run_id: string;
  workspace_path: string;
  title: string;
  kind: "shell" | "subagent" | "mcp" | "docker" | string;
  command: string;
  status: "running" | "stopping" | "completed" | "stopped" | "failed" | "unknown" | string;
  output_preview: string;
  log_path?: string | null;
  exit_code?: number | null;
  started_at: number;
  finished_at?: number | null;
  last_confirmed_at?: number | null;
  termination_reason?: string | null;
  elapsed_ms: number;
}

export interface InjectedUserMessageDto {
  id: string;
  run_id: string;
  content: string;
  created_at: string;
}

// ---- v0.6.4 Kali Store Tool Packs & Tool Installer ----

export interface KaliToolPackItemDto {
  id: string;
  label: string;
  binary: string;
  install_method: string;
  install_target: string;
  installed: boolean;
}

export interface KaliToolPackDto {
  id: string;
  name: string;
  badge: string;
  description: string;
  scenario: string;
  kali_metapackage?: string | null;
  docker_fallback_slot: string;
  items: KaliToolPackItemDto[];
  installed_count: number;
  total_count: number;
  wsl_available: boolean;
  docker_available: boolean;
}

export interface ToolInstallProgressEvent {
  target_id: string;
  stage: "starting" | "running" | "refreshing" | "done" | "error" | string;
  line: string;
  percent: number;
}

export interface ToolInstallResultDto {
  target_id: string;
  success: boolean;
  channel: string;
  message: string;
  log_tail: string;
  refreshed_tools: SecurityToolStatus[];
}

// ---- v0.6.4 Magpie-Style MCP Bus (Router + Library + Discover + Call Logs) ----

export interface DockerEnvProbeDto {
  wsl_available: boolean;
  kali_available: boolean;
  docker_available: boolean;
  linux_native: boolean;
  summary: string;
}

export interface McpLibraryItemDto {
  id: string;
  name: string;
  source: "builtin" | "discover" | "custom" | string;
  transport: string;
  command_or_url: string;
  args: string[];
  env: Record<string, string>;
  enabled: boolean;
  host_app_path?: string | null;
  allowed_agents: string[];
  last_probe_status: "ok" | "host_app_stopped" | "error" | string;
  last_tool_count: number;
  tools: string[];
  summary_hint: string;
  notes?: string;
  startup_timeout_secs?: number;
  docker_image?: string | null;
  runtime_mode?: "native" | "docker" | string;
  docker_env?: DockerEnvProbeDto | null;
}

export interface McpLibraryUpdateRequest {
  id: string;
  name: string;
  notes?: string;
  transport: string;
  command_or_url: string;
  args: string[];
  env: Record<string, string>;
  startup_timeout_secs?: number | null;
  host_app_path?: string | null;
  docker_image?: string | null;
  runtime_mode?: string | null;
}

export interface McpDiscoverItemDto {
  id: string;
  name: string;
  author: string;
  direction: string;
  connection_badge: string;
  dependency_badge: string;
  description: string;
  transport: string;
  command_or_url: string;
  args: string[];
  download_url: string;
  host_hint: string;
  docker_image?: string | null;
  installed: boolean;
}

export interface McpPreflightCheckDto {
  id: string;
  name: string;
  ready: boolean;
  missing_runtime: string[];
  missing_host_app: boolean;
  detected_host_path?: string | null;
  download_url: string;
  host_hint: string;
  message: string;
}

export interface McpInstallDiscoverRequest {
  id: string;
  host_app_path?: string | null;
  install_disabled?: boolean;
  use_docker_variant?: boolean;
}

export interface McpCallStatsRecord {
  server_id: string;
  total_calls: number;
  success_calls: number;
  failed_calls: number;
  failure_rate: number;
  avg_duration_ms: number;
  last_error?: string | null;
  last_called_at: number;
}

export interface McpCallLogRecord {
  id: number;
  server_id: string;
  tool_name: string;
  caller_agent: string;
  duration_ms: number;
  success: boolean;
  error_msg?: string | null;
  created_at: number;
}

export interface McpBusStateDto {
  router_enabled: boolean;
  router_mode: "global_write" | "single_process" | string;
  router_http_endpoint: string;
  router_stdio_command: string;
  wired_agents: string[];
  library: McpLibraryItemDto[];
  discover: McpDiscoverItemDto[];
  call_stats_7d: McpCallStatsRecord[];
  recent_logs: McpCallLogRecord[];
  last_restore_report?: McpRestoreReport | null;
}

export interface McpLibraryProbeResultDto {
  id: string;
  status: "ok" | "host_app_stopped" | "error" | string;
  tool_count: number;
  tools: string[];
  latency_ms: number;
  message: string;
}
