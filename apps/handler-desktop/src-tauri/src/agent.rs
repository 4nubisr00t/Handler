use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use handler_brain::{
    assemble_three_layer_prompt, DynamicPromptContext, MemoryKind, MemoryReadStatus, MemoryScope,
    MemoryVerdict, PromptRole, SharedMemoryWriteRequest, TurnReminderContext,
};
use handler_core::{
    is_loopback_url, resolve_host_path_for_os, CapabilityKind, ChatMessageRecord, ContextBudget,
    CoreStateBlock, ExecutionMode, ExecutionStepRecord, GlobalConfig, GraphEdge, GraphNode,
    NodeType, ReasoningEffort, RunStatus, SessionCapabilityRecord, SessionMessageRecord,
    StateAnchor, StepKind, Verdict, Workspace,
};
use handler_gateway::resolve_secret_ref;
use handler_judge::{CommandEvidence, HardGateOutcome, HardGateValidator, JudgeRequest};
use handler_llm::split_think_and_content;
use handler_runner::{
    check_command_safety, is_wsl_distro_usable, win_to_wsl_path, ExecutionRequest, ShellBackend,
    WindowsShellExecutor,
};
use handler_store::GraphStore;
use handler_swarm::{StepStreamItem, SwarmEvent, TaskStreamEvent};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::agent_modes::{
    auto_extract_capabilities_and_findings, build_desktop_judge_router,
    build_workspace_artifact_index, detect_flag_candidate, ensure_evidence_file,
    execute_master_worker_delegation, execute_observer_audit, execute_swarm_legion,
    extract_concise_evidence_summary, is_non_evidence_meta_tool, is_operational_task,
    list_available_external_cli_agents, looks_like_premature_stop,
    master_worker_extra_tools_for_state, phase_display, record_script_tracking,
    run_jev_finding_validation, swarm_extra_tools_for_state,
};
use crate::async_lanes::{async_lane_extra_tools_for_state, AsyncLaneManager};
use crate::state::{DesktopState, LaunchTaskRequest};

#[derive(Debug, Clone)]
pub struct ResolvedLlmTarget {
    pub provider_id: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub is_local: bool,
    pub max_output_tokens: Option<usize>,
    /// Canonical Handler routing group name ONLY when the target was resolved from a Handler
    /// routing group (`auto/<group>` or `req.group_name` fallback). Always `None` when the user
    /// explicitly selected a direct `<provider>/<model>`.
    pub route_group: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
}

#[derive(Debug, Default)]
struct IncrementalThinkSplitter {
    in_think: bool,
    carry: String,
}

impl IncrementalThinkSplitter {
    fn feed(&mut self, chunk: &str) -> (String, String) {
        self.carry.push_str(chunk);
        let mut thinking_out = String::new();
        let mut content_out = String::new();

        loop {
            if self.in_think {
                if let Some(end_idx) = self.carry.find("</think>") {
                    thinking_out.push_str(&self.carry[..end_idx]);
                    self.carry.drain(..end_idx + "</think>".len());
                    self.in_think = false;
                } else {
                    let keep = suffix_tag_overlap(&self.carry, "</think>");
                    let safe_len = self.carry.len().saturating_sub(keep);
                    if safe_len > 0 {
                        thinking_out.push_str(&self.carry[..safe_len]);
                        self.carry.drain(..safe_len);
                    }
                    break;
                }
            } else if let Some(start_idx) = self.carry.find("<think>") {
                content_out.push_str(&self.carry[..start_idx]);
                self.carry.drain(..start_idx + "<think>".len());
                self.in_think = true;
            } else {
                let keep = suffix_tag_overlap(&self.carry, "<think>");
                let safe_len = self.carry.len().saturating_sub(keep);
                if safe_len > 0 {
                    content_out.push_str(&self.carry[..safe_len]);
                    self.carry.drain(..safe_len);
                }
                break;
            }
        }

        (thinking_out, content_out)
    }

    fn finish(mut self) -> (String, String) {
        let rest = std::mem::take(&mut self.carry);
        if self.in_think {
            (rest, String::new())
        } else {
            (String::new(), rest)
        }
    }
}

fn suffix_tag_overlap(haystack: &str, tag: &str) -> usize {
    let max_k = haystack.len().min(tag.len().saturating_sub(1));
    for k in (1..=max_k).rev() {
        if haystack.is_char_boundary(haystack.len() - k)
            && haystack.ends_with(&tag[..k])
        {
            return k;
        }
    }
    0
}

fn resolve_group_with_legacy_alias<'a>(
    cfg: &'a GlobalConfig,
    raw_name: &str,
) -> Option<(&'a str, &'a handler_core::AgentGroupConfig)> {
    let key = raw_name.trim();
    if let Some((k, grp)) = cfg.agent_groups.get_key_value(key) {
        return Some((k.as_str(), grp));
    }
    let alias = match key {
        "offline_solo" => Some("local"),
        "deep_audit" | "web_assault" => Some("legion"),
        "ultra-judge" => Some("judge"),
        s if s.starts_with("profile_") => Some("local"),
        _ => None,
    };
    alias.and_then(|mapped| {
        cfg.agent_groups
            .get_key_value(mapped)
            .map(|(k, grp)| (k.as_str(), grp))
    })
}

fn find_provider_id_for_prefix(cfg: &GlobalConfig, raw_prefix: &str) -> Option<String> {
    let prefix = raw_prefix.trim();
    if prefix.is_empty() || prefix.eq_ignore_ascii_case("auto") {
        return None;
    }
    if cfg.providers.contains_key(prefix) {
        return Some(prefix.to_string());
    }
    if let Some((id, _)) = cfg
        .providers
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(prefix))
    {
        return Some(id.clone());
    }
    if prefix.eq_ignore_ascii_case("magpie") {
        if let Some((id, _)) = cfg
            .providers
            .iter()
            .find(|(id, _)| id.to_ascii_lowercase().contains("magpie"))
        {
            return Some(id.clone());
        }
    }
    None
}

fn resolve_provider_target_optional(
    state: &DesktopState,
    cfg: &GlobalConfig,
    provider_id: &str,
    model: &str,
    max_output_tokens: Option<usize>,
    route_group: Option<String>,
) -> Option<ResolvedLlmTarget> {
    let provider = cfg.providers.get(provider_id)?;
    let is_local = provider.is_local.unwrap_or(false) || is_loopback_url(&provider.base_url);
    if state.gateway.is_egress_blocked() && !is_local {
        return None;
    }
    let eff_ref = provider.effective_key_ref();
    let api_key = if eff_ref.is_empty() {
        provider.api_key.clone()
    } else if is_local && eff_ref == "local-no-key" {
        "local-no-key".to_string()
    } else {
        resolve_secret_ref(eff_ref, state.gateway.secrets.as_ref())
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if !provider.api_key.trim().is_empty() {
                    provider.api_key.clone()
                } else if is_local {
                    "local-no-key".to_string()
                } else {
                    String::new()
                }
            })
    };
    if api_key.trim().is_empty() && !is_local {
        return None;
    }
    Some(ResolvedLlmTarget {
        provider_id: provider_id.to_string(),
        base_url: provider.base_url.trim_end_matches('/').to_string(),
        api_key,
        model: model.to_string(),
        is_local,
        max_output_tokens: max_output_tokens.filter(|&n| n > 0),
        route_group,
    })
}

fn pick_group_native_member(
    grp: &handler_core::AgentGroupConfig,
    desired_role: handler_core::RouteMemberRole,
) -> Option<&handler_core::AgentMemberConfig> {
    let eligible = |m: &&handler_core::AgentMemberConfig| {
        m.enabled
            && m.kind == "native_llm"
            && !m.provider.trim().is_empty()
            && !m.model.trim().is_empty()
    };
    if grp.parsed_strategy() == handler_core::RoutingStrategy::DelegentTiered {
        grp.members
            .iter()
            .filter(eligible)
            .find(|m| m.role == desired_role)
            .or_else(|| {
                grp.members
                    .iter()
                    .filter(eligible)
                    .find(|m| m.role == handler_core::RouteMemberRole::General)
            })
            .or_else(|| grp.members.iter().find(eligible))
    } else {
        grp.members.iter().find(eligible)
    }
}

/// Resolves the Delegent `Soldier` model slot ONLY when the active target was explicitly
/// resolved from a Handler routing group (`fallback.route_group.is_some()`) using
/// `DelegentTiered` strategy (e.g. `auto/legion` or a custom tiered routing group).
///
/// When the user selected a direct `<provider>/<model>` (`fallback.route_group.is_none()`),
/// built-in specialist subagents strictly inherit `fallback` and NEVER jump to `legion` / local models.
pub fn resolve_soldier_llm_target(
    state: &DesktopState,
    cfg: &GlobalConfig,
    fallback: &ResolvedLlmTarget,
) -> ResolvedLlmTarget {
    let Some(group_name) = fallback.route_group.as_deref() else {
        return fallback.clone();
    };
    let Some((canonical_name, grp)) = resolve_group_with_legacy_alias(cfg, group_name) else {
        return fallback.clone();
    };
    if grp.parsed_strategy() != handler_core::RoutingStrategy::DelegentTiered {
        return fallback.clone();
    }
    let Some(soldier) = grp.members.iter().find(|m| {
        m.enabled
            && m.kind == "native_llm"
            && m.role == handler_core::RouteMemberRole::Soldier
            && !m.provider.trim().is_empty()
            && !m.model.trim().is_empty()
    }) else {
        return fallback.clone();
    };
    resolve_provider_target_optional(
        state,
        cfg,
        &soldier.provider,
        &soldier.model,
        None,
        Some(canonical_name.to_string()),
    )
    .unwrap_or_else(|| fallback.clone())
}

/// Resolves the effective LLM target for subagents given the main target and optional
/// Composer `subagent` preference:
/// - Explicit `auto/<group>` in `selected_subagent`: routes through that Handler routing group
///   (preferring its `Soldier` slot when `DelegentTiered`).
/// - Explicit `<provider>/<model>` in `selected_subagent`: pins subagents to that direct model
///   (`route_group = None`) without applying `legion` Soldier substitution.
/// - `"follow"` / empty / preset specialist / external CLI: inherits `main_target` via
///   `resolve_soldier_llm_target`, which uses `Soldier` ONLY when the main model itself selected
///   a Handler `DelegentTiered` routing group.
pub fn resolve_subagent_llm_target(
    state: &DesktopState,
    cfg: &GlobalConfig,
    main_target: &ResolvedLlmTarget,
    selected_subagent: Option<&str>,
    _effort: ReasoningEffort,
) -> ResolvedLlmTarget {
    let pref = selected_subagent.map(str::trim).unwrap_or("");
    if !pref.is_empty() && !pref.eq_ignore_ascii_case("follow") && pref != "worker-llm" {
        if let Some(group_name) = pref.strip_prefix("auto/") {
            if let Some((canonical_name, grp)) = resolve_group_with_legacy_alias(cfg, group_name) {
                let desired = if grp.parsed_strategy() == handler_core::RoutingStrategy::DelegentTiered
                {
                    handler_core::RouteMemberRole::Soldier
                } else {
                    handler_core::RouteMemberRole::Commander
                };
                if let Some(member) = pick_group_native_member(grp, desired) {
                    if let Some(resolved) = resolve_provider_target_optional(
                        state,
                        cfg,
                        &member.provider,
                        &member.model,
                        None,
                        Some(canonical_name.to_string()),
                    ) {
                        return resolved;
                    }
                }
            }
        } else if let Some((prov_prefix, model_rest)) = pref.split_once('/') {
            let clean_model = model_rest.trim();
            if !clean_model.is_empty() {
                if let Some(prov_id) = find_provider_id_for_prefix(cfg, prov_prefix) {
                    if let Some(resolved) = resolve_provider_target_optional(
                        state,
                        cfg,
                        &prov_id,
                        clean_model,
                        None,
                        None,
                    ) {
                        return resolved;
                    }
                }
            }
        }
    }
    resolve_soldier_llm_target(state, cfg, main_target)
}

pub fn resolve_llm_target(
    state: &DesktopState,
    cfg: &GlobalConfig,
    req: &LaunchTaskRequest,
    _effort: ReasoningEffort,
) -> Result<ResolvedLlmTarget, String> {
    let label = req.model_label.as_deref().map(str::trim).unwrap_or("");

    let mut chosen_provider_id = String::new();
    let mut chosen_model = String::new();
    let mut resolved_route_group: Option<String> = None;

    if let Some(group_name) = label.strip_prefix("auto/") {
        if let Some((canonical_name, grp)) = resolve_group_with_legacy_alias(cfg, group_name) {
            if let Some(member) =
                pick_group_native_member(grp, handler_core::RouteMemberRole::Commander)
            {
                chosen_provider_id = member.provider.clone();
                chosen_model = member.model.clone();
                resolved_route_group = Some(canonical_name.to_string());
            }
        }
    } else if let Some((prov_prefix, model_rest)) = label.split_once('/') {
        let clean_model = model_rest.trim();
        if !clean_model.is_empty() {
            if let Some(prov_id) = find_provider_id_for_prefix(cfg, prov_prefix) {
                chosen_provider_id = prov_id;
                chosen_model = clean_model.to_string();
                resolved_route_group = None;
            }
        }
    }

    if chosen_provider_id.is_empty() && !req.group_name.trim().is_empty() {
        if let Some((canonical_name, grp)) =
            resolve_group_with_legacy_alias(cfg, req.group_name.trim())
        {
            if let Some(member) =
                pick_group_native_member(grp, handler_core::RouteMemberRole::Commander)
            {
                chosen_provider_id = member.provider.clone();
                chosen_model = member.model.clone();
                resolved_route_group = Some(canonical_name.to_string());
            }
        }
    }

    if chosen_provider_id.is_empty() {
        if let Some((pid, prov)) = cfg
            .providers
            .iter()
            .find(|(_, p)| !p.base_url.trim().is_empty() && !p.models.is_empty())
            .or_else(|| cfg.providers.iter().find(|(_, p)| !p.base_url.trim().is_empty()))
        {
            chosen_provider_id = pid.clone();
            chosen_model = prov
                .models
                .first()
                .cloned()
                .unwrap_or_else(|| "default".to_string());
        }
    }

    if chosen_provider_id.is_empty() {
        return Err("未在配置中找到可用的模型供应商（请在「设置 → 模型与网关」中配置 Provider 与模型）。".to_string());
    }

    let provider = cfg.providers.get(&chosen_provider_id).ok_or_else(|| {
        format!("模型供应商 `{chosen_provider_id}` 未在 handler.toml 中配置。")
    })?;

    let is_local = provider.is_local.unwrap_or(false) || is_loopback_url(&provider.base_url);
    if state.gateway.is_egress_blocked() && !is_local {
        return Err(format!(
            "当前已开启「断网锁」，已拦截对云端供应商 `{chosen_provider_id}` ({}) 的出站请求。请切换为本地/回环模型或关闭断网锁。",
            provider.base_url
        ));
    }

    let eff_ref = provider.effective_key_ref();
    let api_key = if eff_ref.is_empty() {
        provider.api_key.clone()
    } else if is_local && eff_ref == "local-no-key" {
        "local-no-key".to_string()
    } else {
        match resolve_secret_ref(eff_ref, state.gateway.secrets.as_ref()) {
            Ok(val) if !val.trim().is_empty() => val,
            _ if !provider.api_key.trim().is_empty() => provider.api_key.clone(),
            _ if is_local => "local-no-key".to_string(),
            Err(e) => {
                return Err(format!(
                    "无法解析供应商 `{chosen_provider_id}` 的密钥（{}）：{e}。请在「设置 → 模型与网关」填写并保存 API Key。",
                    eff_ref
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "供应商 `{chosen_provider_id}` 的密钥为空，请在「设置 → 模型与网关」中填入 API Key。"
                ));
            }
        }
    };

    Ok(ResolvedLlmTarget {
        provider_id: chosen_provider_id,
        base_url: provider.base_url.trim_end_matches('/').to_string(),
        api_key,
        model: chosen_model,
        is_local,
        max_output_tokens: None,
        route_group: resolved_route_group,
    })
}

pub(crate) fn build_runtime_tools_schema(state: &DesktopState) -> Vec<Value> {
    use handler_mcp::BuiltinMcpServer;
    let mut tools = Vec::new();

    // Prioritize structured MCP tools FIRST so both main agent and subagents prefer MCP over raw shell.
    for info in state.kali_server.list_tools() {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": format!("mcp__kali_mcp__{}", info.name),
                "description": format!("[MCP·优先] [kali_mcp] {}", info.description),
                "parameters": info.input_schema,
            }
        }));
    }

    for info in state.cyberchef_server.list_tools() {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": format!("mcp__cyberchef__{}", info.name),
                "description": format!("[MCP·优先] [cyberchef] {}", info.description),
                "parameters": info.input_schema,
            }
        }));
    }

    // Include ALL enabled MCP servers from `mcp_servers_v2` (both builtin Rust & external stdio/Docker/SSE)
    // plus any legacy `handler.toml` entries so every configured MCP is reachable via `mcp_call_server`.
    let mut mcp_entries: Vec<String> = Vec::new();
    let mut seen_mcp_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for srv in state.load_mcp_v2_servers() {
        if !srv.enabled {
            continue;
        }
        let low_id = srv.id.to_ascii_lowercase();
        seen_mcp_ids.insert(low_id.clone());
        seen_mcp_ids.insert(srv.name.to_ascii_lowercase());
        if matches!(low_id.as_str(), "cve" | "kb" | "docker" | "kali-mcp" | "cyberchef-mcp") {
            // Already exposed as direct first-class schemas, still callable via mcp_call_server too.
            continue;
        }
        let cnt = if !srv.last_tools.is_empty() {
            srv.last_tools.len()
        } else {
            srv.last_tool_count.max(0) as usize
        };
        if cnt > 0 {
            let preview: Vec<&str> = srv.last_tools.iter().take(3).map(String::as_str).collect();
            if preview.is_empty() {
                mcp_entries.push(format!("{}({}t)", srv.id, cnt));
            } else {
                mcp_entries.push(format!("{}({}t: {})", srv.id, cnt, preview.join("/")));
            }
        } else {
            mcp_entries.push(srv.id);
        }
    }
    for m in &crate::state::lock_or_recover(&state.config).mcp_servers {
        let low = m.name.to_ascii_lowercase();
        if m.transport != "builtin_rust"
            && !matches!(low.as_str(), "cyberchef" | "kali_mcp" | "cve" | "kb" | "docker")
            && !seen_mcp_ids.contains(&low)
        {
            mcp_entries.push(m.name.clone());
        }
    }
    // MCP-Zero on-demand tool discovery across all enabled MCP servers (respecting PermissionCeiling).
    tools.push(json!({
        "type": "function",
        "function": {
            "name": "mcp_discover_tools",
            "description": "MCP-Zero on-demand discovery across enabled Handler MCP servers. Pass `query` and optional `server_hint`; returns concise tool names, purpose, and required params (respects PermissionCeiling).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Capability keyword (e.g. 'sqli', 'jwt', 'binary', 'cve', 'semgrep')." },
                    "server_hint": { "type": "string", "description": "Optional MCP server id filter (e.g. 'kali-mcp', 'yakit-mcp', 'aig-mcp-scan')." }
                },
                "required": ["query"]
            }
        }
    }));

    if !mcp_entries.is_empty() {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "mcp_call_server",
                "description": format!(
                    "[MCP·全量路由] Call ANY enabled Handler MCP server: [{}]. Use action='list_tools' or action='call_tool' with tool_name and arguments.",
                    mcp_entries.join(", ")
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": { "type": "string", "description": "Enabled MCP server id or name (e.g. kali-mcp, yakit-mcp, playwright-mcp, re-mcp, rea-mcp, jadx-mcp, trivy-mcp, semgrep-mcp, aig-mcp-scan, osint-mcp-server, cloud-audit-mcp, memory-mcp)." },
                        "action": { "type": "string", "enum": ["list_tools", "call_tool"] },
                        "tool_name": { "type": "string", "description": "Tool name when action='call_tool'." },
                        "arguments": { "type": "object", "description": "JSON arguments object for the MCP tool." }
                    },
                    "required": ["server_name", "action"]
                }
            }
        }));
    }

    tools.extend(openai_tools_schema());
    tools
}

pub(crate) fn openai_tools_schema() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "run_shell",
                "description": "Fallback shell executor inside the active conversation workspace (WSL2 Kali bash / PowerShell / SSH). ALWAYS prefer dedicated MCP tools (mcp__kali_mcp__*, mcp__cyberchef__*, cve_*, kb_*, container_*, mcp_call_server) and file tools (Read/Write/Edit/Glob/Grep) FIRST when they cover the task. For long scans >20s (ffuf/dirsearch/nmap/sqlmap), prefer `start_background_task` so multiple background tasks can run concurrently.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "Shell command to run inside the workspace or target host."
                        },
                        "host_id": {
                            "type": "string",
                            "description": "Optional target host ID or SSH alias (e.g. wsl_kali, host_local, or ssh_vps) to override the default execution host."
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "Optional timeout in seconds (default 120, max 600) for slow probes or exploit scripts."
                        }
                    },
                    "required": ["command"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "start_background_task",
                "description": "Start a non-blocking background shell task scoped to the current conversation (you can launch multiple concurrent background tasks such as ffuf/dirsearch/nmap/sqlmap/scripts). Returns task_id and log_path immediately; poll with check_background_task or stop with stop_background_task.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": { "type": "string", "description": "Shell command to execute asynchronously in the background." },
                        "title": { "type": "string", "description": "Short human-readable task title (<= 48 chars)." },
                        "host_id": { "type": "string", "description": "Optional host override (default: active conversation host)." },
                        "timeout_secs": { "type": "integer", "description": "Optional timeout in seconds (default 300, max 1800)." }
                    },
                    "required": ["command"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "check_background_task",
                "description": "Check status and latest output of a specific background task (by task_id) or list all background tasks in the current conversation when task_id is omitted.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "string", "description": "Optional background task ID; omit to list all background tasks in this conversation." }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "stop_background_task",
                "description": "Stop a running background task in the current conversation by task_id.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "string", "description": "Background task ID to stop." }
                    },
                    "required": ["task_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read text file contents from the workspace or host path.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Relative path within workspace or absolute/Linux path."
                        },
                        "start_line": { "type": "integer" },
                        "end_line": { "type": "integer" }
                    },
                    "required": ["path"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or overwrite a file in the active conversation workspace directory.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    },
                    "required": ["path", "content"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_dir",
                "description": "List files and subdirectories in the workspace directory (or a subdirectory).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "record_wp_step",
                "description": "Record a CTF Writeup-style milestone node in the Research Graph whenever a key clue, vulnerability discovery, exploit script, pivot, or confirmed flag is achieved.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "stage": {
                            "type": "string",
                            "enum": ["recon", "analysis", "exploit", "pivot", "confirmed"]
                        },
                        "title": {
                            "type": "string",
                            "description": "Concise WP step heading (<= 60 chars)"
                        },
                        "summary": {
                            "type": "string",
                            "description": "Key finding, payload, or grounded conclusion"
                        },
                        "branch_from_parent": {
                            "type": "boolean"
                        }
                    },
                    "required": ["stage", "title", "summary"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "canvas_upsert_node",
                "description": "Create or update a free-form reasoning node on the shared Research Graph canvas (supports local call graphs, dual symbol names, dual-track pseudocode/cleaned/asm code, and extracted data).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "node_id": { "type": "string", "description": "Optional existing node_id to update in place." },
                        "title": { "type": "string", "description": "Short readable card headline." },
                        "summary": { "type": "string", "description": "Concise human-readable takeaway or observation." },
                        "kind": { "type": "string", "enum": ["entity", "data", "analysis", "group", "finding", "capability"] },
                        "parent_ids": { "type": "array", "items": { "type": "string" }, "description": "Optional parent node IDs to connect from." },
                        "edge_label": { "type": "string", "description": "Semantic edge label (e.g. 'calls', 'extracts', 'decrypts', 'leads_to', 'verifies', 'refutes')." },
                        "group_id": { "type": "string", "description": "Optional macro group node ID this node belongs to." },
                        "original_name": { "type": "string", "description": "Original symbol name (e.g. sub_4015A0)." },
                        "semantic_name": { "type": "string", "description": "Human-meaningful semantic name (e.g. rc4_crypt)." },
                        "address": { "type": "string", "description": "Address or location anchor (e.g. 0x4015a0)." },
                        "raw_pseudocode": { "type": "string", "description": "Verbatim decompiler pseudocode for verification." },
                        "cleaned_code": { "type": "string", "description": "Annotated/cleaned readable code for fast human review." },
                        "raw_asm": { "type": "string", "description": "Relevant disassembly snippet when needed." },
                        "extracted_data": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "label": { "type": "string" },
                                    "value": { "type": "string" },
                                    "note": { "type": "string" }
                                },
                                "required": ["label", "value"]
                            }
                        },
                        "evidence_path": { "type": "string", "description": "Optional workspace evidence artifact path." }
                    },
                    "required": ["title", "summary"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "canvas_group_nodes",
                "description": "Converge a cluster of related canvas nodes (e.g. local call subgraph + extracted constants) into one collapsible macro group node.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "group_id": { "type": "string", "description": "Optional existing group node_id to update." },
                        "title": { "type": "string", "description": "Macro group headline." },
                        "summary": { "type": "string", "description": "Plain-language summary of what this logical cluster does." },
                        "member_ids": { "type": "array", "items": { "type": "string" }, "description": "Child node IDs to fold into this macro group." },
                        "parent_ids": { "type": "array", "items": { "type": "string" }, "description": "Optional upstream parent node IDs for the macro group." },
                        "collapsed_default": { "type": "boolean", "description": "Whether to show collapsed by default (default true)." }
                    },
                    "required": ["title", "summary", "member_ids"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Read",
                "description": "Read a file inside the workspace or host path with line numbers (preferred over shell cat/head/tail).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string" },
                        "path": { "type": "string" },
                        "offset": { "type": "integer" },
                        "limit": { "type": "integer" },
                        "description": { "type": "string" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Write",
                "description": "Create or overwrite a file cleanly (preferred over shell echo/cat redirection).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string" },
                        "path": { "type": "string" },
                        "content": { "type": "string" },
                        "description": { "type": "string" }
                    },
                    "required": ["content"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Edit",
                "description": "Perform an exact search-and-replace edit in a file (preferred over sed/python one-liners).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "Path to the target file to edit (relative to workspace or absolute)."
                        },
                        "path": { "type": "string" },
                        "old_string": { "type": "string" },
                        "new_string": { "type": "string" },
                        "replace_all": { "type": "boolean" },
                        "description": { "type": "string" }
                    },
                    "required": ["file_path", "old_string", "new_string"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Glob",
                "description": "Find files matching a filename/extension glob pattern (e.g. **/*.rs, *.py) inside workspace.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "path": { "type": "string" },
                        "description": { "type": "string" }
                    },
                    "required": ["pattern"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Grep",
                "description": "Search file contents with regex or literal substring across the workspace (preferred over raw grep/rg in shell).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "path": { "type": "string" },
                        "case_insensitive": { "type": "boolean" },
                        "description": { "type": "string" }
                    },
                    "required": ["pattern"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "deliver_files",
                "description": "Register final deliverable/report/evidence file paths generated during the task.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "files": { "type": "array", "items": { "type": "string" } },
                        "summary": { "type": "string" }
                    },
                    "required": ["files"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "AskUserQuestion",
                "description": "Ask the user for clarification or confirmation when target scope/intent is genuinely ambiguous.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "question": { "type": "string" },
                        "options": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["question"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "Skill",
                "description": "Load the full SKILL.md methodology, tool recipes, & scripts of an installed Handler skill by its exact slug from the Installed Skills Catalog in the system prompt.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slug": { "type": "string" }
                    },
                    "required": ["slug"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "kb_search",
                "description": "Search the built-in Rust Knowledge Base (FTS5 + cybersecurity synonyms). Prefer short keywords and optionally filter by category (e.g. '01-Web', '02-Pwn', '03-Reverse', '07-Mobile').",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "category": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "kb_read",
                "description": "Read a Knowledge Base entry by relative path.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "kb_create",
                "description": "Create a persistent Knowledge Base Markdown note in one of the 13 domain categories.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "category": { "type": "string" },
                        "title": { "type": "string" },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "content": { "type": "string" }
                    },
                    "required": ["category", "title", "content"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "memory_search",
                "description": "Search Handler Multi-Agent Shared Memory (FTS5 + 2-hop [[wikilink]] spreading).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "scope": { "type": "string", "enum": ["everywhere", "project", "agent"] },
                        "kind": { "type": "string", "enum": ["user", "feedback", "project", "reference", "finding"] },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "memory_read",
                "description": "Read a Shared Memory note by slug (returns Unknown if missing or corrupt).",
                "parameters": {
                    "type": "object",
                    "properties": { "slug": { "type": "string" } },
                    "required": ["slug"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "memory_write",
                "description": "Write an atomic Shared Memory note. Findings targeting project/everywhere require Confirmed + non-empty evidence_path.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slug": { "type": "string" },
                        "scope": { "type": "string", "enum": ["everywhere", "project", "agent"] },
                        "kind": { "type": "string", "enum": ["user", "feedback", "project", "reference", "finding"] },
                        "title": { "type": "string" },
                        "body": { "type": "string" },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "verdict": { "type": "string", "enum": ["Confirmed", "Draft"] },
                        "evidence_path": { "type": "string" },
                        "pinned": { "type": "boolean" }
                    },
                    "required": ["scope", "kind", "title", "body"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "memory_link",
                "description": "Link two Shared Memory notes bidirectionally via [[slug]].",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "from_slug": { "type": "string" },
                        "to_slug": { "type": "string" }
                    },
                    "required": ["from_slug", "to_slug"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "kb_list_tree",
                "description": "Browse the real folder tree of the local Knowledge Base (respecting .kbignore).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rel_dir": { "type": "string" },
                        "depth": { "type": "integer" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "container_run",
                "description": "Run a fast command inside a Docker tool slot (java8/java/pwn/forensics/iot/sage/deno/python) or any local image. Automatically mirrors the active conversation workspace (including WSL & non-ASCII paths) into `/work` and syncs artifacts back; reuses warm session containers when active.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slot": { "type": "string", "description": "Tool slot (java8/java/pwn/forensics/iot/sage/deno/python) or local Docker image tag" },
                        "cmd": { "type": "array", "items": { "type": "string" }, "description": "Command argv array, e.g. [\"bash\", \"-lc\", \"javac /work/Stage1.java && java -cp /work Stage1\"]" },
                        "workdir": { "type": "string" },
                        "network": { "type": "string", "enum": ["none", "bridge", "host"] },
                        "timeout_secs": { "type": "integer" }
                    },
                    "required": ["slot", "cmd"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "container_session_start",
                "description": "Start a persistent Docker debugging/solving session container mounted at /work.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slot": { "type": "string" },
                        "workdir": { "type": "string" },
                        "network": { "type": "string", "enum": ["none", "bridge", "host"] }
                    },
                    "required": ["slot"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "container_session_exec",
                "description": "Execute an argv array command inside an active Docker session container.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "cmd": { "type": "array", "items": { "type": "string" } },
                        "timeout_secs": { "type": "integer" }
                    },
                    "required": ["session_id", "cmd"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "container_session_stop",
                "description": "Stop and remove an active Docker session container.",
                "parameters": {
                    "type": "object",
                    "properties": { "session_id": { "type": "string" } },
                    "required": ["session_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_lookup",
                "description": "Lookup a single CVE record from NVD v2 with 24h local SQLite cache & offline fallback.",
                "parameters": {
                    "type": "object",
                    "properties": { "cve_id": { "type": "string" } },
                    "required": ["cve_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_search",
                "description": "Search CVEs by product/component/version keyword and optional severity (LOW/MEDIUM/HIGH/CRITICAL).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "keyword": { "type": "string" },
                        "severity": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["keyword"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_enrich",
                "description": "Enrich a CVE in parallel with NVD + FIRST EPSS + CISA KEV + GitHub PoC/Nuclei hints + MITRE ATT&CK mapping.",
                "parameters": {
                    "type": "object",
                    "properties": { "cve_id": { "type": "string" } },
                    "required": ["cve_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_prioritize",
                "description": "Prioritize a list of CVEs by CVSS * EPSS * KEV(2x) * Exploit(1.5x).",
                "parameters": {
                    "type": "object",
                    "properties": { "cve_ids": { "type": "array", "items": { "type": "string" } } },
                    "required": ["cve_ids"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "osv_batch",
                "description": "Batch check dependency packages against OSV.dev.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "packages": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": { "type": "string" },
                                    "ecosystem": { "type": "string" },
                                    "version": { "type": "string" }
                                },
                                "required": ["name"]
                            }
                        }
                    },
                    "required": ["packages"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_trending",
                "description": "List recent actively exploited vulnerabilities from CISA KEV.",
                "parameters": {
                    "type": "object",
                    "properties": { "limit": { "type": "integer" } }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cvss_parse",
                "description": "Offline parse CVSS v3.1 / v4.0 vector string and compute base score & severity.",
                "parameters": {
                    "type": "object",
                    "properties": { "vector": { "type": "string" } },
                    "required": ["vector"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_to_attack",
                "description": "Offline map CWE IDs to MITRE ATT&CK tactics & techniques.",
                "parameters": {
                    "type": "object",
                    "properties": { "cwes": { "type": "array", "items": { "type": "string" } } },
                    "required": ["cwes"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "cve_save_to_kb",
                "description": "Archive an enriched CVE intelligence report directly into the local Knowledge Base.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cve_id": { "type": "string" },
                        "category": { "type": "string" },
                        "notes": { "type": "string" }
                    },
                    "required": ["cve_id"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "report_capability",
                "description": "Report an unlocked offensive capability (credential/token, arbitrary file read/write, sensitive endpoint, leaked secret/key/algorithm, or RCE shell) with its real disk evidence_path to light up the Capabilities Backpack and causal TDG attack graph.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["credential", "file_read", "file_write", "endpoint", "secret", "rce"] },
                        "label": { "type": "string", "description": "Short capability label, e.g. 'admin:123456' or '/download 任意文件读'" },
                        "detail": { "type": "string", "description": "Brief factual explanation of how this capability was obtained" },
                        "evidence_path": { "type": "string", "description": "Relative path to saved proof under artifacts/" }
                    },
                    "required": ["kind", "label", "evidence_path"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "report_finding",
                "description": "Submit a verified vulnerability or captured Flag to Track-A JEV verification with real disk evidence_path to record a Confirmed/Verify Finding node in the TDG causal graph.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string" },
                        "summary": { "type": "string" },
                        "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "evidence_path": { "type": "string" },
                        "requires_capability_ids": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["title", "summary", "evidence_path"]
                }
            }
        }),
    ]
}

pub(crate) fn build_compact_skill_catalog_summary(state: &DesktopState) -> String {
    use std::collections::{BTreeMap, HashSet};

    let hidden_slugs = state.load_hidden_skill_slugs();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_slugs: HashSet<String> = HashSet::new();

    for item in state.list_builtin_skill_catalog() {
        if !item.installed || !item.enabled {
            continue;
        }
        let norm = handler_core::normalize_skill_slug(&item.slug);
        if hidden_slugs.contains(&norm) || !seen_slugs.insert(norm) {
            continue;
        }
        grouped.entry(item.category).or_default().push(item.slug);
    }

    if let Ok(entries) = fs::read_dir(&state.user_skills_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.join("SKILL.md").is_file() {
                continue;
            }
            if let Some(slug) = path.file_name().and_then(|n| n.to_str()) {
                let norm = handler_core::normalize_skill_slug(slug);
                if hidden_slugs.contains(&norm) || !seen_slugs.insert(norm) {
                    continue;
                }
                grouped
                    .entry("user-custom".to_string())
                    .or_default()
                    .push(slug.to_string());
            }
        }
    }

    if grouped.is_empty() {
        return String::new();
    }

    let priority = [
        "binary-re",
        "binary-pwn",
        "web-api",
        "mobile-iot",
        "code-audit",
        "crypto-web3",
        "forensics-ir",
        "cloud-native",
        "internal-ad",
        "ai-security",
        "src-bounty",
        "meta-orchestration",
        "ctf",
        "red-blue",
        "general-dev",
        "user-custom",
    ];

    let mut lines = Vec::new();
    for cat in priority {
        if let Some(mut slugs) = grouped.remove(cat) {
            if slugs.is_empty() {
                continue;
            }
            slugs.sort();
            let joined = slugs
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("- **{cat}** ({}): {joined}", slugs.len()));
        }
    }
    for (cat, mut slugs) in grouped {
        if slugs.is_empty() {
            continue;
        }
        slugs.sort();
        let joined = slugs
            .iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("- **{cat}** ({}): {joined}", slugs.len()));
    }

    lines.join("\n")
}

pub(crate) fn build_agent_system_prompt(
    state: &DesktopState,
    ws: &Workspace,
    host_env: &str,
    wsl_distro: &str,
    exec_mode: ExecutionMode,
    core_state: &CoreStateBlock,
) -> String {
    let role = match exec_mode {
        ExecutionMode::Fast => PromptRole::Quick,
        ExecutionMode::Solo => PromptRole::SoloOperator,
        ExecutionMode::MasterWorker => PromptRole::Coordinator,
        ExecutionMode::Swarm => PromptRole::ClusterOrchestrator,
    };

    let role_template = fs::read_to_string(state.prompts_dir.join(role.template_filename()))
        .or_else(|_| fs::read_to_string(state.prompts_dir.join("master_system.md")))
        .unwrap_or_else(|_| crate::state::EMBEDDED_MASTER_SYSTEM_PROMPT.to_string());

    let ws_display = ws.root().display().to_string();
    let wsl_path_hint = if cfg!(windows) {
        win_to_wsl_path(&ws_display).unwrap_or_else(|_| ws_display.clone())
    } else {
        ws_display.clone()
    };

    let hosts_disk = crate::hosts::load_hosts_disk_state(&state.handler_home());
    let ssh_summary = if hosts_disk.ssh_hosts.is_empty() {
        "None configured".to_string()
    } else {
        hosts_disk
            .ssh_hosts
            .iter()
            .map(|h| {
                format!(
                    "`{}` ({}@{}:{}, notes: {})",
                    h.id,
                    h.username,
                    h.host,
                    h.port,
                    if h.notes.trim().is_empty() {
                        "-"
                    } else {
                        h.notes.trim()
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };

    let mut project_instructions_parts: Vec<String> = Vec::new();
    let dot_agent_goal = fs::read_to_string(ws.root().join(".agent").join("goal.md")).unwrap_or_default();
    let agents_md = fs::read_to_string(ws.root().join("AGENTS.md")).unwrap_or_default();
    if !dot_agent_goal.trim().is_empty() {
        project_instructions_parts.push(dot_agent_goal.trim().to_string());
    }
    if !agents_md.trim().is_empty() && agents_md.trim() != dot_agent_goal.trim() {
        project_instructions_parts.push(agents_md.trim().to_string());
    }
    let agents_md = project_instructions_parts.join("\n\n");
    let memory_digest = state
        .shared_memory
        .build_agent_digest(Some(&ws.config().project_slug), Some("main"), 1500)
        .unwrap_or_default();

    let available_tools: Vec<String> = crate::state::lock_or_recover(&state.cached_security_tools)
        .iter()
        .filter(|t| t.installed)
        .map(|t| t.name.clone())
        .take(36)
        .collect();

    let assembled = assemble_three_layer_prompt(
        role,
        &role_template,
        &DynamicPromptContext {
            host_label: format!("{host_env} (WSL Distro: {wsl_distro}; SSH: {ssh_summary})"),
            work_dir: format!("{ws_display} (Linux/Kali path: {wsl_path_hint})"),
            available_tools,
            project_instructions: agents_md,
            memory_digest,
            docker_workbench_summary: state.build_docker_prompt_summary(&ws.config().project_slug),
        },
        &TurnReminderContext::default(),
    );

    let mut prompt = format!(
        "{}\n\n## Live Desktop Agent Runtime\n\
         - **Active Mode**: `{}` (Execution Mode: {:?})\n\
         - **Default Execution Host**: `{host_env}` (WSL Distro: `{wsl_distro}`)\n\
         - **Configured SSH Hosts**: {ssh_summary}\n\
         - **Conversation Workdir**: `{ws_display}` (Linux/Kali path: `{wsl_path_hint}`)\n\
         - **Conversational Intelligence Rule**:\n\
           1. Respond naturally, thoughtfully, and accurately in the same language as the user (Chinese if the user writes Chinese).\n\
           2. For ordinary greetings or purely conceptual Q&A that need no target/file interaction, reply directly without calling tools.\n\
           3. Never fabricate command outputs, file contents, vulnerabilities, or flags. Only cite facts observed from real tool outputs.\n",
        assembled.full_system_prompt(),
        exec_mode.as_str(),
        exec_mode
    );

    if exec_mode != ExecutionMode::Fast {
        let enabled_v2 = state.load_mcp_v2_servers();
        let mcp_inventory_summary: Vec<String> = enabled_v2
            .iter()
            .filter(|m| m.enabled)
            .map(|m| {
                let cnt = if !m.last_tools.is_empty() {
                    m.last_tools.len()
                } else {
                    m.last_tool_count.max(0) as usize
                };
                format!("`{}`({}/{cnt}t)", m.id, m.transport)
            })
            .collect();
        let ready_tools_summary: Vec<String> = crate::state::lock_or_recover(&state.cached_security_tools)
            .iter()
            .filter(|t| t.installed)
            .take(28)
            .map(|t| t.binary.clone())
            .collect();
        let (docker_ok, docker_ver, _) = state.docker_engine.check_daemon();
        let docker_summary = if docker_ok {
            format!(
                "Docker ONLINE ({}) — use `container_*` tools (slots: pwn/forensics/sage/python) or Docker MCPs (`playwright-mcp`, `cyberchef-mcp`)",
                docker_ver.unwrap_or_else(|| "ready".to_string())
            )
        } else {
            "Docker offline (use WSL2 Kali / builtin Rust MCPs)".to_string()
        };
        let installed_cli_summary = if exec_mode == ExecutionMode::Swarm {
            let clis = list_available_external_cli_agents(state);
            if clis.is_empty() {
                "builtin specialists (`recon_scout`, `web_auditor`, `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`, `ai_security_auditor`)".to_string()
            } else {
                let list: Vec<String> = clis
                    .iter()
                    .map(|(id, label, env)| format!("`{id}` ({label} @ {env})"))
                    .collect();
                format!(
                    "**Cluster External CLIs**: [{}] + builtin specialists (`recon_scout`, `web_auditor`, `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`, `ai_security_auditor`)",
                    list.join(", ")
                )
            }
        } else {
            "builtin specialists ONLY (`recon_scout`, `web_auditor`, `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`, `ai_security_auditor`; external CLIs restricted to Cluster mode)".to_string()
        };
        let mode_orchestration_rule = match exec_mode {
            ExecutionMode::MasterWorker => {
                "  10. **MasterWorker (`legion` Commander + Soldier)**: You are Commander. Only split across built-in specialists (`spawn_agent` / `followup_task` / `interrupt_agent` / `wait_agent`) when multiple independent surfaces exist. Use `fork_turns='all'` for same-surface deep dives and `fork_turns='none'` for independent review. External CLIs are disabled in MasterWorker.\n"
            }
            ExecutionMode::Swarm => {
                "  10. **Cluster (Swarm) Orchestration**: Only mode permitted to spawn external CLIs (`codex`/`claude`/`grok`/`cyberstrike`/`opencode`) alongside built-in specialists via `spawn_agent` / `spawn_agent_lane`. Reuse idle agents with `followup_task`, deliver passive hints via `send_message`, soft-interrupt off-track agents via `interrupt_agent`, and wait event-driven via `wait_agent`.\n"
            }
            _ => "",
        };
        prompt.push_str(&format!(
            "  4. For any target, project, script, or workspace task, NEVER stop halfway after writing a script, stating a plan, or spawning background subagents—immediately execute and keep progressing until JEV-verified completion or all high-priority surfaces are exhausted.\n\
               5. Whenever you invoke any tool, first write one crisp sentence in the user's language (using backticks around filenames or commands) explaining what you are about to check, run, or edit.\n\
               6. **Active Handler Arsenal Inventory & Progressive Efficiency (MANDATORY)**:\n\
                  - **All Enabled MCP Servers** (call direct tools `mcp__kali_mcp__*`/`mcp__cyberchef__*`/`cve_*`/`kb_*`/`container_*` OR call ANY server via `mcp_call_server`; stateful external MCPs like `pwndbg-mcp`/`ghidra-reva-mcp`/`re-mcp` keep persistent live sessions across tool calls — e.g. `pwndbg-mcp`: `load_executable` -> `breakpoint_set` -> `debug_run` -> `registers`/`telescope`/`vmmap`): {}\n\
                  - **Docker Workbench**: {}\n\
                  - **Ready Kali CLI Tools**: [{}]\n\
                  - **Skills & Knowledge Base**: When tackling RE, Pwn, Web, Mobile, Crypto, or Forensics tasks, ALWAYS load 1–2 matching playbooks via `Skill(slug)` using exact slugs from the Installed Skills Catalog below BEFORE writing analysis/exploit scripts (e.g. `re-triage-static-dynamic`, `re-unpack-antidebug`, `re-crypto-algo-recovery`, `pwn-env-triage-patch`, `pwn-stack-rop-ret2libc`, `pwn-fmtstr-exploitation`), and query `kb_search` with short precise keywords + optional `category` (`01-Web`, `02-Pwn`, `03-Reverse`, `07-Mobile`) / `memory_search` before brute-forcing!\n\
                  - **Read Actual Code & Fast Discovery**: NEVER guess third-party library internals (`node_modules`, Python site-packages, vendor crates) from memory—directly read the dependency's implementation file. NEVER run `find /` across the root filesystem (stalls on WSL `/mnt/*`); inspect `/proc/<pid>/cwd`, workspace paths, or targeted directories.\n\
                  - **NO Single-Request Loops**: NEVER call `kali_http_request` >3–4 times in a row; write ONE compact Python batch script in `scratch/` and run it once, or use `start_background_task` for >20s scans.\n\
               7. **Specialist & External CLI Subagents**: When using `spawn_agent_lane`, `delegate_to_worker`, or `dispatch_swarm_legion`, choose the best fit from: {}.\n\
               8. **Dual-Channel Capabilities & Findings (`report_capability` / `report_finding`)**: Whenever you confirm a real capability or verified finding, call `report_capability` or `report_finding` ONCE per distinct item with a real `evidence_path` under `artifacts/`.\n\
               9. **Shared Research Graph Canvas (`canvas_upsert_node` / `canvas_group_nodes`)**: Use the shared canvas flexibly as your live thinking & evidence map—never spam trivial shell steps, but DO record high-signal milestones, local call subgraphs, dual symbol names (`original_name` + `semantic_name`), raw vs. cleaned code (`raw_pseudocode` + `cleaned_code` + `raw_asm`), extracted crypto constants/tables (`extracted_data`), and multi-hop exploit primitive chains (`parent_ids` + `edge_label` like `calls`, `decrypts`, `enables`, `verifies`). When a related cluster is understood, converge it into a collapsible macro node via `canvas_group_nodes`.\n\\
               10. **Path Hygiene**: Check the L2 Capabilities Backpack and Workspace Artifact Index BEFORE reading files again.\n{}{}",
            if mcp_inventory_summary.is_empty() {
                "builtin MCPs".to_string()
            } else {
                mcp_inventory_summary.join(", ")
            },
            docker_summary,
            ready_tools_summary.join(", "),
            installed_cli_summary,
            mode_orchestration_rule,
            {
                let skill_catalog_summary = build_compact_skill_catalog_summary(state);
                if skill_catalog_summary.is_empty() {
                    String::new()
                } else {
                    format!(
                        "\n### Installed Skills Catalog (call `Skill(slug)` on demand)\n{skill_catalog_summary}\n"
                    )
                }
            }
        ));
    } else {
        prompt.push_str(
            "  4. Fast/Quick zero-tool mode is active: do not call tools; answer directly.\n",
        );
    }

    prompt.push('\n');
    prompt.push_str(&core_state.render_prompt_markdown());
    prompt
}

pub(crate) fn extract_xml_tool_calls(text: &str) -> (Vec<ParsedToolCall>, String) {
    let mut calls = Vec::new();
    let mut cleaned = String::new();
    let mut rest = text;

    while let Some(start) = rest.find("<tool_call>") {
        cleaned.push_str(&rest[..start]);
        let after_open = &rest[start + "<tool_call>".len()..];
        if let Some(end) = after_open.find("</tool_call>") {
            let inner = after_open[..end].trim();
            if let Ok(val) = serde_json::from_str::<Value>(inner) {
                if let Some(name) = val.get("name").and_then(Value::as_str) {
                    let args_val = val.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let args_str = if let Some(s) = args_val.as_str() {
                        s.to_string()
                    } else {
                        args_val.to_string()
                    };
                    calls.push(ParsedToolCall {
                        id: format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                        name: name.to_string(),
                        arguments_json: args_str,
                    });
                }
            }
            rest = &after_open[end + "</tool_call>".len()..];
        } else {
            break;
        }
    }
    cleaned.push_str(rest);
    (calls, cleaned.trim().to_string())
}

pub(crate) fn is_path_inside_workspace(target: &Path, ws_root: &Path) -> bool {
    fn lexically_normalize(p: &Path) -> PathBuf {
        use std::path::Component;
        let mut out = PathBuf::new();
        for comp in p.components() {
            match comp {
                Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                    if can_pop {
                        out.pop();
                    }
                }
                Component::Normal(s) => out.push(s),
            }
        }
        out
    }

    let norm_target = lexically_normalize(target);
    let norm_root = lexically_normalize(ws_root);

    if cfg!(windows) {
        let canonical_win = |p: &Path| -> String {
            let s = p.to_string_lossy().replace('/', "\\");
            let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            let trimmed = s.trim_end_matches('\\');
            if trimmed.ends_with(':') {
                format!("{trimmed}\\").to_ascii_lowercase()
            } else {
                trimmed.to_ascii_lowercase()
            }
        };
        let t = canonical_win(&norm_target);
        let r = canonical_win(&norm_root);
        if r.is_empty() {
            return false;
        }
        if t == r {
            return true;
        }
        let prefix = if r.ends_with('\\') {
            r
        } else {
            format!("{r}\\")
        };
        t.starts_with(&prefix)
    } else {
        norm_target.starts_with(&norm_root)
    }
}

fn resolve_workspace_file_path(
    ws: &Workspace,
    raw: &str,
    wsl_distro: &str,
) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return ws.root().to_path_buf();
    }
    if let Some(rel) = trimmed.strip_prefix("./") {
        return ws.root().join(rel);
    }
    if trimmed.starts_with('/') {
        return resolve_host_path_for_os(trimmed, wsl_distro);
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        p
    } else {
        let in_ws = ws.root().join(&p);
        if in_ws.exists() {
            in_ws
        } else if let Some(ref src) = ws.config().source_dir {
            let src_path = resolve_host_path_for_os(src, wsl_distro).join(&p);
            if src_path.exists() {
                return src_path;
            }
            in_ws
        } else {
            in_ws
        }
    }
}

pub(crate) fn truncate_preview(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push_str("\n...(truncated)");
        s
    }
}

fn cap_canvas_blob(raw: &str, max_bytes: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n...(truncated)", &trimmed[..end])
}

fn merge_canvas_meta_json(existing_meta_json: Option<&str>, patch: serde_json::Map<String, Value>) -> String {
    let mut root_obj = existing_meta_json
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let mut canvas_obj = root_obj
        .get("canvas_meta")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    for (k, v) in patch {
        if k == "edge_labels" {
            if let Some(new_labels) = v.as_object() {
                let mut merged_labels = canvas_obj
                    .get("edge_labels")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (ek, ev) in new_labels {
                    merged_labels.insert(ek.clone(), ev.clone());
                }
                canvas_obj.insert("edge_labels".to_string(), Value::Object(merged_labels));
                continue;
            }
        }
        canvas_obj.insert(k, v);
    }

    root_obj.insert("canvas_meta".to_string(), Value::Object(canvas_obj));
    serde_json::to_string(&Value::Object(root_obj)).unwrap_or_else(|_| "{}".to_string())
}

fn map_canvas_edge_relation(label: &str) -> handler_core::EdgeRelation {
    match label.trim().to_ascii_lowercase().as_str() {
        "verifies" | "confirms" | "verified_by" => handler_core::EdgeRelation::Verifies,
        "unlocks" => handler_core::EdgeRelation::Unlocks,
        "extracts" | "produces" | "outputs" => handler_core::EdgeRelation::Produces,
        "tests" | "probes" => handler_core::EdgeRelation::Tests,
        "requires" | "depends_on" => handler_core::EdgeRelation::Requires,
        "branches_to" | "refutes" | "pivots" => handler_core::EdgeRelation::BranchesTo,
        _ => handler_core::EdgeRelation::Derives,
    }
}

fn classify_tool_call(name: &str) -> (&'static str, &'static str) {
    if name.starts_with("mcp__cyberchef__") {
        return ("mcp", "MCP · CyberChef 解码");
    }
    if name.starts_with("mcp__kali_mcp__") {
        return ("mcp", "MCP · Kali 工具链");
    }
    if name == "mcp_discover_tools" {
        return ("mcp", "MCP-Zero 工具发现");
    }
    if name.starts_with("mcp__") || name == "mcp_call_server" {
        return ("mcp", "调用 MCP 服务");
    }
    if name.starts_with("container_") {
        return ("container", "Docker 容器环境");
    }
    if name.starts_with("cve_") || name == "osv_batch" || name == "cvss_parse" {
        return ("mcp", "MCP · CVE 情报");
    }
    match name {
        "read_file" | "list_dir" | "Read" | "Glob" | "Grep" => ("explore", "探索文件"),
        "run_shell" => ("command", "执行命令"),
        "start_background_task" | "check_background_task" | "stop_background_task" => {
            ("command", "后台任务")
        }
        "write_file" | "Write" | "Edit" => ("edit", "编辑文件"),
        "delegate_to_worker"
        | "dispatch_swarm_legion"
        | "spawn_observer"
        | "spawn_agent"
        | "send_message"
        | "followup_task"
        | "wait_agent"
        | "interrupt_agent"
        | "list_agents"
        | "close_agent"
        | "spawn_agent_lane"
        | "poll_agent_lanes"
        | "send_lane_directive"
        | "close_agent_lane" => ("subagent", "多智能体协同"),
        "update_core_state" | "record_wp_step" | "report_capability" | "report_finding"
        | "memory_search" | "memory_read" | "memory_write" | "memory_link" => {
            ("memory", "记忆与图谱")
        }
        "kb_search" | "kb_read" | "kb_create" | "kb_list_tree" => ("knowledge", "知识库检索"),
        "Skill" => ("skill", "调用技能"),
        "deliver_files" | "AskUserQuestion" => ("deliver", "交付与交互"),
        _ => ("tool", "调用工具"),
    }
}

fn format_step_title(name: &str, args: &Value) -> String {
    if let Some(tool) = name.strip_prefix("mcp__cyberchef__") {
        return format!("MCP[cyberchef]: {tool}");
    }
    if let Some(tool) = name.strip_prefix("mcp__kali_mcp__") {
        if tool == "kali_http_request" {
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let raw_url = args
                .get("url")
                .or_else(|| args.get("target"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let path_part = raw_url
                .strip_prefix("http://")
                .or_else(|| raw_url.strip_prefix("https://"))
                .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
                .unwrap_or(if raw_url.is_empty() { "/" } else { raw_url });
            return format!("HTTP {method} {}", truncate_preview(path_part, 46));
        }
        let hint = args
            .get("url")
            .or_else(|| args.get("target"))
            .or_else(|| args.get("command"))
            .and_then(Value::as_str)
            .map(|s| format!(" ({})", truncate_preview(s, 36)))
            .unwrap_or_default();
        return format!("MCP[kali_mcp]: {tool}{hint}");
    }
    if name == "mcp_call_server" {
        let srv = args.get("server_name").and_then(Value::as_str).unwrap_or("mcp");
        let tn = args.get("tool_name").and_then(Value::as_str).unwrap_or("list_tools");
        return format!("MCP[{srv}]: {tn}");
    }
    match name {
        "run_shell" => {
            let cmd = args.get("command").and_then(Value::as_str).unwrap_or("").trim();
            let short: String = cmd.chars().take(68).collect();
            if short.is_empty() {
                "执行命令".to_string()
            } else {
                format!("执行命令: {short}")
            }
        }
        "start_background_task" => {
            let label = args
                .get("title")
                .or_else(|| args.get("command"))
                .and_then(Value::as_str)
                .unwrap_or("后台命令")
                .trim();
            format!("启动后台任务: {}", label.chars().take(52).collect::<String>())
        }
        "check_background_task" => {
            let tid = args.get("task_id").and_then(Value::as_str).unwrap_or("全部");
            format!("查询后台任务: {tid}")
        }
        "stop_background_task" => {
            let tid = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            format!("停止后台任务: {tid}")
        }
        "read_file" | "Read" => {
            let p = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .and_then(Value::as_str)
                .unwrap_or(".");
            format!("读取文件: {p}")
        }
        "write_file" | "Write" | "Edit" => {
            let p = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .and_then(Value::as_str)
                .unwrap_or(".");
            format!("{name}: {p}")
        }
        "Glob" | "Grep" => {
            let pat = args.get("pattern").and_then(Value::as_str).unwrap_or("*");
            format!("{name}: {pat}")
        }
        "kb_search" | "memory_search" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("");
            format!("{name}: {q}")
        }
        "kb_read" => format!(
            "kb_read: {}",
            args.get("path").and_then(Value::as_str).unwrap_or("")
        ),
        "kb_create" => format!(
            "kb_create: {}",
            args.get("title").and_then(Value::as_str).unwrap_or("")
        ),
        "memory_read" => format!(
            "memory_read: {}",
            args.get("slug").and_then(Value::as_str).unwrap_or("")
        ),
        "memory_write" => format!(
            "memory_write: {}",
            args.get("title").and_then(Value::as_str).unwrap_or("")
        ),
        "memory_link" => format!(
            "memory_link: {} <-> {}",
            args.get("from_slug").and_then(Value::as_str).unwrap_or(""),
            args.get("to_slug").and_then(Value::as_str).unwrap_or("")
        ),
        "Skill" => format!(
            "加载技能: {}",
            args.get("slug").and_then(Value::as_str).unwrap_or("")
        ),
        "list_dir" => {
            let p = args.get("path").and_then(Value::as_str).unwrap_or(".");
            format!("探索目录: {p}")
        }
        "delegate_to_worker" => {
            let obj = args.get("objective").and_then(Value::as_str).unwrap_or("微任务");
            format!("委派子智能体: {}", obj.chars().take(52).collect::<String>())
        }
        "spawn_observer" => {
            let obj = args.get("target_claim").and_then(Value::as_str).unwrap_or("结论核验");
            format!("Observer 审计: {}", obj.chars().take(52).collect::<String>())
        }
        "dispatch_swarm_legion" => "并发调度 Swarm 集群分支".to_string(),
        "update_core_state" => "更新 L2 核心状态块".to_string(),
        "record_wp_step" => {
            let t = args.get("title").and_then(Value::as_str).unwrap_or("关键节点");
            format!("记录 WP 节点: {}", t.chars().take(48).collect::<String>())
        }
        other => format!("调用工具: {other}"),
    }
}

fn build_pending_step_item(call: &ParsedToolCall) -> StepStreamItem {
    let args: Value = serde_json::from_str(&call.arguments_json).unwrap_or_else(|_| json!({}));
    let kind: String = if call.name.starts_with("mcp__cyberchef__") {
        "mcp:cyberchef".to_string()
    } else if call.name.starts_with("mcp__kali_mcp__") {
        "mcp:kali_mcp".to_string()
    } else if call.name == "mcp_call_server" {
        let srv = args.get("server_name").and_then(Value::as_str).unwrap_or("external");
        format!("mcp:{srv}")
    } else if call.name.starts_with("container_") {
        format!("docker:{}", call.name)
    } else if call.name == "Skill" {
        let slug = args.get("slug").and_then(Value::as_str).unwrap_or("skill");
        format!("skill:{slug}")
    } else if call.name == "delegate_to_worker" {
        let sp = args.get("specialist").and_then(Value::as_str).unwrap_or("specialist");
        format!("subagent:{sp}")
    } else if call.name == "run_shell" {
        "bash".to_string()
    } else {
        call.name.clone()
    };
    StepStreamItem {
        id: call.id.clone(),
        kind,
        title: format_step_title(&call.name, &args),
        detail: "正在执行...".to_string(),
        status: Some("running".to_string()),
        output_preview: None,
        exit_code: None,
        verdict_status: None,
        evidence_path: None,
        elapsed_ms: None,
    }
}

fn auto_phase_narration(calls: &[ParsedToolCall]) -> String {
    if calls.is_empty() {
        return String::new();
    }
    let first = &calls[0];
    let args: Value = serde_json::from_str(&first.arguments_json).unwrap_or_else(|_| json!({}));
    let target = args
        .get("command")
        .or_else(|| args.get("path"))
        .and_then(Value::as_str)
        .unwrap_or(".")
        .trim();
    let short: String = target.chars().take(52).collect();
    let suffix = if calls.len() > 1 {
        format!(" 等 {} 个操作", calls.len())
    } else {
        String::new()
    };
    match first.name.as_str() {
        "run_shell" => format!("正在工作区中执行 `{short}`{suffix} 并收集输出..."),
        "read_file" => format!("正在读取 `{short}`{suffix} 以确认上下文细节..."),
        "list_dir" => format!("正在浏览 `{short}`{suffix} 的目录结构..."),
        "write_file" => format!("正在写入/更新 `{short}`{suffix}..."),
        "record_wp_step" => "正在向研究图谱记录关键 WP 里程碑...".to_string(),
        other => format!("正在调用 `{other}`{suffix}..."),
    }
}

pub(crate) async fn execute_agent_tool(
    state: &DesktopState,
    ws: &Workspace,
    run_id: &str,
    cfg: &GlobalConfig,
    host_env: &str,
    call: &ParsedToolCall,
    on_swarm_event: &mut (dyn FnMut(SwarmEvent) + Send),
) -> (String, StepStreamItem) {
    let started = Instant::now();
    let args: Value = serde_json::from_str(&call.arguments_json).unwrap_or_else(|_| json!({}));

    match call.name.as_str() {
        "run_shell" => {
            let cmd_str = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if cmd_str.is_empty() {
                let item = StepStreamItem {
                    id: call.id.clone(),
                    kind: "bash".to_string(),
                    title: "执行命令（参数缺失）".to_string(),
                    detail: "Missing `command` argument".to_string(),
                    status: Some("error".to_string()),
                    output_preview: Some("Error: `command` must be a non-empty string.".to_string()),
                    exit_code: Some(1),
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(1),
                };
                return ("Error: `command` must be a non-empty string.".to_string(), item);
            }
            if let Err(reason) = check_command_safety(&cmd_str) {
                let msg = format!("Blocked by safety guard: {reason}");
                let item = StepStreamItem {
                    id: call.id.clone(),
                    kind: "guard".to_string(),
                    title: format!("拦截高危命令: {}", cmd_str.chars().take(60).collect::<String>()),
                    detail: msg.clone(),
                    status: Some("blocked".to_string()),
                    output_preview: Some(msg.clone()),
                    exit_code: Some(1),
                    verdict_status: Some("rejected".to_string()),
                    evidence_path: None,
                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                };
                return (msg, item);
            }

            if let Some(perm_reason) = shell_permission_reason(&cmd_str) {
                if let Err(denied) = state
                    .request_tool_permission(run_id, "run_shell", "run_shell", &cmd_str, perm_reason)
                    .await
                {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "guard".to_string(),
                        title: format!("权限已拒绝: {}", cmd_str.chars().take(56).collect::<String>()),
                        detail: denied.clone(),
                        status: Some("blocked".to_string()),
                        output_preview: Some(denied.clone()),
                        exit_code: Some(1),
                        verdict_status: Some("rejected".to_string()),
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    return (denied, item);
                }
            }

            let effective_host = args
                .get("host_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(host_env);

            let cmd_timeout = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| cfg.runtime.default_timeout_secs.max(120))
                .clamp(10, 600);

            let handler_home = state.handler_home();
            let disk = crate::hosts::load_hosts_disk_state(&handler_home);
            let work_dir = ws.root().to_path_buf();
            // ExecutionRequest::artifacts_dir expects the workspace `artifacts/` root because
            // spill_if_needed already appends `<run_id>/`.
            let art_dir = ws.artifacts_dir();
            let _ = fs::create_dir_all(ws.run_artifacts_dir(run_id));

            let exec_result = if cfg!(windows) && effective_host == "host_local" {
                let win_exec = WindowsShellExecutor::new(disk.windows_shell);
                win_exec
                    .execute(&ExecutionRequest {
                        run_id: run_id.to_string(),
                        action_id: call.id.clone(),
                        command: cmd_str.clone(),
                        scratch_dir: work_dir,
                        artifacts_dir: art_dir,
                        timeout_secs: cmd_timeout,
                        max_inline_bytes: cfg.runtime.max_inline_output_bytes,
                    })
                    .await
                    .map(|out| {
                        (
                            out.exit_code,
                            out.timed_out,
                            out.inline_stdout_stderr,
                            out.artifact_path,
                        )
                    })
                    .map_err(|e| e.to_string())
            } else if let Some(ssh_cfg) = disk
                .ssh_hosts
                .iter()
                .find(|h| h.id == effective_host || h.alias == effective_host)
            {
                match crate::hosts::materialize_ssh_spec(
                    &handler_home,
                    state.gateway.secrets.as_ref(),
                    ssh_cfg,
                ) {
                    Ok(spec) => state
                        .ssh_pool
                        .execute_on_ssh(&spec, None, &cmd_str, cmd_timeout)
                        .await
                        .map(|(rc, to, out, _ms)| (rc, to, out, None))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            } else if let Some(target_distro) =
                crate::hosts::resolve_wsl_distro_for_host(&disk, effective_host, &cfg.shell.wsl_distro)
            {
                if cfg!(windows) && !is_wsl_distro_usable(&target_distro) {
                    let win_exec = WindowsShellExecutor::new(disk.windows_shell);
                    win_exec
                        .execute(&ExecutionRequest {
                            run_id: run_id.to_string(),
                            action_id: call.id.clone(),
                            command: cmd_str.clone(),
                            scratch_dir: work_dir,
                            artifacts_dir: art_dir,
                            timeout_secs: cmd_timeout,
                            max_inline_bytes: cfg.runtime.max_inline_output_bytes,
                        })
                        .await
                        .map(|out| {
                            (
                                out.exit_code,
                                out.timed_out,
                                out.inline_stdout_stderr,
                                out.artifact_path,
                            )
                        })
                        .map_err(|e| e.to_string())
                } else {
                    state
                        .shell_pool
                        .execute_in_wsl(
                            &target_distro,
                            cfg.shell.wsl_proxy_inherit,
                            &ExecutionRequest {
                                run_id: run_id.to_string(),
                                action_id: call.id.clone(),
                                command: cmd_str.clone(),
                                scratch_dir: work_dir,
                                artifacts_dir: art_dir,
                                timeout_secs: cmd_timeout,
                                max_inline_bytes: cfg.runtime.max_inline_output_bytes,
                            },
                        )
                        .await
                        .map(|out| {
                            (
                                out.exit_code,
                                out.timed_out,
                                out.inline_stdout_stderr,
                                out.artifact_path,
                            )
                        })
                        .map_err(|e| e.to_string())
                }
            } else {
                state
                    .shell_pool
                    .execute_in_wsl(
                        &cfg.shell.wsl_distro,
                        cfg.shell.wsl_proxy_inherit,
                        &ExecutionRequest {
                            run_id: run_id.to_string(),
                            action_id: call.id.clone(),
                            command: cmd_str.clone(),
                            scratch_dir: work_dir,
                            artifacts_dir: art_dir,
                            timeout_secs: cmd_timeout,
                            max_inline_bytes: cfg.runtime.max_inline_output_bytes,
                        },
                    )
                    .await
                    .map(|out| (out.exit_code, out.timed_out, out.inline_stdout_stderr, out.artifact_path))
                    .map_err(|e| e.to_string())
            };

            match exec_result {
                Ok((exit_code, timed_out, output, art_path)) => {
                    let ev_path = match art_path {
                        Some(p) => p,
                        None => {
                            let art_dir = ws.run_artifacts_dir(run_id);
                            let _ = fs::create_dir_all(&art_dir);
                            let p = art_dir.join(format!("{}.log", call.id));
                            let _ = fs::write(&p, &output);
                            p
                        }
                    };
                    let ev_str = ev_path.display().to_string();
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: "agent-1".to_string(),
                        task_id: call.id.clone(),
                        chunk: format!("$ {cmd_str}\n{output}\n"),
                    });

                    let verdict_status = if let Ok(HardGateOutcome::Decided(v)) =
                        (HardGateValidator).evaluate_deterministic(&JudgeRequest {
                            hypothesis: cmd_str.clone(),
                            success_criteria: "exit 0".to_string(),
                            evidence_path: ev_str.clone(),
                            http_diff: None,
                            command_evidence: Some(CommandEvidence {
                                command: cmd_str.clone(),
                                exit_code,
                                timed_out,
                                output_preview: output.clone(),
                                expected_regex: None,
                            }),
                        }) {
                        Some(v.status().as_str().to_string())
                    } else {
                        None
                    };

                    let status_str = if !timed_out && exit_code == Some(0) {
                        "done"
                    } else {
                        "error"
                    };
                    let summary_line = output.lines().take(2).collect::<Vec<_>>().join(" ");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "bash".to_string(),
                        title: format!("执行命令: {}", cmd_str.chars().take(68).collect::<String>()),
                        detail: if summary_line.is_empty() {
                            format!("exit={}", exit_code.unwrap_or(-1))
                        } else {
                            truncate_preview(&summary_line, 180)
                        },
                        status: Some(status_str.to_string()),
                        output_preview: if output.trim().is_empty() {
                            Some("(无输出)".to_string())
                        } else {
                            Some(truncate_preview(&output, 1800))
                        },
                        exit_code,
                        verdict_status,
                        evidence_path: Some(ev_str.clone()),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    let mut obs = format!(
                        "exit_code={:?}, timed_out={timed_out}, artifact={ev_str}\noutput:\n{output}",
                        exit_code
                    );
                    if let Some(cve_cta) = handler_brain::detect_versioned_service_banner(&output) {
                        obs.push_str(&format!("\n\n<system-reminder>\n{cve_cta}\n</system-reminder>"));
                    }
                    (obs, item)
                }
                Err(err) => {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "bash".to_string(),
                        title: format!("执行命令: {}", cmd_str.chars().take(68).collect::<String>()),
                        detail: err.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(truncate_preview(&err, 1800)),
                        exit_code: Some(1),
                        verdict_status: Some("rejected".to_string()),
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("Shell execution failed: {err}"), item)
                }
            }
        }
        "read_file" | "Read" => {
            let raw_path = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut target_path = resolve_workspace_file_path(ws, raw_path, &cfg.shell.wsl_distro);
            let mut fallback_note = String::new();
            if !target_path.is_file() {
                if let Some((alt_path, alt_rel)) = find_workspace_file_fallback(ws, run_id, raw_path) {
                    target_path = alt_path;
                    fallback_note = format!(" · 自动定位自 `{alt_rel}`");
                }
            }
            match fs::read(&target_path) {
                Ok(raw_bytes) => {
                    let non_utf8 = std::str::from_utf8(&raw_bytes).is_err();
                    let nul_count = raw_bytes.iter().take(4096).filter(|&&b| b == 0).count();
                    let text = if nul_count > 16 {
                        // Extract readable strings cleanly for binary captures instead of crashing
                        let mut printable = String::new();
                        let mut cur = Vec::new();
                        for &b in raw_bytes.iter().take(128 * 1024) {
                            if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
                                cur.push(b);
                            } else {
                                if cur.len() >= 4 {
                                    printable.push_str(&String::from_utf8_lossy(&cur));
                                    printable.push('\n');
                                }
                                cur.clear();
                            }
                        }
                        if cur.len() >= 4 {
                            printable.push_str(&String::from_utf8_lossy(&cur));
                        }
                        format!(
                            "[Binary/Mixed file: {} bytes, extracted readable text]\n{}",
                            raw_bytes.len(),
                            printable
                        )
                    } else {
                        let lossy = String::from_utf8_lossy(&raw_bytes);
                        if non_utf8 {
                            format!("[UTF-8 lossy decoded: {} bytes]\n{}", raw_bytes.len(), lossy)
                        } else {
                            lossy.into_owned()
                        }
                    };
                    let lines: Vec<&str> = text.lines().collect();
                    let start = args
                        .get("offset")
                        .or_else(|| args.get("start_line"))
                        .and_then(Value::as_u64)
                        .map(|n| n.saturating_sub(1) as usize)
                        .unwrap_or(0)
                        .min(lines.len());
                    let end = if let Some(lim) = args.get("limit").and_then(Value::as_u64) {
                        (start + lim as usize).min(lines.len())
                    } else {
                        args.get("end_line")
                            .and_then(Value::as_u64)
                            .map(|n| (n as usize).min(lines.len()))
                            .unwrap_or_else(|| (start + 250).min(lines.len()))
                    };
                    let slice = lines[start..end].join("\n");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "read_file".to_string(),
                        title: format!("读取文件: {}", raw_path),
                        detail: format!(
                            "{} ({} lines read{}{})",
                            target_path.display(),
                            end.saturating_sub(start),
                            if non_utf8 { ", lossy-utf8" } else { "" },
                            fallback_note
                        ),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&slice, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: Some(target_path.display().to_string()),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("File: {}{}\n```\n{}\n```", target_path.display(), fallback_note, slice), item)
                }
                Err(e) => {
                    let avail = list_existing_workspace_artifact_hints(ws, run_id);
                    let err_str = if avail.is_empty() {
                        e.to_string()
                    } else {
                        format!("{e} (当前工作区已有产物: {avail})")
                    };
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "read_file".to_string(),
                        title: format!("读取文件: {}", raw_path),
                        detail: err_str.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_str.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("Error reading {}: {err_str}", target_path.display()), item)
                }
            }
        }
        "write_file" | "Write" => {
            let raw_path = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            let target_path = resolve_workspace_file_path(ws, raw_path, &cfg.shell.wsl_distro);
            if !is_path_inside_workspace(&target_path, ws.root()) {
                if let Err(denied) = state
                    .request_tool_permission(
                        run_id,
                        &call.name,
                        "write_outside_ws",
                        &target_path.display().to_string(),
                        "写入工作区目录之外的文件需要人工确认",
                    )
                    .await
                {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "guard".to_string(),
                        title: format!("拒绝写越界文件: {raw_path}"),
                        detail: denied.clone(),
                        status: Some("blocked".to_string()),
                        output_preview: Some(denied.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    return (denied, item);
                }
            }
            if let Some(parent) = target_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::write(&target_path, content) {
                Ok(_) => {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "write_file".to_string(),
                        title: format!("编辑文件: {}", raw_path),
                        detail: format!("{} ({} bytes)", target_path.display(), content.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(content, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: Some(target_path.display().to_string()),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (
                        format!("Successfully wrote {} bytes to {}", content.len(), target_path.display()),
                        item,
                    )
                }
                Err(e) => {
                    let err_str = e.to_string();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "write_file".to_string(),
                        title: format!("编辑文件: {}", raw_path),
                        detail: err_str.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_str.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("Error writing {}: {e}", target_path.display()), item)
                }
            }
        }
        "Edit" => {
            let raw_path = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .or_else(|| args.get("target_file"))
                .or_else(|| args.get("filename"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if raw_path.is_empty() {
                let msg = "Edit failed: missing required parameter 'file_path'".to_string();
                let item = StepStreamItem {
                    id: call.id.clone(),
                    kind: "write_file".to_string(),
                    title: "精确编辑失败: 缺少 file_path".to_string(),
                    detail: msg.clone(),
                    status: Some("error".to_string()),
                    output_preview: Some(msg.clone()),
                    exit_code: Some(1),
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                };
                return (msg, item);
            }
            let old_s = args.get("old_string").and_then(Value::as_str).unwrap_or("");
            let new_s = args.get("new_string").and_then(Value::as_str).unwrap_or("");
            let replace_all = args.get("replace_all").and_then(Value::as_bool).unwrap_or(false);
            let target_path = resolve_workspace_file_path(ws, raw_path, &cfg.shell.wsl_distro);
            if !is_path_inside_workspace(&target_path, ws.root()) {
                if let Err(denied) = state
                    .request_tool_permission(
                        run_id,
                        &call.name,
                        "write_outside_ws",
                        &target_path.display().to_string(),
                        "编辑工作区目录之外的文件需要人工确认",
                    )
                    .await
                {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "guard".to_string(),
                        title: format!("拒绝编辑越界文件: {raw_path}"),
                        detail: denied.clone(),
                        status: Some("blocked".to_string()),
                        output_preview: Some(denied.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    return (denied, item);
                }
            }
            match fs::read_to_string(&target_path) {
                Ok(text) => {
                    if old_s.is_empty() || !text.contains(old_s) {
                        let msg = format!("Edit failed: old_string not found in {}", target_path.display());
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "write_file".to_string(),
                            title: format!("精确编辑失败: {raw_path}"),
                            detail: msg.clone(),
                            status: Some("error".to_string()),
                            output_preview: Some(msg.clone()),
                            exit_code: Some(1),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(started.elapsed().as_millis() as u64),
                        };
                        (msg, item)
                    } else {
                        let updated = if replace_all {
                            text.replace(old_s, new_s)
                        } else {
                            text.replacen(old_s, new_s, 1)
                        };
                        match fs::write(&target_path, &updated) {
                            Ok(_) => {
                                let item = StepStreamItem {
                                    id: call.id.clone(),
                                    kind: "write_file".to_string(),
                                    title: format!("精确编辑: {raw_path}"),
                                    detail: format!("{} ({} bytes)", target_path.display(), updated.len()),
                                    status: Some("done".to_string()),
                                    output_preview: Some(truncate_preview(new_s, 800)),
                                    exit_code: Some(0),
                                    verdict_status: None,
                                    evidence_path: Some(target_path.display().to_string()),
                                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                                };
                                (format!("Edited {}", target_path.display()), item)
                            }
                            Err(e) => (
                                format!("Edit write failed: {e}"),
                                StepStreamItem {
                                    id: call.id.clone(),
                                    kind: "write_file".to_string(),
                                    title: format!("Edit: {raw_path}"),
                                    detail: e.to_string(),
                                    status: Some("error".to_string()),
                                    output_preview: None,
                                    exit_code: Some(1),
                                    verdict_status: None,
                                    evidence_path: None,
                                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                                },
                            ),
                        }
                    }
                }
                Err(e) => (
                    format!("Edit read failed: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "write_file".to_string(),
                        title: format!("Edit: {raw_path}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "Glob" => {
            let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("*");
            let base = args
                .get("path")
                .and_then(Value::as_str)
                .map(|p| resolve_workspace_file_path(ws, p, &cfg.shell.wsl_distro))
                .unwrap_or_else(|| ws.root().to_path_buf());
            let matches = run_glob_search(&base, pattern, 200);
            let out = if matches.is_empty() {
                "(无匹配文件)".to_string()
            } else {
                matches.join("\n")
            };
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "list_dir".to_string(),
                title: format!("Glob: {pattern}"),
                detail: format!("{} matches", matches.len()),
                status: Some("done".to_string()),
                output_preview: Some(truncate_preview(&out, 1800)),
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (out, item)
        }
        "Grep" => {
            let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("");
            let case_insensitive = args
                .get("case_insensitive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let base = args
                .get("path")
                .and_then(Value::as_str)
                .map(|p| resolve_workspace_file_path(ws, p, &cfg.shell.wsl_distro))
                .unwrap_or_else(|| ws.root().to_path_buf());
            let matches = run_grep_search(&base, pattern, case_insensitive, 100);
            let out = if matches.is_empty() {
                "(无匹配行)".to_string()
            } else {
                matches.join("\n")
            };
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "read_file".to_string(),
                title: format!("Grep: {pattern}"),
                detail: format!("{} line hits", matches.len()),
                status: Some("done".to_string()),
                output_preview: Some(truncate_preview(&out, 1800)),
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (out, item)
        }
        "deliver_files" => {
            let files: Vec<String> = args
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let summary = args.get("summary").and_then(Value::as_str).unwrap_or("");
            let existing: Vec<String> = files
                .into_iter()
                .map(|f| {
                    let p = resolve_workspace_file_path(ws, &f, &cfg.shell.wsl_distro);
                    format!("{} (exists={})", p.display(), p.exists())
                })
                .collect();
            let txt = format!("Delivered {} file(s): {}\n{}", existing.len(), existing.join("; "), summary);
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "deliver".to_string(),
                title: format!("交付产物 ({} 项)", existing.len()),
                detail: summary.to_string(),
                status: Some("done".to_string()),
                output_preview: Some(txt.clone()),
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (txt, item)
        }
        "AskUserQuestion" => {
            let q = args.get("question").and_then(Value::as_str).unwrap_or("");
            let opts = args
                .get("options")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" / "))
                .unwrap_or_default();
            let preview = if opts.is_empty() {
                q.to_string()
            } else {
                format!("{q}\n选项: {opts}")
            };
            let res = state
                .request_tool_permission(run_id, "AskUserQuestion", "ask_user", &preview, q)
                .await;
            let (obs, st) = match res {
                Ok(_) => (format!("用户已确认问题/继续执行：{preview}"), "done"),
                Err(e) => (e, "blocked"),
            };
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "question".to_string(),
                title: format!("询问用户: {}", truncate_preview(q, 52)),
                detail: preview,
                status: Some(st.to_string()),
                output_preview: Some(obs.clone()),
                exit_code: Some(if st == "done" { 0 } else { 1 }),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (obs, item)
        }
        "Skill" => {
            let slug = args.get("slug").and_then(Value::as_str).unwrap_or("").trim();
            let candidates = [
                state.user_skills_dir.join(slug).join("SKILL.md"),
                state.skills_dir.join(slug).join("SKILL.md"),
                state.skills_dir.join("builtin").join(slug).join("SKILL.md"),
                state.handler_home().join("skills").join("builtin").join(slug).join("SKILL.md"),
            ];
            let found = candidates.into_iter().find(|p| p.is_file());
            match found.and_then(|p| fs::read_to_string(&p).ok().map(|c| (p, c))) {
                Some((p, body)) => {
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: format!("skill:{slug}"),
                        title: format!("加载技能: {slug}"),
                        detail: p.display().to_string(),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&body, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: Some(p.display().to_string()),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (body, item)
                }
                None => {
                    let query_low = slug.to_ascii_lowercase();
                    let catalog = state.list_builtin_skill_catalog();
                    let mut suggestions: Vec<String> = Vec::new();
                    let push_matches = |needle: &str, out: &mut Vec<String>| {
                        if needle.is_empty() {
                            return;
                        }
                        for item in &catalog {
                            if !item.installed || !item.enabled {
                                continue;
                            }
                            let hit = item.slug.to_ascii_lowercase().contains(needle)
                                || item.category.to_ascii_lowercase().contains(needle)
                                || item
                                    .triggers
                                    .iter()
                                    .any(|t| t.to_ascii_lowercase().contains(needle));
                            if hit && !out.contains(&item.slug) {
                                out.push(item.slug.clone());
                                if out.len() >= 6 {
                                    break;
                                }
                            }
                        }
                    };
                    push_matches(&query_low, &mut suggestions);
                    if suggestions.is_empty() {
                        for tok in query_low.split(|c: char| c == '-' || c == '_' || c.is_whitespace()) {
                            if tok.len() >= 2 && suggestions.len() < 6 {
                                push_matches(tok, &mut suggestions);
                            }
                        }
                    }
                    let msg = if suggestions.is_empty() {
                        format!("Skill `{slug}` not found in builtin or user skills.")
                    } else {
                        format!(
                            "Skill `{slug}` not found in builtin or user skills. Did you mean: {}",
                            suggestions.join(", ")
                        )
                    };
                    (
                        msg,
                        StepStreamItem {
                            id: call.id.clone(),
                            kind: "knowledge".to_string(),
                            title: format!("技能未找到: {slug}"),
                            detail: "not found".to_string(),
                            status: Some("error".to_string()),
                            output_preview: None,
                            exit_code: Some(1),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(started.elapsed().as_millis() as u64),
                        },
                    )
                }
            }
        }
        "kb_list_tree" => {
            let rel_dir = args.get("rel_dir").and_then(Value::as_str);
            let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(3) as usize;
            match state.kb_get_tree(rel_dir, depth) {
                Ok(tree) => {
                    let txt = serde_json::to_string_pretty(&tree).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("浏览知识库目录: {}", rel_dir.unwrap_or("/")),
                        detail: format!("{} nodes", tree.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&txt, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("kb_list_tree error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: "浏览知识库目录失败".to_string(),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "container_run"
        | "container_session_start"
        | "container_session_exec"
        | "container_session_stop" => {
            use handler_mcp::BuiltinMcpServer;
            let mut patched_args = args.clone();
            // Auto-bridge WSL / non-ASCII / out-of-root workspaces to a clean ASCII Docker Desktop stage dir under CTF_WORK_ROOT!
            let stage_sync = if call.name == "container_session_stop" {
                None
            } else {
                prepare_docker_workspace_stage(ws, &state.docker_engine)
            };
            if matches!(call.name.as_str(), "container_run" | "container_session_start") {
                if let Some(obj) = patched_args.as_object_mut() {
                    if let Some((ref stage_rel, ref stage_abs)) = stage_sync {
                        // Override missing/non-ASCII/WSL workdir with the guaranteed ASCII stage relpath
                        let cur_wd = obj.get("workdir").and_then(Value::as_str).unwrap_or("").trim();
                        if cur_wd.is_empty()
                            || cur_wd == "."
                            || cur_wd == ws.config().project_slug
                            || !cur_wd.is_ascii()
                            || cur_wd.starts_with('/')
                            || cur_wd.starts_with('\\')
                            || cur_wd.contains("..")
                        {
                            obj.insert("workdir".to_string(), Value::String(stage_rel.clone()));
                        } else if !cur_wd.starts_with(stage_rel) && stage_abs.join(cur_wd).exists() {
                            obj.insert(
                                "workdir".to_string(),
                                Value::String(format!("{stage_rel}/{}", cur_wd.trim_start_matches("./"))),
                            );
                        }
                    } else if obj.get("workdir").is_none() {
                        obj.insert(
                            "workdir".to_string(),
                            Value::String(ws.config().project_slug.clone()),
                        );
                    }
                    let req_net = obj
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or("none")
                        .trim()
                        .to_ascii_lowercase();
                    if matches!(req_net.as_str(), "bridge" | "host") {
                        let preview = format!("{} --network {req_net}", call.name);
                        if let Err(denied) = state
                            .request_tool_permission(
                                run_id,
                                &call.name,
                                &format!("docker_net:{req_net}"),
                                &preview,
                                &format!("容器请求非隔离网络模式 `--network {req_net}`（默认隔离为 none）"),
                            )
                            .await
                        {
                            let item = StepStreamItem {
                                id: call.id.clone(),
                                kind: "guard".to_string(),
                                title: format!("Docker 联网权限已拒绝 ({req_net})"),
                                detail: denied.clone(),
                                status: Some("blocked".to_string()),
                                output_preview: Some(denied.clone()),
                                exit_code: Some(1),
                                verdict_status: Some("rejected".to_string()),
                                evidence_path: None,
                                elapsed_ms: Some(started.elapsed().as_millis() as u64),
                            };
                            return (denied, item);
                        }
                        obj.insert("network_approved".to_string(), Value::Bool(true));
                    }
                }
            }
            let srv = handler_mcp::DockerMcpServer::new(Arc::clone(&state.docker_engine));
            match srv.call_tool(&call.name, patched_args).await {
                Ok(res) => {
                    // Sync newly generated/modified files from Docker ASCII stage back into the real conversation workspace
                    if matches!(call.name.as_str(), "container_run" | "container_session_exec") {
                        if let Some((_, ref stage_abs)) = stage_sync {
                            sync_dir_incremental(stage_abs, ws.root());
                        }
                    }
                    let txt = res
                        .content
                        .iter()
                        .filter_map(|c| c.text.as_deref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let capped = truncate_preview(&txt, handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES);
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: "docker".to_string(),
                        task_id: run_id.to_string(),
                        chunk: format!("[Docker: {}]\n{}", call.name, truncate_preview(&capped, 1600)),
                    });
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: format!("docker:{}", call.name),
                        title: format!("Docker 容器: {}", call.name),
                        detail: if res.is_error { "blocked/error".to_string() } else { "ok".to_string() },
                        status: Some(if res.is_error { "error" } else { "done" }.to_string()),
                        output_preview: Some(truncate_preview(&capped, 1800)),
                        exit_code: Some(if res.is_error { 1 } else { 0 }),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (capped, item)
                }
                Err(e) => (
                    format!("docker tool error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "shell".to_string(),
                        title: format!("Docker 容器失败: {}", call.name),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "cve_lookup"
        | "cve_search"
        | "cve_enrich"
        | "cve_prioritize"
        | "osv_batch"
        | "cve_trending"
        | "cvss_parse"
        | "cve_to_attack"
        | "cve_save_to_kb" => {
            use handler_mcp::BuiltinMcpServer;
            match state.cve_server.call_tool(&call.name, args.clone()).await {
                Ok(res) => {
                    let txt = res
                        .content
                        .iter()
                        .filter_map(|c| c.text.as_deref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let capped = truncate_preview(&txt, handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES);
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "mcp:cve".to_string(),
                        title: format!("CVE 情报: {}", call.name),
                        detail: if res.is_error { "error".to_string() } else { "ok".to_string() },
                        status: Some(if res.is_error { "error" } else { "done" }.to_string()),
                        output_preview: Some(truncate_preview(&capped, 1800)),
                        exit_code: Some(if res.is_error { 1 } else { 0 }),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (capped, item)
                }
                Err(e) => (
                    format!("cve tool error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("CVE 情报失败: {}", call.name),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "kb_search" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("");
            let cat = args.get("category").and_then(Value::as_str);
            let lim = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
            match state.kb_search(q, cat, None, lim) {
                Ok(hits) => {
                    let txt = serde_json::to_string_pretty(&hits).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("知识库检索: {q}"),
                        detail: format!("{} hits", hits.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&txt, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("kb_search error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("知识库检索失败: {q}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "kb_read" => {
            let p = args.get("path").and_then(Value::as_str).unwrap_or("");
            match state.kb_read(p, 0, 24_000) {
                Ok(res) => {
                    let txt = serde_json::to_string_pretty(&res).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("读取知识库: {p}"),
                        detail: format!("{} bytes", res.content.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&res.content, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("kb_read error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("读取知识库失败: {p}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "kb_create" => {
            let cat = args.get("category").and_then(Value::as_str).unwrap_or("11-Methodology");
            let title = args.get("title").and_then(Value::as_str).unwrap_or("Note");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            let tags: Vec<String> = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect())
                .unwrap_or_default();
            match state.kb_create(cat, title, &tags, content, None) {
                Ok(entry) => {
                    let txt = serde_json::to_string_pretty(&entry).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("创建知识库条目: {title}"),
                        detail: entry.path.clone(),
                        status: Some("done".to_string()),
                        output_preview: Some(txt.clone()),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("kb_create error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "knowledge".to_string(),
                        title: format!("创建知识库失败: {title}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "memory_search" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("");
            let sc = args.get("scope").and_then(Value::as_str);
            let kd = args.get("kind").and_then(Value::as_str);
            let lim = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
            match state
                .memory_search(q, sc, kd, Some(&ws.config().project_slug), lim)
                .await
            {
                Ok(hits) => {
                    let txt = serde_json::to_string_pretty(&hits).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("记忆检索: {q}"),
                        detail: format!("{} hits", hits.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&txt, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("memory_search error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("记忆检索失败: {q}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "memory_read" => {
            let slug = args.get("slug").and_then(Value::as_str).unwrap_or("");
            match state.memory_read(slug) {
                Ok(st) => {
                    let (ok, txt) = match st {
                        MemoryReadStatus::Ok { record, body } => (
                            true,
                            serde_json::to_string_pretty(&json!({"status": "ok", "record": record, "body": body}))
                                .unwrap_or_default(),
                        ),
                        MemoryReadStatus::Unknown { slug, reason } => (
                            false,
                            serde_json::to_string_pretty(&json!({"status": "unknown", "slug": slug, "reason": reason}))
                                .unwrap_or_default(),
                        ),
                    };
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("读取记忆: {slug}"),
                        detail: if ok { "ok".to_string() } else { "unknown".to_string() },
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&txt, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("memory_read error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("读取记忆失败: {slug}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "memory_write" => {
            let scope = args
                .get("scope")
                .and_then(Value::as_str)
                .and_then(MemoryScope::parse)
                .unwrap_or(MemoryScope::Project);
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .and_then(MemoryKind::parse)
                .unwrap_or(MemoryKind::Project);
            let title = args.get("title").and_then(Value::as_str).unwrap_or("Untitled").to_string();
            let body = args.get("body").and_then(Value::as_str).unwrap_or("").to_string();
            let tags = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect())
                .unwrap_or_default();
            let verdict = args
                .get("verdict")
                .and_then(Value::as_str)
                .and_then(MemoryVerdict::parse);
            let req_w = SharedMemoryWriteRequest {
                slug: args.get("slug").and_then(Value::as_str).map(ToString::to_string),
                scope,
                project_id: Some(ws.config().project_slug.clone()),
                agent_id: Some("main".to_string()),
                kind,
                title: title.clone(),
                body,
                tags,
                verdict,
                evidence_path: args
                    .get("evidence_path")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                pinned: args.get("pinned").and_then(Value::as_bool).unwrap_or(false),
                human_confirmed: false,
                strict_gate: false,
            };
            match state.shared_memory.write(req_w) {
                Ok(rec) => {
                    let txt = serde_json::to_string_pretty(&rec).unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("写入记忆: {title}"),
                        detail: format!("{} ({})", rec.slug, rec.scope.as_str()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&txt, 1800)),
                        exit_code: Some(0),
                        verdict_status: rec.verdict.map(|v| v.as_str().to_ascii_lowercase()),
                        evidence_path: rec.evidence_path.clone(),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("memory_write error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("写入记忆失败: {title}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "memory_link" => {
            let from_s = args.get("from_slug").and_then(Value::as_str).unwrap_or("");
            let to_s = args.get("to_slug").and_then(Value::as_str).unwrap_or("");
            match state.memory_link(from_s, to_s) {
                Ok(links) => {
                    let txt = serde_json::to_string_pretty(&json!({ "from": from_s, "to": to_s, "links": links }))
                        .unwrap_or_default();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("关联记忆: {from_s} <-> {to_s}"),
                        detail: format!("{} links", links.len()),
                        status: Some("done".to_string()),
                        output_preview: Some(txt.clone()),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (txt, item)
                }
                Err(e) => (
                    format!("memory_link error: {e}"),
                    StepStreamItem {
                        id: call.id.clone(),
                        kind: "memory".to_string(),
                        title: format!("关联记忆失败: {from_s} <-> {to_s}"),
                        detail: e.to_string(),
                        status: Some("error".to_string()),
                        output_preview: None,
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    },
                ),
            }
        }
        "list_dir" => {
            let raw_path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let target_path = resolve_workspace_file_path(ws, raw_path, &cfg.shell.wsl_distro);
            match fs::read_dir(&target_path) {
                Ok(entries) => {
                    let mut names = Vec::new();
                    for entry in entries.flatten().take(120) {
                        let is_d = entry.path().is_dir();
                        let name = entry.file_name().to_string_lossy().to_string();
                        names.push(if is_d { format!("{name}/") } else { name });
                    }
                    names.sort();
                    let listing = if names.is_empty() {
                        "(空目录)".to_string()
                    } else {
                        names.join("\n")
                    };
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "list_dir".to_string(),
                        title: format!("探索目录: {}", raw_path),
                        detail: format!("{} entries in {}", names.len(), target_path.display()),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&listing, 1800)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("Directory {}:\n{}", target_path.display(), names.join("\n")), item)
                }
                Err(e) => {
                    let err_str = e.to_string();
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "list_dir".to_string(),
                        title: format!("探索目录: {}", raw_path),
                        detail: err_str.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_str.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (format!("Error listing {}: {e}", target_path.display()), item)
                }
            }
        }
        "mcp_discover_tools" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let server_hint = args.get("server_hint").and_then(Value::as_str);
            let ceiling = handler_core::PermissionCeiling::from_jev_guard_mode(
                crate::state::lock_or_recover(&state.config).judge.default_jev_guard_mode,
            );
            let discovered = state.discover_mcp_tools(query, server_hint, Some(ceiling));
            let text = serde_json::to_string_pretty(&discovered).unwrap_or_else(|_| "{}".to_string());
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "mcp:mcp_discover_tools".to_string(),
                title: format!("MCP-Zero 工具发现: {}", truncate_preview(query, 40)),
                detail: server_hint.unwrap_or("all").to_string(),
                status: Some("done".to_string()),
                output_preview: Some(truncate_preview(&text, 400)),
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (text, item)
        }
        "mcp_call_server" => {
            let server_name = args
                .get("server_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list_tools")
                .trim();
            let tool_name = args
                .get("tool_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));

            // Check whether user switched a dual-mode server (e.g. cyberchef-mcp) to external Docker/stdio in mcp_servers_v2
            let v2_record = state.load_mcp_v2_servers().into_iter().find(|s| {
                s.enabled
                    && (s.id.eq_ignore_ascii_case(&server_name)
                        || s.name.eq_ignore_ascii_case(&server_name))
            });
            let use_builtin = v2_record
                .as_ref()
                .map(|r| r.transport == "builtin_rust")
                .unwrap_or(true);

            if use_builtin {
                if let Some(builtin) = state.resolve_builtin_mcp_server(&server_name) {
                    let mut patched_args = tool_args.clone();
                    if matches!(
                        server_name.to_ascii_lowercase().as_str(),
                        "kali_mcp" | "kali-mcp"
                    ) && patched_args.get("workdir").is_none()
                    {
                        if let Some(obj) = patched_args.as_object_mut() {
                            obj.insert(
                                "workdir".to_string(),
                                Value::String(ws.root().display().to_string()),
                            );
                        }
                    }
                    let (is_err, out_txt) = if action == "list_tools" {
                        (
                            false,
                            serde_json::to_string_pretty(&builtin.list_tools()).unwrap_or_default(),
                        )
                    } else {
                        match builtin.call_tool(tool_name, patched_args).await {
                            Ok(r) => (
                                r.is_error,
                                r.content
                                    .iter()
                                    .filter_map(|c| c.text.as_deref())
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            ),
                            Err(e) => (true, format!("{server_name} MCP error: {e}")),
                        }
                    };
                    let elapsed = started.elapsed().as_millis() as i64;
                    if let Ok(gs) = GraphStore::open(&state.orchestration_db_path()) {
                        let _ = gs.record_mcp_call_log(
                            &server_name,
                            if tool_name.is_empty() { action } else { tool_name },
                            "handler",
                            elapsed,
                            !is_err,
                            if is_err { Some(&out_txt) } else { None },
                        );
                    }
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: format!("mcp:{server_name}"),
                        task_id: run_id.to_string(),
                        chunk: format!(
                            "[MCP: {server_name}:{tool_name}]\n{}",
                            truncate_preview(&out_txt, 1400)
                        ),
                    });
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: format!("mcp:{server_name}"),
                        title: format!(
                            "MCP[{server_name}]: {}",
                            if tool_name.is_empty() { action } else { tool_name }
                        ),
                        detail: "builtin_rust".to_string(),
                        status: Some(if is_err { "error" } else { "done" }.to_string()),
                        output_preview: Some(truncate_preview(&out_txt, 1800)),
                        exit_code: Some(if is_err { 1 } else { 0 }),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(elapsed as u64),
                    };
                    (out_txt, item)
                } else {
                    // Fall through to external v2 / handler.toml server resolution below
                    let server_cfg_opt = v2_record
                        .as_ref()
                        .filter(|r| r.transport != "builtin_rust")
                        .map(|r| {
                            (
                                handler_core::McpServerConfig {
                                    name: r.id.clone(),
                                    transport: r.transport.clone(),
                                    command: if r.transport == "stdio" {
                                        Some(r.command_or_url.clone())
                                    } else {
                                        None
                                    },
                                    args: r.args.clone(),
                                    url: if r.transport != "stdio" {
                                        Some(r.command_or_url.clone())
                                    } else {
                                        None
                                    },
                                    env: r.env.clone(),
                                    headers: std::collections::BTreeMap::new(),
                                    offline_safe: true,
                                },
                                r.startup_timeout_secs.clamp(15, 120) as u64,
                                r.last_tools.clone(),
                            )
                        })
                        .or_else(|| {
                            cfg.mcp_servers
                                .iter()
                                .find(|m| m.name.eq_ignore_ascii_case(&server_name))
                                .cloned()
                                .map(|c| (c, cfg.runtime.default_timeout_secs.clamp(15, 90), Vec::new()))
                        });
                    match server_cfg_opt {
                        Some((scfg, mcp_timeout, cached_tools)) => {
                            if action == "list_tools" && !cached_tools.is_empty() {
                                let out_txt = serde_json::to_string_pretty(&json!({
                                    "server": scfg.name,
                                    "tool_count": cached_tools.len(),
                                    "tools": cached_tools
                                }))
                                .unwrap_or_default();
                                let item = StepStreamItem {
                                    id: call.id.clone(),
                                    kind: format!("mcp:{server_name}"),
                                    title: format!("MCP[{server_name}]: list_tools (cached)"),
                                    detail: format!("{} · {} 个工具", scfg.transport, cached_tools.len()),
                                    status: Some("done".to_string()),
                                    output_preview: Some(truncate_preview(&out_txt, 1800)),
                                    exit_code: Some(0),
                                    verdict_status: None,
                                    evidence_path: None,
                                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                                };
                                (out_txt, item)
                            } else {
                                let wd = state.config_path.parent().filter(|p| !p.as_os_str().is_empty());
                                let art_dir = ws.artifacts_dir();
                                let _ = fs::create_dir_all(ws.run_artifacts_dir(run_id));
                                match state
                                    .call_persistent_mcp_tool(
                                        &scfg,
                                        cfg.runtime.mode,
                                        mcp_timeout,
                                        wd,
                                        action,
                                        tool_name,
                                        tool_args,
                                        run_id,
                                        &call.id,
                                        &art_dir,
                                        handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES,
                                    )
                                    .await
                                {
                                    Ok((is_err, out_txt)) => {
                                        let elapsed = started.elapsed().as_millis() as i64;
                                        if let Ok(gs) = GraphStore::open(&state.orchestration_db_path()) {
                                            let _ = gs.record_mcp_call_log(
                                                &scfg.name,
                                                if tool_name.is_empty() { action } else { tool_name },
                                                "handler",
                                                elapsed,
                                                !is_err,
                                                if is_err { Some(&out_txt) } else { None },
                                            );
                                        }
                                        on_swarm_event(SwarmEvent::WorkerOutput {
                                            worker_id: format!("mcp:{server_name}"),
                                            task_id: run_id.to_string(),
                                            chunk: format!("[MCP: {server_name}:{tool_name}]\n{}", truncate_preview(&out_txt, 1400)),
                                        });
                                        let item = StepStreamItem {
                                            id: call.id.clone(),
                                            kind: format!("mcp:{server_name}"),
                                            title: format!("MCP[{server_name}]: {}", if tool_name.is_empty() { action } else { tool_name }),
                                            detail: scfg.transport.clone(),
                                            status: Some(if is_err { "error" } else { "done" }.to_string()),
                                            output_preview: Some(truncate_preview(&out_txt, 1800)),
                                            exit_code: Some(if is_err { 1 } else { 0 }),
                                            verdict_status: None,
                                            evidence_path: None,
                                            elapsed_ms: Some(elapsed as u64),
                                        };
                                        (out_txt, item)
                                    }
                                    Err(e) => {
                                        let err_s = format!("MCP server `{server_name}` call failed: {e}");
                                        let item = StepStreamItem {
                                            id: call.id.clone(),
                                            kind: format!("mcp:{server_name}"),
                                            title: format!("MCP[{server_name}] 调用失败"),
                                            detail: err_s.clone(),
                                            status: Some("error".to_string()),
                                            output_preview: Some(err_s.clone()),
                                            exit_code: Some(1),
                                            verdict_status: None,
                                            evidence_path: None,
                                            elapsed_ms: Some(started.elapsed().as_millis() as u64),
                                        };
                                        (err_s, item)
                                    }
                                }
                            }
                        }
                        None => {
                            let msg = format!("MCP server `{server_name}` is not configured or disabled.");
                            let item = StepStreamItem {
                                id: call.id.clone(),
                                kind: format!("mcp:{server_name}"),
                                title: format!("MCP[{server_name}] 未配置"),
                                detail: msg.clone(),
                                status: Some("error".to_string()),
                                output_preview: Some(msg.clone()),
                                exit_code: Some(1),
                                verdict_status: None,
                                evidence_path: None,
                                elapsed_ms: Some(1),
                            };
                            (msg, item)
                        }
                    }
                }
            } else {
                // Dual-mode server explicitly switched to external Docker/stdio in mcp_servers_v2
                let r = v2_record.unwrap();
                let scfg = handler_core::McpServerConfig {
                    name: r.id.clone(),
                    transport: r.transport.clone(),
                    command: if r.transport == "stdio" { Some(r.command_or_url.clone()) } else { None },
                    args: r.args.clone(),
                    url: if r.transport != "stdio" { Some(r.command_or_url.clone()) } else { None },
                    env: r.env.clone(),
                    headers: std::collections::BTreeMap::new(),
                    offline_safe: true,
                };
                let wd = state.config_path.parent().filter(|p| !p.as_os_str().is_empty());
                let art_dir = ws.artifacts_dir();
                let _ = fs::create_dir_all(ws.run_artifacts_dir(run_id));
                match state
                    .call_persistent_mcp_tool(
                        &scfg,
                        cfg.runtime.mode,
                        r.startup_timeout_secs.clamp(15, 120) as u64,
                        wd,
                        action,
                        tool_name,
                        tool_args,
                        run_id,
                        &call.id,
                        &art_dir,
                        handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES,
                    )
                    .await
                {
                    Ok((is_err, out_txt)) => {
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: format!("mcp:{server_name}"),
                            title: format!("MCP[{server_name}]: {}", if tool_name.is_empty() { action } else { tool_name }),
                            detail: format!("{} ({})", scfg.transport, r.runtime_mode),
                            status: Some(if is_err { "error" } else { "done" }.to_string()),
                            output_preview: Some(truncate_preview(&out_txt, 1800)),
                            exit_code: Some(if is_err { 1 } else { 0 }),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(started.elapsed().as_millis() as u64),
                        };
                        (out_txt, item)
                    }
                    Err(e) => {
                        let err_s = format!("MCP server `{server_name}` call failed: {e}");
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: format!("mcp:{server_name}"),
                            title: format!("MCP[{server_name}] 调用失败"),
                            detail: err_s.clone(),
                            status: Some("error".to_string()),
                            output_preview: Some(err_s.clone()),
                            exit_code: Some(1),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(started.elapsed().as_millis() as u64),
                        };
                        (err_s, item)
                    }
                }
            }
        }
        other if other.starts_with("mcp__cyberchef__") => {
            use handler_mcp::BuiltinMcpServer;
            let tool_name = other.trim_start_matches("mcp__cyberchef__");
            match state.cyberchef_server.call_tool(tool_name, args.clone()).await {
                Ok(res) => {
                    let txt = res
                        .content
                        .iter()
                        .filter_map(|c| c.text.as_deref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let capped = truncate_preview(&txt, handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES);
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: "mcp:cyberchef".to_string(),
                        task_id: run_id.to_string(),
                        chunk: format!("[MCP: cyberchef:{tool_name}]\n{}", truncate_preview(&capped, 1400)),
                    });
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "mcp:cyberchef".to_string(),
                        title: format!("MCP[cyberchef]: {tool_name}"),
                        detail: if res.is_error { "error".to_string() } else { "CyberChef 解码完成".to_string() },
                        status: Some(if res.is_error { "error" } else { "done" }.to_string()),
                        output_preview: Some(truncate_preview(&capped, 1800)),
                        exit_code: Some(if res.is_error { 1 } else { 0 }),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (capped, item)
                }
                Err(e) => {
                    let err_s = format!("cyberchef MCP error: {e}");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "mcp:cyberchef".to_string(),
                        title: format!("MCP[cyberchef]: {tool_name} 失败"),
                        detail: err_s.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_s.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (err_s, item)
                }
            }
        }
        other if other.starts_with("mcp__kali_mcp__") => {
            use handler_mcp::BuiltinMcpServer;
            let tool_name = other.trim_start_matches("mcp__kali_mcp__");
            let mut patched_args = args.clone();
            if patched_args.get("workdir").is_none() {
                if let Some(obj) = patched_args.as_object_mut() {
                    obj.insert(
                        "workdir".to_string(),
                        Value::String(ws.root().display().to_string()),
                    );
                }
            }
            match state.kali_server.call_tool(tool_name, patched_args).await {
                Ok(res) => {
                    let txt = res
                        .content
                        .iter()
                        .filter_map(|c| c.text.as_deref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let capped = truncate_preview(&txt, handler_mcp::GLOBAL_MCP_CAPTURE_GUARD_BYTES);
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: "mcp:kali_mcp".to_string(),
                        task_id: run_id.to_string(),
                        chunk: format!("[MCP: kali_mcp:{tool_name}]\n{}", truncate_preview(&capped, 1600)),
                    });
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "mcp:kali_mcp".to_string(),
                        title: format_step_title(other, &args),
                        detail: format!("Kali WSL ({})", state.kali_server.distro()),
                        status: Some(if res.is_error { "error" } else { "done" }.to_string()),
                        output_preview: Some(truncate_preview(&capped, 1800)),
                        exit_code: Some(if res.is_error { 1 } else { 0 }),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (capped, item)
                }
                Err(e) => {
                    let err_s = format!("kali_mcp error: {e}");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "mcp:kali_mcp".to_string(),
                        title: format!("MCP[kali_mcp]: {tool_name} 失败"),
                        detail: err_s.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_s.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (err_s, item)
                }
            }
        }
        "start_background_task" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let title = args.get("title").and_then(Value::as_str);
            let target_host = args
                .get("host_id")
                .and_then(Value::as_str)
                .unwrap_or(host_env);
            let timeout_secs = args.get("timeout_secs").and_then(Value::as_u64);
            match state.spawn_background_shell_task(ws, run_id, target_host, title, cmd, timeout_secs) {
                Ok(dto) => {
                    let msg = serde_json::to_string_pretty(&dto).unwrap_or_else(|_| dto.id.clone());
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "background_task".to_string(),
                        title: format!("启动后台任务: {}", dto.title),
                        detail: format!("task_id={} · log={}", dto.id, dto.log_path.as_deref().unwrap_or("")),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(&msg, 1200)),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: dto.log_path.clone(),
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (
                        format!(
                            "Background task started: id=`{}` title=`{}` log_path=`{}`. Continue other work or poll with check_background_task(task_id=\"{}\").",
                            dto.id,
                            dto.title,
                            dto.log_path.as_deref().unwrap_or(""),
                            dto.id
                        ),
                        item,
                    )
                }
                Err(e) => {
                    let err_s = format!("启动后台任务失败: {e}");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "background_task".to_string(),
                        title: "启动后台任务失败".to_string(),
                        detail: err_s.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(err_s.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (err_s, item)
                }
            }
        }
        "check_background_task" => {
            let tid = args.get("task_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            let (obs, detail) = if let Some(task_id) = tid {
                let tasks = state.list_run_background_tasks(run_id);
                if let Some(t) = tasks.into_iter().find(|x| x.id == task_id) {
                    let out = state
                        .get_background_task_output(task_id)
                        .unwrap_or_else(|_| t.output_preview.clone());
                    (
                        format!(
                            "task_id={} status={} exit_code={:?} elapsed_ms={} log_path={}\n--- output ---\n{}",
                            t.id,
                            t.status,
                            t.exit_code,
                            t.elapsed_ms,
                            t.log_path.as_deref().unwrap_or(""),
                            truncate_preview(&out, 3200)
                        ),
                        format!("{} · {}", t.status, t.title),
                    )
                } else {
                    (
                        format!("未在当前对话找到后台任务 `{task_id}`"),
                        "not_found".to_string(),
                    )
                }
            } else {
                let tasks = state.list_run_background_tasks(run_id);
                let json_out = serde_json::to_string_pretty(&tasks).unwrap_or_else(|_| "[]".to_string());
                (
                    format!("当前对话共有 {} 个后台任务:\n{}", tasks.len(), truncate_preview(&json_out, 3200)),
                    format!("共 {} 个任务", tasks.len()),
                )
            };
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "background_task".to_string(),
                title: format!("查询后台任务: {}", tid.unwrap_or("全部")),
                detail,
                status: Some("done".to_string()),
                output_preview: Some(truncate_preview(&obs, 1400)),
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(started.elapsed().as_millis() as u64),
            };
            (obs, item)
        }
        "stop_background_task" => {
            let tid = args.get("task_id").and_then(Value::as_str).unwrap_or("").trim();
            match state.cancel_background_task(tid) {
                Ok(()) => {
                    let msg = format!("已停止后台任务 `{tid}`");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "background_task".to_string(),
                        title: format!("停止后台任务: {tid}"),
                        detail: "stopped".to_string(),
                        status: Some("done".to_string()),
                        output_preview: Some(msg.clone()),
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (msg, item)
                }
                Err(e) => {
                    let msg = format!("停止后台任务失败: {e}");
                    let item = StepStreamItem {
                        id: call.id.clone(),
                        kind: "background_task".to_string(),
                        title: format!("停止后台任务失败: {tid}"),
                        detail: msg.clone(),
                        status: Some("error".to_string()),
                        output_preview: Some(msg.clone()),
                        exit_code: Some(1),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(started.elapsed().as_millis() as u64),
                    };
                    (msg, item)
                }
            }
        }
        other => {
            let item = StepStreamItem {
                id: call.id.clone(),
                kind: "tool".to_string(),
                title: format!("Unknown tool `{other}`"),
                detail: "Tool not registered".to_string(),
                status: Some("error".to_string()),
                output_preview: Some(format!("Unknown tool `{other}`")),
                exit_code: Some(1),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(1),
            };
            (format!("Unknown tool `{other}`"), item)
        }
    }
}

fn find_workspace_file_fallback(
    ws: &Workspace,
    run_id: &str,
    raw_path: &str,
) -> Option<(PathBuf, String)> {
    let norm_raw = raw_path.trim().replace('\\', "/");
    let fname = Path::new(norm_raw.as_str())
        .file_name()
        .and_then(|n| n.to_str())?
        .trim();
    if fname.is_empty() {
        return None;
    }
    let fname_low = fname.to_ascii_lowercase();
    let roots = [
        ws.run_artifacts_dir(run_id),
        ws.artifacts_dir(),
        ws.scratch_dir(),
        ws.root().to_path_buf(),
    ];
    for base in &roots {
        let direct = base.join(fname);
        if direct.is_file() {
            let rel = direct
                .strip_prefix(ws.root())
                .unwrap_or(&direct)
                .to_string_lossy()
                .replace('\\', "/");
            return Some((direct, rel));
        }
        if let Ok(entries) = fs::read_dir(base) {
            for ent in entries.flatten().take(120) {
                let p = ent.path();
                if p.is_file()
                    && ent
                        .file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        == fname_low
                {
                    let rel = p
                        .strip_prefix(ws.root())
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    return Some((p, rel));
                }
                if p.is_dir() {
                    if let Ok(sub) = fs::read_dir(&p) {
                        for sent in sub.flatten().take(120) {
                            let sp = sent.path();
                            if sp.is_file()
                                && sent
                                    .file_name()
                                    .to_string_lossy()
                                    .to_ascii_lowercase()
                                    == fname_low
                            {
                                let rel = sp
                                    .strip_prefix(ws.root())
                                    .unwrap_or(&sp)
                                    .to_string_lossy()
                                    .replace('\\', "/");
                                return Some((sp, rel));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn list_existing_workspace_artifact_hints(ws: &Workspace, run_id: &str) -> String {
    let mut names = Vec::new();
    for dir in [ws.artifacts_dir(), ws.run_artifacts_dir(run_id), ws.scratch_dir()] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten().take(32) {
                let p = ent.path();
                if p.is_file() {
                    let rel = p
                        .strip_prefix(ws.root())
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !names.contains(&rel) {
                        names.push(rel);
                    }
                    if names.len() >= 14 {
                        break;
                    }
                }
            }
        }
        if names.len() >= 14 {
            break;
        }
    }
    names.join(", ")
}

fn shell_permission_reason(cmd: &str) -> Option<&'static str> {
    let low = cmd.to_ascii_lowercase();
    if low.contains("sudo ") || low.contains("chmod 777") {
        return Some("提权或放宽权限命令需要人工确认");
    }
    if low.contains("rm -rf") || low.contains("del /f") || low.contains("remove-item -recurse") {
        return Some("递归强制删除操作需要人工确认");
    }
    None
}

/// Bridges workspaces located in WSL (`\\wsl.localhost\...`), containing non-ASCII/Chinese characters,
/// or outside `CTF_WORK_ROOT` into a deterministic pure-ASCII staging directory inside `CTF_WORK_ROOT`
/// so Windows Docker Desktop bind mounts (`-v <host>:/work`) always succeed reliably.
fn prepare_docker_workspace_stage(
    ws: &Workspace,
    engine: &handler_mcp::DockerEngine,
) -> Option<(String, PathBuf)> {
    let ws_root = ws.root();
    let work_root = engine.work_root();
    let ws_clean = handler_mcp::canonicalize_clean(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let root_clean = handler_mcp::canonicalize_clean(&work_root).unwrap_or(work_root);
    if let Ok(rel) = ws_clean.strip_prefix(&root_clean) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !rel_str.is_empty() && rel_str.is_ascii() && !rel_str.starts_with('/') {
            return None;
        }
    }
    // Deterministic 12-hex FNV-1a directory name under CTF_WORK_ROOT
    let key = ws_clean.to_string_lossy();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let stage_rel = format!("ws_{:012x}", hash & 0xffff_ffff_ffff);
    let stage_abs = root_clean.join(&stage_rel);
    if fs::create_dir_all(&stage_abs).is_err() {
        return None;
    }
    sync_dir_incremental(&ws_clean, &stage_abs);
    Some((stage_rel, stage_abs))
}

/// Incrementally mirrors files (`<= 64 MiB`) between `src` and `dst`, skipping heavy/VCS dirs
/// and only copying files whose size or modification timestamp changed.
fn sync_dir_incremental(src: &Path, dst: &Path) {
    const MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_SYNC_DEPTH: usize = 6;
    fn walk(src: &Path, dst: &Path, depth: usize) {
        if depth > MAX_SYNC_DEPTH {
            return;
        }
        let Ok(entries) = fs::read_dir(src) else {
            return;
        };
        let _ = fs::create_dir_all(dst);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if matches!(
                name_s.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__" | "graph"
            ) {
                continue;
            }
            let sp = entry.path();
            let dp = dst.join(&name);
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                walk(&sp, &dp, depth + 1);
            } else if meta.is_file() && meta.len() <= MAX_SYNC_FILE_BYTES {
                let needs_copy = match fs::metadata(&dp) {
                    Ok(dm) => {
                        dm.len() != meta.len()
                            || meta
                                .modified()
                                .ok()
                                .zip(dm.modified().ok())
                                .is_some_and(|(sm, dmod)| sm > dmod)
                    }
                    Err(_) => true,
                };
                if needs_copy {
                    let _ = fs::copy(&sp, &dp);
                }
            }
        }
    }
    walk(src, dst, 0);
}

fn glob_match_simple(pattern: &str, text: &str) -> bool {
    let p = pattern.trim();
    if p == "*" || p == "**/*" || p.is_empty() {
        return true;
    }
    let clean = p.trim_start_matches("**/");
    if let Some(ext) = clean.strip_prefix("*.") {
        return text.ends_with(&format!(".{ext}"));
    }
    text.contains(clean.trim_matches('*'))
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= max_files {
            break;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "node_modules" | "target" | ".trash") {
                continue;
            }
            collect_files_recursive(&p, out, max_files);
        } else {
            out.push(p);
        }
    }
}

fn run_glob_search(base: &Path, pattern: &str, max_hits: usize) -> Vec<String> {
    let mut files = Vec::new();
    collect_files_recursive(base, &mut files, 1500);
    files
        .into_iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            if glob_match_simple(pattern, &rel) {
                Some(rel)
            } else {
                None
            }
        })
        .take(max_hits)
        .collect()
}

fn run_grep_search(
    base: &Path,
    pattern: &str,
    case_insensitive: bool,
    max_hits: usize,
) -> Vec<String> {
    if pattern.trim().is_empty() {
        return Vec::new();
    }
    let re = regex::RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .build()
        .ok();
    let mut files = Vec::new();
    if base.is_file() {
        files.push(base.to_path_buf());
    } else {
        collect_files_recursive(base, &mut files, 1200);
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(raw) = fs::read_to_string(&f) else {
            continue;
        };
        let rel = f.strip_prefix(base).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        for (idx, line) in raw.lines().enumerate() {
            let matched = match re {
                Some(ref r) => r.is_match(line),
                None if case_insensitive => line.to_ascii_lowercase().contains(&pattern.to_ascii_lowercase()),
                None => line.contains(pattern),
            };
            if matched {
                let preview: String = line.chars().take(160).collect();
                out.push(format!("{rel}:{}: {preview}", idx + 1));
                if out.len() >= max_hits {
                    return out;
                }
            }
        }
    }
    out
}

#[derive(Debug)]
pub(crate) struct StreamTurnOutput {
    pub(crate) content: String,
    pub(crate) thinking: String,
    pub(crate) tool_calls: Vec<ParsedToolCall>,
    pub(crate) finish_reason: Option<String>,
}

pub(crate) fn build_chat_completions_payload(
    target: &ResolvedLlmTarget,
    messages: &[Value],
    tools: Option<&[Value]>,
) -> Value {
    let mut payload_val = json!({
        "model": target.model,
        "messages": messages,
        "stream": true,
    });
    if let Some(limit) = target.max_output_tokens.filter(|&n| n > 0) {
        payload_val["max_tokens"] = json!(limit);
    }
    if let Some(t) = tools {
        if !t.is_empty() {
            payload_val["tools"] = Value::Array(t.to_vec());
            payload_val["tool_choice"] = Value::String("auto".to_string());
        }
    }
    payload_val
}

pub(crate) fn is_transient_stream_error(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    if low.contains("http 400")
        || low.contains("http 401")
        || low.contains("http 403")
        || low.contains("http 404")
        || low.contains("http 422")
    {
        return false;
    }
    [
        "读取响应流失败",
        "响应流空闲超时",
        "请求头超时",
        "无法连接到",
        "error decoding response body",
        "unexpected eof",
        "connection reset",
        "broken pipe",
        "timed out",
        "http 429",
        "http 500",
        "http 502",
        "http 503",
        "http 504",
        "http 520",
        "http 522",
        "http 524",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

pub(crate) async fn call_openai_compat_stream<FT>(
    http: &reqwest::Client,
    target: &ResolvedLlmTarget,
    messages: &[Value],
    tools: Option<&[Value]>,
    masker_opt: Option<handler_gateway::PrivacyMasker>,
    run_id: &str,
    task_started: Instant,
    cancel: &CancellationToken,
    on_stream_event: &mut FT,
) -> Result<StreamTurnOutput, String>
where
    FT: FnMut(TaskStreamEvent) + Send,
{
    const MAX_TRANSIENT_RETRIES: usize = 3;
    const BACKOFF_SECS: [u64; 3] = [2, 5, 10];

    for retry in 0..=MAX_TRANSIENT_RETRIES {
        match call_openai_compat_stream_once(
            http,
            target,
            messages,
            tools,
            masker_opt.clone(),
            run_id,
            task_started,
            cancel,
            on_stream_event,
        )
        .await
        {
            Ok(out) => return Ok(out),
            Err(err)
                if retry < MAX_TRANSIENT_RETRIES
                    && is_transient_stream_error(&err)
                    && !cancel.is_cancelled() =>
            {
                let delay_secs = BACKOFF_SECS[retry];
                on_stream_event(TaskStreamEvent::narration(
                    run_id,
                    format!(
                        "⚠️ 上游连接/流短暂中断（{}），{}s 后自动重试（{}/{}）...",
                        truncate_preview(&err, 80),
                        delay_secs,
                        retry + 1,
                        MAX_TRANSIENT_RETRIES
                    ),
                ));
                tokio::select! {
                    _ = cancel.cancelled() => {
                        return Ok(StreamTurnOutput {
                            content: String::new(),
                            thinking: String::new(),
                            tool_calls: Vec::new(),
                            finish_reason: None,
                        });
                    }
                    _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                }
            }
            Err(err) => return Err(err),
        }
    }

    Err("上游流式调用重试耗尽".to_string())
}

async fn call_openai_compat_stream_once<FT>(
    http: &reqwest::Client,
    target: &ResolvedLlmTarget,
    messages: &[Value],
    tools: Option<&[Value]>,
    masker_opt: Option<handler_gateway::PrivacyMasker>,
    run_id: &str,
    task_started: Instant,
    cancel: &CancellationToken,
    on_stream_event: &mut FT,
) -> Result<StreamTurnOutput, String>
where
    FT: FnMut(TaskStreamEvent) + Send,
{
    let url = format!("{}/chat/completions", target.base_url);
    let mut mask_session = None;
    let mut resp_opt = None;

    for attempt in 0..2 {
        let mut payload_val = build_chat_completions_payload(target, messages, tools);
        if attempt == 1 {
            payload_val["max_tokens"] = json!(16384);
        }

        let mut sess_opt = masker_opt.as_ref().map(|m| m.new_session());
        if let Some(ref mut sess) = sess_opt {
            sess.mask_json_value(&mut payload_val);
        }

        let mut req = http.post(&url).json(&payload_val);
        if !target.api_key.trim().is_empty() && target.api_key.trim() != "local-no-key" {
            req = req.bearer_auth(target.api_key.trim());
        }
        if target.base_url.to_ascii_lowercase().contains("opencode.ai") {
            let sid = if run_id.trim().is_empty() {
                "handler-opencode-session"
            } else {
                run_id.trim()
            };
            req = req.header("x-opencode-session", sid);
        }

        let resp = tokio::select! {
            _ = cancel.cancelled() => {
                return Ok(StreamTurnOutput {
                    content: String::new(),
                    thinking: String::new(),
                    tool_calls: Vec::new(),
                    finish_reason: None,
                });
            }
            res = tokio::time::timeout(Duration::from_secs(180), req.send()) => match res {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(format!("无法连接到 {} ({url})：{e}", target.provider_id)),
                Err(_) => return Err("请求头超时（180s 无响应）".to_string()),
            },
        };

        let status = resp.status();
        if !status.is_success() {
            let body = tokio::time::timeout(Duration::from_secs(30), resp.text())
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            if attempt == 0
                && status == reqwest::StatusCode::BAD_REQUEST
                && target.max_output_tokens.is_none()
                && body.to_ascii_lowercase().contains("max_tokens")
            {
                continue;
            }
            return Err(format!("HTTP {} from {}: {}", status.as_u16(), url, body));
        }

        mask_session = sess_opt;
        resp_opt = Some(resp);
        break;
    }

    let resp = resp_opt.ok_or_else(|| format!("无法从 {} ({url}) 获取有效响应", target.provider_id))?;

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if !content_type.contains("event-stream") {
        let raw_body = tokio::time::timeout(Duration::from_secs(180), resp.text())
            .await
            .map_err(|_| "响应流空闲超时（180s 无响应体）".to_string())?
            .map_err(|e| format!("读取响应流失败: {e}"))?;
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw_body) {
            return Ok(parse_non_stream_response(
                &parsed,
                mask_session.as_ref(),
                run_id,
                task_started,
                on_stream_event,
            ));
        }
        // If server omitted text/event-stream header but returned SSE lines, parse below.
        return Ok(parse_sse_text_buffer(
            &raw_body,
            mask_session.as_ref(),
            run_id,
            task_started,
            on_stream_event,
        ));
    }

    let mut line_buf = String::new();
    let mut full_content = String::new();
    let mut full_thinking = String::new();
    let mut think_splitter = IncrementalThinkSplitter::default();
    let mut tool_acc: Vec<(String, String, String)> = Vec::new();
    let mut finish_reason: Option<String> = None;
    let mut resp = resp;

    loop {
        let next_chunk = tokio::select! {
            _ = cancel.cancelled() => {
                // Preserve any partial thinking/content already streamed before interruption.
                break;
            }
            c = tokio::time::timeout(Duration::from_secs(120), resp.chunk()) => match c {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => return Err(format!("读取响应流失败: {e}")),
                Err(_) => return Err("响应流空闲超时（120s 无新分片）".to_string()),
            },
        };
        let Some(bytes) = next_chunk else {
            break;
        };
        let chunk_str = String::from_utf8_lossy(&bytes);
        line_buf.push_str(&chunk_str);

        while let Some(nl_pos) = line_buf.find('\n') {
            let line = line_buf[..nl_pos].trim_end_matches('\r').to_string();
            line_buf.drain(..nl_pos + 1);
            process_sse_line(
                &line,
                mask_session.as_ref(),
                &mut think_splitter,
                &mut full_thinking,
                &mut full_content,
                &mut tool_acc,
                &mut finish_reason,
                run_id,
                task_started,
                on_stream_event,
            );
        }
    }

    if !line_buf.trim().is_empty() {
        process_sse_line(
            line_buf.trim(),
            mask_session.as_ref(),
            &mut think_splitter,
            &mut full_thinking,
            &mut full_content,
            &mut tool_acc,
            &mut finish_reason,
            run_id,
            task_started,
            on_stream_event,
        );
    }

    let (rem_t, rem_c) = think_splitter.finish();
    if !rem_t.is_empty() {
        full_thinking.push_str(&rem_t);
        on_stream_event(TaskStreamEvent::thought_delta(
            run_id,
            rem_t,
            task_started.elapsed().as_millis() as u64,
        ));
    }
    if !rem_c.is_empty() {
        full_content.push_str(&rem_c);
        on_stream_event(TaskStreamEvent::content_delta(run_id, rem_c));
    }

    let calls = tool_acc
        .into_iter()
        .filter(|(_, name, _)| !name.is_empty())
        .map(|(id, name, arguments_json)| ParsedToolCall {
            id: if id.is_empty() {
                format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            } else {
                id
            },
            name,
            arguments_json,
        })
        .collect();

    Ok(StreamTurnOutput {
        content: full_content,
        thinking: full_thinking,
        tool_calls: calls,
        finish_reason,
    })
}

fn process_sse_line<FT>(
    line: &str,
    mask_session: Option<&handler_gateway::MaskingSession>,
    think_splitter: &mut IncrementalThinkSplitter,
    full_thinking: &mut String,
    full_content: &mut String,
    tool_acc: &mut Vec<(String, String, String)>,
    finish_reason: &mut Option<String>,
    run_id: &str,
    task_started: Instant,
    on_stream_event: &mut FT,
) where
    FT: FnMut(TaskStreamEvent) + Send,
{
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return;
    }
    let Some(data) = trimmed.strip_prefix("data:") else {
        return;
    };
    let payload = data.trim();
    if payload == "[DONE]" {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(payload) else {
        return;
    };
    let Some(choice) = val.get("choices").and_then(Value::as_array).and_then(|a| a.first()) else {
        return;
    };
    if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
        if !fr.trim().is_empty() {
            *finish_reason = Some(fr.trim().to_string());
        }
    }
    let delta = choice.get("delta").unwrap_or(&Value::Null);

    if let Some(reason_chunk) = delta
        .get("reasoning_content")
        .or_else(|| delta.get("reasoning"))
        .and_then(Value::as_str)
    {
        if !reason_chunk.is_empty() {
            let unmasked = match mask_session {
                Some(s) => s.unmask_str(reason_chunk).into_owned(),
                None => reason_chunk.to_string(),
            };
            full_thinking.push_str(&unmasked);
            on_stream_event(TaskStreamEvent::thought_delta(
                run_id,
                unmasked,
                task_started.elapsed().as_millis() as u64,
            ));
        }
    }

    if let Some(content_chunk) = delta.get("content").and_then(Value::as_str) {
        if !content_chunk.is_empty() {
            let unmasked = match mask_session {
                Some(s) => s.unmask_str(content_chunk).into_owned(),
                None => content_chunk.to_string(),
            };
            let (t_delta, c_delta) = think_splitter.feed(&unmasked);
            if !t_delta.is_empty() {
                full_thinking.push_str(&t_delta);
                on_stream_event(TaskStreamEvent::thought_delta(
                    run_id,
                    t_delta,
                    task_started.elapsed().as_millis() as u64,
                ));
            }
            if !c_delta.is_empty() {
                full_content.push_str(&c_delta);
                on_stream_event(TaskStreamEvent::content_delta(run_id, c_delta));
            }
        }
    }

    if let Some(tc_arr) = delta.get("tool_calls").and_then(Value::as_array) {
        for tc in tc_arr {
            let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
            while tool_acc.len() <= idx {
                tool_acc.push((String::new(), String::new(), String::new()));
            }
            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                if !id.is_empty() {
                    tool_acc[idx].0 = id.to_string();
                }
            }
            if let Some(func) = tc.get("function") {
                if let Some(name) = func.get("name").and_then(Value::as_str) {
                    tool_acc[idx].1.push_str(name);
                }
                if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                    let unmasked = match mask_session {
                        Some(s) => s.unmask_str(args).into_owned(),
                        None => args.to_string(),
                    };
                    tool_acc[idx].2.push_str(&unmasked);
                }
            }
        }
    }
}

pub(crate) fn parse_sse_text_buffer<FT>(
    raw: &str,
    mask_session: Option<&handler_gateway::MaskingSession>,
    run_id: &str,
    task_started: Instant,
    on_stream_event: &mut FT,
) -> StreamTurnOutput
where
    FT: FnMut(TaskStreamEvent) + Send,
{
    let mut splitter = IncrementalThinkSplitter::default();
    let mut full_thinking = String::new();
    let mut full_content = String::new();
    let mut tool_acc = Vec::new();
    let mut finish_reason = None;
    for line in raw.lines() {
        process_sse_line(
            line,
            mask_session,
            &mut splitter,
            &mut full_thinking,
            &mut full_content,
            &mut tool_acc,
            &mut finish_reason,
            run_id,
            task_started,
            on_stream_event,
        );
    }
    let (rem_t, rem_c) = splitter.finish();
    if !rem_t.is_empty() {
        full_thinking.push_str(&rem_t);
        on_stream_event(TaskStreamEvent::thought_delta(
            run_id,
            rem_t,
            task_started.elapsed().as_millis() as u64,
        ));
    }
    if !rem_c.is_empty() {
        full_content.push_str(&rem_c);
        on_stream_event(TaskStreamEvent::content_delta(run_id, rem_c));
    }
    let calls = tool_acc
        .into_iter()
        .filter(|(_, name, _)| !name.is_empty())
        .map(|(id, name, arguments_json)| ParsedToolCall {
            id: if id.is_empty() {
                format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            } else {
                id
            },
            name,
            arguments_json,
        })
        .collect();
    StreamTurnOutput {
        content: full_content,
        thinking: full_thinking,
        tool_calls: calls,
        finish_reason,
    }
}

pub(crate) fn parse_non_stream_response<FT>(
    parsed: &Value,
    mask_session: Option<&handler_gateway::MaskingSession>,
    run_id: &str,
    task_started: Instant,
    on_stream_event: &mut FT,
) -> StreamTurnOutput
where
    FT: FnMut(TaskStreamEvent) + Send,
{
    let choice = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let msg = choice
        .and_then(|c| c.get("message"))
        .unwrap_or(&Value::Null);

    let mut thinking = msg
        .get("reasoning_content")
        .or_else(|| msg.get("reasoning"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let raw_content = msg.get("content").and_then(Value::as_str).unwrap_or("");
    let separated = split_think_and_content(raw_content);
    if !separated.thinking.is_empty() {
        if !thinking.is_empty() {
            thinking.push('\n');
        }
        thinking.push_str(&separated.thinking);
    }

    let mut content = separated.content;
    if let Some(s) = mask_session {
        thinking = s.unmask_str(&thinking).into_owned();
        content = s.unmask_str(&content).into_owned();
    }

    if !thinking.is_empty() {
        on_stream_event(TaskStreamEvent::thought_delta(
            run_id,
            thinking.clone(),
            task_started.elapsed().as_millis() as u64,
        ));
    }
    if !content.is_empty() {
        on_stream_event(TaskStreamEvent::content_delta(run_id, content.clone()));
    }

    let mut calls = Vec::new();
    if let Some(arr) = msg.get("tool_calls").and_then(Value::as_array) {
        for tc in arr {
            let id = tc
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let name = tc
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args = tc
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
                .unwrap_or("{}")
                .to_string();
            let unmasked_args = match mask_session {
                Some(s) => s.unmask_str(&args).into_owned(),
                None => args,
            };
            if !name.is_empty() {
                calls.push(ParsedToolCall {
                    id: if id.is_empty() {
                        format!("call_{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
                    } else {
                        id
                    },
                    name,
                    arguments_json: unmasked_args,
                });
            }
        }
    }

    StreamTurnOutput {
        content,
        thinking,
        tool_calls: calls,
        finish_reason,
    }
}

pub async fn run_live_agent_turn<FS, FT>(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    req: &LaunchTaskRequest,
    exec_mode: ExecutionMode,
    effort: ReasoningEffort,
    cancel: &CancellationToken,
    task_started: Instant,
    on_swarm_event: &mut FS,
    on_stream_event: &mut FT,
) -> anyhow::Result<()>
where
    FS: FnMut(SwarmEvent) + Send,
    FT: FnMut(TaskStreamEvent) + Send,
{
    let cfg = crate::state::lock_or_recover(&state.config).clone();
    let trimmed_prompt = req.prompt.trim();
    let default_global_host =
        crate::hosts::load_hosts_disk_state(&state.handler_home()).default_host_id;
    let host_env = req
        .host_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| ws.config().default_host.clone())
        .unwrap_or_else(|| {
            if !default_global_host.trim().is_empty() {
                default_global_host
            } else {
                "host_local".to_string()
            }
        });

    let ctx_budget = req
        .context_budget
        .as_deref()
        .and_then(ContextBudget::parse_context_tokens)
        .unwrap_or(131_072);

    let user_msg = ChatMessageRecord::new(run_id, "user", trimmed_prompt);
    let user_sess = SessionMessageRecord::new(run_id, "user", trimmed_prompt);
    let (chat_history, session_history, latest_anchor, mut core_state, mut milestone_id) = {
        let g = store.lock().await;
        let _ = g.update_run_status(run_id, RunStatus::Running);
        let existing_run = g.get_run(run_id).ok();
        if existing_run
            .as_ref()
            .and_then(|r| r.title.as_deref())
            .is_none_or(|t| t.trim().is_empty())
        {
            let short_title: String = trimmed_prompt
                .lines()
                .next()
                .unwrap_or(trimmed_prompt)
                .chars()
                .take(40)
                .collect();
            if !short_title.is_empty() {
                let _ = g.rename_run(run_id, &short_title);
            }
        }
        g.insert_chat_message(&user_msg)?;
        g.append_session_message(&user_sess)?;

        // Load or initialize L2 CoreStateBlock
        let mut block = g
            .get_core_state_block(run_id)?
            .unwrap_or_else(|| CoreStateBlock::new(run_id, &req.target));
        if block.target.trim().is_empty() && !req.target.trim().is_empty() {
            block.target = req.target.trim().to_string();
        }
        if block.active_hypotheses.is_empty() && !trimmed_prompt.is_empty() {
            block
                .active_hypotheses
                .push(truncate_preview(trimmed_prompt, 120));
        }
        g.upsert_core_state_block(&block)?;

        // Auto-compact if active window already >= 85% before building prompt
        if let Ok(usage) = g.estimate_run_context_usage(run_id, ctx_budget) {
            if usage.usage_ratio >= 0.85 {
                let _ = g.compact_run_context(run_id, ctx_budget, 2);
            }
        }

        // Reuse or create concise milestone root Hypothesis node
        let existing_nodes = g.list_nodes(run_id).unwrap_or_default();
        let root_hyp_id = existing_nodes
            .iter()
            .rev()
            .find(|n| n.node_type == NodeType::Hypothesis && !n.is_stale)
            .map(|n| n.id.clone())
            .unwrap_or_else(|| {
                let title = if !req.goal.trim().is_empty() {
                    truncate_preview(&req.goal, 64)
                } else {
                    truncate_preview(trimmed_prompt, 64)
                };
                let hyp = GraphNode::new(
                    run_id,
                    NodeType::Hypothesis,
                    format!("[{}] {}", phase_display(&block.phase), title),
                    truncate_preview(trimmed_prompt, 240),
                );
                let id = hyp.id.clone();
                let _ = g.insert_node(&hyp);
                id
            });

        let c_msgs = g.list_chat_messages(run_id)?;
        let s_msgs = g.list_session_messages(run_id, false)?;
        let anchor = g
            .list_compaction_anchors(run_id)
            .ok()
            .and_then(|mut a| a.pop());
        (c_msgs, s_msgs, anchor, block, root_hyp_id)
    };

    let target = match resolve_llm_target(state, &cfg, req, effort) {
        Ok(t) => t,
        Err(err_msg) => {
            let reply = format!("⚠️ 无法发起模型推理：{err_msg}");
            on_stream_event(TaskStreamEvent::content_delta(run_id, reply.clone()));
            on_stream_event(TaskStreamEvent::final_report(run_id, reply.clone(), None));
            let mut assistant_msg = ChatMessageRecord::new(run_id, "assistant", reply.clone());
            assistant_msg.elapsed_ms = Some(task_started.elapsed().as_millis() as u64);
            let g = store.lock().await;
            g.insert_chat_message(&assistant_msg)?;
            let _ = g.append_session_message(&SessionMessageRecord::new(run_id, "assistant", reply));
            let _ = g.update_run_status(run_id, RunStatus::Aborted);
            return Ok(());
        }
    };

    let subagent_target =
        resolve_subagent_llm_target(state, &cfg, &target, req.subagent.as_deref(), effort);

    // Sync active model/route into Handler's local gateway so external CLI subagents reuse it transparently.
    state
        .gateway
        .set_active_target(Some(handler_gateway::ActiveUpstreamTarget {
            provider_id: target.provider_id.clone(),
            base_url: target.base_url.clone(),
            api_key: target.api_key.clone(),
            model: target.model.clone(),
            is_local: target.is_local,
        }));

    let system_prompt = build_agent_system_prompt(
        state,
        ws,
        &host_env,
        &cfg.shell.wsl_distro,
        exec_mode,
        &core_state,
    );

    let mut messages: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt,
    })];
    let mentioned_skills: Vec<String> = handler_brain::parse_skill_mentions(trimmed_prompt)
        .into_iter()
        .map(|(slug, label)| format!("{slug} ({label})"))
        .collect();
    if !mentioned_skills.is_empty() {
        let reminder = handler_brain::assemble_three_layer_prompt(
            handler_brain::PromptRole::SoloOperator,
            "",
            &handler_brain::DynamicPromptContext::default(),
            &handler_brain::TurnReminderContext {
                active_skills: mentioned_skills,
                ..Default::default()
            },
        );
        if !reminder.turn_reminder.is_empty() {
            messages.push(json!({
                "role": "system",
                "content": reminder.turn_reminder,
            }));
        }
    }
    if let Some(ref anchor) = latest_anchor {
        messages.push(json!({
            "role": "system",
            "content": format!("## Compacted Conversation & Graph Checkpoint\n{}", anchor.anchor_markdown),
        }));
    }

    if !session_history.is_empty() {
        let start = session_history.len().saturating_sub(32);
        for sm in &session_history[start..] {
            if sm.role == "user" || sm.role == "assistant" {
                messages.push(json!({
                    "role": sm.role,
                    "content": sm.content,
                }));
            } else if sm.role == "tool" {
                messages.push(json!({
                    "role": "system",
                    "content": format!("[Recent Tool Summary] {}", truncate_preview(&sm.content, 500)),
                }));
            }
        }
    } else {
        let folded_ids: std::collections::HashSet<&str> = latest_anchor
            .as_ref()
            .map(|a| a.folded_node_ids.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let active_history: Vec<&ChatMessageRecord> = chat_history
            .iter()
            .filter(|m| !folded_ids.contains(m.id.as_str()))
            .collect();
        let start = active_history.len().saturating_sub(24);
        for m in &active_history[start..] {
            if m.role == "user" || m.role == "assistant" {
                messages.push(json!({
                    "role": m.role,
                    "content": m.content,
                }));
            }
        }
    }

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(30))
        .build()?;

    let all_runtime_tools = build_runtime_tools_schema(state);
    let tools_schema = match exec_mode {
        ExecutionMode::Fast => Vec::new(),
        ExecutionMode::MasterWorker => {
            let mut coord_tools: Vec<Value> = all_runtime_tools
                .into_iter()
                .filter(|t| {
                    let n = t["function"]["name"].as_str().unwrap_or("");
                    matches!(
                        n,
                        "Read"
                            | "read_file"
                            | "Glob"
                            | "Grep"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "kb_list_tree"
                            | "memory_search"
                            | "memory_read"
                            | "memory_write"
                            | "memory_link"
                            | "AskUserQuestion"
                            | "Skill"
                            | "deliver_files"
                            | "record_wp_step"
                            | "report_capability"
                            | "report_finding"
                            | "canvas_upsert_node"
                            | "canvas_group_nodes"
                            | "mcp_discover_tools"
                            | "mcp_call_server"
                            | "cve_lookup"
                            | "cve_search"
                            | "cve_enrich"
                            | "cve_prioritize"
                            | "check_background_task"
                            | "stop_background_task"
                    ) || n.starts_with("mcp__cyberchef__")
                        || matches!(
                            n,
                            "mcp__kali_mcp__kali_env_capabilities"
                                | "mcp__kali_mcp__kali_list_tools"
                                | "mcp__kali_mcp__kali_web_fingerprint"
                                | "mcp__kali_mcp__kali_http_raw_replay"
                                | "mcp__kali_mcp__kali_http_request"
                                | "mcp__kali_mcp__kali_binary_triage"
                        )
                })
                .collect();
            coord_tools.extend(master_worker_extra_tools_for_state(state));
            coord_tools.extend(async_lane_extra_tools_for_state(state, exec_mode));
            coord_tools
        }
        ExecutionMode::Solo => all_runtime_tools,
        ExecutionMode::Swarm => {
            let mut s = all_runtime_tools;
            s.extend(swarm_extra_tools_for_state(state));
            s.extend(async_lane_extra_tools_for_state(state, exec_mode));
            if let Some(delegate_tool) = master_worker_extra_tools_for_state(state).into_iter().next() {
                s.push(delegate_tool);
            }
            s
        }
    };

    let mut use_tools = exec_mode != ExecutionMode::Fast;
    let max_iters = match exec_mode {
        ExecutionMode::Fast => 1usize,
        _ => match effort {
            ReasoningEffort::Low => 12,
            ReasoningEffort::Medium => 24,
            ReasoningEffort::High => 48,
            ReasoningEffort::XHigh => 64,
            ReasoningEffort::Max => 80,
        },
    };

    let mut combined_thinking = String::new();
    let mut collected_steps: Vec<StepStreamItem> = Vec::new();
    let mut timeline_entries: Vec<Value> = Vec::new();
    let mut final_content = String::new();
    let mut group_idx = 0usize;
    let mut nudge_count = 0usize;
    let mut length_nudges = 0usize;
    let mut stall_count = 0usize;
    let mut last_probe_sig = String::new();
    let mut swarm_legion_ran = false;
    let mut http_probe_streak = 0usize;
    let mut delegation_count = 0usize;
    let mut http_spam_nudges = 0usize;
    let mut solo_commander_turns = 0usize;
    let mut solo_delegation_nudges = 0usize;
    let mut seen_graph_stages: std::collections::HashSet<String> = std::collections::HashSet::new();
    seen_graph_stages.insert(core_state.phase.clone());
    let mut captured_flags: std::collections::HashSet<String> = core_state
        .confirmed_anchors
        .iter()
        .filter_map(|a| {
            a.title
                .strip_prefix("Flag: ")
                .map(|s| s.trim().to_ascii_lowercase())
        })
        .collect();
    let mut wp_step_index = {
        let g = store.lock().await;
        g.next_execution_step_seq(run_id).unwrap_or(1).max(1) as usize
    };
    let mut steps_in_milestone = 0usize;
    let mut current_wp_stage = core_state.phase.clone();
    let mut prev_milestone_id: Option<String> = None;
    let artifact_index_sys = build_workspace_artifact_index(ws, run_id);
    if !artifact_index_sys.is_empty() {
        messages.push(json!({
            "role": "system",
            "content": artifact_index_sys,
        }));
    }
    let root_milestone_id = {
        let g = store.lock().await;
        g.list_nodes(run_id)
            .ok()
            .and_then(|ns| ns.first().map(|n| n.id.clone()))
            .unwrap_or_else(|| milestone_id.clone())
    };
    let mut stage_hub_ids: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let lane_concurrency = state
        .general_settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .max_concurrency
        .clamp(2, 16);
    let lane_manager = AsyncLaneManager::new_with_mode(
        run_id,
        exec_mode,
        lane_concurrency,
        cancel,
        Some(state),
        Some(Arc::clone(store)),
    );
    let mut lane_wait_nudges = 0usize;
    let mut budget_warned = false;

    for iter in 0..max_iters {
        let prev_delegation_count = delegation_count;
        if cancel.is_cancelled() {
            break;
        }
        // Drain reactive Codex-style async Swarm lane completions & JEV verdicts into Main Agent context
        let lane_notifs = lane_manager.drain_notifications();
        if !lane_notifs.is_empty() {
            let mut lines = Vec::with_capacity(lane_notifs.len() + 1);
            lines.push("[Swarm 异步子 Agent 航道最新 JEV 结论回传]".to_string());
            for n in &lane_notifs {
                let ev_part = n
                    .evidence_path
                    .as_deref()
                    .map(|p| format!(" | evidence={p}"))
                    .unwrap_or_default();
                lines.push(format!(
                    "- `{}` ({}): status={} | JEV={}{}\n  摘要: {}",
                    n.lane_id,
                    n.agent,
                    n.status,
                    n.jev_verdict,
                    ev_part,
                    truncate_preview(&n.summary, 420)
                ));
            }
            let joined_lanes = lines.join("\n");
            let notice = format!(
                "⚡ 收到 {} 条异步子 Agent 航道 JEV 结案通知（剩余运行中 {} 条）",
                lane_notifs.len(),
                lane_manager.active_count()
            );
            on_stream_event(TaskStreamEvent::narration(run_id, notice.clone()));
            timeline_entries.push(json!({ "kind": "narration", "text": notice }));
            messages.push(json!({
                "role": "user",
                "content": joined_lanes,
            }));
        }
        // Drain any Antigravity-style mid-run user messages injected while previous step/turn was running
        let injected_before = state.drain_injected_user_messages(run_id);
        if !injected_before.is_empty() {
            let joined = injected_before
                .iter()
                .map(|m| m.content.as_str())
                .collect::<Vec<_>>()
                .join("\n\n");
            let notice = format!("💬 已实时吸收用户补充信息：{}", truncate_preview(&joined, 140));
            on_stream_event(TaskStreamEvent::narration(run_id, notice.clone()));
            timeline_entries.push(json!({ "kind": "narration", "text": notice }));
            messages.push(json!({
                "role": "user",
                "content": format!(
                    "[用户在任务进行中实时补充的信息/纠偏指令，请立即结合当前进展优先响应并调整后续动作]\n{joined}"
                ),
            }));
        }
        // Emit live initial/per-turn context usage before calling LLM so the context ring updates immediately
        if let Ok(mut u) = store.lock().await.estimate_run_context_usage(run_id, ctx_budget) {
            let live_chars: usize = messages.iter().map(|m| m.to_string().len()).sum::<usize>()
                + combined_thinking.len();
            let live_tokens = (live_chars / 3).max(u.used_tokens);
            u.used_tokens = live_tokens;
            u.main_model_tokens = live_tokens.saturating_sub(u.mcp_tokens + u.jev_tokens);
            u.cumulative_tokens = u.cumulative_tokens.max(live_tokens);
            u.usage_ratio = (live_tokens as f32 / u.max_ctx.max(1) as f32).min(1.0);
            state.emit_app_event("handler://context-updated", &u);
        }
        let masker_opt = if !target.is_local
            && state.gateway.privacy_masking_enabled.load(Ordering::Relaxed)
        {
            Some(state.gateway.masker_snapshot())
        } else {
            None
        };

        let tools_arg = if use_tools {
            Some(tools_schema.as_slice())
        } else {
            None
        };

        let turn_res = match call_openai_compat_stream(
            &http,
            &target,
            &messages,
            tools_arg,
            masker_opt.clone(),
            run_id,
            task_started,
            cancel,
            on_stream_event,
        )
        .await
        {
            Ok(out) => out,
            Err(err) if use_tools && (err.contains("HTTP 400") || err.contains("HTTP 422")) => {
                use_tools = false;
                call_openai_compat_stream(
                    &http,
                    &target,
                    &messages,
                    None,
                    masker_opt.clone(),
                    run_id,
                    task_started,
                    cancel,
                    on_stream_event,
                )
                .await
                .map_err(|e| anyhow::anyhow!(e))?
            }
            Err(err) => {
                let err_reply = format!(
                    "⚠️ 模型调用失败（`{}/{}` @ `{}`）：\n\n```\n{}\n```",
                    target.provider_id, target.model, target.base_url, err
                );
                on_stream_event(TaskStreamEvent::content_delta(run_id, err_reply.clone()));
                on_stream_event(TaskStreamEvent::final_report(run_id, err_reply.clone(), None));
                let elapsed_err = task_started.elapsed().as_millis() as u64;
                let mut assistant_msg = ChatMessageRecord::new(run_id, "assistant", err_reply);
                assistant_msg.thinking = if combined_thinking.is_empty() {
                    None
                } else {
                    Some(combined_thinking)
                };
                if !collected_steps.is_empty() || !timeline_entries.is_empty() {
                    assistant_msg.steps_json = Some(
                        json!({
                            "version": 2,
                            "elapsed_ms": elapsed_err,
                            "entries": timeline_entries,
                        })
                        .to_string(),
                    );
                }
                assistant_msg.model_used = Some(format!("{}/{}", target.provider_id, target.model));
                assistant_msg.elapsed_ms = Some(elapsed_err);
                let g = store.lock().await;
                g.insert_chat_message(&assistant_msg)?;
                let _ = g.update_run_status(run_id, RunStatus::Aborted);
                return Ok(());
            }
        };

        if !turn_res.thinking.trim().is_empty() {
            if !combined_thinking.is_empty() {
                combined_thinking.push('\n');
            }
            combined_thinking.push_str(&turn_res.thinking);
            timeline_entries.push(json!({
                "kind": "thought",
                "text": turn_res.thinking,
                "elapsed_ms": task_started.elapsed().as_millis() as u64,
            }));
        }

        let (xml_calls, cleaned_content) = extract_xml_tool_calls(&turn_res.content);
        if cancel.is_cancelled() {
            let partial = if cleaned_content.trim().is_empty() {
                turn_res.content.trim().to_string()
            } else {
                cleaned_content.trim().to_string()
            };
            if !partial.is_empty() {
                final_content = partial;
            }
            break;
        }
        let calls = if !turn_res.tool_calls.is_empty() {
            turn_res.tool_calls
        } else {
            xml_calls
        };

        let operational =
            is_operational_task(trimmed_prompt, &req.target, !collected_steps.is_empty());

        // Swarm mode auto-legion if Commander answered on turn 0 without spawning workers on an operational target
        if exec_mode == ExecutionMode::Swarm
            && use_tools
            && !swarm_legion_ran
            && calls.is_empty()
            && operational
            && iter == 0
            && !cancel.is_cancelled()
        {
            swarm_legion_ran = true;
            let branches = vec![
                (
                    "Scout".to_string(),
                    format!("Scope & Tech Profiling for target `{}`: {}", req.target, trimmed_prompt),
                ),
                (
                    "Soldier".to_string(),
                    format!("Surface & Input Exploitation probes for `{}`: {}", req.target, trimmed_prompt),
                ),
            ];
            group_idx += 1;
            let grp_id = format!("grp_{run_id}_{group_idx}");
            let (swarm_summary, swarm_items) = execute_swarm_legion(
                state,
                ws,
                store,
                run_id,
                &cfg,
                &subagent_target,
                &host_env,
                &core_state,
                branches,
                cancel,
                task_started,
                on_swarm_event,
                on_stream_event,
            )
            .await;
            collected_steps.extend(swarm_items.clone());
            on_stream_event(TaskStreamEvent::step_group_updated(
                run_id,
                grp_id.clone(),
                "Swarm 并行集群协同",
                swarm_items.clone(),
            ));
            timeline_entries.push(json!({
                "kind": "step_group",
                "group_id": grp_id,
                "category": "subagent",
                "label": "Swarm 并行集群协同",
                "items": swarm_items,
            }));
            messages.push(json!({
                "role": "assistant",
                "content": if cleaned_content.is_empty() { "Launching Swarm branches." } else { &cleaned_content },
            }));
            messages.push(json!({
                "role": "user",
                "content": format!("Swarm Workers reported via L3 AgentMailbox:\n{swarm_summary}\nSynthesize grounded findings, run JEV verification if a vulnerability/flag was found, or continue probing."),
            }));
            continue;
        }

        if calls.is_empty() || !use_tools {
            let candidate_content = if cleaned_content.is_empty() {
                turn_res.content.clone()
            } else {
                cleaned_content.clone()
            };

            // If user injected steering message while this turn was finishing, do NOT stop—absorb & continue!
            let injected_tail = state.drain_injected_user_messages(run_id);
            if !injected_tail.is_empty() && iter + 1 < max_iters && !cancel.is_cancelled() {
                let joined = injected_tail
                    .iter()
                    .map(|m| m.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                if !candidate_content.trim().is_empty() {
                    timeline_entries.push(json!({
                        "kind": "narration",
                        "text": candidate_content.clone(),
                    }));
                }
                let notice = format!("💬 已实时吸收用户补充信息：{}", truncate_preview(&joined, 140));
                on_stream_event(TaskStreamEvent::narration(run_id, notice.clone()));
                timeline_entries.push(json!({ "kind": "narration", "text": notice }));
                messages.push(json!({ "role": "assistant", "content": candidate_content }));
                messages.push(json!({
                    "role": "user",
                    "content": format!(
                        "[用户在任务进行中实时补充的信息/纠偏指令，请立即结合当前进展优先响应并调整后续动作]\n{joined}"
                    ),
                }));
                continue;
            }

            // Active Async Subagent Lanes Guard: NEVER terminate the Main Agent right after dispatching
            // non-blocking subagent lanes! Push the Main Agent to keep advancing its own parallel hypotheses
            // or drain JEV-verified conclusions from completed lanes before closing out.
            let active_lane_count = lane_manager.active_count();
            if use_tools
                && active_lane_count > 0
                && iter + 1 < max_iters
                && !cancel.is_cancelled()
                && lane_wait_nudges < 12
            {
                lane_wait_nudges += 1;
                if lane_wait_nudges >= 2 {
                    // Event-driven bounded wait so newly finished JEV conclusions arrive without busy-looping
                    let _ = lane_manager.poll_lanes(None, 30).await;
                }
                let snaps = lane_manager.snapshot_lanes(None);
                let still_running: Vec<String> = snaps
                    .iter()
                    .filter(|s| matches!(s.status.as_str(), "queued" | "running"))
                    .map(|s| {
                        format!(
                            "- `{}` ({}, 已运行 {}s): {}",
                            s.lane_id,
                            s.agent,
                            s.elapsed_ms / 1000,
                            truncate_preview(&s.objective, 70)
                        )
                    })
                    .collect();
                let completed_now: Vec<String> = snaps
                    .iter()
                    .filter(|s| !matches!(s.status.as_str(), "queued" | "running"))
                    .map(|s| {
                        format!(
                            "- `{}` ({}): status={} | JEV={} | {}",
                            s.lane_id,
                            s.agent,
                            s.status,
                            s.jev_verdict,
                            truncate_preview(&s.summary, 240)
                        )
                    })
                    .collect();
                let continue_directive = if !still_running.is_empty() {
                    format!(
                        "[主对话非阻塞协同守卫 · 第 {} 次续推]\n当前仍有 {} 条外部/专家子 Agent 航道正在后台深度推进（享有 480s 深度取证窗口）：\n{}\n{}\n\n**请勿在派发子 Agent 后停下！**\n1. 若仍有未探索的攻击面、其他 MCP 工具（`mcp_call_server`）、Docker 容器、Skill 剧本或知识库线索，请立即自主调用工具并行推进你自己的主线或继续拉起新的并发航道；\n2. 若所有主线假设均已探索完毕，请调用 `poll_agent_lanes(wait_secs=35)` 等待后台航道返回经 JEV 核验的结论，综合所有已验证证据后再收口（严禁零证据猜想，零薛定谔铁律）。",
                        lane_wait_nudges,
                        still_running.len(),
                        still_running.join("\n"),
                        if completed_now.is_empty() {
                            String::new()
                        } else {
                            format!("\n已收口航道：\n{}", completed_now.join("\n"))
                        }
                    )
                } else {
                    format!(
                        "[异步子 Agent 航道已全部收口，请综合以下 JEV 结论验证并输出最终报告或继续深挖]\n{}",
                        completed_now.join("\n")
                    )
                };
                on_stream_event(TaskStreamEvent::narration(
                    run_id,
                    format!(
                        "⚡ 异步并发航道守护（运行中 {} 条）：继续自主推进主线并等待 JEV 闭环...",
                        still_running.len()
                    ),
                ));
                messages.push(json!({
                    "role": "assistant",
                    "content": candidate_content,
                }));
                messages.push(json!({
                    "role": "user",
                    "content": continue_directive,
                }));
                continue;
            }

            // Max-Tokens Truncation Recovery Guard: NEVER silently accept a half-written monologue truncated by max_tokens!
            if use_tools
                && calls.is_empty()
                && turn_res.finish_reason.as_deref() == Some("length")
                && iter + 1 < max_iters
                && !cancel.is_cancelled()
                && length_nudges < 3
            {
                length_nudges += 1;
                let source_text = if candidate_content.trim().is_empty() {
                    &turn_res.thinking
                } else {
                    &candidate_content
                };
                let char_len = source_text.chars().count();
                let compact_tail: String = if char_len > 1000 {
                    source_text.chars().skip(char_len - 1000).collect()
                } else {
                    source_text.clone()
                };
                on_stream_event(TaskStreamEvent::narration(
                    run_id,
                    format!(
                        "输出触发 max_tokens 截断（第 {length_nudges} 次自动续推）：收束推理并转入工具实证..."
                    ),
                ));
                messages.push(json!({
                    "role": "assistant",
                    "content": format!("...[truncated prior draft]\n{compact_tail}"),
                }));
                messages.push(json!({
                    "role": "user",
                    "content": "你上一轮输出因触及 max_tokens 被截断（finish_reason=length），且未调用任何工具。请停止冗长的脑内推演，立即调用工具直接读取目标关键依赖/二进制源码或运行短脚本实测验证假设！",
                }));
                continue;
            }

            // Anti-Premature-Stop Guard (CyberStrike autonomous loop)
            let unexecuted = core_state.unexecuted_scripts();
            if use_tools
                && iter + 1 < max_iters
                && !cancel.is_cancelled()
                && (!unexecuted.is_empty()
                    || (operational && looks_like_premature_stop(&candidate_content)))
                && nudge_count < 4
            {
                nudge_count += 1;
                let nudge_msg = if !unexecuted.is_empty() {
                    format!(
                        "你已创建脚本 `{}` 但尚未执行。请立即调用 `run_shell` 运行该脚本并基于真实回显继续推进 CyberStrike `{}` 阶段，不要停下来等待用户追问。",
                        unexecuted.join(", "),
                        phase_display(&core_state.phase)
                    )
                } else {
                    format!(
                        "请勿半路停机或要求用户继续追问。当前处于 CyberStrike `{}` 阶段，请立即调用工具继续执行探测与验证，直到捕获目标结果或彻底穷尽高优先级攻击面。",
                        phase_display(&core_state.phase)
                    )
                };
                on_stream_event(TaskStreamEvent::narration(
                    run_id,
                    format!("反早退守卫触发（第 {nudge_count} 次自动续推）：{nudge_msg}"),
                ));
                messages.push(json!({
                    "role": "assistant",
                    "content": candidate_content,
                }));
                messages.push(json!({
                    "role": "user",
                    "content": nudge_msg,
                }));
                continue;
            }

            // JEV Trigger ③: Completion check if flag was detected in final answer
            if let Some(flag_found) = detect_flag_candidate(&candidate_content) {
                let flag_norm = flag_found.trim().to_ascii_lowercase();
                if !flag_norm.is_empty() && !captured_flags.contains(&flag_norm) {
                    let art_dir = ws.run_artifacts_dir(run_id);
                    let _ = fs::create_dir_all(&art_dir);
                    let flag_ev = art_dir.join("captured_flag.txt");
                    let _ = fs::write(&flag_ev, &flag_found);
                    if let Some(Verdict::Confirmed { .. }) = run_jev_finding_validation(
                        state,
                        ws,
                        store,
                        run_id,
                        &milestone_id,
                        &cfg,
                        &format!("Captured target flag: {flag_found}"),
                        "agent_final_verification",
                        &candidate_content,
                        &flag_ev.display().to_string(),
                    )
                    .await
                    {
                        captured_flags.insert(flag_norm);
                    }
                }
            }

            final_content = candidate_content;
            break;
        }

        if iter + 1 >= max_iters {
            let candidate_content = if cleaned_content.is_empty() {
                turn_res.content.clone()
            } else {
                cleaned_content.clone()
            };
            if cancel.is_cancelled() {
                final_content = candidate_content;
                break;
            }
            on_stream_event(TaskStreamEvent::narration(
                run_id,
                format!("达到最大推理步数上限（{max_iters} 轮），正在汇总已验证成果并生成完整报告..."),
            ));
            if !candidate_content.trim().is_empty() {
                messages.push(json!({
                    "role": "assistant",
                    "content": candidate_content,
                }));
            }
            messages.push(json!({
                "role": "user",
                "content": "已达到本轮最大工具调用步数上限，请停止调用工具，立即基于前述真实工具输出与已生成的脚本/工件，输出完整、结构化的最终报告（明确给出已还原的漏洞链或逆向算法、精确 Flag、复现脚本路径、核心证据路径及剩余待验证点）。",
            }));
            let synthesized = match call_openai_compat_stream(
                &http,
                &target,
                &messages,
                None,
                masker_opt,
                run_id,
                task_started,
                cancel,
                on_stream_event,
            )
            .await
            {
                Ok(wrap_out) => {
                    if !wrap_out.thinking.trim().is_empty() {
                        if !combined_thinking.is_empty() {
                            combined_thinking.push('\n');
                        }
                        combined_thinking.push_str(&wrap_out.thinking);
                        timeline_entries.push(json!({
                            "kind": "thought",
                            "text": wrap_out.thinking,
                            "elapsed_ms": task_started.elapsed().as_millis() as u64,
                        }));
                    }
                    let (_, cleaned_wrap) = extract_xml_tool_calls(&wrap_out.content);
                    let chosen = if cleaned_wrap.trim().is_empty() {
                        wrap_out.content
                    } else {
                        cleaned_wrap
                    };
                    if chosen.trim().is_empty() {
                        candidate_content
                    } else {
                        chosen
                    }
                }
                Err(_) => candidate_content,
            };

            if let Some(flag_found) = detect_flag_candidate(&synthesized) {
                let flag_norm = flag_found.trim().to_ascii_lowercase();
                if !flag_norm.is_empty() && !captured_flags.contains(&flag_norm) {
                    let art_dir = ws.run_artifacts_dir(run_id);
                    let _ = fs::create_dir_all(&art_dir);
                    let flag_ev = art_dir.join("captured_flag.txt");
                    let _ = fs::write(&flag_ev, &flag_found);
                    if let Some(Verdict::Confirmed { .. }) = run_jev_finding_validation(
                        state,
                        ws,
                        store,
                        run_id,
                        &milestone_id,
                        &cfg,
                        &format!("Captured target flag: {flag_found}"),
                        "agent_final_verification",
                        &synthesized,
                        &flag_ev.display().to_string(),
                    )
                    .await
                    {
                        captured_flags.insert(flag_norm);
                    }
                }
            }

            final_content = synthesized;
            break;
        }

        let phase_narration = if cleaned_content.trim().is_empty() {
            auto_phase_narration(&calls)
        } else {
            cleaned_content.clone()
        };
        if !phase_narration.trim().is_empty() {
            on_stream_event(TaskStreamEvent::narration(run_id, phase_narration.clone()));
            timeline_entries.push(json!({
                "kind": "narration",
                "text": phase_narration,
            }));
        }

        let api_tool_calls: Vec<Value> = calls
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "type": "function",
                    "function": {
                        "name": c.name,
                        "arguments": c.arguments_json,
                    }
                })
            })
            .collect();
        messages.push(json!({
            "role": "assistant",
            "content": if cleaned_content.is_empty() { Value::Null } else { Value::String(cleaned_content.clone()) },
            "tool_calls": api_tool_calls.clone(),
        }));
        {
            let mut sm = SessionMessageRecord::new(run_id, "assistant", &cleaned_content);
            sm.tool_calls_json = Some(serde_json::to_string(&api_tool_calls).unwrap_or_default());
            let g = store.lock().await;
            let _ = g.append_session_message(&sm);
        }

        // Partition consecutive tool calls in this iteration by category
        let mut category_runs: Vec<(&'static str, &'static str, Vec<&ParsedToolCall>)> = Vec::new();
        for call in &calls {
            let (cat, label) = classify_tool_call(&call.name);
            if let Some(last) = category_runs.last_mut() {
                if last.0 == cat {
                    last.2.push(call);
                    continue;
                }
            }
            category_runs.push((cat, label, vec![call]));
        }

        for (cat, cat_label, run_calls) in category_runs {
            group_idx += 1;
            let grp_id = format!("grp_{run_id}_{group_idx}");
            let mut items_state: Vec<StepStreamItem> = run_calls
                .iter()
                .map(|c| build_pending_step_item(c))
                .collect();

            on_stream_event(TaskStreamEvent::step_group_updated(
                run_id,
                grp_id.clone(),
                cat_label,
                items_state.clone(),
            ));

            // Execute same-turn `delegate_to_worker` / `spawn_observer` batches concurrently in parallel (up to configured concurrency, max 16).
            let mut parallel_slots: Option<Vec<Option<(Value, String, StepStreamItem)>>> = if cat == "subagent"
                && run_calls.len() > 1
                && run_calls
                    .iter()
                    .all(|c| matches!(c.name.as_str(), "delegate_to_worker" | "spawn_observer"))
            {
                delegation_count += run_calls.len();
                http_probe_streak = 0;

                enum ParallelDelegationUiEvent {
                    Swarm(SwarmEvent),
                    Stream(TaskStreamEvent),
                }

                let max_conc = crate::state::lock_or_recover(&state.general_settings)
                    .max_concurrency
                    .clamp(1, 16);
                let sem = Arc::new(tokio::sync::Semaphore::new(max_conc));
                let (ev_tx, mut ev_rx) =
                    tokio::sync::mpsc::unbounded_channel::<ParallelDelegationUiEvent>();
                let mut join_set: tokio::task::JoinSet<(usize, Value, String, StepStreamItem)> =
                    tokio::task::JoinSet::new();
                let mut batch_args: Vec<Value> = Vec::with_capacity(run_calls.len());

                for (idx, call) in run_calls.iter().enumerate() {
                    let args_val: Value =
                        serde_json::from_str(&call.arguments_json).unwrap_or_else(|_| json!({}));
                    record_script_tracking(&mut core_state, &call.name, &args_val);
                    batch_args.push(args_val.clone());

                    let permit_sem = Arc::clone(&sem);
                    let tx_w = ev_tx.clone();
                    let st_c = state.clone_lightweight_for_swarm();
                    let ws_c = ws.clone();
                    let store_c = Arc::clone(store);
                    let run_c = run_id.to_string();
                    let cfg_c = cfg.clone();
                    let tgt_c = subagent_target.clone();
                    let host_c = host_env.to_string();
                    let selected_sub_c = req.subagent.clone();
                    let core_c = core_state.clone();
                    let cancel_c = cancel.clone();
                    let call_name_c = call.name.clone();
                    let call_id_c = call.id.clone();
                    let fallback_prompt_c = trimmed_prompt.to_string();

                    join_set.spawn(async move {
                        let _permit = permit_sem.acquire_owned().await.ok();
                        if cancel_c.is_cancelled() {
                            return (
                                idx,
                                args_val,
                                "子智能体委派已被用户中断。".to_string(),
                                StepStreamItem {
                                    id: call_id_c,
                                    kind: format!("subagent:{call_name_c}"),
                                    title: "子智能体委派 (已中断)".to_string(),
                                    detail: "stopped".to_string(),
                                    status: Some("error".to_string()),
                                    output_preview: Some("任务已中断".to_string()),
                                    exit_code: None,
                                    verdict_status: None,
                                    evidence_path: None,
                                    elapsed_ms: Some(0),
                                },
                            );
                        }

                        let mut swarm_tx = {
                            let tx = tx_w.clone();
                            move |ev: SwarmEvent| {
                                let _ = tx.send(ParallelDelegationUiEvent::Swarm(ev));
                            }
                        };
                        let mut stream_tx = {
                            let tx = tx_w.clone();
                            move |ev: TaskStreamEvent| {
                                let _ = tx.send(ParallelDelegationUiEvent::Stream(ev));
                            }
                        };

                        let (out_str, item) = if call_name_c == "spawn_observer" {
                            let claim = args_val
                                .get("target_claim")
                                .and_then(Value::as_str)
                                .unwrap_or(&fallback_prompt_c);
                            let ev = args_val.get("evidence_path").and_then(Value::as_str);
                            execute_observer_audit(
                                &st_c,
                                &ws_c,
                                &store_c,
                                &run_c,
                                &cfg_c,
                                &tgt_c,
                                &host_c,
                                &core_c,
                                claim,
                                ev,
                                &cancel_c,
                                task_started,
                                &mut swarm_tx,
                                &mut stream_tx,
                            )
                            .await
                        } else {
                            let objective = args_val
                                .get("objective")
                                .and_then(Value::as_str)
                                .unwrap_or(&fallback_prompt_c);
                            let cmd_hint = args_val.get("command_hint").and_then(Value::as_str);
                            let req_specialist = args_val
                                .get("specialist")
                                .or_else(|| args_val.get("subagent"))
                                .and_then(Value::as_str);
                            execute_master_worker_delegation(
                                &st_c,
                                &ws_c,
                                &store_c,
                                &run_c,
                                &cfg_c,
                                &tgt_c,
                                &host_c,
                                selected_sub_c.as_deref(),
                                req_specialist,
                                &core_c,
                                objective,
                                cmd_hint,
                                exec_mode == ExecutionMode::Swarm,
                                &cancel_c,
                                task_started,
                                &mut swarm_tx,
                                &mut stream_tx,
                            )
                            .await
                        };
                        (idx, args_val, out_str, item)
                    });
                }
                drop(ev_tx);

                let mut slots: Vec<Option<(Value, String, StepStreamItem)>> =
                    (0..run_calls.len()).map(|_| None).collect();
                let mut rx_open = true;
                loop {
                    if !rx_open && join_set.is_empty() {
                        break;
                    }
                    tokio::select! {
                        maybe_ev = ev_rx.recv(), if rx_open => {
                            match maybe_ev {
                                Some(ParallelDelegationUiEvent::Swarm(ev)) => on_swarm_event(ev),
                                Some(ParallelDelegationUiEvent::Stream(ev)) => on_stream_event(ev),
                                None => { rx_open = false; }
                            }
                        }
                        maybe_res = join_set.join_next(), if !join_set.is_empty() => {
                            if let Some(Ok((idx, args_val, out_str, mut step_item))) = maybe_res {
                                step_item.id = run_calls[idx].id.clone();
                                items_state[idx] = step_item.clone();
                                slots[idx] = Some((args_val, out_str, step_item));
                                on_stream_event(TaskStreamEvent::step_group_updated(
                                    run_id,
                                    grp_id.clone(),
                                    cat_label,
                                    items_state.clone(),
                                ));
                            }
                        }
                    }
                }
                while let Ok(ev) = ev_rx.try_recv() {
                    match ev {
                        ParallelDelegationUiEvent::Swarm(e) => on_swarm_event(e),
                        ParallelDelegationUiEvent::Stream(e) => on_stream_event(e),
                    }
                }
                // Fill any panic fallback slot cleanly so tool_call_id parity holds
                for idx in 0..run_calls.len() {
                    if slots[idx].is_none() {
                        let c = run_calls[idx];
                        slots[idx] = Some((
                            batch_args[idx].clone(),
                            "子智能体并发执行异常退出。".to_string(),
                            StepStreamItem {
                                id: c.id.clone(),
                                kind: format!("subagent:{}", c.name),
                                title: "子智能体异常退出".to_string(),
                                detail: "error".to_string(),
                                status: Some("error".to_string()),
                                output_preview: Some("worker join error".to_string()),
                                exit_code: Some(1),
                                verdict_status: None,
                                evidence_path: None,
                                elapsed_ms: Some(0),
                            },
                        ));
                    }
                }
                Some(slots)
            } else {
                None
            };

            let mut completed_in_group = 0usize;
            for (idx, call) in run_calls.iter().enumerate() {
                if cancel.is_cancelled() && parallel_slots.is_none() {
                    break;
                }
                let (args_val, tool_output, mut step_item) =
                    if let Some(precomputed) = parallel_slots.as_mut().and_then(|s| s[idx].take()) {
                        precomputed
                    } else {
                        let args_val: Value =
                            serde_json::from_str(&call.arguments_json).unwrap_or_else(|_| json!({}));
                        record_script_tracking(&mut core_state, &call.name, &args_val);

                        let (tool_output, step_item) = match call.name.as_str() {
                    "delegate_to_worker" => {
                        delegation_count += 1;
                        http_probe_streak = 0;
                        let objective = args_val
                            .get("objective")
                            .and_then(Value::as_str)
                            .unwrap_or(trimmed_prompt);
                        let cmd_hint = args_val.get("command_hint").and_then(Value::as_str);
                        let req_specialist = args_val
                            .get("specialist")
                            .or_else(|| args_val.get("subagent"))
                            .and_then(Value::as_str);
                        execute_master_worker_delegation(
                            state,
                            ws,
                            store,
                            run_id,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            req.subagent.as_deref(),
                            req_specialist,
                            &core_state,
                            objective,
                            cmd_hint,
                            exec_mode == ExecutionMode::Swarm,
                            cancel,
                            task_started,
                            on_swarm_event,
                            on_stream_event,
                        )
                        .await
                    }
                    "spawn_observer" => {
                        let claim = args_val
                            .get("target_claim")
                            .and_then(Value::as_str)
                            .unwrap_or(trimmed_prompt);
                        let ev = args_val.get("evidence_path").and_then(Value::as_str);
                        execute_observer_audit(
                            state,
                            ws,
                            store,
                            run_id,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            &core_state,
                            claim,
                            ev,
                            cancel,
                            task_started,
                            on_swarm_event,
                            on_stream_event,
                        )
                        .await
                    }
                    "spawn_agent" => {
                        delegation_count += 1;
                        http_probe_streak = 0;
                        let role_s = args_val
                            .get("role")
                            .or_else(|| args_val.get("agent"))
                            .and_then(Value::as_str)
                            .unwrap_or("web_auditor");
                        let task_s = args_val
                            .get("task")
                            .or_else(|| args_val.get("objective"))
                            .and_then(Value::as_str)
                            .unwrap_or(trimmed_prompt);
                        let fork_turns = args_val
                            .get("fork_turns")
                            .and_then(Value::as_str)
                            .and_then(handler_core::ForkTurnsPolicy::parse)
                            .unwrap_or(handler_core::ForkTurnsPolicy::All);
                        let evidence_paths: Vec<String> = args_val
                            .get("evidence_paths")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                            .unwrap_or_default();
                        let ws_host = ws.root().display().to_string();
                        let ws_exec = handler_core::HostExecContext::map_host_path_to_linux(&ws_host);
                        let ceiling = handler_core::PermissionCeiling::from_jev_guard_mode(
                            state.get_effective_jev_guard_mode(run_id),
                        );
                        let host_ctx = if host_env.starts_with("wsl") {
                            handler_core::HostExecContext::for_wsl(
                                &cfg.shell.wsl_distro,
                                ws_host,
                                ws_exec,
                                ceiling,
                            )
                        } else {
                            handler_core::HostExecContext::for_local(ws_host, ceiling)
                        };
                        let (out_text, ok_flag) = match lane_manager.spawn_agent_primitive(
                            state,
                            ws,
                            store,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            role_s,
                            task_s,
                            fork_turns,
                            None,
                            evidence_paths,
                            Some(host_ctx),
                            task_started,
                        ) {
                            Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), true),
                            Err(e) => (json!({ "ok": false, "error": e }).to_string(), false),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("spawn_agent ({role_s}, fork={})", fork_turns.as_str()),
                            detail: truncate_preview(task_s, 140),
                            status: Some(if ok_flag { "done" } else { "failed" }.to_string()),
                            output_preview: Some(truncate_preview(&out_text, 800)),
                            exit_code: if ok_flag { Some(0) } else { None },
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "send_message" => {
                        let aid = args_val.get("agent_id").and_then(Value::as_str).unwrap_or("");
                        let content = args_val.get("content").and_then(Value::as_str).unwrap_or("");
                        let (out_text, ok_flag) = match lane_manager.send_message_primitive(aid, content) {
                            Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), true),
                            Err(e) => (json!({ "ok": false, "error": e }).to_string(), false),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("send_message -> `{aid}` (不触发新轮次)"),
                            detail: truncate_preview(content, 120),
                            status: Some(if ok_flag { "done" } else { "failed" }.to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: if ok_flag { Some(0) } else { None },
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "followup_task" => {
                        let aid = args_val.get("agent_id").and_then(Value::as_str).unwrap_or("");
                        let task_s = args_val.get("task").and_then(Value::as_str).unwrap_or("");
                        let (out_text, ok_flag) = match lane_manager.followup_task_primitive(
                            state,
                            ws,
                            store,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            aid,
                            task_s,
                            task_started,
                        ) {
                            Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), true),
                            Err(e) => (json!({ "ok": false, "error": e }).to_string(), false),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("followup_task -> `{aid}` (复用会话上下文)"),
                            detail: truncate_preview(task_s, 140),
                            status: Some(if ok_flag { "done" } else { "failed" }.to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: if ok_flag { Some(0) } else { None },
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "wait_agent" => {
                        let ids: Vec<String> = args_val
                            .get("agent_ids")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                            .unwrap_or_default();
                        let wait_all = args_val
                            .get("mode")
                            .and_then(Value::as_str)
                            .is_some_and(|m| m.eq_ignore_ascii_case("all"));
                        let timeout_secs = args_val
                            .get("timeout_secs")
                            .and_then(Value::as_u64)
                            .unwrap_or(30);
                        let res_val = lane_manager.wait_agent_primitive(&ids, wait_all, timeout_secs).await;
                        let out_text = serde_json::to_string_pretty(&res_val).unwrap_or_default();
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("wait_agent (mode={}, {}s)", if wait_all { "all" } else { "any" }, timeout_secs),
                            detail: format!("targets={}", ids.len()),
                            status: Some("done".to_string()),
                            output_preview: Some(truncate_preview(&out_text, 1200)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "interrupt_agent" => {
                        let aid = args_val.get("agent_id").and_then(Value::as_str).unwrap_or("");
                        let reason = args_val.get("reason").and_then(Value::as_str).unwrap_or("redirect");
                        let (out_text, ok_flag) = match lane_manager.interrupt_agent_primitive(aid, reason) {
                            Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), true),
                            Err(e) => (json!({ "ok": false, "error": e }).to_string(), false),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("interrupt_agent `{aid}` (软中断保留上下文)"),
                            detail: reason.to_string(),
                            status: Some(if ok_flag { "done" } else { "failed" }.to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: if ok_flag { Some(0) } else { None },
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "list_agents" => {
                        let res_val = lane_manager.list_agents_primitive();
                        let out_text = serde_json::to_string_pretty(&res_val).unwrap_or_default();
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: "list_agents (智能体树与终态视图)".to_string(),
                            detail: exec_mode.as_v06_str().to_string(),
                            status: Some("done".to_string()),
                            output_preview: Some(truncate_preview(&out_text, 1200)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "close_agent" => {
                        let aid = args_val.get("agent_id").and_then(Value::as_str).unwrap_or("");
                        let reason = args_val.get("reason").and_then(Value::as_str).unwrap_or("closed_by_commander");
                        let (out_text, ok_flag) = match lane_manager.close_agent_primitive(aid, reason) {
                            Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), true),
                            Err(e) => (json!({ "ok": false, "error": e }).to_string(), false),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("close_agent `{aid}`"),
                            detail: reason.to_string(),
                            status: Some(if ok_flag { "done" } else { "failed" }.to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: if ok_flag { Some(0) } else { None },
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "spawn_agent_lane" => {
                        delegation_count += 1;
                        http_probe_streak = 0;
                        let agent_name = args_val
                            .get("agent")
                            .or_else(|| args_val.get("specialist"))
                            .and_then(Value::as_str)
                            .unwrap_or("web_auditor");
                        let objective = args_val
                            .get("objective")
                            .and_then(Value::as_str)
                            .unwrap_or(trimmed_prompt);
                        let surface_key = args_val.get("surface_key").and_then(Value::as_str);
                        let jev_required = args_val
                            .get("jev_required")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        let max_followup = args_val
                            .get("max_followup_rounds")
                            .and_then(Value::as_u64)
                            .unwrap_or(1) as usize;
                        let res_val = lane_manager.spawn_lane(
                            state,
                            ws,
                            store,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            &core_state,
                            agent_name,
                            objective,
                            surface_key,
                            jev_required,
                            max_followup,
                            task_started,
                        );
                        let out_text = serde_json::to_string_pretty(&res_val).unwrap_or_default();
                        let lane_label = res_val
                            .get("lane_id")
                            .and_then(Value::as_str)
                            .unwrap_or(agent_name);
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("异步航道拉起 `{lane_label}` ({agent_name})"),
                            detail: truncate_preview(objective, 160),
                            status: Some("done".to_string()),
                            output_preview: Some(truncate_preview(&out_text, 800)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "poll_agent_lanes" => {
                        let filter_ids: Option<Vec<String>> = args_val
                            .get("lane_ids")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToString::to_string)
                                    .collect()
                            });
                        let wait_secs = args_val
                            .get("wait_secs")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let res_val = lane_manager
                            .poll_lanes(filter_ids.as_deref(), wait_secs)
                            .await;
                        let out_text = serde_json::to_string_pretty(&res_val).unwrap_or_default();
                        let active = res_val.get("active_lanes").and_then(Value::as_u64).unwrap_or(0);
                        let confirmed = res_val
                            .get("confirmed_lanes")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("异步航道状态汇总（运行中 {active} · JEV 确认 {confirmed}）"),
                            detail: format!("wait_secs={wait_secs}"),
                            status: Some("done".to_string()),
                            output_preview: Some(truncate_preview(&out_text, 1200)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "send_lane_directive" => {
                        let lane_id = args_val
                            .get("lane_id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let directive = args_val
                            .get("directive")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let out_text = match lane_manager.send_directive(lane_id, directive) {
                            Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                            Err(e) => json!({ "ok": false, "error": e }).to_string(),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("向航道 `{lane_id}` 追加指令"),
                            detail: truncate_preview(directive, 140),
                            status: Some("done".to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "close_agent_lane" => {
                        let lane_id = args_val
                            .get("lane_id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let reason = args_val.get("reason").and_then(Value::as_str);
                        let out_text = match lane_manager.close_lane(lane_id, reason) {
                            Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                            Err(e) => json!({ "ok": false, "error": e }).to_string(),
                        };
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("关闭异步航道 `{lane_id}`"),
                            detail: reason.unwrap_or("主 Agent 主动收口").to_string(),
                            status: Some("done".to_string()),
                            output_preview: Some(out_text.clone()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (out_text, item)
                    }
                    "dispatch_swarm_legion" => {
                        swarm_legion_ran = true;
                        delegation_count += 1;
                        http_probe_streak = 0;
                        let branches: Vec<(String, String)> = args_val
                            .get("branches")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|b| {
                                        let r = b.get("role").and_then(Value::as_str)?.to_string();
                                        let o = b
                                            .get("objective")
                                            .and_then(Value::as_str)?
                                            .to_string();
                                        Some((r, o))
                                    })
                                    .collect()
                            })
                            .filter(|v: &Vec<(String, String)>| !v.is_empty())
                            .unwrap_or_else(|| {
                                vec![
                                    ("Scout".to_string(), format!("Recon `{}`", req.target)),
                                    ("Soldier".to_string(), trimmed_prompt.to_string()),
                                ]
                            });
                        let (sum, sub_items) = execute_swarm_legion(
                            state,
                            ws,
                            store,
                            run_id,
                            &cfg,
                            &subagent_target,
                            &host_env,
                            &core_state,
                            branches,
                            cancel,
                            task_started,
                            on_swarm_event,
                            on_stream_event,
                        )
                        .await;
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "swarm".to_string(),
                            title: format!("Swarm 并行执行 ({} 分支)", sub_items.len()),
                            detail: "已完成集群并发探针与 L3 黑板汇总".to_string(),
                            status: Some("done".to_string()),
                            output_preview: Some(truncate_preview(&sum, 1800)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: sub_items.first().and_then(|s| s.evidence_path.clone()),
                            elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                        };
                        (sum, item)
                    }
                    "record_wp_step" => {
                        let stage = args_val
                            .get("stage")
                            .and_then(Value::as_str)
                            .unwrap_or("analysis")
                            .trim();
                        let title_raw = args_val
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("关键推理步骤")
                            .trim();
                        let summary_raw = args_val
                            .get("summary")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let is_pivot = args_val
                            .get("branch_from_parent")
                            .and_then(Value::as_bool)
                            .unwrap_or(stage == "pivot");
                        wp_step_index += 1;
                        steps_in_milestone = 0;
                        let stage_bucket = match stage {
                            "recon" | "scope_recon" | "surface_discovery" => "recon",
                            "analysis" | "script" => "analysis",
                            "exploit" | "exploitation" => "exploit",
                            "pivot" => "pivot",
                            "confirmed" => "confirmed",
                            _ => "analysis",
                        };
                        let anchor_parent = if is_pivot {
                            prev_milestone_id
                                .clone()
                                .unwrap_or_else(|| root_milestone_id.clone())
                        } else if let Some(hub_id) = stage_hub_ids.get(stage_bucket) {
                            hub_id.clone()
                        } else {
                            root_milestone_id.clone()
                        };
                        let stage_tag = match stage {
                            "recon" => "信息收集",
                            "analysis" => "漏洞分析",
                            "exploit" => "构造利用",
                            "pivot" => "思路切换",
                            "confirmed" => "战果确认",
                            _ => stage,
                        };
                        let ntype = match stage {
                            "recon" | "surface" | "surface_discovery" => NodeType::Surface,
                            "pivot" => NodeType::Lesson,
                            "confirmed" | "finding" => NodeType::Finding,
                            "capability" => NodeType::Capability,
                            _ => NodeType::Hypothesis,
                        };
                        let skind = match stage {
                            "recon" | "surface" | "surface_discovery" => StepKind::Recon,
                            "exploit" | "exploitation" => StepKind::Exploit,
                            "pivot" => StepKind::Pivot,
                            "confirmed" | "finding" => StepKind::Verdict,
                            "verify" => StepKind::Verify,
                            _ => StepKind::Plan,
                        };
                        let mut wp_node = GraphNode::new(
                            run_id,
                            ntype,
                            format!("#{wp_step_index} [{stage_tag}] {}", truncate_preview(title_raw, 48)),
                            truncate_preview(summary_raw, 280),
                        )
                        .with_parent_nodes(vec![anchor_parent.clone()]);
                        if stage == "confirmed" {
                            wp_node.verdict_status = Some(handler_core::VerdictStatus::Confirmed);
                        }
                        let new_id = wp_node.id.clone();
                        let rel = if is_pivot || anchor_parent == root_milestone_id {
                            handler_core::EdgeRelation::BranchesTo
                        } else if stage == "confirmed" || stage == "finding" {
                            handler_core::EdgeRelation::Verifies
                        } else if stage == "capability" {
                            handler_core::EdgeRelation::Unlocks
                        } else {
                            handler_core::EdgeRelation::Derives
                        };
                        {
                            let g = store.lock().await;
                            let _ = g.insert_node(&wp_node);
                            let _ = g.insert_edge(&GraphEdge::new(
                                run_id,
                                &anchor_parent,
                                &new_id,
                                rel,
                            ));
                            let _ = g.upsert_execution_step(&ExecutionStepRecord {
                                id: call.id.clone(),
                                run_id: run_id.to_string(),
                                global_seq: wp_step_index as i64,
                                phase: stage_bucket.to_string(),
                                step_kind: skind,
                                title: format!("[{stage_tag}] {}", truncate_preview(title_raw, 64)),
                                detail: truncate_preview(summary_raw, 220),
                                status: "done".to_string(),
                                evidence_path: None,
                                node_id: Some(new_id.clone()),
                                elapsed_ms: Some(1),
                                exit_code: Some(0),
                                termination_reason: None,
                                created_at: chrono::Utc::now().to_rfc3339(),
                            });
                        }
                        stage_hub_ids
                            .entry(stage_bucket.to_string())
                            .or_insert_with(|| new_id.clone());
                        prev_milestone_id = Some(milestone_id.clone());
                        milestone_id = new_id.clone();
                        current_wp_stage = stage.to_string();
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: skind.as_str().to_string(),
                            title: wp_node.title.clone(),
                            detail: truncate_preview(summary_raw, 120),
                            status: Some("done".to_string()),
                            output_preview: Some(summary_raw.to_string()),
                            exit_code: Some(0),
                            verdict_status: if stage == "confirmed" {
                                Some("confirmed".to_string())
                            } else {
                                None
                            },
                            evidence_path: None,
                            elapsed_ms: Some(1),
                        };
                        (format!("WP milestone node `{new_id}` recorded."), item)
                    }
                    "canvas_upsert_node" => {
                        let node_id_opt = args_val
                            .get("node_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                        let title_raw = args_val
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("分析节点")
                            .trim();
                        let summary_raw = args_val
                            .get("summary")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let kind_raw = args_val
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("analysis")
                            .trim()
                            .to_ascii_lowercase();
                        let edge_label_opt = args_val
                            .get("edge_label")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                        let mut parent_ids: Vec<String> = args_val
                            .get("parent_ids")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();

                        let mut patch = serde_json::Map::new();
                        patch.insert("kind".to_string(), json!(kind_raw));
                        for key in ["group_id", "original_name", "semantic_name", "address"] {
                            if let Some(val) = args_val
                                .get(key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                patch.insert(key.to_string(), json!(val));
                            }
                        }
                        for code_key in ["raw_pseudocode", "cleaned_code", "raw_asm"] {
                            if let Some(val) = args_val
                                .get(code_key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                patch.insert(code_key.to_string(), json!(cap_canvas_blob(val, 24 * 1024)));
                            }
                        }
                        if let Some(data_arr) = args_val.get("extracted_data").and_then(Value::as_array) {
                            let cleaned: Vec<Value> = data_arr
                                .iter()
                                .filter_map(|it| {
                                    let lbl = it.get("label").and_then(Value::as_str)?.trim();
                                    let val = it.get("value").and_then(Value::as_str)?.trim();
                                    if lbl.is_empty() && val.is_empty() {
                                        return None;
                                    }
                                    let mut obj = json!({ "label": lbl, "value": val });
                                    if let Some(note) = it.get("note").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                                        obj["note"] = json!(note);
                                    }
                                    Some(obj)
                                })
                                .collect();
                            if !cleaned.is_empty() {
                                patch.insert("extracted_data".to_string(), Value::Array(cleaned));
                            }
                        }

                        let ev_path = args_val
                            .get("evidence_path")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|p| {
                                resolve_workspace_file_path(ws, p, &cfg.shell.wsl_distro)
                                    .display()
                                    .to_string()
                            });

                        let ntype = match kind_raw.as_str() {
                            "entity" | "surface" => NodeType::Surface,
                            "data" | "evidence" => NodeType::Evidence,
                            "group" | "macro" => NodeType::MicroTask,
                            "finding" => NodeType::Finding,
                            "capability" => NodeType::Capability,
                            _ => NodeType::Hypothesis,
                        };
                        let rel = edge_label_opt
                            .as_deref()
                            .map(map_canvas_edge_relation)
                            .unwrap_or(handler_core::EdgeRelation::Derives);

                        let title_clean = truncate_preview(title_raw, 96);
                        let summary_clean = truncate_preview(summary_raw, 600);

                        let final_id = {
                            let g = store.lock().await;
                            if let Some(ref existing_id) = node_id_opt {
                                if let Ok(existing) = g.get_node(existing_id) {
                                    if let Some(ref lbl) = edge_label_opt {
                                        let mut emap = serde_json::Map::new();
                                        let targets = if parent_ids.is_empty() {
                                            existing.parent_node_ids.clone()
                                        } else {
                                            parent_ids.clone()
                                        };
                                        for pid in targets {
                                            emap.insert(pid, json!(lbl));
                                        }
                                        if !emap.is_empty() {
                                            patch.insert("edge_labels".to_string(), Value::Object(emap));
                                        }
                                    }
                                    let merged_meta = merge_canvas_meta_json(
                                        existing.metadata_json.as_deref(),
                                        patch,
                                    );
                                    let mut merged_parents = existing.parent_node_ids.clone();
                                    let mut newly_added_parents = Vec::new();
                                    for pid in parent_ids {
                                        if pid != *existing_id && !merged_parents.contains(&pid) {
                                            merged_parents.push(pid.clone());
                                            newly_added_parents.push(pid);
                                        }
                                    }
                                    let _ = g.update_node_content(
                                        existing_id,
                                        Some(&title_clean),
                                        Some(&summary_clean),
                                        Some(&merged_meta),
                                        Some(&merged_parents),
                                    );
                                    for pid in newly_added_parents {
                                        let _ = g.insert_edge(&GraphEdge::new(run_id, &pid, existing_id, rel));
                                    }
                                    existing_id.clone()
                                } else {
                                    if parent_ids.is_empty() {
                                        parent_ids.push(if milestone_id.is_empty() {
                                            root_milestone_id.clone()
                                        } else {
                                            milestone_id.clone()
                                        });
                                    }
                                    if let Some(ref lbl) = edge_label_opt {
                                        let mut emap = serde_json::Map::new();
                                        for pid in &parent_ids {
                                            emap.insert(pid.clone(), json!(lbl));
                                        }
                                        patch.insert("edge_labels".to_string(), Value::Object(emap));
                                    }
                                    let merged_meta = merge_canvas_meta_json(None, patch);
                                    let mut node = GraphNode::new(run_id, ntype, title_clean.clone(), summary_clean.clone())
                                        .with_id(existing_id.clone())
                                        .with_parent_nodes(parent_ids.clone());
                                    node.metadata_json = Some(merged_meta);
                                    if let Some(ref ep) = ev_path {
                                        node = node.with_evidence_path(ep.clone());
                                    }
                                    let _ = g.insert_node(&node);
                                    for pid in &parent_ids {
                                        let _ = g.insert_edge(&GraphEdge::new(run_id, pid, existing_id, rel));
                                    }
                                    existing_id.clone()
                                }
                            } else {
                                if parent_ids.is_empty() {
                                    parent_ids.push(if milestone_id.is_empty() {
                                        root_milestone_id.clone()
                                    } else {
                                        milestone_id.clone()
                                    });
                                }
                                if let Some(ref lbl) = edge_label_opt {
                                    let mut emap = serde_json::Map::new();
                                    for pid in &parent_ids {
                                        emap.insert(pid.clone(), json!(lbl));
                                    }
                                    patch.insert("edge_labels".to_string(), Value::Object(emap));
                                }
                                let merged_meta = merge_canvas_meta_json(None, patch);
                                let mut node = GraphNode::new(run_id, ntype, title_clean.clone(), summary_clean.clone())
                                    .with_parent_nodes(parent_ids.clone());
                                node.metadata_json = Some(merged_meta);
                                if let Some(ref ep) = ev_path {
                                    node = node.with_evidence_path(ep.clone());
                                }
                                let new_id = node.id.clone();
                                let _ = g.insert_node(&node);
                                for pid in &parent_ids {
                                    let _ = g.insert_edge(&GraphEdge::new(run_id, pid, &new_id, rel));
                                }
                                new_id
                            }
                        };

                        prev_milestone_id = Some(milestone_id.clone());
                        milestone_id = final_id.clone();
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "plan".to_string(),
                            title: format!("[画布/{kind_raw}] {}", truncate_preview(&title_clean, 56)),
                            detail: truncate_preview(&summary_clean, 140),
                            status: Some("done".to_string()),
                            output_preview: Some(summary_clean.clone()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: ev_path,
                            elapsed_ms: Some(1),
                        };
                        (format!("Canvas node `{final_id}` saved."), item)
                    }
                    "canvas_group_nodes" => {
                        let group_id_opt = args_val
                            .get("group_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string);
                        let title_clean = truncate_preview(
                            args_val.get("title").and_then(Value::as_str).unwrap_or("逻辑大节点"),
                            96,
                        );
                        let summary_clean = truncate_preview(
                            args_val.get("summary").and_then(Value::as_str).unwrap_or(""),
                            600,
                        );
                        let member_ids: Vec<String> = args_val
                            .get("member_ids")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut parent_ids: Vec<String> = args_val
                            .get("parent_ids")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let collapsed_default = args_val
                            .get("collapsed_default")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);

                        let (group_id, linked_count) = {
                            let g = store.lock().await;
                            let member_set: std::collections::HashSet<String> =
                                member_ids.iter().cloned().collect();
                            if parent_ids.is_empty() {
                                for mid in &member_ids {
                                    if let Ok(mnode) = g.get_node(mid) {
                                        for pid in &mnode.parent_node_ids {
                                            if !member_set.contains(pid) && !parent_ids.contains(pid) {
                                                parent_ids.push(pid.clone());
                                            }
                                        }
                                    }
                                }
                                if parent_ids.is_empty() {
                                    parent_ids.push(root_milestone_id.clone());
                                }
                            }

                            let mut group_patch = serde_json::Map::new();
                            group_patch.insert("kind".to_string(), json!("group"));
                            group_patch.insert("member_ids".to_string(), json!(member_ids));
                            group_patch.insert("collapsed_default".to_string(), json!(collapsed_default));

                            let gid = if let Some(ref existing_gid) = group_id_opt {
                                if let Ok(existing) = g.get_node(existing_gid) {
                                    let merged_meta = merge_canvas_meta_json(
                                        existing.metadata_json.as_deref(),
                                        group_patch,
                                    );
                                    let _ = g.update_node_content(
                                        existing_gid,
                                        Some(&title_clean),
                                        Some(&summary_clean),
                                        Some(&merged_meta),
                                        Some(&parent_ids),
                                    );
                                    existing_gid.clone()
                                } else {
                                    let merged_meta = merge_canvas_meta_json(None, group_patch);
                                    let mut node = GraphNode::new(
                                        run_id,
                                        NodeType::MicroTask,
                                        title_clean.clone(),
                                        summary_clean.clone(),
                                    )
                                    .with_id(existing_gid.clone())
                                    .with_parent_nodes(parent_ids.clone());
                                    node.metadata_json = Some(merged_meta);
                                    let _ = g.insert_node(&node);
                                    for pid in &parent_ids {
                                        let _ = g.insert_edge(&GraphEdge::new(
                                            run_id,
                                            pid,
                                            existing_gid,
                                            handler_core::EdgeRelation::Derives,
                                        ));
                                    }
                                    existing_gid.clone()
                                }
                            } else {
                                let merged_meta = merge_canvas_meta_json(None, group_patch);
                                let mut node = GraphNode::new(
                                    run_id,
                                    NodeType::MicroTask,
                                    title_clean.clone(),
                                    summary_clean.clone(),
                                )
                                .with_parent_nodes(parent_ids.clone());
                                node.metadata_json = Some(merged_meta);
                                let new_gid = node.id.clone();
                                let _ = g.insert_node(&node);
                                for pid in &parent_ids {
                                    let _ = g.insert_edge(&GraphEdge::new(
                                        run_id,
                                        pid,
                                        &new_gid,
                                        handler_core::EdgeRelation::Derives,
                                    ));
                                }
                                new_gid
                            };

                            let mut count = 0usize;
                            for mid in &member_ids {
                                if mid == &gid {
                                    continue;
                                }
                                if let Ok(mnode) = g.get_node(mid) {
                                    let mut mpatch = serde_json::Map::new();
                                    mpatch.insert("group_id".to_string(), json!(gid.clone()));
                                    let merged_member_meta = merge_canvas_meta_json(
                                        mnode.metadata_json.as_deref(),
                                        mpatch,
                                    );
                                    if g.update_node_content(
                                        mid,
                                        None,
                                        None,
                                        Some(&merged_member_meta),
                                        None,
                                    )
                                    .is_ok()
                                    {
                                        count += 1;
                                    }
                                }
                            }
                            (gid, count)
                        };

                        prev_milestone_id = Some(milestone_id.clone());
                        milestone_id = group_id.clone();
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "plan".to_string(),
                            title: format!("[画布/大节点] {}", truncate_preview(&title_clean, 56)),
                            detail: format!("已收敛 {linked_count} 个子节点 · {}", truncate_preview(&summary_clean, 100)),
                            status: Some("done".to_string()),
                            output_preview: Some(summary_clean.clone()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(1),
                        };
                        (
                            format!("Converged {linked_count} nodes into macro group node `{group_id}`."),
                            item,
                        )
                    }
                    "report_capability" => {
                        let kind_str = args_val.get("kind").and_then(Value::as_str).unwrap_or("endpoint");
                        let cap_kind = CapabilityKind::parse(kind_str).unwrap_or(CapabilityKind::Endpoint);
                        let label = args_val
                            .get("label")
                            .and_then(Value::as_str)
                            .unwrap_or("已解锁能力")
                            .trim();
                        let target_location = args_val
                            .get("target_location")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let detail = args_val
                            .get("detail")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let ev_path = args_val
                            .get("evidence_path")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        let resolved_ev = if ev_path.is_empty() {
                            None
                        } else {
                            Some(resolve_workspace_file_path(ws, ev_path, &cfg.shell.wsl_distro))
                        };
                        let sha_check = resolved_ev
                            .as_deref()
                            .and_then(|p| handler_core::sha256_file_hex(p).ok())
                            .filter(|(_, size)| *size > 0);

                        if ev_path.is_empty() || sha_check.is_none() {
                            let err_msg = if ev_path.is_empty() {
                                "Zero-Schrödinger 拒绝 (H-05): report_capability 必须提供真实可读的 evidence_path（双坐标依据）".to_string()
                            } else {
                                format!(
                                    "Zero-Schrödinger 拒绝 (H-05): 证据文件 `{ev_path}` 不存在、为空或不可读，已中止确认流程"
                                )
                            };
                            let item = StepStreamItem {
                                id: call.id.clone(),
                                kind: "verify".to_string(),
                                title: format!("能力上报未通过证据校验: {label}"),
                                detail: err_msg.clone(),
                                status: Some("failed".to_string()),
                                output_preview: Some(err_msg.clone()),
                                exit_code: None,
                                verdict_status: Some("rejected".to_string()),
                                evidence_path: None,
                                elapsed_ms: Some(1),
                            };
                            (err_msg, item)
                        } else {
                            let (live_sha256, _byte_len) = sha_check.unwrap();
                            let resolved_ev_path = resolved_ev.unwrap();
                            let resolved_ev_str = resolved_ev_path.display().to_string();
                            let ev_preview = fs::read_to_string(&resolved_ev_path).unwrap_or_default();
                            if ev_preview.trim().is_empty() {
                                let err_msg = format!(
                                    "Zero-Schrödinger 拒绝 (H-05): 读取证据文件 `{ev_path}` 失败或内容为空，已中止确认流程"
                                );
                                let item = StepStreamItem {
                                    id: call.id.clone(),
                                    kind: "verify".to_string(),
                                    title: format!("能力证据读取失败: {label}"),
                                    detail: err_msg.clone(),
                                    status: Some("failed".to_string()),
                                    output_preview: Some(err_msg.clone()),
                                    exit_code: None,
                                    verdict_status: Some("rejected".to_string()),
                                    evidence_path: None,
                                    elapsed_ms: Some(1),
                                };
                                (err_msg, item)
                            } else {
                                wp_step_index += 1;
                                // H-05: Initial state is strictly ArtifactReadable (NEVER shortcut verified_by_jev = true / 0.95!).
                                let mut rec = SessionCapabilityRecord::new(
                                    run_id,
                                    cap_kind,
                                    label,
                                    json!({
                                        "detail": detail,
                                        "target_location": target_location,
                                        "source": "agent_report",
                                        "model_generated_summary": true
                                    })
                                    .to_string(),
                                    &resolved_ev_str,
                                );
                                rec.source_step_id = Some(call.id.clone());
                                rec.evidence_sha256 = Some(live_sha256.clone());
                                rec.verified_by_jev = false;
                                rec.verification_state = handler_core::VerificationState::ArtifactReadable;

                                // Persist initial ArtifactReadable record (auto-downgrades to NeedsReverify if label existed with a different sha256!)
                                let persisted_cap = {
                                    let g = store.lock().await;
                                    g.upsert_session_capability(&rec).unwrap_or_else(|_| rec.clone())
                                };

                                // Run independent JEV adjudication (HardGate / `judge` route group with fork_turns = none).
                                let jev_bound = crate::agent_modes::run_jev_finding_validation_bound(
                                    state,
                                    ws,
                                    store,
                                    run_id,
                                    &milestone_id,
                                    &cfg,
                                    label,
                                    "report_capability",
                                    &ev_preview,
                                    &resolved_ev_str,
                                )
                                .await;

                                let (final_state, final_vid, final_vat) = if let Some((
                                    handler_core::Verdict::Confirmed { .. },
                                    ref binding,
                                )) = jev_bound
                                {
                                    let g = store.lock().await;
                                    let st = g
                                        .bind_capability_jev_verdict(&persisted_cap.id, binding)
                                        .unwrap_or(handler_core::VerificationState::ArtifactReadable);
                                    if st.is_jev_verified() {
                                        (
                                            st,
                                            Some(binding.jev_verdict_id.clone()),
                                            Some(binding.verified_at.clone()),
                                        )
                                    } else {
                                        (st, None, None)
                                    }
                                } else {
                                    (persisted_cap.verification_state, None, None)
                                };

                                let mut cap_node = GraphNode::new(
                                    run_id,
                                    NodeType::Capability,
                                    format!("{} {}", match cap_kind {
                                        CapabilityKind::Credential => "🔑",
                                        CapabilityKind::FileRead => "📂",
                                        CapabilityKind::FileWrite => "✏️",
                                        CapabilityKind::Endpoint => "🌐",
                                        CapabilityKind::Secret => "🧩",
                                        CapabilityKind::Rce => "💻",
                                    }, truncate_preview(label, 52)),
                                    if detail.is_empty() { format!("Evidence: {ev_path}") } else { truncate_preview(detail, 240) },
                                )
                                .with_evidence_path(&resolved_ev_str)
                                .with_capability_id(persisted_cap.id.clone())
                                .with_parent_nodes(vec![milestone_id.clone()]);
                                cap_node.evidence_sha256 = Some(live_sha256);
                                cap_node.jev_verdict_id = final_vid;
                                cap_node.verified_at = final_vat;
                                cap_node.verification_state = Some(final_state);
                                // H-05: No uncalibrated fixed 0.95 confidence! Only set Confirmed when JevVerified.
                                cap_node.confidence = None;
                                cap_node.verdict_status = if final_state.is_jev_verified() {
                                    Some(handler_core::VerdictStatus::Confirmed)
                                } else {
                                    Some(handler_core::VerdictStatus::NeedsVerify)
                                };
                                let cid = cap_node.id.clone();
                                {
                                    let g = store.lock().await;
                                    if g.insert_node(&cap_node).is_ok() {
                                        let _ = g.insert_edge(&GraphEdge::new(
                                            run_id,
                                            &milestone_id,
                                            &cid,
                                            handler_core::EdgeRelation::Unlocks,
                                        ));
                                        prev_milestone_id = Some(milestone_id.clone());
                                        milestone_id = cid.clone();
                                    }
                                    let _ = g.upsert_execution_step(&ExecutionStepRecord {
                                        id: call.id.clone(),
                                        run_id: run_id.to_string(),
                                        global_seq: wp_step_index as i64,
                                        phase: current_wp_stage.clone(),
                                        step_kind: StepKind::Verify,
                                        title: format!(
                                            "能力上报 ({}): {}",
                                            final_state.as_str(),
                                            truncate_preview(label, 52)
                                        ),
                                        detail: truncate_preview(detail, 180),
                                        status: "done".to_string(),
                                        evidence_path: Some(resolved_ev_str.clone()),
                                        node_id: Some(cid.clone()),
                                        elapsed_ms: Some(1),
                                        exit_code: Some(0),
                                        termination_reason: None,
                                        created_at: chrono::Utc::now().to_rfc3339(),
                                    });
                                }
                                let tag = format!("[{}:{}] {label}", cap_kind.as_str(), final_state.as_str());
                                if !core_state.capabilities.contains(&tag) {
                                    core_state.capabilities.push(tag);
                                }
                                let item = StepStreamItem {
                                    id: call.id.clone(),
                                    kind: "verify".to_string(),
                                    title: format!(
                                        "能力上报 ({}): {}",
                                        final_state.as_str(),
                                        truncate_preview(label, 48)
                                    ),
                                    detail: format!("state={} · evidence: {ev_path}", final_state.as_str()),
                                    status: Some("done".to_string()),
                                    output_preview: Some(format!(
                                        "Capability `{}` recorded [state={}] ({ev_path})",
                                        persisted_cap.id,
                                        final_state.as_str()
                                    )),
                                    exit_code: Some(0),
                                    verdict_status: Some(if final_state.is_jev_verified() {
                                        "confirmed".to_string()
                                    } else {
                                        "needs_verify".to_string()
                                    }),
                                    evidence_path: Some(resolved_ev_str),
                                    elapsed_ms: Some(1),
                                };
                                (
                                    format!(
                                        "Capability `{}` recorded in TDG graph with verification_state=`{}`.",
                                        persisted_cap.id,
                                        final_state.as_str()
                                    ),
                                    item,
                                )
                            }
                        }
                    }
                    "report_finding" => {
                        let f_title = args_val.get("title").and_then(Value::as_str).unwrap_or("已确认发现").trim();
                        let f_summary = args_val.get("summary").and_then(Value::as_str).unwrap_or("").trim();
                        let f_sev = args_val.get("severity").and_then(Value::as_str).unwrap_or("high").trim();
                        let f_ev = args_val.get("evidence_path").and_then(Value::as_str).unwrap_or("").trim();
                        let req_caps: Vec<String> = args_val
                            .get("requires_capability_ids")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                            .unwrap_or_default();
                        let resolved_f_ev = if f_ev.is_empty() {
                            None
                        } else {
                            Some(resolve_workspace_file_path(ws, f_ev, &cfg.shell.wsl_distro))
                        };
                        let f_sha_check = resolved_f_ev
                            .as_deref()
                            .and_then(|p| handler_core::sha256_file_hex(p).ok())
                            .filter(|(_, size)| *size > 0);
                        let f_ev_content = resolved_f_ev
                            .as_deref()
                            .and_then(|p| fs::read_to_string(p).ok())
                            .filter(|s| !s.trim().is_empty());

                        if f_ev.is_empty() || f_sha_check.is_none() || f_ev_content.is_none() {
                            let err_msg = if f_ev.is_empty() {
                                "Zero-Schrödinger 拒绝 (H-05): report_finding 必须提供真实可读的 evidence_path".to_string()
                            } else {
                                format!(
                                    "Zero-Schrödinger 拒绝 (H-05): 证据文件 `{f_ev}` 不存在、为空或读取失败，禁止回退使用模型摘要进行裁决"
                                )
                            };
                            let item = StepStreamItem {
                                id: call.id.clone(),
                                kind: "verdict".to_string(),
                                title: format!("战果上报未通过证据校验: {f_title}"),
                                detail: err_msg.clone(),
                                status: Some("failed".to_string()),
                                output_preview: Some(err_msg.clone()),
                                exit_code: None,
                                verdict_status: Some("rejected".to_string()),
                                evidence_path: None,
                                elapsed_ms: Some(1),
                            };
                            (err_msg, item)
                        } else {
                            let (live_sha256, _) = f_sha_check.unwrap();
                            let ev_preview = f_ev_content.unwrap();
                            let resolved_f_ev_str = resolved_f_ev.unwrap().display().to_string();
                            wp_step_index += 1;
                            let jev_bound = crate::agent_modes::run_jev_finding_validation_bound(
                                state,
                                ws,
                                store,
                                run_id,
                                &milestone_id,
                                &cfg,
                                f_title,
                                "report_finding",
                                &ev_preview,
                                &resolved_f_ev_str,
                            )
                            .await;
                            let (v_status, final_ver_state, final_vid, final_vat) = match &jev_bound {
                                Some((v, binding)) => {
                                    let (vs, _) = handler_core::evaluate_verification_state(
                                        &resolved_f_ev_str,
                                        if v.is_confirmed() { Some(binding) } else { None },
                                    );
                                    if vs.is_jev_verified() {
                                        (
                                            handler_core::VerdictStatus::Confirmed,
                                            vs,
                                            Some(binding.jev_verdict_id.clone()),
                                            Some(binding.verified_at.clone()),
                                        )
                                    } else {
                                        (v.status(), vs, None, None)
                                    }
                                }
                                None => (
                                    handler_core::VerdictStatus::NeedsVerify,
                                    handler_core::VerificationState::ArtifactReadable,
                                    None,
                                    None,
                                ),
                            };
                            let mut f_node = GraphNode::new(
                                run_id,
                                NodeType::Finding,
                                format!("[{}] {}", f_sev.to_uppercase(), truncate_preview(f_title, 54)),
                                truncate_preview(f_summary, 280),
                            )
                            .with_evidence_path(&resolved_f_ev_str)
                            .with_parent_nodes(if req_caps.is_empty() { vec![milestone_id.clone()] } else { req_caps.clone() });
                            f_node.verdict_status = Some(v_status);
                            f_node.confidence = None; // H-05: use verification_state badges instead of uncalibrated fixed scores
                            f_node.evidence_sha256 = Some(live_sha256);
                            f_node.jev_verdict_id = final_vid;
                            f_node.verified_at = final_vat;
                            f_node.verification_state = Some(final_ver_state);
                            let fid = f_node.id.clone();
                            {
                                let g = store.lock().await;
                                let existing_nodes = g.list_nodes(run_id).unwrap_or_default();
                                let norm_f = truncate_preview(f_title, 28).to_ascii_lowercase();
                                let duplicate_finding = existing_nodes.iter().find(|n| {
                                    n.node_type == NodeType::Finding
                                        && (n.title.to_ascii_lowercase().contains(&norm_f)
                                            || n.evidence_path.as_deref() == Some(resolved_f_ev_str.as_str()))
                                });
                                let effective_fid = if let Some(dup) = duplicate_finding {
                                    dup.id.clone()
                                } else {
                                    if g.insert_node(&f_node).is_ok() {
                                        let _ = g.insert_edge(&GraphEdge::new(
                                            run_id,
                                            &milestone_id,
                                            &fid,
                                            handler_core::EdgeRelation::Verifies,
                                        ));
                                        for cap_parent in &req_caps {
                                            let _ = g.insert_edge(&GraphEdge::new(
                                                run_id,
                                                cap_parent,
                                                &fid,
                                                handler_core::EdgeRelation::Requires,
                                            ));
                                        }
                                        prev_milestone_id = Some(milestone_id.clone());
                                        milestone_id = fid.clone();
                                    }
                                    fid.clone()
                                };
                                let _ = g.upsert_execution_step(&ExecutionStepRecord {
                                    id: call.id.clone(),
                                    run_id: run_id.to_string(),
                                    global_seq: wp_step_index as i64,
                                    phase: "jev_validation".to_string(),
                                    step_kind: StepKind::Verdict,
                                    title: format!(
                                        "战果裁决 ({}): {}",
                                        final_ver_state.as_str(),
                                        truncate_preview(f_title, 48)
                                    ),
                                    detail: truncate_preview(f_summary, 180),
                                    status: "done".to_string(),
                                    evidence_path: Some(resolved_f_ev_str.clone()),
                                    node_id: Some(effective_fid),
                                    elapsed_ms: Some(1),
                                    exit_code: Some(0),
                                    termination_reason: None,
                                    created_at: chrono::Utc::now().to_rfc3339(),
                                });
                            }
                            if final_ver_state.is_jev_verified() {
                                core_state.confirmed_anchors.push(StateAnchor {
                                    node_id: fid.clone(),
                                    title: f_title.to_string(),
                                    summary: truncate_preview(f_summary, 120),
                                    evidence_path: Some(resolved_f_ev_str.clone()),
                                });
                            }
                            let item = StepStreamItem {
                                id: call.id.clone(),
                                kind: "verdict".to_string(),
                                title: format!(
                                    "战果裁决 ({}): {}",
                                    final_ver_state.as_str(),
                                    truncate_preview(f_title, 48)
                                ),
                                detail: format!(
                                    "severity={f_sev} · state={} · evidence={f_ev}",
                                    final_ver_state.as_str()
                                ),
                                status: Some("done".to_string()),
                                output_preview: Some(f_summary.to_string()),
                                exit_code: Some(0),
                                verdict_status: Some(v_status.as_str().to_string()),
                                evidence_path: Some(f_ev.to_string()),
                                elapsed_ms: Some(1),
                            };
                            (format!("Finding `{fid}` evaluated by JEV -> {}", v_status.as_str()), item)
                        }
                    }
                    "update_core_state" => {
                        if let Some(p) = args_val.get("phase").and_then(Value::as_str) {
                            if !p.trim().is_empty() {
                                core_state.phase = p.trim().to_string();
                            }
                        }
                        if let Some(c) = args_val.get("capability").and_then(Value::as_str) {
                            if !c.trim().is_empty() && !core_state.capabilities.contains(&c.to_string()) {
                                core_state.capabilities.push(c.trim().to_string());
                            }
                        }
                        if let Some(h) = args_val.get("hypothesis").and_then(Value::as_str) {
                            if !h.trim().is_empty() && !core_state.active_hypotheses.contains(&h.to_string()) {
                                core_state.active_hypotheses.push(h.trim().to_string());
                            }
                        }
                        if let Some(d) = args_val.get("dead_end").and_then(Value::as_str) {
                            if !d.trim().is_empty() && !core_state.dead_ends.contains(&d.to_string()) {
                                core_state.dead_ends.push(d.trim().to_string());
                            }
                        }
                        core_state.updated_at = chrono::Utc::now().to_rfc3339();
                        let _ = store.lock().await.upsert_core_state_block(&core_state);
                        let item = StepStreamItem {
                            id: call.id.clone(),
                            kind: "memory".to_string(),
                            title: format!("更新核心状态 ({})", core_state.phase),
                            detail: format!("能力 {} · 死胡同 {}", core_state.capabilities.len(), core_state.dead_ends.len()),
                            status: Some("done".to_string()),
                            output_preview: Some(core_state.render_prompt_markdown()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(1),
                        };
                        ("L2 CoreStateBlock updated.".to_string(), item)
                    }
                    _ => {
                        execute_agent_tool(
                            state,
                            ws,
                            run_id,
                            &cfg,
                            &host_env,
                            call,
                            on_swarm_event,
                        )
                        .await
                    }
                };
                    (args_val, tool_output, step_item)
                };

                // Always preserve the placeholder `call.id` so RightDrawer updates the running row in-place!
                step_item.id = call.id.clone();
                items_state[idx] = step_item.clone();
                collected_steps.push(step_item.clone());

                // Concise tree graph: sink raw execution step into active milestone node's execution_trace
                let trace_entry = json!({
                    "id": step_item.id,
                    "kind": step_item.kind,
                    "title": step_item.title,
                    "command": args_val.get("command").and_then(Value::as_str),
                    "detail": step_item.detail,
                    "status": step_item.status,
                    "exit_code": step_item.exit_code,
                    "output_preview": step_item.output_preview,
                    "evidence_path": step_item.evidence_path,
                    "elapsed_ms": step_item.elapsed_ms,
                    "total_bytes": tool_output.len(),
                });
                {
                    let g = store.lock().await;
                    let _ = g.append_node_execution_trace(&milestone_id, trace_entry);
                    let tool_sm = SessionMessageRecord::new(
                        run_id,
                        "tool",
                        truncate_preview(&tool_output, 720),
                    );
                    let _ = g.append_session_message(&tool_sm);
                    core_state.updated_at = chrono::Utc::now().to_rfc3339();
                    let _ = g.upsert_core_state_block(&core_state);
                }

                // Track repetitive single-request HTTP probes for runtime efficiency guard
                if call.name == "mcp__kali_mcp__kali_http_request" {
                    http_probe_streak += 1;
                } else if matches!(
                    call.name.as_str(),
                    "delegate_to_worker"
                    | "dispatch_swarm_legion"
                    | "spawn_agent"
                    | "followup_task"
                    | "spawn_agent_lane"
                    | "run_shell"
                    | "Write"
                    | "write_file"
                ) {
                    http_probe_streak = 0;
                }

                // Filter out pure internal housekeeping operations from Execution Plan & Attack Graph
                let is_housekeeping_call = match call.name.as_str() {
                    "read_file" | "Read" => {
                        let p = args_val
                            .get("file_path")
                            .or_else(|| args_val.get("path"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        p.ends_with("workspace.toml") || p.contains("worker_") && p.ends_with(".log")
                    }
                    "list_dir" => {
                        let p = args_val
                            .get("path")
                            .and_then(Value::as_str)
                            .unwrap_or(".")
                            .trim();
                        matches!(p, "." | "artifacts" | "scratch" | "reports" | "")
                    }
                    "check_background_task" | "poll_agent_lanes" | "wait_agent" | "list_agents" => true,
                    _ => false,
                };

                // Persist typed execution step into `execution_steps` (filtering unstructured narration & housekeeping noise)
                if !is_housekeeping_call
                    && !matches!(
                        call.name.as_str(),
                        "record_wp_step" | "report_capability" | "report_finding" | "update_core_state"
                    )
                {
                    wp_step_index += 1;
                    let skind = if call.name == "delegate_to_worker"
                        || call.name == "dispatch_swarm_legion"
                    {
                        StepKind::Action
                    } else if call.name == "spawn_observer" {
                        StepKind::Verify
                    } else if matches!(call.name.as_str(), "read_file" | "Read" | "list_dir" | "Glob" | "Grep")
                        || call.name.starts_with("mcp__kali_mcp__kali_web_fingerprint")
                        || call.name.starts_with("mcp__kali_mcp__kali_web_dir")
                        || call.name.starts_with("mcp__kali_mcp__kali_nmap")
                    {
                        StepKind::Recon
                    } else if current_wp_stage.contains("exploit")
                        || matches!(call.name.as_str(), "write_file" | "Write")
                        || call.name.contains("sqlmap")
                    {
                        StepKind::Exploit
                    } else {
                        StepKind::Action
                    };
                    let step_status = step_item.status.as_deref().unwrap_or("done").to_string();
                    let g = store.lock().await;
                    let _ = g.upsert_execution_step(&ExecutionStepRecord {
                        id: call.id.clone(),
                        run_id: run_id.to_string(),
                        global_seq: wp_step_index as i64,
                        phase: current_wp_stage.clone(),
                        step_kind: skind,
                        title: truncate_preview(&step_item.title, 72),
                        detail: truncate_preview(&step_item.detail, 200),
                        status: step_status,
                        evidence_path: step_item.evidence_path.clone(),
                        node_id: Some(milestone_id.clone()),
                        elapsed_ms: step_item.elapsed_ms,
                        exit_code: step_item.exit_code,
                        termination_reason: None,
                        created_at: chrono::Utc::now().to_rfc3339(),
                    });
                }

                // Track-A ALWAYS-ON Dual-Channel Auto-Extraction (runs in ALL modes including Turbo!)
                if !is_non_evidence_meta_tool(&call.name) {
                    let tool_label = args_val
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or(&call.name);
                    let _ = auto_extract_capabilities_and_findings(
                        state,
                        ws,
                        store,
                        run_id,
                        &milestone_id,
                        Some(&call.id),
                        &cfg,
                        tool_label,
                        &tool_output,
                        step_item.evidence_path.as_deref(),
                        &mut core_state,
                    )
                    .await;
                }

                // Multi-hop Causal TDG Milestone Progression (high-signal milestones ONLY — zero housekeeping or repetitive HTTP noise!)
                if !is_housekeeping_call
                    && !matches!(
                        call.name.as_str(),
                        "record_wp_step"
                            | "report_capability"
                            | "report_finding"
                            | "update_core_state"
                            | "read_file"
                            | "Read"
                            | "list_dir"
                            | "Glob"
                            | "Grep"
                    )
                {
                    steps_in_milestone += 1;
                    let cmd_lower = args_val
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let write_path = args_val
                        .get("file_path")
                        .or_else(|| args_val.get("path"))
                        .and_then(Value::as_str);
                    let inferred_stage = if cmd_lower.contains("sqlmap")
                        || cmd_lower.contains("exp")
                        || cmd_lower.contains("payload")
                        || cmd_lower.contains("exploit")
                        || cmd_lower.contains("union")
                        || cmd_lower.contains("load_file")
                        || cmd_lower.contains("dump")
                        || cmd_lower.contains("bypass")
                    {
                        "exploitation_chain"
                    } else if matches!(call.name.as_str(), "write_file" | "Write")
                        && write_path.is_some_and(|p| p.ends_with(".py") || p.ends_with(".sh"))
                    {
                        "exploitation_chain"
                    } else if call.name == "mcp__kali_mcp__kali_web_fingerprint"
                        || call.name == "mcp__kali_mcp__kali_web_dir"
                        || call.name == "mcp__kali_mcp__kali_nmap"
                    {
                        "surface_discovery"
                    } else {
                        current_wp_stage.as_str()
                    };

                    let script_written = if matches!(call.name.as_str(), "write_file" | "Write") {
                        write_path
                            .filter(|p| {
                                p.ends_with(".py") || p.ends_with(".sh") || p.ends_with(".rb")
                            })
                            .map(ToString::to_string)
                    } else {
                        None
                    };

                    // Only emit a new TDG core node on concrete script creation or FIRST entry into a new attack stage
                    let split_meta: Option<(NodeType, String, String)> = if let Some(script_path) = script_written {
                        Some((
                            NodeType::MicroTask,
                            format!("[脚本利用] 编写 {script_path}"),
                            format!("自动化探测/利用脚本 `{script_path}`"),
                        ))
                    } else if inferred_stage != current_wp_stage && !seen_graph_stages.contains(inferred_stage) {
                        let inferred_owned = inferred_stage.to_string();
                        seen_graph_stages.insert(inferred_owned.clone());
                        current_wp_stage = inferred_owned.clone();
                        let ntype = if inferred_owned == "surface_discovery" {
                            NodeType::Surface
                        } else {
                            NodeType::MicroTask
                        };
                        Some((
                            ntype,
                            format!("[{}] {}", phase_display(&inferred_owned), truncate_preview(&step_item.title, 44)),
                            extract_concise_evidence_summary(&tool_output, 160),
                        ))
                    } else {
                        if inferred_stage != current_wp_stage {
                            current_wp_stage = inferred_stage.to_string();
                        }
                        None
                    };

                    if let Some((ntype, wp_title, wp_summary)) = split_meta {
                        wp_step_index += 1;
                        steps_in_milestone = 0;
                        // Multi-hop causal chaining: link from current active milestone_id (preserving causal depth 4-8!)
                        let parent_id = milestone_id.clone();
                        let mut wp_node = GraphNode::new(
                            run_id,
                            ntype,
                            format!("#{wp_step_index} {wp_title}"),
                            wp_summary,
                        )
                        .with_parent_nodes(vec![parent_id.clone()]);
                        if let Some(evp) = step_item.evidence_path.as_deref() {
                            wp_node = wp_node.with_evidence_path(evp);
                        }
                        let next_id = wp_node.id.clone();
                        let edge_rel = if ntype == NodeType::Surface {
                            handler_core::EdgeRelation::BranchesTo
                        } else {
                            handler_core::EdgeRelation::Derives
                        };
                        let g = store.lock().await;
                        if g.insert_node(&wp_node).is_ok() {
                            let _ = g.insert_edge(&GraphEdge::new(
                                run_id,
                                &parent_id,
                                &next_id,
                                edge_rel,
                            ));
                            prev_milestone_id = Some(milestone_id.clone());
                            milestone_id = next_id;
                        }
                    }
                }

                // JEV Trigger ①: Flag / confirmed finding check in real tool output (deduplicated per normalized flag)
                if !is_non_evidence_meta_tool(&call.name) {
                    if let Some(flag_hit) = detect_flag_candidate(&tool_output) {
                        let flag_norm = flag_hit.trim().to_ascii_lowercase();
                        if !flag_norm.is_empty() && !captured_flags.contains(&flag_norm) {
                            let evp_owned = ensure_evidence_file(
                                ws,
                                run_id,
                                step_item.evidence_path.as_deref(),
                                "flag_capture",
                                &tool_output,
                            );
                            if let Some(v) = run_jev_finding_validation(
                                state,
                                ws,
                                store,
                                run_id,
                                &milestone_id,
                                &cfg,
                                &format!("Tool output matched flag {flag_hit}"),
                                args_val.get("command").and_then(Value::as_str).unwrap_or(&call.name),
                                &tool_output,
                                &evp_owned,
                            )
                            .await
                            {
                                if matches!(v, Verdict::Confirmed { .. }) {
                                    captured_flags.insert(flag_norm);
                                    wp_step_index += 1;
                                    steps_in_milestone = 0;
                                    core_state.phase = "jev_validation".to_string();
                                    let mut flag_node = GraphNode::new(
                                        run_id,
                                        NodeType::Capability,
                                        format!("#{wp_step_index} [Flag 捕获] {flag_hit}"),
                                        format!("已通过 HardGate/JEV 验证：{}", truncate_preview(&step_item.title, 120)),
                                    )
                                    .with_evidence_path(&evp_owned);
                                    flag_node.verdict_status = Some(handler_core::VerdictStatus::Confirmed);
                                    let fid = flag_node.id.clone();
                                    {
                                        let g = store.lock().await;
                                        if g.insert_node(&flag_node).is_ok() {
                                            let _ = g.insert_edge(&GraphEdge::new(
                                                run_id,
                                                &milestone_id,
                                                &fid,
                                                handler_core::EdgeRelation::Produces,
                                            ));
                                            prev_milestone_id = Some(milestone_id.clone());
                                            milestone_id = fid;
                                        }
                                        let _ = g.upsert_core_state_block(&core_state);
                                    }
                                    core_state.confirmed_anchors.push(StateAnchor {
                                        node_id: milestone_id.clone(),
                                        title: format!("Flag: {flag_hit}"),
                                        summary: truncate_preview(&step_item.title, 100),
                                        evidence_path: Some(evp_owned),
                                    });
                                    let _ = store.lock().await.upsert_core_state_block(&core_state);
                                }
                            }
                        }
                    }
                }

                // Anti-stall signature tracking (3 consecutive identical errors / zero-new-info)
                let is_fail = step_item.status.as_deref() == Some("error")
                    || step_item.exit_code.is_some_and(|c| c != 0)
                    || tool_output.trim().is_empty();
                let sig = format!(
                    "{}:{}:{}",
                    call.name,
                    step_item.exit_code.unwrap_or(-1),
                    truncate_preview(&tool_output, 80)
                );
                if is_fail && sig == last_probe_sig {
                    stall_count += 1;
                } else {
                    stall_count = if is_fail { 1 } else { 0 };
                    last_probe_sig = sig;
                }

                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call.id,
                    "content": tool_output,
                }));

                completed_in_group = idx + 1;
                on_stream_event(TaskStreamEvent::step_group_updated(
                    run_id,
                    grp_id.clone(),
                    cat_label,
                    items_state.clone(),
                ));
                if cancel.is_cancelled() {
                    break;
                }
            }

            if completed_in_group < items_state.len() && cancel.is_cancelled() {
                items_state.truncate(completed_in_group);
            }
            if !items_state.is_empty() {
                timeline_entries.push(json!({
                    "kind": "step_group",
                    "group_id": grp_id,
                    "category": cat,
                    "label": cat_label,
                    "items": items_state,
                }));
            }
            if cancel.is_cancelled() {
                break;
            }
        }

        // Anti-HTTP-Spam & Periodic Multi-Agent Orchestration Efficiency Guard
        if delegation_count > prev_delegation_count {
            solo_commander_turns = 0;
        } else if matches!(exec_mode, ExecutionMode::MasterWorker | ExecutionMode::Swarm) {
            solo_commander_turns += 1;
        }

        let http_limit = match exec_mode {
            ExecutionMode::MasterWorker | ExecutionMode::Swarm if delegation_count == 0 => 3,
            _ => 5,
        };
        let should_nudge_http = http_probe_streak >= http_limit && http_spam_nudges < 3;
        let should_nudge_solo = matches!(exec_mode, ExecutionMode::MasterWorker | ExecutionMode::Swarm)
            && solo_commander_turns >= 4
            && solo_delegation_nudges < 6;

        // Speculative Fan-Out Auto-Trigger: when recon / SURFACE unlocks >= 2 independent high-value endpoints
        // in MasterWorker or Cluster mode and Coordinator hasn't fanned out this turn, prompt 3-4 parallel branches.
        let discovered_surfaces: Vec<String> = if matches!(exec_mode, ExecutionMode::MasterWorker | ExecutionMode::Swarm)
            && delegation_count == prev_delegation_count
            && !should_nudge_http
            && !should_nudge_solo
            && solo_delegation_nudges < 6
        {
            extract_multi_surface_candidates_from_recent_messages(&messages)
        } else {
            Vec::new()
        };
        let should_nudge_fanout = discovered_surfaces.len() >= 2;

        if (should_nudge_http || should_nudge_solo || should_nudge_fanout) && !cancel.is_cancelled() {
            let cli_ids: Vec<String> = list_available_external_cli_agents(state)
                .into_iter()
                .map(|(id, _, _)| id)
                .collect();
            let cli_hint = if cli_ids.is_empty() {
                String::new()
            } else {
                format!("（可用外部 CLI：`{}`）", cli_ids.join("`, `"))
            };
            let efficiency_nudge = if should_nudge_fanout {
                solo_delegation_nudges += 1;
                solo_commander_turns = 0;
                let preview_list = discovered_surfaces
                    .iter()
                    .take(4)
                    .map(|s| format!("`{s}`"))
                    .collect::<Vec<_>>()
                    .join("、");
                match exec_mode {
                    ExecutionMode::MasterWorker => format!(
                        "Speculative Fan-Out 自动并发触发：刚刚解锁了 {} 个独立高价值攻击面（{preview_list}）。请立即在同一轮并发调用 2–4 个 `delegate_to_worker`（内置专家子智能体 + legion Soldier 槽位）分别推进这些独立接口，Handler 将自动去重并在首胜确认后触发早停！",
                        discovered_surfaces.len()
                    ),
                    ExecutionMode::Swarm => format!(
                        "Speculative Fan-Out 自动并发触发：刚刚解锁了 {} 个独立高价值攻击面（{preview_list}）。请立即调用 `dispatch_swarm_legion` 拉起 3–4 个互不重叠的并发分支（组合内置专家与外部 CLI{cli_hint}），Handler 将自动执行全局去重与首胜早停！",
                        discovered_surfaces.len()
                    ),
                    _ => String::new(),
                }
            } else if should_nudge_http {
                http_spam_nudges += 1;
                http_probe_streak = 0;
                solo_commander_turns = 0;
                match exec_mode {
                    ExecutionMode::MasterWorker =>
                        "效率守卫触发：你已连续发起多次单条 HTTP 探测。当前处于【主从模式】，请停止逐条手工发包，改用 `delegate_to_worker` 将批量探测或分析并行委派给内置专家子智能体（或编写单次批量脚本）！".to_string(),
                    ExecutionMode::Swarm => format!(
                        "效率守卫触发：你已连续发起多次单条 HTTP 探测。当前处于【集群模式】，请立即调用 `dispatch_swarm_legion` 并行拉起 2-16 个专家/外部 CLI 分支{cli_hint}，让多智能体并发推进！"
                    ),
                    _ => "效率守卫触发：你已连续发起多次单条 HTTP 探测。请停止逐条发包，立即在 `scratch/` 编写简短 Python 批量探测脚本并用 `run_shell` 一次性测完所有候选！".to_string(),
                }
            } else {
                solo_delegation_nudges += 1;
                solo_commander_turns = 0;
                match exec_mode {
                    ExecutionMode::MasterWorker => format!(
                        "多 Agent 协同守卫触发：你已连续 {solo_delegation_nudges} 个阶段单线程自己执行命令/脚本。当前处于【主从模式】，请将独立假设与核验任务拆分，通过 `delegate_to_worker` / `spawn_agent` / `followup_task` 委派给内置专家子智能体（`legion` Soldier 槽位）并发推进！"
                    ),
                    ExecutionMode::Swarm => format!(
                        "多 Agent 协同守卫触发：你已连续多个轮次单线程推进（未拉起新集群波次）。当前处于【集群模式】，请立即调用 `dispatch_swarm_legion` 或 `spawn_agent` 拉起新一波互不重叠的并行分支（组合内置专家与外部 CLI{cli_hint}），不要把所有试错都堆在主线程！"
                    ),
                    _ => String::new(),
                }
            };
            if !efficiency_nudge.is_empty() {
                on_stream_event(TaskStreamEvent::narration(run_id, efficiency_nudge.clone()));
                messages.push(json!({
                    "role": "user",
                    "content": efficiency_nudge,
                }));
            }
        }

        // Anti-Stall Pivot + JEV Trigger ② (3 consecutive stalls -> record dead end, Lesson node, pivot)
        if stall_count >= 3 {
            stall_count = 0;
            let dead_note = format!("连续 3 次探针受阻: {}", truncate_preview(&last_probe_sig, 90));
            if !core_state.dead_ends.contains(&dead_note) {
                core_state.dead_ends.push(dead_note.clone());
            }
            let lesson = GraphNode::new(
                run_id,
                NodeType::Lesson,
                "Anti-Stall Pivot (死胡同记录)",
                &dead_note,
            );
            let next_hyp = GraphNode::new(
                run_id,
                NodeType::Hypothesis,
                format!("Pivot Surface (Iter {})", iter + 1),
                "Switched away from confirmed dead end after JEV assumption review.",
            );
            {
                let g = store.lock().await;
                let _ = g.insert_node(&lesson);
                let _ = g.insert_edge(&GraphEdge::new(
                    run_id,
                    &milestone_id,
                    &lesson.id,
                    handler_core::EdgeRelation::BranchesTo,
                ));
                let _ = g.insert_node(&next_hyp);
                let _ = g.insert_edge(&GraphEdge::new(
                    run_id,
                    &milestone_id,
                    &next_hyp.id,
                    handler_core::EdgeRelation::BranchesTo,
                ));
                milestone_id = next_hyp.id.clone();
                let _ = g.upsert_core_state_block(&core_state);
            }
            let _ = build_desktop_judge_router(state, &cfg);
            messages.push(json!({
                "role": "user",
                "content": format!(
                    "连续 3 次探测未获得新进展（已记入 L2 死胡同并创建 Lesson 节点）。请停止重复尝试该路径，立即基于 JEV 前提复核切换至下一个未探索的攻击面。"
                ),
            }));
        }

        // Periodic auto-compaction guard + LIVE real-time context usage emission every iteration
        let active_usage = {
            let g = store.lock().await;
            g.estimate_run_context_usage(run_id, ctx_budget).ok()
        };
        if let Some(mut u) = active_usage {
            // Merge live in-memory prompt/message/thinking token estimate so ring updates in real time!
            let live_msg_chars: usize = messages.iter().map(|m| m.to_string().len()).sum::<usize>()
                + combined_thinking.len();
            let live_tokens = (live_msg_chars / 3).max(u.used_tokens);
            let live_mcp_tokens: usize = collected_steps
                .iter()
                .filter(|s| s.kind.starts_with("mcp:") || s.kind.starts_with("docker:"))
                .map(|s| {
                    (s.output_preview.as_deref().map(str::len).unwrap_or(0) + s.title.len()) / 3
                })
                .sum();
            u.used_tokens = live_tokens;
            u.mcp_tokens = u.mcp_tokens.max(live_mcp_tokens);
            u.main_model_tokens = live_tokens.saturating_sub(u.mcp_tokens + u.jev_tokens);
            u.cumulative_tokens = u.cumulative_tokens.max(live_tokens);
            u.usage_ratio = (live_tokens as f32 / u.max_ctx.max(1) as f32).min(1.0);
            state.emit_app_event("handler://context-updated", &u);

            if u.usage_ratio >= 0.85 {
                let g = store.lock().await;
                if g.compact_run_context(run_id, ctx_budget, 2).is_ok() {
                    if let Ok(after_u) = g.estimate_run_context_usage(run_id, ctx_budget) {
                        state.emit_app_event("handler://context-updated", &after_u);
                    }
                }
            }
        }
        if use_tools && !budget_warned && max_iters >= 4 && iter + 2 == max_iters {
            budget_warned = true;
            messages.push(json!({
                "role": "user",
                "content": "[步数预算提醒] 仅剩最后 2 轮工具调用额度。请优先完成核心验真、用画布节点沉淀关键调用链/原语链，不要开启新的长耗时支线。",
            }));
        }
    }

    // Ensure any lingering background async Swarm lanes are gracefully cancelled on run exit.
    lane_manager.cancel_all();

    let elapsed_ms = task_started.elapsed().as_millis() as u64;
    let was_cancelled = cancel.is_cancelled();
    if final_content.trim().is_empty() {
        if !collected_steps.is_empty() {
            let mut summary_lines = vec![if was_cancelled {
                format!(
                    "### ⏹ 任务已由用户手动中断（已完整保留此前 {} 项执行记录）",
                    collected_steps.len()
                )
            } else {
                format!(
                    "### 本轮执行进展汇总（已完成 {} 项操作）",
                    collected_steps.len()
                )
            }];
            for st in collected_steps.iter().rev().take(6).rev() {
                let preview = st
                    .output_preview
                    .as_deref()
                    .map(|p| truncate_preview(p, 180).replace('\n', " "))
                    .unwrap_or_else(|| st.detail.clone());
                summary_lines.push(format!("- **{}**: {}", st.title, preview));
            }
            if !core_state.confirmed_anchors.is_empty() {
                summary_lines.push("\n**已确认关键线索**：".to_string());
                for a in &core_state.confirmed_anchors {
                    summary_lines.push(format!("- {} ({})", a.title, a.summary));
                }
            }
            final_content = summary_lines.join("\n");
        } else if !combined_thinking.is_empty() {
            final_content = if was_cancelled {
                "⏹ 任务已由用户手动中断（上方已保留此前的思考过程与上下文记录，可随时继续追问）。".to_string()
            } else {
                "已完成思考与上下文分析，请展开上方思考过程查看详细推演，或继续追问。".to_string()
            };
        } else if was_cancelled {
            final_content = "⏹ 任务已由用户手动中断（已保留上下文记录）。".to_string();
        }
    } else if was_cancelled {
        final_content.push_str("\n\n> ⏹ 任务已由用户手动中断（上方已完整保留全部已完成步骤与输出）。");
    }

    on_stream_event(TaskStreamEvent::final_report(
        run_id,
        final_content.clone(),
        None,
    ));

    let steps_json = if !collected_steps.is_empty() || !timeline_entries.is_empty() {
        Some(
            json!({
                "version": 2,
                "elapsed_ms": elapsed_ms,
                "entries": timeline_entries,
            })
            .to_string(),
        )
    } else {
        None
    };
    let mut assistant_msg = ChatMessageRecord::new(run_id, "assistant", &final_content);
    assistant_msg.thinking = if combined_thinking.trim().is_empty() {
        None
    } else {
        Some(combined_thinking)
    };
    assistant_msg.steps_json = steps_json;
    assistant_msg.model_used = Some(format!("{}/{}", target.provider_id, target.model));
    assistant_msg.elapsed_ms = Some(elapsed_ms);

    let g = store.lock().await;
    g.insert_chat_message(&assistant_msg)?;
    let _ = g.append_session_message(&SessionMessageRecord::new(run_id, "assistant", final_content));
    let _ = g.update_run_status(
        run_id,
        if cancel.is_cancelled() {
            RunStatus::Aborted
        } else {
            RunStatus::Completed
        },
    );

    if let Ok(rec) = g.get_run(run_id) {
        on_swarm_event(SwarmEvent::TaskJudged {
            task_id: rec.id.clone(),
            run_id: run_id.to_string(),
            verdict: Verdict::NeedsVerify {
                confidence: 1.0,
                next_probe_hint: "Turn completed".to_string(),
            },
            evidence_path: ws.root().display().to_string(),
        });
    }

    Ok(())
}

/// Inspects the latest tool outputs in the current turn to detect when reconnaissance or a `SURFACE`
/// discovery exposes `>= 2` distinct high-value API/admin/RPC/service endpoints suitable for Speculative Fan-Out.
fn extract_multi_surface_candidates_from_recent_messages(messages: &[Value]) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let high_value_prefixes = [
        "/api/",
        "/graphql",
        "/admin",
        "/rpc",
        "/daemon",
        "/internal",
        "/debug",
        "/metrics",
        "/oauth",
        "/auth",
        "/upload",
        "/download",
        "/webhook",
        "/v1/",
        "/v2/",
    ];
    for msg in messages.iter().rev().take(4) {
        if msg.get("role").and_then(|v| v.as_str()) != Some("tool") {
            continue;
        }
        let content = msg.get("content").and_then(|v| v.as_str()).unwrap_or("");
        for raw_tok in content.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '`')
        }) {
            let tok = raw_tok.trim();
            if tok.len() < 4 || tok.len() > 96 || !tok.starts_with('/') {
                continue;
            }
            if tok.contains("//") || tok.contains("..") {
                continue;
            }
            let low = tok.to_ascii_lowercase();
            if high_value_prefixes.iter().any(|p| low.starts_with(p)) {
                let norm = low.split('?').next().unwrap_or(&low).trim_end_matches('/').to_string();
                if norm.len() >= 4 && seen.insert(norm.clone()) {
                    found.push(norm);
                    if found.len() >= 6 {
                        return found;
                    }
                }
            }
        }
    }
    found
}
