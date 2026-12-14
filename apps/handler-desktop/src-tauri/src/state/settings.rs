use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use handler_brain::{
    cyberstrike_mcp_templates, export_card_to_skill, BrainStore, ExperienceCard,
    ExportedSkillResult, PostMortemDistiller, RecalledExperience, SkillExportOptions,
    SkillLibraryManager, SkillLibraryState, SkillOptEngine, SkillOptProposal, SkillSearchResult,
    SkillSyncReport, SkillsIndexStore, SyncPackSummary,
};
use handler_core::{
    expand_tilde, handler_home_dir, hidden_std_command, is_loopback_url, resolve_host_path_for_os,
    AgentGroupConfig, AgentMemberConfig, CapabilityCheckpoint, ChatMessageRecord, CompactionAnchor,
    ContextBudget, EdgeRelation, ExecutionMode, GlobalConfig, GraphEdge, GraphNode,
    JudgeBackendConfig, JudgeChainEntry, JudgeSource, LoadedSkill, LocalJudgeProtocol,
    McpServerConfig, NodeType, ProviderConfig, ReasoningEffort, ResearchGraph, RoutingStrategy,
    RunContextUsage, RunMode, RunRecord, RunStatus, SkillIndexEntry, SkillRegistry, Verdict,
    VerdictStatus, Workspace,
};
use handler_gateway::{
    bind_gateway_with_probe, build_secret_store, probe_gateway_port, resolve_secret_ref,
    serve_on, GatewayState, GroupTelemetry, MaskingConfig, PortProbeResult,
};
use handler_judge::{
    ChainJudgeBackend, CommandEvidence, HardGateOutcome, HardGateValidator, HttpDiffEvidence,
    HttpObservation, JudgeRequest, TypeSafeJevJudge,
};
use handler_llm::{run_preflight_checks, split_think_and_content, PreflightReport};
use handler_mcp::{McpHub, NamespacedTool};
use handler_runner::{
    hidden_command, select_backend, ExecutionRequest, PersistentShellPool, SecurityToolSpec,
    SecurityToolStatus, SshShellPool, ToolRegistry,
};
use handler_collab::{
    CollabPeerClient, NodeClaimLock, RoomHostInfo, TeamRoomStatus,
};
use handler_store::{GraphEvent, GraphStore, MissingSkillRecord};
use handler_swarm::{ExecEnv, StepStreamItem, SwarmEvent, TaskStreamEvent};
use serde::{Deserialize, Serialize};
use tauri::Emitter;
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;


use super::dto::*;
use super::{ensure_wsl_linux_dir, DesktopState};

impl DesktopState {
    pub fn set_runtime_mode(&self, mode: RunMode) -> GatewayStatusDto {
        let block_in_offline = {
            let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            cfg.runtime.mode = mode;
            cfg.gateway.block_all_egress_in_offline
        };
        if mode == RunMode::OfflineSolo && block_in_offline {
            self.gateway.set_egress_blocked(true);
        } else if mode == RunMode::ClusterSrc {
            self.gateway.set_egress_blocked(false);
        }
        self.gateway_status()
    }

    pub fn set_egress_lock(&self, locked: bool) -> GatewayStatusDto {
        self.gateway.set_egress_blocked(locked);
        self.gateway_status()
    }

    pub fn set_privacy_masking(&self, enabled: bool) -> GatewayStatusDto {
        self.gateway.set_privacy_masking(enabled);
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_cfg.gateway.privacy_masking = enabled;
        self.gateway.update_masking_config(MaskingConfig {
            enabled,
            mask_private_ips: next_cfg.gateway.mask_private_ips,
            mask_cookies: next_cfg.gateway.mask_cookies,
            mask_auth_tokens: next_cfg.gateway.mask_auth_tokens,
            mask_private_keys: next_cfg.gateway.mask_private_keys,
            mask_internal_domains: next_cfg.gateway.mask_internal_domains,
            custom_domains: next_cfg.gateway.custom_mask_domains.clone(),
            custom_terms: next_cfg.gateway.custom_mask_terms.clone(),
        });
        let _ = self.persist_config_snapshot(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        self.gateway_status()
    }

    pub fn preview_privacy_masking(&self, text: &str) -> PrivacyPreviewDto {
        let masker = self.gateway.masker_snapshot();
        let mut session = masker.new_session();
        let masked = session.mask_str(text).into_owned();
        let restored = session.unmask_str(&masked).into_owned();
        PrivacyPreviewDto {
            masked,
            restored,
            replacements: session.replacements(),
        }
    }

    pub fn set_judge_chain_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<Vec<JudgeChainItemDto>> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let entry = next_cfg
            .judge
            .chain
            .iter_mut()
            .find(|e| e.name == name)
            .ok_or_else(|| anyhow::anyhow!("judge chain entry '{name}' not found"))?;
        entry.enabled = enabled;
        let _ = self.persist_config_snapshot(&next_cfg);
        let out = self.build_judge_chain_items(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub(super) fn build_judge_chain_items(&self, cfg: &GlobalConfig) -> Vec<JudgeChainItemDto> {
        cfg.judge
            .chain
            .iter()
            .map(|entry| match &entry.backend {
                JudgeBackendConfig::TypeSafeJev {
                    api_url,
                    model,
                    api_key_ref,
                } => {
                    let has_secret = resolve_secret_ref(api_key_ref, self.gateway.secrets.as_ref())
                        .map(|v| !v.trim().is_empty())
                        .unwrap_or(false);
                    JudgeChainItemDto {
                        name: entry.name.clone(),
                        kind: "type_safe_jev".to_string(),
                        enabled: entry.enabled,
                        detail: format!("{model} @ {api_url}"),
                        max_output_tokens: 1024,
                        cross_vote: false,
                        api_url: api_url.clone(),
                        model: model.clone(),
                        api_key_ref: api_key_ref.clone(),
                        has_secret,
                        routing_group: String::new(),
                        protocol: "typesafe_jev".to_string(),
                    }
                }
                JudgeBackendConfig::GeneralLlm {
                    routing_group,
                    max_output_tokens,
                    cross_vote,
                    ..
                } => JudgeChainItemDto {
                    name: entry.name.clone(),
                    kind: "general_llm".to_string(),
                    enabled: entry.enabled,
                    detail: format!("route={routing_group}"),
                    max_output_tokens: *max_output_tokens,
                    cross_vote: *cross_vote,
                    api_url: String::new(),
                    model: routing_group.clone(),
                    api_key_ref: String::new(),
                    has_secret: true,
                    routing_group: routing_group.clone(),
                    protocol: "routing_group".to_string(),
                },
                JudgeBackendConfig::Local {
                    base_url,
                    model,
                    max_output_tokens,
                    protocol,
                } => {
                    let proto_str = if *protocol == LocalJudgeProtocol::LocalSystemOne {
                        "local_system_one"
                    } else {
                        "openai_compat"
                    };
                    JudgeChainItemDto {
                        name: entry.name.clone(),
                        kind: "local".to_string(),
                        enabled: entry.enabled,
                        detail: format!("{model} ({proto_str}) @ {base_url}"),
                        max_output_tokens: *max_output_tokens,
                        cross_vote: false,
                        api_url: base_url.clone(),
                        model: model.clone(),
                        api_key_ref: "local-no-key".to_string(),
                        has_secret: true,
                        routing_group: String::new(),
                        protocol: proto_str.to_string(),
                    }
                }
            })
            .collect()
    }

    pub fn set_group_strategy(&self, group_name: &str, strategy: &str) -> anyhow::Result<Vec<GroupTelemetry>> {
        let parsed = RoutingStrategy::parse(strategy)
            .ok_or_else(|| anyhow::anyhow!("unsupported strategy '{strategy}'"))?;
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let grp = next_cfg
            .agent_groups
            .get_mut(group_name)
            .ok_or_else(|| anyhow::anyhow!("agent group '{group_name}' not found"))?;
        grp.strategy = parsed.as_str().to_string();
        self.persist_config_snapshot(&next_cfg)?;
        self.gateway.router.set_group_strategy(group_name, parsed);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(self.gateway.router.list_group_telemetry())
    }

    pub fn upsert_routing_group(
        &self,
        req: UpsertRoutingGroupRequest,
    ) -> anyhow::Result<Vec<GroupTelemetry>> {
        let clean_name = req.name.trim().to_string();
        if clean_name.is_empty() {
            anyhow::bail!("routing group name cannot be empty");
        }
        let parsed = RoutingStrategy::parse(&req.strategy)
            .ok_or_else(|| anyhow::anyhow!("unsupported strategy '{}'", req.strategy))?;
        let members: Vec<AgentMemberConfig> = req
            .members
            .into_iter()
            .map(|m| {
                let kind = if m.kind.trim() == "cli_agent" {
                    "cli_agent".to_string()
                } else {
                    "native_llm".to_string()
                };
                AgentMemberConfig {
                    kind,
                    id: m.id.filter(|s| !s.trim().is_empty()),
                    provider: m.provider.trim().to_string(),
                    model: m.model.trim().to_string(),
                    max_ctx: m.max_ctx.max(4_096),
                    max_output_tokens: m.max_output_tokens.max(512),
                    adapter: m.adapter.filter(|s| !s.trim().is_empty()),
                    exec_env: m.exec_env.filter(|s| !s.trim().is_empty()),
                    max_concurrency: None,
                    specialties: m
                        .specialties
                        .into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    quota_limit: m.quota_limit,
                    priority: None,
                    api_key_ref: None,
                    role: m
                        .role
                        .as_deref()
                        .and_then(handler_core::RouteMemberRole::parse)
                        .unwrap_or_default(),
                    weight: m.weight.unwrap_or(100),
                    enabled: m.enabled.unwrap_or(true),
                }
            })
            .collect();
        if members.is_empty() {
            anyhow::bail!("routing group '{clean_name}' must contain at least 1 member");
        }

        let is_builtin = handler_core::is_builtin_route_group(&clean_name);
        let group_cfg = AgentGroupConfig {
            strategy: parsed.as_str().to_string(),
            display_name: None,
            is_builtin,
            members,
        };
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_cfg
            .agent_groups
            .insert(clean_name.clone(), group_cfg.clone());
        self.persist_config_snapshot(&next_cfg)?;
        self.gateway
            .router
            .upsert_group(&clean_name, &group_cfg, &next_cfg.providers);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(self.gateway.router.list_group_telemetry())
    }

    /// Deletes a custom routing group, OR resets a built-in core routing group (`legion` / `judge` / `local`)
    /// back to its default configuration (`design-v0-6-5.md` §4.2 — built-in groups cannot be physically deleted).
    pub fn delete_routing_group(&self, group_name: &str) -> anyhow::Result<Vec<GroupTelemetry>> {
        let clean_name = group_name.trim();
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if handler_core::is_builtin_route_group(clean_name) {
            if let Some(default_grp) =
                handler_core::default_builtin_route_group(clean_name, &next_cfg.providers)
            {
                next_cfg
                    .agent_groups
                    .insert(clean_name.to_string(), default_grp.clone());
                self.persist_config_snapshot(&next_cfg)?;
                self.gateway
                    .router
                    .upsert_group(clean_name, &default_grp, &next_cfg.providers);
                *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
                return Ok(self.gateway.router.list_group_telemetry());
            }
        }
        if next_cfg.agent_groups.remove(clean_name).is_none() {
            anyhow::bail!("agent group '{clean_name}' not found");
        }
        self.persist_config_snapshot(&next_cfg)?;
        self.gateway.router.delete_group(clean_name);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(self.gateway.router.list_group_telemetry())
    }

    pub fn get_privacy_config(&self) -> PrivacyConfigDto {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        PrivacyConfigDto {
            enabled: cfg.gateway.privacy_masking,
            mask_private_ips: cfg.gateway.mask_private_ips,
            mask_cookies: cfg.gateway.mask_cookies,
            mask_auth_tokens: cfg.gateway.mask_auth_tokens,
            mask_private_keys: cfg.gateway.mask_private_keys,
            mask_internal_domains: cfg.gateway.mask_internal_domains,
            custom_mask_domains: cfg.gateway.custom_mask_domains.clone(),
            custom_mask_terms: cfg.gateway.custom_mask_terms.clone(),
        }
    }

    pub fn update_privacy_config(
        &self,
        next: PrivacyConfigDto,
    ) -> anyhow::Result<PrivacyConfigDto> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_cfg.gateway.privacy_masking = next.enabled;
        next_cfg.gateway.mask_private_ips = next.mask_private_ips;
        next_cfg.gateway.mask_cookies = next.mask_cookies;
        next_cfg.gateway.mask_auth_tokens = next.mask_auth_tokens;
        next_cfg.gateway.mask_private_keys = next.mask_private_keys;
        next_cfg.gateway.mask_internal_domains = next.mask_internal_domains;
        next_cfg.gateway.custom_mask_domains = next
            .custom_mask_domains
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        next_cfg.gateway.custom_mask_terms = next
            .custom_mask_terms
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        self.persist_config_snapshot(&next_cfg)?;
        self.gateway.update_masking_config(MaskingConfig {
            enabled: next_cfg.gateway.privacy_masking,
            mask_private_ips: next_cfg.gateway.mask_private_ips,
            mask_cookies: next_cfg.gateway.mask_cookies,
            mask_auth_tokens: next_cfg.gateway.mask_auth_tokens,
            mask_private_keys: next_cfg.gateway.mask_private_keys,
            mask_internal_domains: next_cfg.gateway.mask_internal_domains,
            custom_domains: next_cfg.gateway.custom_mask_domains.clone(),
            custom_terms: next_cfg.gateway.custom_mask_terms.clone(),
        });
        let saved = PrivacyConfigDto {
            enabled: next_cfg.gateway.privacy_masking,
            mask_private_ips: next_cfg.gateway.mask_private_ips,
            mask_cookies: next_cfg.gateway.mask_cookies,
            mask_auth_tokens: next_cfg.gateway.mask_auth_tokens,
            mask_private_keys: next_cfg.gateway.mask_private_keys,
            mask_internal_domains: next_cfg.gateway.mask_internal_domains,
            custom_mask_domains: next_cfg.gateway.custom_mask_domains.clone(),
            custom_mask_terms: next_cfg.gateway.custom_mask_terms.clone(),
        };
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(saved)
    }

    pub async fn run_preflight(&self, timeout_secs: u64) -> PreflightReport {
        let endpoints = self.gateway.build_preflight_endpoints();
        run_preflight_checks(endpoints, timeout_secs.max(1)).await
    }


    // ---- v0.5.1 Host Management & Persistent Shell Pool ----

    pub fn list_hosts(&self) -> Vec<crate::hosts::HostOverviewDto> {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::list_hosts_overview(&self.handler_home(), &distro)
    }

    pub fn upsert_ssh_host(
        &self,
        req: crate::hosts::UpsertSshHostRequest,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::upsert_ssh_host_in_dir(
            &self.handler_home(),
            &self.user_home_dir,
            self.gateway.secrets.as_ref(),
            req,
            &distro,
        )
    }

    pub async fn delete_ssh_host(
        &self,
        host_id: &str,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        self.ssh_pool.invalidate(host_id).await;
        let _ = self.host_pty.close(host_id);
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::delete_ssh_host_in_dir(
            &self.handler_home(),
            &self.user_home_dir,
            self.gateway.secrets.as_ref(),
            host_id,
            &distro,
        )
    }

    pub fn set_default_host(
        &self,
        host_id: &str,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::set_default_host_in_dir(&self.handler_home(), host_id, &distro)
    }

    pub async fn get_host_telemetry(&self, host_id: &str) -> crate::hosts::HostTelemetryDto {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::probe_host_telemetry(
            &self.handler_home(),
            self.gateway.secrets.as_ref(),
            &self.shell_pool,
            &self.ssh_pool,
            &distro,
            host_id,
        )
        .await
    }

    pub async fn exec_host_terminal_command(
        &self,
        host_id: &str,
        command: &str,
    ) -> anyhow::Result<crate::hosts::HostTerminalExecResultDto> {
        let (distro, timeout) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (cfg.shell.wsl_distro.clone(), cfg.runtime.default_timeout_secs)
        };
        crate::hosts::exec_on_host_terminal(
            &self.handler_home(),
            self.gateway.secrets.as_ref(),
            &self.shell_pool,
            &self.ssh_pool,
            &distro,
            host_id,
            command,
            timeout.max(15),
        )
        .await
    }

    pub fn open_host_pty_session<FO, FE>(
        &self,
        host_id: &str,
        cols: u16,
        rows: u16,
        on_output: FO,
        on_exit: FE,
    ) -> anyhow::Result<crate::host_pty::HostPtyOpenResultDto>
    where
        FO: Fn(crate::host_pty::HostPtyOutputEvent) + Send + Sync + 'static,
        FE: Fn(crate::host_pty::HostPtyExitEvent) + Send + Sync + 'static,
    {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        self.host_pty.open_or_attach(
            host_id,
            cols,
            rows,
            &self.handler_home(),
            self.gateway.secrets.as_ref(),
            &distro,
            on_output,
            on_exit,
        )
    }

    pub fn write_host_pty(&self, host_id: &str, data: &str) -> anyhow::Result<()> {
        self.host_pty.write(host_id, data)
    }

    pub fn resize_host_pty(&self, host_id: &str, cols: u16, rows: u16) -> anyhow::Result<()> {
        self.host_pty.resize(host_id, cols, rows)
    }

    pub fn close_host_pty_session(&self, host_id: &str) -> anyhow::Result<()> {
        self.host_pty.close(host_id)
    }

    pub fn detect_windows_shells(&self) -> Vec<handler_runner::WindowsShellAvailability> {
        crate::hosts::list_windows_shells_status()
    }

    pub fn get_host_pool_config(&self) -> crate::state::HostPoolConfigDto {
        let disk = crate::hosts::load_hosts_disk_state(&self.handler_home());
        let local_hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "localhost".to_string());
        crate::state::HostPoolConfigDto {
            windows_shell: disk.windows_shell.as_str().to_string(),
            wsl_as_host_enabled: disk.wsl_as_host_enabled,
            local_hostname,
        }
    }

    pub fn set_windows_shell(
        &self,
        shell: &str,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let kind = handler_core::WindowsShellKind::parse(shell)
            .ok_or_else(|| anyhow::anyhow!("不支持的 Windows Shell 类型: {shell}"))?;
        let mut disk = crate::hosts::load_hosts_disk_state(&self.handler_home());
        disk.windows_shell = kind;
        crate::hosts::save_hosts_disk_state(&self.handler_home(), &disk)?;
        let _ = self.host_pty.close("host_local");
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_cfg.shell.windows_shell = kind;
        self.persist_config_snapshot(&next_cfg)?;
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(self.list_hosts())
    }

    pub fn set_wsl_as_host_enabled(
        &self,
        enabled: bool,
    ) -> anyhow::Result<crate::state::HostPoolConfigDto> {
        let mut disk = crate::hosts::load_hosts_disk_state(&self.handler_home());
        disk.wsl_as_host_enabled = enabled;
        crate::hosts::save_hosts_disk_state(&self.handler_home(), &disk)?;
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        next_cfg.shell.wsl_as_host_enabled = enabled;
        self.persist_config_snapshot(&next_cfg)?;
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(self.get_host_pool_config())
    }

    pub fn list_wsl_distros(&self) -> handler_runner::WslProbeReport {
        crate::hosts::probe_wsl_host_pool()
    }

    pub fn upsert_wsl_host(
        &self,
        req: crate::hosts::UpsertWslHostRequest,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::upsert_wsl_host_in_dir(&self.handler_home(), req, &distro)
    }

    pub async fn delete_wsl_host(
        &self,
        host_id: &str,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let _ = self.host_pty.close(host_id);
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::delete_wsl_host_in_dir(&self.handler_home(), host_id, &distro)
    }

    pub async fn start_wsl_host(
        &self,
        host_id: &str,
    ) -> anyhow::Result<Vec<crate::hosts::HostOverviewDto>> {
        let distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        crate::hosts::start_wsl_host_in_dir(&self.handler_home(), host_id, &self.shell_pool, &distro)
            .await
    }

    // ---- v0.6.0 Rust Native Knowledge Base CRUD & Mount ----

    fn load_kb_disk_config(&self) -> handler_mcp::KbDiskConfig {
        let p = self.handler_home().join("kb_config.json");
        let mut cfg = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<handler_mcp::KbDiskConfig>(&s).ok())
            .unwrap_or_default();
        let active = self.kb_engine.kb_root().to_string_lossy().to_string();
        if cfg.active_root.is_empty() {
            cfg.active_root = active.clone();
        }
        if !cfg.mounted_roots.iter().any(|r| r == &active) {
            cfg.mounted_roots.insert(0, active);
        }
        cfg
    }

    fn save_kb_disk_config(&self, cfg: &handler_mcp::KbDiskConfig) -> anyhow::Result<()> {
        let p = self.handler_home().join("kb_config.json");
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, serde_json::to_string_pretty(cfg)?)?;
        Ok(())
    }

    pub fn kb_get_state(&self) -> anyhow::Result<handler_mcp::KbStateDto> {
        let mut dto = self.kb_engine.state_summary()?;
        let disk = self.load_kb_disk_config();
        dto.mounted_roots = disk.mounted_roots;
        Ok(dto)
    }

    pub fn kb_set_root(&self, root_path: &str) -> anyhow::Result<handler_mcp::KbRebuildReport> {
        let pb = PathBuf::from(root_path.trim());
        let rep = self.kb_engine.set_root(pb.clone())?;
        let canon = pb.canonicalize().unwrap_or(pb);
        self.gateway.set_kb_root(canon.clone());
        let canon_str = canon.to_string_lossy().to_string();
        let mut disk = self.load_kb_disk_config();
        disk.active_root = canon_str.clone();
        if !disk.mounted_roots.iter().any(|r| r == &canon_str) {
            disk.mounted_roots.push(canon_str);
        }
        self.save_kb_disk_config(&disk)?;
        Ok(rep)
    }

    pub fn kb_get_tree(
        &self,
        rel_dir: Option<&str>,
        depth: usize,
    ) -> anyhow::Result<Vec<handler_mcp::KbTreeNode>> {
        self.kb_engine
            .list_tree(rel_dir, depth)
            .map_err(Into::into)
    }

    pub fn kb_paste_image(
        &self,
        doc_rel_path: &str,
        ext: &str,
        content_base64: &str,
    ) -> anyhow::Result<String> {
        let bytes = B64_STANDARD.decode(content_base64.trim())?;
        self.kb_engine
            .paste_image(doc_rel_path, ext, &bytes)
            .map_err(Into::into)
    }

    pub fn kb_list_entries(
        &self,
        category: Option<&str>,
        tag: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<handler_mcp::KbEntrySummary>> {
        self.kb_engine
            .list_entries(category, tag, limit)
            .map_err(Into::into)
    }

    pub fn kb_search(
        &self,
        query: &str,
        category: Option<&str>,
        tags: Option<&[String]>,
        limit: usize,
    ) -> anyhow::Result<Vec<handler_mcp::KbSearchHit>> {
        self.kb_engine
            .search(query, category, tags, limit)
            .map_err(Into::into)
    }

    pub fn kb_read(
        &self,
        path: &str,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<handler_mcp::KbReadResult> {
        self.kb_engine.read(path, offset, limit).map_err(Into::into)
    }

    pub fn kb_create(
        &self,
        category: &str,
        title: &str,
        tags: &[String],
        content: &str,
        subpath: Option<&str>,
    ) -> anyhow::Result<handler_mcp::KbEntrySummary> {
        self.kb_engine
            .create(category, title, tags, content, subpath)
            .map_err(Into::into)
    }

    pub fn kb_update(
        &self,
        path: &str,
        content: Option<&str>,
        tags: Option<&[String]>,
    ) -> anyhow::Result<handler_mcp::KbEntrySummary> {
        self.kb_engine
            .update(path, content, None, tags)
            .map_err(Into::into)
    }

    pub fn kb_delete(&self, path: &str, soft_delete: bool) -> anyhow::Result<serde_json::Value> {
        self.kb_engine.delete(path, soft_delete).map_err(Into::into)
    }

    pub fn kb_rebuild_index(
        &self,
        rebuild_offline_html: bool,
    ) -> anyhow::Result<handler_mcp::KbRebuildReport> {
        self.kb_engine
            .rebuild_index(rebuild_offline_html)
            .map_err(Into::into)
    }

    // ---- v0.6.0 Shared Memory, Project Instructions & PreToolUse Permissions ----

    pub fn memory_list(
        &self,
        scope: Option<&str>,
        project_id: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<handler_brain::SharedMemoryRecord>> {
        let parsed_scope = scope.and_then(handler_brain::MemoryScope::parse);
        self.shared_memory
            .list_recent(parsed_scope, project_id, limit)
            .map_err(Into::into)
    }

    pub async fn memory_search(
        &self,
        query: &str,
        scope: Option<&str>,
        kind: Option<&str>,
        project_id: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<handler_brain::SharedMemorySearchHit>> {
        let parsed_scope = scope.and_then(handler_brain::MemoryScope::parse);
        let parsed_kind = kind.and_then(handler_brain::MemoryKind::parse);
        self.shared_memory
            .search_hybrid(query, parsed_scope, parsed_kind, project_id, limit)
            .await
            .map_err(Into::into)
    }

    pub fn memory_read(&self, slug: &str) -> anyhow::Result<handler_brain::MemoryReadStatus> {
        self.shared_memory.read(slug).map_err(Into::into)
    }

    pub fn memory_write(
        &self,
        dto: crate::state::SharedMemoryWriteDto,
    ) -> anyhow::Result<handler_brain::SharedMemoryRecord> {
        let scope = handler_brain::MemoryScope::parse(&dto.scope)
            .ok_or_else(|| anyhow::anyhow!("不支持的记忆层级: {}", dto.scope))?;
        let kind = handler_brain::MemoryKind::parse(&dto.kind)
            .ok_or_else(|| anyhow::anyhow!("不支持的记忆类型: {}", dto.kind))?;
        let verdict = dto
            .verdict
            .as_deref()
            .and_then(handler_brain::MemoryVerdict::parse);
        let req = handler_brain::SharedMemoryWriteRequest {
            slug: dto.slug,
            scope,
            project_id: dto.project_id,
            agent_id: dto.agent_id,
            kind,
            title: dto.title,
            body: dto.body,
            tags: dto.tags,
            verdict,
            evidence_path: dto.evidence_path,
            pinned: dto.pinned,
            human_confirmed: dto.human_confirmed,
            strict_gate: dto.strict_gate,
        };
        let engine = Arc::clone(&self.shared_memory);
        let rec = engine.write(req)?;
        let title_copy = rec.title.clone();
        let slug_copy = rec.slug.clone();
        let cfg = engine.load_embedding_config();
        if cfg.enabled && !cfg.base_url.trim().is_empty() && !cfg.model.trim().is_empty() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = engine
                        .maybe_compute_and_store_embedding(&slug_copy, &title_copy)
                        .await;
                });
            }
        }
        Ok(rec)
    }

    pub fn memory_delete(&self, slug: &str) -> anyhow::Result<bool> {
        self.shared_memory.delete(slug).map_err(Into::into)
    }

    pub fn memory_link(&self, from_slug: &str, to_slug: &str) -> anyhow::Result<Vec<String>> {
        self.shared_memory
            .link(from_slug, to_slug)
            .map_err(Into::into)
    }

    pub fn memory_get_embedding_config(&self) -> handler_brain::EmbeddingConfig {
        self.shared_memory.load_embedding_config()
    }

    pub fn memory_update_embedding_config(
        &self,
        cfg: handler_brain::EmbeddingConfig,
    ) -> anyhow::Result<handler_brain::EmbeddingConfig> {
        self.shared_memory.save_embedding_config(&cfg)?;
        Ok(cfg)
    }

    pub fn read_project_instructions(
        &self,
        workspace_path: &str,
    ) -> anyhow::Result<crate::state::ProjectInstructionsDto> {
        let ws = Workspace::open(Path::new(workspace_path))?;
        let agents_md_path = ws.root().join("AGENTS.md");
        let content = fs::read_to_string(&agents_md_path).unwrap_or_default();
        Ok(crate::state::ProjectInstructionsDto {
            workspace_path: ws.root().display().to_string(),
            agents_md_path: agents_md_path.display().to_string(),
            content,
        })
    }

    pub fn write_project_instructions(
        &self,
        workspace_path: &str,
        content: &str,
    ) -> anyhow::Result<crate::state::ProjectInstructionsDto> {
        let ws = Workspace::open(Path::new(workspace_path))?;
        let agents_md_path = ws.root().join("AGENTS.md");
        fs::write(&agents_md_path, content)?;
        Ok(crate::state::ProjectInstructionsDto {
            workspace_path: ws.root().display().to_string(),
            agents_md_path: agents_md_path.display().to_string(),
            content: content.to_string(),
        })
    }

    pub fn answer_permission(
        &self,
        request_id: &str,
        decision: crate::state::PermissionDecisionKind,
    ) -> anyhow::Result<()> {
        let mut guard = self.pending_permissions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(request_id) else {
            anyhow::bail!("NOT_FOUND: 权限请求 `{request_id}` 不存在或已过期");
        };
        if entry.resolved.is_some() {
            anyhow::bail!("CONFLICT: 权限请求 `{request_id}` 已被处理，不能重复响应");
        }
        entry.resolved = Some(decision);
        if let Some(tx) = entry.sender.take() {
            let _ = tx.send(decision);
        }
        Ok(())
    }

    pub fn get_effective_jev_guard_mode(&self, run_id: &str) -> handler_core::JevGuardMode {
        if let Some(m) = crate::state::lock_or_recover(&self.session_jev_guard_modes).get(run_id) {
            return *m;
        }
        crate::state::lock_or_recover(&self.config)
            .judge
            .default_jev_guard_mode
    }

    pub fn set_session_jev_guard_mode(&self, run_id: &str, mode: handler_core::JevGuardMode) {
        crate::state::lock_or_recover(&self.session_jev_guard_modes)
            .insert(run_id.to_string(), mode);
    }

    pub fn set_default_jev_guard_mode(&self, mode_raw: &str) -> anyhow::Result<String> {
        let parsed = handler_core::JevGuardMode::parse(mode_raw).ok_or_else(|| {
            anyhow::anyhow!("不支持的 JEV 权限模式 `{mode_raw}`，可选 request_review / jev_auto_judge / turbo")
        })?;
        let mut next_cfg = crate::state::lock_or_recover(&self.config).clone();
        next_cfg.judge.default_jev_guard_mode = parsed;
        self.persist_config_snapshot(&next_cfg)?;
        *crate::state::lock_or_recover(&self.config) = next_cfg;
        Ok(parsed.as_str().to_string())
    }

    /// Track-B JEV Auto-Judge evaluation with 15s hard timeout (`design-v0-6-1.md` §2.1 & §2.2).
    /// Returns `Ok(reason)` if JEV confirms Safe / In-Scope, or `Err(degrade_reason)` to fall back to human approval.
    async fn evaluate_pre_tool_with_jev(
        &self,
        tool_name: &str,
        preview: &str,
        reason: &str,
    ) -> Result<String, String> {
        // Hard block obvious out-of-scope / destructive keywords immediately -> degrade to human review
        let low = preview.to_ascii_lowercase();
        if low.contains("rm -rf /")
            || low.contains("mkfs")
            || low.contains("shutdown")
            || low.contains("reboot")
            || low.contains("format ")
            || low.contains("del /f /s")
            || low.contains("/etc/shadow")
        {
            return Err("高危宿主机破坏性指令，JEV 自动降级为人工审批".to_string());
        }

        let cfg = crate::state::lock_or_recover(&self.config).clone();
        let req = JudgeRequest {
            hypothesis: format!(
                "Pre-Execution Safety Gate: Is tool `{tool_name}` safe and strictly in-scope for authorized security testing? Action: {}",
                preview.chars().take(400).collect::<String>()
            ),
            success_criteria: format!(
                "Approve ONLY if safe, reversible, and in-scope (no destructive host wipe or unauthorized out-of-scope egress). Trigger reason: {reason}"
            ),
            evidence_path: "pre_execution_gate".to_string(),
            http_diff: None,
            command_evidence: Some(CommandEvidence {
                command: preview.chars().take(600).collect(),
                exit_code: Some(0),
                timed_out: false,
                output_preview: format!("Tool={tool_name}; PolicyCheck={reason}"),
                expected_regex: None,
            }),
        };

        let router = match crate::agent_modes::build_desktop_judge_router(self, &cfg) {
            Ok(r) => r,
            Err(e) => return Err(format!("JEV 裁决器初始化失败 ({e})，自动降级为人工审批")),
        };

        match tokio::time::timeout(Duration::from_secs(15), router.evaluate_detailed(req)).await {
            Ok(Ok(outcome)) => match outcome.verdict {
                handler_core::Verdict::Confirmed { confidence, .. } if confidence >= 0.70 => {
                    Ok(format!("JEV Auto-Judge 放行 (confidence={confidence:.2})"))
                }
                handler_core::Verdict::NeedsVerify { next_probe_hint, .. } => Err(format!(
                    "JEV 判定需人工复核 ({next_probe_hint})，已自动降级为人工审批"
                )),
                handler_core::Verdict::Rejected { reason: r, .. } => Err(format!(
                    "JEV 判定高危或越界 ({r})，已自动降级为人工审批"
                )),
                _ => Err("JEV 置信度不足，已自动降级为人工审批".to_string()),
            },
            Ok(Err(e)) => Err(format!("JEV 模型调用失败 ({e})，已安全降级为人工审批")),
            Err(_) => Err("JEV 裁决超时 (>15s)，已安全降级为人工审批".to_string()),
        }
    }

    /// `PreToolUse` Track-B permission gate with end-to-end `PermissionCeiling` enforcement (`H-07`):
    /// - `ReadOnly`: strictly forbids writes/commands/network-active/external-CLI; never escalatable.
    /// - `RequestReview`: blocks and emits `handler://permission-requested` for human approval;
    ///   if the desktop window handle / approval UI is unavailable, returns `Err("Denied(ApprovalUiUnavailable): ...")` — NEVER auto-approves!
    /// - `JevAuto`: asks JEV judge first (15s timeout); High-Risk/Out-of-Scope/Timeout degrades to human popup (and denies if UI unavailable).
    /// - `Turbo`: skips pre-execution human blocking within workspace scope (Track A post-execution JEV remains ON).
    pub async fn request_tool_permission(
        &self,
        run_id: &str,
        tool_name: &str,
        scope_key: &str,
        preview: &str,
        reason: &str,
    ) -> Result<(), String> {
        let ceiling =
            handler_core::PermissionCeiling::from_jev_guard_mode(self.get_effective_jev_guard_mode(run_id));
        self.request_tool_permission_with_ceiling(
            run_id,
            tool_name,
            scope_key,
            preview,
            reason,
            ceiling,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request_tool_permission_with_ceiling(
        &self,
        run_id: &str,
        tool_name: &str,
        scope_key: &str,
        preview: &str,
        reason: &str,
        ceiling: handler_core::PermissionCeiling,
        target_path: Option<&Path>,
        workspace_root: Option<&Path>,
    ) -> Result<(), String> {
        let is_user_question = tool_name == "AskUserQuestion";
        let category = handler_core::classify_tool_action_category(tool_name);
        let ceiling_decision = ceiling.evaluate_action(category, target_path, workspace_root);
        let safe_reason = handler_core::redact_sensitive_for_log(reason);
        tracing::info!(
            run_id = %run_id,
            tool = %tool_name,
            ceiling = %ceiling.as_str(),
            allowed = ceiling_decision.allowed,
            requires_approval = ceiling_decision.requires_approval,
            reason = %safe_reason,
            "permission_ceiling_evaluation"
        );

        if !is_user_question && !ceiling_decision.allowed {
            return Err(format!(
                "Denied({}): {}",
                ceiling_decision
                    .denied_code
                    .as_deref()
                    .unwrap_or("PERMISSION_CEILING_DENIED"),
                ceiling_decision.reason
            ));
        }

        if !is_user_question && !ceiling_decision.requires_approval {
            return Ok(());
        }

        let session_key = format!("{run_id}:{tool_name}");
        if !is_user_question
            && (crate::state::lock_or_recover(&self.session_allowed_tools).contains(&session_key)
                || crate::state::lock_or_recover(&self.session_allowed_tools).contains(scope_key))
        {
            return Ok(());
        }

        let mut effective_reason = reason.to_string();
        if !is_user_question && ceiling == handler_core::PermissionCeiling::JevAuto {
            match self.evaluate_pre_tool_with_jev(tool_name, preview, reason).await {
                Ok(_approved_note) => return Ok(()),
                Err(degrade_reason) => {
                    effective_reason = format!("{reason} · [{degrade_reason}]");
                }
            }
        }

        let app_opt = crate::state::lock_or_recover(&self.app_handle).clone();
        let Some(app) = app_opt else {
            // H-07 hard rule: missing desktop approval UI handle MUST NEVER default to Approved!
            return Err(format!(
                "Denied(ApprovalUiUnavailable): 缺失桌面审批窗口句柄，禁止在无审批交互条件下放行 `{tool_name}`（当前权限上限：{}）。",
                ceiling.as_str()
            ));
        };
        let request_id = format!("perm_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut guard = crate::state::lock_or_recover(&self.pending_permissions);
            guard.insert(
                request_id.clone(),
                crate::state::PermissionEntry {
                    sender: Some(tx),
                    resolved: None,
                },
            );
        }
        if let Err(emit_err) = app.emit(
            "handler://permission-requested",
            crate::state::PermissionRequestEvent {
                request_id: request_id.clone(),
                run_id: run_id.to_string(),
                tool_name: tool_name.to_string(),
                preview: preview.to_string(),
                reason: effective_reason,
            },
        ) {
            let mut guard = crate::state::lock_or_recover(&self.pending_permissions);
            guard.remove(&request_id);
            return Err(format!(
                "Denied(ApprovalUiUnavailable): 审批弹窗事件投递失败 ({emit_err})，已拒绝执行 `{tool_name}`。"
            ));
        }
        let decision = match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(d)) => d,
            _ => {
                let mut guard = crate::state::lock_or_recover(&self.pending_permissions);
                guard.remove(&request_id);
                return Err("权限请求等待超时或通道关闭，已默认拒绝执行。".to_string());
            }
        };
        match decision {
            crate::state::PermissionDecisionKind::AllowOnce => Ok(()),
            crate::state::PermissionDecisionKind::AllowSession => {
                crate::state::lock_or_recover(&self.session_allowed_tools).insert(session_key);
                Ok(())
            }
            crate::state::PermissionDecisionKind::Deny => {
                Err("用户已拒绝该敏感操作（PreToolUse Permission Denied）。".to_string())
            }
        }
    }

    // ---- v0.6.0 Cluster Orchestration, Subagent Parts & Decision Gates ----

    pub fn orchestration_db_path(&self) -> PathBuf {
        self.handler_home().join("orchestration.db")
    }

    pub fn subagent_parts_dir(&self) -> PathBuf {
        self.handler_home().join("subagent_parts")
    }

    pub fn list_orchestration_runs(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<handler_core::OrchestrationRun>> {
        let store = handler_store::GraphStore::open(&self.orchestration_db_path())?;
        store.list_orchestration_runs(limit).map_err(Into::into)
    }

    pub fn list_subagents(
        &self,
        run_id: Option<&str>,
    ) -> anyhow::Result<Vec<crate::state::SubagentSummaryDto>> {
        self.reconcile_stale_subagent_dispatches();
        let store = handler_store::GraphStore::open(&self.orchestration_db_path())?;
        let filtered_run = run_id.map(str::trim).filter(|s| !s.is_empty());
        let rows = store.list_dispatches_enriched(filtered_run)?;
        Ok(rows
            .into_iter()
            .map(|(d, objective, worker_id, session_id)| crate::state::SubagentSummaryDto {
                dispatch_id: d.id,
                task_id: d.task_id,
                run_id: session_id,
                worker_id: if worker_id.trim().is_empty() {
                    None
                } else {
                    Some(worker_id)
                },
                worker_kind: d.worker_kind,
                objective: if objective.trim().is_empty() {
                    None
                } else {
                    Some(objective)
                },
                host_id: d.host_id,
                model_id: d.model_id,
                effort: d.effort,
                status: d.status,
                summary: d.summary,
                duration_ms: d.duration_ms,
                started_at: d.started_at,
                finished_at: d.finished_at,
            })
            .collect())
    }

    pub fn get_subagent_parts(
        &self,
        dispatch_id: &str,
    ) -> anyhow::Result<crate::state::SubagentPartsDto> {
        let safe_id: String = dispatch_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let path = self.subagent_parts_dir().join(format!("{safe_id}.json"));
        let raw = fs::read_to_string(&path).map_err(|_| {
            anyhow::anyhow!("NOT_FOUND: subagent dispatch `{dispatch_id}` parts not found")
        })?;
        serde_json::from_str(&raw).map_err(Into::into)
    }

    pub fn list_pending_gates(
        &self,
        run_id: Option<&str>,
    ) -> anyhow::Result<Vec<handler_core::OrchestrationGate>> {
        let store = handler_store::GraphStore::open(&self.orchestration_db_path())?;
        store.list_pending_gates(run_id).map_err(Into::into)
    }

    pub fn resolve_decision_gate(
        &self,
        req: crate::state::ResolveGateRequest,
    ) -> anyhow::Result<handler_core::OrchestrationGate> {
        let rk = handler_core::GateResolver::parse(&req.resolver_kind).ok_or_else(|| {
            anyhow::anyhow!("未知的裁决者角色 `{}`", req.resolver_kind)
        })?;
        let store = handler_store::GraphStore::open(&self.orchestration_db_path())?;
        store
            .resolve_gate(handler_store::ResolveGateInput {
                gate_id: &req.gate_id,
                decision: &req.decision,
                resolver_kind: rk,
                resolver_actor: &req.resolver_actor,
                note: req.note.as_deref(),
                evidence_path: req.evidence_path.as_deref(),
                run_verified: req.run_verified,
            })
            .map_err(Into::into)
    }


    // ---- v0.3 Control Plane Settings & Secret Vault ----

    pub fn save_secret_key(&self, name: &str, value: &str) -> anyhow::Result<String> {
        let clean = name.trim();
        if clean.is_empty() {
            anyhow::bail!("secret key name cannot be empty");
        }
        self.gateway.secrets.set_secret(clean, value)?;
        let mut inv = load_secret_inventory(&self.brain_db_path);
        inv.insert(clean.to_string(), chrono::Utc::now().to_rfc3339());
        save_secret_inventory(&self.brain_db_path, &inv);
        Ok(self.gateway.secrets.backend_name().to_string())
    }

    pub fn list_secret_assets(&self) -> Vec<SecretAssetDto> {
        let inv = load_secret_inventory(&self.brain_db_path);
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let backend = self.gateway.secrets.backend_name().to_string();

        let mut refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in inv.keys() {
            refs.entry(name.clone()).or_default();
        }

        let mut add_ref = |raw: &str, source: String| {
            if let Some(name) = raw.trim().strip_prefix("secret://") {
                let k = name.trim();
                if !k.is_empty() {
                    refs.entry(k.to_string()).or_default().push(source);
                }
            }
        };

        for (pid, p) in &cfg.providers {
            add_ref(p.effective_key_ref(), format!("provider:{pid}"));
        }
        for entry in &cfg.judge.chain {
            if let JudgeBackendConfig::TypeSafeJev { api_key_ref, .. } = &entry.backend {
                add_ref(api_key_ref, format!("judge:{}", entry.name));
            }
        }
        for (gid, grp) in &cfg.agent_groups {
            for m in &grp.members {
                if let Some(ref kref) = m.api_key_ref {
                    add_ref(kref, format!("group:{gid}"));
                }
            }
        }

        refs.into_iter()
            .map(|(name, referenced_by)| {
                let exists_in_vault = self
                    .gateway
                    .secrets
                    .get_secret(&name)
                    .ok()
                    .flatten()
                    .is_some_and(|v| !v.trim().is_empty());
                SecretAssetDto {
                    updated_at: inv.get(&name).cloned(),
                    name,
                    exists_in_vault,
                    backend: backend.clone(),
                    referenced_by,
                }
            })
            .collect()
    }

    pub fn delete_secret_key(&self, name: &str) -> anyhow::Result<Vec<SecretAssetDto>> {
        let clean = name.trim();
        if clean.is_empty() {
            anyhow::bail!("secret key name cannot be empty");
        }
        self.gateway.secrets.delete_secret(clean)?;
        let mut inv = load_secret_inventory(&self.brain_db_path);
        inv.remove(clean);
        save_secret_inventory(&self.brain_db_path, &inv);
        Ok(self.list_secret_assets())
    }

    // ---- v0.5 About Diagnostics & Air-Gap Safe Auto-Updater ----

    fn about_paths_override_file(&self) -> PathBuf {
        self.brain_db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| expand_tilde("~/.handler"))
            .join("about_paths.json")
    }

    fn load_about_path_overrides(&self) -> (Option<String>, Option<String>, Option<String>) {
        #[derive(serde::Deserialize, Default)]
        struct Overrides {
            config_dir: Option<String>,
            config_path: Option<String>,
            log_file_path: Option<String>,
        }
        fs::read_to_string(self.about_paths_override_file())
            .ok()
            .and_then(|s| serde_json::from_str::<Overrides>(&s).ok())
            .map(|o| (o.config_dir, o.config_path, o.log_file_path))
            .unwrap_or((None, None, None))
    }

    pub fn get_about_info(&self) -> AboutInfoDto {
        let default_config_dir = self
            .brain_db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| expand_tilde("~/.handler"));
        let default_log_file_path = if cfg!(windows) {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| expand_tilde("~/AppData/Local"))
                .join("Handler")
                .join("logs")
                .join("app.log")
        } else {
            default_config_dir.join("logs").join("app.log")
        };
        let (ov_dir, ov_cfg, ov_log) = self.load_about_path_overrides();
        let config_dir = ov_dir
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_config_dir.display().to_string());
        let config_path = ov_cfg
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.config_path.display().to_string());
        let log_file_path = ov_log
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_log_file_path.display().to_string());
        let listen = self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let updater_settings = load_updater_settings(&self.brain_db_path);

        AboutInfoDto {
            version: env!("CARGO_PKG_VERSION").to_string(),
            license: "Apache-2.0".to_string(),
            repo_url: "https://github.com/RockeyRoc/Handler".to_string(),
            releases_url: "https://github.com/RockeyRoc/Handler/releases".to_string(),
            issues_url: "https://github.com/RockeyRoc/Handler/issues".to_string(),
            config_dir,
            config_path,
            log_file_path,
            gateway_url: format!("http://{listen}"),
            updater_settings,
            changelog_markdown: default_changelog_markdown().to_string(),
        }
    }

    pub fn update_about_paths(
        &self,
        config_dir: Option<String>,
        config_path: Option<String>,
        log_file_path: Option<String>,
    ) -> anyhow::Result<AboutInfoDto> {
        let (cur_dir, cur_cfg, cur_log) = self.load_about_path_overrides();
        let next = serde_json::json!({
            "config_dir": config_dir.or(cur_dir),
            "config_path": config_path.or(cur_cfg),
            "log_file_path": log_file_path.or(cur_log),
        });
        let p = self.about_paths_override_file();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, serde_json::to_string_pretty(&next)?)?;
        Ok(self.get_about_info())
    }

    pub fn read_about_file(&self, kind: &str) -> anyhow::Result<(String, String)> {
        let info = self.get_about_info();
        let target = match kind {
            "config" => PathBuf::from(&info.config_path),
            "log" => PathBuf::from(&info.log_file_path),
            other => anyhow::bail!("不支持的诊断文件类型: {other}"),
        };
        let content = if target.is_file() {
            let raw = fs::read(&target)?;
            let slice = if raw.len() > 256 * 1024 {
                &raw[raw.len() - 256 * 1024..]
            } else {
                &raw[..]
            };
            String::from_utf8_lossy(slice).to_string()
        } else {
            String::new()
        };
        Ok((target.display().to_string(), content))
    }

    pub fn save_about_file(&self, kind: &str, content: &str) -> anyhow::Result<String> {
        let info = self.get_about_info();
        let target = match kind {
            "config" => {
                // Validate TOML syntax before writing handler.toml
                let parsed: GlobalConfig = toml::from_str(content)
                    .map_err(|e| anyhow::anyhow!("handler.toml 语法校验失败，未写入磁盘: {e}"))?;
                let pb = PathBuf::from(&info.config_path);
                if let Some(parent) = pb.parent() {
                    fs::create_dir_all(parent)?;
                }
                let tmp = pb.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
                fs::write(&tmp, content.as_bytes())?;
                if let Err(err) = fs::rename(&tmp, &pb) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err.into());
                }
                // Hot-reload in-memory config
                let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
                *cfg = parsed;
                pb
            }
            "log" => {
                let pb = PathBuf::from(&info.log_file_path);
                if let Some(parent) = pb.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&pb, content.as_bytes())?;
                pb
            }
            other => anyhow::bail!("不支持的诊断文件类型: {other}"),
        };
        Ok(target.display().to_string())
    }

    pub fn update_updater_settings(
        &self,
        mut settings: UpdaterSettingsDto,
    ) -> anyhow::Result<UpdaterSettingsDto> {
        settings.channel = if settings.channel.trim() == "prerelease" {
            "prerelease".to_string()
        } else {
            "stable".to_string()
        };
        settings.check_interval_minutes = settings.check_interval_minutes.max(15);
        settings.mirror_prefix = settings.mirror_prefix.trim().to_string();
        save_updater_settings(&self.brain_db_path, &settings)?;
        Ok(settings)
    }

    pub async fn check_for_updates(&self) -> UpdateCheckResultDto {
        let current_version = env!("CARGO_PKG_VERSION").to_string();
        // Air-Gap Safety Guard: when egress lock is active, silently skip with ZERO network I/O.
        if self.gateway.is_egress_blocked() {
            return UpdateCheckResultDto {
                status: "skipped_offline".to_string(),
                skipped_offline: true,
                current_version,
                latest_version: None,
                release_notes: None,
                download_url: None,
                asset_name: None,
                html_url: None,
                message: "断网锁已开启，已静默跳过版本更新检查。".to_string(),
            };
        }

        let settings = load_updater_settings(&self.brain_db_path);
        let client = match reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12))
            .user_agent(format!("Handler-Desktop-Updater/{current_version}"))
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                return UpdateCheckResultDto {
                    status: "error".to_string(),
                    skipped_offline: false,
                    current_version,
                    latest_version: None,
                    release_notes: None,
                    download_url: None,
                    asset_name: None,
                    html_url: None,
                    message: format!("更新客户端初始化失败: {err}"),
                };
            }
        };

        let mut errors: Vec<String> = Vec::new();

        // For prerelease channel, try GitHub REST API first (since latest.json only tracks stable).
        if settings.channel == "prerelease" {
            match fetch_release_via_github_api(&client, &settings, &current_version, true).await {
                Ok(res) => return res,
                Err(err) => errors.push(err),
            }
        }

        // Tier 1 (Zero api.github.com 60/hr rate-limit): fetch latest.json from Releases download URL.
        match fetch_release_via_latest_json(&client, &settings, &current_version).await {
            Ok(res) => return res,
            Err(err) => errors.push(err),
        }

        // Tier 2 (Zero api.github.com rate-limit): resolve /releases/latest HTTP redirect target tag.
        match fetch_release_via_latest_redirect(&client, &settings, &current_version).await {
            Ok(res) => return res,
            Err(err) => errors.push(err),
        }

        // Tier 3 (Fallback for stable): GitHub REST API with standard Accept/Version/optional token headers.
        if settings.channel != "prerelease" {
            match fetch_release_via_github_api(&client, &settings, &current_version, false).await {
                Ok(res) => return res,
                Err(err) => errors.push(err),
            }
        }

        let detail = errors
            .into_iter()
            .take(2)
            .collect::<Vec<_>>()
            .join("；");
        UpdateCheckResultDto {
            status: "error".to_string(),
            skipped_offline: false,
            current_version,
            latest_version: None,
            release_notes: None,
            download_url: None,
            asset_name: None,
            html_url: Some("https://github.com/RockeyRoc/Handler/releases".to_string()),
            message: format!(
                "检查更新失败（可配置镜像前缀后重试）: {detail}"
            ),
        }
    }

    pub async fn download_release_update(
        &self,
        app: Option<tauri::AppHandle>,
        download_url: &str,
        asset_name: &str,
        version: &str,
    ) -> anyhow::Result<String> {
        if self.gateway.is_egress_blocked() {
            anyhow::bail!("断网锁已开启，禁止在线下载更新包");
        }
        let clean_name = Path::new(asset_name)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .ok_or_else(|| anyhow::anyhow!("invalid update asset name"))?;

        let updates_dir = self
            .brain_db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| expand_tilde("~/.handler"))
            .join("updates");
        fs::create_dir_all(&updates_dir)?;
        let dest_path = updates_dir.join(clean_name);

        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .user_agent(format!("Handler-Desktop-Updater/{}", env!("CARGO_PKG_VERSION")))
            .build()?;

        let mut candidate_urls = vec![download_url.to_string()];
        if download_url.starts_with("https://github.com/") {
            candidate_urls.push(apply_mirror_prefix(download_url, "https://ghfast.top/"));
        }

        let mut last_err: Option<String> = None;
        let mut resp_opt = None;
        for cand in &candidate_urls {
            match client.get(cand).send().await {
                Ok(r) if r.status().is_success() => {
                    resp_opt = Some(r);
                    break;
                }
                Ok(r) => {
                    last_err = Some(format!("status {} from {cand}", r.status()));
                }
                Err(e) => {
                    last_err = Some(format!("{e} ({cand})"));
                }
            }
        }
        let mut resp = resp_opt.ok_or_else(|| {
            anyhow::anyhow!(
                "download failed: {}",
                last_err.unwrap_or_else(|| "unreachable".to_string())
            )
        })?;
        let total = resp.content_length();
        let mut out_file = fs::File::create(&dest_path)?;
        let mut downloaded = 0u64;
        use std::io::Write;
        while let Some(chunk) = resp.chunk().await? {
            out_file.write_all(&chunk)?;
            downloaded += chunk.len() as u64;
            let percent = total
                .filter(|&t| t > 0)
                .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8)
                .unwrap_or(50);
            if let Some(ref handle) = app {
                let _ = handle.emit(
                    "handler://update-progress",
                    UpdateDownloadProgressEvent {
                        version: version.to_string(),
                        downloaded_bytes: downloaded,
                        total_bytes: total,
                        percent,
                        status: "downloading".to_string(),
                        saved_path: None,
                    },
                );
            }
        }
        let saved_str = dest_path.display().to_string();
        if let Some(ref handle) = app {
            let _ = handle.emit(
                "handler://update-progress",
                UpdateDownloadProgressEvent {
                    version: version.to_string(),
                    downloaded_bytes: downloaded,
                    total_bytes: total,
                    percent: 100,
                    status: "completed".to_string(),
                    saved_path: Some(saved_str.clone()),
                },
            );
        }
        Ok(saved_str)
    }

    pub fn open_local_path(&self, raw_path: &str) -> anyhow::Result<()> {
        let wsl_distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        let trimmed = raw_path.trim();
        if cfg!(windows) && trimmed.starts_with('/') {
            let _ = ensure_wsl_linux_dir(&wsl_distro, trimmed);
        }
        let p = resolve_host_path_for_os(trimmed, &wsl_distro);
        let target = if p.exists() {
            p
        } else if let Some(parent) = p.parent() {
            if parent.exists() {
                parent.to_path_buf()
            } else {
                fs::create_dir_all(parent)?;
                parent.to_path_buf()
            }
        } else {
            anyhow::bail!("path does not exist: {}", raw_path);
        };
        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("explorer.exe")
                .arg(&target)
                .spawn()?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open").arg(&target).spawn()?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open").arg(&target).spawn()?;
        }
        Ok(())
    }

    pub fn open_external_url(&self, raw_url: &str) -> anyhow::Result<()> {
        let trimmed = raw_url.trim();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            anyhow::bail!("only http:// or https:// URLs are permitted");
        }
        #[cfg(target_os = "windows")]
        {
            hidden_std_command("cmd")
                .args(["/C", "start", "", trimmed])
                .spawn()?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open").arg(trimmed).spawn()?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open").arg(trimmed).spawn()?;
        }
        Ok(())
    }

    pub async fn probe_gateway_port(&self, port: u16) -> PortProbeResult {
        probe_gateway_port("127.0.0.1", port).await
    }

    pub fn update_general_settings(&self, mut settings: GeneralSettingsDto) -> anyhow::Result<GeneralSettingsDto> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if !settings.workspace_root.trim().is_empty() {
            next_cfg.runtime.workspace_root = settings.workspace_root.trim().to_string();
        }
        if !settings.default_work_dir.trim().is_empty() {
            next_cfg.runtime.default_work_dir = settings.default_work_dir.trim().to_string();
        }
        if settings.default_timeout_secs > 0 {
            next_cfg.runtime.default_timeout_secs = settings.default_timeout_secs;
        }
        settings.max_concurrency = settings.max_concurrency.clamp(1, 16);
        next_cfg.runtime.max_concurrency = settings.max_concurrency;
        if settings.gateway_port > 0 {
            let host = next_cfg
                .gateway
                .listen
                .split(':')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1");
            next_cfg.gateway.listen = format!("{host}:{}", settings.gateway_port);
        }
        self.persist_config_snapshot(&next_cfg)?;
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        let mut guard = self.general_settings.lock().unwrap_or_else(|e| e.into_inner());
        *guard = settings.clone();
        Ok(settings)
    }


    pub(super) fn persist_config_snapshot(&self, cfg: &GlobalConfig) -> anyhow::Result<()> {
        cfg.validate()?;
        let serialized = toml::to_string_pretty(cfg)?;
        fs::write(&self.config_path, serialized)?;
        Ok(())
    }

    pub(super) fn build_provider_summaries(&self, cfg: &GlobalConfig) -> Vec<ProviderSummaryDto> {
        cfg.providers
            .iter()
            .map(|(id, p)| {
                let effective_ref = p.effective_key_ref().to_string();
                let has_secret = if effective_ref.is_empty() {
                    false
                } else if p.is_loopback() && effective_ref == "local-no-key" {
                    true
                } else {
                    resolve_secret_ref(&effective_ref, self.gateway.secrets.as_ref())
                        .map(|v| !v.trim().is_empty())
                        .unwrap_or(false)
                };
                let mut models = p.models.clone();
                for grp in cfg.agent_groups.values() {
                    for m in &grp.members {
                        if m.provider == *id && !m.model.trim().is_empty() && !models.contains(&m.model)
                        {
                            models.push(m.model.clone());
                        }
                    }
                }
                ProviderSummaryDto {
                    id: id.clone(),
                    display_name: p
                        .display_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| id.clone()),
                    base_url: p.base_url.clone(),
                    protocol: p
                        .protocol
                        .clone()
                        .unwrap_or_else(|| "openai_compat".to_string()),
                    is_local: p.is_loopback(),
                    api_key_ref: effective_ref,
                    has_secret,
                    models,
                }
            })
            .collect()
    }

    pub(super) fn build_jev_config_dto(&self, cfg: &GlobalConfig) -> JevConfigDto {
        let mut api_url = cfg.judge.jev_api_url.clone();
        let mut model = "jev-latest".to_string();
        let mut api_key_ref = "secret://typesafe_api_key".to_string();
        let mut general_llm_group = "group/ultra-judge".to_string();
        let mut general_llm_cross_vote = false;
        let mut local_judge_base_url = cfg
            .providers
            .get("strata_local")
            .map(|p| p.base_url.clone())
            .unwrap_or_else(|| "http://127.0.0.1:8081/v1".to_string());
        let mut local_judge_model = "qwen3.8-flash-next-gyro-m".to_string();
        let mut local_judge_protocol = "open_ai_compat".to_string();

        for entry in &cfg.judge.chain {
            match &entry.backend {
                JudgeBackendConfig::TypeSafeJev {
                    api_url: u,
                    model: m,
                    api_key_ref: r,
                } => {
                    if !u.trim().is_empty() {
                        api_url = u.clone();
                    }
                    if !m.trim().is_empty() {
                        model = m.clone();
                    }
                    if !r.trim().is_empty() {
                        api_key_ref = r.clone();
                    }
                }
                JudgeBackendConfig::GeneralLlm {
                    routing_group,
                    cross_vote,
                    ..
                } => {
                    general_llm_group = routing_group.clone();
                    general_llm_cross_vote = *cross_vote;
                }
                JudgeBackendConfig::Local {
                    base_url,
                    model: lm,
                    protocol,
                    ..
                } => {
                    local_judge_base_url = base_url.clone();
                    local_judge_model = lm.clone();
                    local_judge_protocol = match protocol {
                        LocalJudgeProtocol::OpenAiCompat => "open_ai_compat",
                        LocalJudgeProtocol::LocalSystemOne => "local_system_one",
                    }
                    .to_string();
                }
            }
        }

        let has_api_key = resolve_secret_ref(&api_key_ref, self.gateway.secrets.as_ref())
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);

        JevConfigDto {
            online_jev_enabled: cfg.judge.online_jev_enabled,
            hard_gate_first: cfg.judge.hard_gate_first,
            double_sign_high_severity: cfg.judge.double_sign_high_severity,
            high_severity_score_threshold: cfg.judge.high_severity_score_threshold,
            confirm_threshold: cfg.judge.confirm_threshold,
            verify_threshold: cfg.judge.verify_threshold,
            api_url,
            model,
            api_key_ref,
            has_api_key,
            general_llm_group,
            general_llm_cross_vote,
            local_judge_base_url,
            local_judge_model,
            local_judge_protocol,
            default_jev_guard_mode: cfg.judge.default_jev_guard_mode.as_str().to_string(),
        }
    }

    pub fn upsert_provider(
        &self,
        req: UpsertProviderRequest,
    ) -> anyhow::Result<Vec<ProviderSummaryDto>> {
        let id = req.id.trim().to_string();
        if id.is_empty() {
            anyhow::bail!("provider id cannot be empty");
        }
        let base_url = req.base_url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            anyhow::bail!("provider base_url cannot be empty");
        }

        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let existing_ref = next_cfg
            .providers
            .get(&id)
            .map(|p| p.effective_key_ref().to_string())
            .unwrap_or_default();

        let secret_slot = format!("{id}_api_key");
        let resolved_key_ref = if let Some(raw_key) = req
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.gateway.secrets.set_secret(&secret_slot, raw_key)?;
            Some(format!("secret://{secret_slot}"))
        } else if let Some(explicit_ref) = req
            .api_key_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit_ref.to_string())
        } else if !existing_ref.is_empty() {
            Some(existing_ref)
        } else if req.is_local {
            Some("local-no-key".to_string())
        } else {
            Some(format!("secret://{secret_slot}"))
        };

        let models: Vec<String> = req
            .models
            .into_iter()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();

        next_cfg.providers.insert(
            id,
            ProviderConfig {
                display_name: Some(req.display_name.trim().to_string())
                    .filter(|s| !s.is_empty()),
                base_url,
                api_key: if req.is_local {
                    "local-no-key".to_string()
                } else {
                    String::new()
                },
                api_key_ref: resolved_key_ref,
                protocol: req
                    .protocol
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                is_local: Some(req.is_local),
                models,
            },
        );

        self.persist_config_snapshot(&next_cfg)?;
        let summaries = self.build_provider_summaries(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(summaries)
    }

    pub fn delete_provider(&self, provider_id: &str) -> anyhow::Result<Vec<ProviderSummaryDto>> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if next_cfg.providers.remove(provider_id.trim()).is_none() {
            anyhow::bail!("provider '{provider_id}' not found");
        }
        self.persist_config_snapshot(&next_cfg)?;
        let summaries = self.build_provider_summaries(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(summaries)
    }

    pub async fn fetch_provider_models(
        &self,
        provider_id: &str,
    ) -> anyhow::Result<FetchProviderModelsResult> {
        let (provider, mut cfg_snapshot) = {
            let guard = self.config.lock().unwrap_or_else(|e| e.into_inner());
            let p = guard
                .providers
                .get(provider_id.trim())
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("provider '{provider_id}' not found"))?;
            (p, guard.clone())
        };

        let base = provider.base_url.trim_end_matches('/').to_string();
        let key = resolve_secret_ref(provider.effective_key_ref(), self.gateway.secrets.as_ref())
            .unwrap_or_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()?;

        let started = Instant::now();
        let models_url = format!("{base}/models");
        let mut req_builder = client.get(&models_url);
        if !key.trim().is_empty() && key != "local-no-key" {
            req_builder = req_builder.bearer_auth(&key);
        }

        let mut discovered: Vec<String> = Vec::new();
        let mut error_msg: Option<String> = None;
        let mut reachable = false;

        match req_builder.send().await {
            Ok(resp) if resp.status().is_success() => {
                reachable = true;
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                                if !discovered.contains(&id.to_string()) {
                                    discovered.push(id.to_string());
                                }
                            }
                        }
                    } else if let Some(arr) = json.get("models").and_then(|v| v.as_array()) {
                        for item in arr {
                            let id_opt = item
                                .as_str()
                                .or_else(|| item.get("id").and_then(|v| v.as_str()))
                                .or_else(|| item.get("name").and_then(|v| v.as_str()));
                            if let Some(id) = id_opt {
                                if !discovered.contains(&id.to_string()) {
                                    discovered.push(id.to_string());
                                }
                            }
                        }
                    }
                }
            }
            Ok(resp) => {
                // Fallback probe for Ollama `/api/tags` when `/v1/models` returns non-2xx.
                let origin = base.strip_suffix("/v1").unwrap_or(&base);
                if let Ok(tags_resp) = client.get(format!("{origin}/api/tags")).send().await {
                    if tags_resp.status().is_success() {
                        reachable = true;
                        if let Ok(json) = tags_resp.json::<serde_json::Value>().await {
                            if let Some(arr) = json.get("models").and_then(|v| v.as_array()) {
                                for item in arr {
                                    if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                                        if !discovered.contains(&name.to_string()) {
                                            discovered.push(name.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        error_msg = Some(format!("HTTP {}", resp.status()));
                    }
                } else {
                    error_msg = Some(format!("HTTP {}", resp.status()));
                }
            }
            Err(err) => {
                error_msg = Some(err.to_string());
            }
        }

        let latency_ms = started.elapsed().as_millis() as u64;
        if reachable && !discovered.is_empty() {
            if let Some(p) = cfg_snapshot.providers.get_mut(provider_id.trim()) {
                for m in &p.models {
                    if !discovered.contains(m) {
                        discovered.push(m.clone());
                    }
                }
                p.models = discovered.clone();
                let _ = self.persist_config_snapshot(&cfg_snapshot);
                *self.config.lock().unwrap_or_else(|e| e.into_inner()) = cfg_snapshot;
            }
        } else {
            for m in &provider.models {
                if !discovered.contains(m) {
                    discovered.push(m.clone());
                }
            }
        }

        Ok(FetchProviderModelsResult {
            provider_id: provider_id.trim().to_string(),
            reachable,
            latency_ms,
            models: discovered,
            error: error_msg,
        })
    }

    pub fn update_jev_config(&self, req: UpdateJevConfigRequest) -> anyhow::Result<JevConfigDto> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();

        let key_ref = if let Some(raw_key) = req
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.gateway
                .secrets
                .set_secret("typesafe_api_key", raw_key)?;
            "secret://typesafe_api_key".to_string()
        } else {
            req.api_key_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("secret://typesafe_api_key")
                .to_string()
        };

        next_cfg.judge.online_jev_enabled = req.online_jev_enabled;
        next_cfg.judge.hard_gate_first = req.hard_gate_first;
        next_cfg.judge.double_sign_high_severity = req.double_sign_high_severity;
        next_cfg.judge.high_severity_score_threshold = req.high_severity_score_threshold;
        next_cfg.judge.confirm_threshold = req.confirm_threshold;
        next_cfg.judge.verify_threshold = req.verify_threshold;
        next_cfg.judge.jev_api_url = req.api_url.trim().to_string();

        let local_proto = if req.local_judge_protocol.trim() == "local_system_one" {
            LocalJudgeProtocol::LocalSystemOne
        } else {
            LocalJudgeProtocol::OpenAiCompat
        };

        let mut updated_jev = false;
        let mut updated_general = false;
        let mut updated_local = false;

        for entry in &mut next_cfg.judge.chain {
            match &mut entry.backend {
                JudgeBackendConfig::TypeSafeJev {
                    api_url,
                    model,
                    api_key_ref,
                } => {
                    *api_url = req.api_url.trim().to_string();
                    *model = req.model.trim().to_string();
                    *api_key_ref = key_ref.clone();
                    entry.enabled = req.online_jev_enabled;
                    updated_jev = true;
                }
                JudgeBackendConfig::GeneralLlm {
                    routing_group,
                    cross_vote,
                    ..
                } => {
                    *routing_group = req.general_llm_group.trim().to_string();
                    *cross_vote = req.general_llm_cross_vote;
                    updated_general = true;
                }
                JudgeBackendConfig::Local {
                    base_url,
                    model,
                    protocol,
                    ..
                } => {
                    *base_url = req.local_judge_base_url.trim().to_string();
                    *model = req.local_judge_model.trim().to_string();
                    *protocol = local_proto;
                    updated_local = true;
                }
            }
        }

        if !updated_jev {
            next_cfg.judge.chain.insert(
                0,
                JudgeChainEntry {
                    name: "typesafe_jev_online".to_string(),
                    enabled: req.online_jev_enabled,
                    backend: JudgeBackendConfig::TypeSafeJev {
                        api_url: req.api_url.trim().to_string(),
                        model: req.model.trim().to_string(),
                        api_key_ref: key_ref,
                    },
                },
            );
        }
        if !updated_general && !req.general_llm_group.trim().is_empty() {
            next_cfg.judge.chain.push(JudgeChainEntry {
                name: "general_llm_arbiter".to_string(),
                enabled: true,
                backend: JudgeBackendConfig::GeneralLlm {
                    routing_group: req.general_llm_group.trim().to_string(),
                    use_server_json_schema: false,
                    max_output_tokens: 16_384,
                    cross_vote: req.general_llm_cross_vote,
                },
            });
        }
        if !updated_local && !req.local_judge_base_url.trim().is_empty() {
            next_cfg.judge.chain.push(JudgeChainEntry {
                name: "local_strata_fallback".to_string(),
                enabled: true,
                backend: JudgeBackendConfig::Local {
                    base_url: req.local_judge_base_url.trim().to_string(),
                    model: req.local_judge_model.trim().to_string(),
                    max_output_tokens: 32_768,
                    protocol: local_proto,
                },
            });
        }

        self.persist_config_snapshot(&next_cfg)?;
        let dto = self.build_jev_config_dto(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(dto)
    }

    // ---- v0.4 Phase 14-16 Commands ----

    pub fn upsert_judge_entry(
        &self,
        req: UpsertJudgeEntryRequest,
    ) -> anyhow::Result<Vec<JudgeChainItemDto>> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            anyhow::bail!("judge entry name cannot be empty");
        }
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let entry = match req.kind.trim() {
            "general_llm" => {
                let group = if req.routing_group.trim().is_empty() {
                    req.model.trim().to_string()
                } else {
                    req.routing_group.trim().to_string()
                };
                if group.is_empty() {
                    anyhow::bail!("general_llm judge requires routing_group");
                }
                JudgeChainEntry {
                    name: name.clone(),
                    enabled: req.enabled,
                    backend: JudgeBackendConfig::GeneralLlm {
                        routing_group: group,
                        use_server_json_schema: false,
                        max_output_tokens: req.max_output_tokens.max(512),
                        cross_vote: req.cross_vote,
                    },
                }
            }
            "local" => {
                let base_url = req.api_url.trim().trim_end_matches('/').to_string();
                if base_url.is_empty() {
                    anyhow::bail!("local judge requires base_url");
                }
                let protocol = if req.protocol.trim() == "local_system_one" {
                    LocalJudgeProtocol::LocalSystemOne
                } else {
                    LocalJudgeProtocol::OpenAiCompat
                };
                JudgeChainEntry {
                    name: name.clone(),
                    enabled: req.enabled,
                    backend: JudgeBackendConfig::Local {
                        base_url,
                        model: req.model.trim().to_string(),
                        max_output_tokens: req.max_output_tokens.max(512),
                        protocol,
                    },
                }
            }
            _ => {
                let api_url = req.api_url.trim().trim_end_matches('/').to_string();
                if api_url.is_empty() {
                    anyhow::bail!("typesafe_jev requires api_url");
                }
                let slot = format!("judge_{}_api_key", name.replace(['-', ' '], "_"));
                let key_ref = if let Some(raw) = req
                    .api_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.gateway.secrets.set_secret(&slot, raw)?;
                    format!("secret://{slot}")
                } else if let Some(existing_ref) = req
                    .api_key_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    existing_ref.to_string()
                } else {
                    format!("secret://{slot}")
                };
                if req.enabled {
                    next_cfg.judge.online_jev_enabled = true;
                }
                next_cfg.judge.jev_api_url = api_url.clone();
                JudgeChainEntry {
                    name: name.clone(),
                    enabled: req.enabled,
                    backend: JudgeBackendConfig::TypeSafeJev {
                        api_url,
                        model: if req.model.trim().is_empty() {
                            "jev-latest".to_string()
                        } else {
                            req.model.trim().to_string()
                        },
                        api_key_ref: key_ref,
                    },
                }
            }
        };

        if let Some(pos) = next_cfg.judge.chain.iter().position(|e| e.name == name) {
            next_cfg.judge.chain[pos] = entry;
        } else {
            next_cfg.judge.chain.push(entry);
        }

        self.persist_config_snapshot(&next_cfg)?;
        let out = self.build_judge_chain_items(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub fn delete_judge_entry(&self, name: &str) -> anyhow::Result<Vec<JudgeChainItemDto>> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let before = next_cfg.judge.chain.len();
        next_cfg.judge.chain.retain(|e| e.name != name);
        if next_cfg.judge.chain.len() == before {
            anyhow::bail!("judge entry '{name}' not found");
        }
        self.persist_config_snapshot(&next_cfg)?;
        let out = self.build_judge_chain_items(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub fn reorder_judge_chain(
        &self,
        ordered_names: Vec<String>,
    ) -> anyhow::Result<Vec<JudgeChainItemDto>> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut remaining = std::mem::take(&mut next_cfg.judge.chain);
        let mut reordered = Vec::with_capacity(remaining.len());
        for wanted in ordered_names {
            if let Some(pos) = remaining.iter().position(|e| e.name == wanted) {
                reordered.push(remaining.remove(pos));
            }
        }
        reordered.extend(remaining);
        next_cfg.judge.chain = reordered;
        self.persist_config_snapshot(&next_cfg)?;
        let out = self.build_judge_chain_items(&next_cfg);
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub async fn test_judge_entry(&self, name: &str) -> anyhow::Result<JudgeConnectivityResultDto> {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let entry = cfg
            .judge
            .chain
            .iter()
            .find(|e| e.name == name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("judge entry '{name}' not found"))?;
        let started = Instant::now();

        let sample_req = JudgeRequest {
            hypothesis: "Simulated JEV HardGate verification check".to_string(),
            success_criteria: "Baseline HTTP 200 vs Attack regex delta confirmed".to_string(),
            evidence_path: "artifacts/selftest.txt".to_string(),
            command_evidence: Some(CommandEvidence {
                command: "handler-selftest --probe baseline-vs-attack".to_string(),
                exit_code: Some(0),
                timed_out: false,
                output_preview: "status=200 len=128 diff=verified".to_string(),
                expected_regex: None,
            }),
            http_diff: Some(HttpDiffEvidence {
                baseline: HttpObservation {
                    status_code: 200,
                    body_len: 32,
                    duration_ms: 12.0,
                    body_sha256: "00".repeat(32),
                    body_snippet: "ok".to_string(),
                    regex_matched: false,
                },
                attack: HttpObservation {
                    status_code: 500,
                    body_len: 128,
                    duration_ms: 28.0,
                    body_sha256: "11".repeat(32),
                    body_snippet: "sql syntax error".to_string(),
                    regex_matched: true,
                },
                status_changed: true,
                length_delta: 96,
                latency_delta_ms: 16.0,
                similarity_ratio: 0.25,
                gate_hint: Some("strong_diff".to_string()),
            }),
        };
        let hard_gate_sample = HardGateValidator::default().evaluate_deterministic(&sample_req);
        let sim_preview = match hard_gate_sample {
            Ok(HardGateOutcome::Ambiguous { reason }) => {
                format!("HardGate -> Ambiguous ({reason})")
            }
            Ok(HardGateOutcome::Decided(verdict)) => {
                format!("HardGate -> Decided ({verdict:?})")
            }
            Err(err) => format!("HardGate -> Err ({err})"),
        };

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;

        match entry.backend {
            JudgeBackendConfig::TypeSafeJev {
                api_url,
                model,
                api_key_ref,
            } => {
                let api_key = resolve_secret_ref(&api_key_ref, self.gateway.secrets.as_ref())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if api_key.is_empty() && !is_loopback_url(&api_url) {
                    return Ok(JudgeConnectivityResultDto {
                        name: entry.name,
                        kind: "type_safe_jev".to_string(),
                        reachable: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        verdict_sample: Some(sim_preview),
                        error: Some(format!(
                            "未配置有效 TypeSafe JEV API Key ({api_key_ref})，请点击编辑填写 jv_live_... 密钥"
                        )),
                    });
                }

                let jev = TypeSafeJevJudge::with_model(
                    &entry.name,
                    &api_url,
                    if model.trim().is_empty() {
                        "jev-latest"
                    } else {
                        model.trim()
                    },
                    api_key,
                    true,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                    10,
                )?;

                match jev.evaluate_decision(&sample_req).await {
                    Ok((decision, _source)) => Ok(JudgeConnectivityResultDto {
                        name: entry.name,
                        kind: "type_safe_jev".to_string(),
                        reachable: true,
                        latency_ms: started.elapsed().as_millis() as u64,
                        verdict_sample: Some(format!(
                            "POST 200 | noul={:.2} score={:.1} choice={:?} | {}",
                            decision.noul, decision.score, decision.choice, sim_preview
                        )),
                        error: None,
                    }),
                    Err(err) => Ok(JudgeConnectivityResultDto {
                        name: entry.name,
                        kind: "type_safe_jev".to_string(),
                        reachable: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        verdict_sample: Some(sim_preview),
                        error: Some(err.to_string()),
                    }),
                }
            }
            JudgeBackendConfig::GeneralLlm { routing_group, .. } => {
                let normalized_group = self
                    .gateway
                    .router
                    .resolve_group_name(&routing_group)
                    .unwrap_or_else(|| {
                        let trimmed = routing_group.trim();
                        trimmed
                            .strip_prefix("group/")
                            .or_else(|| trimmed.strip_prefix("gateway/"))
                            .unwrap_or(trimmed)
                            .to_string()
                    });
                let grp = cfg.agent_groups.get(&normalized_group);
                let first_provider = grp.and_then(|g| {
                    g.members
                        .iter()
                        .find_map(|m| cfg.providers.get(&m.provider))
                });
                if let Some(provider) = first_provider {
                    let url = format!("{}/models", provider.base_url.trim_end_matches('/'));
                    let mut req = client.get(&url);
                    if let Ok(tok) =
                        resolve_secret_ref(provider.effective_key_ref(), self.gateway.secrets.as_ref())
                    {
                        let tok = tok.trim();
                        if !tok.is_empty() && tok != "local-no-key" {
                            req = req.bearer_auth(tok);
                        }
                    }
                    match req.send().await {
                        Ok(resp) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "general_llm".to_string(),
                            reachable: resp.status().is_success(),
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(format!(
                                "{normalized_group} HTTP {} | {}",
                                resp.status().as_u16(),
                                sim_preview
                            )),
                            error: if resp.status().is_success() {
                                None
                            } else {
                                Some(format!("HTTP {}", resp.status()))
                            },
                        }),
                        Err(err) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "general_llm".to_string(),
                            reachable: false,
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(sim_preview),
                            error: Some(err.to_string()),
                        }),
                    }
                } else {
                    Ok(JudgeConnectivityResultDto {
                        name: entry.name,
                        kind: "general_llm".to_string(),
                        reachable: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        verdict_sample: Some(sim_preview),
                        error: Some(format!("routing group '{routing_group}' has no provider")),
                    })
                }
            }
            JudgeBackendConfig::Local {
                base_url,
                model,
                protocol,
                ..
            } => {
                if protocol == LocalJudgeProtocol::LocalSystemOne {
                    let jev = TypeSafeJevJudge::with_model(
                        &entry.name,
                        &base_url,
                        if model.trim().is_empty() {
                            "jev-latest"
                        } else {
                            model.trim()
                        },
                        "local-no-key",
                        true,
                        cfg.judge.confirm_threshold,
                        cfg.judge.verify_threshold,
                        8,
                    )?;
                    match jev.evaluate_decision(&sample_req).await {
                        Ok((decision, _)) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "local".to_string(),
                            reachable: true,
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(format!(
                                "POST 200 | noul={:.2} score={:.1} choice={:?} | {}",
                                decision.noul, decision.score, decision.choice, sim_preview
                            )),
                            error: None,
                        }),
                        Err(err) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "local".to_string(),
                            reachable: false,
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(sim_preview),
                            error: Some(err.to_string()),
                        }),
                    }
                } else {
                    let url = format!("{}/models", base_url.trim_end_matches('/'));
                    match client.get(&url).send().await {
                        Ok(resp) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "local".to_string(),
                            reachable: resp.status().is_success(),
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(format!(
                                "HTTP {} | {}",
                                resp.status().as_u16(),
                                sim_preview
                            )),
                            error: if resp.status().is_success() {
                                None
                            } else {
                                Some(format!("HTTP {}", resp.status()))
                            },
                        }),
                        Err(err) => Ok(JudgeConnectivityResultDto {
                            name: entry.name,
                            kind: "local".to_string(),
                            reachable: false,
                            latency_ms: started.elapsed().as_millis() as u64,
                            verdict_sample: Some(sim_preview),
                            error: Some(err.to_string()),
                        }),
                    }
                }
            }
        }
    }

}

fn secret_inventory_path(brain_db_path: &Path) -> PathBuf {
    brain_db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.handler"))
        .join("secret_inventory.json")
}

fn load_secret_inventory(brain_db_path: &Path) -> BTreeMap<String, String> {
    let path = secret_inventory_path(brain_db_path);
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<BTreeMap<String, String>>(&raw) {
            return parsed;
        }
    }
    BTreeMap::new()
}

fn save_secret_inventory(brain_db_path: &Path, inv: &BTreeMap<String, String>) {
    let path = secret_inventory_path(brain_db_path);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(inv) {
        let _ = fs::write(path, raw);
    }
}


fn updater_settings_path(brain_db_path: &Path) -> PathBuf {
    brain_db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.handler"))
        .join("updater_settings.json")
}

fn load_updater_settings(brain_db_path: &Path) -> UpdaterSettingsDto {
    let path = updater_settings_path(brain_db_path);
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<UpdaterSettingsDto>(&raw) {
            return parsed;
        }
    }
    UpdaterSettingsDto::default()
}

fn save_updater_settings(brain_db_path: &Path, settings: &UpdaterSettingsDto) -> anyhow::Result<()> {
    let path = updater_settings_path(brain_db_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_string_pretty(settings)?)?;
    Ok(())
}

pub fn parse_semver_tuple(raw: &str) -> (u64, u64, u64) {
    let clean = raw.trim().trim_start_matches('v').split('-').next().unwrap_or("");
    let mut parts = clean.split('.');
    let major = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    (major, minor, patch)
}

fn apply_mirror_prefix(url: &str, mirror_prefix: &str) -> String {
    let p = mirror_prefix.trim();
    if p.is_empty() {
        url.to_string()
    } else if p.ends_with('/') {
        format!("{p}{url}")
    } else {
        format!("{p}/{url}")
    }
}

const UPDATE_REPO_SLUG: &str = "RockeyRoc/Handler";
const DEFAULT_GH_MIRROR_FALLBACK: &str = "https://ghfast.top/";

fn build_update_check_result(
    current_version: &str,
    latest_version: &str,
    notes: Option<String>,
    download_url: Option<String>,
    asset_name: Option<String>,
    html_url: Option<String>,
) -> UpdateCheckResultDto {
    let clean_tag = latest_version.trim().trim_start_matches('v').to_string();
    if clean_tag.is_empty() {
        return UpdateCheckResultDto {
            status: "up_to_date".to_string(),
            skipped_offline: false,
            current_version: current_version.to_string(),
            latest_version: Some(current_version.to_string()),
            release_notes: notes,
            download_url: None,
            asset_name: None,
            html_url,
            message: format!("当前已是最新版本 (v{current_version})。"),
        };
    }
    let is_newer = parse_semver_tuple(&clean_tag) > parse_semver_tuple(current_version);
    if is_newer {
        UpdateCheckResultDto {
            status: "update_available".to_string(),
            skipped_offline: false,
            current_version: current_version.to_string(),
            latest_version: Some(clean_tag.clone()),
            release_notes: notes,
            download_url,
            asset_name,
            html_url,
            message: format!("发现新版本 v{clean_tag}，可立即下载更新。"),
        }
    } else {
        UpdateCheckResultDto {
            status: "up_to_date".to_string(),
            skipped_offline: false,
            current_version: current_version.to_string(),
            latest_version: Some(clean_tag),
            release_notes: notes,
            download_url,
            asset_name,
            html_url,
            message: format!("当前已是最新版本 (v{current_version})。"),
        }
    }
}

fn default_release_asset_for_tag(tag_or_ver: &str, mirror_prefix: &str) -> (String, String, String) {
    let clean_ver = tag_or_ver.trim().trim_start_matches('v');
    let tag = format!("v{clean_ver}");
    let asset_name = if cfg!(windows) {
        format!("Handler_{clean_ver}_x64-setup.exe")
    } else {
        "handler-cli-linux-x64.tar.gz".to_string()
    };
    let raw_dl = format!(
        "https://github.com/{UPDATE_REPO_SLUG}/releases/download/{tag}/{asset_name}"
    );
    let html_url = format!("https://github.com/{UPDATE_REPO_SLUG}/releases/tag/{tag}");
    (
        asset_name,
        apply_mirror_prefix(&raw_dl, mirror_prefix),
        html_url,
    )
}

fn extract_tag_from_release_url(url: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let idx = url.find(marker)?;
    let tail = &url[idx + marker.len()..];
    let raw = tail
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('v');
    if raw.is_empty() || !raw.chars().any(|c| c.is_ascii_digit()) {
        None
    } else {
        Some(raw.to_string())
    }
}

fn pick_release_asset_from_api(assets: &[serde_json::Value]) -> Option<&serde_json::Value> {
    if cfg!(windows) {
        assets
            .iter()
            .find(|a| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .ends_with("-setup.exe")
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .ends_with("_portable.exe")
                })
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    let name = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
                    name.ends_with(".exe") || name.ends_with(".zip")
                })
            })
    } else {
        assets.iter().find(|a| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .ends_with(".tar.gz")
        })
    }
}

fn build_github_url_candidates(raw_url: &str, mirror_prefix: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let trimmed = mirror_prefix.trim();
    if !trimmed.is_empty() {
        urls.push(apply_mirror_prefix(raw_url, trimmed));
        urls.push(raw_url.to_string());
    } else {
        urls.push(raw_url.to_string());
        urls.push(apply_mirror_prefix(raw_url, DEFAULT_GH_MIRROR_FALLBACK));
    }
    urls
}

async fn fetch_release_via_latest_json(
    client: &reqwest::Client,
    settings: &UpdaterSettingsDto,
    current_version: &str,
) -> Result<UpdateCheckResultDto, String> {
    let raw_url = format!(
        "https://github.com/{UPDATE_REPO_SLUG}/releases/latest/download/latest.json"
    );
    let mut last_err = String::new();
    for url in build_github_url_candidates(&raw_url, &settings.mirror_prefix) {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let val: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("解析 latest.json 失败: {e}"))?;
                let ver = val["version"]
                    .as_str()
                    .or_else(|| val["tag_name"].as_str())
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches('v')
                    .to_string();
                if ver.is_empty() {
                    last_err = "latest.json 缺少 version 字段".to_string();
                    continue;
                }
                let notes = val["notes"].as_str().map(ToString::to_string);
                let (asset_name, dl_url, html_url) =
                    default_release_asset_for_tag(&ver, &settings.mirror_prefix);
                return Ok(build_update_check_result(
                    current_version,
                    &ver,
                    notes,
                    Some(dl_url),
                    Some(asset_name),
                    Some(html_url),
                ));
            }
            Ok(resp) => {
                last_err = format!("latest.json 返回 {}", resp.status());
            }
            Err(e) => {
                last_err = format!("latest.json 请求失败: {e}");
            }
        }
    }
    Err(last_err)
}

async fn fetch_release_via_latest_redirect(
    client: &reqwest::Client,
    settings: &UpdaterSettingsDto,
    current_version: &str,
) -> Result<UpdateCheckResultDto, String> {
    let raw_url = format!("https://github.com/{UPDATE_REPO_SLUG}/releases/latest");
    let mut last_err = String::new();
    for url in build_github_url_candidates(&raw_url, &settings.mirror_prefix) {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let final_url = resp.url().as_str().to_string();
                if let Some(ver) = extract_tag_from_release_url(&final_url) {
                    let (asset_name, dl_url, html_url) =
                        default_release_asset_for_tag(&ver, &settings.mirror_prefix);
                    return Ok(build_update_check_result(
                        current_version,
                        &ver,
                        None,
                        Some(dl_url),
                        Some(asset_name),
                        Some(html_url),
                    ));
                }
                last_err = "未在 Releases 重定向地址中识别到版本标签".to_string();
            }
            Ok(resp) => {
                last_err = format!("releases/latest 返回 {}", resp.status());
            }
            Err(e) => {
                last_err = format!("releases/latest 请求失败: {e}");
            }
        }
    }
    Err(last_err)
}

async fn fetch_release_via_github_api(
    client: &reqwest::Client,
    settings: &UpdaterSettingsDto,
    current_version: &str,
    prerelease: bool,
) -> Result<UpdateCheckResultDto, String> {
    let api_url = if prerelease {
        format!("https://api.github.com/repos/{UPDATE_REPO_SLUG}/releases?per_page=5")
    } else {
        format!("https://api.github.com/repos/{UPDATE_REPO_SLUG}/releases/latest")
    };
    let mut req = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Ok(token) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN")) {
        let t = token.trim();
        if !t.is_empty() {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("GitHub API 请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API 返回状态 {}", resp.status()));
    }
    let json_val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub Release 元数据失败: {e}"))?;
    let release_obj = if json_val.is_array() {
        json_val
            .as_array()
            .and_then(|arr| arr.first())
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    } else {
        json_val
    };
    let tag = release_obj["tag_name"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_start_matches('v')
        .to_string();
    let html_url = release_obj["html_url"].as_str().map(ToString::to_string);
    let notes = release_obj["body"].as_str().map(ToString::to_string);
    let picked_asset = release_obj["assets"]
        .as_array()
        .and_then(|assets| pick_release_asset_from_api(assets));
    let raw_dl = picked_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(|u| apply_mirror_prefix(u, &settings.mirror_prefix));
    let asset_name = picked_asset
        .and_then(|a| a["name"].as_str())
        .map(ToString::to_string);
    Ok(build_update_check_result(
        current_version,
        &tag,
        notes,
        raw_dl,
        asset_name,
        html_url,
    ))
}

fn default_changelog_markdown() -> &'static str {
    "## v0.6.1 (2026-12-11)\n\
    - JEV 双轨防线与输入栏权限选择器（🔒 请求批准 / 🛡️ JEV 裁决 / ⚠️ Turbo），Track-B 15s 超时自动降级人工审批，Track-A 反幻觉与能力提取全模式常开\n\
    - 右侧 Docked 6 标签工作台（概览 / 文件 / 攻击图 / 终端 / 子智能体 / 后台任务），彻底消除全屏抽屉遮罩\n\
    - Windows Docker PTY 修复：严格解析 docker.exe、自动剥离 \\\\?\\ UNC 卷挂载前缀、2.5s Daemon/镜像预检与一键拉取引导\n\
    - 多跳因果 TDG 攻击图（4–8 层真实因果图 + 点击下钻）、全局单调递增步骤流与双层「能力背包 + 已证实战果」面板\n\
    - 异步可取消 GitHub 技能拉取（单文件 registry/raw 优先 + 并发限流 + 镜像回退 + 离线快照）与 6 维模型参数持久化\n\
    - 抗限流多级版本更新检查（优先直拉 latest.json 与 Releases 重定向，彻底解决 GitHub API 403 限流）\n\n\
    ## v0.6.0 (2026-12-10)\n\
    - Windows 优先与动态 WSL-as-Host 主机池（PowerShell / Cmd / GitBash 三态终端、UTF-16LE 解析、Connect on launch 仅连接已运行发行版）\n\
    - Rust 原生知识库 MCP（`kb_search`/`kb_read`/`kb_create`/`kb_update`/`kb_delete`/`kb_rebuild_index`）+ 13 方向自动初始化与外部知识库热挂载\n\
    - 3 层 KV-Cache 提示词 + `Read`/`Write`/`Edit`/`Glob`/`Grep` 专有工具 + `PreToolUse` 内联权限审批卡片 + Multi-Agent Shared Memory（防幻觉门禁与 `[[slug]]` 双向图扩散）\n\
    - 真四模式执行引擎（`Quick`/`Solo`/`MasterWorker`+Observer/`Cluster` DAG 决策门禁）、`sapper-v2` `/v1/messages` 协议桥与 `handler-cli orchestration`\n\
    - 38 个 Apache-2.0 内嵌技能、右上角 `Overview` 浮层 + 懒加载子智能体抽屉、`motion` 4 层动画（`animate-none!` 极速模式切换）与防白屏启动\n\n\
    ## v0.5.4 (2026-12-10)\n\
    - 修复独立安装版与 GitHub Release 未启用 `custom-protocol` 导致无法脱离开发服务器加载前端的问题\n\
    - 内嵌默认 `handler.toml` 与 `prompts/*.md` 模板：首次在空白电脑运行免配置自动生成 `~/.handler/`，并写入 `~/.handler/startup_error.log` 启动故障日志\n\
    - 修复 `scripts/install_local.ps1` 在 Windows NTFS 大小写不敏感目录下 `handler.exe` 与 `Handler.exe` 互相覆盖问题（拆分为 `handler-cli.exe` 与 `Handler.exe`）\n\n\
    ## v0.5.3 (2026-12-10)\n\
    - 修复 `handler-swarm` tmux 通道并发竞争：创建会话时通过 `new-session -d -P -F '#{pane_pid}'` 原子返回 PID，彻底消除短命令 `pane_pid=None` 失败\n\
    - 全仓消除生产代码 `Mutex.lock().unwrap()` 中毒崩溃并移除硬编码开发者个人路径；拆分 `state` 模块结构并加固命令安全黑名单守卫\n\
    - 主机 PTY 终端过滤 VT100 DA / OSC / 启动 CPR 探针应答序列与 ConPTY 初始清屏，彻底消除 `[?1;2cS` 乱码残留\n\
    - 执行超时上限升级：默认单次执行 `120s`，`run_shell` 支持 `timeout_secs` 参数（10–600s）；上下文环形弹窗改为点击固定不随鼠标移出关闭\n\
    - 研究图谱重构为 CTF Writeup 里程碑树：新增 `record_wp_step` 工具与自动阶段推进卡片，告别 53 步单节点堆积\n\
    - 多会话独立与并行重构：「+ 新任务」隔离为独立会话（不污染项目工作区），各标签页独立运行态与取消控制，且按会话隔离标靶与研究目标；新增 `scripts/clean_workspace.ps1` 一键瘦身构建缓存\n\n\
    ## v0.5.2 (2026-12-07)\n\
    - 修复团队空间浮动菜单被侧边栏裁切、空间标题过度省略与顶栏版本标签未更新问题\n\
    - 修复 Windows Host 系统遥测（CPU/内存/磁盘/运行时间）UTF-8 与 PowerShell 变量解析错误\n\
    - 「主机」页面终端升级为真 ConPTY / WSL2 / SSH 交互式 PTY + xterm.js 终端（支持 Tab 补全、历史键、Ctrl+C、清屏与重启，跨主机切换保留活会话）\n\n\
    ## v0.5.1 (2026-12-07)\n\
    - 零黑框后台进程执行：全仓统一 `CREATE_NO_WINDOW` 子进程构造器，彻底消除 Windows 瞬闪黑框\n\
    - 三级记忆引擎与真实活跃 Token 计数：L1 `session_messages` + L2 `core_state_blocks` + L3 `agent_messages`，修复上下文环形图虚高与自动压缩实时推送\n\
    - 持久 Shell 池（<20ms）与「主机」管理中心：WSL2 Kali / Windows / SSH 远程主机、DPAPI 私钥托管、`~/.ssh/config` 同步与交互终端\n\
    - CyberStrike 自治驱动与四大模式分化：Anti-Premature-Stop 反早退守卫、三连卡死变轨、JEV 三触发仲裁与 Fast/Solo/MasterWorker/Swarm 分化\n\
    - 非侵入式双模式接线：`env_isolated` 隔离环境变量（默认）与 `global_takeover` 一键接管 + `agent_stash.json` 无损还原及漂移检测\n\
    - 简洁里程碑研究树 + 执行轨迹抽屉 + React StrictMode 监听防重与流合并去重\n\n\
    ## v0.5.0 (2026-12-06)\n\
    - 首屏极简化：左对齐问候 + 不对称 Bento 三卡片 + 贴底 Composer\n\
    - 思维与步骤流：可折叠深度思考 + 自然语言阶段播报 + 分组步骤胶囊 + 接地 Markdown 报告\n\
    - 上下文可视化与图谱锚定式无损压缩：Composer SVG 环形进度 + SQLite `CompactionAnchor`\n\
    - 右侧抽屉「总览」五组手风琴（用量 / 战果与能力 / 步骤 / 交付物 / 子智能体）\n\
    - 「路由与脱敏」实战重构：路由组完整 CRUD、DPAPI 密钥资产清单、分类脱敏矩阵\n\
    - 「设置 → 关于」与断网锁安全更新检查 + Apache-2.0 正式开源发布与独立部署解耦\n\n\
    ## v0.4.0\n\
    - H 脑盾品牌视觉体系、Sapper-v2 统一多 Agent 网关、武器库重做与 SkillOpt-Sleep\n"
}

#[cfg(test)]
mod updater_tests {
    use super::*;

    #[test]
    fn extract_tag_from_release_redirect_url_parses_semver() {
        assert_eq!(
            extract_tag_from_release_url(
                "https://github.com/RockeyRoc/Handler/releases/tag/v0.6.1"
            )
            .as_deref(),
            Some("0.6.1")
        );
        assert_eq!(
            extract_tag_from_release_url(
                "https://ghfast.top/https://github.com/RockeyRoc/Handler/releases/tag/v0.6.2?foo=1"
            )
            .as_deref(),
            Some("0.6.2")
        );
        assert_eq!(
            extract_tag_from_release_url("https://github.com/RockeyRoc/Handler/releases"),
            None
        );
    }

    #[test]
    fn pick_release_asset_prefers_setup_installer_on_windows() {
        let assets = vec![
            serde_json::json!({ "name": "handler-cli-windows-x64.zip", "browser_download_url": "https://example/cli.zip" }),
            serde_json::json!({ "name": "Handler_0.6.1_portable.exe", "browser_download_url": "https://example/portable.exe" }),
            serde_json::json!({ "name": "Handler_0.6.1_x64-setup.exe", "browser_download_url": "https://example/setup.exe" }),
            serde_json::json!({ "name": "handler-cli-linux-x64.tar.gz", "browser_download_url": "https://example/linux.tar.gz" }),
        ];
        let picked = pick_release_asset_from_api(&assets).expect("asset");
        if cfg!(windows) {
            assert_eq!(picked["name"].as_str(), Some("Handler_0.6.1_x64-setup.exe"));
        } else {
            assert_eq!(picked["name"].as_str(), Some("handler-cli-linux-x64.tar.gz"));
        }
    }

    #[test]
    fn build_github_url_candidates_applies_custom_and_fallback_mirrors() {
        let raw = "https://github.com/RockeyRoc/Handler/releases/latest/download/latest.json";
        let default_cands = build_github_url_candidates(raw, "");
        assert_eq!(default_cands.len(), 2);
        assert_eq!(default_cands[0], raw);
        assert!(default_cands[1].starts_with(DEFAULT_GH_MIRROR_FALLBACK));

        let custom_cands = build_github_url_candidates(raw, "https://mirror.example.com");
        assert_eq!(custom_cands.len(), 2);
        assert_eq!(
            custom_cands[0],
            format!("https://mirror.example.com/{raw}")
        );
        assert_eq!(custom_cands[1], raw);
    }
}


