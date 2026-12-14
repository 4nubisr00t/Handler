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
    expand_tilde, handler_home_dir, hidden_std_command, resolve_host_path_for_os,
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
    CommandEvidence, HardGateOutcome, HardGateValidator, HttpDiffEvidence, HttpObservation,
    JudgeRequest,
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
use super::lock_or_recover;
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;


use super::dto::*;
use super::DesktopState;

impl DesktopState {
    pub(super) fn collect_skill_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = vec![
            self.skills_dir.clone(),
            self.user_skills_dir.clone(),
            self.handler_home().join("skills"),
        ];
        {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            for d in cfg.skill_dir_paths() {
                dirs.push(d);
            }
        }
        let mut deduped: Vec<PathBuf> = Vec::with_capacity(dirs.len());
        let mut seen_canon: HashSet<PathBuf> = HashSet::with_capacity(dirs.len());
        for dir in dirs {
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if seen_canon.insert(canon) {
                deduped.push(dir);
            }
        }
        deduped
    }

    /// Returns the 38 Apache-2.0 built-in skills catalog with dual-env (`Windows` + `WSL`) `requires_bins` missing-tool badges.
    pub fn list_builtin_skill_catalog(&self) -> Vec<BuiltinSkillCatalogItem> {
        #[derive(Deserialize)]
        struct RegFile {
            skills: Vec<RegRow>,
        }
        #[derive(Deserialize)]
        struct RegRow {
            slug: String,
            name: String,
            category: String,
            #[serde(default)]
            requires_bins: Vec<String>,
            #[serde(default)]
            triggers: Vec<String>,
            description: String,
        }

        let parsed: RegFile =
            serde_json::from_str(crate::state::builtin_skills_data::BUILTIN_SKILLS_REGISTRY_JSON)
                .unwrap_or(RegFile { skills: Vec::new() });
        let cached_bins: HashSet<String> = crate::state::lock_or_recover(&self.cached_security_tools)
            .iter()
            .filter(|t| t.installed)
            .map(|t| t.binary.to_ascii_lowercase())
            .collect();
        let builtin_dir = self.handler_home().join("skills").join("builtin");

        parsed
            .skills
            .into_iter()
            .map(|row| {
                let mut missing = Vec::new();
                for bin in &row.requires_bins {
                    let low = bin.trim().to_ascii_lowercase();
                    if low.is_empty() {
                        continue;
                    }
                    let available = cached_bins.contains(&low)
                        || binary_in_path(bin)
                        || matches!(low.as_str(), "curl" | "python3" | "powershell");
                    if !available {
                        missing.push(bin.clone());
                    }
                }
                let installed = builtin_dir.join(&row.slug).join("SKILL.md").is_file();
                BuiltinSkillCatalogItem {
                    slug: row.slug,
                    name: row.name,
                    category: row.category,
                    description: row.description,
                    requires_bins: row.requires_bins,
                    missing_bins: missing,
                    triggers: row.triggers,
                    installed,
                    enabled: installed,
                }
            })
            .collect()
    }

    pub fn list_skills(&self, offline_only: bool) -> anyhow::Result<Vec<SkillIndexEntry>> {
        let dirs = self.collect_skill_dirs();
        let reg = SkillRegistry::scan_dirs_deduped(&dirs)?;
        let hidden = self.load_hidden_skill_slugs();
        let entries: Vec<SkillIndexEntry> = if offline_only {
            reg.list_offline_ready().into_iter().cloned().collect()
        } else {
            reg.list().to_vec()
        };
        Ok(entries
            .into_iter()
            .filter(|e| !hidden.contains(&handler_core::normalize_skill_slug(&e.meta.name)))
            .collect())
    }

    pub fn show_skill(&self, name: &str) -> anyhow::Result<LoadedSkill> {
        let dirs = self.collect_skill_dirs();
        let reg = SkillRegistry::scan_dirs_deduped(&dirs)?;
        let clean_name = handler_core::normalize_skill_slug(name);
        if let Ok(loaded) = reg.load_body(&clean_name).or_else(|_| reg.load_body(name)) {
            return Ok(loaded);
        }
        let idx = SkillsIndexStore::open(&self.skills_index_path)?;
        let rec = idx
            .get_by_name(name)?
            .ok_or_else(|| anyhow::anyhow!("skill '{name}' not found"))?;
        let one = SkillRegistry::from_entries(vec![rec.to_skill_index_entry()]);
        Ok(one.load_body(name)?)
    }

    pub fn distill_run(
        &self,
        workspace_path: &Path,
        run_id: &str,
        graph_tx: Option<&broadcast::Sender<GraphEvent>>,
    ) -> anyhow::Result<DistillRunResultDto> {
        let ws = Workspace::open(workspace_path)?;
        let mut graph_store = GraphStore::open(&ws.graph_db_path())?;
        if let Some(tx) = graph_tx {
            graph_store = graph_store.with_event_sender(tx.clone());
        }
        let graph = graph_store.load_graph(run_id)?;
        let brain = BrainStore::open(&self.brain_db_path)?;
        let ws_label = ws.root().display().to_string();
        let summary = PostMortemDistiller::distill_graph_deterministic(&brain, &graph, &ws_label)?;
        let lesson_node_ids = if summary.cards_distilled.is_empty() {
            Vec::new()
        } else {
            PostMortemDistiller::record_lesson_nodes(
                &graph_store,
                run_id,
                &summary.cards_distilled,
            )?
        };
        Ok(DistillRunResultDto {
            run_id: summary.run_id,
            confirmed_chains_found: summary.confirmed_chains_found,
            skipped_without_evidence: summary.skipped_without_evidence,
            cards: summary.cards_distilled,
            lesson_node_ids,
        })
    }

    pub fn search_brain(
        &self,
        query: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<RecalledExperience>> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        let trimmed = query.trim();
        if trimmed.is_empty() {
            let cards = brain.list_cards(None, limit.max(1))?;
            Ok(cards
                .into_iter()
                .map(|card| {
                    let score = f64::from(card.confidence);
                    RecalledExperience {
                        card,
                        score,
                        matched_via: "recent".to_string(),
                    }
                })
                .collect())
        } else {
            Ok(brain.search(trimmed, limit.max(1), false)?)
        }
    }

    pub fn export_brain_card_to_skill(
        &self,
        card_id: &str,
        skill_name: Option<String>,
        overwrite: bool,
    ) -> anyhow::Result<ExportedSkillResult> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        let offline_ready = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            cfg.runtime.mode == RunMode::OfflineSolo
        };
        let exported = export_card_to_skill(
            &brain,
            card_id,
            &SkillExportOptions {
                skill_name,
                category: None,
                offline_ready,
                overwrite,
                output_root: self.user_skills_dir.clone(),
            },
        )?;
        Ok(exported)
    }


    // ---- v0.3 Brain Lifecycle & External Agent Arsenal ----

    pub fn list_brain_cards(
        &self,
        include_retracted: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<ExperienceCard>> {
        if !self.brain_db_path.is_file() {
            return Ok(Vec::new());
        }
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(brain.list_all_cards(include_retracted, limit)?)
    }

    pub fn retract_brain_experience(
        &self,
        card_id: &str,
        reason: &str,
    ) -> anyhow::Result<ExperienceCard> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(brain.retract_card(card_id, reason)?)
    }

    pub fn restore_brain_experience(&self, card_id: &str) -> anyhow::Result<ExperienceCard> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(brain.restore_card(card_id)?)
    }

    pub fn detect_external_agents(&self) -> Vec<ExternalAgentStatusDto> {
        let disabled = self.disabled_external_agents.lock().unwrap_or_else(|e| e.into_inner());
        let bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
        let custom = self.custom_external_agents.lock().unwrap_or_else(|e| e.into_inner());
        let versions = self.cached_agent_versions.lock().unwrap_or_else(|e| e.into_inner());
        let gw_listen = self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let endpoint = format!("http://{gw_listen}/v1");

        // Curated 11 CLI agents for Handler Unified Gateway injection (CLI-first, zero clutter).
        let mut specs: Vec<(&str, &str, &str, &str, Vec<&str>, &str, bool)> = vec![
            ("codex", "Codex CLI", "codex", "host", vec!["code_audit", "pwn"], "full_gateway", false),
            ("claude", "Claude Code CLI", "claude", "host", vec!["code_audit", "web"], "full_gateway", false),
            ("cyberstrike", "CyberStrike", "cyberstrike", "host", vec!["recon", "web", "100_skills"], "full_gateway", false),
            ("grok", "Grok", "grok", "host", vec!["code_audit", "web", "exploit"], "full_gateway", false),
            ("antigravity_cli", "Antigravity CLI", "agy", "host", vec!["agent", "code_audit"], "full_gateway", false),
            ("opencode", "OpenCode", "opencode", "host", vec!["recon", "exploit"], "full_gateway", false),
            ("vscode", "VS Code", "code", "host", vec!["cli", "editor"], "full_gateway", false),
            ("openclaw", "OpenClaw", "openclaw", "host", vec!["automation"], "full_gateway", false),
            ("pi", "Pi", "pi", "host", vec!["code_audit", "exploit"], "full_gateway", false),
            ("hermes", "Hermes", "hermes", "host", vec!["agent", "automation"], "full_gateway", false),
            ("deepseek_harness", "DeepSeek Harness", "deepseek-harness", "host", vec!["reasoning", "exploit"], "full_gateway", false),
        ];

        let mut query_bins: Vec<&str> = specs.iter().map(|s| s.2).collect();
        for ca in custom.iter() {
            query_bins.push(ca.binary.as_str());
        }
        let host_installed_set = scan_binaries_in_path(&query_bins);
        let mut wsl_installed_set = HashSet::new();
        // Probe WSL2 Kali as fallback for any CLI agent not installed on Windows host PATH (60s cached).
        if cfg!(windows) {
            let wsl_distro = lock_or_recover(&self.config).shell.wsl_distro.clone();
            let mut wsl_bins: Vec<&str> = specs
                .iter()
                .filter(|s| {
                    !matches!(s.0, "vscode" | "jetbrains_air" | "antigravity" | "claude_desktop")
                        && !host_installed_set.contains(s.2)
                })
                .map(|s| s.2)
                .collect();
            for ca in custom.iter() {
                if !host_installed_set.contains(ca.binary.as_str()) {
                    wsl_bins.push(ca.binary.as_str());
                }
            }
            if !wsl_bins.is_empty() {
                wsl_installed_set = scan_binaries_in_wsl(&wsl_distro, &wsl_bins);
            }
        }

        let handler_home = self.handler_home();
        let user_home = &self.user_home_dir;
        let stash = crate::agent_wiring::load_agent_stash(&handler_home);
        let orch_db = self.orchestration_db_path();
        let cap_store = if orch_db.is_file() {
            handler_store::GraphStore::open(&orch_db).ok()
        } else {
            None
        };
        let mut out = Vec::with_capacity(specs.len() + custom.len());
        for (id, label, binary, env, tags, cap, is_custom) in specs.drain(..) {
            let on_host = host_installed_set.contains(binary);
            let on_wsl = wsl_installed_set.contains(binary);
            let installed = on_host || on_wsl;
            let resolved_env = if on_host {
                "host"
            } else if on_wsl {
                "wsl_kali"
            } else {
                env
            };
            let enabled = !disabled.contains(id);
            let binding = bindings.get(id);
            // H-02: Never infer full capability solely from preset `full_gateway` + installed.
            let gateway_bound = binding.map(|b| b.bound).unwrap_or(false);
            let wiring_mode = binding
                .and_then(|b| b.wiring_mode.clone())
                .unwrap_or_else(|| "env_isolated".to_string());
            let bound_model = binding.and_then(|b| b.model.clone());
            let snippet = build_agent_gateway_snippet(id, &endpoint, bound_model.as_deref());
            let drift = crate::agent_wiring::probe_agent_drift_with_stash(
                id,
                installed,
                &wiring_mode,
                gateway_bound,
                &endpoint,
                &stash,
                user_home,
            );
            let obs_version = versions.get(id).cloned();
            let is_ephemeral = matches!(id, "codex" | "grok");
            let mut matrix = cap_store
                .as_ref()
                .and_then(|s| s.get_external_agent_capability(id).ok().flatten())
                .unwrap_or_else(|| {
                    handler_core::ExternalAgentCapabilityMatrix::unknown_for(
                        installed,
                        obs_version.clone(),
                        is_ephemeral,
                    )
                });
            matrix.installed = installed;
            matrix.routed =
                gateway_bound || matches!(drift.drift_status.as_str(), "wired" | "env_isolated");
            if is_ephemeral {
                matrix.session_profile = "ephemeral".to_string();
                matrix.supports_session_resume = false;
            }
            if !installed {
                matrix.authenticated = handler_core::CapabilityProbeState::Unsupported;
                matrix.verified = handler_core::CapabilityProbeState::Unknown;
            }
            matrix.invalidate_if_version_changed(obs_version.as_deref());
            out.push(ExternalAgentStatusDto {
                id: id.to_string(),
                label: label.to_string(),
                binary: binary.to_string(),
                installed,
                enabled,
                exec_env: resolved_env.to_string(),
                specialties: tags.into_iter().map(ToString::to_string).collect(),
                gateway_capability: cap.to_string(),
                gateway_bound,
                bound_model,
                gateway_endpoint: endpoint.clone(),
                config_snippet: snippet,
                version: obs_version,
                is_custom,
                wiring_mode,
                drift_status: drift.drift_status,
                has_stash: drift.has_stash,
                magpie_detected: drift.magpie_detected,
                config_path: drift.config_path,
                install_command: drift.install_command,
                capability_matrix: Some(matrix),
            });
        }

        for ca in custom.iter() {
            // Skip stale custom typo aliases (e.g. `gork`) that collide with built-in CLI specs.
            if matches!(
                ca.id.to_ascii_lowercase().as_str(),
                "gork" | "grok" | "claude" | "codex" | "cyberstrike"
            ) {
                continue;
            }
            let on_host = host_installed_set.contains(ca.binary.as_str());
            let on_wsl = wsl_installed_set.contains(ca.binary.as_str());
            let installed = on_host || on_wsl;
            let resolved_env = if on_host {
                "host".to_string()
            } else if on_wsl {
                "wsl_kali".to_string()
            } else {
                ca.exec_env.clone()
            };
            let enabled = !disabled.contains(&ca.id);
            let binding = bindings.get(&ca.id);
            let gateway_bound = binding.map(|b| b.bound).unwrap_or(false);
            let wiring_mode = binding
                .and_then(|b| b.wiring_mode.clone())
                .unwrap_or_else(|| "env_isolated".to_string());
            let bound_model = binding.and_then(|b| b.model.clone());
            let snippet = build_agent_gateway_snippet(&ca.id, &endpoint, bound_model.as_deref());
            let drift = crate::agent_wiring::probe_agent_drift_with_stash(
                &ca.id,
                installed,
                &wiring_mode,
                gateway_bound,
                &endpoint,
                &stash,
                user_home,
            );
            let obs_version = versions.get(&ca.id).cloned();
            let mut matrix = cap_store
                .as_ref()
                .and_then(|s| s.get_external_agent_capability(&ca.id).ok().flatten())
                .unwrap_or_else(|| {
                    handler_core::ExternalAgentCapabilityMatrix::unknown_for(
                        installed,
                        obs_version.clone(),
                        false,
                    )
                });
            matrix.installed = installed;
            matrix.routed =
                gateway_bound || matches!(drift.drift_status.as_str(), "wired" | "env_isolated");
            matrix.invalidate_if_version_changed(obs_version.as_deref());
            out.push(ExternalAgentStatusDto {
                id: ca.id.clone(),
                label: ca.label.clone(),
                binary: ca.binary.clone(),
                installed,
                enabled,
                exec_env: resolved_env,
                specialties: ca.specialties.clone(),
                gateway_capability: "full_gateway".to_string(),
                gateway_bound,
                bound_model,
                gateway_endpoint: endpoint.clone(),
                config_snippet: snippet,
                version: obs_version,
                is_custom: true,
                wiring_mode,
                drift_status: drift.drift_status,
                has_stash: drift.has_stash,
                magpie_detected: drift.magpie_detected,
                config_path: drift.config_path,
                install_command: drift.install_command,
                capability_matrix: Some(matrix),
            });
        }
        out
    }

    pub fn toggle_external_agent(&self, agent_id: &str, enabled: bool) -> Vec<ExternalAgentStatusDto> {
        let handler_home = self.handler_home();
        if !enabled {
            let _ = crate::agent_wiring::disconnect_and_restore_agent(
                agent_id,
                &handler_home,
                &self.user_home_dir,
            );
        }
        {
            let mut disabled = self.disabled_external_agents.lock().unwrap_or_else(|e| e.into_inner());
            if enabled {
                disabled.remove(agent_id);
            } else {
                disabled.insert(agent_id.to_string());
            }
        }
        let reapply_takeover = {
            let mut bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
            let entry = bindings.entry(agent_id.to_string()).or_default();
            entry.enabled = Some(enabled);
            if !enabled {
                entry.bound = false;
                None
            } else if entry.bound && entry.wiring_mode.as_deref() == Some("global_takeover") {
                Some(entry.model.clone())
            } else {
                None
            }
        };
        if let Some(bound_model) = reapply_takeover {
            let endpoint = format!(
                "http://{}/v1",
                self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner())
            );
            let _ = crate::agent_wiring::apply_global_takeover(
                agent_id,
                &endpoint,
                bound_model.as_deref(),
                &handler_home,
                &self.user_home_dir,
            );
        }
        self.save_arsenal_disk_state();
        self.detect_external_agents()
    }

    pub fn configure_agent_gateway(
        &self,
        req: ConfigureAgentGatewayRequest,
    ) -> anyhow::Result<Vec<ExternalAgentStatusDto>> {
        let id = req.agent_id.trim();
        if id.is_empty() {
            anyhow::bail!("agent_id cannot be empty");
        }
        if let Some(en) = req.enabled {
            let mut disabled = self.disabled_external_agents.lock().unwrap_or_else(|e| e.into_inner());
            if en {
                disabled.remove(id);
            } else {
                disabled.insert(id.to_string());
            }
        }
        let prev_mode = {
            let bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
            bindings
                .get(id)
                .and_then(|b| b.wiring_mode.clone())
                .unwrap_or_else(|| "env_isolated".to_string())
        };
        let next_mode = req
            .wiring_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or(prev_mode);
        let clean_model = req
            .bound_model
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());

        let handler_home = self.handler_home();
        let endpoint = format!("http://{}/v1", self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()));
        let is_enabled = req.enabled.unwrap_or(true);
        if req.gateway_bound && is_enabled && next_mode == "global_takeover" {
            crate::agent_wiring::apply_global_takeover(
                id,
                &endpoint,
                clean_model.as_deref(),
                &handler_home,
                &self.user_home_dir,
            )?;
        } else if !req.gateway_bound || !is_enabled || next_mode == "env_isolated" {
            let _ = crate::agent_wiring::disconnect_and_restore_agent(
                id,
                &handler_home,
                &self.user_home_dir,
            );
        }

        {
            let mut bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
            bindings.insert(
                id.to_string(),
                AgentGatewayBindingDisk {
                    bound: req.gateway_bound,
                    model: clean_model,
                    enabled: req.enabled,
                    wiring_mode: Some(next_mode),
                },
            );
        }
        self.save_arsenal_disk_state();
        Ok(self.detect_external_agents())
    }

    pub fn disconnect_agent_gateway(
        &self,
        agent_id: &str,
    ) -> anyhow::Result<Vec<ExternalAgentStatusDto>> {
        let id = agent_id.trim();
        if id.is_empty() {
            anyhow::bail!("agent_id cannot be empty");
        }
        let handler_home = self.handler_home();
        let _ = crate::agent_wiring::disconnect_and_restore_agent(
            id,
            &handler_home,
            &self.user_home_dir,
        )?;
        {
            let mut disabled = self.disabled_external_agents.lock().unwrap_or_else(|e| e.into_inner());
            disabled.insert(id.to_string());
        }
        {
            let mut bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
            let entry = bindings.entry(id.to_string()).or_default();
            entry.bound = false;
            entry.enabled = Some(false);
            entry.wiring_mode = Some("env_isolated".to_string());
        }
        self.save_arsenal_disk_state();
        Ok(self.detect_external_agents())
    }


    /// Magpie + Sapper-v2 unified multi-agent dispatcher: injects gateway endpoint env vars
    /// and invokes non-interactive CLI (`claude -p --output-format stream-json`, `codex exec --json`, `grok -p --output-format stream-json`, etc.)
    /// when installed, or returns exact Magpie/Sapper invocation preview when uninstalled.
    pub async fn dispatch_to_agent(
        &self,
        agent_id: &str,
        prompt: &str,
        workspace_path: Option<&Path>,
        model_override: Option<&str>,
    ) -> anyhow::Result<AgentDispatchResultDto> {
        let ceiling = handler_core::PermissionCeiling::from_jev_guard_mode(
            lock_or_recover(&self.config).judge.default_jev_guard_mode,
        );
        self.dispatch_to_agent_with_context(
            agent_id,
            prompt,
            workspace_path,
            model_override,
            480,
            ceiling,
            None,
            Some("cluster_ext"),
            |_| {},
        )
        .await
    }

    /// Streaming variant of `dispatch_to_agent`: parses live NDJSON tool calls & reasoning progress
    /// line-by-line as stdout arrives and invokes `on_step` immediately so the UI shows real subagent steps in real time.
    pub async fn dispatch_to_agent_streaming<F>(
        &self,
        agent_id: &str,
        prompt: &str,
        workspace_path: Option<&Path>,
        model_override: Option<&str>,
        timeout_secs: u64,
        on_step: F,
    ) -> anyhow::Result<AgentDispatchResultDto>
    where
        F: FnMut(StepStreamItem) + Send + 'static,
    {
        let ceiling = handler_core::PermissionCeiling::from_jev_guard_mode(
            lock_or_recover(&self.config).judge.default_jev_guard_mode,
        );
        self.dispatch_to_agent_with_context(
            agent_id,
            prompt,
            workspace_path,
            model_override,
            timeout_secs,
            ceiling,
            None,
            Some("cluster_ext"),
            on_step,
        )
        .await
    }

    /// Full v0.6.5 Cluster External CLI dispatcher enforcing:
    /// - H-07: `PermissionCeiling` pre-check (refuses launch in `ReadOnly`/`RequestReview` rather than silently bypassing approvals; only adds bypass flags in `Turbo`), `cmd.env_clear()` + allowlist;
    /// - Module 1 (3.A): Dual-path `HostExecContext` consistency (WSL native preferred; Windows fallback injects `HostCommandWrapper` + `/mcp?profile=`);
    /// - H-06: Isolated process group + confirmed process-tree teardown;
    /// - H-04: Honest `LaneOutcome` preserving `partial_output` with `exit_code = None` on timeout.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_to_agent_with_context<F>(
        &self,
        agent_id: &str,
        prompt: &str,
        workspace_path: Option<&Path>,
        model_override: Option<&str>,
        timeout_secs: u64,
        permission_ceiling: handler_core::PermissionCeiling,
        host_ctx: Option<&handler_core::HostExecContext>,
        mcp_profile: Option<&str>,
        on_step: F,
    ) -> anyhow::Result<AgentDispatchResultDto>
    where
        F: FnMut(StepStreamItem) + Send + 'static,
    {
        let id = agent_id.trim();
        if id.is_empty() {
            anyhow::bail!("agent_id cannot be empty");
        }
        let clean_prompt = prompt.trim();
        if clean_prompt.is_empty() {
            anyhow::bail!("prompt cannot be empty");
        }

        let agents = self.detect_external_agents();
        let target_agent = agents
            .iter()
            .find(|a| a.id.eq_ignore_ascii_case(id))
            .cloned();

        let binary = target_agent
            .as_ref()
            .map(|a| a.binary.clone())
            .unwrap_or_else(|| id.to_string());
        let bound_model = model_override
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(ToString::to_string)
            .or_else(|| target_agent.as_ref().and_then(|a| a.bound_model.clone()));

        let gw_listen = self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let endpoint = format!("http://{gw_listen}/v1");
        let lower = id.to_ascii_lowercase();
        let profile_slug = mcp_profile
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("cluster_ext");
        let mcp_profile_url = format!("http://{gw_listen}/mcp?profile={profile_slug}");

        // H-07: enforce PermissionCeiling before launching any external CLI.
        // External CLIs cannot natively guarantee ReadOnly or interactive RequestReview without bypassing permissions.
        let effective_ceiling = host_ctx
            .map(|h| permission_ceiling.restrict(h.permission_ceiling))
            .unwrap_or(permission_ceiling);
        let ceiling_decision = effective_ceiling.evaluate_action(
            handler_core::ToolActionCategory::ExternalCli,
            workspace_path,
            workspace_path,
        );
        if !ceiling_decision.allowed {
            let reason = format!(
                "已拒绝启动外部 CLI `{binary}`：{}",
                ceiling_decision.reason
            );
            return Ok(AgentDispatchResultDto {
                agent_id: id.to_string(),
                command_preview: format!("{binary} [BLOCKED by PermissionCeiling({})]", effective_ceiling.as_str()),
                gateway_endpoint: endpoint,
                env_preview: BTreeMap::new(),
                exit_code: None,
                output: reason.clone(),
                used_live_cli: false,
                steps: Vec::new(),
                lane_outcome: Some(handler_core::LaneOutcome::failed(None, reason, None, Vec::new())),
                termination_record: None,
            });
        }

        let gw_model_id = bound_model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or("active")
            .to_string();
        let mut env_map =
            handler_swarm::unified_gateway_env(id, &endpoint, Some(&gw_model_id));
        env_map.insert("HANDLER_GATEWAY_URL".to_string(), format!("http://{gw_listen}"));
        env_map.insert("HANDLER_RUN_TOKEN".to_string(), "handler-local-gateway".to_string());
        env_map.insert("HANDLER_MCP_PROFILE".to_string(), profile_slug.to_string());
        env_map.insert("HANDLER_MCP_ENDPOINT".to_string(), mcp_profile_url.clone());
        env_map.insert(
            "HANDLER_PERMISSION_CEILING".to_string(),
            effective_ceiling.as_str().to_string(),
        );
        if let Some(hc) = host_ctx {
            env_map.insert("HANDLER_HOST_KIND".to_string(), hc.host_kind.label());
            env_map.insert(
                "HANDLER_WORKSPACE_EXEC_PATH".to_string(),
                hc.workspace_exec_path.clone(),
            );
        }

        // H-07: Only allow auto-approve wildcard permission in CyberStrike/OpenCode when PermissionCeiling == Turbo.
        let allow_turbo_bypass = effective_ceiling == handler_core::PermissionCeiling::Turbo;
        if matches!(
            lower.as_str(),
            "cyberstrike" | "cyberstrike_cli" | "cyberstrike-cli" | "opencode"
        ) {
            let perm_policy = if allow_turbo_bypass {
                serde_json::json!({ "*": "allow" })
            } else {
                serde_json::json!({ "read": "allow", "glob": "allow", "grep": "allow", "*": "ask" })
            };
            let inline_cfg = serde_json::json!({
                "provider": {
                    "handler": {
                        "npm": "@ai-sdk/openai-compatible",
                        "name": "Handler Unified Gateway",
                        "options": {
                            "baseURL": endpoint,
                            "apiKey": "handler-local-gateway"
                        },
                        "models": {
                            gw_model_id.clone(): {
                                "name": format!("Handler Gateway ({gw_model_id})"),
                                "tool_call": true,
                                "reasoning": true,
                                "limit": {
                                    "context": 128000,
                                    "output": 16384
                                }
                            }
                        }
                    }
                },
                "model": format!("handler/{gw_model_id}"),
                "small_model": format!("handler/{gw_model_id}"),
                "permission": perm_policy,
                "lsp": false
            })
            .to_string();
            if matches!(lower.as_str(), "cyberstrike" | "cyberstrike_cli" | "cyberstrike-cli") {
                env_map.insert("CYBERSTRIKE_CONFIG_CONTENT".to_string(), inline_cfg);
                env_map.insert("CYBERSTRIKE_ALLOW_MULTI".to_string(), "1".to_string());
                env_map.insert("CYBERSTRIKE_SKIP_STRATA".to_string(), "1".to_string());
            } else {
                env_map.insert("OPENCODE_CONFIG_CONTENT".to_string(), inline_cfg);
            }
        }
        let mut _temp_grok_home_guard: Option<TempDirCleanup> = None;
        if matches!(lower.as_str(), "grok" | "gork" | "grok_cli" | "grok-cli") {
            let tmp_dir = std::env::temp_dir().join(format!(
                "handler_grok_{}",
                &uuid::Uuid::new_v4().simple().to_string()[..10]
            ));
            if fs::create_dir_all(&tmp_dir).is_ok() {
                let toml_body = format!(
                    "[cli]\nauto_update = false\n\n[models]\ndefault = \"handler\"\nsession_summary = \"handler\"\n\n[model.\"handler\"]\nmodel = \"{}\"\nbase_url = \"{}\"\nname = \"Handler Unified Gateway\"\napi_backend = \"responses\"\ncontext_window = 128000\napi_key = \"handler-local-gateway\"\n",
                    gw_model_id.replace('"', ""),
                    endpoint.replace('"', "")
                );
                let _ = fs::write(tmp_dir.join("config.toml"), toml_body);
                env_map.insert("GROK_HOME".to_string(), tmp_dir.to_string_lossy().to_string());
                _temp_grok_home_guard = Some(TempDirCleanup(tmp_dir));
            }
        }
        let mut env_preview = BTreeMap::new();
        for (k, v) in &env_map {
            env_preview.insert(k.clone(), v.clone());
        }

        // Module 1 (3.A): Inject HostExecContext delegation contract when running on Windows side
        // targeting a WSL/Docker/SSH execution host so all commands follow the host command wrapper or /mcp.
        let effective_prompt_owned = if let Some(hc) = host_ctx {
            if !clean_prompt.contains("[执行主机与工作区]") {
                format!(
                    "{}\n\n{}",
                    hc.render_cluster_external_cli_contract(&mcp_profile_url),
                    clean_prompt
                )
            } else {
                clean_prompt.to_string()
            }
        } else {
            clean_prompt.to_string()
        };
        let clean_prompt = effective_prompt_owned.as_str();

        let uses_stdin_prompt = matches!(
            lower.as_str(),
            "claude" | "claude_code" | "claude_desktop" | "codex" | "codex_cli" | "gemini" | "gemini_cli"
        );
        // Sanitize prompt for single-line CLI args when not piped via stdin (prevents Windows cmd.exe batch mangling).
        let single_line_prompt: String = clean_prompt
            .replace(['\r', '\n', '\t'], " ")
            .chars()
            .map(|c| {
                if matches!(c, '&' | '|' | '<' | '>' | '%' | '^' | '!' | '"') {
                    ' '
                } else {
                    c
                }
            })
            .take(2800)
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let wsl_distro = match host_ctx.map(|h| &h.host_kind) {
            Some(handler_core::ExecutionHostKind::Wsl { distro }) if !distro.trim().is_empty() => {
                distro.clone()
            }
            _ => lock_or_recover(&self.config).shell.wsl_distro.clone(),
        };
        let host_prefers_wsl = matches!(
            host_ctx.map(|h| &h.host_kind),
            Some(handler_core::ExecutionHostKind::Wsl { .. })
        );
        let resolved_host_bin = resolve_cli_binary_path(&binary);
        let ws_needs_ascii_stage = workspace_path
            .filter(|p| p.is_dir())
            .is_some_and(workspace_needs_ascii_staging);
        let ws_is_wsl_unc = workspace_path
            .is_some_and(|p| {
                let s = p.to_string_lossy();
                s.starts_with("\\\\wsl.localhost\\") || s.starts_with("\\\\wsl$\\")
            });
        // Module 1 (3.A): WSL Native First — when current ExecutionHost is WSL (or workspace is on WSL UNC),
        // probe cached `which <binary>` in WSL and launch natively inside WSL if installed.
        let cli_in_wsl = if cfg!(windows) && (host_prefers_wsl || ws_is_wsl_unc) {
            scan_binaries_in_wsl(&wsl_distro, &[binary.as_str()]).contains(&binary.to_ascii_lowercase())
        } else {
            false
        };
        let is_wsl_agent = cfg!(windows)
            && (cli_in_wsl
                || (resolved_host_bin.is_none()
                    && target_agent
                        .as_ref()
                        .is_some_and(|a| a.exec_env == "wsl_kali")));

        // Short Pure-ASCII Staging Workspace (`~/.handler/tmp/w_<8hash>`) for Windows native CLIs
        // when the workspace is on UNC \\wsl.localhost or contains non-ASCII / overly long paths.
        let mut ascii_stage_pair: Option<(PathBuf, PathBuf)> = None;
        let effective_local_dir: Option<PathBuf> = if !is_wsl_agent {
            if let Some(ws_dir) = workspace_path.filter(|p| p.is_dir()) {
                if ws_needs_ascii_stage {
                    match prepare_cli_ascii_stage(&self.handler_home(), ws_dir) {
                        Ok(staged) => {
                            ascii_stage_pair = Some((ws_dir.to_path_buf(), staged.clone()));
                            Some(staged)
                        }
                        Err(_) => Some(ws_dir.to_path_buf()),
                    }
                } else {
                    Some(ws_dir.to_path_buf())
                }
            } else {
                None
            }
        } else {
            None
        };
        let local_non_unc_dir = effective_local_dir
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .filter(|s| !(cfg!(windows) && s.starts_with("\\\\")));

        let effective_timeout = timeout_secs.clamp(30, 900);
        let explore_budget_secs = ((effective_timeout * 4) / 5).max(30);
        let grace_period_secs = effective_timeout.saturating_sub(explore_budget_secs).max(20);
        env_map.insert(
            "HANDLER_SOFT_DEADLINE_SECS".to_string(),
            explore_budget_secs.to_string(),
        );
        env_map.insert(
            "HANDLER_GRACE_DEADLINE_SECS".to_string(),
            grace_period_secs.to_string(),
        );
        if let Some(ref stage_dir) = local_non_unc_dir {
            env_map.insert("HANDLER_STAGED_WORKSPACE".to_string(), stage_dir.clone());
        }
        let args: Vec<String> = match lower.as_str() {
            "claude" | "claude_code" | "claude_desktop" => {
                // Override user's global ~/.claude/settings.json purely per-process via --settings
                // so Claude Code routes 100% through Handler's local /v1/messages gateway safely.
                let gw_root = endpoint.trim_end_matches('/').strip_suffix("/v1").unwrap_or(&endpoint);
                let mut claude_env = serde_json::Map::new();
                claude_env.insert("ANTHROPIC_BASE_URL".to_string(), serde_json::Value::String(gw_root.to_string()));
                claude_env.insert("ANTHROPIC_API_KEY".to_string(), serde_json::Value::String("handler-local-gateway".to_string()));
                claude_env.insert("ANTHROPIC_AUTH_TOKEN".to_string(), serde_json::Value::String("handler-local-gateway".to_string()));
                if gw_model_id != "active" {
                    claude_env.insert(
                        "ANTHROPIC_CUSTOM_HEADERS".to_string(),
                        serde_json::Value::String(format!("X-Handler-Group: {gw_model_id}")),
                    );
                }
                let settings_json = serde_json::json!({ "env": claude_env }).to_string();
                // Use a Claude-recognized model alias so Claude Code CLI skips unrecognized_model warnings;
                // Handler's /v1/messages gateway rewrites it to Handler's active model & main route.
                let mut a = vec![
                    "-p".to_string(),
                    "--output-format".to_string(),
                    "stream-json".to_string(),
                    "--verbose".to_string(),
                    "--max-turns".to_string(),
                    "6".to_string(),
                    "--model".to_string(),
                    "claude-sonnet-4-5".to_string(),
                    "--settings".to_string(),
                    settings_json,
                ];
                // H-07: Never hardcode permission bypass unless explicitly under Turbo ceiling.
                if allow_turbo_bypass {
                    a.push("--permission-mode".to_string());
                    a.push("acceptEdits".to_string());
                } else {
                    a.push("--permission-mode".to_string());
                    a.push("default".to_string());
                }
                a
            }
            "codex" | "codex_cli" => {
                // Per-process isolated Codex CLI launch: ignore global ~/.codex/config.toml and route
                // OpenAI Responses API (/v1/responses) directly into Handler's local gateway & active model.
                // H-07: Removed hardcoded `--dangerously-bypass-approvals-and-sandbox`; use explicit sandbox mode.
                let mut a = vec![
                    "exec".to_string(),
                    "--json".to_string(),
                    "--ignore-user-config".to_string(),
                    "--skip-git-repo-check".to_string(),
                    "--ephemeral".to_string(),
                    "--sandbox".to_string(),
                    if allow_turbo_bypass {
                        "workspace-write".to_string()
                    } else {
                        "read-only".to_string()
                    },
                    "-c".to_string(),
                    "model_provider=\"handler\"".to_string(),
                    "-c".to_string(),
                    "model_providers.handler.name=\"Handler\"".to_string(),
                    "-c".to_string(),
                    format!("model_providers.handler.base_url=\"{endpoint}\""),
                    "-c".to_string(),
                    "model_providers.handler.env_key=\"OPENAI_API_KEY\"".to_string(),
                    "-c".to_string(),
                    "model_providers.handler.wire_api=\"responses\"".to_string(),
                    "-c".to_string(),
                    "model_reasoning_effort=\"low\"".to_string(),
                    "--model".to_string(),
                    gw_model_id.clone(),
                ];
                if let Some(ref dir) = local_non_unc_dir {
                    a.push("-C".to_string());
                    a.push(dir.clone());
                }
                a.push("-".to_string());
                a
            }
            "grok" | "gork" | "grok_cli" | "grok-cli" => {
                // H-07: Never hardcode `--always-approve` or `--sandbox disabled` outside Turbo.
                let mut a = vec![
                    "-p".to_string(),
                    single_line_prompt.clone(),
                    "--output-format".to_string(),
                    "stream-json".to_string(),
                    "--max-turns".to_string(),
                    "6".to_string(),
                    "--no-memory".to_string(),
                    "--disable-web-search".to_string(),
                    "-m".to_string(),
                    "handler".to_string(),
                ];
                if allow_turbo_bypass {
                    a.push("--always-approve".to_string());
                }
                if let Some(ref dir) = local_non_unc_dir {
                    a.push("--cwd".to_string());
                    a.push(dir.clone());
                }
                a
            }
            "cyberstrike" | "cyberstrike_cli" | "cyberstrike-cli" => {
                let port = pick_ephemeral_port();
                let mut a = vec![
                    "run".to_string(),
                    "--port".to_string(),
                    port.to_string(),
                    "--format".to_string(),
                    "default".to_string(),
                    "-m".to_string(),
                    format!("handler/{gw_model_id}"),
                ];
                if let Some(ref dir) = local_non_unc_dir {
                    a.push("--dir".to_string());
                    a.push(dir.clone());
                }
                a.push(single_line_prompt.clone());
                a
            }
            "opencode" => vec![
                "run".to_string(),
                "-m".to_string(),
                format!("handler/{gw_model_id}"),
                single_line_prompt.clone(),
            ],
            "gemini" | "gemini_cli" => {
                let mut a = vec![
                    "-p".to_string(),
                    "Follow the task instructions provided on stdin precisely.".to_string(),
                ];
                if let Some(ref m) = bound_model {
                    a.push("-m".to_string());
                    a.push(m.clone());
                }
                a
            }
            "openclaw" => vec![
                "agent".to_string(),
                "--message".to_string(),
                single_line_prompt.clone(),
            ],
            _ => vec!["-p".to_string(), single_line_prompt.clone()],
        };

        let preview_args: Vec<String> = args
            .iter()
            .map(|a| {
                if a.contains(' ') {
                    format!("\"{}\"", a.replace('"', "\\\""))
                } else {
                    a.clone()
                }
            })
            .collect();
        let command_preview = format!("{binary} {}", preview_args.join(" "));

        let installed = resolved_host_bin.is_some()
            || cli_in_wsl
            || target_agent.as_ref().map(|a| a.installed).unwrap_or(false);
        if !installed {
            let msg = format!(
                "未在本机 PATH 检测到 `{binary}` 可执行文件。\n已按 Sapper-v2 协议生成启动参数与本地网关环境变量（{endpoint}）；安装 `{binary}` 后即可一键拉起协同推理。"
            );
            return Ok(AgentDispatchResultDto {
                agent_id: id.to_string(),
                command_preview,
                gateway_endpoint: endpoint.clone(),
                env_preview,
                exit_code: None,
                output: msg.clone(),
                used_live_cli: false,
                steps: Vec::new(),
                lane_outcome: Some(handler_core::LaneOutcome::failed(None, "cli_not_installed", Some(msg), Vec::new())),
                termination_record: None,
            });
        }

        // Fast fail (<150ms) if Handler's local gateway listener is unreachable instead of hanging the external CLI for 120s.
        let gw_reachable = tokio::time::timeout(
            Duration::from_millis(150),
            tokio::net::TcpStream::connect(&gw_listen),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        if !gw_reachable {
            let msg = format!(
                "Handler 本地网关（{gw_listen}）未就绪，已跳过拉起 `{binary}`；启动本地网关后即可自动路由外部 CLI。"
            );
            return Ok(AgentDispatchResultDto {
                agent_id: id.to_string(),
                command_preview,
                gateway_endpoint: endpoint.clone(),
                env_preview,
                exit_code: None,
                output: msg.clone(),
                used_live_cli: false,
                steps: Vec::new(),
                lane_outcome: Some(handler_core::LaneOutcome::failed(None, "gateway_unreachable", Some(msg), Vec::new())),
                termination_record: None,
            });
        }

        let mut cmd = if is_wsl_agent {
            let mut c = hidden_command("wsl.exe");
            let distro = if wsl_distro.trim().is_empty() {
                "kali-linux"
            } else {
                wsl_distro.trim()
            };
            let wsl_cwd = workspace_path
                .and_then(|p| handler_runner::win_to_wsl_path(&p.to_string_lossy()).ok());
            let mut env_exports = String::new();
            for (k, v) in &env_map {
                let esc = v.replace('\'', "'\\''");
                env_exports.push_str(&format!("export {k}='{esc}'; "));
            }
            let cd_part = wsl_cwd
                .map(|d| format!("cd '{}' && ", d.replace('\'', "'\\''")))
                .unwrap_or_default();
            let quoted_args: Vec<String> = args
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect();
            let script = format!("{env_exports}{cd_part}{binary} {}", quoted_args.join(" "));
            c.args(["-d", distro, "--", "bash", "-lc", &script]);
            c
        } else if let Some(ref resolved) = resolved_host_bin {
            let ext = resolved
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if cfg!(windows) && (ext == "cmd" || ext == "bat") {
                let mut c = hidden_command("cmd.exe");
                c.arg("/C").arg(resolved).args(&args);
                c
            } else {
                let mut c = hidden_command(resolved);
                c.args(&args);
                c
            }
        } else {
            let mut c = hidden_command(&binary);
            c.args(&args);
            c
        };
        if uses_stdin_prompt {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        handler_runner::configure_isolated_process_group(&mut cmd);
        if !is_wsl_agent {
            if let Some(ref ws_dir) = effective_local_dir {
                // Use short pure-ASCII staged directory when workspace had UNC or non-ASCII paths.
                let ws_str = ws_dir.to_string_lossy();
                if !(cfg!(windows) && ws_str.starts_with("\\\\")) {
                    cmd.current_dir(ws_dir);
                }
            }
            // H-07 strict environment variable allowlist: `env_clear()` + allowlisted OS vars + explicit gateway vars only.
            let inherited: BTreeMap<String, String> = std::env::vars().collect();
            let explicit_env: BTreeMap<String, String> = env_map
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let sanitized_env = handler_core::build_allowlisted_env(&inherited, &explicit_env);
            cmd.env_clear();
            cmd.envs(sanitized_env);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let msg = format!("调用 `{binary}` 失败: {err}");
                return Ok(AgentDispatchResultDto {
                    agent_id: id.to_string(),
                    command_preview,
                    gateway_endpoint: endpoint,
                    env_preview,
                    exit_code: None,
                    output: msg.clone(),
                    used_live_cli: true,
                    steps: Vec::new(),
                    lane_outcome: Some(handler_core::LaneOutcome::failed(None, msg, None, Vec::new())),
                    termination_record: None,
                });
            }
        };

        if uses_stdin_prompt {
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let deadline_note = format!(
                    "{clean_prompt}\n\n[Handler Soft-Deadline Contract: Complete exploration within {explore_budget_secs}s and use the final {grace_period_secs}s grace window exclusively to finish writing output files and your concise conclusion.]\n"
                );
                let _ = stdin.write_all(deadline_note.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
        }

        // Stream stdout line-by-line to parse real-time NDJSON steps (Codex/Claude/Grok/CyberStrike/Responses API)
        // while accumulating full output so timeout preserves partial conclusions + live step trace.
        let stdout_buf = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
        let live_steps = Arc::new(tokio::sync::Mutex::new(Vec::<StepStreamItem>::new()));
        let step_cb_shared: Arc<StdMutex<Box<dyn FnMut(StepStreamItem) + Send>>> =
            Arc::new(StdMutex::new(Box::new(on_step)));
        let cli_started = Instant::now();
        let stdout_reader = child.stdout.take().map(|pipe| {
            let buf = Arc::clone(&stdout_buf);
            let steps_arc = Arc::clone(&live_steps);
            let agent_tag = lower.clone();
            let step_cb_ref = Arc::clone(&step_cb_shared);
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, BufReader};
                let mut reader = BufReader::new(pipe);
                let mut line_bytes = Vec::new();
                let mut step_seq = 0usize;
                loop {
                    line_bytes.clear();
                    match reader.read_until(b'\n', &mut line_bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            {
                                let mut g = buf.lock().await;
                                if g.len() < 512 * 1024 {
                                    g.extend_from_slice(&line_bytes);
                                }
                            }
                            let line_str = String::from_utf8_lossy(&line_bytes);
                            let elapsed_ms = cli_started.elapsed().as_millis() as u64;
                            let extracted = extract_live_steps_from_cli_line(
                                &agent_tag,
                                line_str.trim(),
                                &mut step_seq,
                                elapsed_ms,
                            );
                            if !extracted.is_empty() {
                                let mut sg = steps_arc.lock().await;
                                for st in extracted {
                                    if sg.len() < 64 {
                                        sg.push(st.clone());
                                        if let Ok(mut cb) = step_cb_ref.lock() {
                                            cb(st);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            })
        });
        let stderr_reader = child.stderr.take().map(|mut pipe| {
            let buf = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut chunk = [0u8; 4096];
                while let Ok(n) = pipe.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let mut g = buf.lock().await;
                    if g.len() < 256 * 1024 {
                        g.extend_from_slice(&chunk[..n]);
                    }
                }
            })
        });

        // Two-phase Soft-Deadline: wait `explore_budget_secs` (e.g. 90s), then enter `grace_period_secs` (e.g. 30s)
        // write grace window so workers finishing file writes are never hard-killed on the last step.
        let wait_result = match tokio::time::timeout(Duration::from_secs(explore_budget_secs), child.wait()).await {
            Ok(res) => Ok(res),
            Err(_) => {
                let grace_step = StepStreamItem {
                    id: format!("cli_{lower}_soft_deadline"),
                    kind: "thought".to_string(),
                    title: format!("进入 {grace_period_secs}s 软截止写入宽限期（等待结论文件落盘）"),
                    detail: format!("已探索 {explore_budget_secs}s"),
                    status: Some("running".to_string()),
                    output_preview: None,
                    exit_code: None,
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(cli_started.elapsed().as_millis() as u64),
                };
                {
                    let mut sg = live_steps.lock().await;
                    sg.push(grace_step.clone());
                }
                if let Ok(mut cb) = step_cb_shared.lock() {
                    cb(grace_step);
                }
                tokio::time::timeout(Duration::from_secs(grace_period_secs), child.wait()).await
            }
        };

        let result = match wait_result {
            Ok(Ok(status)) => {
                if let Some(h) = stdout_reader {
                    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
                }
                if let Some(h) = stderr_reader {
                    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
                }
                let stdout = String::from_utf8_lossy(&stdout_buf.lock().await).to_string();
                let stderr = String::from_utf8_lossy(&stderr_buf.lock().await).to_string();
                let collected_steps = live_steps.lock().await.clone();
                let combined = if stdout.trim().is_empty() {
                    stderr
                } else if stderr.trim().is_empty() || status.success() {
                    stdout
                } else {
                    format!("{stdout}\n{stderr}")
                };
                let parsed = clean_cli_output(&handler_swarm::parse_sapper_envelope(&combined));
                let exit_code = status.code();
                let outcome = if exit_code == Some(0) {
                    handler_core::LaneOutcome::succeeded(exit_code, Vec::new())
                } else {
                    handler_core::LaneOutcome::failed(
                        exit_code,
                        format!("external cli `{binary}` exited with code {:?}", exit_code),
                        if parsed.trim().is_empty() { None } else { Some(parsed.clone()) },
                        Vec::new(),
                    )
                };
                Ok(AgentDispatchResultDto {
                    agent_id: id.to_string(),
                    command_preview,
                    gateway_endpoint: endpoint,
                    env_preview,
                    exit_code,
                    output: parsed,
                    used_live_cli: true,
                    steps: collected_steps,
                    lane_outcome: Some(outcome),
                    termination_record: Some(handler_core::ProcessTerminationRecord::confirmed_stopped(
                        exit_code,
                        "process_exited",
                    )),
                })
            }
            Ok(Err(err)) => {
                let term = handler_gateway::kill_process_tree(&mut child).await;
                let collected_steps = live_steps.lock().await.clone();
                let msg = format!("调用 `{binary}` 失败: {err}");
                Ok(AgentDispatchResultDto {
                    agent_id: id.to_string(),
                    command_preview,
                    gateway_endpoint: endpoint,
                    env_preview,
                    exit_code: None,
                    output: msg.clone(),
                    used_live_cli: true,
                    steps: collected_steps,
                    lane_outcome: Some(handler_core::LaneOutcome::failed(None, msg, None, Vec::new())),
                    termination_record: Some(term),
                })
            }
            Err(_) => {
                let term = handler_gateway::kill_process_tree(&mut child).await;
                if let Some(h) = stdout_reader {
                    let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
                }
                if let Some(h) = stderr_reader {
                    let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
                }
                let stdout = String::from_utf8_lossy(&stdout_buf.lock().await).to_string();
                let stderr = String::from_utf8_lossy(&stderr_buf.lock().await).to_string();
                let collected_steps = live_steps.lock().await.clone();
                let partial_raw = if stdout.trim().is_empty() { stderr } else { stdout };
                let partial = clean_cli_output(&handler_swarm::parse_sapper_envelope(&partial_raw));
                let reason = format!(
                    "external cli `{binary}` timed out after {explore_budget_secs}s explore + {grace_period_secs}s grace"
                );
                let output = if !partial.trim().is_empty() {
                    format!(
                        "[已超时：{explore_budget_secs}s 探索 + {grace_period_secs}s 宽限，已保留部分输出，exit_code=未知，不计入成功]\n{partial}"
                    )
                } else {
                    format!(
                        "调用 `{binary}` 超时（{explore_budget_secs}s 探索 + {grace_period_secs}s 收尾宽限，exit_code=未知）。"
                    )
                };
                // H-04: TimedOut ALWAYS has exit_code = None and preserves partial_output; NEVER counted as Succeeded!
                let outcome = handler_core::LaneOutcome::timed_out(
                    reason,
                    if partial.trim().is_empty() { None } else { Some(partial) },
                    Vec::new(),
                );
                Ok(AgentDispatchResultDto {
                    agent_id: id.to_string(),
                    command_preview,
                    gateway_endpoint: endpoint,
                    env_preview,
                    exit_code: None,
                    output,
                    used_live_cli: true,
                    steps: collected_steps,
                    lane_outcome: Some(outcome),
                    termination_record: Some(term),
                })
            }
        };

        // Incrementally sync newly created/modified files from the short ASCII staging workspace back to original workspace.
        if let Some((orig_ws, staged_ws)) = ascii_stage_pair {
            let _ = sync_cli_stage_incremental(&staged_ws, &orig_ws);
        }

        result
    }

    pub fn upsert_custom_external_agent(
        &self,
        req: UpsertCustomExternalAgentRequest,
    ) -> anyhow::Result<Vec<ExternalAgentStatusDto>> {
        let id = req.id.trim().to_ascii_lowercase().replace(' ', "-");
        if id.is_empty() || req.binary.trim().is_empty() {
            anyhow::bail!("custom agent id and binary cannot be empty");
        }
        {
            let mut custom = self.custom_external_agents.lock().unwrap_or_else(|e| e.into_inner());
            custom.retain(|a| a.id != id);
            custom.push(CustomExternalAgentSpec {
                id: id.clone(),
                label: if req.label.trim().is_empty() {
                    id.clone()
                } else {
                    req.label.trim().to_string()
                },
                binary: req.binary.trim().to_string(),
                exec_env: if req.exec_env.trim().is_empty() {
                    "host".to_string()
                } else {
                    req.exec_env.trim().to_string()
                },
                specialties: req.specialties,
            });
        }
        {
            let mut bindings = self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner());
            bindings.entry(id).or_insert(AgentGatewayBindingDisk {
                bound: true,
                model: None,
                enabled: Some(true),
                wiring_mode: Some("env_isolated".to_string()),
            });
        }
        self.save_arsenal_disk_state();
        Ok(self.detect_external_agents())
    }

    fn save_arsenal_disk_state(&self) {
        let state = AgentGatewayStateDisk {
            bindings: self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            custom_agents: self.custom_external_agents.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            custom_tools: self.custom_tools.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        };
        let path = arsenal_state_path(&self.brain_db_path);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_string_pretty(&state) {
            let _ = fs::write(path, raw);
        }
    }


    pub fn search_skills_fts(
        &self,
        query: &str,
        category: Option<&str>,
        offline_only: bool,
        limit: usize,
    ) -> anyhow::Result<SkillSearchResult> {
        let started = Instant::now();
        let all_skills = self.list_skills(offline_only)?;
        let total_indexed = all_skills.len();
        let q = query.trim().to_ascii_lowercase();
        let cat_filter = category
            .map(str::trim)
            .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("all"));

        let hits: Vec<handler_brain::IndexedSkillRecord> = all_skills
            .into_iter()
            .filter(|s| {
                if let Some(cat) = cat_filter {
                    if !s.meta.category.eq_ignore_ascii_case(cat)
                        && !s.source_group.as_deref().unwrap_or("").eq_ignore_ascii_case(cat)
                    {
                        return false;
                    }
                }
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {} {}",
                    s.meta.name,
                    s.meta.category,
                    s.source_group.as_deref().unwrap_or(""),
                    s.meta.summary,
                    s.meta.triggers.join(" ")
                )
                .to_ascii_lowercase();
                q.split_whitespace().all(|tok| hay.contains(tok))
            })
            .take(limit.max(1))
            .map(|s| handler_brain::IndexedSkillRecord {
                name: s.meta.name,
                category: s.meta.category,
                source_group: s.source_group.unwrap_or_else(|| "builtin".to_string()),
                summary: s.meta.summary,
                triggers: s.meta.triggers,
                required_mcp_tools: s.meta.required_mcp_tools,
                offline_ready: s.meta.offline_ready,
                skill_dir: s.skill_dir.display().to_string(),
                skill_md_path: s.skill_md_path.display().to_string(),
                scripts: s.scripts.iter().map(|p| p.display().to_string()).collect(),
                updated_at: String::new(),
            })
            .collect();

        Ok(SkillSearchResult {
            query: query.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            total_indexed,
            hits,
        })
    }

    pub async fn search_online_skills(&self, query: &str) -> Vec<OnlineSkillCandidateDto> {
        let q = query.trim();
        let mut fallback = curated_online_skill_candidates();
        // Append offline embedded registry snapshot entries so offline search always returns rich results
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(
            crate::state::builtin_skills_data::BUILTIN_SKILLS_REGISTRY_JSON,
        ) {
            if let Some(arr) = parsed.get("skills").and_then(|v| v.as_array()) {
                for row in arr.iter().take(24) {
                    let slug = row["slug"].as_str().unwrap_or("").trim();
                    let name = row["name"].as_str().unwrap_or(slug).trim();
                    let desc = row["description"].as_str().unwrap_or("").trim();
                    let cat = row["category"].as_str().unwrap_or("builtin").trim();
                    if !slug.is_empty() && !fallback.iter().any(|c| c.name == slug) {
                        fallback.push(OnlineSkillCandidateDto {
                            name: slug.to_string(),
                            full_name: format!("RockeyRoc/Handler/{slug}"),
                            description: if desc.is_empty() { name.to_string() } else { desc.to_string() },
                            url: format!("https://github.com/RockeyRoc/Handler/tree/main/skills/builtin/{slug}"),
                            stars: 0,
                            category: cat.to_string(),
                            source: "离线索引快照".to_string(),
                        });
                    }
                }
            }
        }

        if q.len() < 2 {
            return fallback;
        }

        // Respect air-gap / egress lock: never stall trying network when offline
        if !self.gateway.is_egress_blocked() {
            if let Ok(client) = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(15))
                .user_agent("Handler-Desktop/0.6.1")
                .build()
            {
                // 1. Prefer single-file registry.json first (avoids 60 req/h GitHub Contents API rate limit)
                let mirror_prefix = lock_or_recover(&self.config)
                    .skills
                    .github_mirror_prefix
                    .clone()
                    .unwrap_or_default();
                let mut reg_urls = vec![
                    "https://raw.githubusercontent.com/RockeyRoc/Handler/main/skills/registry.json".to_string(),
                ];
                if !mirror_prefix.trim().is_empty() {
                    let mp = mirror_prefix.trim().trim_end_matches('/');
                    reg_urls.insert(
                        0,
                        format!("{mp}/https://raw.githubusercontent.com/RockeyRoc/Handler/main/skills/registry.json"),
                    );
                } else {
                    reg_urls.push(
                        "https://ghfast.top/https://raw.githubusercontent.com/RockeyRoc/Handler/main/skills/registry.json".to_string(),
                    );
                }
                let ql = q.to_ascii_lowercase();
                for reg_url in reg_urls {
                    if let Ok(resp) = client.get(&reg_url).send().await {
                        if resp.status().is_success() {
                            if let Ok(json) = resp.json::<serde_json::Value>().await {
                                if let Some(arr) = json.get("skills").and_then(|v| v.as_array()) {
                                    let mut reg_hits = Vec::new();
                                    for row in arr {
                                        let slug = row["slug"].as_str().unwrap_or("");
                                        let name = row["name"].as_str().unwrap_or(slug);
                                        let desc = row["description"].as_str().unwrap_or("");
                                        let cat = row["category"].as_str().unwrap_or("registry");
                                        if format!("{slug} {name} {desc} {cat}")
                                            .to_ascii_lowercase()
                                            .contains(&ql)
                                        {
                                            reg_hits.push(OnlineSkillCandidateDto {
                                                name: slug.to_string(),
                                                full_name: format!("RockeyRoc/Handler/{slug}"),
                                                description: desc.to_string(),
                                                url: format!("https://github.com/RockeyRoc/Handler/tree/main/skills/builtin/{slug}"),
                                                stars: 0,
                                                category: cat.to_string(),
                                                source: "单文件 Registry 索引".to_string(),
                                            });
                                        }
                                    }
                                    if !reg_hits.is_empty() {
                                        return reg_hits;
                                    }
                                }
                            }
                            break;
                        }
                    }
                }

                // 2. Fallback to GitHub repository search (single API request, strict 8s connect / 15s total timeout)
                let search_url = format!(
                    "https://api.github.com/search/repositories?q={}+skill+OR+security+OR+pentest&sort=stars&per_page=10",
                    urlencoding_simple(q)
                );
                if let Ok(resp) = client.get(&search_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(items) = json.get("items").and_then(|v| v.as_array()) {
                                let mut live = Vec::new();
                                for item in items {
                                    let name = item["name"].as_str().unwrap_or("").to_string();
                                    let full_name = item["full_name"].as_str().unwrap_or("").to_string();
                                    let description = item["description"]
                                        .as_str()
                                        .unwrap_or("GitHub community security / agent skill repository")
                                        .to_string();
                                    let url = item["html_url"].as_str().unwrap_or("").to_string();
                                    let stars = item["stargazers_count"].as_u64().unwrap_or(0);
                                    if !name.is_empty() && !url.is_empty() {
                                        live.push(OnlineSkillCandidateDto {
                                            name,
                                            full_name,
                                            description,
                                            url,
                                            stars,
                                            category: "github".to_string(),
                                            source: "GitHub 实时检索".to_string(),
                                        });
                                    }
                                }
                                if !live.is_empty() {
                                    return live;
                                }
                            }
                        }
                    }
                }
            }
        }

        let ql = q.to_ascii_lowercase();
        let matched: Vec<OnlineSkillCandidateDto> = fallback
            .iter()
            .filter(|c| {
                c.name.to_ascii_lowercase().contains(&ql)
                    || c.full_name.to_ascii_lowercase().contains(&ql)
                    || c.description.to_ascii_lowercase().contains(&ql)
                    || c.category.to_ascii_lowercase().contains(&ql)
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            fallback
        } else {
            matched
        }
    }

    pub fn upload_skill_archive(
        &self,
        file_name: &str,
        content_base64: &str,
    ) -> anyhow::Result<SyncPackSummary> {
        let started = Instant::now();
        let bytes = B64_STANDARD.decode(content_base64.trim())?;
        let clean_name = Path::new(file_name)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .ok_or_else(|| anyhow::anyhow!("无效的技能包文件名"))?;

        fs::create_dir_all(&self.user_skills_dir)?;
        let lower = clean_name.to_ascii_lowercase();
        let idx = SkillsIndexStore::open(&self.skills_index_path)?;
        let mut imported_count = 0usize;

        if lower.ends_with(".md") {
            let stem = clean_name.trim_end_matches(".md").trim_end_matches(".MD");
            let slug: String = stem
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string();
            let slug = if slug.is_empty() {
                "uploaded-skill".to_string()
            } else {
                slug
            };
            let dest_dir = self.user_skills_dir.join(&slug);
            fs::create_dir_all(&dest_dir)?;
            let raw_text = String::from_utf8_lossy(&bytes).to_string();
            let content = if raw_text.trim_start().starts_with("---") {
                raw_text
            } else {
                format!(
                    "---\nname: {slug}\ncategory: custom\ntriggers:\n  - {slug}\nsummary: \"Uploaded custom skill ({clean_name})\"\noffline_ready: true\n---\n\n{raw_text}"
                )
            };
            fs::write(dest_dir.join("SKILL.md"), content)?;
            imported_count = 1;
        } else if lower.ends_with(".zip") {
            let tmp_root = self
                .user_skills_dir
                .join(format!(".tmp_upload_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp_root);
            fs::create_dir_all(&tmp_root)?;
            let zip_path = tmp_root.join(clean_name);
            fs::write(&zip_path, &bytes)?;
            let extract_dir = tmp_root.join("extracted");
            fs::create_dir_all(&extract_dir)?;

            #[cfg(windows)]
            let extract_status = hidden_std_command("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                        zip_path.display().to_string().replace('\'', "''"),
                        extract_dir.display().to_string().replace('\'', "''")
                    ),
                ])
                .status()?;
            #[cfg(not(windows))]
            let extract_status = std::process::Command::new("unzip")
                .args([
                    "-oq",
                    &zip_path.display().to_string(),
                    "-d",
                    &extract_dir.display().to_string(),
                ])
                .status()?;

            if !extract_status.success() {
                let _ = fs::remove_dir_all(&tmp_root);
                anyhow::bail!("解压 .zip 技能包失败（请确认压缩包格式合法）");
            }

            let reg = SkillRegistry::scan_dirs_merged(&[extract_dir.clone()])?;
            for entry in reg.list() {
                let dest = self.user_skills_dir.join(&entry.meta.name);
                copy_dir_all(&entry.skill_dir, &dest)?;
                imported_count += 1;
            }
            if imported_count == 0 {
                // Fallback: copy top-level .md files as standalone skills
                for item in fs::read_dir(&extract_dir)?.flatten() {
                    let p = item.path();
                    if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md") {
                        let stem = p
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("uploaded-skill");
                        let dest = self.user_skills_dir.join(stem);
                        fs::create_dir_all(&dest)?;
                        fs::copy(&p, dest.join("SKILL.md"))?;
                        imported_count += 1;
                    }
                }
            }
            let _ = fs::remove_dir_all(&tmp_root);
        } else {
            anyhow::bail!("仅支持上传 .zip 技能包或 .md Skill 文件");
        }

        if let Ok(reg) = SkillRegistry::scan_dirs_merged(&self.collect_skill_dirs()) {
            let _ = idx.index_registry(&reg, Some("library"));
        }

        let total_skills = self.list_skills(false).map(|v| v.len()).unwrap_or(imported_count);
        Ok(SyncPackSummary {
            source_dir: clean_name.to_string(),
            indexed_count: imported_count,
            total_in_db: total_skills,
            elapsed_ms: started.elapsed().as_millis() as u64,
            linked_dest: Some(self.user_skills_dir.display().to_string()),
        })
    }

    pub fn get_skill_library_state(&self) -> SkillLibraryState {
        SkillLibraryManager::new(self.user_skills_dir.clone()).load_state()
    }

    pub fn update_skill_library_config(
        &self,
        req: UpdateSkillLibraryConfigRequest,
    ) -> anyhow::Result<SkillSyncReport> {
        let mgr = SkillLibraryManager::new(self.user_skills_dir.clone());
        let mut st = mgr.load_state();
        st.enable_mode = req.enable_mode;
        st.router_enabled = req.router_enabled;
        if let Some(map) = req.per_skill_agents {
            st.per_skill_agents = map;
        }
        mgr.save_state(&st)?;
        let idx = SkillsIndexStore::open(&self.skills_index_path)?;
        let targets = default_external_agent_skill_dirs();
        Ok(mgr.sync_to_agent_dirs(&targets, &idx)?)
    }

    pub fn create_custom_skill(
        &self,
        req: CreateCustomSkillRequest,
    ) -> anyhow::Result<handler_brain::IndexedSkillRecord> {
        let mgr = SkillLibraryManager::new(self.user_skills_dir.clone());
        let idx = SkillsIndexStore::open(&self.skills_index_path)?;
        let rec = mgr.create_custom_skill(
            &req.name,
            &req.category,
            &req.summary,
            req.triggers,
            &req.body,
            req.offline_ready,
            &idx,
        )?;
        Ok(rec)
    }

    pub fn cancel_skill_import(&self) -> bool {
        let mut guard = lock_or_recover(&self.skill_import_cancel);
        if let Some(tok) = guard.take() {
            tok.cancel();
            true
        } else {
            false
        }
    }

    fn emit_skill_import_progress(&self, source: &str, stage: &str, message: &str, percent: u8) {
        if let Some(app) = lock_or_recover(&self.app_handle).as_ref() {
            let _ = tauri::Emitter::emit(
                app,
                "handler://skill-import-progress",
                SkillImportProgressEvent {
                    source: source.to_string(),
                    stage: stage.to_string(),
                    message: message.to_string(),
                    percent,
                },
            );
        }
    }

    /// Fully asynchronous, cancellable, timeout-guarded GitHub/local skill importer (`design-v0-6-1.md` §6.1).
    /// Never blocks the Tokio runtime or UI thread: prefers single-file raw `registry.json` / `SKILL.md`
    /// with mirror fallback (`connect_timeout = 8s`, `timeout = 25s`, concurrency <= 4) before shallow `git`.
    pub async fn import_skill_source_async(
        &self,
        source_spec: &str,
        mirror_prefix_override: Option<&str>,
    ) -> anyhow::Result<SyncPackSummary> {
        let started = Instant::now();
        let trimmed = source_spec.trim().to_string();
        if trimmed.is_empty() {
            anyhow::bail!("导入来源不能为空");
        }

        // Register a fresh cancellation token (cancelling any stale previous import)
        let cancel = tokio_util::sync::CancellationToken::new();
        {
            let mut guard = lock_or_recover(&self.skill_import_cancel);
            if let Some(prev) = guard.take() {
                prev.cancel();
            }
            *guard = Some(cancel.clone());
        }

        // Local directory path -> offload to blocking pool cleanly
        let local_cand = expand_tilde(&trimmed);
        if local_cand.is_dir() {
            self.emit_skill_import_progress(&trimmed, "local", "正在导入本地技能目录...", 35);
            let user_dir = self.user_skills_dir.clone();
            let idx_path = self.skills_index_path.clone();
            let spec_clone = trimmed.clone();
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<SyncPackSummary> {
                let mgr = SkillLibraryManager::new(user_dir);
                let idx = SkillsIndexStore::open(&idx_path)?;
                Ok(mgr.import_source(&spec_clone, &idx)?)
            })
            .await??;
            self.emit_skill_import_progress(&trimmed, "done", "本地技能导入完成", 100);
            *lock_or_recover(&self.skill_import_cancel) = None;
            return Ok(res);
        }

        if self.gateway.is_egress_blocked() {
            *lock_or_recover(&self.skill_import_cancel) = None;
            anyhow::bail!("当前处于离线/外联锁定模式，已阻止远程 GitHub Skill 拉取。请先在设置中解锁外联或使用本地 .zip / 文件夹导入。");
        }

        let mirror_prefix = mirror_prefix_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                lock_or_recover(&self.config)
                    .skills
                    .github_mirror_prefix
                    .clone()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();

        // Parse GitHub owner/repo (supports `owner/repo`, `https://github.com/owner/repo`, `https://github.com/owner/repo/tree/main/...`)
        let github_owner_repo = parse_github_owner_repo(&trimmed);

        // Step 1: Fast single-file raw fetch (`skills/registry.json` or direct `SKILL.md`) with 8s connect / 25s timeout & mirror fallback
        if let Some((ref owner, ref repo, ref subpath)) = github_owner_repo {
            self.emit_skill_import_progress(
                &trimmed,
                "registry",
                &format!("正在通过单文件索引加速拉取 {owner}/{repo}..."),
                20,
            );
            let client = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(25))
                .user_agent("Handler-Desktop/0.6.1")
                .build()?;

            // 1a. If URL points to a specific skill subpath (e.g. skills/builtin/sqli-boolean-time-gate), fetch its SKILL.md directly
            if let Some(sub) = subpath {
                let raw_path = format!(
                    "https://raw.githubusercontent.com/{owner}/{repo}/main/{}/SKILL.md",
                    sub.trim_matches('/')
                );
                if let Some(body) =
                    fetch_url_with_mirrors_cancellable(&client, &raw_path, &mirror_prefix, &cancel)
                        .await?
                {
                    let slug = sub
                        .trim_matches('/')
                        .rsplit('/')
                        .next()
                        .unwrap_or(repo)
                        .to_ascii_lowercase();
                    let dest_dir = self.user_skills_dir.join(&slug);
                    fs::create_dir_all(&dest_dir)?;
                    fs::write(dest_dir.join("SKILL.md"), body)?;
                    self.emit_skill_import_progress(&trimmed, "index", "正在重建本地技能索引...", 85);
                    let idx_path = self.skills_index_path.clone();
                    let dirs = self.collect_skill_dirs();
                    let total_in_db = tokio::task::spawn_blocking(move || -> usize {
                        if let (Ok(idx), Ok(reg)) =
                            (SkillsIndexStore::open(&idx_path), SkillRegistry::scan_dirs_merged(&dirs))
                        {
                            let _ = idx.index_registry(&reg, Some("library"));
                            reg.len()
                        } else {
                            1
                        }
                    })
                    .await
                    .unwrap_or(1);
                    self.emit_skill_import_progress(&trimmed, "done", "单技能拉取完成", 100);
                    *lock_or_recover(&self.skill_import_cancel) = None;
                    return Ok(SyncPackSummary {
                        source_dir: trimmed,
                        indexed_count: 1,
                        total_in_db,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        linked_dest: Some(dest_dir.display().to_string()),
                    });
                }
            }

            // 1b. Try single-file `skills/registry.json` or `registry.json` (concurrency capped at 4 via Semaphore)
            for reg_rel in ["skills/registry.json", "registry.json"] {
                if cancel.is_cancelled() {
                    *lock_or_recover(&self.skill_import_cancel) = None;
                    anyhow::bail!("已取消 GitHub Skill 拉取");
                }
                let reg_url = format!(
                    "https://raw.githubusercontent.com/{owner}/{repo}/main/{reg_rel}"
                );
                if let Some(reg_text) =
                    fetch_url_with_mirrors_cancellable(&client, &reg_url, &mirror_prefix, &cancel)
                        .await?
                {
                    if let Ok(reg_json) = serde_json::from_str::<serde_json::Value>(&reg_text) {
                        if let Some(arr) = reg_json.get("skills").and_then(|v| v.as_array()) {
                            let sem = Arc::new(tokio::sync::Semaphore::new(4));
                            let mut join_set = tokio::task::JoinSet::new();
                            let total_items = arr.len().min(60);
                            self.emit_skill_import_progress(
                                &trimmed,
                                "download",
                                &format!("命中单文件索引 ({total_items} 项)，并发限流 (≤4) 拉取中..."),
                                40,
                            );
                            for row in arr.iter().take(total_items) {
                                let slug = row["slug"]
                                    .as_str()
                                    .or_else(|| row["name"].as_str())
                                    .unwrap_or("")
                                    .trim()
                                    .to_string();
                                if slug.is_empty() {
                                    continue;
                                }
                                let rel_md = row["path"]
                                    .as_str()
                                    .map(|p| p.trim_start_matches('/').to_string())
                                    .unwrap_or_else(|| format!("skills/builtin/{slug}/SKILL.md"));
                                let raw_url = format!(
                                    "https://raw.githubusercontent.com/{owner}/{repo}/main/{rel_md}"
                                );
                                let sem_c = Arc::clone(&sem);
                                let client_c = client.clone();
                                let mp_c = mirror_prefix.clone();
                                let cancel_c = cancel.clone();
                                let dest_root = self.user_skills_dir.join(format!("{repo}-{slug}"));
                                join_set.spawn(async move {
                                    let _permit = sem_c.acquire().await.ok()?;
                                    if cancel_c.is_cancelled() {
                                        return None;
                                    }
                                    let content = fetch_url_with_mirrors_cancellable(
                                        &client_c, &raw_url, &mp_c, &cancel_c,
                                    )
                                    .await
                                    .ok()??;
                                    if fs::create_dir_all(&dest_root).is_ok()
                                        && fs::write(dest_root.join("SKILL.md"), content).is_ok()
                                    {
                                        Some(slug)
                                    } else {
                                        None
                                    }
                                });
                            }
                            let mut downloaded = 0usize;
                            while let Some(res) = join_set.join_next().await {
                                if cancel.is_cancelled() {
                                    join_set.abort_all();
                                    *lock_or_recover(&self.skill_import_cancel) = None;
                                    anyhow::bail!("已取消 GitHub Skill 拉取");
                                }
                                if let Ok(Some(_)) = res {
                                    downloaded += 1;
                                    let pct = 40 + ((downloaded * 45) / total_items.max(1)).min(45) as u8;
                                    self.emit_skill_import_progress(
                                        &trimmed,
                                        "download",
                                        &format!("已下载 {downloaded}/{total_items} 个技能..."),
                                        pct,
                                    );
                                }
                            }
                            if downloaded > 0 {
                                self.emit_skill_import_progress(
                                    &trimmed,
                                    "index",
                                    "正在写入本地 FTS5 技能索引...",
                                    90,
                                );
                                let idx_path = self.skills_index_path.clone();
                                let dirs = self.collect_skill_dirs();
                                let total_in_db = tokio::task::spawn_blocking(move || -> usize {
                                    if let (Ok(idx), Ok(reg)) = (
                                        SkillsIndexStore::open(&idx_path),
                                        SkillRegistry::scan_dirs_merged(&dirs),
                                    ) {
                                        let _ = idx.index_registry(&reg, Some("library"));
                                        reg.len()
                                    } else {
                                        downloaded
                                    }
                                })
                                .await
                                .unwrap_or(downloaded);
                                self.emit_skill_import_progress(&trimmed, "done", "拉取完成", 100);
                                *lock_or_recover(&self.skill_import_cancel) = None;
                                return Ok(SyncPackSummary {
                                    source_dir: trimmed,
                                    indexed_count: downloaded,
                                    total_in_db,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                    linked_dest: Some(self.user_skills_dir.display().to_string()),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Step 2: Async shallow `git clone --depth 1` with 25s hard timeout, GIT_TERMINAL_PROMPT=0, mirror fallback & CancellationToken
        let base_git_url = if let Some((ref owner, ref repo, _)) = github_owner_repo {
            format!("https://github.com/{owner}/{repo}.git")
        } else if !trimmed.contains("://")
            && !trimmed.starts_with("git@")
            && trimmed.split('/').count() == 2
        {
            format!("https://github.com/{trimmed}.git")
        } else {
            trimmed.clone()
        };

        let mut git_candidates = Vec::new();
        if !mirror_prefix.is_empty() && base_git_url.starts_with("https://github.com/") {
            git_candidates.push(format!("{}/{}", mirror_prefix.trim_end_matches('/'), base_git_url));
        }
        git_candidates.push(base_git_url.clone());
        if mirror_prefix.is_empty() && base_git_url.starts_with("https://github.com/") {
            git_candidates.push(format!("https://ghfast.top/{base_git_url}"));
        }

        let repo_slug: String = base_git_url
            .trim_end_matches('/')
            .trim_end_matches(".git")
            .rsplit('/')
            .next()
            .unwrap_or("repo")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
            .collect();
        let repos_dir = self.user_skills_dir.join("_repos");
        fs::create_dir_all(&repos_dir)?;
        let target_dir = repos_dir.join(if repo_slug.is_empty() { "repo" } else { &repo_slug });

        let mut last_err = String::new();
        let mut cloned_ok = false;
        for (idx_cand, cand_url) in git_candidates.iter().enumerate() {
            if cancel.is_cancelled() {
                *lock_or_recover(&self.skill_import_cancel) = None;
                anyhow::bail!("已取消 GitHub Skill 拉取");
            }
            self.emit_skill_import_progress(
                &trimmed,
                "git",
                &format!(
                    "正在浅克隆仓库 ({}/{})...",
                    idx_cand + 1,
                    git_candidates.len()
                ),
                45 + (idx_cand as u8 * 15).min(30),
            );
            let mut cmd = hidden_command("git");
            cmd.env("GIT_TERMINAL_PROMPT", "0");
            if target_dir.join(".git").is_dir() {
                cmd.arg("-C")
                    .arg(&target_dir)
                    .args(["pull", "--ff-only"]);
            } else {
                let _ = fs::remove_dir_all(&target_dir);
                cmd.args(["clone", "--depth", "1", "--single-branch", cand_url])
                    .arg(&target_dir);
            }
            cmd.kill_on_drop(true)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());

            let child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("无法启动 git: {e}");
                    break;
                }
            };

            let outcome = tokio::select! {
                _ = cancel.cancelled() => {
                    *lock_or_recover(&self.skill_import_cancel) = None;
                    anyhow::bail!("已取消 GitHub Skill 拉取");
                }
                res = tokio::time::timeout(Duration::from_secs(25), child.wait_with_output()) => res
            };

            match outcome {
                Ok(Ok(out)) if out.status.success() => {
                    cloned_ok = true;
                    break;
                }
                Ok(Ok(out)) => {
                    last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                }
                Ok(Err(e)) => {
                    last_err = e.to_string();
                }
                Err(_) => {
                    // Timeout after 25s -> try next mirror candidate
                    last_err = format!("拉取超时（25s）: {cand_url}");
                }
            }
        }

        if !cloned_ok {
            *lock_or_recover(&self.skill_import_cancel) = None;
            anyhow::bail!(
                "拉取 GitHub Skill 失败（已尝试直连与镜像回退）: {}。建议在设置中配置镜像前缀或使用本地 .zip 导入。",
                if last_err.is_empty() { "网络不可达" } else { &last_err }
            );
        }

        self.emit_skill_import_progress(&trimmed, "index", "正在解析并索引 Skill 文件...", 88);
        let idx_path = self.skills_index_path.clone();
        let target_clone = target_dir.clone();
        let summary = tokio::task::spawn_blocking(move || -> anyhow::Result<SyncPackSummary> {
            let idx = SkillsIndexStore::open(&idx_path)?;
            Ok(idx.sync_cyberstrike_pack(&target_clone, None)?)
        })
        .await??;

        self.emit_skill_import_progress(&trimmed, "done", "技能包导入并索引完成", 100);
        *lock_or_recover(&self.skill_import_cancel) = None;
        Ok(summary)
    }

    pub fn import_skill_source(&self, source_spec: &str) -> anyhow::Result<SyncPackSummary> {
        let mgr = SkillLibraryManager::new(self.user_skills_dir.clone());
        let idx = SkillsIndexStore::open(&self.skills_index_path)?;
        Ok(mgr.import_source(source_spec, &idx)?)
    }

    pub fn sync_cyberstrike_pack(
        &self,
        source_dir: &str,
        link_into_library: bool,
    ) -> anyhow::Result<SyncPackSummary> {
        let started = Instant::now();
        let src = expand_tilde(source_dir.trim());
        if !src.exists() {
            anyhow::bail!("Skill source path does not exist: {}", src.display());
        }
        let reg = SkillRegistry::scan_dirs_merged(&[src.clone()])?;
        let mut copied = 0usize;
        let dest_root = self.user_skills_dir.join("cyberstrike");
        if link_into_library {
            fs::create_dir_all(&dest_root)?;
            for entry in reg.list() {
                let dest = dest_root.join(&entry.meta.name);
                copy_dir_all(&entry.skill_dir, &dest)?;
                copied += 1;
            }
        } else {
            copied = reg.len();
        }
        let total = self.list_skills(false).map(|v| v.len()).unwrap_or(copied);
        Ok(SyncPackSummary {
            source_dir: src.display().to_string(),
            indexed_count: copied,
            total_in_db: total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            linked_dest: if link_into_library {
                Some(dest_root.display().to_string())
            } else {
                None
            },
        })
    }

    pub fn list_security_tools(&self) -> Vec<SecurityToolStatus> {
        self.cached_security_tools.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub async fn refresh_security_tools(&self) -> Vec<SecurityToolStatus> {
        let shell_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.clone();
        let custom = self.custom_tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let weapons_dir = if self.skills_dir.is_dir() {
            Some(self.skills_dir.clone())
        } else {
            None
        };
        let probed = ToolRegistry::probe_all(&shell_cfg, weapons_dir.as_deref(), &custom)
            .await
            .unwrap_or_else(|_| self.cached_security_tools.lock().unwrap_or_else(|e| e.into_inner()).clone());
        *self.cached_security_tools.lock().unwrap_or_else(|e| e.into_inner()) = probed.clone();
        probed
    }

    pub async fn upsert_custom_tool(
        &self,
        mut spec: SecurityToolSpec,
    ) -> anyhow::Result<Vec<SecurityToolStatus>> {
        if spec.id.trim().is_empty() || spec.binary.trim().is_empty() {
            anyhow::bail!("tool id and binary cannot be empty");
        }
        spec.is_custom = true;
        {
            let mut guard = self.custom_tools.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|t| t.id != spec.id);
            guard.push(spec);
        }
        self.save_arsenal_disk_state();
        Ok(self.refresh_security_tools().await)
    }

    pub fn list_mcp_templates(&self) -> Vec<McpServerConfig> {
        cyberstrike_mcp_templates()
    }

    pub async fn probe_mcp_server(&self, server: McpServerConfig) -> McpProbeResultDto {
        let started = Instant::now();
        let server_name = server.name.clone();
        let transport = server.transport.clone();
        if transport == "builtin_rust" || server_name == "cyberchef" || server_name == "kali_mcp" {
            let mut hub = McpHub::empty();
            if server_name == "cyberchef" {
                hub.register_builtin(
                    Arc::clone(&self.cyberchef_server) as Arc<dyn handler_mcp::BuiltinMcpServer>
                );
            } else if server_name == "kali_mcp" {
                hub.register_builtin(
                    Arc::clone(&self.kali_server) as Arc<dyn handler_mcp::BuiltinMcpServer>
                );
            }
            let tools: Vec<NamespacedTool> = hub.list_tools().into_iter().cloned().collect();
            if !tools.is_empty() {
                return McpProbeResultDto {
                    server_name,
                    transport: "builtin_rust".to_string(),
                    reachable: true,
                    latency_ms: started.elapsed().as_millis() as u64,
                    tools,
                    error: None,
                };
            }
        }
        let mode = self.config.lock().unwrap_or_else(|e| e.into_inner()).runtime.mode;
        let timeout = self.config.lock().unwrap_or_else(|e| e.into_inner()).runtime.default_timeout_secs.min(8);
        let wd = self
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        match McpHub::connect_from_configs(std::slice::from_ref(&server), mode, timeout, wd.as_deref()).await {
            Ok(hub) => {
                let tools: Vec<NamespacedTool> =
                    hub.list_tools().into_iter().cloned().collect();
                let _ = hub.shutdown_all().await;
                McpProbeResultDto {
                    server_name,
                    transport,
                    reachable: true,
                    latency_ms: started.elapsed().as_millis() as u64,
                    tools,
                    error: None,
                }
            }
            Err(err) => McpProbeResultDto {
                server_name,
                transport,
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                tools: Vec::new(),
                error: Some(err.to_string()),
            },
        }
    }

    pub fn upsert_mcp_server(
        &self,
        server: McpServerConfig,
    ) -> anyhow::Result<Vec<McpServerConfig>> {
        if server.name.trim().is_empty() {
            anyhow::bail!("MCP server name cannot be empty");
        }
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(pos) = next_cfg.mcp_servers.iter().position(|m| m.name == server.name) {
            next_cfg.mcp_servers[pos] = server;
        } else {
            next_cfg.mcp_servers.push(server);
        }
        self.persist_config_snapshot(&next_cfg)?;
        let out = next_cfg.mcp_servers.clone();
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub fn delete_mcp_server(&self, name: &str) -> anyhow::Result<Vec<McpServerConfig>> {
        let mut next_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let before = next_cfg.mcp_servers.len();
        next_cfg.mcp_servers.retain(|m| m.name != name);
        if next_cfg.mcp_servers.len() == before {
            anyhow::bail!("MCP server '{name}' not found");
        }
        self.persist_config_snapshot(&next_cfg)?;
        let out = next_cfg.mcp_servers.clone();
        *self.config.lock().unwrap_or_else(|e| e.into_inner()) = next_cfg;
        Ok(out)
    }

    pub fn propose_skill_opt(
        &self,
        workspace_path: &Path,
        run_id: Option<&str>,
        skill_name: &str,
        skill_md_path: Option<&str>,
    ) -> anyhow::Result<SkillOptProposal> {
        let ws = Workspace::open(workspace_path)?;
        let gstore = GraphStore::open(&ws.graph_db_path())?;
        let target_run = match run_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => id.to_string(),
            None => gstore
                .list_runs()?
                .into_iter()
                .next()
                .map(|r| r.id)
                .ok_or_else(|| anyhow::anyhow!("no runs found in workspace"))?,
        };
        let graph = gstore.load_graph(&target_run)?;
        let resolved_md = skill_md_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let lib_cand = self.user_skills_dir.join(skill_name).join("SKILL.md");
                if lib_cand.is_file() {
                    lib_cand
                } else {
                    self.skills_dir.join(skill_name).join("SKILL.md")
                }
            });
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(SkillOptEngine::propose_deterministic(
            &brain,
            skill_name,
            &resolved_md,
            &graph,
        )?)
    }

    pub fn list_skill_opt_proposals(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<SkillOptProposal>> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(SkillOptEngine::list_proposals(&brain, status, limit)?)
    }

    pub fn approve_skill_opt(&self, proposal_id: &str) -> anyhow::Result<SkillOptProposal> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        let prop = SkillOptEngine::approve_proposal(&brain, proposal_id)?;
        if let Some(parent) = Path::new(&prop.skill_md_path).parent() {
            if let Ok(reg) = SkillRegistry::scan_dirs_merged(&[parent.to_path_buf()]) {
                if let Ok(idx) = SkillsIndexStore::open(&self.skills_index_path) {
                    let _ = idx.index_registry(&reg, Some("library"));
                }
            }
        }
        Ok(prop)
    }

    pub fn reject_skill_opt(
        &self,
        proposal_id: &str,
        reason: &str,
    ) -> anyhow::Result<SkillOptProposal> {
        let brain = BrainStore::open(&self.brain_db_path)?;
        Ok(SkillOptEngine::reject_proposal(&brain, proposal_id, reason)?)
    }
}

pub(super) fn collect_weapons_scripts(skills: &[SkillIndexEntry]) -> Vec<WeaponScriptDto> {
    let mut out = Vec::new();
    for s in skills {
        for script in &s.scripts {
            let name = script
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script")
                .to_string();
            out.push(WeaponScriptDto {
                name,
                skill_name: s.meta.name.clone(),
                category: s.meta.category.clone(),
                path: script.display().to_string(),
            });
        }
    }
    out
}

fn extra_cli_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(path_var) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(&appdata).join("npm"));
        dirs.push(PathBuf::from(&appdata).join("Claude Code Router").join("bin"));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        dirs.push(PathBuf::from(&local_app).join("Programs").join("Antigravity").join("bin"));
        dirs.push(PathBuf::from(&local_app).join("Programs").join("Microsoft VS Code").join("bin"));
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        dirs.push(PathBuf::from(&home).join(".local").join("bin"));
        dirs.push(PathBuf::from(&home).join(".grok").join("bin"));
        dirs.push(PathBuf::from(&home).join(".deepseek").join("bin"));
        dirs.push(PathBuf::from(&home).join(".cargo").join("bin"));
        dirs.push(PathBuf::from(&home).join(".npm-global").join("bin"));
    }
    if let Ok(npm_prefix) = std::env::var("npm_config_prefix") {
        let p = PathBuf::from(npm_prefix);
        dirs.push(p.join("bin"));
        dirs.push(p);
    }
    dirs
}

pub(super) fn resolve_cli_binary_path(binary: &str) -> Option<PathBuf> {
    let target = binary.trim().to_ascii_lowercase();
    if target.is_empty() {
        return None;
    }
    let dirs = extra_cli_search_dirs();
    let exts: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ""]
    } else {
        &[""]
    };
    for dir in &dirs {
        for ext in exts {
            let cand = dir.join(format!("{target}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    resolve_native_bundled_cli_path(&target)
}

/// Discovers native standalone / IDE-bundled CLI binaries when not directly on PATH:
/// - `claude`: `%LOCALAPPDATA%\Claude-3p\claude-code\<ver>\<hash>\claude.exe`,
///   `%LOCALAPPDATA%\Claude\claude-code\<ver>\<hash>\claude.exe`, `~/.claude/local/claude(.exe)`
/// - `codex`: `~/.vscode|~/.cursor|~/.antigravity/extensions/openai.chatgpt-*/bin/<arch>/codex(.exe)`
fn resolve_native_bundled_cli_path(target: &str) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        format!("{target}.exe")
    } else {
        target.to_string()
    };
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(PathBuf::from);

    if target == "claude" {
        if let Some(ref h) = home {
            let local_bin = h.join(".claude").join("local").join(&exe_name);
            if local_bin.is_file() {
                return Some(local_bin);
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local_app);
            for folder in ["Claude-3p", "Claude"] {
                let cc_root = base.join(folder).join("claude-code");
                if let Ok(vers) = fs::read_dir(&cc_root) {
                    let mut ver_dirs: Vec<PathBuf> = vers
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect();
                    ver_dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
                    for vdir in ver_dirs {
                        let direct = vdir.join(&exe_name);
                        if direct.is_file() {
                            return Some(direct);
                        }
                        if let Ok(sub) = fs::read_dir(&vdir) {
                            let mut hashes: Vec<PathBuf> = sub
                                .flatten()
                                .map(|e| e.path())
                                .filter(|p| p.is_dir())
                                .collect();
                            hashes.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
                            for hdir in hashes {
                                let bin = hdir.join(&exe_name);
                                if bin.is_file() {
                                    return Some(bin);
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if target == "codex" {
        if let Some(ref h) = home {
            let arch_dirs: &[&str] = if cfg!(windows) {
                &["windows-x86_64", "windows-aarch64"]
            } else if cfg!(target_os = "macos") {
                &["darwin-arm64", "darwin-x86_64"]
            } else {
                &["linux-x86_64", "linux-arm64"]
            };
            for ide_dir in [".vscode", ".cursor", ".antigravity"] {
                let ext_root = h.join(ide_dir).join("extensions");
                let Ok(entries) = fs::read_dir(&ext_root) else {
                    continue;
                };
                let mut exts: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.to_ascii_lowercase().starts_with("openai.chatgpt-"))
                    })
                    .collect();
                exts.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
                for ext in exts {
                    for arch in arch_dirs {
                        let cand = ext.join("bin").join(arch).join(&exe_name);
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }
    None
}

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pick_ephemeral_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(14096)
}

fn clean_cli_output(raw: &str) -> String {
    // Strip ANSI escape sequences and headless CLI server banners (e.g. CyberStrike "Server listening at ...")
    let mut cleaned = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c != '\r' {
            cleaned.push(c);
        }
    }
    cleaned
        .lines()
        .filter(|line| {
            let t = line.trim();
            !t.starts_with("Server listening at http://127.0.0.1:")
                && !t.starts_with("> cyberstrike · ")
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn short_cli_snippet(s: &str, max_chars: usize) -> String {
    let single = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = single.chars().take(max_chars).collect();
    if single.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

/// Parses a single stdout line from Codex (`--json`), Claude (`--output-format stream-json`),
/// Grok (`--output-format stream-json`), or plain headless CLI streams into live `StepStreamItem`s.
pub(crate) fn extract_live_steps_from_cli_line(
    agent_id: &str,
    line: &str,
    seq: &mut usize,
    elapsed_ms: u64,
) -> Vec<StepStreamItem> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let ev_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        // 1. Codex `--json` events
        if ev_type == "item.completed" || ev_type == "item.started" {
            if let Some(item) = val.get("item") {
                let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if ev_type == "item.completed" && itype == "command_execution" {
                    *seq += 1;
                    let cmd = item.get("command").and_then(|v| v.as_str()).unwrap_or("shell");
                    let code = item.get("exit_code").and_then(|v| v.as_i64()).map(|c| c as i32);
                    let agg = item
                        .get("aggregated_output")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    out.push(StepStreamItem {
                        id: format!("cli_{agent_id}_{}", *seq),
                        kind: "shell".to_string(),
                        title: format!("执行命令: {}", short_cli_snippet(cmd, 64)),
                        detail: format!("exit={}", code.unwrap_or(0)),
                        status: Some(if code.unwrap_or(0) == 0 { "done" } else { "error" }.to_string()),
                        output_preview: if agg.trim().is_empty() {
                            None
                        } else {
                            Some(agg.chars().take(1200).collect())
                        },
                        exit_code: code,
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(elapsed_ms),
                    });
                } else if ev_type == "item.completed" && itype == "file_change" {
                    *seq += 1;
                    let paths = item
                        .get("changes")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|c| c.get("path").and_then(|p| p.as_str()))
                                .take(3)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_else(|| "workspace file".to_string());
                    out.push(StepStreamItem {
                        id: format!("cli_{agent_id}_{}", *seq),
                        kind: "edit_file".to_string(),
                        title: format!("修改文件: {}", short_cli_snippet(&paths, 56)),
                        detail: "file_change".to_string(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(elapsed_ms),
                    });
                } else if ev_type == "item.completed" && itype == "agent_message" {
                    if let Some(txt) = item.get("text").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                        *seq += 1;
                        out.push(StepStreamItem {
                            id: format!("cli_{agent_id}_{}", *seq),
                            kind: "thought".to_string(),
                            title: format!("分析进展: {}", short_cli_snippet(txt, 60)),
                            detail: format!("{agent_id} step #{}", *seq),
                            status: Some("done".to_string()),
                            output_preview: Some(txt.chars().take(1000).collect()),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(elapsed_ms),
                        });
                    }
                }
            }
            return out;
        }

        // 2. Claude Code / Grok `stream-json` assistant tool_use & text blocks
        if ev_type == "assistant" {
            if let Some(blocks) = val
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_array())
            {
                for b in blocks {
                    let bt = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if bt == "tool_use" {
                        *seq += 1;
                        let tname = b.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                        let inp = b.get("input").unwrap_or(&serde_json::Value::Null);
                        let arg_hint = inp
                            .get("command")
                            .or_else(|| inp.get("cmd"))
                            .or_else(|| inp.get("file_path"))
                            .or_else(|| inp.get("path"))
                            .or_else(|| inp.get("pattern"))
                            .or_else(|| inp.get("query"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let title = if arg_hint.is_empty() {
                            format!("调用工具: {tname}")
                        } else {
                            format!("调用 {tname}: {}", short_cli_snippet(arg_hint, 54))
                        };
                        out.push(StepStreamItem {
                            id: format!("cli_{agent_id}_{}", *seq),
                            kind: if matches!(tname, "Bash" | "bash" | "run_terminal_command" | "exec_command") {
                                "shell".to_string()
                            } else {
                                "tool".to_string()
                            },
                            title,
                            detail: format!("{agent_id} · {tname}"),
                            status: Some("done".to_string()),
                            output_preview: Some(short_cli_snippet(&inp.to_string(), 600)),
                            exit_code: Some(0),
                            verdict_status: None,
                            evidence_path: None,
                            elapsed_ms: Some(elapsed_ms),
                        });
                    } else if bt == "text" {
                        if let Some(txt) = b.get("text").and_then(|v| v.as_str()).filter(|s| s.trim().len() >= 12) {
                            *seq += 1;
                            out.push(StepStreamItem {
                                id: format!("cli_{agent_id}_{}", *seq),
                                kind: "thought".to_string(),
                                title: format!("分析进展: {}", short_cli_snippet(txt, 60)),
                                detail: format!("{agent_id} step #{}", *seq),
                                status: Some("done".to_string()),
                                output_preview: Some(txt.chars().take(1000).collect()),
                                exit_code: Some(0),
                                verdict_status: None,
                                evidence_path: None,
                                elapsed_ms: Some(elapsed_ms),
                            });
                        }
                    }
                }
            }
            return out;
        }

        // 3. Claude / Grok tool_result events
        if ev_type == "tool_result" || ev_type == "user" {
            let content_preview = val
                .get("content")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .or_else(|| {
                    val.get("message")
                        .and_then(|m| m.get("content"))
                        .and_then(|c| c.as_array())
                        .and_then(|arr| {
                            arr.iter().find_map(|b| {
                                if b.get("type").and_then(|v| v.as_str()) == Some("tool_result") {
                                    b.get("content").and_then(|v| v.as_str()).map(ToString::to_string)
                                } else {
                                    None
                                }
                            })
                        })
                });
            if let Some(res_txt) = content_preview.filter(|s| !s.trim().is_empty()) {
                *seq += 1;
                out.push(StepStreamItem {
                    id: format!("cli_{agent_id}_{}", *seq),
                    kind: "tool".to_string(),
                    title: format!("工具返回: {}", short_cli_snippet(&res_txt, 58)),
                    detail: format!("{agent_id} result"),
                    status: Some("done".to_string()),
                    output_preview: Some(res_txt.chars().take(1200).collect()),
                    exit_code: Some(0),
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(elapsed_ms),
                });
            }
            return out;
        }

        // 3b. OpenAI Responses API live incremental events (`response.output_item.added`,
        // `response.function_call_arguments.done`, `response.output_text.delta`, `response.output_item.done`)
        if ev_type == "response.output_item.added" {
            if let Some(item) = val.get("item") {
                let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if itype == "function_call" {
                    *seq += 1;
                    let tname = item.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                    out.push(StepStreamItem {
                        id: format!("cli_{agent_id}_{}", *seq),
                        kind: if matches!(
                            tname,
                            "Bash" | "bash" | "run_terminal_command" | "exec_command" | "shell"
                        ) {
                            "shell".to_string()
                        } else {
                            "tool".to_string()
                        },
                        title: format!("开始调用工具: {tname}"),
                        detail: format!("{agent_id} · responses"),
                        status: Some("running".to_string()),
                        output_preview: None,
                        exit_code: None,
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(elapsed_ms),
                    });
                }
            }
            return out;
        }
        if ev_type == "response.function_call_arguments.done" {
            *seq += 1;
            let tname = val
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("function_call");
            let args_raw = val.get("arguments").and_then(|v| v.as_str()).unwrap_or("");
            let arg_hint = serde_json::from_str::<serde_json::Value>(args_raw)
                .ok()
                .and_then(|v| {
                    v.get("command")
                        .or_else(|| v.get("cmd"))
                        .or_else(|| v.get("path"))
                        .or_else(|| v.get("file_path"))
                        .or_else(|| v.get("query"))
                        .and_then(|s| s.as_str())
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| short_cli_snippet(args_raw, 54));
            let title = if arg_hint.is_empty() {
                format!("执行工具: {tname}")
            } else {
                format!("执行 {tname}: {}", short_cli_snippet(&arg_hint, 54))
            };
            out.push(StepStreamItem {
                id: format!("cli_{agent_id}_{}", *seq),
                kind: if matches!(
                    tname,
                    "Bash" | "bash" | "run_terminal_command" | "exec_command" | "shell"
                ) {
                    "shell".to_string()
                } else {
                    "tool".to_string()
                },
                title,
                detail: format!("{agent_id} · {tname}"),
                status: Some("done".to_string()),
                output_preview: if args_raw.trim().is_empty() {
                    None
                } else {
                    Some(short_cli_snippet(args_raw, 600))
                },
                exit_code: Some(0),
                verdict_status: None,
                evidence_path: None,
                elapsed_ms: Some(elapsed_ms),
            });
            return out;
        }
        if ev_type == "response.output_text.delta" {
            if let Some(delta) = val
                .get("delta")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.chars().count() >= 24)
            {
                *seq += 1;
                out.push(StepStreamItem {
                    id: format!("cli_{agent_id}_{}", *seq),
                    kind: "thought".to_string(),
                    title: format!("实时输出: {}", short_cli_snippet(delta, 60)),
                    detail: format!("{agent_id} · delta"),
                    status: Some("done".to_string()),
                    output_preview: Some(delta.chars().take(800).collect()),
                    exit_code: Some(0),
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(elapsed_ms),
                });
            }
            return out;
        }
        if ev_type == "response.output_item.done" {
            if let Some(item) = val.get("item") {
                let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if itype == "function_call" {
                    let tname = item.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                    let args_raw = item.get("arguments").and_then(|v| v.as_str()).unwrap_or("");
                    *seq += 1;
                    out.push(StepStreamItem {
                        id: format!("cli_{agent_id}_{}", *seq),
                        kind: "tool".to_string(),
                        title: format!("完成工具调用: {tname}"),
                        detail: format!("{agent_id} · {tname}"),
                        status: Some("done".to_string()),
                        output_preview: if args_raw.is_empty() {
                            None
                        } else {
                            Some(short_cli_snippet(args_raw, 600))
                        },
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(elapsed_ms),
                    });
                }
            }
            return out;
        }
        return out;
    }

    // 4. Plain text CLI progress lines (CyberStrike / OpenCode / Hermes / Pi / DeepSeek Harness)
    let clean = clean_cli_output(trimmed);
    if clean.len() >= 10
        && !clean.starts_with('{')
        && (clean.contains('$')
            || clean.contains("http")
            || clean.contains("Tool")
            || clean.contains("tool")
            || clean.contains("bash")
            || clean.contains("python")
            || clean.contains("curl")
            || clean.contains("Found")
            || clean.contains("发现"))
    {
        *seq += 1;
        out.push(StepStreamItem {
            id: format!("cli_{agent_id}_{}", *seq),
            kind: "tool".to_string(),
            title: short_cli_snippet(&clean, 68),
            detail: format!("{agent_id} live"),
            status: Some("done".to_string()),
            output_preview: Some(clean.chars().take(800).collect()),
            exit_code: Some(0),
            verdict_status: None,
            evidence_path: None,
            elapsed_ms: Some(elapsed_ms),
        });
    }
    out
}

pub(super) fn binary_in_path(binary: &str) -> bool {
    scan_binaries_in_path(&[binary]).contains(&binary.to_ascii_lowercase())
}

fn scan_binaries_in_path(binaries: &[&str]) -> HashSet<String> {
    let path_var = std::env::var("PATH").unwrap_or_default();
    let mut keys: Vec<String> = binaries
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    keys.sort();
    keys.dedup();
    let cache_key = format!("{path_var}|{}", keys.join(","));

    static PATH_CACHE: std::sync::OnceLock<
        StdMutex<Option<(std::time::Instant, String, HashSet<String>)>>,
    > = std::sync::OnceLock::new();
    let cache = PATH_CACHE.get_or_init(|| StdMutex::new(None));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((ts, ref cached_key, ref found_cached)) = *guard {
        if cached_key == &cache_key && ts.elapsed() < std::time::Duration::from_secs(15) {
            return found_cached.clone();
        }
    }

    let wanted: HashSet<String> = keys.into_iter().collect();
    let mut found = HashSet::new();
    for dir in extra_cli_search_dirs() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let lower = file_name.to_string_lossy().to_ascii_lowercase();
            let stem = if cfg!(windows) {
                lower
                    .strip_suffix(".exe")
                    .or_else(|| lower.strip_suffix(".cmd"))
                    .or_else(|| lower.strip_suffix(".bat"))
                    .unwrap_or(&lower)
            } else {
                lower.as_str()
            };
            if wanted.contains(stem) {
                found.insert(stem.to_string());
            }
        }
        if found.len() == wanted.len() {
            break;
        }
    }
    // Also detect native desktop / IDE-bundled claude & codex binaries when not on PATH
    for b in ["claude", "codex"] {
        if wanted.contains(b) && !found.contains(b) && resolve_native_bundled_cli_path(b).is_some() {
            found.insert(b.to_string());
        }
    }
    *guard = Some((std::time::Instant::now(), cache_key, found.clone()));
    found
}

fn scan_binaries_in_wsl(wsl_distro: &str, binaries: &[&str]) -> HashSet<String> {
    let distro = if wsl_distro.trim().is_empty() {
        "kali-linux"
    } else {
        wsl_distro.trim()
    }
    .to_string();
    let mut keys: Vec<String> = binaries
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    keys.sort();
    keys.dedup();
    let cache_key = format!("{distro}|{}", keys.join(","));

    static WSL_BIN_CACHE: std::sync::OnceLock<
        StdMutex<Option<(std::time::Instant, String, HashSet<String>)>>,
    > = std::sync::OnceLock::new();
    static WSL_PROBE_INFLIGHT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    let cache = WSL_BIN_CACHE.get_or_init(|| StdMutex::new(None));
    let cached_snapshot = {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, ref cached_key, ref found_cached)) = *guard {
            if cached_key == &cache_key && ts.elapsed() < std::time::Duration::from_secs(60) {
                return found_cached.clone();
            }
            Some(found_cached.clone())
        } else {
            None
        }
    };

    // Never block UI bootstrap or cold start on `wsl.exe` spawn: kick off a single background refresh thread.
    if !WSL_PROBE_INFLIGHT.swap(true, std::sync::atomic::Ordering::AcqRel) {
        let checks: String = keys
            .iter()
            .map(|b| format!("command -v '{b}' >/dev/null 2>&1 && echo '{b}'"))
            .collect::<Vec<_>>()
            .join("; ");
        std::thread::spawn(move || {
            let mut found = HashSet::new();
            if let Ok(out) = hidden_std_command("wsl.exe")
                .args(["-d", &distro, "--", "bash", "-lc", &checks])
                .output()
            {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let trimmed = line.trim().to_ascii_lowercase();
                    if !trimmed.is_empty() {
                        found.insert(trimmed);
                    }
                }
            }
            if let Some(c) = WSL_BIN_CACHE.get() {
                let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
                *g = Some((std::time::Instant::now(), cache_key, found));
            }
            WSL_PROBE_INFLIGHT.store(false, std::sync::atomic::Ordering::Release);
        });
    }

    cached_snapshot.unwrap_or_default()
}

fn arsenal_state_path(brain_db_path: &Path) -> PathBuf {
    brain_db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.handler"))
        .join("agent_gateway_state.json")
}

pub(super) fn load_agent_gateway_state(brain_db_path: &Path) -> AgentGatewayStateDisk {
    let path = arsenal_state_path(brain_db_path);
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<AgentGatewayStateDisk>(&raw) {
            return parsed;
        }
    }
    AgentGatewayStateDisk::default()
}

fn default_external_agent_skill_dirs() -> BTreeMap<String, PathBuf> {
    let mut dirs = BTreeMap::new();
    dirs.insert("claude".to_string(), expand_tilde("~/.claude/skills"));
    dirs.insert("codex".to_string(), expand_tilde("~/.codex/skills"));
    dirs.insert("opencode".to_string(), expand_tilde("~/.config/opencode/skills"));
    dirs.insert("cyberstrike".to_string(), expand_tilde("~/.cyberstrike/skill"));
    dirs.insert("agents".to_string(), expand_tilde("~/.agents/skills"));
    dirs
}

fn build_agent_gateway_snippet(agent_id: &str, endpoint: &str, model: Option<&str>) -> String {
    let m = model.unwrap_or("group/fast-triage");
    match agent_id {
        "claude" | "claude_desktop" => format!(
            "export ANTHROPIC_BASE_URL=\"{endpoint}\"\nexport ANTHROPIC_AUTH_TOKEN=\"handler-local-gateway\"\nclaude -p \"<task>\" --output-format stream-json --verbose --max-turns 10 --model claude-sonnet-4-5"
        ),
        "codex" => format!(
            "export OPENAI_BASE_URL=\"{endpoint}\"\nexport OPENAI_API_KEY=\"handler-local-gateway\"\ncodex exec --json -c 'model_providers.handler.wire_api=\"responses\"' -c 'model_providers.handler.base_url=\"{endpoint}\"' -c 'model_provider=\"handler\"' --model {m} \"<task>\""
        ),
        "grok" | "gork" => format!(
            "export XAI_API_KEY=\"handler-local-gateway\"\n# Isolated GROK_HOME config.toml -> base_url=\"{endpoint}\" (api_backend=\"responses\")\ngrok -p \"<task>\" --output-format stream-json --always-approve --max-turns 10 -m handler"
        ),
        "opencode" => format!(
            "export OPENAI_BASE_URL=\"{endpoint}\"\nexport OPENAI_API_KEY=\"handler-local-gateway\"\nopencode run \"<task>\""
        ),
        "gemini" => format!(
            "export GEMINI_API_BASE=\"{endpoint}\"\nexport OPENAI_BASE_URL=\"{endpoint}\"\ngemini -p \"<task>\""
        ),
        _ => format!(
            "export OPENAI_BASE_URL=\"{endpoint}\"\nexport OPENAI_API_KEY=\"handler-local-gateway\"\n# Target Model / Group: {m}"
        ),
    }
}

fn copy_dir_all(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst.join(entry.file_name()))?;
        } else if ty.is_file() {
            fs::copy(entry.path(), dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// Returns `true` when a workspace path is a Windows UNC path (`\\wsl.localhost\...`),
/// contains non-ASCII characters (e.g. Chinese directory names), or exceeds 90 characters.
pub(crate) fn workspace_needs_ascii_staging(ws_dir: &Path) -> bool {
    let s = ws_dir.to_string_lossy();
    s.starts_with("\\\\") || !s.is_ascii() || s.len() > 90
}

fn short_path_hash8(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:08x}", (h & 0xffff_ffff) as u32)
}

/// Mirrors a workspace into a short pure-ASCII staging folder (`~/.handler/tmp/w_<8hash>`)
/// to avoid cross-WSL UNC and Chinese-path I/O stalls for Windows external CLIs.
pub(crate) fn prepare_cli_ascii_stage(
    handler_home: &Path,
    orig_ws: &Path,
) -> anyhow::Result<PathBuf> {
    let hash = short_path_hash8(&orig_ws.to_string_lossy());
    let stage = handler_home.join("tmp").join(format!("w_{hash}"));
    fs::create_dir_all(&stage)?;
    sync_cli_stage_incremental(orig_ws, &stage)?;
    Ok(stage)
}

/// Incrementally copies files newer/different in `src` to `dst` while skipping bulky VCS/build trees.
pub(crate) fn sync_cli_stage_incremental(src: &Path, dst: &Path) -> anyhow::Result<usize> {
    if !src.is_dir() {
        return Ok(0);
    }
    fs::create_dir_all(dst)?;
    let mut copied = 0usize;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf(), 0usize)];
    while let Some((cur_src, cur_dst, depth)) = stack.pop() {
        if depth > 6 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur_src) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__"
            ) {
                continue;
            }
            let sp = entry.path();
            let dp = cur_dst.join(&name);
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let _ = fs::create_dir_all(&dp);
                stack.push((sp, dp, depth + 1));
            } else if ft.is_file() {
                let Ok(sm) = entry.metadata() else {
                    continue;
                };
                if sm.len() > 20 * 1024 * 1024 {
                    continue;
                }
                let need_copy = match fs::metadata(&dp) {
                    Ok(dm) => {
                        let s_mod = sm.modified().ok();
                        let d_mod = dm.modified().ok();
                        sm.len() != dm.len() || s_mod > d_mod
                    }
                    Err(_) => true,
                };
                if need_copy && fs::copy(&sp, &dp).is_ok() {
                    copied += 1;
                }
            }
        }
    }
    Ok(copied)
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn curated_online_skill_candidates() -> Vec<OnlineSkillCandidateDto> {
    vec![
        OnlineSkillCandidateDto {
            name: "skills".to_string(),
            full_name: "anthropics/skills".to_string(),
            description: "Official Claude Agent Skills library (coding, security review, tooling, MCP integration).".to_string(),
            url: "https://github.com/anthropics/skills".to_string(),
            stars: 14200,
            category: "official".to_string(),
            source: "精选技能市场".to_string(),
        },
        OnlineSkillCandidateDto {
            name: "nuclei-templates".to_string(),
            full_name: "projectdiscovery/nuclei-templates".to_string(),
            description: "Community-curated vulnerability scanning & verification templates for Nuclei & web targets.".to_string(),
            url: "https://github.com/projectdiscovery/nuclei-templates".to_string(),
            stars: 9800,
            category: "web".to_string(),
            source: "精选技能市场".to_string(),
        },
        OnlineSkillCandidateDto {
            name: "wstg".to_string(),
            full_name: "OWASP/wstg".to_string(),
            description: "OWASP Web Security Testing Guide v4.2 playbooks for Web, API, Auth, SSRF, and Business Logic audits.".to_string(),
            url: "https://github.com/OWASP/wstg".to_string(),
            stars: 5600,
            category: "web".to_string(),
            source: "精选技能市场".to_string(),
        },
        OnlineSkillCandidateDto {
            name: "PEASS-ng".to_string(),
            full_name: "peass-ng/PEASS-ng".to_string(),
            description: "Privilege Escalation Awesome Scripts SUITE (LinPEAS / WinPEAS) for host & kernel enumeration.".to_string(),
            url: "https://github.com/peass-ng/PEASS-ng".to_string(),
            stars: 16400,
            category: "privesc".to_string(),
            source: "精选技能市场".to_string(),
        },
        OnlineSkillCandidateDto {
            name: "SecLists".to_string(),
            full_name: "danielmiessler/SecLists".to_string(),
            description: "Standard security tester companion containing fuzzing wordlists, payloads, and discovery lists.".to_string(),
            url: "https://github.com/danielmiessler/SecLists".to_string(),
            stars: 61500,
            category: "recon".to_string(),
            source: "精选技能市场".to_string(),
        },
        OnlineSkillCandidateDto {
            name: "PayloadsAllTheThings".to_string(),
            full_name: "swisskyrepo/PayloadsAllTheThings".to_string(),
            description: "Comprehensive offensive payload cheat sheets for SQLi, XSS, SSTI, Deserialization, AD & Cloud.".to_string(),
            url: "https://github.com/swisskyrepo/PayloadsAllTheThings".to_string(),
            stars: 64200,
            category: "exploit".to_string(),
            source: "精选技能市场".to_string(),
        },
    ]
}

pub(super) async fn probe_binary_version_fast(binary: &str) -> Option<String> {
    let mut cmd = hidden_command(binary);
    cmd.arg("--version");
    let out = tokio::time::timeout(Duration::from_millis(900), cmd.output())
        .await
        .ok()?
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let fallback = String::from_utf8_lossy(&out.stderr);
    let line = txt
        .lines()
        .chain(fallback.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    Some(line.chars().take(48).collect())
}

fn parse_github_owner_repo(spec: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = spec.trim().trim_end_matches('/');
    if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
    {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 2 {
            let owner = parts[0].to_string();
            let repo = parts[1].trim_end_matches(".git").to_string();
            let subpath = if parts.len() >= 4 && (parts[2] == "tree" || parts[2] == "blob") {
                Some(parts[4..].join("/"))
            } else {
                None
            };
            return Some((owner, repo, subpath.filter(|s| !s.is_empty())));
        }
    } else if !trimmed.contains("://") && !trimmed.starts_with("git@") {
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 {
            return Some((
                parts[0].to_string(),
                parts[1].trim_end_matches(".git").to_string(),
                None,
            ));
        }
    }
    None
}

async fn fetch_url_with_mirrors_cancellable(
    client: &reqwest::Client,
    raw_url: &str,
    mirror_prefix: &str,
    cancel: &tokio_util::sync::CancellationToken,
) -> anyhow::Result<Option<String>> {
    let mut urls = Vec::new();
    let mp = mirror_prefix.trim().trim_end_matches('/');
    if !mp.is_empty() {
        urls.push(format!("{mp}/{raw_url}"));
    }
    urls.push(raw_url.to_string());
    if mp.is_empty() {
        urls.push(format!("https://ghfast.top/{raw_url}"));
    }
    for url in urls {
        if cancel.is_cancelled() {
            anyhow::bail!("已取消 GitHub Skill 拉取");
        }
        let resp = tokio::select! {
            _ = cancel.cancelled() => anyhow::bail!("已取消 GitHub Skill 拉取"),
            r = client.get(&url).send() => r
        };
        if let Ok(r) = resp {
            if r.status().is_success() {
                let text = tokio::select! {
                    _ = cancel.cancelled() => anyhow::bail!("已取消 GitHub Skill 拉取"),
                    t = r.text() => t
                };
                if let Ok(body) = text {
                    if !body.trim().is_empty() {
                        return Ok(Some(body));
                    }
                }
            }
        }
    }
    Ok(None)
}

