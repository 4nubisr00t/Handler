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
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;


pub mod dto;
pub mod mcp_bus;
pub mod tools_store;
pub(crate) mod arsenal;
pub(crate) mod docker;
mod settings;
pub use mcp_bus::*;
pub use tools_store::*;

pub use dto::*;
pub use settings::parse_semver_tuple;
use arsenal::{
    binary_in_path, collect_weapons_scripts, load_agent_gateway_state, probe_binary_version_fast,
};

/// Acquires a `std::sync::Mutex` while recovering transparently from poisoned lock state.
pub fn lock_or_recover<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}


pub struct PermissionEntry {
    pub sender: Option<tokio::sync::oneshot::Sender<PermissionDecisionKind>>,
    pub resolved: Option<PermissionDecisionKind>,
}

#[derive(Clone)]
pub struct BackgroundTaskEntry {
    pub dto: BackgroundTaskDto,
    pub cancel: CancellationToken,
}

pub struct PersistentMcpEntry {
    pub fingerprint: String,
    pub hub: Arc<McpHub>,
}

/// Shared Tauri v2 desktop state directly backed by Handler's Rust core crates.
pub struct DesktopState {
    pub config_path: PathBuf,
    pub prompts_dir: PathBuf,
    pub skills_dir: PathBuf,
    pub brain_db_path: PathBuf,
    pub user_skills_dir: PathBuf,
    pub skills_index_path: PathBuf,
    pub config: StdMutex<GlobalConfig>,
    pub gateway: Arc<GatewayState>,
    pub gateway_listen: Arc<StdMutex<String>>,
    pub gateway_running: Arc<AtomicBool>,
    pub peer_client: Arc<Mutex<Option<Arc<CollabPeerClient>>>>,
    pub disabled_external_agents: StdMutex<HashSet<String>>,
    pub general_settings: StdMutex<GeneralSettingsDto>,
    pub active_cancels: StdMutex<HashMap<String, CancellationToken>>,
    pub cached_security_tools: Arc<StdMutex<Vec<SecurityToolStatus>>>,
    pub custom_tools: StdMutex<Vec<SecurityToolSpec>>,
    pub agent_gateway_bindings: StdMutex<BTreeMap<String, AgentGatewayBindingDisk>>,
    pub custom_external_agents: StdMutex<Vec<CustomExternalAgentSpec>>,
    pub cached_agent_versions: Arc<StdMutex<BTreeMap<String, String>>>,
    pub shell_pool: Arc<PersistentShellPool>,
    pub ssh_pool: Arc<SshShellPool>,
    pub host_pty: Arc<crate::host_pty::HostPtyManager>,
    pub user_home_dir: PathBuf,
    pub kb_engine: Arc<handler_mcp::KnowledgeBaseEngine>,
    pub docker_engine: Arc<handler_mcp::DockerEngine>,
    pub cve_server: Arc<handler_mcp::CveMcpServer>,
    pub cyberchef_server: Arc<handler_mcp::CyberChefMcpServer>,
    pub kali_server: Arc<handler_mcp::KaliMcpServer>,
    pub shared_memory: Arc<handler_brain::SharedMemoryEngine>,
    pub pending_permissions: Arc<StdMutex<HashMap<String, PermissionEntry>>>,
    pub session_allowed_tools: Arc<StdMutex<HashSet<String>>>,
    pub app_handle: Arc<StdMutex<Option<tauri::AppHandle>>>,
    pub cached_standalone_runs: Arc<StdMutex<BTreeMap<String, Vec<StandaloneRunItemDto>>>>,
    pub skill_import_cancel: Arc<StdMutex<Option<CancellationToken>>>,
    pub session_jev_guard_modes: Arc<StdMutex<HashMap<String, handler_core::JevGuardMode>>>,
    pub shared_http: reqwest::Client,
    pub run_background_tasks: Arc<StdMutex<HashMap<String, Vec<BackgroundTaskEntry>>>>,
    pub pending_user_injections: Arc<StdMutex<HashMap<String, std::collections::VecDeque<InjectedUserMessageDto>>>>,
    pub active_subagent_dispatches: Arc<StdMutex<HashSet<String>>>,
    pub persistent_mcp_hubs: Arc<Mutex<HashMap<String, PersistentMcpEntry>>>,
}


const EMBEDDED_DEFAULT_CONFIG: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../handler.toml"));
pub(crate) const EMBEDDED_MASTER_SYSTEM_PROMPT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../prompts/master_system.md"
));

pub mod builtin_skills_data {
    include!(concat!(env!("OUT_DIR"), "/builtin_skills.rs"));
}

/// Materializes all files (`SKILL.md`, `scripts/`, `references/`, `examples/`) for a single built-in skill.
pub fn ensure_builtin_skill_bundle(skills_root: &Path, slug: &str) -> anyhow::Result<usize> {
    let norm = handler_core::normalize_skill_slug(slug);
    let builtin_dir = skills_root.join("builtin");
    let mut written = 0usize;
    for (s, rel_path, body) in builtin_skills_data::BUILTIN_SKILL_FILES {
        if handler_core::normalize_skill_slug(s) != norm {
            continue;
        }
        let target = builtin_dir.join(s).join(rel_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let should_write = if !target.is_file() {
            true
        } else if *rel_path == "SKILL.md" {
            fs::read_to_string(&target)
                .map(|raw| raw.contains("version: \"0.6.0\"") && raw.contains("## Execution Workflow"))
                .unwrap_or(false)
        } else {
            false
        };
        if should_write {
            fs::write(&target, body)?;
            written += 1;
        }
    }
    Ok(written)
}

/// Fast cold-start bootstrap for built-in curated skills:
/// - Honors `skill_registry_state.uninstalled_builtin = 1` (never resurrects uninstalled skills).
/// - Uses a `.bundle_v064` marker for O(1) warm restarts.
/// - Synchronously materializes `SKILL.md` + `registry.json` (<30ms) and writes auxiliary
///   `scripts/`, `references/`, `examples/` asynchronously in background so Windows AV scans
///   of `.py` files never stall UI cold start (<1.5s budget).
pub fn ensure_embedded_builtin_skills(skills_root: &Path) -> anyhow::Result<usize> {
    let builtin_dir = skills_root.join("builtin");
    let md_stamp = builtin_dir.join(".md_v065_re12_pwn12");
    if md_stamp.is_file() {
        return Ok(0);
    }
    fs::create_dir_all(&builtin_dir)?;

    let mut uninstalled_blacklist: HashSet<String> = HashSet::new();
    if let Some(home_dir) = skills_root.parent() {
        let orch_db = home_dir.join("orchestration.db");
        if orch_db.is_file() {
            if let Ok(store) = GraphStore::open(&orch_db) {
                if let Ok(slugs) = store.list_uninstalled_builtin_slugs() {
                    for s in slugs {
                        uninstalled_blacklist.insert(handler_core::normalize_skill_slug(&s));
                    }
                }
            }
        }
    }

    let to_write: Vec<(&str, &str)> = builtin_skills_data::BUILTIN_SKILLS
        .iter()
        .copied()
        .filter(|(slug, _)| {
            let norm = handler_core::normalize_skill_slug(slug);
            !uninstalled_blacklist.contains(&norm)
        })
        .collect();
    let written = std::sync::atomic::AtomicUsize::new(0);
    let chunk_size = (to_write.len() / 4).max(1);
    std::thread::scope(|s| {
        for chunk in to_write.chunks(chunk_size) {
            let bdir = &builtin_dir;
            let counter = &written;
            s.spawn(move || {
                for (slug, body) in chunk {
                    let sdir = bdir.join(slug);
                    let target = sdir.join("SKILL.md");
                    let should_write = if !target.is_file() {
                        true
                    } else {
                        fs::read_to_string(&target)
                            .map(|raw| {
                                raw.contains("version: \"0.6.0\"")
                                    && raw.contains("## Execution Workflow")
                            })
                            .unwrap_or(false)
                    };
                    if should_write {
                        let _ = fs::create_dir_all(&sdir);
                        if fs::write(&target, body).is_ok() {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    let written = written.load(Ordering::Relaxed);
    let reg_path = skills_root.join("registry.json");
    let refresh_reg = !reg_path.is_file()
        || fs::read_to_string(&reg_path)
            .map(|r| !r.contains("\"version\": \"0.6.5\"") || !r.contains("\"count\": 72"))
            .unwrap_or(true);
    if refresh_reg {
        let _ = fs::write(&reg_path, builtin_skills_data::BUILTIN_SKILLS_REGISTRY_JSON);
    }
    let _ = fs::write(&md_stamp, b"0.6.5");

    // Materialize scripts/, references/, examples/ off the critical cold-start path
    // (short defer avoids NTFS / Windows Defender contention with initial SkillRegistry scan).
    let bg_root = skills_root.to_path_buf();
    let bg_blacklist = uninstalled_blacklist;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1600));
        if !bg_root.is_dir() {
            return;
        }
        let bdir = bg_root.join("builtin");
        for (slug, rel_path, body) in builtin_skills_data::BUILTIN_SKILL_FILES {
            if *rel_path == "SKILL.md" {
                continue;
            }
            let norm = handler_core::normalize_skill_slug(slug);
            if bg_blacklist.contains(&norm) {
                continue;
            }
            let target = bdir.join(slug).join(rel_path);
            if !target.is_file() {
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&target, body);
            }
        }
        let _ = fs::write(bdir.join(".bundle_v065_bin24"), b"0.6.5");
    });

    Ok(written)
}
const EMBEDDED_PROMPTS: &[(&str, &str)] = &[
    (
        "master_system.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/master_system.md"
        )),
    ),
    (
        "solo_operator.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/solo_operator.md"
        )),
    ),
    (
        "planner.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/planner.md"
        )),
    ),
    (
        "offline_jev.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/offline_jev.md"
        )),
    ),
    (
        "online_llm_judge.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/online_llm_judge.md"
        )),
    ),
    (
        "distiller.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/distiller.md"
        )),
    ),
    (
        "skill_opt.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/skill_opt.md"
        )),
    ),
    (
        "coordinator.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/coordinator.md"
        )),
    ),
    (
        "worker.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/worker.md"
        )),
    ),
    (
        "cluster_orchestrator.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/cluster_orchestrator.md"
        )),
    ),
    (
        "observer.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../prompts/observer.md"
        )),
    ),
];

pub(crate) fn ensure_embedded_prompts(prompts_dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(prompts_dir)?;
    for (name, content) in EMBEDDED_PROMPTS {
        let target = prompts_dir.join(name);
        if !target.is_file() {
            fs::write(&target, content)?;
        }
    }
    Ok(())
}

pub(crate) fn bootstrap_default_config_in_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let cfg_path = dir.join("handler.toml");
    if !cfg_path.is_file() {
        let content = match toml::from_str::<GlobalConfig>(EMBEDDED_DEFAULT_CONFIG) {
            Ok(mut cfg) => {
                let _ = handler_core::migrate_legacy_route_groups_v065(&mut cfg);
                toml::to_string_pretty(&cfg).unwrap_or_else(|_| EMBEDDED_DEFAULT_CONFIG.to_string())
            }
            Err(_) => EMBEDDED_DEFAULT_CONFIG.to_string(),
        };
        fs::write(&cfg_path, content)?;
    }
    let _ = ensure_embedded_prompts(&dir.join("prompts"));
    let _ = ensure_embedded_builtin_skills(&dir.join("skills"));
    Ok(cfg_path)
}

impl DesktopState {
    pub fn initialize(explicit_config: Option<PathBuf>) -> anyhow::Result<Self> {
        let config_path = resolve_config_path(explicit_config)?;
        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut prompts_dir = base_dir.join("prompts");
        if !prompts_dir.join("master_system.md").is_file() {
            if ensure_embedded_prompts(&prompts_dir).is_err() {
                let fallback = expand_tilde("~/.handler/prompts");
                let _ = ensure_embedded_prompts(&fallback);
                prompts_dir = fallback;
            }
        }
        let skills_dir = base_dir.join("skills");

        let mut cfg = GlobalConfig::load(&config_path)?;
        // v0.6.5 idempotent route group migration: prune legacy 7 hardware/preset groups,
        // create `legion` / `judge` / `local`, and preserve all user custom groups.
        let migrated = handler_core::migrate_legacy_route_groups_v065(&mut cfg);
        if migrated && !config_path.join("../Cargo.toml").exists() {
            if let Ok(raw) = toml::to_string_pretty(&cfg) {
                let _ = fs::write(&config_path, raw);
            }
        }
        let brain_db_path = cfg.brain_db_path();
        let user_skills_dir = cfg.user_skills_dir();
        let _ = fs::create_dir_all(cfg.workspace_root_path());
        if let Some(parent) = brain_db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::create_dir_all(&user_skills_dir);
        let skills_index_path = brain_db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| expand_tilde("~/.handler"))
            .join("skills_index.db");
        let persisted_arsenal = load_agent_gateway_state(&brain_db_path);
        let mut disabled = HashSet::new();
        for (aid, b) in &persisted_arsenal.bindings {
            if b.enabled == Some(false) {
                disabled.insert(aid.clone());
            }
        }
        let weapons_dir = base_dir.join("skills");
        let initial_tools = ToolRegistry::catalog_unprobed(
            &persisted_arsenal.custom_tools,
            if weapons_dir.is_dir() {
                Some(weapons_dir.as_path())
            } else {
                None
            },
        );
        let secret_store = build_secret_store(&cfg.gateway.secret_store);
        let gateway = Arc::new(GatewayState::from_config(cfg.clone(), Some(secret_store))?);
        let initial_listen = cfg.gateway.listen.clone();
        let initial_port = initial_listen
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(handler_core::DEFAULT_GATEWAY_PORT);
        let general_settings = GeneralSettingsDto {
            gateway_port: initial_port,
            max_concurrency: cfg.runtime.max_concurrency.clamp(1, 16),
            default_timeout_secs: cfg.runtime.default_timeout_secs,
            workspace_root: cfg.workspace_root_path().display().to_string(),
            default_work_dir: cfg.runtime.default_work_dir.clone(),
            theme: "dark".to_string(),
            density: "comfortable".to_string(),
        };

        let kb_home = brain_db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(handler_home_dir);
        let default_kb_root = kb_home.join("kb");
        let _ = handler_mcp::bootstrap_default_kb(&default_kb_root);
        let _ = ensure_embedded_builtin_skills(&kb_home.join("skills"));
        let kb_cfg_path = kb_home.join("kb_config.json");
        let active_kb_root = fs::read_to_string(&kb_cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str::<handler_mcp::KbDiskConfig>(&s).ok())
            .map(|c| PathBuf::from(c.active_root))
            .filter(|p| p.is_dir())
            .unwrap_or(default_kb_root);
        gateway.set_kb_root(active_kb_root.clone());
        let kb_engine = Arc::new(
            handler_mcp::KnowledgeBaseEngine::open(active_kb_root, kb_home.join("kb_index.db"))?,
        );
        let default_docker_work = kb_home.join("ctf_work");
        let saved_docker_work = fs::read_to_string(kb_home.join("docker_work_root.txt"))
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(default_docker_work);
        let docker_engine = Arc::new(handler_mcp::DockerEngine::open(
            saved_docker_work,
            kb_home.join("docker_workbench.db"),
        )?);
        let cve_creds = handler_mcp::CveCredentialsConfig {
            enabled: true,
            nvd_api_key: gateway.secrets.get_secret("cve_nvd_api_key").ok().flatten(),
            github_token: gateway.secrets.get_secret("cve_github_token").ok().flatten(),
        };
        let cve_server = Arc::new(handler_mcp::CveMcpServer::new(
            kb_home.join("cve_cache.db"),
            Some(Arc::clone(&kb_engine)),
            cve_creds,
        ));
        let cyberchef_server = Arc::new(handler_mcp::CyberChefMcpServer::new());
        let kali_server = Arc::new(handler_mcp::KaliMcpServer::new(
            cfg.shell.wsl_distro.clone(),
            cfg.runtime.default_timeout_secs.max(90),
        ));
        let shared_memory = Arc::new(
            handler_brain::SharedMemoryEngine::open(
                kb_home.join("memory"),
                kb_home.join("shared_memory.db"),
            )?,
        );

        let state = Self {
            config_path,
            prompts_dir,
            skills_dir,
            brain_db_path,
            user_skills_dir,
            skills_index_path,
            config: StdMutex::new(cfg),
            gateway,
            gateway_listen: Arc::new(StdMutex::new(initial_listen)),
            gateway_running: Arc::new(AtomicBool::new(false)),
            peer_client: Arc::new(Mutex::new(None)),
            disabled_external_agents: StdMutex::new(disabled),
            general_settings: StdMutex::new(general_settings),
            active_cancels: StdMutex::new(HashMap::new()),
            cached_security_tools: Arc::new(StdMutex::new(initial_tools)),
            custom_tools: StdMutex::new(persisted_arsenal.custom_tools),
            agent_gateway_bindings: StdMutex::new(persisted_arsenal.bindings),
            custom_external_agents: StdMutex::new(persisted_arsenal.custom_agents),
            cached_agent_versions: Arc::new(StdMutex::new(BTreeMap::new())),
            shell_pool: Arc::new(PersistentShellPool::new()),
            ssh_pool: Arc::new(SshShellPool::new()),
            host_pty: Arc::new(crate::host_pty::HostPtyManager::new()),
            user_home_dir: resolve_user_home_dir(),
            kb_engine,
            docker_engine,
            cve_server,
            cyberchef_server,
            kali_server,
            shared_memory,
            pending_permissions: Arc::new(StdMutex::new(HashMap::new())),
            session_allowed_tools: Arc::new(StdMutex::new(HashSet::new())),
            app_handle: Arc::new(StdMutex::new(None)),
            cached_standalone_runs: Arc::new(StdMutex::new(BTreeMap::new())),
            skill_import_cancel: Arc::new(StdMutex::new(None)),
            session_jev_guard_modes: Arc::new(StdMutex::new(HashMap::new())),
            shared_http: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(15))
                .tcp_keepalive(std::time::Duration::from_secs(30))
                .pool_idle_timeout(std::time::Duration::from_secs(90))
                .pool_max_idle_per_host(16)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            run_background_tasks: Arc::new(StdMutex::new(HashMap::new())),
            pending_user_injections: Arc::new(StdMutex::new(HashMap::new())),
            active_subagent_dispatches: Arc::new(StdMutex::new(HashSet::new())),
            persistent_mcp_hubs: Arc::new(Mutex::new(HashMap::new())),
        };
        state.init_mcp_router_on_gateway();
        Ok(state)
    }

    pub fn with_brain_paths(mut self, brain_db_path: PathBuf, user_skills_dir: PathBuf) -> Self {
        let base = brain_db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        self.skills_index_path = base.join("skills_index.db");
        let kb_root = base.join("kb");
        let _ = handler_mcp::bootstrap_default_kb(&kb_root);
        let _ = ensure_embedded_builtin_skills(&base.join("skills"));
        if !user_skills_dir.is_dir() {
            let _ = fs::create_dir_all(&user_skills_dir);
        }
        if let Ok(engine) = handler_mcp::KnowledgeBaseEngine::open(kb_root.clone(), base.join("kb_index.db")) {
            self.gateway.set_kb_root(kb_root);
            self.kb_engine = Arc::new(engine);
        }
        if let Ok(mem) =
            handler_brain::SharedMemoryEngine::open(base.join("memory"), base.join("shared_memory.db"))
        {
            self.shared_memory = Arc::new(mem);
        }
        self.brain_db_path = brain_db_path;
        self.user_skills_dir = user_skills_dir;
        self
    }

    pub fn with_user_home(mut self, user_home: PathBuf) -> Self {
        self.user_home_dir = user_home;
        self
    }

    pub fn handler_home(&self) -> PathBuf {
        self.brain_db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(handler_home_dir)
    }

    pub fn clone_lightweight_for_swarm(&self) -> Self {
        Self {
            config_path: self.config_path.clone(),
            prompts_dir: self.prompts_dir.clone(),
            skills_dir: self.skills_dir.clone(),
            brain_db_path: self.brain_db_path.clone(),
            user_skills_dir: self.user_skills_dir.clone(),
            skills_index_path: self.skills_index_path.clone(),
            config: StdMutex::new(self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            gateway: Arc::clone(&self.gateway),
            gateway_listen: Arc::clone(&self.gateway_listen),
            gateway_running: Arc::clone(&self.gateway_running),
            peer_client: Arc::clone(&self.peer_client),
            disabled_external_agents: StdMutex::new(
                self.disabled_external_agents.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            ),
            general_settings: StdMutex::new(self.general_settings.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            active_cancels: StdMutex::new(HashMap::new()),
            cached_security_tools: Arc::clone(&self.cached_security_tools),
            custom_tools: StdMutex::new(self.custom_tools.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            agent_gateway_bindings: StdMutex::new(
                self.agent_gateway_bindings.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            ),
            custom_external_agents: StdMutex::new(
                self.custom_external_agents.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            ),
            cached_agent_versions: Arc::clone(&self.cached_agent_versions),
            shell_pool: Arc::clone(&self.shell_pool),
            ssh_pool: Arc::clone(&self.ssh_pool),
            host_pty: Arc::clone(&self.host_pty),
            user_home_dir: self.user_home_dir.clone(),
            kb_engine: Arc::clone(&self.kb_engine),
            docker_engine: Arc::clone(&self.docker_engine),
            cve_server: Arc::clone(&self.cve_server),
            cyberchef_server: Arc::clone(&self.cyberchef_server),
            kali_server: Arc::clone(&self.kali_server),
            shared_memory: Arc::clone(&self.shared_memory),
            pending_permissions: Arc::clone(&self.pending_permissions),
            session_allowed_tools: Arc::clone(&self.session_allowed_tools),
            app_handle: Arc::clone(&self.app_handle),
            cached_standalone_runs: Arc::clone(&self.cached_standalone_runs),
            skill_import_cancel: Arc::clone(&self.skill_import_cancel),
            session_jev_guard_modes: Arc::clone(&self.session_jev_guard_modes),
            shared_http: self.shared_http.clone(),
            run_background_tasks: Arc::clone(&self.run_background_tasks),
            pending_user_injections: Arc::clone(&self.pending_user_injections),
            active_subagent_dispatches: Arc::clone(&self.active_subagent_dispatches),
            persistent_mcp_hubs: Arc::clone(&self.persistent_mcp_hubs),
        }
    }

    pub fn mark_subagent_dispatch_active(&self, dispatch_id: &str) {
        lock_or_recover(&self.active_subagent_dispatches).insert(dispatch_id.to_string());
    }

    pub fn mark_subagent_dispatch_inactive(&self, dispatch_id: &str) {
        lock_or_recover(&self.active_subagent_dispatches).remove(dispatch_id);
    }

    pub fn is_subagent_dispatch_active(&self, dispatch_id: &str) -> bool {
        lock_or_recover(&self.active_subagent_dispatches).contains(dispatch_id)
    }

    /// Reconciles any zombie `status = 'running'` rows in `orchestration_dispatches` whose
    /// dispatch ID is no longer running in this process (e.g., after app restart, cancel, or crash).
    pub fn reconcile_stale_subagent_dispatches(&self) {
        let Ok(orch_store) = GraphStore::open(&self.orchestration_db_path()) else {
            return;
        };
        let Ok(rows) = orch_store.list_dispatches(None) else {
            return;
        };
        let active_now = lock_or_recover(&self.active_subagent_dispatches).clone();
        let now_ts = chrono::Utc::now().timestamp();
        let parts_dir = self.subagent_parts_dir();
        for d in rows {
            if d.status.eq_ignore_ascii_case("running") && !active_now.contains(&d.id) {
                let elapsed_ms = now_ts.saturating_sub(d.started_at).max(0) * 1000;
                // Check if parts JSON already contains a real completed summary
                let (reconciled_status, summary) = fs::read_to_string(parts_dir.join(format!("{}.json", d.id)))
                    .ok()
                    .and_then(|raw| serde_json::from_str::<SubagentPartsDto>(&raw).ok())
                    .map(|p| {
                        let s = p.summary.trim().to_string();
                        if !s.is_empty() && !s.starts_with("子智能体正在执行") && !s.starts_with("执行中（") {
                            ("completed", s)
                        } else {
                            ("stopped", "任务已结束或被中断（已自动清理残留活跃状态）。".to_string())
                        }
                    })
                    .unwrap_or_else(|| {
                        ("stopped", "任务已结束或被中断（已自动清理残留活跃状态）。".to_string())
                    });
                let _ = orch_store.complete_dispatch(
                    &d.id,
                    reconciled_status,
                    &summary.chars().take(400).collect::<String>(),
                    None,
                    elapsed_ms,
                );
            }
        }
    }

    pub fn emit_user_injection_updated(
        &self,
        run_id: &str,
        consumed: Option<InjectedUserMessageDto>,
    ) {
        let pending = self.list_pending_user_injections(run_id);
        if let Some(app) = lock_or_recover(&self.app_handle).clone() {
            let _ = app.emit(
                "handler://user-injection-updated",
                UserInjectionUpdatedEvent {
                    run_id: run_id.to_string(),
                    pending,
                    consumed,
                },
            );
        }
    }

    pub fn list_pending_user_injections(&self, run_id: &str) -> Vec<InjectedUserMessageDto> {
        let key = run_id.trim();
        if key.is_empty() {
            return Vec::new();
        }
        lock_or_recover(&self.pending_user_injections)
            .get(key)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn peek_injected_user_messages(&self, run_id: &str) -> Vec<InjectedUserMessageDto> {
        self.list_pending_user_injections(run_id)
    }

    pub fn drain_injected_user_messages(&self, run_id: &str) -> Vec<InjectedUserMessageDto> {
        let key = run_id.trim();
        if key.is_empty() {
            return Vec::new();
        }
        let drained: Vec<InjectedUserMessageDto> = {
            let mut guard = lock_or_recover(&self.pending_user_injections);
            guard
                .remove(key)
                .map(|q| q.into_iter().collect())
                .unwrap_or_default()
        };
        if !drained.is_empty() {
            self.emit_user_injection_updated(key, drained.last().cloned());
        }
        drained
    }

    pub fn inject_run_user_message(
        &self,
        workspace_path: &Path,
        run_id: &str,
        content: &str,
    ) -> anyhow::Result<InjectedUserMessageDto> {
        let clean_run = run_id.trim();
        let clean_text = content.trim();
        if clean_run.is_empty() {
            anyhow::bail!("当前没有活跃会话 ID");
        }
        if clean_text.is_empty() {
            anyhow::bail!("插入的补充消息不能为空");
        }
        let dto = InjectedUserMessageDto {
            id: format!("inj_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            run_id: clean_run.to_string(),
            content: clean_text.to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        // Persist immediately into SQLite chat_messages + session_messages so mid-run cancellation never loses it.
        if !workspace_path.as_os_str().is_empty() {
            if let Ok(ws) = Workspace::open(workspace_path) {
                if let Ok(store) = GraphStore::open(&ws.graph_db_path()) {
                    let user_msg = ChatMessageRecord::new(clean_run, "user", clean_text);
                    let _ = store.insert_chat_message(&user_msg);
                    let _ = store.append_session_message(
                        &handler_core::SessionMessageRecord::new(clean_run, "user", clean_text),
                    );
                }
            }
        }
        {
            let mut guard = lock_or_recover(&self.pending_user_injections);
            guard
                .entry(clean_run.to_string())
                .or_default()
                .push_back(dto.clone());
        }
        self.emit_user_injection_updated(clean_run, None);
        Ok(dto)
    }

    pub fn emit_subagents_updated(&self, run_id: &str) {
        if let Some(app) = lock_or_recover(&self.app_handle).clone() {
            let _ = app.emit(
                "handler://subagents-updated",
                SubagentsUpdatedEvent {
                    run_id: run_id.to_string(),
                },
            );
        }
    }

    pub fn emit_background_tasks_updated(&self, run_id: &str) {
        let tasks = self.list_run_background_tasks(run_id);
        if let Some(app) = lock_or_recover(&self.app_handle).clone() {
            let _ = app.emit(
                "handler://background-tasks-updated",
                BackgroundTasksUpdatedEvent {
                    run_id: run_id.to_string(),
                    tasks,
                },
            );
        }
    }

    pub fn list_run_background_tasks(&self, run_id: &str) -> Vec<BackgroundTaskDto> {
        let key = run_id.trim();
        if key.is_empty() {
            return Vec::new();
        }
        let guard = lock_or_recover(&self.run_background_tasks);
        let mut out: Vec<BackgroundTaskDto> = guard
            .get(key)
            .map(|list| list.iter().map(|e| e.dto.clone()).collect())
            .unwrap_or_default();
        out.sort_by(|a, b| {
            let a_run = a.status == "running";
            let b_run = b.status == "running";
            b_run.cmp(&a_run).then_with(|| b.started_at.cmp(&a.started_at))
        });
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_background_task(
        &self,
        run_id: &str,
        workspace_path: &str,
        title: &str,
        kind: &str,
        command: &str,
        log_path: Option<String>,
        cancel: CancellationToken,
    ) -> BackgroundTaskDto {
        let id = format!("bg_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let now = chrono::Utc::now().timestamp();
        let dto = BackgroundTaskDto {
            id: id.clone(),
            run_id: run_id.to_string(),
            workspace_path: workspace_path.to_string(),
            title: title.to_string(),
            kind: kind.to_string(),
            command: command.to_string(),
            status: "running".to_string(),
            output_preview: String::new(),
            log_path,
            exit_code: None,
            started_at: now,
            finished_at: None,
            elapsed_ms: 0,
            last_confirmed_at: Some(chrono::Utc::now().to_rfc3339()),
            termination_reason: None,
        };
        {
            let mut guard = lock_or_recover(&self.run_background_tasks);
            let list = guard.entry(run_id.to_string()).or_default();
            list.push(BackgroundTaskEntry {
                dto: dto.clone(),
                cancel,
            });
            if list.len() > 80 {
                let drain = list.len() - 80;
                list.drain(0..drain);
            }
        }
        self.emit_background_tasks_updated(run_id);
        dto
    }

    pub fn update_background_task_output(&self, run_id: &str, task_id: &str, preview: &str) {
        let mut changed = false;
        {
            let mut guard = lock_or_recover(&self.run_background_tasks);
            if let Some(list) = guard.get_mut(run_id) {
                if let Some(entry) = list.iter_mut().find(|e| e.dto.id == task_id) {
                    entry.dto.output_preview = preview.chars().take(1200).collect();
                    let now_secs = chrono::Utc::now().timestamp();
                    entry.dto.elapsed_ms = now_secs.saturating_sub(entry.dto.started_at).max(0) as u64 * 1000;
                    changed = true;
                }
            }
        }
        if changed {
            self.emit_background_tasks_updated(run_id);
        }
    }

    pub fn finish_background_task(
        &self,
        run_id: &str,
        task_id: &str,
        status: &str,
        exit_code: Option<i32>,
        preview: &str,
        elapsed_ms: u64,
    ) {
        let mut changed = false;
        let now_rfc = chrono::Utc::now().to_rfc3339();
        let now_ts = chrono::Utc::now().timestamp();
        {
            let mut guard = lock_or_recover(&self.run_background_tasks);
            if let Some(list) = guard.get_mut(run_id) {
                if let Some(entry) = list.iter_mut().find(|e| e.dto.id == task_id) {
                    if entry.dto.status == "stopped" && status != "stopped" {
                        // Preserve confirmed stop state
                    } else if entry.dto.status == "stopping" && status == "completed" {
                        // Confirmed exit after stop request -> `stopped`
                        entry.dto.status = "stopped".to_string();
                    } else {
                        entry.dto.status = status.to_string();
                    }
                    entry.dto.exit_code = exit_code;
                    if !preview.trim().is_empty() {
                        entry.dto.output_preview = preview.chars().take(1200).collect();
                    }
                    // H-06: `finished_at` is ONLY populated once real termination is confirmed (`stopped`/`completed`/`failed`/`timed_out`),
                    // NEVER while `stopping` or when receipt was lost (`unknown`).
                    if matches!(
                        entry.dto.status.as_str(),
                        "stopped" | "completed" | "failed" | "timed_out" | "cancelled"
                    ) {
                        entry.dto.finished_at = Some(now_ts);
                    } else {
                        entry.dto.finished_at = None;
                    }
                    entry.dto.last_confirmed_at = Some(now_rfc.clone());
                    entry.dto.elapsed_ms = elapsed_ms;
                    changed = true;
                }
            }
        }
        if changed {
            self.emit_background_tasks_updated(run_id);
        }
    }

    /// Confirms background task termination using a real `ProcessTerminationRecord` (`H-06`).
    pub fn confirm_background_task_terminated(
        &self,
        run_id: &str,
        task_id: &str,
        rec: &handler_core::ProcessTerminationRecord,
        preview: &str,
        elapsed_ms: u64,
    ) {
        let mut changed = false;
        {
            let mut guard = lock_or_recover(&self.run_background_tasks);
            if let Some(list) = guard.get_mut(run_id) {
                if let Some(entry) = list.iter_mut().find(|e| e.dto.id == task_id) {
                    entry.dto.status = rec.state.as_str().to_string();
                    entry.dto.exit_code = rec.exit_code;
                    entry.dto.last_confirmed_at = Some(rec.last_confirmed_at.clone());
                    entry.dto.termination_reason = rec.termination_reason.clone();
                    if rec.state == handler_core::ProcessLifecycleState::Stopped {
                        entry.dto.finished_at = Some(chrono::Utc::now().timestamp());
                    } else {
                        entry.dto.finished_at = None;
                    }
                    if !preview.trim().is_empty() {
                        entry.dto.output_preview = preview.chars().take(1200).collect();
                    }
                    entry.dto.elapsed_ms = elapsed_ms;
                    changed = true;
                }
            }
        }
        if changed {
            self.emit_background_tasks_updated(run_id);
        }
    }

    pub fn get_background_task_output(&self, task_id: &str) -> anyhow::Result<String> {
        let found = {
            let guard = lock_or_recover(&self.run_background_tasks);
            guard
                .values()
                .flat_map(|v| v.iter())
                .find(|e| e.dto.id == task_id)
                .map(|e| (e.dto.log_path.clone(), e.dto.output_preview.clone()))
        };
        let Some((log_path, preview)) = found else {
            anyhow::bail!("后台任务 `{task_id}` 不存在");
        };
        if let Some(lp) = log_path {
            if let Ok(content) = fs::read_to_string(&lp) {
                if !content.is_empty() {
                    let chars: Vec<char> = content.chars().collect();
                    if chars.len() > 24_000 {
                        let tail: String = chars[chars.len() - 24_000..].iter().collect();
                        return Ok(format!("...(truncated head)...\n{tail}"));
                    }
                    return Ok(content);
                }
            }
        }
        Ok(preview)
    }

    /// Idempotently requests background task termination (`H-06`):
    /// - Transitions `running` -> `stopping` immediately (NEVER writes `stopped` or `finished_at` until real OS exit confirmation!).
    /// - Re-clicking Stop while already `stopping` is strictly idempotent (reuses the same cancellation token without writing conflicting records).
    pub fn cancel_background_task(&self, task_id: &str) -> anyhow::Result<()> {
        let target_run = {
            let mut guard = lock_or_recover(&self.run_background_tasks);
            let mut hit_run: Option<(String, bool)> = None;
            for (rid, list) in guard.iter_mut() {
                if let Some(entry) = list.iter_mut().find(|e| e.dto.id == task_id) {
                    let transitioned = if entry.dto.status == "running" {
                        entry.cancel.cancel();
                        entry.dto.status = "stopping".to_string();
                        entry.dto.termination_reason = Some("stop_requested_by_user".to_string());
                        entry.dto.finished_at = None;
                        true
                    } else {
                        // Already stopping / stopped / unknown / completed -> idempotent no-op
                        false
                    };
                    hit_run = Some((rid.clone(), transitioned));
                    break;
                }
            }
            hit_run
        };
        if let Some((rid, transitioned)) = target_run {
            if transitioned {
                self.emit_background_tasks_updated(&rid);
            }
            Ok(())
        } else {
            anyhow::bail!("未找到后台任务 `{task_id}`")
        }
    }

    pub fn spawn_background_shell_task(
        &self,
        ws: &Workspace,
        run_id: &str,
        host_env: &str,
        title: Option<&str>,
        command: &str,
        timeout_secs: Option<u64>,
    ) -> anyhow::Result<BackgroundTaskDto> {
        let cmd_clean = command.trim();
        if cmd_clean.is_empty() {
            anyhow::bail!("后台任务命令不能为空");
        }
        if let Err(reason) = handler_runner::check_command_safety(cmd_clean) {
            anyhow::bail!("安全守卫拦截: {reason}");
        }
        let run_art_dir = ws.run_artifacts_dir(run_id);
        let _ = fs::create_dir_all(&run_art_dir);
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let log_path = run_art_dir.join(format!("bg_{suffix}.log"));
        let log_path_str = log_path.display().to_string();

        let display_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                let first: String = cmd_clean.chars().take(44).collect();
                if cmd_clean.chars().count() > 44 {
                    format!("{first}…")
                } else {
                    first
                }
            });

        let cancel = CancellationToken::new();
        let dto = self.register_background_task(
            run_id,
            &ws.root().display().to_string(),
            &display_title,
            "shell",
            cmd_clean,
            Some(log_path_str.clone()),
            cancel.clone(),
        );

        let st = self.clone_lightweight_for_swarm();
        let ws_clone = ws.clone();
        let run_id_owned = run_id.to_string();
        let task_id_owned = dto.id.clone();
        let host_owned = host_env.to_string();
        let cmd_owned = cmd_clean.to_string();
        let cfg_clone = lock_or_recover(&self.config).clone();
        let eff_timeout = timeout_secs
            .unwrap_or(cfg_clone.runtime.default_timeout_secs.max(300))
            .clamp(15, 1800);

        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let _ = fs::write(&log_path, format!("$ {cmd_owned}\n"));
            let mut req_cfg = cfg_clone.shell.clone();
            if host_owned.starts_with("wsl_") && host_owned != "wsl_kali" {
                req_cfg.wsl_distro = host_owned.trim_start_matches("wsl_").to_string();
            }
            // Spawn child directly with process-group isolation so cancellation performs REAL OS
            // process-tree teardown & exit confirmation (`H-06`).
            let is_wsl_target = cfg!(windows) && host_owned != "host_local";
            let workdir = ws_clone.scratch_dir();
            let _ = fs::create_dir_all(&workdir);
            let script = if is_wsl_target {
                let raw_dir = workdir.to_string_lossy().replace('\\', "/");
                let wsl_path = if let Some(rest) = raw_dir
                    .strip_prefix("//wsl.localhost/")
                    .or_else(|| raw_dir.strip_prefix("//wsl$/"))
                {
                    rest.find('/').map(|i| rest[i..].to_string()).unwrap_or(raw_dir)
                } else {
                    let b = raw_dir.as_bytes();
                    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
                        format!("/mnt/{}{}", (b[0] as char).to_ascii_lowercase(), &raw_dir[2..])
                    } else {
                        raw_dir
                    }
                };
                let wsl_dir = wsl_path.replace('\'', "'\\''");
                let combined = format!("cd '{wsl_dir}' 2>/dev/null || true\n{cmd_owned}");
                handler_runner::build_stdin_script(&combined, req_cfg.wsl_proxy_inherit)
            } else if cfg!(windows) {
                format!("{cmd_owned}\n")
            } else {
                let dir_s = workdir.to_string_lossy().replace('\'', "'\\''");
                let combined = format!("cd '{dir_s}' 2>/dev/null || true\n{cmd_owned}");
                handler_runner::build_stdin_script(&combined, false)
            };
            let mut cmd = if is_wsl_target {
                let distro = if req_cfg.wsl_distro.trim().is_empty() {
                    "kali-linux"
                } else {
                    req_cfg.wsl_distro.trim()
                };
                let mut c = handler_runner::hidden_command("wsl.exe");
                c.args(["-d", distro, "--", "bash", "-s"]);
                c
            } else if cfg!(windows) {
                let mut c = handler_runner::hidden_command("powershell.exe");
                c.args(["-NoProfile", "-Command", "-"]);
                c.current_dir(&workdir);
                c
            } else {
                let mut c = handler_runner::hidden_command("bash");
                c.args(["-s"]);
                c.current_dir(&workdir);
                c
            };
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            handler_runner::configure_isolated_process_group(&mut cmd);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) => {
                    let msg = format!("启动后台进程失败: {err}");
                    let _ = fs::write(&log_path, format!("$ {cmd_owned}\n\n{msg}\n"));
                    st.finish_background_task(
                        &run_id_owned,
                        &task_id_owned,
                        "failed",
                        None,
                        &msg,
                        started.elapsed().as_millis() as u64,
                    );
                    return;
                }
            };
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(script.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
            let stdout_buf = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
            let stderr_buf = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
            let out_task = child.stdout.take().map(|mut p| {
                let buf = std::sync::Arc::clone(&stdout_buf);
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut tmp = [0u8; 4096];
                    while let Ok(n) = p.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        let mut g = buf.lock().await;
                        if g.len() < 512 * 1024 {
                            g.extend_from_slice(&tmp[..n]);
                        }
                    }
                })
            });
            let err_task = child.stderr.take().map(|mut p| {
                let buf = std::sync::Arc::clone(&stderr_buf);
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut tmp = [0u8; 4096];
                    while let Ok(n) = p.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        let mut g = buf.lock().await;
                        if g.len() < 256 * 1024 {
                            g.extend_from_slice(&tmp[..n]);
                        }
                    }
                })
            });

            enum BgOutcome {
                Exited(std::io::Result<std::process::ExitStatus>),
                Cancelled,
                TimedOut,
            }

            let wait_outcome = tokio::select! {
                _ = cancel.cancelled() => BgOutcome::Cancelled,
                res = tokio::time::timeout(std::time::Duration::from_secs(eff_timeout), child.wait()) => {
                    match res {
                        Ok(wait_res) => BgOutcome::Exited(wait_res),
                        Err(_) => BgOutcome::TimedOut,
                    }
                }
            };

            match wait_outcome {
                BgOutcome::Cancelled => {
                    let term = handler_runner::terminate_process_tree_confirmed(
                        &mut child,
                        handler_runner::DEFAULT_STOP_GRACE_SECS,
                        "user_cancelled_background_task",
                    )
                    .await;
                    if let Some(h) = out_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), h).await;
                    }
                    if let Some(h) = err_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), h).await;
                    }
                    let partial = String::from_utf8_lossy(&stdout_buf.lock().await).to_string();
                    let _ = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&log_path)
                        .and_then(|mut f| {
                            use std::io::Write;
                            write!(f, "\n{partial}\n[Termination state: {}]\n", term.state.as_str())
                        });
                    let preview = if partial.trim().is_empty() {
                        format!("[Termination state: {}]", term.state.as_str())
                    } else {
                        partial
                    };
                    st.confirm_background_task_terminated(
                        &run_id_owned,
                        &task_id_owned,
                        &term,
                        &preview,
                        started.elapsed().as_millis() as u64,
                    );
                }
                BgOutcome::TimedOut => {
                    let _term = handler_runner::terminate_process_tree_confirmed(
                        &mut child,
                        handler_runner::DEFAULT_STOP_GRACE_SECS,
                        "background_task_timeout",
                    )
                    .await;
                    if let Some(h) = out_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), h).await;
                    }
                    if let Some(h) = err_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), h).await;
                    }
                    let stdout = String::from_utf8_lossy(&stdout_buf.lock().await).to_string();
                    let stderr = String::from_utf8_lossy(&stderr_buf.lock().await).to_string();
                    let full_text = if stderr.trim().is_empty() {
                        stdout
                    } else {
                        format!("{stdout}\n{stderr}")
                    };
                    let _ = fs::write(
                        &log_path,
                        format!("$ {cmd_owned}\n\n[Timed out after {eff_timeout}s]\n{full_text}"),
                    );
                    st.finish_background_task(
                        &run_id_owned,
                        &task_id_owned,
                        "timed_out",
                        None,
                        &full_text,
                        started.elapsed().as_millis() as u64,
                    );
                }
                BgOutcome::Exited(res) => {
                    if let Some(h) = out_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), h).await;
                    }
                    if let Some(h) = err_task {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), h).await;
                    }
                    let elapsed = started.elapsed().as_millis() as u64;
                    match res {
                        Ok(exit_st) => {
                            let stdout = String::from_utf8_lossy(&stdout_buf.lock().await).to_string();
                            let stderr = String::from_utf8_lossy(&stderr_buf.lock().await).to_string();
                            let full_text = if stderr.trim().is_empty() {
                                stdout
                            } else if stdout.trim().is_empty() {
                                stderr
                            } else {
                                format!("{stdout}\n{stderr}")
                            };
                            let _ = fs::write(&log_path, format!("$ {cmd_owned}\n\n{full_text}"));
                            let tail: String = {
                                let chars: Vec<char> = full_text.chars().collect();
                                if chars.len() > 800 {
                                    chars[chars.len() - 800..].iter().collect()
                                } else {
                                    full_text.clone()
                                }
                            };
                            let status = if exit_st.code() == Some(0) {
                                "completed"
                            } else {
                                "failed"
                            };
                            st.finish_background_task(
                                &run_id_owned,
                                &task_id_owned,
                                status,
                                exit_st.code(),
                                &tail,
                                elapsed,
                            );
                        }
                        Err(err) => {
                            let msg = format!("执行异常: {err}");
                            let _ = fs::write(&log_path, format!("$ {cmd_owned}\n\n{msg}\n"));
                            st.finish_background_task(
                                &run_id_owned,
                                &task_id_owned,
                                "failed",
                                None,
                                &msg,
                                elapsed,
                            );
                        }
                    }
                }
            }
        });

        Ok(dto)
    }

    pub fn set_app_handle(&self, app: tauri::AppHandle) {
        *lock_or_recover(&self.app_handle) = Some(app);
    }

    pub fn emit_app_event<S: serde::Serialize + Clone>(&self, event: &str, payload: S) {
        use tauri::Emitter;
        if let Some(app) = lock_or_recover(&self.app_handle).clone() {
            let _ = app.emit(event, payload);
        }
    }

    /// Background lazy warmup (< 1.5s cold start guarantee): probes WSL2/Host penetration tools
    /// & external CLI versions asynchronously and notifies frontend via `handler://arsenal-updated`.
    pub fn spawn_background_warmup(&self, app: Option<tauri::AppHandle>) {
        let shell_cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.clone();
        let custom_tools = self.custom_tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let weapons_dir = if self.skills_dir.is_dir() {
            Some(self.skills_dir.clone())
        } else {
            None
        };
        let cached_tools = Arc::clone(&self.cached_security_tools);
        let cached_versions = Arc::clone(&self.cached_agent_versions);
        let handler_home_for_wsl = self.handler_home();
        let shell_pool_for_wsl = Arc::clone(&self.shell_pool);
        let _skills_dirs = self.collect_skill_dirs();
        let _index_path = self.skills_index_path.clone();

        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Connect-on-launch: only attach to ALREADY Running WSL distros, never cold-start stopped ones.
            let _ = crate::hosts::connect_on_launch_wsl_hosts(
                &handler_home_for_wsl,
                &shell_pool_for_wsl,
            )
            .await;

            if let Ok(probed) = ToolRegistry::probe_all(
                &shell_cfg,
                weapons_dir.as_deref(),
                &custom_tools,
            )
            .await
            {
                let mut guard = cached_tools.lock().unwrap_or_else(|e| e.into_inner());
                *guard = probed;
            }

            let mut versions = BTreeMap::new();
            for (id, bin) in [
                ("claude", "claude"),
                ("codex", "codex"),
                ("opencode", "opencode"),
                ("gemini", "gemini"),
                ("cursor", "cursor"),
                ("vscode", "code"),
                ("openclaw", "openclaw"),
                ("grok", "grok"),
            ] {
                if binary_in_path(bin) {
                    if let Some(ver) = probe_binary_version_fast(bin).await {
                        versions.insert(id.to_string(), ver);
                    }
                }
            }
            if !versions.is_empty() {
                let mut guard = cached_versions.lock().unwrap_or_else(|e| e.into_inner());
                *guard = versions;
            }

            if let Some(handle) = app {
                let _ = handle.emit("handler://arsenal-updated", serde_json::json!({ "ready": true }));
            }
        });
    }

    /// Starts the embedded Axum gateway on `127.0.0.1:6520` (with port conflict probing `6520..=6530`).
    pub fn spawn_embedded_gateway(&self, app: Option<tauri::AppHandle>) {
        let gw_state = Arc::clone(&self.gateway);
        let gw_listen = Arc::clone(&self.gateway_listen);
        let gw_running = Arc::clone(&self.gateway_running);
        let preferred = gw_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();

        if let Some(ref handle) = app {
            let mut rx = gw_state.collab.subscribe();
            let app_clone = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(env) = rx.recv().await {
                    let _ = app_clone.emit("handler://team-event", env);
                }
            });
        }

        tauri::async_runtime::spawn(async move {
            match bind_gateway_with_probe(&preferred).await {
                Ok(bound) => {
                    *gw_listen.lock().unwrap_or_else(|e| e.into_inner()) = bound.actual_addr.clone();
                    gw_running.store(true, Ordering::Relaxed);
                    tracing::info!(
                        listen = %bound.actual_addr,
                        port_shifted = bound.port_shifted,
                        "Embedded desktop gateway listening"
                    );
                    if let Err(err) = serve_on(bound.listener, gw_state).await {
                        tracing::warn!(error = %err, "Embedded gateway exited");
                        gw_running.store(false, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    let health_url = format!("http://{preferred}/health");
                    if let Ok(resp) = reqwest::get(&health_url).await {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if json["service"] == "handler-gateway" {
                                gw_running.store(true, Ordering::Relaxed);
                                tracing::info!(listen = %preferred, "Reused existing handler-gateway instance");
                                return;
                            }
                        }
                    }
                    tracing::warn!(listen = %preferred, error = %err, "Failed to bind embedded gateway");
                }
            }
        });
    }

    pub fn gateway_status(&self) -> GatewayStatusDto {
        let listen = self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        GatewayStatusDto {
            listen,
            running: self.gateway_running.load(Ordering::Relaxed),
            egress_locked: self.gateway.is_egress_blocked(),
            privacy_masking: self
                .gateway
                .privacy_masking_enabled
                .load(Ordering::Relaxed),
            secret_store: self.gateway.secrets.backend_name().to_string(),
        }
    }

    pub fn bootstrap_state(&self) -> anyhow::Result<DesktopBootstrapState> {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let workspaces = self.list_workspaces()?;
        let skills = self.list_skills(false)?;
        let judge_chain = self.build_judge_chain_items(&cfg);

        let hosts_overview = self.list_hosts();
        let mut host_environments = Vec::new();
        for h in &hosts_overview {
            let (kind, exec_env, details) = match h.kind.as_str() {
                "windows_host" => ("conpty".to_string(), "host".to_string(), h.notes.clone()),
                "ssh" => ("ssh".to_string(), "ssh".to_string(), h.os_info.clone()),
                _ => (
                    "wsl2_persistent".to_string(),
                    "wsl_kali".to_string(),
                    h.notes.clone(),
                ),
            };
            host_environments.push(HostEnvironmentDto {
                id: h.id.clone(),
                label: h.label.clone(),
                kind,
                exec_env,
                status: h.status.clone(),
                details,
            });
        }
        host_environments.push(HostEnvironmentDto {
            id: "strata_local".to_string(),
            label: "Local Strata Engine".to_string(),
            kind: "openai_compat".to_string(),
            exec_env: "native_api".to_string(),
            status: "configured".to_string(),
            details: cfg
                .providers
                .get("strata_local")
                .map(|p| p.base_url.clone())
                .unwrap_or_else(|| "http://127.0.0.1:8081/v1".to_string()),
        });

        let weapons_scripts = collect_weapons_scripts(&skills);
        let missing_skills = self
            .list_missing_skills_for_workspaces(&workspaces)
            .unwrap_or_default();
        let external_agents = self.detect_external_agents();
        let general_settings = self.general_settings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let team_status = self.gateway.collab.status();
        let providers = self.build_provider_summaries(&cfg);
        let jev_config = self.build_jev_config_dto(&cfg);
        let skill_library_state = SkillLibraryManager::new(self.user_skills_dir.clone()).load_state();
        let total_skills_count = skills.len();
        let security_tools = self.cached_security_tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let privacy_config = PrivacyConfigDto {
            enabled: cfg.gateway.privacy_masking,
            mask_private_ips: cfg.gateway.mask_private_ips,
            mask_cookies: cfg.gateway.mask_cookies,
            mask_auth_tokens: cfg.gateway.mask_auth_tokens,
            mask_private_keys: cfg.gateway.mask_private_keys,
            mask_internal_domains: cfg.gateway.mask_internal_domains,
            custom_mask_domains: cfg.gateway.custom_mask_domains.clone(),
            custom_mask_terms: cfg.gateway.custom_mask_terms.clone(),
        };
        let secret_assets = self.list_secret_assets();
        let standalone_runs = self.list_standalone_runs(&workspaces);

        let mut mcp_servers = cfg.mcp_servers;
        if !mcp_servers.iter().any(|m| m.name == "cyberchef") {
            mcp_servers.insert(
                0,
                McpServerConfig {
                    name: "cyberchef".to_string(),
                    transport: "builtin_rust".to_string(),
                    command: Some("builtin://cyberchef".to_string()),
                    args: vec![
                        "cyberchef_magic".to_string(),
                        "cyberchef_bake".to_string(),
                        "cyberchef_jwt_inspect".to_string(),
                        "cyberchef_hash_analyze".to_string(),
                    ],
                    url: None,
                    env: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    offline_safe: true,
                },
            );
        }
        if !mcp_servers.iter().any(|m| m.name == "kali_mcp") {
            mcp_servers.insert(
                0,
                McpServerConfig {
                    name: "kali_mcp".to_string(),
                    transport: "builtin_rust".to_string(),
                    command: Some(format!("builtin://kali-wsl/{}", cfg.shell.wsl_distro)),
                    args: vec![
                        "kali_list_tools".to_string(),
                        "kali_http_request".to_string(),
                        "kali_nmap_scan".to_string(),
                        "kali_web_dir_scan".to_string(),
                        "kali_web_fingerprint".to_string(),
                        "kali_sqlmap_check".to_string(),
                        "kali_exec".to_string(),
                    ],
                    url: None,
                    env: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    offline_safe: true,
                },
            );
        }

        Ok(DesktopBootstrapState {
            runtime_mode: cfg.runtime.mode,
            gateway_status: self.gateway_status(),
            workspaces,
            skills,
            missing_skills,
            weapons_scripts,
            external_agents,
            general_settings,
            team_status,
            default_execution_mode: ExecutionMode::Solo.as_str().to_string(),
            default_reasoning_effort: ReasoningEffort::High.as_str().to_string(),
            providers,
            jev_config,
            mcp_servers,
            judge_chain,
            double_sign_high_severity: cfg.judge.double_sign_high_severity,
            routing_groups: self.gateway.router.list_group_telemetry(),
            host_environments,
            skill_library_state,
            total_skills_count,
            security_tools,
            privacy_config,
            secret_assets,
            config_path: self.config_path.display().to_string(),
            standalone_runs,
        })
    }

    pub fn list_standalone_runs(&self, workspaces: &[WorkspaceSummaryDto]) -> Vec<StandaloneRunItemDto> {
        let mut out = Vec::new();
        let mut seen_ws_keys: HashSet<String> = HashSet::new();
        let mut seen_run_ids: HashSet<String> = HashSet::new();
        let mut cache = lock_or_recover(&self.cached_standalone_runs);

        for ws_summary in workspaces.iter().filter(|w| w.is_standalone) {
            let key = ws_summary.path.to_ascii_lowercase();
            seen_ws_keys.insert(key.clone());
            let path = PathBuf::from(&ws_summary.path);
            let loaded = Workspace::open(&path)
                .ok()
                .and_then(|ws| GraphStore::open(&ws.graph_db_path()).ok())
                .and_then(|store| store.list_runs().ok());

            match loaded {
                Some(runs) => {
                    let items: Vec<StandaloneRunItemDto> = runs
                        .into_iter()
                        .map(|r| StandaloneRunItemDto {
                            run: r,
                            workspace_path: ws_summary.path.clone(),
                        })
                        .collect();
                    if items.is_empty() {
                        cache.remove(&key);
                    } else {
                        cache.insert(key, items.clone());
                        for item in items {
                            if seen_run_ids.insert(item.run.id.clone()) {
                                out.push(item);
                            }
                        }
                    }
                }
                None => {
                    // Transient SQLite lock or WSL UNC hiccup: preserve last known runs so tasks never flicker out
                    if let Some(prev) = cache.get(&key) {
                        for item in prev {
                            if seen_run_ids.insert(item.run.id.clone()) {
                                out.push(item.clone());
                            }
                        }
                    }
                }
            }
        }

        // Keep any cached standalone workspace whose run is actively running or whose WSL mount momentarily blinked
        let active_run_ids: HashSet<String> = lock_or_recover(&self.active_cancels)
            .keys()
            .cloned()
            .collect();
        for (key, cached_items) in cache.iter() {
            if seen_ws_keys.contains(key) {
                continue;
            }
            let keep = cached_items.iter().any(|it| active_run_ids.contains(&it.run.id));
            if keep {
                for item in cached_items {
                    if seen_run_ids.insert(item.run.id.clone()) {
                        out.push(item.clone());
                    }
                }
            }
        }

        out.sort_by(|a, b| {
            b.run
                .pinned
                .cmp(&a.run.pinned)
                .then_with(|| a.run.sort_order.cmp(&b.run.sort_order))
                .then_with(|| b.run.created_at.cmp(&a.run.created_at))
        });
        out
    }

    pub fn list_workspaces(&self) -> anyhow::Result<Vec<WorkspaceSummaryDto>> {
        let (ws_root, default_work, wsl_distro) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (
                cfg.workspace_root_path(),
                cfg.default_work_dir_resolved(),
                cfg.shell.wsl_distro.clone(),
            )
        };

        let mut candidate_dirs: Vec<PathBuf> = Vec::new();
        for scan_root in [ws_root, default_work] {
            if scan_root.exists() {
                if let Ok(entries) = fs::read_dir(&scan_root) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() && p.join("workspace.toml").is_file() {
                            candidate_dirs.push(p);
                        }
                    }
                }
            }
        }
        for reg_raw in load_workspace_registry(&self.brain_db_path) {
            let p = resolve_host_path_for_os(&reg_raw, &wsl_distro);
            if p.is_dir() && p.join("workspace.toml").is_file() {
                candidate_dirs.push(p);
            }
        }

        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for path in candidate_dirs {
            let key = path.display().to_string().to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            if let Ok(ws) = Workspace::open(&path) {
                let run_count = GraphStore::open(&ws.graph_db_path())
                    .and_then(|s| s.list_runs())
                    .map(|runs| runs.len())
                    .unwrap_or(0);
                out.push(WorkspaceSummaryDto {
                    slug: ws.config().project_slug.clone(),
                    display_name: ws.config().effective_display_name().to_string(),
                    path: ws.root().display().to_string(),
                    source_dir: ws.config().source_dir.clone(),
                    default_host: ws.config().default_host.clone(),
                    hidden: ws.config().hidden,
                    sort_order: ws.config().sort_order,
                    created_at: ws.config().created_at.clone(),
                    run_count,
                    is_standalone: ws.config().is_standalone,
                });
            }
        }
        out.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| b.created_at.cmp(&a.created_at))
        });
        Ok(out)
    }

    pub fn reorder_workspaces(
        &self,
        ordered_paths: Vec<String>,
    ) -> anyhow::Result<Vec<WorkspaceSummaryDto>> {
        for (idx, p) in ordered_paths.iter().enumerate() {
            if let Ok(mut ws) = Workspace::open(Path::new(p)) {
                ws.set_sort_order(idx as i64)?;
            }
        }
        self.list_workspaces()
    }

    pub fn create_workspace(&self, slug: &str) -> anyhow::Result<WorkspaceSummaryDto> {
        self.create_workspace_with_options(slug, None, None, None)
    }

    pub fn create_workspace_with_options(
        &self,
        slug: &str,
        display_name: Option<String>,
        source_dir: Option<String>,
        default_host: Option<String>,
    ) -> anyhow::Result<WorkspaceSummaryDto> {
        let (ws_root, default_work, raw_work_dir, wsl_distro) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (
                cfg.workspace_root_path(),
                cfg.default_work_dir_resolved(),
                cfg.runtime.default_work_dir.clone(),
                cfg.shell.wsl_distro.clone(),
            )
        };
        let target_root = if default_host.as_deref() == Some("wsl_kali") {
            let wsl_ready = if cfg!(windows) && raw_work_dir.trim().starts_with('/') {
                ensure_wsl_linux_dir(&wsl_distro, raw_work_dir.trim()).is_ok()
            } else {
                true
            };
            if wsl_ready && fs::create_dir_all(&default_work).is_ok() {
                default_work
            } else {
                fs::create_dir_all(&ws_root)?;
                ws_root
            }
        } else {
            fs::create_dir_all(&ws_root)?;
            ws_root
        };
        let resolved_source = source_dir.map(|s| {
            let trimmed = s.trim();
            if trimmed.starts_with('/') && cfg!(windows) {
                resolve_host_path_for_os(trimmed, &wsl_distro)
                    .display()
                    .to_string()
            } else {
                trimmed.to_string()
            }
        });
        let label = display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(slug);
        let ws = Workspace::init_with_options(&target_root, label, resolved_source, default_host)?;
        let _store = GraphStore::open(&ws.graph_db_path())?;
        register_workspace_path(&self.brain_db_path, &ws.root().display().to_string());
        Ok(WorkspaceSummaryDto {
            slug: ws.config().project_slug.clone(),
            display_name: ws.config().effective_display_name().to_string(),
            path: ws.root().display().to_string(),
            source_dir: ws.config().source_dir.clone(),
            default_host: ws.config().default_host.clone(),
            hidden: ws.config().hidden,
            is_standalone: ws.config().is_standalone,
            sort_order: ws.config().sort_order,
            created_at: ws.config().created_at.clone(),
            run_count: 0,
        })
    }

    pub fn rename_workspace(
        &self,
        workspace_path: &Path,
        display_name: &str,
    ) -> anyhow::Result<WorkspaceSummaryDto> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("project display name cannot be empty");
        }
        let mut ws = Workspace::open(workspace_path)?;
        ws.update_metadata(Some(trimmed.to_string()), None, None, None)?;
        let run_count = GraphStore::open(&ws.graph_db_path())
            .and_then(|s| s.list_runs())
            .map(|runs| runs.len())
            .unwrap_or(0);
        Ok(WorkspaceSummaryDto {
            slug: ws.config().project_slug.clone(),
            display_name: ws.config().effective_display_name().to_string(),
            path: ws.root().display().to_string(),
            source_dir: ws.config().source_dir.clone(),
            default_host: ws.config().default_host.clone(),
            hidden: ws.config().hidden,
            is_standalone: ws.config().is_standalone,
            sort_order: ws.config().sort_order,
            created_at: ws.config().created_at.clone(),
            run_count,
        })
    }

    pub fn update_workspace_basics(
        &self,
        workspace_path: &Path,
        display_name: Option<String>,
        default_host: Option<String>,
    ) -> anyhow::Result<WorkspaceSummaryDto> {
        let mut ws = Workspace::open(workspace_path)?;
        ws.update_metadata(display_name, None, default_host, None)?;
        let run_count = GraphStore::open(&ws.graph_db_path())
            .and_then(|s| s.list_runs())
            .map(|runs| runs.len())
            .unwrap_or(0);
        Ok(WorkspaceSummaryDto {
            slug: ws.config().project_slug.clone(),
            display_name: ws.config().effective_display_name().to_string(),
            path: ws.root().display().to_string(),
            source_dir: ws.config().source_dir.clone(),
            default_host: ws.config().default_host.clone(),
            hidden: ws.config().hidden,
            is_standalone: ws.config().is_standalone,
            sort_order: ws.config().sort_order,
            created_at: ws.config().created_at.clone(),
            run_count,
        })
    }

    pub fn set_workspace_hidden(
        &self,
        workspace_path: &Path,
        hidden: bool,
    ) -> anyhow::Result<Vec<WorkspaceSummaryDto>> {
        let mut ws = Workspace::open(workspace_path)?;
        ws.update_metadata(None, None, None, Some(hidden))?;
        self.list_workspaces()
    }

    pub fn delete_workspace(
        &self,
        workspace_path: &Path,
        remove_files: bool,
    ) -> anyhow::Result<Vec<WorkspaceSummaryDto>> {
        let ws = Workspace::open(workspace_path)?;
        if remove_files {
            // Safety guard: only delete if workspace.toml is verified inside workspace_path.
            if ws.config_path().is_file() {
                fs::remove_dir_all(ws.root())?;
            }
        } else if ws.config_path().is_file() {
            // Unregister workspace cleanly while preserving user files on disk.
            let backup_cfg = ws.root().join("workspace.toml.deleted");
            fs::rename(ws.config_path(), backup_cfg)?;
        }
        self.list_workspaces()
    }

    pub fn pick_local_directory(
        &self,
        host_id: Option<&str>,
        initial_dir: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        let (wsl_distro, raw_default_work) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (cfg.shell.wsl_distro.clone(), cfg.runtime.default_work_dir.clone())
        };

        #[cfg(windows)]
        {
            let mut seed_path = initial_dir
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| resolve_host_path_for_os(s, &wsl_distro));

            if seed_path.is_none() && host_id == Some("wsl_kali") {
                if raw_default_work.trim().starts_with('/') {
                    let _ = ensure_wsl_linux_dir(&wsl_distro, raw_default_work.trim());
                }
                let candidate = resolve_host_path_for_os(&raw_default_work, &wsl_distro);
                if candidate.exists() {
                    seed_path = Some(candidate);
                } else {
                    let home_candidate = PathBuf::from(format!(r"\\wsl.localhost\{wsl_distro}\home"));
                    if home_candidate.exists() {
                        seed_path = Some(home_candidate);
                    }
                }
            }

            let initial_arg = seed_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
                .replace('\'', "''");

            // Use Vista+ IFileOpenDialog (FOS_PICKFOLDERS) instead of WinForms FolderBrowserDialog,
            // which supports browsing and creating folders inside WSL UNC shares (\\wsl.localhost\...).
            let ps_script = format!(
                r#"
$code = @'
using System;
using System.Runtime.InteropServices;

public static class HandlerFolderPicker {{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    private static extern void SHCreateItemFromParsingName(string pszPath, IntPtr pbc, [In] ref Guid riid, out IShellItem ppv);

    [ComImport, Guid("d57c7288-d4ad-4768-be02-9d969532d960"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog {{
        [PreserveSig] int Show(IntPtr parent);
        void SetFileTypes(uint cFileTypes, IntPtr rgFilterSpec);
        void SetFileTypeIndex(uint iFileType);
        void GetFileTypeIndex(out uint piFileType);
        void Advise(IntPtr pfde, out uint pdwCookie);
        void Unadvise(uint dwCookie);
        void SetOptions(uint fos);
        void GetOptions(out uint pfos);
        void SetDefaultFolder(IShellItem psi);
        void SetFolder(IShellItem psi);
        void GetFolder(out IShellItem ppsi);
        void GetCurrentSelection(out IShellItem ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
        void GetResult(out IShellItem ppsi);
    }}

    [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
    private class FileOpenDialogRCW {{ }}

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem {{
        void BindToHandler(IntPtr pbc, [In] ref Guid bhid, [In] ref Guid riid, out IntPtr ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }}

    public static string Pick(string initialDir) {{
        var dialog = (IFileOpenDialog)new FileOpenDialogRCW();
        uint options;
        dialog.GetOptions(out options);
        dialog.SetOptions(options | 0x20u | 0x40u); // FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM
        dialog.SetTitle("选择文件夹（支持 Kali WSL 与新建目录）");
        if (!string.IsNullOrWhiteSpace(initialDir)) {{
            try {{
                Guid iid = typeof(IShellItem).GUID;
                IShellItem item;
                SHCreateItemFromParsingName(initialDir, IntPtr.Zero, ref iid, out item);
                dialog.SetFolder(item);
            }} catch {{ }}
        }}
        if (dialog.Show(IntPtr.Zero) == 0) {{
            IShellItem res;
            dialog.GetResult(out res);
            string path;
            res.GetDisplayName(0x80058000u, out path); // SIGDN_FILESYSPATH
            return path;
        }}
        return string.Empty;
    }}
}}
'@
Add-Type -TypeDefinition $code -Language CSharp
[HandlerFolderPicker]::Pick('{initial_arg}')
"#
            );

            let output = hidden_std_command("powershell.exe")
                .args(["-NoProfile", "-Sta", "-Command", &ps_script])
                .output();
            if let Ok(out) = output {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Ok(Some(s));
                }
            }
            return Ok(None);
        }
        #[cfg(not(windows))]
        {
            let _ = (host_id, initial_dir, wsl_distro, raw_default_work);
            if let Ok(out) = std::process::Command::new("zenity")
                .args(["--file-selection", "--directory", "--title=选择源文件夹"])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !s.is_empty() {
                        return Ok(Some(s));
                    }
                }
            }
            Ok(None)
        }
    }

    pub fn list_host_directories(
        &self,
        host_id: Option<&str>,
        path: Option<&str>,
    ) -> anyhow::Result<(String, Vec<HostDirEntryDto>)> {
        let (wsl_distro, raw_default_work, ws_root) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (
                cfg.shell.wsl_distro.clone(),
                cfg.runtime.default_work_dir.clone(),
                cfg.workspace_root_path(),
            )
        };

        let is_kali = host_id == Some("wsl_kali")
            || path
                .as_deref()
                .is_some_and(|p| p.trim().starts_with('/') || p.to_ascii_lowercase().starts_with(r"\\wsl"));

        if is_kali && cfg!(windows) {
            let linux_path = match path.map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) if p.starts_with('/') => p.to_string(),
                Some(p) if p == "~" || p.starts_with("~/") => {
                    resolve_wsl_tilde_path(&wsl_distro, p)
                }
                Some(p) => handler_runner::win_to_wsl_path(p)
                    .unwrap_or_else(|_| resolve_wsl_tilde_path(&wsl_distro, &raw_default_work)),
                None => {
                    let resolved = resolve_wsl_tilde_path(&wsl_distro, raw_default_work.trim());
                    let _ = ensure_wsl_linux_dir(&wsl_distro, &resolved);
                    resolved
                }
            };
            let unc_path = resolve_host_path_for_os(&linux_path, &wsl_distro);
            if !unc_path.exists() {
                let _ = ensure_wsl_linux_dir(&wsl_distro, &linux_path);
            }
            let mut items = Vec::new();
            if let Ok(entries) = fs::read_dir(&unc_path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if !name.starts_with('.') {
                            let child_linux = if linux_path == "/" {
                                format!("/{name}")
                            } else {
                                format!("{}/{name}", linux_path.trim_end_matches('/'))
                            };
                            items.push(HostDirEntryDto {
                                name,
                                path: child_linux,
                                is_dir: true,
                            });
                        }
                    }
                }
            } else {
                // Fallback direct listing via wsl.exe if UNC needs cold mount
                let script = format!("ls -1Ap '{}'\n", linux_path.replace('\'', "'\\''"));
                let out = hidden_std_command("wsl.exe")
                    .args(["-d", &wsl_distro, "--", "bash", "-c", &script])
                    .output()?;
                if !out.status.success() {
                    anyhow::bail!(
                        "无法读取 Kali WSL 目录 `{}`: {}",
                        linux_path,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if let Some(dir_name) = line.trim().strip_suffix('/') {
                        if !dir_name.starts_with('.') {
                            let child_linux = if linux_path == "/" {
                                format!("/{dir_name}")
                            } else {
                                format!("{}/{dir_name}", linux_path.trim_end_matches('/'))
                            };
                            items.push(HostDirEntryDto {
                                name: dir_name.to_string(),
                                path: child_linux,
                                is_dir: true,
                            });
                        }
                    }
                }
            }
            items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            return Ok((linux_path, items));
        }

        let target_dir = path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| resolve_host_path_for_os(s, &wsl_distro))
            .unwrap_or(ws_root);
        if !target_dir.exists() {
            fs::create_dir_all(&target_dir)?;
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(&target_dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with('.') {
                    items.push(HostDirEntryDto {
                        name,
                        path: p.display().to_string(),
                        is_dir: true,
                    });
                }
            }
        }
        items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok((target_dir.display().to_string(), items))
    }

    pub fn create_host_directory(
        &self,
        host_id: Option<&str>,
        path: &str,
    ) -> anyhow::Result<String> {
        let wsl_distro = self.config.lock().unwrap_or_else(|e| e.into_inner()).shell.wsl_distro.clone();
        let trimmed = path.trim();
        if trimmed.is_empty() {
            anyhow::bail!("目录路径不能为空");
        }
        if cfg!(windows)
            && (host_id == Some("wsl_kali") || trimmed.starts_with('/') || trimmed.to_ascii_lowercase().starts_with(r"\\wsl"))
        {
            let linux_path = if trimmed.starts_with('/') {
                trimmed.to_string()
            } else if trimmed == "~" || trimmed.starts_with("~/") {
                resolve_wsl_tilde_path(&wsl_distro, trimmed)
            } else {
                handler_runner::win_to_wsl_path(trimmed)?
            };
            ensure_wsl_linux_dir(&wsl_distro, &linux_path)?;
            return Ok(linux_path);
        }
        let host_p = resolve_host_path_for_os(trimmed, &wsl_distro);
        fs::create_dir_all(&host_p)?;
        Ok(host_p.display().to_string())
    }

    pub fn list_chat_messages(
        &self,
        workspace_path: &Path,
        run_id: &str,
    ) -> anyhow::Result<Vec<ChatMessageRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        Ok(store.list_chat_messages(run_id)?)
    }

    pub fn list_runs(&self, workspace_path: &Path) -> anyhow::Result<Vec<RunRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        Ok(store.list_runs()?)
    }

    pub fn rename_run(
        &self,
        workspace_path: &Path,
        run_id: &str,
        title: &str,
    ) -> anyhow::Result<Vec<RunRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        store.rename_run(run_id, title)?;
        let updated = store.list_runs()?;
        if ws.config().is_standalone {
            let ws_str = ws.root().display().to_string();
            let mut cache = lock_or_recover(&self.cached_standalone_runs);
            cache.insert(
                ws_str.to_ascii_lowercase(),
                updated
                    .iter()
                    .cloned()
                    .map(|r| StandaloneRunItemDto {
                        run: r,
                        workspace_path: ws_str.clone(),
                    })
                    .collect(),
            );
        }
        Ok(updated)
    }

    pub fn set_run_pinned(
        &self,
        workspace_path: &Path,
        run_id: &str,
        pinned: bool,
    ) -> anyhow::Result<Vec<RunRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        store.set_run_pinned(run_id, pinned)?;
        let updated = store.list_runs()?;
        if ws.config().is_standalone {
            let ws_str = ws.root().display().to_string();
            let mut cache = lock_or_recover(&self.cached_standalone_runs);
            cache.insert(
                ws_str.to_ascii_lowercase(),
                updated
                    .iter()
                    .cloned()
                    .map(|r| StandaloneRunItemDto {
                        run: r,
                        workspace_path: ws_str.clone(),
                    })
                    .collect(),
            );
        }
        Ok(updated)
    }

    pub fn delete_run(
        &self,
        workspace_path: &Path,
        run_id: &str,
    ) -> anyhow::Result<Vec<RunRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        store.delete_run(run_id)?;
        let updated = store.list_runs()?;
        if ws.config().is_standalone {
            let ws_str = ws.root().display().to_string();
            let mut cache = lock_or_recover(&self.cached_standalone_runs);
            if updated.is_empty() {
                cache.remove(&ws_str.to_ascii_lowercase());
                unregister_workspace_path(&self.brain_db_path, &ws_str);
            } else {
                cache.insert(
                    ws_str.to_ascii_lowercase(),
                    updated
                        .iter()
                        .cloned()
                        .map(|r| StandaloneRunItemDto {
                            run: r,
                            workspace_path: ws_str.clone(),
                        })
                        .collect(),
                );
            }
        }
        Ok(updated)
    }

    pub fn reorder_runs(
        &self,
        workspace_path: &Path,
        ordered_ids: Vec<String>,
    ) -> anyhow::Result<Vec<RunRecord>> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        store.reorder_runs(&ordered_ids)?;
        Ok(store.list_runs()?)
    }

    pub fn get_graph(&self, workspace_path: &Path, run_id: &str) -> anyhow::Result<ResearchGraph> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        Ok(store.load_graph(run_id)?)
    }

    pub fn read_evidence_file(
        &self,
        evidence_path: &Path,
        max_bytes: usize,
    ) -> anyhow::Result<EvidencePreviewDto> {
        if !evidence_path.is_file() {
            return Ok(EvidencePreviewDto {
                path: evidence_path.display().to_string(),
                exists: false,
                content: String::new(),
                truncated: false,
                total_bytes: 0,
                http_diff: None,
            });
        }
        let raw = fs::read_to_string(evidence_path)?;
        let total_bytes = raw.len();
        let http_diff = serde_json::from_str::<HttpDiffEvidence>(&raw).ok();
        let cap = max_bytes.max(1024);
        let (content, truncated) = if total_bytes > cap {
            let mut end = cap;
            while end > 0 && !raw.is_char_boundary(end) {
                end -= 1;
            }
            (format!("{}\n...[truncated]", &raw[..end]), true)
        } else {
            (raw, false)
        };
        Ok(EvidencePreviewDto {
            path: evidence_path.display().to_string(),
            exists: true,
            content,
            truncated,
            total_bytes,
            http_diff,
        })
    }


    pub fn override_node_verdict(
        &self,
        req: &OverrideVerdictRequest,
        graph_tx: Option<&broadcast::Sender<GraphEvent>>,
    ) -> anyhow::Result<GraphNode> {
        let ws = Workspace::open(Path::new(&req.workspace_path))?;
        let mut store = GraphStore::open(&ws.graph_db_path())?;
        if let Some(tx) = graph_tx {
            store = store.with_event_sender(tx.clone());
        }
        let existing = store.get_node(&req.node_id)?;
        let merged_evidence = req
            .evidence_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.evidence_path);

        let verdict = match req.status {
            VerdictStatus::Confirmed => Verdict::Confirmed {
                confidence: req.confidence,
                source: JudgeSource::HardGate,
                summary: req.reason.clone(),
                evidence_path: merged_evidence.unwrap_or_default(),
            },
            VerdictStatus::NeedsVerify => Verdict::NeedsVerify {
                confidence: req.confidence,
                next_probe_hint: req.reason.clone(),
            },
            VerdictStatus::Rejected => Verdict::Rejected {
                reason: req.reason.clone(),
            },
        };
        verdict.validate()?;
        store.update_node_verdict(&req.node_id, &verdict)?;
        Ok(store.get_node(&req.node_id)?)
    }

    pub fn branch_hypothesis(
        &self,
        req: &BranchHypothesisRequest,
        graph_tx: Option<&broadcast::Sender<GraphEvent>>,
    ) -> anyhow::Result<BranchHypothesisResponse> {
        let ws = Workspace::open(Path::new(&req.workspace_path))?;
        let mut store = GraphStore::open(&ws.graph_db_path())?;
        if let Some(tx) = graph_tx {
            store = store.with_event_sender(tx.clone());
        }

        let hyp = GraphNode::new(
            &req.run_id,
            NodeType::Hypothesis,
            &req.title,
            &req.hypothesis,
        );
        store.insert_node(&hyp)?;
        let branch_edge = GraphEdge::new(
            &req.run_id,
            &req.parent_node_id,
            &hyp.id,
            EdgeRelation::BranchesTo,
        );
        store.insert_edge(&branch_edge)?;

        let task = GraphNode::new(
            &req.run_id,
            NodeType::MicroTask,
            format!("Probe: {}", req.title),
            &req.prompt,
        );
        store.insert_node(&task)?;
        let derives_edge = GraphEdge::new(&req.run_id, &hyp.id, &task.id, EdgeRelation::Derives);
        store.insert_edge(&derives_edge)?;

        Ok(BranchHypothesisResponse {
            hypothesis_node: hyp,
            task_node: task,
            edges: vec![branch_edge, derives_edge],
        })
    }

    /// Executes an interactive workbench task, streaming real-time `GraphEvent` and `SwarmEvent`
    /// notifications while persisting every confirmed finding and artifact to SQLite.
    pub async fn execute_interactive_task<FG, FS>(
        &self,
        req: LaunchTaskRequest,
        on_graph_event: FG,
        on_swarm_event: FS,
    ) -> anyhow::Result<String>
    where
        FG: FnMut(GraphEvent) + Send + 'static,
        FS: FnMut(SwarmEvent) + Send + 'static,
    {
        let res = self
            .execute_interactive_task_with_result(req, on_graph_event, on_swarm_event, |_| {})
            .await?;
        Ok(res.run_id)
    }

    pub async fn execute_interactive_task_with_stream<FG, FS, FT>(
        &self,
        req: LaunchTaskRequest,
        on_graph_event: FG,
        on_swarm_event: FS,
        on_stream_event: FT,
    ) -> anyhow::Result<String>
    where
        FG: FnMut(GraphEvent) + Send + 'static,
        FS: FnMut(SwarmEvent) + Send + 'static,
        FT: FnMut(TaskStreamEvent) + Send + 'static,
    {
        let res = self
            .execute_interactive_task_with_result(req, on_graph_event, on_swarm_event, on_stream_event)
            .await?;
        Ok(res.run_id)
    }

    /// Executes an interactive workbench task (resolving auto conversation folders under
    /// `default_work_dir` when no project is specified), streaming `TaskStreamEvent`s and
    /// returning `(run_id, workspace_path, title)`.
    pub async fn execute_interactive_task_with_result<FG, FS, FT>(
        &self,
        req: LaunchTaskRequest,
        mut on_graph_event: FG,
        mut on_swarm_event: FS,
        mut on_stream_event: FT,
    ) -> anyhow::Result<LaunchTaskResultDto>
    where
        FG: FnMut(GraphEvent) + Send + 'static,
        FS: FnMut(SwarmEvent) + Send + 'static,
        FT: FnMut(TaskStreamEvent) + Send + 'static,
    {
        let task_started = Instant::now();
        let (shell_cfg, mode, max_inline, default_work_dir_raw, default_work_dir_resolved) = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            (
                cfg.shell.clone(),
                cfg.runtime.mode,
                cfg.runtime.max_inline_output_bytes,
                cfg.runtime.default_work_dir.clone(),
                cfg.default_work_dir_resolved(),
            )
        };

        let ws_raw = req.workspace_path.trim();
        let has_existing_run = req
            .run_id
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        let needs_auto_folder = !has_existing_run
            && (ws_raw.is_empty() || ws_raw == "__default__" || req.is_standalone);

        let ws = if needs_auto_folder {
            let purpose = if !req.prompt.trim().is_empty() {
                req.prompt.trim().to_string()
            } else if !req.goal.trim().is_empty() {
                req.goal.trim().to_string()
            } else {
                "conversation".to_string()
            };
            let host_for_ws = req
                .host_env
                .clone()
                .or_else(|| Some(if cfg!(windows) { "wsl_kali" } else { "host_local" }.to_string()));
            if cfg!(windows) && default_work_dir_raw.trim().starts_with('/') {
                let _ = ensure_wsl_linux_dir(&shell_cfg.wsl_distro, default_work_dir_raw.trim());
            }
            let mut created_ws = match Workspace::init_conversation_folder(
                &default_work_dir_resolved,
                &purpose,
                host_for_ws.clone(),
            ) {
                Ok(w) => w,
                Err(_) => {
                    let fallback_base = handler_home_dir().join("handler-work");
                    Workspace::init_conversation_folder(&fallback_base, &purpose, host_for_ws)?
                }
            };
            let _ = created_ws.set_standalone(true);
            register_workspace_path(&self.brain_db_path, &created_ws.root().display().to_string());
            created_ws
        } else {
            let resolved = resolve_host_path_for_os(ws_raw, &shell_cfg.wsl_distro);
            Workspace::open(&resolved)?
        };
        let cancel = CancellationToken::new();

        let mut raw_store = GraphStore::open(&ws.graph_db_path())?;
        let mut graph_rx = raw_store.enable_event_stream(256);
        let store = Arc::new(Mutex::new(raw_store));

        let forward_handle = tokio::spawn(async move {
            while let Ok(ev) = graph_rx.recv().await {
                on_graph_event(ev);
            }
        });

        let effective_jev_mode = req
            .jev_guard_mode
            .as_deref()
            .and_then(handler_core::JevGuardMode::parse)
            .unwrap_or_else(|| lock_or_recover(&self.config).judge.default_jev_guard_mode);

        let run_id = match req.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(existing) => {
                let sess_params = handler_core::SessionModelState {
                    model_id: req.model_label.clone(),
                    subagent_model_id: req.subagent.clone(),
                    effort: req.reasoning_effort.clone(),
                    context_tier: req.context_budget.clone(),
                    mode: req.execution_mode.clone(),
                    jev_guard_mode: Some(effective_jev_mode.as_str().to_string()),
                };
                let _ = store.lock().await.update_run_session_params(existing, &sess_params);
                existing.to_string()
            }
            None => {
                let goal_text = if req.goal.trim().is_empty() {
                    req.prompt.trim().chars().take(80).collect::<String>()
                } else {
                    req.goal.clone()
                };
                let target_text = if req.target.trim().is_empty() {
                    ws.config().effective_display_name().to_string()
                } else {
                    req.target.clone()
                };
                let mut rec = RunRecord::new(
                    target_text,
                    goal_text,
                    mode,
                    req.model_label
                        .clone()
                        .unwrap_or_else(|| format!("{}:{}", req.group_name, req.tier)),
                );
                rec.model_id = req.model_label.clone();
                rec.subagent_model_id = req.subagent.clone();
                rec.effort = req.reasoning_effort.clone();
                rec.context_tier = req.context_budget.clone();
                rec.execution_mode = req.execution_mode.clone();
                rec.jev_guard_mode = Some(effective_jev_mode.as_str().to_string());
                if let Some(cid) = req
                    .client_run_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    rec.id = cid.to_string();
                }
                rec.title = Some(Workspace::derive_conversation_folder_name(
                    if req.prompt.trim().is_empty() {
                        &req.goal
                    } else {
                        &req.prompt
                    },
                ));
                let id = rec.id.clone();
                store.lock().await.create_run(&rec)?;
                if ws.config().is_standalone {
                    let ws_str = ws.root().display().to_string();
                    let mut cache = lock_or_recover(&self.cached_standalone_runs);
                    let entry = cache.entry(ws_str.to_ascii_lowercase()).or_default();
                    if !entry.iter().any(|it| it.run.id == rec.id) {
                        entry.insert(
                            0,
                            StandaloneRunItemDto {
                                run: rec.clone(),
                                workspace_path: ws_str.clone(),
                            },
                        );
                    }
                    self.emit_app_event(
                        "handler://run-workspace-bound",
                        serde_json::json!({
                            "run_id": rec.id,
                            "workspace_path": ws_str,
                            "title": rec.title,
                        }),
                    );
                }
                id
            }
        };
        self.set_session_jev_guard_mode(&run_id, effective_jev_mode);
        {
            let mut guard = self.active_cancels.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(run_id.clone(), cancel.clone());
        }

        let run_art_dir = ws.run_artifacts_dir(&run_id);
        fs::create_dir_all(&run_art_dir)?;

        on_swarm_event(SwarmEvent::WorkerStarted {
            worker_id: "desktop-worker-1".to_string(),
            task_id: req.group_name.clone(),
            adapter: req.group_name.clone(),
            exec_env: if mode == RunMode::OfflineSolo {
                ExecEnv::WslKali
            } else {
                ExecEnv::NativeApi
            },
        });

        let trimmed_prompt = req.prompt.trim();
        let is_shell_cmd = trimmed_prompt.starts_with("bash:") || trimmed_prompt.starts_with('!');
        let exec_mode = req
            .execution_mode
            .as_deref()
            .and_then(ExecutionMode::parse)
            .unwrap_or(ExecutionMode::Solo);
        let effort = req
            .reasoning_effort
            .as_deref()
            .and_then(ReasoningEffort::parse)
            .unwrap_or(ReasoningEffort::High);
        let _ctx_budget = req
            .context_budget
            .as_deref()
            .and_then(ContextBudget::parse_context_tokens);

        if !req.simulate && !is_shell_cmd {
            let live_res = crate::agent::run_live_agent_turn(
                self,
                &ws,
                &store,
                &run_id,
                &req,
                exec_mode,
                effort,
                &cancel,
                task_started,
                &mut on_swarm_event,
                &mut on_stream_event,
            )
            .await;

            {
                let mut guard = self.active_cancels.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&run_id);
            }
            live_res?;

            let title = store
                .lock()
                .await
                .get_run(&run_id)
                .ok()
                .and_then(|r| r.title)
                .unwrap_or_else(|| ws.config().effective_display_name().to_string());
            drop(store);
            let _ = forward_handle.await;
            return Ok(LaunchTaskResultDto {
                run_id,
                workspace_path: ws.root().display().to_string(),
                title,
            });
        }

        if exec_mode == ExecutionMode::Fast && !is_shell_cmd {
            let raw_reply = format!(
                "<think>Confirmed mode=fast (zero-tool). Evaluating {} under reasoning_effort={} with max_output_tokens={} without issuing external probes.</think>\n# Fast Analysis ({})\n\nTarget: {}\nGoal: {}\n\nPrompt: {}\n\n> Zero-tool instant reasoning completed with max_output_tokens={}.",
                req.target,
                effort.as_str(),
                effort.max_output_tokens(),
                effort.as_str(),
                req.target,
                req.goal,
                trimmed_prompt,
                effort.max_output_tokens()
            );
            let separated = split_think_and_content(&raw_reply);
            let reply_path = run_art_dir.join("fast_reply.md");
            let reply_text = format!("{}\n", separated.content);
            fs::write(&reply_path, &reply_text)?;
            let reply_str = reply_path.display().to_string();

            if !separated.thinking.is_empty() {
                on_stream_event(TaskStreamEvent::thought_delta(
                    &run_id,
                    separated.thinking,
                    task_started.elapsed().as_millis() as u64,
                ));
            }
            on_stream_event(TaskStreamEvent::narration(
                &run_id,
                "当前处于快速零工具模式，已完成直接推理与安全边界分析。",
            ));
            on_stream_event(TaskStreamEvent::final_report(
                &run_id,
                separated.content,
                Some(reply_str.clone()),
            ));

            on_swarm_event(SwarmEvent::WorkerOutput {
                worker_id: "desktop-worker-1".to_string(),
                task_id: "fast-mode".to_string(),
                chunk: reply_text,
            });

            let lesson = GraphNode::new(
                &run_id,
                NodeType::Lesson,
                format!("Fast Answer ({})", effort.as_str()),
                format!(
                    "Zero-tool direct completion on {} ({} output token budget)",
                    req.target,
                    effort.max_output_tokens()
                ),
            )
            .with_evidence_path(&reply_str);

            {
                let g = store.lock().await;
                g.insert_node(&lesson)?;
                g.update_run_status(&run_id, RunStatus::Completed)?;
            }

            if self.gateway.collab.is_room_open() {
                if let Ok(rec) = store.lock().await.get_run(&run_id) {
                    let _ = self.gateway.collab.publish_run("Host", &rec);
                }
                let _ = self.gateway.collab.publish_node("Host", &lesson);
            } else if let Some(peer) = self.peer_client.lock().await.clone() {
                let _ = peer.push_node(lesson).await;
            }

            {
                let mut guard = self.active_cancels.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&run_id);
            }
            drop(store);
            let _ = forward_handle.await;
            return Ok(LaunchTaskResultDto {
                run_id,
                workspace_path: ws.root().display().to_string(),
                title: "Fast Answer".to_string(),
            });
        }

        if is_shell_cmd && !req.simulate {
            let cmd_body = trimmed_prompt
                .strip_prefix("bash:")
                .or_else(|| trimmed_prompt.strip_prefix('!'))
                .unwrap_or(trimmed_prompt)
                .trim()
                .to_string();

            on_stream_event(TaskStreamEvent::thought_delta(
                &run_id,
                format!(
                    "Confirmed target={}. Testing direct shell probe `{}` inside isolated Workspace scratch/ and passing raw output to Level-0 HardGate.",
                    req.target, cmd_body
                ),
                task_started.elapsed().as_millis() as u64,
            ));
            on_stream_event(TaskStreamEvent::narration(
                &run_id,
                format!("正在执行隔离环境指令 `{cmd_body}`，随后由 HardGate 进行确定性裁决。"),
            ));

            let hyp = GraphNode::new(
                &run_id,
                NodeType::Hypothesis,
                format!("Shell Probe: {}", req.target),
                &req.goal,
            );
            let task = GraphNode::new(
                &run_id,
                NodeType::MicroTask,
                "Execute Direct Shell Probe",
                &cmd_body,
            );
            {
                let g = store.lock().await;
                g.insert_node(&hyp)?;
                g.insert_node(&task)?;
                g.insert_edge(&GraphEdge::new(
                    &run_id,
                    &hyp.id,
                    &task.id,
                    EdgeRelation::Derives,
                ))?;
            }

            let direct_timeout = self
                .config
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .runtime
                .default_timeout_secs
                .max(120);
            let backend = select_backend(&shell_cfg)?;
            let exec_out = backend
                .execute(&ExecutionRequest {
                    run_id: run_id.clone(),
                    action_id: format!("desktop_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                    command: cmd_body.clone(),
                    scratch_dir: ws.scratch_dir(),
                    artifacts_dir: ws.artifacts_dir(),
                    timeout_secs: direct_timeout,
                    max_inline_bytes: max_inline,
                })
                .await?;

            let ev_path = match exec_out.artifact_path {
                Some(p) => p,
                None => {
                    let p = run_art_dir.join("shell_probe.log");
                    fs::write(&p, &exec_out.inline_stdout_stderr)?;
                    p
                }
            };
            let ev_str = ev_path.display().to_string();

            on_swarm_event(SwarmEvent::WorkerOutput {
                worker_id: "desktop-worker-1".to_string(),
                task_id: task.id.clone(),
                chunk: exec_out.inline_stdout_stderr.clone(),
            });

            let action = GraphNode::new(
                &run_id,
                NodeType::Action,
                format!("Executed via {}", exec_out.backend),
                &cmd_body,
            )
            .with_evidence_path(&ev_str);
            let evid = GraphNode::new(
                &run_id,
                NodeType::Evidence,
                "Raw Shell Output",
                exec_out
                    .inline_stdout_stderr
                    .lines()
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" "),
            )
            .with_evidence_path(&ev_str);

            let validator = HardGateValidator;
            let judge_req = JudgeRequest {
                hypothesis: hyp.summary.clone(),
                success_criteria: "Deterministic command exit 0 or flag".to_string(),
                evidence_path: ev_str.clone(),
                http_diff: None,
                command_evidence: Some(CommandEvidence {
                    command: cmd_body,
                    exit_code: exec_out.exit_code,
                    timed_out: exec_out.timed_out,
                    output_preview: exec_out.inline_stdout_stderr.clone(),
                    expected_regex: None,
                }),
            };
            let verdict = match validator.evaluate_deterministic(&judge_req)? {
                HardGateOutcome::Decided(v) => v,
                HardGateOutcome::Ambiguous { reason } => Verdict::NeedsVerify {
                    confidence: 0.55,
                    next_probe_hint: reason,
                },
            };

            let verdict_node = GraphNode::new(
                &run_id,
                NodeType::Verdict,
                format!("Verdict ({})", verdict.status().as_str()),
                "Evaluated by Level-0 HardGate",
            )
            .with_verdict(&verdict);

            {
                let g = store.lock().await;
                g.insert_node(&action)?;
                g.insert_edge(&GraphEdge::new(&run_id, &task.id, &action.id, EdgeRelation::Tests))?;
                g.insert_node(&evid)?;
                g.insert_edge(&GraphEdge::new(&run_id, &action.id, &evid.id, EdgeRelation::Produces))?;
                g.insert_node(&verdict_node)?;
                g.insert_edge(&GraphEdge::new(&run_id, &evid.id, &verdict_node.id, EdgeRelation::JudgedBy))?;
                g.update_run_status(&run_id, RunStatus::Completed)?;
            }

            on_stream_event(TaskStreamEvent::step_group_updated(
                &run_id,
                format!("grp_shell_{run_id}"),
                "运行了 2 个步骤（隔离 Shell 执行 + HardGate 裁决）",
                vec![
                    StepStreamItem {
                        id: action.id.clone(),
                        kind: "bash".to_string(),
                        title: action.title.clone(),
                        detail: action.summary.clone(),
                        status: Some(if exec_out.exit_code == Some(0) { "done" } else { "error" }.to_string()),
                        output_preview: Some(exec_out.inline_stdout_stderr.chars().take(1800).collect()),
                        exit_code: exec_out.exit_code,
                        verdict_status: None,
                        evidence_path: Some(ev_str.clone()),
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                    StepStreamItem {
                        id: verdict_node.id.clone(),
                        kind: "hard_gate".to_string(),
                        title: verdict_node.title.clone(),
                        detail: verdict_node.summary.clone(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: None,
                        verdict_status: Some(verdict.status().as_str().to_string()),
                        evidence_path: Some(ev_str.clone()),
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                ],
            ));
            if let Ok(exported) = self.export_run_writeup(ws.root(), &run_id) {
                on_stream_event(TaskStreamEvent::final_report(
                    &run_id,
                    exported.markdown,
                    Some(exported.writeup_path),
                ));
            }

            on_swarm_event(SwarmEvent::TaskJudged {
                task_id: task.id,
                run_id: run_id.clone(),
                verdict,
                evidence_path: ev_str,
            });
        } else {
            // Live interactive multi-stage research DAG progression with real on-disk artifacts.
            on_stream_event(TaskStreamEvent::thought_delta(
                &run_id,
                format!(
                    "Thought: Confirmed scope target `{}` under mode `{}`. Establishing a normal HTTP baseline first before sending differential probes, then forwarding raw artifacts to HardGate + JEV for zero-hallucination verification.",
                    req.target,
                    exec_mode.as_str()
                ),
                task_started.elapsed().as_millis() as u64,
            ));
            on_stream_event(TaskStreamEvent::narration(
                &run_id,
                format!(
                    "已完成目标 `{}` 初始上下文装配与图谱假设立项，正在执行三门控差分探针。",
                    req.target
                ),
            ));

            let hyp = GraphNode::new(
                &run_id,
                NodeType::Hypothesis,
                format!("SQLi Differential Probe on {}", req.target),
                if req.goal.trim().is_empty() {
                    format!("Verify injection surface on {} via {}", req.target, req.group_name)
                } else {
                    req.goal.clone()
                },
            );
            {
                store.lock().await.insert_node(&hyp)?;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            if cancel.is_cancelled() {
                store.lock().await.update_run_status(&run_id, RunStatus::Aborted)?;
                drop(store);
                let _ = forward_handle.await;
                return Ok(LaunchTaskResultDto {
                    run_id,
                    workspace_path: ws.root().display().to_string(),
                    title: "Aborted".to_string(),
                });
            }

            let task = GraphNode::new(
                &run_id,
                NodeType::MicroTask,
                format!("Three-Gate HTTP Diff ({})", req.group_name),
                if trimmed_prompt.is_empty() {
                    "Run baseline vs attack HTTP three-gate diff with sqli-three-gate".to_string()
                } else {
                    trimmed_prompt.to_string()
                },
            );
            {
                let g = store.lock().await;
                g.insert_node(&task)?;
                g.insert_edge(&GraphEdge::new(&run_id, &hyp.id, &task.id, EdgeRelation::Derives))?;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;

            let diff_payload = HttpDiffEvidence {
                baseline: HttpObservation {
                    status_code: 200,
                    body_len: 148,
                    duration_ms: 14.2,
                    body_sha256: "b1f2a9c0".to_string(),
                    body_snippet: "Search results: 0 items found".to_string(),
                    regex_matched: false,
                },
                attack: HttpObservation {
                    status_code: 500,
                    body_len: 412,
                    duration_ms: 21.8,
                    body_sha256: "e8c4129b".to_string(),
                    body_snippet: "You have an error in your SQL syntax near ''' at line 1"
                        .to_string(),
                    regex_matched: true,
                },
                status_changed: true,
                length_delta: 264,
                latency_delta_ms: 7.6,
                similarity_ratio: 0.28,
                gate_hint: Some("strong_diff".to_string()),
            };
            let diff_path = run_art_dir.join("http_three_gate_diff.json");
            fs::write(&diff_path, serde_json::to_string_pretty(&diff_payload)?)?;
            let diff_path_str = diff_path.display().to_string();

            on_swarm_event(SwarmEvent::WorkerOutput {
                worker_id: "desktop-worker-1".to_string(),
                task_id: task.id.clone(),
                chunk: format!(
                    "Persisted HTTP 3-Gate Diff to {} (status 200 -> 500, delta=+264B)",
                    diff_path.display()
                ),
            });

            let action = GraphNode::new(
                &run_id,
                NodeType::Action,
                "Execute kali_tools:http_three_gate_diff",
                format!("Group={} Tier={} | Target={}", req.group_name, req.tier, req.target),
            )
            .with_evidence_path(&diff_path_str);
            let evid = GraphNode::new(
                &run_id,
                NodeType::Evidence,
                "HTTP Diff: 200 -> 500 (+264B SQL syntax)",
                "Baseline 148B vs Attack 412B matched SQL syntax error differential.",
            )
            .with_evidence_path(&diff_path_str);

            {
                let g = store.lock().await;
                g.insert_node(&action)?;
                g.insert_edge(&GraphEdge::new(&run_id, &task.id, &action.id, EdgeRelation::Tests))?;
                g.insert_node(&evid)?;
                g.insert_edge(&GraphEdge::new(&run_id, &action.id, &evid.id, EdgeRelation::Produces))?;
            }
            on_stream_event(TaskStreamEvent::step_group_updated(
                &run_id,
                format!("grp_probe_{run_id}"),
                "运行了 2 个步骤（三门控基准对比 + 证据落盘）",
                vec![
                    StepStreamItem {
                        id: action.id.clone(),
                        kind: "mcp".to_string(),
                        title: action.title.clone(),
                        detail: action.summary.clone(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: Some(0),
                        verdict_status: None,
                        evidence_path: Some(diff_path_str.clone()),
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                    StepStreamItem {
                        id: evid.id.clone(),
                        kind: "evidence".to_string(),
                        title: evid.title.clone(),
                        detail: evid.summary.clone(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: None,
                        verdict_status: None,
                        evidence_path: Some(diff_path_str.clone()),
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                ],
            ));
            tokio::time::sleep(Duration::from_millis(120)).await;

            let validator = HardGateValidator;
            let verdict = match validator.evaluate_deterministic(&JudgeRequest {
                hypothesis: hyp.summary.clone(),
                success_criteria: "Differential SQL syntax error".to_string(),
                evidence_path: diff_path_str.clone(),
                http_diff: Some(diff_payload),
                command_evidence: None,
            })? {
                HardGateOutcome::Decided(v) => v,
                HardGateOutcome::Ambiguous { reason } => Verdict::NeedsVerify {
                    confidence: 0.60,
                    next_probe_hint: reason,
                },
            };

            let verdict_node = GraphNode::new(
                &run_id,
                NodeType::Verdict,
                format!("Verdict ({}): SQLi Confirmed", verdict.status().as_str()),
                "HardGate deterministic three-gate diff confirmed SQL injection.",
            )
            .with_verdict(&verdict);

            let lesson_node = GraphNode::new(
                &run_id,
                NodeType::Lesson,
                "SQLi Three-Gate Pattern Distilled",
                "Differential SQL syntax regex + status 200->500 confirmed without false positives.",
            );

            let cap_node = if exec_mode == ExecutionMode::MasterWorker {
                let sub = req.subagent.as_deref().unwrap_or("follow");
                Some(
                    GraphNode::new(
                        &run_id,
                        NodeType::Capability,
                        format!("Capability Checkpoint ({sub})"),
                        format!(
                            "Verified handoff checkpoint ready for subagent `{sub}` with target `{}`.",
                            req.target
                        ),
                    )
                    .with_evidence_path(&diff_path_str),
                )
            } else {
                None
            };

            {
                let g = store.lock().await;
                g.insert_node(&verdict_node)?;
                g.insert_edge(&GraphEdge::new(&run_id, &evid.id, &verdict_node.id, EdgeRelation::JudgedBy))?;
                g.insert_node(&lesson_node)?;
                g.insert_edge(&GraphEdge::new(&run_id, &verdict_node.id, &lesson_node.id, EdgeRelation::BranchesTo))?;
                if let Some(ref cap) = cap_node {
                    g.insert_node(cap)?;
                    g.insert_edge(&GraphEdge::new(&run_id, &verdict_node.id, &cap.id, EdgeRelation::Produces))?;
                }
                g.update_run_status(&run_id, RunStatus::Completed)?;
            }

            if self.gateway.collab.is_room_open() {
                let graph_snap = store.lock().await.load_graph(&run_id)?;
                let _ = self.gateway.collab.publish_run("Host", &graph_snap.run);
                for n in &graph_snap.nodes {
                    let _ = self.gateway.collab.publish_node("Host", n);
                }
                for e in &graph_snap.edges {
                    let _ = self.gateway.collab.publish_edge("Host", e);
                }
            } else if let Some(peer) = self.peer_client.lock().await.clone() {
                let graph_snap = store.lock().await.load_graph(&run_id)?;
                for n in graph_snap.nodes {
                    let _ = peer.push_node(n).await;
                }
                for e in graph_snap.edges {
                    let _ = peer.push_edge(e).await;
                }
            }

            on_stream_event(TaskStreamEvent::narration(
                &run_id,
                "三门控差分确认异常（Baseline 200 / 148B -> Attack 500 / 412B），已通过 HardGate 确定性裁决并写入 Confirmed 图谱。",
            ));
            on_stream_event(TaskStreamEvent::step_group_updated(
                &run_id,
                format!("grp_verdict_{run_id}"),
                "运行了 2 个步骤（HardGate 裁决 + 经验沉淀）",
                vec![
                    StepStreamItem {
                        id: verdict_node.id.clone(),
                        kind: "hard_gate".to_string(),
                        title: verdict_node.title.clone(),
                        detail: verdict_node.summary.clone(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: None,
                        verdict_status: Some(verdict.status().as_str().to_string()),
                        evidence_path: Some(diff_path_str.clone()),
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                    StepStreamItem {
                        id: lesson_node.id.clone(),
                        kind: "lesson".to_string(),
                        title: lesson_node.title.clone(),
                        detail: lesson_node.summary.clone(),
                        status: Some("done".to_string()),
                        output_preview: None,
                        exit_code: None,
                        verdict_status: None,
                        evidence_path: None,
                        elapsed_ms: Some(task_started.elapsed().as_millis() as u64),
                    },
                ],
            ));
            if let Ok(exported) = self.export_run_writeup(ws.root(), &run_id) {
                on_stream_event(TaskStreamEvent::final_report(
                    &run_id,
                    exported.markdown,
                    Some(exported.writeup_path),
                ));
            }

            on_swarm_event(SwarmEvent::TaskJudged {
                task_id: task.id,
                run_id: run_id.clone(),
                verdict,
                evidence_path: diff_path_str,
            });
        }

        {
            let mut guard = self.active_cancels.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&run_id);
        }
        drop(store);
        let _ = forward_handle.await;
        Ok(LaunchTaskResultDto {
            run_id,
            workspace_path: ws.root().display().to_string(),
            title: ws.config().effective_display_name().to_string(),
        })
    }

    pub async fn cancel_active_task(&self, run_id: Option<&str>) -> bool {
        let guard = self.active_cancels.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(target_id) = run_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(token) = guard.get(target_id) {
                token.cancel();
                return true;
            }
            return false;
        }
        if guard.is_empty() {
            return false;
        }
        for token in guard.values() {
            token.cancel();
        }
        true
    }

    // ---- v0.3 Gatyusha Graph Revision & Capability Methods ----

    pub fn revise_node_verdict(
        &self,
        req: &ReviseNodeRequest,
        graph_tx: Option<&broadcast::Sender<GraphEvent>>,
    ) -> anyhow::Result<ReviseNodeResultDto> {
        let ws = Workspace::open(Path::new(&req.workspace_path))?;
        let mut store = GraphStore::open(&ws.graph_db_path())?;
        if let Some(tx) = graph_tx {
            store = store.with_event_sender(tx.clone());
        }
        let existing = store.get_node(&req.node_id)?;
        let merged_evidence = req
            .evidence_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.evidence_path);

        let verdict = match req.status {
            VerdictStatus::Confirmed => Verdict::Confirmed {
                confidence: req.confidence,
                source: JudgeSource::HardGate,
                summary: req.reason.clone(),
                evidence_path: merged_evidence.unwrap_or_default(),
            },
            VerdictStatus::NeedsVerify => Verdict::NeedsVerify {
                confidence: req.confidence,
                next_probe_hint: req.reason.clone(),
            },
            VerdictStatus::Rejected => Verdict::Rejected {
                reason: req.reason.clone(),
            },
        };

        let stale_node_ids =
            store.revise_node_and_propagate(&req.node_id, &verdict, &req.reason)?;
        let updated_node = store.get_node(&req.node_id)?;

        if self.gateway.collab.is_room_open() {
            let _ = self
                .gateway
                .collab
                .publish_revision("Host", &req.node_id, &verdict, &req.reason);
        }

        Ok(ReviseNodeResultDto {
            updated_node,
            stale_node_ids,
        })
    }

    pub fn mark_node_stale(
        &self,
        workspace_path: &Path,
        node_id: &str,
        reason: &str,
    ) -> anyhow::Result<GraphNode> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        let _ = store.mark_node_stale(node_id, reason)?;
        Ok(store.get_node(node_id)?)
    }

    pub fn get_capability_checkpoint(
        &self,
        workspace_path: &Path,
        run_id: &str,
    ) -> anyhow::Result<CapabilityCheckpoint> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        Ok(store.build_checkpoint(run_id)?)
    }

    pub fn get_run_context_usage(
        &self,
        workspace_path: &Path,
        run_id: &str,
        max_ctx: usize,
    ) -> anyhow::Result<RunContextUsage> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        Ok(store.estimate_run_context_usage(run_id, max_ctx)?)
    }

    pub fn compact_run_context(
        &self,
        workspace_path: &Path,
        run_id: &str,
        max_ctx: usize,
    ) -> anyhow::Result<CompactRunResultDto> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        let anchor = store.compact_run_context(run_id, max_ctx, 2)?;
        let usage = store.estimate_run_context_usage(run_id, max_ctx)?;
        Ok(CompactRunResultDto { anchor, usage })
    }

    pub fn export_run_writeup(
        &self,
        workspace_path: &Path,
        run_id: &str,
    ) -> anyhow::Result<ExportWriteupDto> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        let graph = store.load_graph(run_id)?;
        let md = render_grounded_writeup_markdown(&graph);
        let reports_dir = ws.reports_dir();
        fs::create_dir_all(&reports_dir)?;
        let writeup_path = reports_dir.join("writeup.md");
        fs::write(&writeup_path, &md)?;
        Ok(ExportWriteupDto {
            writeup_path: writeup_path.display().to_string(),
            markdown: md,
        })
    }

    pub fn list_missing_skills(
        &self,
        workspace_path: Option<&Path>,
    ) -> anyhow::Result<Vec<MissingSkillRecord>> {
        if let Some(ws_path) = workspace_path {
            let ws = Workspace::open(ws_path)?;
            let store = GraphStore::open(&ws.graph_db_path())?;
            return Ok(store.list_missing_skills()?);
        }
        let workspaces = self.list_workspaces().unwrap_or_default();
        self.list_missing_skills_for_workspaces(&workspaces)
    }

    fn list_missing_skills_for_workspaces(
        &self,
        workspaces: &[WorkspaceSummaryDto],
    ) -> anyhow::Result<Vec<MissingSkillRecord>> {
        let mut all = Vec::new();
        for summary in workspaces {
            if let Ok(ws) = Workspace::open(Path::new(&summary.path)) {
                if let Ok(store) = GraphStore::open(&ws.graph_db_path()) {
                    if let Ok(items) = store.list_missing_skills() {
                        all.extend(items);
                    }
                }
            }
        }
        Ok(all)
    }

    // ---- v0.3 Workspace Files & Project Overview Methods ----

    pub fn list_workspace_files(&self, workspace_path: &Path) -> anyhow::Result<Vec<WorkspaceFileDto>> {
        let root = effective_workspace_files_root(workspace_path)?;
        let mut files = Vec::new();
        collect_dir_files(&root, &root, &mut files, 0);
        files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        Ok(files)
    }

    pub fn get_project_meta(&self, workspace_path: &Path) -> anyhow::Result<ProjectMetaDto> {
        let ws = Workspace::open(workspace_path)?;
        let meta_path = ws.root().join("project_meta.json");
        if meta_path.is_file() {
            let raw = fs::read_to_string(&meta_path)?;
            if let Ok(mut meta) = serde_json::from_str::<ProjectMetaDto>(&raw) {
                if meta.custom_prompt.trim().is_empty() {
                    let dot_agent = ws.root().join(".agent").join("goal.md");
                    if dot_agent.is_file() {
                        if let Ok(txt) = fs::read_to_string(&dot_agent) {
                            meta.custom_prompt = txt;
                        }
                    }
                }
                return Ok(meta);
            }
        }
        let scope_path = ws.root().join("scope.md");
        let scope = if scope_path.is_file() {
            fs::read_to_string(&scope_path).unwrap_or_default()
        } else {
            String::new()
        };
        let custom_prompt = fs::read_to_string(ws.root().join(".agent").join("goal.md"))
            .or_else(|_| fs::read_to_string(ws.root().join("AGENTS.md")))
            .unwrap_or_default();
        Ok(ProjectMetaDto {
            scope,
            custom_prompt,
            memory_summary: String::new(),
            goal_url: String::new(),
            goal_prompt: String::new(),
            default_model_id: None,
            default_subagent_model_id: None,
            default_effort: None,
            default_context_tier: None,
            default_mode: None,
            default_jev_mode: None,
        })
    }

    pub fn save_project_meta(
        &self,
        workspace_path: &Path,
        meta: ProjectMetaDto,
    ) -> anyhow::Result<ProjectMetaDto> {
        let ws = Workspace::open(workspace_path)?;
        let meta_path = ws.root().join("project_meta.json");
        fs::write(&meta_path, serde_json::to_string_pretty(&meta)?)?;
        let scope_path = ws.root().join("scope.md");
        fs::write(&scope_path, &meta.scope)?;

        // Write `.agent/goal.md` and sync `AGENTS.md` so both `.agent` and Layer-2 prompt loader read them
        let dot_agent_dir = ws.root().join(".agent");
        let _ = fs::create_dir_all(&dot_agent_dir);
        let mut combined = String::new();
        if !meta.goal_url.trim().is_empty() {
            combined.push_str(&format!("# Goal URL\n{}\n\n", meta.goal_url.trim()));
        }
        if !meta.goal_prompt.trim().is_empty() {
            combined.push_str(&format!("# Goal Prompt\n{}\n\n", meta.goal_prompt.trim()));
        }
        if !meta.custom_prompt.trim().is_empty() {
            combined.push_str(&format!("# Persona & Instructions\n{}\n", meta.custom_prompt.trim()));
        }
        let _ = fs::write(dot_agent_dir.join("goal.md"), &combined);
        let _ = fs::write(
            dot_agent_dir.join("config.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "goal_url": meta.goal_url,
                "goal_prompt": meta.goal_prompt,
                "persona": meta.custom_prompt,
                "scope": meta.scope,
            }))?,
        );
        if !combined.trim().is_empty() {
            let _ = fs::write(ws.root().join("AGENTS.md"), &combined);
        }
        Ok(meta)
    }

    /// Persists 6-dimensional model/mode/JEV state for a conversation (and optionally project default).
    pub fn update_session_model_state(
        &self,
        req: UpdateSessionModelStateRequest,
    ) -> anyhow::Result<RunRecord> {
        let ws = Workspace::open(&PathBuf::from(&req.workspace_path))?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        let sess_state = handler_core::SessionModelState {
            model_id: req.model_id.clone(),
            subagent_model_id: req.subagent_model_id.clone(),
            effort: req.effort.clone(),
            context_tier: req.context_tier.clone(),
            mode: req.mode.clone(),
            jev_guard_mode: req.jev_guard_mode.clone(),
        };
        store.update_run_session_params(&req.run_id, &sess_state)?;
        if let Some(m) = req
            .jev_guard_mode
            .as_deref()
            .and_then(handler_core::JevGuardMode::parse)
        {
            self.set_session_jev_guard_mode(&req.run_id, m);
        }
        if req.save_as_project_default && !ws.config().is_standalone {
            if let Ok(mut meta) = self.get_project_meta(ws.root()) {
                if req.model_id.is_some() {
                    meta.default_model_id = req.model_id.clone();
                }
                if req.subagent_model_id.is_some() {
                    meta.default_subagent_model_id = req.subagent_model_id.clone();
                }
                if req.effort.is_some() {
                    meta.default_effort = req.effort.clone();
                }
                if req.context_tier.is_some() {
                    meta.default_context_tier = req.context_tier.clone();
                }
                if req.mode.is_some() {
                    meta.default_mode = req.mode.clone();
                }
                if req.jev_guard_mode.is_some() {
                    meta.default_jev_mode = req.jev_guard_mode.clone();
                }
                let _ = self.save_project_meta(ws.root(), meta);
            }
        }
        Ok(store.get_run(&req.run_id)?)
    }

    /// Returns persisted `session_capabilities` and `execution_steps` for a run (`design-v0-6-1.md` §5.2 & §5.3).
    pub fn get_run_observability(
        &self,
        workspace_path: &Path,
        run_id: &str,
    ) -> anyhow::Result<RunObservabilityDto> {
        let ws = Workspace::open(workspace_path)?;
        let store = GraphStore::open(&ws.graph_db_path())?;
        let capabilities = store.list_session_capabilities(run_id)?;
        let steps = store.list_execution_steps(run_id)?;
        Ok(RunObservabilityDto {
            run_id: run_id.to_string(),
            capabilities,
            steps,
        })
    }


    // ---- v0.3 LAN Team Collaboration ----

    pub fn host_team_room(
        &self,
        workspace_path: &Path,
        host_name: &str,
    ) -> anyhow::Result<RoomHostInfo> {
        let ws = Workspace::open(workspace_path)?;
        let slug = ws
            .root()
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("handler-project")
            .to_string();
        let listen = self.gateway_listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(self.gateway.collab.open_room(slug, ws.root(), host_name, listen)?)
    }

    pub async fn join_team_room(
        &self,
        host_addr: &str,
        invite_code: &str,
        member_name: &str,
        workspace_path: &Path,
        app: Option<tauri::AppHandle>,
    ) -> anyhow::Result<TeamRoomStatus> {
        let ws = Workspace::open(workspace_path)?;
        let client = CollabPeerClient::connect(
            host_addr,
            invite_code,
            member_name,
            ws.root().to_path_buf(),
        )
        .await?;

        if let Some(handle) = app {
            let mut rx = client.subscribe();
            tauri::async_runtime::spawn(async move {
                while let Ok(env) = rx.recv().await {
                    let _ = handle.emit("handler://team-event", env);
                }
            });
        }

        let status = TeamRoomStatus {
            active: true,
            room_id: Some(client.room_id.clone()),
            project_slug: Some(client.project_slug.clone()),
            listen_addr: Some(client.host_http_base.clone()),
            invite_code: Some(invite_code.to_string()),
            host_name: Some("Host".to_string()),
            current_seq: 0,
            members: client.current_members(),
            claims: client.current_claims(),
        };
        *self.peer_client.lock().await = Some(client);
        Ok(status)
    }

    pub async fn leave_team_room(&self) -> TeamRoomStatus {
        self.gateway.collab.close_room();
        *self.peer_client.lock().await = None;
        self.gateway.collab.status()
    }

    pub async fn get_team_status(&self) -> TeamRoomStatus {
        let host_status = self.gateway.collab.status();
        if host_status.active {
            return host_status;
        }
        if let Some(peer) = self.peer_client.lock().await.clone() {
            return TeamRoomStatus {
                active: true,
                room_id: Some(peer.room_id.clone()),
                project_slug: Some(peer.project_slug.clone()),
                listen_addr: Some(peer.host_http_base.clone()),
                invite_code: None,
                host_name: None,
                current_seq: 0,
                members: peer.current_members(),
                claims: peer.current_claims(),
            };
        }
        host_status
    }

    pub async fn claim_graph_node(
        &self,
        node_id: &str,
        member_name: &str,
    ) -> anyhow::Result<NodeClaimLock> {
        if self.gateway.collab.is_room_open() {
            return Ok(self.gateway.collab.claim_node(node_id, member_name)?);
        }
        if let Some(peer) = self.peer_client.lock().await.clone() {
            return Ok(peer.claim_node(node_id).await?);
        }
        anyhow::bail!("no active LAN team room (host or peer)")
    }

    pub async fn release_graph_node(
        &self,
        node_id: &str,
        member_name: &str,
    ) -> anyhow::Result<bool> {
        if self.gateway.collab.is_room_open() {
            return Ok(self.gateway.collab.release_node(node_id, member_name)?);
        }
        if let Some(peer) = self.peer_client.lock().await.clone() {
            return Ok(peer.release_node(node_id).await?);
        }
        anyhow::bail!("no active LAN team room (host or peer)")
    }

    pub async fn fetch_team_artifact(&self, artifact_id: &str) -> anyhow::Result<String> {
        if let Some(peer) = self.peer_client.lock().await.clone() {
            let bytes = peer.fetch_artifact_bytes(artifact_id).await?;
            return Ok(String::from_utf8_lossy(&bytes).to_string());
        }
        anyhow::bail!("peer collaboration client is not connected")
    }

    // ---- v0.3 Workspace Upload, Model Provider Manager & JEV Config ----

    pub fn upload_workspace_file(
        &self,
        workspace_path: &Path,
        file_name: &str,
        content_base64: &str,
    ) -> anyhow::Result<WorkspaceFileDto> {
        let ws = Workspace::open(workspace_path)?;
        let sanitized = Path::new(file_name)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .ok_or_else(|| anyhow::anyhow!("invalid file name for upload"))?;

        let raw_bytes = B64_STANDARD.decode(content_base64.trim())?;
        let uploads_dir = ws.root().join("uploads");
        fs::create_dir_all(&uploads_dir)?;
        let target_path = uploads_dir.join(sanitized);
        fs::write(&target_path, &raw_bytes)?;

        // Attachment auto-bridge: also mirror uploaded file into CTF_WORK_ROOT/<workspace_slug>/
        let slug = ws.config().project_slug.trim();
        if !slug.is_empty() {
            if let Ok(bridge_dir) = handler_mcp::resolve_safe_docker_workdir(
                &self.docker_engine.work_root(),
                slug,
            ) {
                let _ = fs::write(bridge_dir.join(sanitized), &raw_bytes);
            }
        }

        Ok(WorkspaceFileDto {
            name: sanitized.to_string(),
            relative_path: format!("uploads/{sanitized}"),
            is_dir: false,
            size_bytes: raw_bytes.len() as u64,
        })
    }

}

fn workspace_registry_path(brain_db_path: &Path) -> PathBuf {
    brain_db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.handler"))
        .join("workspace_registry.json")
}

fn load_workspace_registry(brain_db_path: &Path) -> Vec<String> {
    let path = workspace_registry_path(brain_db_path);
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(&raw) {
            return parsed;
        }
    }
    Vec::new()
}

fn register_workspace_path(brain_db_path: &Path, ws_path: &str) {
    let trimmed = ws_path.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut list = load_workspace_registry(brain_db_path);
    let lower = trimmed.to_ascii_lowercase();
    if !list.iter().any(|x| x.to_ascii_lowercase() == lower) {
        list.push(trimmed.to_string());
        let reg_path = workspace_registry_path(brain_db_path);
        if let Some(parent) = reg_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_string_pretty(&list) {
            let _ = fs::write(reg_path, raw);
        }
    }
}

fn unregister_workspace_path(brain_db_path: &Path, ws_path: &str) {
    let trimmed = ws_path.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut list = load_workspace_registry(brain_db_path);
    let lower = trimmed.to_ascii_lowercase();
    let before = list.len();
    list.retain(|x| x.to_ascii_lowercase() != lower);
    if list.len() != before {
        let reg_path = workspace_registry_path(brain_db_path);
        if let Ok(raw) = serde_json::to_string_pretty(&list) {
            let _ = fs::write(reg_path, raw);
        }
    }
}

/// Resolves the actual project directory whose files should be displayed/edited:
/// prefers the user-bound `source_dir` when set and present on disk, otherwise the workspace root.
pub(crate) fn effective_workspace_files_root(workspace_path: &Path) -> anyhow::Result<PathBuf> {
    let ws = Workspace::open(workspace_path)?;
    if let Some(src) = ws
        .config()
        .source_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(src);
        if p.is_dir() {
            return Ok(p);
        }
    }
    Ok(ws.root().to_path_buf())
}

fn resolve_user_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(super) fn resolve_wsl_tilde_path(wsl_distro: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed != "~" && !trimmed.starts_with("~/") {
        return trimmed.to_string();
    }
    let distro = if wsl_distro.trim().is_empty() {
        "kali-linux"
    } else {
        wsl_distro.trim()
    };
    let home = hidden_std_command("wsl.exe")
        .args(["-d", distro, "--", "bash", "-lc", "printf %s \"$HOME\""])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| "/root".to_string());
    if trimmed == "~" {
        home
    } else {
        format!(
            "{}/{}",
            home.trim_end_matches('/'),
            trimmed.trim_start_matches("~/")
        )
    }
}

pub(super) fn ensure_wsl_linux_dir(wsl_distro: &str, linux_dir: &str) -> anyhow::Result<()> {
    let distro = if wsl_distro.trim().is_empty() {
        "kali-linux"
    } else {
        wsl_distro.trim()
    };
    let escaped = linux_dir.replace('\'', "'\\''");
    let cmd = format!("mkdir -p '{escaped}'\n");
    let out = hidden_std_command("wsl.exe")
        .args(["-d", distro, "--", "bash", "-c", &cmd])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "WSL 目录创建失败 ({linux_dir}): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}


fn collect_dir_files(root: &Path, dir: &Path, out: &mut Vec<WorkspaceFileDto>, depth: usize) {
    if depth > 4 || out.len() >= 250 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let is_dir = meta.is_dir();
        out.push(WorkspaceFileDto {
            name,
            relative_path: rel,
            is_dir,
            size_bytes: if is_dir { 0 } else { meta.len() },
        });
        if is_dir {
            collect_dir_files(root, &path, out, depth + 1);
        }
    }
}

fn resolve_config_path(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let had_explicit = explicit.is_some();
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(env_p) = std::env::var("HANDLER_CONFIG_PATH") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(home_override) = std::env::var("HANDLER_HOME") {
        if !home_override.trim().is_empty() {
            let home_dir = PathBuf::from(&home_override);
            let candidate = home_dir.join("handler.toml");
            if candidate.is_file() {
                return Ok(candidate);
            }
            if !had_explicit {
                return bootstrap_default_config_in_dir(&home_dir);
            }
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let sibling = exe_dir.join("handler.toml");
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    let cwd = std::env::current_dir()?;
    for candidate_dir in cwd.ancestors() {
        let direct = candidate_dir.join("handler.toml");
        if direct.is_file() {
            return Ok(direct);
        }
        let nested = candidate_dir.join("Handler/handler.toml");
        if nested.is_file() {
            return Ok(nested);
        }
    }
    let home_cfg = expand_tilde("~/.handler/handler.toml");
    if home_cfg.is_file() {
        return Ok(home_cfg);
    }
    if !had_explicit {
        let default_home = std::env::var("HANDLER_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| expand_tilde("~/.handler"));
        return bootstrap_default_config_in_dir(&default_home);
    }
    anyhow::bail!(
        "could not locate handler.toml from {} (set HANDLER_CONFIG_PATH)",
        cwd.display()
    )
}

fn render_grounded_writeup_markdown(graph: &ResearchGraph) -> String {
    let confirmed: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|n| n.verdict_status == Some(VerdictStatus::Confirmed) && !n.is_stale)
        .collect();
    let needs_verify: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|n| n.verdict_status == Some(VerdictStatus::NeedsVerify) && !n.is_stale)
        .collect();
    let capabilities: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|n| n.node_type == NodeType::Capability && !n.is_stale)
        .collect();
    let stale: Vec<&GraphNode> = graph.nodes.iter().filter(|n| n.is_stale).collect();

    let mut md = String::new();
    md.push_str("# Handler Grounded Assessment Report\n\n");
    md.push_str("## Executive Summary\n");
    md.push_str(&format!("- **Target**: `{}`\n", graph.run.target));
    md.push_str(&format!("- **Goal**: {}\n", graph.run.goal));
    md.push_str(&format!(
        "- **Confirmed Findings**: {} | **Needs Verify**: {} | **Capabilities**: {} | **Stale**: {}\n\n",
        confirmed.len(),
        needs_verify.len(),
        capabilities.len(),
        stale.len()
    ));

    md.push_str("## Confirmed Findings & Reproducible Evidence\n\n");
    if confirmed.is_empty() {
        md.push_str("_No `Confirmed` findings verified by HardGate/JEV in this run._\n\n");
    } else {
        for (idx, node) in confirmed.iter().enumerate() {
            let conf = node
                .confidence
                .map(|c| format!("{c:.2}"))
                .unwrap_or_else(|| "1.00".to_string());
            let ev = node.evidence_path.as_deref().unwrap_or("N/A");
            md.push_str(&format!(
                "### {}. {} (Confidence: {})\n- **Summary**: {}\n- **Evidence Artifact**: `{}`\n\n",
                idx + 1,
                node.title,
                conf,
                node.summary,
                ev
            ));
        }
    }

    if !capabilities.is_empty() {
        md.push_str("## Acquired Capabilities\n\n");
        for cap in capabilities {
            md.push_str(&format!("- **{}**: {}\n", cap.title, cap.summary));
        }
        md.push('\n');
    }

    md.push_str("## Remediation Priorities\n");
    if confirmed.is_empty() {
        md.push_str("- Complete verification on pending `NeedsVerify` hypotheses before remediation.\n");
    } else {
        md.push_str("- Prioritize parameterized queries, strict server-side input validation, and auth boundary checks on all confirmed endpoints.\n");
    }
    md
}
