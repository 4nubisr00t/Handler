use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use handler_brain::{
    export_card_to_skill, BrainStore, PostMortemDistiller, SkillExportOptions, SkillLibraryManager,
    SkillOptEngine, SkillsIndexStore,
};
use handler_cli::{orchestration_cmd, write_all_reports, SoloEngine, SoloRunOptions};
use handler_collab::{CollabPeerClient, TeamRoomStatus};
use handler_core::{
    expand_tilde, ContextBudget, ExecutionMode, GlobalConfig, JudgeBackendConfig,
    LocalJudgeProtocol, ReasoningEffort, RunMode, RunRecord, SkillRegistry, Workspace,
};
use handler_gateway::{
    build_secret_store, resolve_secret_ref, serve as serve_gateway, GatewayLlmClient,
    GatewayState, SecretStore,
};
use handler_judge::{
    CompositeJudgeRouter, DualCoreJudge, JudgeEngine, LocalJudge, OfflineLocalJudge,
    OnlineGeneralLlmJudge, TypeSafeJevJudge,
};
use handler_llm::{
    run_preflight_checks, ContextTier, OpenAiCompatClient, Planner, PreflightEndpoint,
    PromptAssembler,
};
use handler_mcp::{McpHub, McpServerState};
use handler_runner::select_backend;
use handler_store::{export_json, export_mermaid, write_exports, GraphStore};
use handler_swarm::{
    build_adapters_from_config, CliEventSink, MasterWorkerConfig, SwarmScheduler,
    SwarmSchedulerConfig, SwarmTask, UnifiedSwarmOrchestrator, WatchdogConfig,
};
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "handler",
    version,
    about = "Handler v0.3 — Immersive Autonomous Security & Collaboration Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize an isolated Antigravity-style project workspace.
    Init {
        /// Project slug (ASCII alphanumeric, '-', or '_').
        project: String,
        /// Optional parent directory for workspaces (defaults to ~/.handler/workspaces).
        #[arg(long)]
        workspaces_root: Option<PathBuf>,
    },

    /// Inspect the progressive CyberStrike-style Skill registry.
    Skills {
        #[command(subcommand)]
        command: SkillsCommand,
    },

    /// Export a run's research-flow graph from a workspace SQLite database.
    Graph {
        /// Run ID stored in <workspace>/graph/handler.db.
        run_id: String,
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = GraphFormat::Mermaid)]
        format: GraphFormat,
        /// Optional file path to write the exported graph.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Call local Strata via handler-llm Planner to decompose a target into micro-tasks.
    Plan {
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Target IP, URL, or binary path.
        #[arg(long)]
        target: String,
        /// Assessment or CTF objective.
        #[arg(long)]
        goal: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Agent group key in handler.toml.
        #[arg(long, default_value = "offline_solo")]
        group: String,
        /// Member index inside the selected agent group.
        #[arg(long, default_value_t = 0)]
        member: usize,
        /// Context budget tier.
        #[arg(long, value_enum, default_value_t = TierArg::Tier1)]
        tier: TierArg,
        /// Directory containing modular system prompts.
        #[arg(long, default_value = "prompts")]
        prompts_dir: PathBuf,
        /// Directory containing Skill packages.
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,
        /// Existing run ID to continue planning from confirmed facts.
        #[arg(long)]
        run_id: Option<String>,
        /// Export flow.mmd and flow.json into <workspace>/reports/ after planning.
        #[arg(long)]
        export_mermaid: bool,
    },

    /// Inspect and test Multi-MCP tool bus connectivity.
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
    },

    /// Execute Handler v0.3 execution loop (`fast` | `solo` | `master-worker` | `swarm`) against a target.
    Run {
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Target IP, URL, or binary path.
        #[arg(long)]
        target: String,
        /// Assessment or CTF objective.
        #[arg(long)]
        goal: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Agent group key in handler.toml (e.g. offline_solo, profile_5080_groy_m, profile_5060_coder_q1).
        #[arg(long, default_value = "offline_solo")]
        group: String,
        /// Member index inside the selected agent group.
        #[arg(long, default_value_t = 0)]
        member: usize,
        /// Execution mode (`fast` | `solo` | `master-worker` | `swarm`).
        #[arg(long, value_enum, default_value_t = ExecutionModeArg::Solo)]
        mode: ExecutionModeArg,
        /// Reasoning effort (`low` | `medium` | `high` | `xhigh`).
        #[arg(long, value_enum, default_value_t = EffortArg::High)]
        effort: EffortArg,
        /// Optional subagent override for master-worker / swarm mode (`follow` | `codex` | `claude` | `opencode` | `builtin`).
        #[arg(long)]
        subagent: Option<String>,
        /// Context window budget (`16K` | `32K` | `128K` | `256K` | `512K` | `1M`).
        #[arg(long)]
        context: Option<String>,
        /// Context budget tier.
        #[arg(long, value_enum, default_value_t = TierArg::Tier1)]
        tier: TierArg,
        /// Maximum number of Planner -> Execute -> Judge rounds.
        #[arg(long, default_value_t = 5)]
        max_rounds: usize,
        /// Directory containing modular system prompts.
        #[arg(long, default_value = "prompts")]
        prompts_dir: PathBuf,
        /// Directory containing Skill packages.
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,
        /// Existing run ID to resume.
        #[arg(long)]
        run_id: Option<String>,
        /// Continue running remaining rounds even after capturing a confirmed flag.
        #[arg(long)]
        no_stop_on_flag: bool,
        /// Execute Planner's command_or_tool directly without an extra Solo Operator LLM turn.
        #[arg(long)]
        direct_exec: bool,
        /// Skip startup /v1/models preflight health check even if enabled in handler.toml.
        #[arg(long)]
        skip_preflight: bool,
        /// Override brain.db path for second-brain recall and post-mortem distillation.
        #[arg(long)]
        brain_db: Option<PathBuf>,
        /// Disable automatic second-brain recall and distillation for this run.
        #[arg(long)]
        no_brain: bool,
    },

    /// Start the local Magpie-style routing & privacy-masking gateway (default 127.0.0.1:6520, probes 6520..=6530).
    Serve {
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Optional listen address override (e.g. 127.0.0.1:6520).
        #[arg(long)]
        listen: Option<String>,
    },

    /// Stdio-to-HTTP JSON-RPC bridge forwarding external CLI MCP clients to Handler's local MCP Router (`http://127.0.0.1:6520/mcp`).
    McpProxy {
        /// Handler MCP Router HTTP endpoint.
        #[arg(long, default_value = "http://127.0.0.1:6520/mcp")]
        url: String,
        /// Caller agent identifier sent via X-Handler-Agent header (e.g. claude, codex, grok).
        #[arg(long, default_value = "stdio")]
        agent: String,
    },

    /// Run concurrent /v1/models preflight health checks against configured LLM endpoints.
    Preflight {
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Optional agent group to focus preflight checks on (otherwise checks all providers).
        #[arg(long)]
        group: Option<String>,
        /// Member index when --group is specified.
        #[arg(long, default_value_t = 0)]
        member: usize,
        /// Per-endpoint timeout in seconds.
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },

    /// Manage API keys & credentials in Windows DPAPI / OS keyring.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },

    /// Execute concurrent Swarm tasks across dual-channel CLI & local Strata routing groups.
    Swarm {
        /// Path to the workspace directory (required unless --list-adapters is set).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Target IP, URL, or codebase path (required unless --list-adapters is set).
        #[arg(long)]
        target: Option<String>,
        /// Assessment or CTF objective (required unless --list-adapters is set).
        #[arg(long)]
        goal: Option<String>,
        /// Comma-separated agent routing groups from handler.toml.
        #[arg(long, default_value = "offline_solo")]
        groups: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Directory containing modular system prompts.
        #[arg(long, default_value = "prompts")]
        prompts_dir: PathBuf,
        /// Maximum concurrent Swarm workers.
        #[arg(long, default_value_t = 3)]
        max_concurrency: usize,
        /// Per-task timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Maximum automatic Watchdog restarts per crashed worker.
        #[arg(long, default_value_t = 3)]
        max_restarts: u32,
        /// List all configured dual-channel Swarm adapters and exit.
        #[arg(long)]
        list_adapters: bool,
        /// Override brain.db path for post-mortem distillation.
        #[arg(long)]
        brain_db: Option<PathBuf>,
        /// Disable automatic second-brain distillation for this swarm run.
        #[arg(long)]
        no_brain: bool,
    },

    /// Manage Handler's cross-workspace Second Brain (brain.db FTS5, distillation, and SKILL.md export).
    Brain {
        #[command(subcommand)]
        command: BrainCommand,
    },

    /// LAN real-time team collaboration (Host-Peer workspace sync, claim locks & artifact sharing).
    Team {
        #[command(subcommand)]
        command: TeamCommand,
    },

    /// Compact orchestration & runtime status summary (supports 1-line, --json, --full).
    Status(orchestration_cmd::StatusArgs),

    /// Cluster/Orca DAG task orchestration, dispatches, mailbox messages, and Decision Gates.
    Orchestration {
        #[command(subcommand)]
        command: orchestration_cmd::OrchestrationCommand,
    },
}

#[derive(Debug, Subcommand)]
enum BrainCommand {
    /// Distill confirmed causal chains from a workspace run into brain.db.
    Distill {
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Run ID stored in <workspace>/graph/handler.db.
        #[arg(long)]
        run_id: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path (defaults to [brain].db_path in handler.toml).
        #[arg(long)]
        brain_db: Option<PathBuf>,
        /// Use configured LLM + prompts/distiller.md to enrich cards (falls back cleanly if offline).
        #[arg(long)]
        use_llm: bool,
        /// Agent group key when --use-llm is enabled.
        #[arg(long, default_value = "offline_solo")]
        group: String,
        /// Member index inside the selected agent group when --use-llm is enabled.
        #[arg(long, default_value_t = 0)]
        member: usize,
        /// Directory containing modular system prompts.
        #[arg(long, default_value = "prompts")]
        prompts_dir: PathBuf,
        /// Also persist Lesson nodes back into the workspace graph.
        #[arg(long)]
        record_lessons: bool,
    },
    /// Search stored Second Brain experience cards via SQLite FTS5.
    Search {
        /// Free-text or target/vuln query string.
        query: String,
        /// Maximum number of matches to return.
        #[arg(long, default_value_t = 5)]
        limit: usize,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// List recent experience cards in brain.db.
    List {
        /// Maximum number of cards to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional category filter (e.g. web, pwn-re, recon).
        #[arg(long)]
        category: Option<String>,
        /// Include retracted cards in listing.
        #[arg(long)]
        include_retracted: bool,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Show full details for a single ExperienceCard by ID.
    Show {
        /// Experience card ID (exp_...).
        card_id: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Export an experience card to a reusable SKILL.md under ~/.handler/skills/<name>/.
    ExportSkill {
        /// Experience card ID (exp_...).
        card_id: String,
        /// Optional Skill slug name override.
        #[arg(long)]
        name: Option<String>,
        /// Optional Skill category override.
        #[arg(long)]
        category: Option<String>,
        /// Optional output root directory (defaults to [brain].user_skills_dir).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Overwrite an existing SKILL.md if present.
        #[arg(long)]
        overwrite: bool,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Retract or demote a misleading experience card in brain.db.
    Retract {
        /// Experience card ID.
        card_id: String,
        /// Reason for retraction.
        #[arg(long, default_value = "manual retraction")]
        reason: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Restore a previously retracted experience card in brain.db.
    Restore {
        /// Experience card ID.
        card_id: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// SkillOpt-Sleep textual-space SKILL.md optimizer (`propose | list | approve | reject`).
    SkillOpt {
        #[command(subcommand)]
        command: SkillOptCommand,
    },
}

#[derive(Debug, Subcommand)]
enum SkillOptCommand {
    /// Generate a staged SkillOpt diff proposal from a run's execution trajectory.
    Propose {
        /// Workspace path holding graph/handler.db.
        #[arg(long)]
        workspace: PathBuf,
        /// Run ID to reflect on (defaults to latest run if omitted).
        #[arg(long)]
        run_id: Option<String>,
        /// Target skill name.
        #[arg(long)]
        skill_name: String,
        /// Explicit path to SKILL.md (defaults to ~/.handler/skills/<skill_name>/SKILL.md or ./skills/<skill_name>/SKILL.md).
        #[arg(long)]
        skill_md: Option<PathBuf>,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// List staged/approved/rejected SkillOpt proposals.
    List {
        /// Filter by status (staged | approved | rejected | all).
        #[arg(long)]
        status: Option<String>,
        /// Max rows to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Approve a staged SkillOpt proposal and atomically write SKILL.md.
    Approve {
        /// Proposal ID.
        proposal_id: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
    /// Reject a staged SkillOpt proposal and push edit fingerprints into Rejected-Edit Buffer.
    Reject {
        /// Proposal ID.
        proposal_id: String,
        /// Reason for rejection.
        #[arg(long, default_value = "Rejected by operator")]
        reason: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
        /// Override brain.db path.
        #[arg(long)]
        brain_db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum TeamCommand {
    /// Start a LAN Team Room Host bound to a workspace and serve /ws/team + /v1/team/*.
    Host {
        /// Path to the workspace directory shared with the team.
        #[arg(long)]
        workspace: PathBuf,
        /// Listen address (e.g. 0.0.0.0:6520).
        #[arg(long, default_value = "0.0.0.0:6520")]
        listen: String,
        /// Host operator display name.
        #[arg(long, default_value = "Captain")]
        name: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
    },
    /// Join an existing LAN Team Room as a Peer and mirror research graphs into a workspace.
    Join {
        /// Host address (e.g. 192.168.1.50:6520 or http://192.168.1.50:6520).
        #[arg(long)]
        host: String,
        /// 6-character team room invite code.
        #[arg(long)]
        code: String,
        /// Local workspace directory to mirror team research graphs into.
        #[arg(long)]
        workspace: PathBuf,
        /// Peer display name.
        #[arg(long, default_value = "Operator")]
        name: String,
    },
    /// Query active LAN Team Room status from a running host gateway.
    Status {
        /// Host address (e.g. 127.0.0.1:6520).
        #[arg(long, default_value = "127.0.0.1:6520")]
        host: String,
    },
}

#[derive(Debug, Subcommand)]
enum SecretCommand {
    /// Store or update a secret in the OS keyring / Windows DPAPI vault.
    Set {
        /// Logical secret name (referenced as secret://<name> in handler.toml).
        name: String,
        /// Secret value (if omitted, reads from HANDLER_SECRET_VALUE env var).
        #[arg(long)]
        value: Option<String>,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
    },
    /// Verify whether a secret exists in the configured secret store (prints masked summary).
    Get {
        /// Logical secret name.
        name: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
    },
    /// Delete a stored secret from the OS keyring / Windows DPAPI vault.
    Delete {
        /// Logical secret name.
        name: String,
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum McpCommand {
    /// Connect configured MCP servers (filtering by offline_safe) and list namespaced tools.
    Status {
        /// Path to global handler.toml configuration.
        #[arg(long, default_value = "handler.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SkillsCommand {
    /// List L0 skill index metadata.
    List {
        /// Skill directory to scan (defaults to ./skills).
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,
        /// Only show skills marked offline_ready = true.
        #[arg(long)]
        offline_only: bool,
    },
    /// Load and display the full L1 Markdown SOP and attached scripts for a skill.
    Show {
        /// Exact skill name from YAML frontmatter.
        name: String,
        /// Skill directory to scan (defaults to ./skills).
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,
        /// Optional SQLite FTS5 index path (defaults to ~/.handler/skills_index.db).
        #[arg(long)]
        index_db: Option<PathBuf>,
    },
    /// Sub-20ms FTS5 search over Handler + CyberStrike 7,600+ skills index.
    Search {
        /// Search query (CVE, protocol, tool, technique).
        query: String,
        /// Max results to return.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Filter by skill category.
        #[arg(long)]
        category: Option<String>,
        /// Only show offline-ready skills.
        #[arg(long)]
        offline_only: bool,
        /// Optional SQLite FTS5 index path (defaults to ~/.handler/skills_index.db).
        #[arg(long)]
        index_db: Option<PathBuf>,
    },
    /// Sync CyberStrike's 7,600+ skill pack into skills_index.db and optional library destination.
    SyncCyberstrike {
        /// Source CyberStrike `.cyberstrike/skill` directory.
        #[arg(long)]
        source: PathBuf,
        /// Optional SQLite FTS5 index path (defaults to ~/.handler/skills_index.db).
        #[arg(long)]
        index_db: Option<PathBuf>,
        /// Optional symlink/copy destination directory (e.g. ~/.handler/skills/cyberstrike).
        #[arg(long)]
        dest_dir: Option<PathBuf>,
    },
    /// Manage the Magpie-style single-entry `handler-skills` routing meta-skill.
    Router {
        /// Enable router meta-skill mode.
        #[arg(long)]
        enable: bool,
        /// Disable router meta-skill mode.
        #[arg(long)]
        disable: bool,
        /// Library root directory (defaults to ~/.handler/skills).
        #[arg(long)]
        skills_dir: Option<PathBuf>,
        /// Optional SQLite FTS5 index path (defaults to ~/.handler/skills_index.db).
        #[arg(long)]
        index_db: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GraphFormat {
    Mermaid,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TierArg {
    Tier1,
    Tier2,
    Tier3,
    Tier4,
    Tier5,
}

impl From<TierArg> for ContextTier {
    fn from(value: TierArg) -> Self {
        match value {
            TierArg::Tier1 => ContextTier::Tier1,
            TierArg::Tier2 => ContextTier::Tier2,
            TierArg::Tier3 => ContextTier::Tier3,
            TierArg::Tier4 => ContextTier::Tier4,
            TierArg::Tier5 => ContextTier::Tier5,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExecutionModeArg {
    Fast,
    Solo,
    #[value(alias = "master_worker")]
    MasterWorker,
    Swarm,
}

impl From<ExecutionModeArg> for ExecutionMode {
    fn from(value: ExecutionModeArg) -> Self {
        match value {
            ExecutionModeArg::Fast => ExecutionMode::Fast,
            ExecutionModeArg::Solo => ExecutionMode::Solo,
            ExecutionModeArg::MasterWorker => ExecutionMode::MasterWorker,
            ExecutionModeArg::Swarm => ExecutionMode::Swarm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EffortArg {
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl From<EffortArg> for ReasoningEffort {
    fn from(value: EffortArg) -> Self {
        match value {
            EffortArg::Low => ReasoningEffort::Low,
            EffortArg::Medium => ReasoningEffort::Medium,
            EffortArg::High => ReasoningEffort::High,
            EffortArg::Xhigh => ReasoningEffort::XHigh,
            EffortArg::Max => ReasoningEffort::Max,
        }
    }
}

fn main() -> anyhow::Result<()> {
    init_tracing();
    std::thread::Builder::new()
        .name("handler-cli-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| -> anyhow::Result<()> {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()?;
            rt.block_on(async_main())
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("CLI worker thread panicked"))?
}

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            project,
            workspaces_root,
        } => cmd_init(&project, workspaces_root),
        Commands::Skills { command } => match command {
            SkillsCommand::List {
                skills_dir,
                offline_only,
            } => cmd_skills_list(&skills_dir, offline_only),
            SkillsCommand::Show {
                name,
                skills_dir,
                index_db,
            } => cmd_skills_show(&skills_dir, &name, index_db),
            SkillsCommand::Search {
                query,
                limit,
                category,
                offline_only,
                index_db,
            } => cmd_skills_search(&query, limit, category.as_deref(), offline_only, index_db),
            SkillsCommand::SyncCyberstrike {
                source,
                index_db,
                dest_dir,
            } => cmd_skills_sync_cyberstrike(&source, index_db, dest_dir.as_deref()),
            SkillsCommand::Router {
                enable,
                disable,
                skills_dir,
                index_db,
            } => cmd_skills_router(enable, disable, skills_dir, index_db),
        },
        Commands::Graph {
            run_id,
            workspace,
            format,
            out,
        } => cmd_graph(&workspace, &run_id, format, out),
        Commands::Plan {
            workspace,
            target,
            goal,
            config,
            group,
            member,
            tier,
            prompts_dir,
            skills_dir,
            run_id,
            export_mermaid: do_export,
        } => {
            cmd_plan(
                workspace,
                target,
                goal,
                config,
                group,
                member,
                tier.into(),
                prompts_dir,
                skills_dir,
                run_id,
                do_export,
            )
            .await
        }
        Commands::Mcp { command } => match command {
            McpCommand::Status { config } => cmd_mcp_status(config).await,
        },
        Commands::Run {
            workspace,
            target,
            goal,
            config,
            group,
            member,
            mode,
            effort,
            subagent,
            context,
            tier,
            max_rounds,
            prompts_dir,
            skills_dir,
            run_id,
            no_stop_on_flag,
            direct_exec,
            skip_preflight,
            brain_db,
            no_brain,
        } => {
            cmd_run(
                workspace,
                target,
                goal,
                config,
                group,
                member,
                mode.into(),
                effort.into(),
                subagent,
                context,
                tier.into(),
                max_rounds,
                prompts_dir,
                skills_dir,
                run_id,
                !no_stop_on_flag,
                direct_exec,
                skip_preflight,
                brain_db,
                no_brain,
            )
            .await
        }
        Commands::Serve { config, listen } => cmd_serve(config, listen).await,
        Commands::McpProxy { url, agent } => cmd_mcp_proxy(&url, &agent).await,
        Commands::Preflight {
            config,
            group,
            member,
            timeout_secs,
        } => cmd_preflight(config, group, member, timeout_secs).await,
        Commands::Secret { command } => match command {
            SecretCommand::Set {
                name,
                value,
                config,
            } => cmd_secret_set(config, &name, value),
            SecretCommand::Get { name, config } => cmd_secret_get(config, &name),
            SecretCommand::Delete { name, config } => cmd_secret_delete(config, &name),
        },
        Commands::Swarm {
            workspace,
            target,
            goal,
            groups,
            config,
            prompts_dir,
            max_concurrency,
            timeout_secs,
            max_restarts,
            list_adapters,
            brain_db,
            no_brain,
        } => {
            cmd_swarm(
                workspace,
                target,
                goal,
                groups,
                config,
                prompts_dir,
                max_concurrency,
                timeout_secs,
                max_restarts,
                list_adapters,
                brain_db,
                no_brain,
            )
            .await
        }
        Commands::Brain { command } => match command {
            BrainCommand::Distill {
                workspace,
                run_id,
                config,
                brain_db,
                use_llm,
                group,
                member,
                prompts_dir,
                record_lessons,
            } => {
                cmd_brain_distill(
                    workspace,
                    &run_id,
                    config,
                    brain_db,
                    use_llm,
                    &group,
                    member,
                    prompts_dir,
                    record_lessons,
                )
                .await
            }
            BrainCommand::Search {
                query,
                limit,
                config,
                brain_db,
            } => cmd_brain_search(&query, limit, config, brain_db),
            BrainCommand::List {
                limit,
                category,
                include_retracted,
                config,
                brain_db,
            } => cmd_brain_list(limit, category.as_deref(), include_retracted, config, brain_db),
            BrainCommand::Show {
                card_id,
                config,
                brain_db,
            } => cmd_brain_show(&card_id, config, brain_db),
            BrainCommand::ExportSkill {
                card_id,
                name,
                category,
                out_dir,
                overwrite,
                config,
                brain_db,
            } => cmd_brain_export_skill(
                &card_id,
                name,
                category,
                out_dir,
                overwrite,
                config,
                brain_db,
            ),
            BrainCommand::Retract {
                card_id,
                reason,
                config,
                brain_db,
            } => cmd_brain_retract(&card_id, &reason, config, brain_db),
            BrainCommand::Restore {
                card_id,
                config,
                brain_db,
            } => cmd_brain_restore(&card_id, config, brain_db),
            BrainCommand::SkillOpt { command } => match command {
                SkillOptCommand::Propose {
                    workspace,
                    run_id,
                    skill_name,
                    skill_md,
                    config,
                    brain_db,
                } => cmd_brain_skill_opt_propose(
                    &workspace,
                    run_id.as_deref(),
                    &skill_name,
                    skill_md,
                    config,
                    brain_db,
                ),
                SkillOptCommand::List {
                    status,
                    limit,
                    config,
                    brain_db,
                } => cmd_brain_skill_opt_list(status.as_deref(), limit, config, brain_db),
                SkillOptCommand::Approve {
                    proposal_id,
                    config,
                    brain_db,
                } => cmd_brain_skill_opt_approve(&proposal_id, config, brain_db),
                SkillOptCommand::Reject {
                    proposal_id,
                    reason,
                    config,
                    brain_db,
                } => cmd_brain_skill_opt_reject(&proposal_id, &reason, config, brain_db),
            },
        },
        Commands::Team { command } => match command {
            TeamCommand::Host {
                workspace,
                listen,
                name,
                config,
            } => cmd_team_host(workspace, listen, name, config).await,
            TeamCommand::Join {
                host,
                code,
                workspace,
                name,
            } => cmd_team_join(host, code, workspace, name).await,
            TeamCommand::Status { host } => cmd_team_status(host).await,
        },
        Commands::Status(args) => orchestration_cmd::cmd_status(args),
        Commands::Orchestration { command } => orchestration_cmd::cmd_orchestration(command),
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn cmd_init(project: &str, workspaces_root: Option<PathBuf>) -> anyhow::Result<()> {
    let root = workspaces_root.unwrap_or_else(Workspace::default_workspaces_root);
    let ws = Workspace::init(&root, project)
        .with_context(|| format!("failed to initialize workspace '{project}'"))?;
    let db_path = ws.graph_db_path();
    let _store = GraphStore::open(&db_path)
        .with_context(|| format!("failed to initialize SQLite graph at {}", db_path.display()))?;

    tracing::info!(workspace = %ws.root().display(), "workspace initialized");

    println!("Initialized Handler workspace: {}", ws.root().display());
    println!("  config   : {}", ws.config_path().display());
    println!("  graph db : {}", ws.graph_db_path().display());
    println!("  artifacts: {}", ws.artifacts_dir().display());
    println!("  scratch  : {}", ws.scratch_dir().display());
    println!("  reports  : {}", ws.reports_dir().display());
    Ok(())
}

fn cmd_skills_list(skills_dir: &PathBuf, offline_only: bool) -> anyhow::Result<()> {
    let registry = SkillRegistry::scan_dirs(std::slice::from_ref(skills_dir))
        .with_context(|| format!("failed to scan skills directory {}", skills_dir.display()))?;
    print!("{}", registry.render_l0_catalog(offline_only));
    Ok(())
}

fn cmd_skills_show(
    skills_dir: &PathBuf,
    name: &str,
    index_db: Option<PathBuf>,
) -> anyhow::Result<()> {
    let registry = SkillRegistry::scan_dirs_merged(std::slice::from_ref(skills_dir))
        .with_context(|| format!("failed to scan skills directory {}", skills_dir.display()))?;
    let loaded = match registry.load_body(name) {
        Ok(l) => l,
        Err(_) => {
            let db_path = index_db.unwrap_or_else(SkillsIndexStore::default_db_path);
            let idx = SkillsIndexStore::open(&db_path)?;
            let rec = idx
                .get_by_name(name)?
                .ok_or_else(|| anyhow::anyhow!("skill '{name}' not found in {} or {}", skills_dir.display(), db_path.display()))?;
            let sub_reg = SkillRegistry::from_entries(vec![rec.to_skill_index_entry()]);
            sub_reg.load_body(name)?
        }
    };

    println!("Name         : {}", loaded.entry.meta.name);
    println!("Category     : {}", loaded.entry.meta.category);
    println!("Offline Ready: {}", loaded.entry.meta.offline_ready);
    println!("Triggers     : {}", loaded.entry.meta.triggers.join(", "));
    println!("Summary      : {}", loaded.entry.meta.summary);
    println!("Skill Path   : {}", loaded.entry.skill_md_path.display());
    if loaded.entry.scripts.is_empty() {
        println!("Scripts      : (none)");
    } else {
        println!("Scripts      :");
        for script in &loaded.entry.scripts {
            println!("  - {}", script.display());
        }
    }
    println!("\n{}", loaded.body);
    Ok(())
}

fn cmd_skills_search(
    query: &str,
    limit: usize,
    category: Option<&str>,
    offline_only: bool,
    index_db: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = index_db.unwrap_or_else(SkillsIndexStore::default_db_path);
    let idx = SkillsIndexStore::open(&db_path)?;
    if idx.total_count()? == 0 && PathBuf::from("skills").is_dir() {
        let reg = SkillRegistry::scan_dirs_merged(&[PathBuf::from("skills")])?;
        let _ = idx.index_registry(&reg, Some("library"));
    }
    let res = idx.search(query, category, offline_only, limit)?;
    println!(
        "Skill FTS5 Search: '{}' -> {} hits (total indexed={}, elapsed={}ms)",
        res.query,
        res.hits.len(),
        res.total_indexed,
        res.elapsed_ms
    );
    for (i, hit) in res.hits.iter().enumerate() {
        println!(
            "  {}. [{} / {}] {} — {}",
            i + 1,
            hit.source_group,
            hit.category,
            hit.name,
            hit.summary
        );
    }
    Ok(())
}

fn cmd_skills_sync_cyberstrike(
    source: &PathBuf,
    index_db: Option<PathBuf>,
    dest_dir: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let db_path = index_db.unwrap_or_else(SkillsIndexStore::default_db_path);
    let idx = SkillsIndexStore::open(&db_path)?;
    let summary = idx.sync_cyberstrike_pack(source, dest_dir)?;
    println!("Synced CyberStrike Skills Pack");
    println!("  Source     : {}", summary.source_dir);
    println!("  Indexed    : {}", summary.indexed_count);
    println!("  Total in DB: {}", summary.total_in_db);
    println!("  Elapsed    : {} ms", summary.elapsed_ms);
    if let Some(ref dest) = summary.linked_dest {
        println!("  Linked Dest: {dest}");
    }
    Ok(())
}

fn cmd_skills_router(
    enable: bool,
    disable: bool,
    skills_dir: Option<PathBuf>,
    index_db: Option<PathBuf>,
) -> anyhow::Result<()> {
    let root = skills_dir.unwrap_or_else(|| expand_tilde("~/.handler/skills"));
    let db_path = index_db.unwrap_or_else(SkillsIndexStore::default_db_path);
    let idx = SkillsIndexStore::open(&db_path)?;
    let mgr = SkillLibraryManager::new(root);
    let mut state = mgr.load_state();
    if enable {
        state.router_enabled = true;
    } else if disable {
        state.router_enabled = false;
    }
    mgr.save_state(&state)?;
    let total = idx.total_count()?;
    let router_path = mgr.write_router_meta_skill(total)?;
    println!(
        "handler-skills Router Mode: {} (total_indexed={}, meta={})",
        if state.router_enabled {
            "ENABLED"
        } else {
            "DISABLED"
        },
        total,
        router_path.display()
    );
    Ok(())
}

fn cmd_graph(
    workspace_dir: &PathBuf,
    run_id: &str,
    format: GraphFormat,
    out_path: Option<PathBuf>,
) -> anyhow::Result<()> {
    let ws = Workspace::open(workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let store = GraphStore::open(&ws.graph_db_path())?;
    let graph = store
        .load_graph(run_id)
        .with_context(|| format!("failed to load run '{run_id}'"))?;

    let rendered = match format {
        GraphFormat::Mermaid => export_mermaid(&graph),
        GraphFormat::Json => export_json(&graph)?,
    };

    if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&path, &rendered)
            .with_context(|| format!("failed to write graph output to {}", path.display()))?;
        println!("Wrote graph export to {}", path.display());
    } else {
        println!("{rendered}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_plan(
    workspace_dir: PathBuf,
    target: String,
    goal: String,
    config_path: PathBuf,
    group: String,
    member: usize,
    tier: ContextTier,
    prompts_dir: PathBuf,
    skills_dir: PathBuf,
    run_id: Option<String>,
    do_export: bool,
) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let ws = Workspace::open(&workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let store = GraphStore::open(&ws.graph_db_path())?;
    let skills = SkillRegistry::scan_dirs(&[skills_dir])?;

    let client = OpenAiCompatClient::from_global_config(&cfg, &group, member)?;
    let offline_only = cfg.runtime.mode == RunMode::OfflineSolo;
    let assembler = PromptAssembler::new(prompts_dir);
    let planner = Planner::new(client, assembler, offline_only);

    let planned = planner
        .plan_into_graph(
            &store,
            &skills,
            run_id.as_deref(),
            &target,
            &goal,
            cfg.runtime.mode,
            tier,
        )
        .await?;

    println!("Run ID        : {}", planned.run_id);
    println!(
        "Prompt Tokens : ~{} (truncated={})",
        planned.estimated_prompt_tokens, planned.prompt_truncated
    );
    println!("Planned Tasks : {}", planned.plan.tasks.len());
    for (idx, task) in planned.plan.tasks.iter().enumerate() {
        println!(
            "  [{}] {} | probe={} | skill={:?} | tool={}",
            idx + 1,
            task.title,
            task.probe_kind.as_str(),
            task.skill_name,
            task.command_or_tool
        );
        println!("      hypothesis: {}", task.hypothesis);
        println!("      criteria  : {}", task.success_criteria);
    }

    if do_export {
        let graph = store.load_graph(&planned.run_id)?;
        let (mmd_path, json_path) = write_exports(&graph, &ws.reports_dir())?;
        println!("Exported Mermaid: {}", mmd_path.display());
        println!("Exported JSON   : {}", json_path.display());
    }

    Ok(())
}

async fn cmd_mcp_status(config_path: PathBuf) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let working_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf());

    let hub = McpHub::connect_from_configs(
        &cfg.mcp_servers,
        cfg.runtime.mode,
        cfg.runtime.default_timeout_secs,
        working_dir.as_deref(),
    )
    .await?;

    println!("Runtime Mode: {}", cfg.runtime.mode.as_str());
    println!("MCP Servers:");
    for status in hub.statuses() {
        let state = match status.state {
            McpServerState::Active => "active",
            McpServerState::SkippedOffline => "skipped_offline",
            McpServerState::Unavailable => "unavailable",
        };
        println!(
            "  - {} [{}] (transport={}, offline_safe={}, tools={}) -> {}",
            status.name, state, status.transport, status.offline_safe, status.tool_count, status.reason
        );
    }

    let tools = hub.list_tools();
    println!("Registered Tools ({}):", tools.len());
    for tool in tools {
        println!("  - {} : {}", tool.qualified_name, tool.description);
    }

    hub.shutdown_all().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run(
    workspace_dir: PathBuf,
    target: String,
    goal: String,
    config_path: PathBuf,
    group: String,
    member: usize,
    execution_mode: ExecutionMode,
    reasoning_effort: ReasoningEffort,
    subagent: Option<String>,
    context_arg: Option<String>,
    tier: ContextTier,
    max_rounds: usize,
    prompts_dir: PathBuf,
    skills_dir: PathBuf,
    run_id: Option<String>,
    stop_on_flag: bool,
    direct_exec: bool,
    skip_preflight: bool,
    brain_db_override: Option<PathBuf>,
    no_brain: bool,
) -> anyhow::Result<()> {
    if execution_mode == ExecutionMode::Swarm {
        return cmd_swarm(
            Some(workspace_dir),
            Some(target),
            Some(goal),
            group,
            config_path,
            prompts_dir,
            2,
            120,
            2,
            false,
            brain_db_override,
            no_brain,
        )
        .await;
    }

    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;

    let resolved_tier = match context_arg.as_deref().and_then(ContextBudget::parse_context_tokens) {
        Some(tokens) => {
            if let Some(grp) = cfg.agent_groups.get(&group) {
                if let Some(m) = grp.members.get(member) {
                    let is_local = cfg
                        .providers
                        .get(&m.provider)
                        .map(|p| p.is_loopback())
                        .unwrap_or(true);
                    let (effective, clamped) =
                        ContextBudget::clamp_for_model(tokens, is_local, m.max_ctx);
                    if clamped {
                        tracing::warn!(
                            requested_tokens = tokens,
                            model_max_ctx = m.max_ctx,
                            effective_tokens = effective,
                            model = %m.model,
                            "Requested context budget exceeds local model max_ctx; soft-clamping to prevent VRAM OOM"
                        );
                    }
                    ContextTier::from_context_tokens(effective)
                } else {
                    ContextTier::from_context_tokens(tokens)
                }
            } else {
                ContextTier::from_context_tokens(tokens)
            }
        }
        None => tier,
    };

    let ws = Workspace::open(&workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let store = Arc::new(Mutex::new(GraphStore::open(&ws.graph_db_path())?));

    let secret_store = build_secret_store(&cfg.gateway.secret_store);
    let gw_state = Arc::new(GatewayState::from_config(
        cfg.clone(),
        Some(Arc::clone(&secret_store)),
    )?);

    if execution_mode == ExecutionMode::MasterWorker {
        let adapters = build_adapters_from_config(&cfg, Some(Arc::clone(&gw_state)))?;
        let judge: Arc<dyn JudgeEngine> = if !cfg.judge.chain.is_empty() {
            Arc::new(build_composite_judge_router(&cfg, &gw_state, &prompts_dir)?)
        } else {
            let client = build_member_client(&cfg, &group, member, secret_store.as_ref())?;
            let arbiter = Box::new(OfflineLocalJudge::new(
                client,
                &prompts_dir,
                cfg.judge.confirm_threshold,
                cfg.judge.verify_threshold,
            ));
            Arc::new(DualCoreJudge::new(cfg.judge.hard_gate_first, arbiter))
        };
        let checkpoint = match run_id.as_deref() {
            Some(rid) => {
                let guard = store.lock().await;
                guard.build_checkpoint(rid).ok()
            }
            None => None,
        };
        let mut run_record = RunRecord::new(
            &target,
            &goal,
            cfg.runtime.mode,
            format!("master-worker:{group}"),
        );
        if let Some(existing_id) = run_id.clone() {
            run_record.id = existing_id;
        }
        let task = SwarmTask::new(
            &run_record.id,
            &group,
            format!("Master-Worker: {goal}"),
            format!("Execute target {target} under master-worker delegation"),
            format!("Target: {target}\nGoal: {goal}\nEffort: {}", reasoning_effort.as_str()),
            "Concrete verifiable security evidence",
        )
        .with_timeout_secs(cfg.runtime.default_timeout_secs);
        let cli_sink = Arc::new(CliEventSink::new(true));
    let _unified_orch = UnifiedSwarmOrchestrator::new(
        run_record.id.clone(),
        handler_core::AgentMode::Cluster,
        handler_core::PermissionCeiling::from_jev_guard_mode(cfg.judge.default_jev_guard_mode),
        cli_sink,
        Some(Arc::clone(&store)),
    );

    let scheduler = SwarmScheduler::new(
            adapters,
            judge,
            SwarmSchedulerConfig {
                max_concurrency: 2,
                max_inline_bytes: cfg.runtime.max_inline_output_bytes,
                watchdog: WatchdogConfig::default(),
                early_wrap_up_on_confirmed: false,
            },
        );
        let report = scheduler
            .run_master_worker(
                &ws,
                Arc::clone(&store),
                run_record,
                vec![task],
                MasterWorkerConfig {
                    subagent,
                    checkpoint,
                },
            )
            .await?;
        let graph = store.lock().await.load_graph(&report.run_id)?;
        let report_files = write_all_reports(&graph, &ws.reports_dir())?;
        println!("Master-Worker Completed: {}", report.run_id);
        println!("Confirmed Findings     : {}", report.confirmed_count);
        println!("Writeup Markdown       : {}", report_files.writeup_path.display());
        return Ok(());
    }

    let client = build_member_client(&cfg, &group, member, secret_store.as_ref())?;

    if cfg.gateway.preflight_check && !skip_preflight {
        let ep = build_group_preflight_endpoint(&cfg, &group, member, secret_store.as_ref())?;
        let report = run_preflight_checks(vec![ep], 3).await;
        if !report.all_required_ok {
            let diag = report
                .first_failure_diagnostic()
                .unwrap_or_else(|| "preflight check failed".to_string());
            anyhow::bail!("{diag}\n{}", report.format_summary());
        }
        tracing::info!("startup /v1/models preflight passed");
    }

    let mut skill_dirs = vec![skills_dir];
    for dir in cfg.skill_dir_paths() {
        let dir_canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        let already = skill_dirs
            .iter()
            .any(|existing| fs::canonicalize(existing).unwrap_or_else(|_| existing.clone()) == dir_canon);
        if !already {
            skill_dirs.push(dir);
        }
    }
    let skills = SkillRegistry::scan_dirs(&skill_dirs)?;

    let backend = select_backend(&cfg.shell)?;
    let working_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf());
    let hub = McpHub::connect_from_configs(
        &cfg.mcp_servers,
        cfg.runtime.mode,
        cfg.runtime.default_timeout_secs,
        working_dir.as_deref(),
    )
    .await?;

    let opts = SoloRunOptions {
        target,
        goal,
        mode: cfg.runtime.mode,
        tier: resolved_tier,
        max_rounds,
        max_active_skills: cfg.skills.max_active_per_task,
        timeout_secs: cfg.runtime.default_timeout_secs,
        max_inline_bytes: cfg.runtime.max_inline_output_bytes,
        stop_on_flag,
        direct_exec,
        prompts_dir: prompts_dir.clone(),
        existing_run_id: run_id,
    };

    let resolved_brain_db = brain_db_override.unwrap_or_else(|| cfg.brain_db_path());
    let recall_top_k = if !no_brain && cfg.brain.auto_recall_in_planner {
        cfg.brain.recall_top_k
    } else {
        0
    };
    let auto_distill = !no_brain && cfg.brain.auto_distill_after_run;

    let report = if !cfg.judge.chain.is_empty() {
        let judge = build_composite_judge_router(&cfg, &gw_state, &prompts_dir)?;
        let mut engine = SoloEngine::new(client, backend, hub, judge)
            .with_execution_tuning(execution_mode, reasoning_effort);
        if !no_brain && (auto_distill || recall_top_k > 0) {
            engine = engine.with_brain(resolved_brain_db.clone(), auto_distill, recall_top_k);
        }
        let run_res = engine.run(&ws, store, &skills, &opts).await;
        let shutdown_res = engine.shutdown().await;
        let report = run_res?;
        shutdown_res?;
        report
    } else {
        let arbiter: Box<dyn JudgeEngine> =
            if cfg.judge.online_jev_enabled && cfg.runtime.mode != RunMode::OfflineSolo {
                let api_key = std::env::var("TYPESAFE_JEV_API_KEY").unwrap_or_default();
                Box::new(TypeSafeJevJudge::new(
                    &cfg.judge.jev_api_url,
                    api_key,
                    true,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                    cfg.runtime.default_timeout_secs,
                )?)
            } else {
                Box::new(OfflineLocalJudge::new(
                    client.clone(),
                    &prompts_dir,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                ))
            };
        let judge = DualCoreJudge::new(cfg.judge.hard_gate_first, arbiter);
        let mut engine = SoloEngine::new(client, backend, hub, judge)
            .with_execution_tuning(execution_mode, reasoning_effort);
        if !no_brain && (auto_distill || recall_top_k > 0) {
            engine = engine.with_brain(resolved_brain_db, auto_distill, recall_top_k);
        }
        let run_res = engine.run(&ws, store, &skills, &opts).await;
        let shutdown_res = engine.shutdown().await;
        let report = run_res?;
        shutdown_res?;
        report
    };

    println!("Run Completed : {}", report.run_id);
    println!("Rounds        : {}", report.rounds_executed);
    println!("Tasks Executed: {}", report.tasks_executed);
    println!(
        "Verdicts      : confirmed={}, needs_verify={}, rejected={}",
        report.confirmed_count, report.needs_verify_count, report.rejected_count
    );
    if !report.recalled_experience_ids.is_empty() || !report.distilled_card_ids.is_empty() {
        println!(
            "Second Brain  : recalled={}, distilled={}",
            report.recalled_experience_ids.len(),
            report.distilled_card_ids.len()
        );
    }
    if report.found_flags.is_empty() {
        println!("Flags         : (none)");
    } else {
        println!("Flags         : {}", report.found_flags.join(", "));
    }
    println!("Mermaid       : {}", report.mermaid_path.display());
    println!("JSON          : {}", report.json_path.display());
    println!("Writeup       : {}", report.writeup_path.display());
    Ok(())
}

fn build_member_client(
    cfg: &GlobalConfig,
    group_name: &str,
    member_index: usize,
    secret_store: &dyn SecretStore,
) -> anyhow::Result<OpenAiCompatClient> {
    let group = cfg
        .agent_groups
        .get(group_name)
        .ok_or_else(|| anyhow::anyhow!("agent group '{group_name}' not found in handler.toml"))?;
    let member = group.members.get(member_index).ok_or_else(|| {
        anyhow::anyhow!("agent group '{group_name}' has no member at index {member_index}")
    })?;
    let provider = cfg
        .providers
        .get(&member.provider)
        .ok_or_else(|| anyhow::anyhow!("provider '{}' not found in handler.toml", member.provider))?;

    let raw_ref = member
        .api_key_ref
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| provider.effective_key_ref());
    let api_key = resolve_secret_ref(raw_ref, secret_store).unwrap_or_default();
    let timeout_secs = cfg.runtime.default_timeout_secs.max(300);

    Ok(OpenAiCompatClient::new(
        &provider.base_url,
        api_key,
        &member.model,
        member.max_ctx,
        timeout_secs,
    )?
    .with_max_output_tokens(member.max_output_tokens))
}

fn build_group_preflight_endpoint(
    cfg: &GlobalConfig,
    group_name: &str,
    member_index: usize,
    secret_store: &dyn SecretStore,
) -> anyhow::Result<PreflightEndpoint> {
    let group = cfg
        .agent_groups
        .get(group_name)
        .ok_or_else(|| anyhow::anyhow!("agent group '{group_name}' not found in handler.toml"))?;
    let member = group.members.get(member_index).ok_or_else(|| {
        anyhow::anyhow!("agent group '{group_name}' has no member at index {member_index}")
    })?;
    let provider = cfg
        .providers
        .get(&member.provider)
        .ok_or_else(|| anyhow::anyhow!("provider '{}' not found in handler.toml", member.provider))?;
    let raw_ref = member
        .api_key_ref
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| provider.effective_key_ref());
    let api_key = resolve_secret_ref(raw_ref, secret_store).unwrap_or_default();
    Ok(PreflightEndpoint {
        name: format!("{group_name}:{}", member.provider),
        base_url: provider.base_url.clone(),
        api_key,
        expected_model: Some(member.model.clone()),
        required: true,
    })
}

fn build_composite_judge_router(
    cfg: &GlobalConfig,
    gw_state: &Arc<GatewayState>,
    prompts_dir: &PathBuf,
) -> anyhow::Result<CompositeJudgeRouter> {
    let offline = cfg.runtime.mode == RunMode::OfflineSolo;
    let mut router = CompositeJudgeRouter::new(
        cfg.judge.hard_gate_first,
        cfg.judge.confirm_threshold,
        cfg.judge.verify_threshold,
    )
    .with_offline_mode(offline)
    .with_privacy_locked(gw_state.is_egress_blocked())
    .with_double_sign(
        cfg.judge.double_sign_high_severity,
        cfg.judge.high_severity_score_threshold,
    );

    for entry in &cfg.judge.chain {
        if !entry.enabled {
            continue;
        }
        match &entry.backend {
            JudgeBackendConfig::TypeSafeJev {
                api_url,
                model,
                api_key_ref,
            } => {
                let (api_key, enabled) = match resolve_secret_ref(api_key_ref, gw_state.secrets.as_ref()) {
                    Ok(k) => (k, true),
                    Err(err) => {
                        tracing::warn!(
                            judge = %entry.name,
                            error = %err,
                            "TypeSafe Jev credential not found; backend will be skipped/fallback"
                        );
                        (String::new(), false)
                    }
                };
                let jev = TypeSafeJevJudge::with_model(
                    &entry.name,
                    api_url,
                    model,
                    api_key,
                    enabled,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                    cfg.runtime.default_timeout_secs,
                )?;
                router.push_backend(Box::new(jev));
            }
            JudgeBackendConfig::GeneralLlm {
                routing_group,
                use_server_json_schema,
                max_output_tokens,
                cross_vote,
            } => {
                let Some(group_name) = gw_state.router.resolve_group_name(routing_group) else {
                    tracing::warn!(
                        judge = %entry.name,
                        routing_group = %routing_group,
                        "general_llm judge routing_group not found in [agent_groups]; skipping"
                    );
                    continue;
                };
                let group_cfg = &cfg.agent_groups[&group_name];
                let max_ctx = group_cfg
                    .members
                    .first()
                    .map(|m| m.max_ctx)
                    .unwrap_or(128_000);
                let client = Arc::new(GatewayLlmClient::new(
                    Arc::clone(gw_state),
                    format!("group/{group_name}"),
                    max_ctx,
                    *max_output_tokens as usize,
                ));
                let judge = OnlineGeneralLlmJudge::new(
                    &entry.name,
                    format!("gateway/{group_name}"),
                    vec![client],
                    prompts_dir,
                    *use_server_json_schema,
                    *max_output_tokens,
                    *cross_vote,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                )?;
                router.push_backend(Box::new(judge));
            }
            JudgeBackendConfig::Local {
                base_url,
                model,
                max_output_tokens,
                protocol,
            } => match protocol {
                LocalJudgeProtocol::OpenAiCompat => {
                    let client = Arc::new(
                        OpenAiCompatClient::new(
                            base_url,
                            "local-no-key",
                            model,
                            262_144,
                            cfg.runtime.default_timeout_secs.max(300),
                        )?
                        .with_max_output_tokens(*max_output_tokens as usize),
                    );
                    let local = LocalJudge::open_ai_compat(
                        &entry.name,
                        "strata_local",
                        client,
                        prompts_dir,
                        *max_output_tokens,
                        cfg.judge.confirm_threshold,
                        cfg.judge.verify_threshold,
                    );
                    router.push_backend(Box::new(local));
                }
                LocalJudgeProtocol::LocalSystemOne => {
                    let local = LocalJudge::local_system_one(
                        &entry.name,
                        base_url,
                        model,
                        prompts_dir,
                        cfg.judge.confirm_threshold,
                        cfg.judge.verify_threshold,
                        cfg.runtime.default_timeout_secs,
                    )?;
                    router.push_backend(Box::new(local));
                }
            },
        }
    }

    Ok(router)
}

async fn cmd_serve(config_path: PathBuf, listen: Option<String>) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let addr = listen.clone().unwrap_or_else(|| cfg.gateway.listen.clone());
    let state = Arc::new(GatewayState::from_config(cfg, None)?);

    println!("Handler Gateway v0.3 listening on http://{addr}");
    println!("  secret_store   : {}", state.secrets.backend_name());
    println!(
        "  privacy_masking: {}",
        state.config.gateway.privacy_masking
    );
    println!("  egress_locked  : {}", state.is_egress_blocked());

    serve_gateway(state, listen.as_deref()).await?;
    Ok(())
}

async fn cmd_preflight(
    config_path: PathBuf,
    group: Option<String>,
    member: usize,
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let secret_store = build_secret_store(&cfg.gateway.secret_store);

    let endpoints = if let Some(group_name) = group {
        vec![build_group_preflight_endpoint(
            &cfg,
            &group_name,
            member,
            secret_store.as_ref(),
        )?]
    } else {
        let gw_state = GatewayState::from_config(cfg, Some(secret_store))?;
        gw_state.build_preflight_endpoints()
    };

    if endpoints.is_empty() {
        println!("No HTTP LLM endpoints configured for preflight.");
        return Ok(());
    }

    let report = run_preflight_checks(endpoints, timeout_secs).await;
    println!("{}", report.format_summary());
    if !report.all_required_ok {
        let diag = report
            .first_failure_diagnostic()
            .unwrap_or_else(|| "one or more required endpoints failed preflight".to_string());
        anyhow::bail!("{diag}");
    }
    Ok(())
}

fn cmd_secret_set(
    config_path: PathBuf,
    name: &str,
    value: Option<String>,
) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let store = build_secret_store(&cfg.gateway.secret_store);
    let val = value
        .or_else(|| std::env::var("HANDLER_SECRET_VALUE").ok())
        .ok_or_else(|| {
            anyhow::anyhow!("provide --value <SECRET> or set HANDLER_SECRET_VALUE env var")
        })?;
    store.set_secret(name, &val)?;
    println!(
        "Stored secret '{}' in {} backend (referenced via secret://{})",
        name,
        store.backend_name(),
        name
    );
    Ok(())
}

fn cmd_secret_get(config_path: PathBuf, name: &str) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let store = build_secret_store(&cfg.gateway.secret_store);
    match store.get_secret(name)? {
        Some(val) => {
            let preview = if val.len() > 6 {
                format!("{}*** (len={})", &val[..4], val.len())
            } else {
                format!("*** (len={})", val.len())
            };
            println!("Found secret '{name}' in {}: {preview}", store.backend_name());
        }
        None => {
            println!("Secret '{name}' not found in {}", store.backend_name());
        }
    }
    Ok(())
}

fn cmd_secret_delete(config_path: PathBuf, name: &str) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let store = build_secret_store(&cfg.gateway.secret_store);
    store.delete_secret(name)?;
    println!("Deleted secret '{name}' from {}", store.backend_name());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_swarm(
    workspace_dir: Option<PathBuf>,
    target: Option<String>,
    goal: Option<String>,
    groups_csv: String,
    config_path: PathBuf,
    prompts_dir: PathBuf,
    max_concurrency: usize,
    timeout_secs: u64,
    max_restarts: u32,
    list_adapters: bool,
    brain_db_override: Option<PathBuf>,
    no_brain: bool,
) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let secret_store = build_secret_store(&cfg.gateway.secret_store);
    let gw_state = Arc::new(GatewayState::from_config(cfg.clone(), Some(secret_store))?);
    let adapters = build_adapters_from_config(&cfg, Some(Arc::clone(&gw_state)))?;

    if list_adapters {
        let mut names: Vec<&String> = adapters.keys().collect();
        names.sort();
        println!("Configured Swarm Routing Groups ({}):", names.len());
        for name in names {
            let strategy = cfg
                .agent_groups
                .get(name)
                .map(|g| g.strategy.as_str())
                .unwrap_or("fallback");
            println!("  [{name}] (strategy={strategy})");
            for adapter in &adapters[name] {
                println!(
                    "    - {} | kind={} | exec_env={} | max_ctx={} | specialties={:?}",
                    adapter.adapter_id(),
                    adapter.kind().as_str(),
                    adapter.exec_env().as_str(),
                    adapter.max_ctx(),
                    adapter.specialties()
                );
            }
        }
        return Ok(());
    }

    let ws_path = workspace_dir.ok_or_else(|| {
        anyhow::anyhow!("--workspace <PATH> is required unless --list-adapters is specified")
    })?;
    let target_str = target.ok_or_else(|| {
        anyhow::anyhow!("--target <TARGET> is required unless --list-adapters is specified")
    })?;
    let goal_str = goal.ok_or_else(|| {
        anyhow::anyhow!("--goal <GOAL> is required unless --list-adapters is specified")
    })?;

    let ws = Workspace::open(&ws_path)
        .with_context(|| format!("failed to open workspace {}", ws_path.display()))?;
    let mut store_raw = GraphStore::open(&ws.graph_db_path())?;
    let _graph_rx = store_raw.enable_event_stream(256);
    let store = Arc::new(Mutex::new(store_raw));

    let judge: Arc<dyn JudgeEngine> = if !cfg.judge.chain.is_empty() {
        Arc::new(build_composite_judge_router(&cfg, &gw_state, &prompts_dir)?)
    } else {
        let client = OpenAiCompatClient::from_global_config(&cfg, "offline_solo", 0)?;
        let offline_arbiter = Box::new(OfflineLocalJudge::new(
            client,
            &prompts_dir,
            cfg.judge.confirm_threshold,
            cfg.judge.verify_threshold,
        ));
        Arc::new(DualCoreJudge::new(cfg.judge.hard_gate_first, offline_arbiter))
    };

    let selected_groups: Vec<String> = groups_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if selected_groups.is_empty() {
        anyhow::bail!("--groups must specify at least one agent group");
    }

    let run_record = RunRecord::new(
        &target_str,
        &goal_str,
        cfg.runtime.mode,
        format!("swarm:{}", selected_groups.join("+")),
    );
    let mut tasks = Vec::with_capacity(selected_groups.len());
    for (idx, group_name) in selected_groups.iter().enumerate() {
        let prompt = format!(
            "Target: {target_str}\nGoal: {goal_str}\nAssigned Group: {group_name}\n\
             Produce concrete, verifiable security evidence."
        );
        let task = SwarmTask::new(
            &run_record.id,
            group_name,
            format!("Swarm task #{}: {group_name}", idx + 1),
            format!("Group '{group_name}' discovers verifiable evidence on {target_str}"),
            prompt,
            "Concrete verifiable output or flag captured",
        )
        .with_timeout_secs(timeout_secs);
        tasks.push(task);
    }

    let cli_sink = Arc::new(CliEventSink::new(true));
    let _unified_orch = UnifiedSwarmOrchestrator::new(
        run_record.id.clone(),
        handler_core::AgentMode::Cluster,
        handler_core::PermissionCeiling::from_jev_guard_mode(cfg.judge.default_jev_guard_mode),
        cli_sink,
        Some(Arc::clone(&store)),
    );

    let scheduler = SwarmScheduler::new(
        adapters,
        judge,
        SwarmSchedulerConfig {
            max_concurrency,
            max_inline_bytes: cfg.runtime.max_inline_output_bytes,
            watchdog: WatchdogConfig {
                max_restarts,
                ..WatchdogConfig::default()
            },
            early_wrap_up_on_confirmed: true,
        },
    );

    let report = scheduler
        .run_tasks(&ws, Arc::clone(&store), run_record, tasks)
        .await?;

    let mut graph = store.lock().await.load_graph(&report.run_id)?;
    let mut distilled_count = 0usize;
    if !no_brain && cfg.brain.auto_distill_after_run && report.confirmed_count > 0 {
        let brain_path = brain_db_override.unwrap_or_else(|| cfg.brain_db_path());
        if let Ok(brain) = BrainStore::open(&brain_path) {
            if let Ok(summary) = PostMortemDistiller::distill_graph_deterministic(
                &brain,
                &graph,
                &ws.root().display().to_string(),
            ) {
                distilled_count = summary.cards_distilled.len();
                if !summary.cards_distilled.is_empty() {
                    let store_guard = store.lock().await;
                    let _ = PostMortemDistiller::record_lesson_nodes(
                        &store_guard,
                        &report.run_id,
                        &summary.cards_distilled,
                    );
                    if let Ok(updated) = store_guard.load_graph(&report.run_id) {
                        graph = updated;
                    }
                }
            }
        }
    }
    let artifacts = write_all_reports(&graph, &ws.reports_dir())?;

    println!("Swarm Run Completed : {}", report.run_id);
    println!(
        "Tasks               : {}/{} (confirmed={}, needs_verify={}, rejected={})",
        report.tasks_succeeded,
        report.tasks_total,
        report.confirmed_count,
        report.needs_verify_count,
        report.rejected_count
    );
    println!(
        "Watchdog Telemetry  : restarts={}, handoffs={}, rate_limit_switches={}",
        report.total_restarts, report.total_handoffs, report.total_rate_limit_switches
    );
    if distilled_count > 0 {
        println!("Second Brain        : distilled {distilled_count} card(s)");
    }
    println!("Mermaid             : {}", artifacts.mermaid_path.display());
    println!("JSON                : {}", artifacts.json_path.display());
    println!("Writeup             : {}", artifacts.writeup_path.display());
    Ok(())
}

fn load_config_and_brain_path(
    config_path: &PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<(GlobalConfig, PathBuf)> {
    let cfg = GlobalConfig::load(config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let brain_path = brain_db_override.unwrap_or_else(|| cfg.brain_db_path());
    Ok((cfg, brain_path))
}

#[allow(clippy::too_many_arguments)]
async fn cmd_brain_distill(
    workspace_dir: PathBuf,
    run_id: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
    use_llm: bool,
    group: &str,
    member: usize,
    prompts_dir: PathBuf,
    record_lessons: bool,
) -> anyhow::Result<()> {
    let (cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let ws = Workspace::open(&workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let graph_store = GraphStore::open(&ws.graph_db_path())?;
    let graph = graph_store.load_graph(run_id)?;
    let brain = BrainStore::open(&brain_path)?;
    let ws_label = ws.root().display().to_string();

    let summary = if use_llm {
        let secret_store = build_secret_store(&cfg.gateway.secret_store);
        let client = build_member_client(&cfg, group, member, secret_store.as_ref())?;
        PostMortemDistiller::distill_graph_with_llm(&brain, &graph, &ws_label, &client, &prompts_dir)
            .await?
    } else {
        PostMortemDistiller::distill_graph_deterministic(&brain, &graph, &ws_label)?
    };

    let lesson_ids = if record_lessons && !summary.cards_distilled.is_empty() {
        PostMortemDistiller::record_lesson_nodes(&graph_store, run_id, &summary.cards_distilled)?
    } else {
        Vec::new()
    };

    println!("Brain DB          : {}", brain_path.display());
    println!("Run ID            : {}", summary.run_id);
    println!(
        "Distilled         : {} card(s) (confirmed_chains={}, skipped_no_evidence={}, used_llm={})",
        summary.cards_distilled.len(),
        summary.confirmed_chains_found,
        summary.skipped_without_evidence,
        summary.used_llm
    );
    if !lesson_ids.is_empty() {
        println!("Lesson Nodes      : {}", lesson_ids.join(", "));
    }
    for card in &summary.cards_distilled {
        println!(
            "  - {} [{}] conf={:.2} | {} | payload={}",
            card.id, card.category, card.confidence, card.title, card.payload_template
        );
    }
    Ok(())
}

fn cmd_brain_search(
    query: &str,
    limit: usize,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let hits = brain.search(query, limit, false)?;
    println!("Brain Search ({} hit(s)) in {}:", hits.len(), brain_path.display());
    for hit in hits {
        println!(
            "  - {} [{} | via={} score={:.2} conf={:.2} recalls={}] {}",
            hit.card.id,
            hit.card.category,
            hit.matched_via,
            hit.score,
            hit.card.confidence,
            hit.card.recall_count,
            hit.card.title
        );
        println!("      Fingerprint : {}", hit.card.target_fingerprint);
        println!("      Payload     : {}", hit.card.payload_template);
    }
    Ok(())
}

fn cmd_brain_list(
    limit: usize,
    category: Option<&str>,
    include_retracted: bool,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let cards = if include_retracted {
        brain
            .list_all_cards(true, limit)?
            .into_iter()
            .filter(|c| category.map(|cat| c.category == cat).unwrap_or(true))
            .collect()
    } else {
        brain.list_cards(category, limit)?
    };
    println!("Brain Cards ({}) in {}:", cards.len(), brain_path.display());
    for card in cards {
        let skill_badge = card
            .exported_skill_name
            .as_deref()
            .map(|s| format!(" skill={s}"))
            .unwrap_or_default();
        let retract_badge = if card.retracted { " RETRACTED" } else { "" };
        println!(
            "  - {} [{} | conf={:.2} | recalls={}{}{}] {}",
            card.id,
            card.category,
            card.confidence,
            card.recall_count,
            skill_badge,
            retract_badge,
            card.title
        );
    }
    Ok(())
}

fn cmd_brain_show(
    card_id: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let card = brain.get_card(card_id)?;
    if card.retracted {
        eprintln!(
            "[RETRACTED] reason: {}",
            card.retracted_reason.as_deref().unwrap_or("retracted")
        );
    }
    println!("{}", serde_json::to_string_pretty(&card)?);
    Ok(())
}

fn cmd_brain_export_skill(
    card_id: &str,
    name: Option<String>,
    category: Option<String>,
    out_dir: Option<PathBuf>,
    overwrite: bool,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let output_root = out_dir.unwrap_or_else(|| cfg.user_skills_dir());
    let res = export_card_to_skill(
        &brain,
        card_id,
        &SkillExportOptions {
            skill_name: name,
            category,
            offline_ready: true,
            overwrite,
            output_root,
        },
    )?;
    println!("Exported Skill    : {}", res.skill_name);
    println!("Category          : {}", res.category);
    println!("Skill Directory   : {}", res.skill_dir.display());
    println!("SKILL.md Path     : {}", res.skill_md_path.display());
    println!("Triggers          : {}", res.triggers.join(", "));
    Ok(())
}

fn cmd_brain_retract(
    card_id: &str,
    reason: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    brain.retract_card(card_id, reason)?;
    println!("Retracted brain card {card_id} (reason: {reason})");
    Ok(())
}

fn cmd_brain_restore(
    card_id: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    brain.restore_card(card_id)?;
    println!("Restored brain card {card_id}");
    Ok(())
}

fn resolve_skill_md_path(skill_name: &str, explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    let home_cand = expand_tilde("~/.handler/skills").join(skill_name).join("SKILL.md");
    if home_cand.is_file() {
        return home_cand;
    }
    PathBuf::from("skills").join(skill_name).join("SKILL.md")
}

fn cmd_brain_skill_opt_propose(
    workspace_dir: &PathBuf,
    run_id_opt: Option<&str>,
    skill_name: &str,
    skill_md_opt: Option<PathBuf>,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let ws = Workspace::open(workspace_dir)?;
    let graph_store = GraphStore::open(&ws.graph_db_path())?;
    let run_id = match run_id_opt {
        Some(id) => id.to_string(),
        None => graph_store
            .list_runs()?
            .into_iter()
            .next()
            .map(|r| r.id)
            .ok_or_else(|| anyhow::anyhow!("no runs found in workspace"))?,
    };
    let graph = graph_store.load_graph(&run_id)?;
    let skill_md = resolve_skill_md_path(skill_name, skill_md_opt);
    let proposal = SkillOptEngine::propose_deterministic(&brain, skill_name, &skill_md, &graph)?;
    println!("SkillOpt Proposal Staged: {}", proposal.id);
    println!("  Skill         : {}", proposal.skill_name);
    println!("  Skill Path    : {}", proposal.skill_md_path);
    println!("  Ops           : {}", proposal.ops.len());
    println!("  Token Estimate: {} / 1000", proposal.token_estimate);
    println!("  Rationale     : {}", proposal.rationale);
    println!("\n{}", proposal.staged_diff);
    Ok(())
}

fn cmd_brain_skill_opt_list(
    status: Option<&str>,
    limit: usize,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let list = SkillOptEngine::list_proposals(&brain, status, limit)?;
    println!("SkillOpt Proposals ({}):", list.len());
    for p in list {
        println!(
            "  - [{}] {} skill={} tokens={} ops={} ({})",
            p.status, p.id, p.skill_name, p.token_estimate, p.ops.len(), p.rationale
        );
    }
    Ok(())
}

fn cmd_brain_skill_opt_approve(
    proposal_id: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let prop = SkillOptEngine::approve_proposal(&brain, proposal_id)?;
    println!(
        "Approved SkillOpt proposal {} -> updated {} ({} tokens)",
        prop.id, prop.skill_md_path, prop.token_estimate
    );
    Ok(())
}

fn cmd_brain_skill_opt_reject(
    proposal_id: &str,
    reason: &str,
    config_path: PathBuf,
    brain_db_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (_cfg, brain_path) = load_config_and_brain_path(&config_path, brain_db_override)?;
    let brain = BrainStore::open(&brain_path)?;
    let prop = SkillOptEngine::reject_proposal(&brain, proposal_id, reason)?;
    println!(
        "Rejected SkillOpt proposal {} -> recorded {} op(s) in Rejected-Edit Buffer",
        prop.id,
        prop.ops.len()
    );
    Ok(())
}

async fn cmd_team_host(
    workspace_dir: PathBuf,
    listen: String,
    name: String,
    config_path: PathBuf,
) -> anyhow::Result<()> {
    let cfg = GlobalConfig::load(&config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let ws = Workspace::open(&workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let slug = ws
        .root()
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("handler-workspace")
        .to_string();

    let secret_store = build_secret_store(&cfg.gateway.secret_store);
    let state = Arc::new(GatewayState::from_config(cfg, Some(secret_store))?);
    let info = state
        .collab
        .open_room(slug.clone(), ws.root().to_path_buf(), &name, &listen)?;

    println!("Handler v0.3 Team Room Hosted");
    println!("  Project        : {slug}");
    println!("  Host Operator  : {name}");
    println!("  Invite Code    : {}", info.invite_code);
    println!("  Listen Address : {listen}");
    println!(
        "  Join Command   : handler team join --host {listen} --code {} --workspace <LOCAL_WS>",
        info.invite_code
    );

    serve_gateway(state, Some(&listen)).await?;
    Ok(())
}

async fn cmd_team_join(
    host: String,
    code: String,
    workspace_dir: PathBuf,
    name: String,
) -> anyhow::Result<()> {
    let ws = Workspace::open(&workspace_dir)
        .with_context(|| format!("failed to open workspace {}", workspace_dir.display()))?;
    let peer = CollabPeerClient::connect(&host, &code, &name, ws.root().to_path_buf()).await?;
    let mut rx = peer.subscribe();
    let members = peer.current_members();
    let claims = peer.current_claims();
    println!(
        "Joined Team Room on {host} as {name} (members={}, active_claims={})",
        members.len(),
        claims.len()
    );
    println!("Streaming live events (Ctrl+C to disconnect)...");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("Disconnected from team room.");
                break;
            }
            ev = rx.recv() => {
                match ev {
                    Ok(env) => {
                        println!("[seq={} actor={}] {:?}", env.seq, env.actor, env.event);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!("Skipped {n} lagged team events");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        println!("Team room host stream closed.");
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn cmd_team_status(host: String) -> anyhow::Result<()> {
    let base = if host.starts_with("http://") || host.starts_with("https://") {
        host.trim_end_matches('/').to_string()
    } else {
        format!("http://{}", host.trim_end_matches('/'))
    };
    let status: TeamRoomStatus = reqwest::Client::new()
        .get(format!("{base}/v1/team/status"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

/// Bridges stdin/stdout JSON-RPC 2.0 lines to Handler's local Streamable HTTP MCP Router (`POST /mcp`).
async fn cmd_mcp_proxy(url: &str, agent: &str) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .build()?;
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut line = String::new();

    loop {
        line.clear();
        let n = stdin.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req_json: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": serde_json::Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                stdout.write_all(err_resp.to_string().as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };
        let has_id = req_json.get("id").is_some();
        let resp_val = match client
            .post(url)
            .header("X-Handler-Agent", agent)
            .json(&req_json)
            .send()
            .await
        {
            Ok(resp) => match resp.json::<serde_json::Value>().await {
                Ok(v) => v,
                Err(err) => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_json.get("id").cloned().unwrap_or(serde_json::Value::Null),
                    "error": { "code": -32603, "message": format!("Invalid MCP Router response: {err}") }
                }),
            },
            Err(err) => serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_json.get("id").cloned().unwrap_or(serde_json::Value::Null),
                "error": { "code": -32000, "message": format!("Failed to reach Handler MCP Router at {url}: {err}") }
            }),
        };
        if has_id {
            stdout.write_all(resp_val.to_string().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}
