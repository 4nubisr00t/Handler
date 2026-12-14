use std::collections::BTreeMap;
use std::path::Path;

use handler_core::{
    build_allowlisted_env, PermissionCeiling, ProcessTerminationRecord, ToolActionCategory,
};
use handler_runner::{
    configure_isolated_process_group, terminate_process_tree_confirmed, DEFAULT_STOP_GRACE_SECS,
};
use tokio::process::{Child, Command};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Legacy constant kept for backwards compatibility; v0.6.5 enforces a strict allowlist via
/// `handler_core::SUBPROCESS_ENV_ALLOWLIST` + `cmd.env_clear()` (`design-v0-6-5.md` §5.2, H-07).
pub const STRIPPED_ENV_PREFIXES: &[&str] = &[
    "ANTHROPIC_",
    "CLAUDE_",
    "OPENAI_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "GH_",
    "GITHUB_",
    "DEEPSEEK_",
    "XAI_",
];

/// Parameters injected into every external worker CLI subprocess routed through the Handler gateway.
#[derive(Debug, Clone)]
pub struct IsolatedWorkerEnvSpec {
    pub gateway_base_url: String,
    pub gateway_token: String,
    pub run_id: String,
    pub task_id: String,
    pub dispatch_id: String,
    pub cli_command: String,
    pub mcp_profile: Option<String>,
    pub permission_ceiling: PermissionCeiling,
}

impl IsolatedWorkerEnvSpec {
    pub fn with_defaults(
        gateway_base_url: impl Into<String>,
        gateway_token: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        dispatch_id: impl Into<String>,
        cli_command: impl Into<String>,
    ) -> Self {
        Self {
            gateway_base_url: gateway_base_url.into(),
            gateway_token: gateway_token.into(),
            run_id: run_id.into(),
            task_id: task_id.into(),
            dispatch_id: dispatch_id.into(),
            cli_command: cli_command.into(),
            mcp_profile: None,
            permission_ceiling: PermissionCeiling::RequestReview,
        }
    }
}

/// Computes the strictly allowlisted environment map (`H-07`) with zero host secret leakage.
/// Only OS baseline vars (`PATH`, `HOME`/`USERPROFILE`, `TEMP`, `LANG`, etc.) + explicit Handler gateway
/// routing vars are present; arbitrary host secrets are never inherited.
pub fn build_isolated_env_map(
    inherited: &BTreeMap<String, String>,
    spec: &IsolatedWorkerEnvSpec,
) -> BTreeMap<String, String> {
    let gw_root = spec.gateway_base_url.trim_end_matches('/');
    let mut injected = BTreeMap::new();
    injected.insert("ANTHROPIC_BASE_URL".to_string(), gw_root.to_string());
    injected.insert("ANTHROPIC_API_KEY".to_string(), spec.gateway_token.clone());
    injected.insert("OPENAI_BASE_URL".to_string(), format!("{gw_root}/v1"));
    injected.insert("OPENAI_API_KEY".to_string(), spec.gateway_token.clone());
    injected.insert("HANDLER_GATEWAY_URL".to_string(), gw_root.to_string());
    injected.insert("HANDLER_RUN_TOKEN".to_string(), spec.gateway_token.clone());
    injected.insert("HANDLER_RUN_ID".to_string(), spec.run_id.clone());
    injected.insert("HANDLER_TASK_ID".to_string(), spec.task_id.clone());
    injected.insert("HANDLER_DISPATCH_ID".to_string(), spec.dispatch_id.clone());
    injected.insert("HANDLER_CLI_COMMAND".to_string(), spec.cli_command.clone());
    injected.insert(
        "HANDLER_PERMISSION_CEILING".to_string(),
        spec.permission_ceiling.as_str().to_string(),
    );
    if let Some(ref profile) = spec.mcp_profile {
        if !profile.trim().is_empty() {
            injected.insert(
                "HANDLER_MCP_PROFILE".to_string(),
                profile.trim().to_string(),
            );
            injected.insert(
                "HANDLER_MCP_ENDPOINT".to_string(),
                format!("{gw_root}/mcp?profile={}", profile.trim()),
            );
        }
    }
    build_allowlisted_env(inherited, &injected)
}

/// Validates `PermissionCeiling` before constructing an external worker CLI command (`H-07`).
pub fn check_worker_launch_ceiling(
    ceiling: PermissionCeiling,
    work_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let decision = ceiling.evaluate_action(
        ToolActionCategory::ExternalCli,
        Some(work_dir),
        workspace_root,
    );
    if !decision.allowed {
        return Err(decision.reason);
    }
    Ok(())
}

/// Builds an isolated hidden `tokio::process::Command` with `env_clear()` + allowlisted environment
/// and isolated process-group configuration for reliable process-tree teardown (`H-07` & `H-06`).
pub fn build_isolated_worker_command(
    program: &str,
    args: &[&str],
    work_dir: &Path,
    spec: &IsolatedWorkerEnvSpec,
) -> Command {
    let inherited: BTreeMap<String, String> = std::env::vars().collect();
    let env_map = build_isolated_env_map(&inherited, spec);

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(work_dir)
        .env_clear()
        .envs(env_map)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    configure_isolated_process_group(&mut cmd);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd
}

/// Terminates a spawned worker process and its descendant process tree with real exit confirmation (`H-06`).
pub async fn kill_process_tree(child: &mut Child) -> ProcessTerminationRecord {
    terminate_process_tree_confirmed(child, DEFAULT_STOP_GRACE_SECS, "worker_cancel").await
}
