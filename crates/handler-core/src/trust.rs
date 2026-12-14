use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::JevGuardMode;

// ============================================================================
// Pure-Rust FIPS-180-4 SHA-256 (zero external crate dependency)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Computes the standard SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes lowercase hexadecimal SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Computes lowercase hexadecimal SHA-256 and byte length of a readable local file.
/// Fails cleanly if the path is missing, is a directory, or cannot be opened/read.
pub fn sha256_file_hex(path: &Path) -> std::io::Result<(String, u64)> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("evidence path is not a regular file: {}", path.display()),
        ));
    }
    let mut file = fs::File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    file.read_to_end(&mut buf)?;
    let size = buf.len() as u64;
    Ok((sha256_hex(&buf), size))
}

// ============================================================================
// H-07: PermissionCeiling, Pre-Execution Authorization & Env Allowlist
// ============================================================================

/// Strictly ordered user authorization ceiling propagated end-to-end across main agent,
/// built-in subagents, MCP tool dispatch, and external CLI launchers (`design-v0-6-5.md` §5.2).
///
/// Order: `ReadOnly` < `RequestReview` < `JevAuto` < `Turbo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionCeiling {
    /// Strictly read-only (Observer default; can never be escalated).
    ReadOnly = 0,
    /// Human approval required for write/command/network-active/external-CLI actions.
    #[default]
    RequestReview = 1,
    /// JEV auto-judge gate with safe degrade to human approval on high-risk or timeout.
    JevAuto = 2,
    /// Full autonomous execution within workspace/scope (Track-A post-execution JEV remains ON).
    Turbo = 3,
}

impl PermissionCeiling {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::RequestReview => "request_review",
            Self::JevAuto => "jev_auto",
            Self::Turbo => "turbo",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "observer" | "ro" => Some(Self::ReadOnly),
            "request_review" | "request" | "review" | "ask" => Some(Self::RequestReview),
            "jev_auto" | "jev_auto_judge" | "jev" | "auto" => Some(Self::JevAuto),
            "turbo" | "full" => Some(Self::Turbo),
            _ => None,
        }
    }

    pub fn from_jev_guard_mode(mode: JevGuardMode) -> Self {
        match mode {
            JevGuardMode::RequestReview => Self::RequestReview,
            JevGuardMode::JevAutoJudge => Self::JevAuto,
            JevGuardMode::Turbo => Self::Turbo,
        }
    }

    /// Monotonically narrows a permission ceiling; a child/subagent can NEVER escalate above parent.
    pub fn restrict(self, cap: Self) -> Self {
        self.min(cap)
    }

    pub fn allows_writes(self) -> bool {
        self > Self::ReadOnly
    }
}

/// Operation category checked before every tool execution (`H-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolActionCategory {
    ReadOnly,
    WriteWorkspace,
    ExecuteCommand,
    NetworkProbe,
    Destructive,
    ExternalCli,
}

/// Result of pre-execution ceiling + scope evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionCheckDecision {
    pub allowed: bool,
    pub requires_approval: bool,
    pub denied_code: Option<String>,
    pub reason: String,
    pub effective_ceiling: PermissionCeiling,
}

/// Reason returned when approval UI cannot be shown or user denies (`H-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved,
    Pending,
    Denied(String),
}

impl PermissionCeiling {
    /// Evaluates an operation category and optional target path against this ceiling.
    pub fn evaluate_action(
        self,
        category: ToolActionCategory,
        target_path: Option<&Path>,
        workspace_root: Option<&Path>,
    ) -> PermissionCheckDecision {
        // Scope boundary verification for any mutating/write operation targeting a path.
        if !matches!(category, ToolActionCategory::ReadOnly) {
            if let (Some(target), Some(root)) = (target_path, workspace_root) {
                if !is_path_within_workspace(target, root) {
                    return PermissionCheckDecision {
                        allowed: false,
                        requires_approval: false,
                        denied_code: Some("PATH_OUT_OF_SCOPE".to_string()),
                        reason: format!(
                            "PermissionCeiling({}) denied out-of-workspace path `{}` (workspace root `{}`)",
                            self.as_str(),
                            target.display(),
                            root.display()
                        ),
                        effective_ceiling: self,
                    };
                }
            }
        }

        match (self, category) {
            (_, ToolActionCategory::ReadOnly) => PermissionCheckDecision {
                allowed: true,
                requires_approval: false,
                denied_code: None,
                reason: "read_only action permitted".to_string(),
                effective_ceiling: self,
            },
            (Self::ReadOnly, _) => PermissionCheckDecision {
                allowed: false,
                requires_approval: false,
                denied_code: Some("PERMISSION_CEILING_READ_ONLY".to_string()),
                reason: format!(
                    "PermissionCeiling(read_only) strictly forbids {:?} operations",
                    category
                ),
                effective_ceiling: self,
            },
            (Self::RequestReview, ToolActionCategory::ExternalCli) => PermissionCheckDecision {
                allowed: false,
                requires_approval: true,
                denied_code: Some("EXTERNAL_CLI_CANNOT_ENFORCE_REVIEW".to_string()),
                reason: "PermissionCeiling(request_review) requires per-action approval; external CLI cannot natively enforce interactive review without bypassing permissions".to_string(),
                effective_ceiling: self,
            },
            (Self::RequestReview, _) => PermissionCheckDecision {
                allowed: true,
                requires_approval: true,
                denied_code: None,
                reason: format!(
                    "PermissionCeiling(request_review) requires explicit human approval for {:?}",
                    category
                ),
                effective_ceiling: self,
            },
            (Self::JevAuto, ToolActionCategory::Destructive) => PermissionCheckDecision {
                allowed: true,
                requires_approval: true,
                denied_code: None,
                reason: "PermissionCeiling(jev_auto) escalates destructive action to JEV/human approval".to_string(),
                effective_ceiling: self,
            },
            (Self::JevAuto, _) => PermissionCheckDecision {
                allowed: true,
                requires_approval: true,
                denied_code: None,
                reason: format!(
                    "PermissionCeiling(jev_auto) routes {:?} through Track-B JEV/approval gate",
                    category
                ),
                effective_ceiling: self,
            },
            (Self::Turbo, _) => PermissionCheckDecision {
                allowed: true,
                requires_approval: false,
                denied_code: None,
                reason: format!(
                    "PermissionCeiling(turbo) permits {:?} within workspace scope (Track-A JEV remains active)",
                    category
                ),
                effective_ceiling: self,
            },
        }
    }
}

/// Classifies an MCP/Handler tool name into a `ToolActionCategory` for H-07 enforcement & MCP-Zero filtering.
pub fn classify_tool_action_category(tool_name: &str) -> ToolActionCategory {
    let low = tool_name.trim().to_ascii_lowercase();
    let short = low.rsplit("__").next().unwrap_or(&low);
    let short = short.rsplit(':').next().unwrap_or(short);

    if matches!(
        short,
        "read"
            | "read_file"
            | "glob"
            | "grep"
            | "list_dir"
            | "list_agents"
            | "wait_agent"
            | "poll_agent_lanes"
            | "kb_search"
            | "kb_read"
            | "kb_list"
            | "memory_search"
            | "memory_read"
            | "memory_list"
            | "cve_lookup"
            | "cve_search"
            | "cve_enrich"
            | "cve_kev_check"
            | "cve_epss_lookup"
            | "cve_osv_query"
            | "cve_package_audit"
            | "cve_stats"
            | "cve_list_recent"
            | "kali_env_capabilities"
            | "kali_list_tools"
            | "kali_binary_triage"
            | "kali_disasm_symbols"
            | "kali_artifact_extract"
            | "kali_jwt_cookie_audit"
            | "mcp_discover_tools"
            | "update_core_state"
            | "record_wp_step"
            | "report_capability"
            | "report_finding"
            | "skill"
            | "askuserquestion"
    ) || short.starts_with("aig_")
        || short.starts_with("semgrep_")
        || short.starts_with("trivy_")
        || short.starts_with("cloud_audit_")
        || short.starts_with("jadx_")
        || short.starts_with("cyberchef_")
        || short.contains("_read")
        || short.contains("_list")
        || short.contains("_get")
        || short.contains("_search")
        || short.contains("_inspect")
        || short.contains("_triage")
        || short.contains("_audit")
    {
        return ToolActionCategory::ReadOnly;
    }

    if matches!(
        short,
        "write" | "write_file" | "edit" | "edit_file" | "kb_create" | "kb_update" | "memory_write"
    ) || short.contains("write")
        || short.contains("edit")
        || short.contains("patch")
    {
        return ToolActionCategory::WriteWorkspace;
    }

    if matches!(short, "kb_delete" | "memory_delete" | "container_stop")
        || short.contains("delete")
        || short.contains("remove")
        || short.contains("destroy")
        || short.contains("drop")
    {
        return ToolActionCategory::Destructive;
    }

    if matches!(
        short,
        "kali_web_fingerprint"
            | "kali_dir_fuzz"
            | "kali_sqli_three_gate"
            | "kali_http_raw_replay"
            | "kali_port_service_scan"
            | "kali_net_diag"
            | "kali_http_request"
            | "kali_nmap_scan"
            | "kali_web_dir_scan"
    ) || short.starts_with("osint_")
    {
        return ToolActionCategory::NetworkProbe;
    }

    ToolActionCategory::ExecuteCommand
}

/// Normalizes a path lexically (without requiring it to exist on disk) and verifies it stays within `workspace_root`.
pub fn is_path_within_workspace(target: &Path, workspace_root: &Path) -> bool {
    let norm_root = lexical_normalize(workspace_root);
    let candidate = if target.is_absolute() {
        lexical_normalize(target)
    } else {
        lexical_normalize(&norm_root.join(target))
    };
    candidate.starts_with(&norm_root)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Strict environment variable allowlist for external CLI & worker subprocesses (`H-07`).
/// Host secrets (AWS_*, GH_TOKEN, ANTHROPIC_API_KEY, OPENAI_API_KEY, DEEPSEEK_*, etc.) are NEVER inherited.
pub const SUBPROCESS_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "HANDLER_GATEWAY_URL",
    "HANDLER_RUN_TOKEN",
    "HANDLER_MCP_PROFILE",
    "HANDLER_MCP_ENDPOINT",
    "HANDLER_PERMISSION_CEILING",
    "HANDLER_HOST_KIND",
    "HANDLER_WORKSPACE_EXEC_PATH",
    "HANDLER_RUN_ID",
    "HANDLER_TASK_ID",
    "HANDLER_DISPATCH_ID",
    "HANDLER_CLI_COMMAND",
    "HANDLER_SOFT_DEADLINE_SECS",
    "HANDLER_GRACE_DEADLINE_SECS",
    "HANDLER_STAGED_WORKSPACE",
];

/// Filters `inherited` through `SUBPROCESS_ENV_ALLOWLIST` (case-insensitive) and merges `explicit_injections`.
pub fn build_allowlisted_env(
    inherited: &BTreeMap<String, String>,
    explicit_injections: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in inherited {
        let upper = k.to_ascii_uppercase();
        if SUBPROCESS_ENV_ALLOWLIST.iter().any(|allowed| *allowed == upper) {
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in explicit_injections {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Redacts secret-like tokens/keys before writing authorization logs (`H-07`).
pub fn redact_sensitive_for_log(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split_whitespace() {
        let low = token.to_ascii_lowercase();
        let looks_secret = token.starts_with("sk-")
            || token.starts_with("ghp_")
            || token.starts_with("gho_")
            || token.starts_with("AKIA")
            || low.starts_with("bearer")
            || low.contains("api_key=")
            || low.contains("token=")
            || low.contains("secret=")
            || low.contains("password=");
        if !out.is_empty() {
            out.push(' ');
        }
        if looks_secret {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(token);
        }
    }
    out
}

// ============================================================================
// H-06: Four-State Process Lifecycle with Real Exit Confirmation
// ============================================================================

/// Four-state process lifecycle (`design-v0-6-5.md` §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessLifecycleState {
    Running,
    Stopping,
    Stopped,
    Unknown,
}

impl ProcessLifecycleState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "running" => Some(Self::Running),
            "stopping" => Some(Self::Stopping),
            "stopped" => Some(Self::Stopped),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Confirmation record produced by process-tree termination (`H-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTerminationRecord {
    pub state: ProcessLifecycleState,
    /// `None` when exit receipt was not observed; NEVER fabricated as `0`.
    pub exit_code: Option<i32>,
    /// Populated ONLY when `state == Stopped` (confirmed real exit).
    pub ended_at: Option<String>,
    /// Timestamp of the last confirmed observation (`Unknown` preserves this for diagnostics).
    pub last_confirmed_at: String,
    pub termination_reason: Option<String>,
}

impl ProcessTerminationRecord {
    pub fn confirmed_stopped(exit_code: Option<i32>, reason: impl Into<String>) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            state: ProcessLifecycleState::Stopped,
            exit_code,
            ended_at: Some(now.clone()),
            last_confirmed_at: now,
            termination_reason: Some(reason.into()),
        }
    }

    pub fn unknown_timeout(reason: impl Into<String>) -> Self {
        Self {
            state: ProcessLifecycleState::Unknown,
            exit_code: None,
            ended_at: None,
            last_confirmed_at: Utc::now().to_rfc3339(),
            termination_reason: Some(reason.into()),
        }
    }
}

// ============================================================================
// H-04: Terminal Outcome Fidelity (`ExecutionStatus` + `LaneOutcome`)
// ============================================================================

/// Honest terminal execution status (`design-v0-6-5.md` §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Unknown,
}

impl ExecutionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "succeeded" | "completed" | "done" | "ok" => Some(Self::Succeeded),
            "failed" | "error" => Some(Self::Failed),
            "timed_out" | "timeout" => Some(Self::TimedOut),
            "cancelled" | "canceled" | "stopped" => Some(Self::Cancelled),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Maps to UI step badge status (`done` ONLY for `Succeeded`, never for failures/timeouts).
    pub fn step_status_str(&self) -> &'static str {
        match self {
            Self::Succeeded => "done",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }
}

/// Unified terminal outcome shared across DB, step cards, RightDrawer, CLI, and cluster summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneOutcome {
    pub status: ExecutionStatus,
    /// `None` if unavailable/timed-out; UI renders "未知" — NEVER coerced to `Some(0)`.
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
    /// Full partial output preserved on timeout/failure for human & commander inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_output: Option<String>,
    #[serde(default)]
    pub artifact_paths: Vec<String>,
}

impl LaneOutcome {
    pub fn succeeded(exit_code: Option<i32>, artifact_paths: Vec<String>) -> Self {
        Self {
            status: ExecutionStatus::Succeeded,
            exit_code,
            termination_reason: None,
            partial_output: None,
            artifact_paths,
        }
    }

    pub fn failed(
        exit_code: Option<i32>,
        reason: impl Into<String>,
        partial_output: Option<String>,
        artifact_paths: Vec<String>,
    ) -> Self {
        Self {
            status: ExecutionStatus::Failed,
            exit_code,
            termination_reason: Some(reason.into()),
            partial_output,
            artifact_paths,
        }
    }

    pub fn timed_out(
        reason: impl Into<String>,
        partial_output: Option<String>,
        artifact_paths: Vec<String>,
    ) -> Self {
        Self {
            status: ExecutionStatus::TimedOut,
            exit_code: None, // H-04: timed-out process has no fabricated exit_code
            termination_reason: Some(reason.into()),
            partial_output,
            artifact_paths,
        }
    }

    pub fn cancelled(
        exit_code: Option<i32>,
        reason: impl Into<String>,
        partial_output: Option<String>,
        artifact_paths: Vec<String>,
    ) -> Self {
        Self {
            status: ExecutionStatus::Cancelled,
            exit_code,
            termination_reason: Some(reason.into()),
            partial_output,
            artifact_paths,
        }
    }

    pub fn unknown(
        reason: impl Into<String>,
        partial_output: Option<String>,
        artifact_paths: Vec<String>,
    ) -> Self {
        Self {
            status: ExecutionStatus::Unknown,
            exit_code: None,
            termination_reason: Some(reason.into()),
            partial_output,
            artifact_paths,
        }
    }
}

/// Truthful cluster breakdown counts (`design-v0-6-5.md` §5.4 — never hardcodes succeeded count).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneOutcomeCounts {
    pub succeeded: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cancelled: usize,
    pub unknown: usize,
}

impl LaneOutcomeCounts {
    pub fn from_statuses<'a>(statuses: impl IntoIterator<Item = &'a ExecutionStatus>) -> Self {
        let mut counts = Self::default();
        for st in statuses {
            match st {
                ExecutionStatus::Succeeded => counts.succeeded += 1,
                ExecutionStatus::Failed => counts.failed += 1,
                ExecutionStatus::TimedOut => counts.timed_out += 1,
                ExecutionStatus::Cancelled => counts.cancelled += 1,
                ExecutionStatus::Unknown => counts.unknown += 1,
            }
        }
        counts
    }

    pub fn total(&self) -> usize {
        self.succeeded + self.failed + self.timed_out + self.cancelled + self.unknown
    }

    pub fn format_zh_summary(&self) -> String {
        format!(
            "成功 {} / 失败 {} / 超时 {} / 取消 {} / 未知 {}",
            self.succeeded, self.failed, self.timed_out, self.cancelled, self.unknown
        )
    }
}

// ============================================================================
// H-05: Independent JEV Verification State & Evidence Hash Binding
// ============================================================================

/// Four explicit verification states separating agent reports, readable local evidence,
/// hash-bound JEV verdicts, and hash-drift re-verification (`design-v0-6-5.md` §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationState {
    /// Only reported by an agent (unverified model-generated summary).
    #[default]
    Reported,
    /// Evidence file exists, is non-empty and readable, with SHA-256 recorded, but not yet JEV-verified.
    ArtifactReadable,
    /// Independently judged by `judge` route group (`fork_turns = none`) or deterministic HardGate,
    /// with valid `jev_verdict_id` AND live file SHA-256 matching `verdict.evidence_sha256`.
    JevVerified,
    /// Previously verified or reported, but evidence file changed (SHA-256 mismatch) — requires fresh JEV verdict.
    NeedsReverify,
}

impl VerificationState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reported => "reported",
            Self::ArtifactReadable => "artifact_readable",
            Self::JevVerified => "jev_verified",
            Self::NeedsReverify => "needs_reverify",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reported" => Some(Self::Reported),
            "artifact_readable" => Some(Self::ArtifactReadable),
            "jev_verified" | "verified" => Some(Self::JevVerified),
            "needs_reverify" | "stale" => Some(Self::NeedsReverify),
            _ => None,
        }
    }

    pub fn is_jev_verified(self) -> bool {
        matches!(self, Self::JevVerified)
    }
}

/// Cryptographic binding between an independent JEV verdict and the exact evidence bytes it judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JevVerdictBinding {
    pub jev_verdict_id: String,
    pub evidence_path: String,
    pub evidence_sha256: String,
    pub verified_at: String,
    pub judge_source: String,
    pub summary: String,
}

/// Evaluates the true `VerificationState` for an evidence path and optional independent JEV verdict.
/// Guarantees that empty paths, missing/unreadable/empty files, unjudged files, and post-verdict
/// tampered files can NEVER report `VerificationState::JevVerified`.
pub fn evaluate_verification_state(
    evidence_path: &str,
    verdict_binding: Option<&JevVerdictBinding>,
) -> (VerificationState, Option<String>) {
    let trimmed = evidence_path.trim();
    if trimmed.is_empty() {
        return (VerificationState::Reported, None);
    }
    let path = Path::new(trimmed);
    let Ok((live_sha256, size)) = sha256_file_hex(path) else {
        return (
            if verdict_binding.is_some() {
                VerificationState::NeedsReverify
            } else {
                VerificationState::Reported
            },
            None,
        );
    };
    if size == 0 {
        return (
            if verdict_binding.is_some() {
                VerificationState::NeedsReverify
            } else {
                VerificationState::Reported
            },
            None,
        );
    }
    if let Some(binding) = verdict_binding {
        if !binding.jev_verdict_id.trim().is_empty() && !binding.evidence_sha256.trim().is_empty() {
            if binding.evidence_sha256.eq_ignore_ascii_case(&live_sha256) {
                return (VerificationState::JevVerified, Some(live_sha256));
            }
            return (VerificationState::NeedsReverify, Some(live_sha256));
        }
    }
    (VerificationState::ArtifactReadable, Some(live_sha256))
}

// ============================================================================
// Codex-Grade Context Inheritance (`fork_turns = all | none`)
// ============================================================================

/// Explicit context inheritance strategy for subagent spawning (`design-v0-6-5.md` §5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForkTurnsPolicy {
    /// Inherit full conversation turns up to spawn point (ideal for same-surface deep dives).
    #[default]
    All,
    /// Clean blank context with only target + evidence file paths (prevents confirmation bias).
    None,
}

impl ForkTurnsPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "inherit" | "full" => Some(Self::All),
            "none" | "clean" | "isolated" | "blank" => Some(Self::None),
            _ => None,
        }
    }
}

/// Hard anti-bias rule: Observer, cross-reviewers, and JEV independent judges MUST run with
/// `ForkTurnsPolicy::None` regardless of caller request (`design-v0-6-5.md` §5.1.2).
pub fn enforce_anti_bias_fork_policy(role: &str, requested: ForkTurnsPolicy) -> ForkTurnsPolicy {
    let low = role.trim().to_ascii_lowercase();
    let must_isolate = low.contains("observer")
        || low.contains("judge")
        || low.contains("jev")
        || low.contains("reviewer")
        || low.contains("cross_review")
        || low.contains("cross-review")
        || low.contains("verifier");
    if must_isolate {
        ForkTurnsPolicy::None
    } else {
        requested
    }
}

// ============================================================================
// H-03: Tri-State Token Usage Telemetry (`Unavailable | MeasuredZero | Value`)
// ============================================================================

/// Distinguishes upstream-omitted usage metrics from measured `0` and positive counts (`H-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum TelemetryMetric {
    #[default]
    Unavailable,
    MeasuredZero,
    Value(u64),
}

impl TelemetryMetric {
    pub fn from_optional_u64(opt: Option<u64>) -> Self {
        match opt {
            None => Self::Unavailable,
            Some(0) => Self::MeasuredZero,
            Some(n) => Self::Value(n),
        }
    }

    pub fn as_option(&self) -> Option<u64> {
        match self {
            Self::Unavailable => None,
            Self::MeasuredZero => Some(0),
            Self::Value(n) => Some(*n),
        }
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable)
    }

    pub fn is_measured_zero(&self) -> bool {
        matches!(self, Self::MeasuredZero)
    }
}

// ============================================================================
// Module 1: Full-Chain Host Execution Consistency (`HostExecContext`)
// ============================================================================

/// Execution host variant shared by main agent, built-in subagents, `/mcp`, and Cluster external CLIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionHostKind {
    Wsl { distro: String },
    Docker { container_id: String },
    Ssh { alias: String },
    Local,
}

impl ExecutionHostKind {
    pub fn label(&self) -> String {
        match self {
            Self::Wsl { distro } => format!("wsl:{distro}"),
            Self::Docker { container_id } => format!("docker:{container_id}"),
            Self::Ssh { alias } => format!("ssh:{alias}"),
            Self::Local => "local".to_string(),
        }
    }
}

/// Unified command wrapper used to execute commands on the configured host (e.g. `wsl.exe -d kali-linux -- bash -s`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCommandWrapper {
    pub program: String,
    pub args: Vec<String>,
    /// When true, scripts are streamed via UTF-8 pure-LF stdin (`bash -s`) to avoid Windows argv mangling.
    pub uses_stdin_script: bool,
    pub display: String,
}

impl HostCommandWrapper {
    pub fn wsl_bash_stdin(distro: &str) -> Self {
        let d = if distro.trim().is_empty() {
            "kali-linux"
        } else {
            distro.trim()
        };
        if cfg!(windows) {
            Self {
                program: "wsl.exe".to_string(),
                args: vec![
                    "-d".to_string(),
                    d.to_string(),
                    "--".to_string(),
                    "bash".to_string(),
                    "-s".to_string(),
                ],
                uses_stdin_script: true,
                display: format!("wsl.exe -d {d} -- bash -s"),
            }
        } else {
            Self {
                program: "bash".to_string(),
                args: vec!["-s".to_string()],
                uses_stdin_script: true,
                display: "bash -s".to_string(),
            }
        }
    }

    pub fn docker_exec_stdin(container_id: &str) -> Self {
        Self {
            program: "docker".to_string(),
            args: vec![
                "exec".to_string(),
                "-i".to_string(),
                container_id.to_string(),
                "sh".to_string(),
                "-s".to_string(),
            ],
            uses_stdin_script: true,
            display: format!("docker exec -i {container_id} sh -s"),
        }
    }

    pub fn ssh_stdin(alias: &str) -> Self {
        Self {
            program: "ssh".to_string(),
            args: vec![alias.to_string(), "bash -s".to_string()],
            uses_stdin_script: true,
            display: format!("ssh {alias} bash -s"),
        }
    }

    pub fn local_shell() -> Self {
        if cfg!(windows) {
            Self {
                program: "powershell.exe".to_string(),
                args: vec!["-NoProfile".to_string(), "-Command".to_string(), "-".to_string()],
                uses_stdin_script: true,
                display: "powershell.exe -NoProfile -Command -".to_string(),
            }
        } else {
            Self {
                program: "bash".to_string(),
                args: vec!["-s".to_string()],
                uses_stdin_script: true,
                display: "bash -s".to_string(),
            }
        }
    }
}

/// Shared execution host context bound across Main Agent, Subagents, `/mcp`, and Cluster External CLIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostExecContext {
    pub host_kind: ExecutionHostKind,
    pub workspace_host_path: String,
    pub workspace_exec_path: String,
    pub command_wrapper: HostCommandWrapper,
    pub permission_ceiling: PermissionCeiling,
}

impl HostExecContext {
    pub fn for_wsl(
        distro: impl Into<String>,
        workspace_host_path: impl Into<String>,
        workspace_exec_path: impl Into<String>,
        permission_ceiling: PermissionCeiling,
    ) -> Self {
        let d = distro.into();
        let d_clean = if d.trim().is_empty() {
            "kali-linux".to_string()
        } else {
            d
        };
        let wrapper = HostCommandWrapper::wsl_bash_stdin(&d_clean);
        Self {
            host_kind: ExecutionHostKind::Wsl { distro: d_clean },
            workspace_host_path: workspace_host_path.into(),
            workspace_exec_path: workspace_exec_path.into(),
            command_wrapper: wrapper,
            permission_ceiling,
        }
    }

    pub fn for_local(
        workspace_path: impl Into<String>,
        permission_ceiling: PermissionCeiling,
    ) -> Self {
        let p = workspace_path.into();
        Self {
            host_kind: ExecutionHostKind::Local,
            workspace_host_path: p.clone(),
            workspace_exec_path: p,
            command_wrapper: HostCommandWrapper::local_shell(),
            permission_ceiling,
        }
    }

    /// Maps a Windows host path (or UNC `\\wsl.localhost\<distro>\...`) to a POSIX path inside WSL/Linux.
    pub fn map_host_path_to_linux(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.starts_with('/') {
            return trimmed.to_string();
        }
        let normalized = trimmed.replace('\\', "/");
        if let Some(rest) = normalized
            .strip_prefix("//wsl.localhost/")
            .or_else(|| normalized.strip_prefix("//wsl$/"))
        {
            if let Some(idx) = rest.find('/') {
                return rest[idx..].to_string();
            }
        }
        let bytes = normalized.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            let drive = (bytes[0] as char).to_ascii_lowercase();
            return format!("/mnt/{drive}{}", &normalized[2..]);
        }
        normalized
    }

    /// Renders the Cluster External CLI Delegation System Contract (`design-v0-6-5.md` §6.2).
    pub fn render_cluster_external_cli_contract(&self, mcp_profile_url: &str) -> String {
        format!(
            "你是 Handler 集群委派的专项安全执行单元。\n\
[执行主机与工作区]\n\
- 主机环境：{}（工作区：{}）\n\
- 命令执行约束：所有渗透、编译、调试与扫描命令必须通过主机配置方式（{}）或 Handler MCP 端点（{}）执行，严禁擅自在非目标主机路径落地文件。\n\
- 权限上限：{}（严格遵守只读/审批边界，不得越权写入）。\n\n\
[工具优先策略]\n\
- 优先使用 MCP 端点已暴露的结构化安全工具（如 kali_web_fingerprint、kali_sqli_three_gate、kali_binary_triage、cve_enrich、kb_search 等）；需要额外工具时调用 mcp_discover_tools，不要只用单一 shell 命令反复试错。\n\n\
[证据与三态回报规范]\n\
- 每条结论必须同时附带「目标位置」与「证据文件绝对路径/原始输出摘录」。\n\
- 明确区分：已复现命中 / 探测成功但未发现 / 工具报错或超时（含 isError），未完成项必须列出未覆盖范围。\n\
- 禁止编造退出码、命令输出或未实际验证的漏洞结论。",
            self.host_kind.label(),
            self.workspace_exec_path,
            self.command_wrapper.display,
            mcp_profile_url,
            self.permission_ceiling.as_str()
        )
    }
}

// ============================================================================
// H-02: Four-Dimensional External Agent Capability Matrix
// ============================================================================

/// Four-state probe status for each capability dimension (`design-v0-6-5.md` §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityProbeState {
    Verified,
    AuthRequired,
    Unsupported,
    #[default]
    Unknown,
}

impl CapabilityProbeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::AuthRequired => "auth_required",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// Four-dimensional external CLI capability matrix bound to `cli_version` and `session_profile` (`H-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAgentCapabilityMatrix {
    /// Dimension 1: binary tested executable + observed CLI version.
    pub installed: bool,
    pub cli_version: Option<String>,
    /// Dimension 2: gateway proxy or `/mcp` endpoint injected & probe succeeded.
    pub routed: bool,
    /// Dimension 3: credential/token verified (`Verified` | `AuthRequired` | `Unknown`).
    pub authenticated: CapabilityProbeState,
    /// Dimension 4: functional capabilities tested (`verified` | `unknown` | `unsupported`).
    pub verified: CapabilityProbeState,
    /// `"persistent"` | `"ephemeral"` — ephemeral sessions explicitly cannot resume history via `followup_task`.
    pub session_profile: String,
    pub supports_session_resume: bool,
    pub supports_approval_passthrough: bool,
    pub supports_tool_calls: bool,
    /// CLI version at which `verified` was last proven; if `cli_version` changes, `verified` resets to `Unknown`.
    pub verified_for_version: Option<String>,
}

impl ExternalAgentCapabilityMatrix {
    pub fn unknown_for(installed: bool, cli_version: Option<String>, ephemeral: bool) -> Self {
        Self {
            installed,
            cli_version,
            routed: false,
            authenticated: if installed {
                CapabilityProbeState::Unknown
            } else {
                CapabilityProbeState::Unsupported
            },
            verified: CapabilityProbeState::Unknown,
            session_profile: if ephemeral {
                "ephemeral".to_string()
            } else {
                "persistent".to_string()
            },
            supports_session_resume: false,
            supports_approval_passthrough: false,
            supports_tool_calls: false,
            verified_for_version: None,
        }
    }

    /// Invalidates cached `verified` status whenever `current_cli_version` differs from
    /// `verified_for_version` (or previously recorded `cli_version`).
    pub fn invalidate_if_version_changed(&mut self, current_cli_version: Option<&str>) -> bool {
        let baseline = self
            .verified_for_version
            .as_deref()
            .or(self.cli_version.as_deref());
        let changed = match (baseline, current_cli_version) {
            (Some(prev), Some(curr)) => prev.trim() != curr.trim(),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if changed {
            self.verified = CapabilityProbeState::Unknown;
            self.supports_session_resume = false;
            self.supports_approval_passthrough = false;
            self.supports_tool_calls = false;
            self.verified_for_version = None;
        }
        self.cli_version = current_cli_version.map(ToString::to_string);
        if self.session_profile == "ephemeral" {
            self.supports_session_resume = false;
        }
        changed
    }

    /// Whether `followup_task` may reuse this external CLI session (`H-02` + Codex 6 primitives).
    pub fn can_followup_resume(&self) -> bool {
        self.installed
            && self.routed
            && self.authenticated == CapabilityProbeState::Verified
            && self.verified == CapabilityProbeState::Verified
            && self.session_profile != "ephemeral"
            && self.supports_session_resume
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn permission_ceiling_ordering_and_restriction() {
        assert!(PermissionCeiling::ReadOnly < PermissionCeiling::RequestReview);
        assert!(PermissionCeiling::RequestReview < PermissionCeiling::JevAuto);
        assert!(PermissionCeiling::JevAuto < PermissionCeiling::Turbo);
        assert_eq!(
            PermissionCeiling::ReadOnly.restrict(PermissionCeiling::Turbo),
            PermissionCeiling::ReadOnly
        );
        let d = PermissionCeiling::ReadOnly.evaluate_action(
            ToolActionCategory::WriteWorkspace,
            None,
            None,
        );
        assert!(!d.allowed);
    }

    #[test]
    fn anti_bias_forces_none_for_observer_and_judge() {
        assert_eq!(
            enforce_anti_bias_fork_policy("forensics_observer", ForkTurnsPolicy::All),
            ForkTurnsPolicy::None
        );
        assert_eq!(
            enforce_anti_bias_fork_policy("jev_judge", ForkTurnsPolicy::All),
            ForkTurnsPolicy::None
        );
        assert_eq!(
            enforce_anti_bias_fork_policy("web_auditor", ForkTurnsPolicy::All),
            ForkTurnsPolicy::All
        );
    }
}
