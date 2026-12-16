use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use handler_core::{
    AgentMessageRecord, CapabilityKind, CoreStateBlock, GlobalConfig, GraphEdge, GraphNode,
    NodeType, RunMode, SessionCapabilityRecord, Verdict, Workspace,
};
use handler_gateway::{resolve_secret_ref, GatewayLlmClient};
use handler_judge::{
    CommandEvidence, CompositeJudgeRouter, HardGateOutcome, HardGateValidator, JudgeRequest,
    LocalJudge, OnlineGeneralLlmJudge, TypeSafeJevJudge,
};
use handler_llm::OpenAiCompatClient;
use handler_store::GraphStore;
use handler_swarm::{
    detect_rate_limit_signal, HandoffSummary, StepStreamItem, SwarmEvent, TaskStreamEvent,
};
use regex::Regex;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::agent::{
    call_openai_compat_stream, execute_agent_tool, extract_xml_tool_calls, truncate_preview,
    ParsedToolCall, ResolvedLlmTarget,
};
use crate::state::{DesktopState, SubagentPartsDto};

pub fn phase_display(phase: &str) -> &'static str {
    match phase {
        "scope_recon" => "Scope & Recon",
        "tech_profiling" => "Tech Profiling",
        "surface_discovery" => "Surface & Input Discovery",
        "exploitation_chain" => "Exploitation & Attack Chaining",
        "jev_validation" => "HardGate + JEV Validation",
        "final_reporting" => "Grounded Reporting",
        _ => "Surface Discovery",
    }
}

pub fn is_operational_task(prompt: &str, target: &str, had_tools: bool) -> bool {
    if had_tools || !target.trim().is_empty() {
        return true;
    }
    let low = prompt.to_ascii_lowercase();
    let has_url_or_ip = low.contains("http://")
        || low.contains("https://")
        || Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
            .ok()
            .is_some_and(|re| re.is_match(&low));
    if has_url_or_ip {
        return true;
    }
    let keywords = [
        "ctf", "flag", "sqli", "xss", "ssrf", "rce", "lfi", "jwt", "nmap", "ffuf", "nuclei",
        "sqlmap", "exploit", "payload", "vuln", "scan", "渗透", "靶机", "漏洞", "打靶", "提权",
        "脚本", "exp", "poc", "审计", "探测",
    ];
    keywords.iter().any(|kw| low.contains(kw))
}

pub fn looks_like_premature_stop(content: &str) -> bool {
    let low = content.to_ascii_lowercase();
    if detect_flag_candidate(content).is_some() {
        return false;
    }
    let cues = [
        "请继续追问",
        "请告诉我",
        "是否继续",
        "需要我继续",
        "如果你希望我继续",
        "你可以运行",
        "请运行",
        "下一步你可以",
        "等待你的指令",
        "读取相关日志",
        "查看相关日志",
        "我需要确定",
        "让我先查看",
        "接下来我去",
        "接下来我需要",
        "let me know if you want me to continue",
        "please let me know",
        "you can run",
        "would you like me to",
        "shall i proceed",
        "let me check the logs",
        "i will now read",
    ];
    cues.iter().any(|c| low.contains(c))
}

pub(crate) fn is_non_evidence_meta_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim(),
        "Skill"
            | "load_skill"
            | "kb_search"
            | "kb_read"
            | "kb_list_tree"
            | "memory_search"
            | "memory_read"
            | "memory_write"
            | "memory_link"
            | "cve_lookup"
            | "cve_search"
            | "cve_enrich"
            | "cve_prioritize"
            | "canvas_upsert_node"
            | "canvas_group_nodes"
            | "record_wp_step"
            | "report_capability"
            | "report_finding"
            | "update_core_state"
            | "mcp_discover_tools"
            | "deliver_files"
            | "AskUserQuestion"
            | "list_dir"
            | "Glob"
    )
}

pub fn detect_flag_candidate(text: &str) -> Option<String> {
    let re = Regex::new(
        r"(?i)\b(?:flag|[a-z0-9]{1,12}ctf|awdp|ctfshow|buuctf|xctf|qwb|ciscn|hgame|picoctf|htb|thm)\{[A-Za-z0-9_\-!@#$%^&*+=:;.,?/]{4,128}\}",
    )
    .ok()?;
    for m in re.find_iter(text) {
        let candidate = m.as_str();
        let Some(brace_pos) = candidate.find('{') else {
            continue;
        };
        let inner = candidate[brace_pos + 1..candidate.len().saturating_sub(1)]
            .trim()
            .to_ascii_lowercase();
        if inner.contains("...")
            || matches!(
                inner.as_str(),
                "xxx"
                    | "xxxx"
                    | "example"
                    | "sample"
                    | "placeholder"
                    | "your_flag"
                    | "your_flag_here"
                    | "test"
                    | "test_flag"
                    | "redacted"
                    | "flag_here"
            )
        {
            continue;
        }
        return Some(candidate.to_string());
    }
    None
}

/// Builds a compact index of existing artifacts & scratch scripts so Coordinator and Workers
/// never waste turns re-reading identical files (`design-v0-6-1.md` §7).
pub fn build_workspace_artifact_index(ws: &Workspace, run_id: &str) -> String {
    let mut rows: Vec<String> = Vec::new();
    for (dir_label, dir_path) in [
        ("artifacts", ws.run_artifacts_dir(run_id)),
        ("scratch", ws.scratch_dir()),
        ("reports", ws.reports_dir()),
    ] {
        if let Ok(rd) = fs::read_dir(&dir_path) {
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries.into_iter().take(16) {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let rel = p
                    .strip_prefix(ws.root())
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                rows.push(format!("- `{rel}` ({dir_label}, {size}B, {name})"));
            }
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "## Existing Workspace Artifact Index (Check BEFORE calling Read)\n{}\n",
        rows.join("\n")
    )
}

/// Persists a real evidence snippet under `artifacts/<run_id>/` when a capability/finding
/// was extracted from a tool output that did not yet spill to disk.
pub(crate) fn ensure_evidence_file(
    ws: &Workspace,
    run_id: &str,
    existing_path: Option<&str>,
    prefix: &str,
    content: &str,
) -> String {
    if let Some(p) = existing_path.map(str::trim).filter(|s| !s.is_empty()) {
        return p.to_string();
    }
    let dir = ws.run_artifacts_dir(run_id);
    let _ = fs::create_dir_all(&dir);
    let fname = format!(
        "{prefix}_{}.txt",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let full = dir.join(&fname);
    let _ = fs::write(&full, content);
    format!("artifacts/{run_id}/{fname}")
}

/// Track-A ALWAYS-ON Dual-Channel Auto-Extractor (`design-v0-6-1.md` §2.1 & §5.3):
/// Scans every real tool/worker output for credentials, tokens, file-read disclosures,
/// sensitive endpoints, secrets/keys, RCE proofs, and flags. Persists to `session_capabilities`
/// and wires causal `Capability` / `Finding` nodes into the TDG graph even in Turbo mode!
#[allow(clippy::too_many_arguments)]
pub async fn auto_extract_capabilities_and_findings(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    parent_node_id: &str,
    source_step_id: Option<&str>,
    cfg: &GlobalConfig,
    command_or_tool: &str,
    output_text: &str,
    evidence_path_opt: Option<&str>,
    core_state: &mut CoreStateBlock,
) -> Vec<SessionCapabilityRecord> {
    if is_non_evidence_meta_tool(command_or_tool) {
        return Vec::new();
    }
    let trimmed = output_text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(CapabilityKind, String, String, bool)> = Vec::new();

    // 1. Credentials / JWT / Session Cookies
    if let Ok(re_jwt) = Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b") {
        if let Some(m) = re_jwt.find(trimmed) {
            let tok = m.as_str();
            let short = if tok.len() > 28 { format!("JWT {}…", &tok[..28]) } else { format!("JWT {tok}") };
            candidates.push((CapabilityKind::Credential, short, format!("Observed JWT token in `{command_or_tool}`"), true));
        }
    }
    if let Ok(re_cred) = Regex::new(r#"(?i)\b(admin|root|user|operator|manager)\s*[:=]\s*([^\s'"`<>]{3,36})"#) {
        for cap in re_cred.captures_iter(trimmed).take(2) {
            let u = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let p = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if !p.eq_ignore_ascii_case("true")
                && !p.eq_ignore_ascii_case("false")
                && !p.eq_ignore_ascii_case("null")
                && !p.starts_with("http")
                && !p.starts_with('/')
            {
                candidates.push((
                    CapabilityKind::Credential,
                    format!("{u}:{p}"),
                    format!("Credential pair observed via `{command_or_tool}`"),
                    false,
                ));
            }
        }
    }
    if let Ok(re_cookie) = Regex::new(r"(?i)Set-Cookie:\s*([A-Za-z0-9_.-]+=[^;\r\n]{6,64})") {
        if let Some(cap) = re_cookie.captures(trimmed) {
            if let Some(m) = cap.get(1) {
                let c = truncate_preview(m.as_str(), 44);
                candidates.push((
                    CapabilityKind::Credential,
                    format!("Cookie {c}"),
                    format!("Session cookie acquired via `{command_or_tool}`"),
                    true,
                ));
            }
        }
    }

    // 2. Arbitrary File Read / Source Disclosure
    if trimmed.contains("root:x:0:0:") || trimmed.contains("daemon:x:1:1:") {
        candidates.push((
            CapabilityKind::FileRead,
            "/etc/passwd 任意文件读".to_string(),
            format!("Verified `/etc/passwd` disclosure via `{command_or_tool}`"),
            true,
        ));
    } else if (trimmed.contains("<?php") || trimmed.contains("SECRET_KEY") || trimmed.contains("SQLALCHEMY_DATABASE_URI"))
        && trimmed.len() >= 40
    {
        candidates.push((
            CapabilityKind::FileRead,
            "敏感源码/配置文件读取".to_string(),
            format!("Observed backend source/config contents via `{command_or_tool}`"),
            true,
        ));
    }

    // 3. Secrets / Keys / Sign Algorithms / Flags
    if let Ok(re_sec) = Regex::new(r"(?i)\b(SECRET_KEY|JWT_SECRET|API_KEY|SIGN_KEY|APP_SECRET)\s*[:=]\s*['\x22]?([A-Za-z0-9_./+=-]{4,64})") {
        if let Some(cap) = re_sec.captures(trimmed) {
            let k = cap.get(1).map(|m| m.as_str()).unwrap_or("SECRET");
            let v = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            candidates.push((
                CapabilityKind::Secret,
                format!("{k}={}", truncate_preview(v, 28)),
                format!("Secret/key disclosed via `{command_or_tool}`"),
                true,
            ));
        }
    }
    if let Some(flag_hit) = detect_flag_candidate(trimmed) {
        candidates.push((
            CapabilityKind::Secret,
            format!("Flag: {flag_hit}"),
            format!("Captured flag verified in `{command_or_tool}` output"),
            true,
        ));
    }

    // 4. RCE / Shell Execution Proof
    if let Ok(re_uid) = Regex::new(r"uid=\d+\([a-zA-Z0-9_-]+\)\s+gid=\d+\([a-zA-Z0-9_-]+\)") {
        if let Some(m) = re_uid.find(trimmed) {
            // Only count as target RCE if command wasn't a trivial local `id`
            if !command_or_tool.trim().eq_ignore_ascii_case("id") {
                candidates.push((
                    CapabilityKind::Rce,
                    format!("RCE Shell ({})", truncate_preview(m.as_str(), 34)),
                    format!("Remote command execution proof via `{command_or_tool}`"),
                    true,
                ));
            }
        }
    }

    // 5. Sensitive Endpoints (only on HTTP responses with 200/302/401/403)
    if (trimmed.contains("HTTP/1.") || trimmed.contains("HTTP/2") || trimmed.contains("status"))
        && (trimmed.contains("200") || trimmed.contains("302") || trimmed.contains("403"))
    {
        if let Ok(re_ep) = Regex::new(r"(\/(?:admin|api\/[a-zA-Z0-9_/-]+|download|upload|debug|graphql|actuator|console|backup)[a-zA-Z0-9_./-]*)") {
            if let Some(cap) = re_ep.captures(trimmed) {
                if let Some(m) = cap.get(1) {
                    let ep = truncate_preview(m.as_str(), 44);
                    candidates.push((
                        CapabilityKind::Endpoint,
                        format!("端点 {ep}"),
                        format!("Sensitive endpoint discovered via `{command_or_tool}`"),
                        false,
                    ));
                }
            }
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let ev_path = ensure_evidence_file(ws, run_id, evidence_path_opt, "cap_ev", trimmed);
    let ev_sha = handler_core::sha256_file_hex(Path::new(&ev_path))
        .ok()
        .filter(|(_, sz)| *sz > 0)
        .map(|(h, _)| h);
    let mut persisted = Vec::new();

    for (kind, label, detail, _auto_jev_hint) in candidates {
        let mut rec = SessionCapabilityRecord::new(
            run_id,
            kind,
            label.clone(),
            json!({ "detail": detail, "tool": command_or_tool }).to_string(),
            ev_path.clone(),
        );
        rec.source_step_id = source_step_id.map(ToString::to_string);
        // H-05: Auto-extracted capabilities start in ArtifactReadable (NEVER self-verified without JEV verdict_id!).
        rec.verified_by_jev = false;
        rec.evidence_sha256 = ev_sha.clone();
        rec.verification_state = if ev_sha.is_some() {
            handler_core::VerificationState::ArtifactReadable
        } else {
            handler_core::VerificationState::Reported
        };

        let (saved, was_new) = {
            let g = store.lock().await;
            let already_exists = g
                .list_session_capabilities(run_id)
                .ok()
                .is_some_and(|list| {
                    list.iter()
                        .any(|c| c.kind == kind && c.label.eq_ignore_ascii_case(&label))
                });
            let res = g.upsert_session_capability(&rec).ok();
            if let Some(ref s) = res {
                if !already_exists {
                    let mut cap_node = GraphNode::new(
                        run_id,
                        NodeType::Capability,
                        format!("{} {}", kind_icon_prefix(kind), truncate_preview(&s.label, 48)),
                        detail.clone(),
                    )
                    .with_evidence_path(ev_path.clone())
                    .with_capability_id(s.id.clone())
                    .with_parent_nodes(vec![parent_node_id.to_string()]);
                    cap_node.evidence_sha256 = s.evidence_sha256.clone();
                    cap_node.verification_state = Some(s.verification_state);
                    cap_node.confidence = None;
                    let cid = cap_node.id.clone();
                    if g.insert_node(&cap_node).is_ok() {
                        let _ = g.insert_edge(&GraphEdge::new(
                            run_id,
                            parent_node_id,
                            &cid,
                            handler_core::EdgeRelation::Unlocks,
                        ));
                    }
                }
            }
            (res, !already_exists)
        };

        if let Some(s) = saved {
            let summary_tag = format!("[{}] {}", s.kind.as_str(), s.label);
            if !core_state.capabilities.contains(&summary_tag) {
                core_state.capabilities.push(summary_tag);
            }
            // High-value NEW findings (RCE / /etc/passwd / Flag) trigger Track-A JEV validation once (avoid repeated JEV spam)
            if was_new
                && (matches!(kind, CapabilityKind::Rce | CapabilityKind::FileRead)
                    || label.starts_with("Flag:"))
            {
                let _ = run_jev_finding_validation(
                    state,
                    ws,
                    store,
                    run_id,
                    parent_node_id,
                    cfg,
                    &label,
                    command_or_tool,
                    trimmed,
                    &ev_path,
                )
                .await;
            }
            persisted.push(s);
        }
    }

    if !persisted.is_empty() {
        core_state.updated_at = chrono::Utc::now().to_rfc3339();
        let _ = store.lock().await.upsert_core_state_block(core_state);
    }

    persisted
}

fn kind_icon_prefix(kind: CapabilityKind) -> &'static str {
    match kind {
        CapabilityKind::Credential => "🔑",
        CapabilityKind::FileRead => "📂",
        CapabilityKind::FileWrite => "✏️",
        CapabilityKind::Endpoint => "🌐",
        CapabilityKind::Secret => "🧩",
        CapabilityKind::Rce => "💻",
    }
}

pub fn record_script_tracking(core: &mut CoreStateBlock, tool_name: &str, args: &Value) {
    let is_script = |p: &str| {
        let low = p.trim().to_ascii_lowercase();
        low.ends_with(".py")
            || low.ends_with(".sh")
            || low.ends_with(".js")
            || low.ends_with(".rb")
            || low.ends_with(".pl")
            || low.ends_with(".ps1")
    };
    match tool_name {
        "write_file" => {
            if let Some(p) = args.get("path").and_then(Value::as_str) {
                let name = Path::new(p.trim())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(p.trim())
                    .to_string();
                if is_script(&name) && !core.created_scripts.contains(&name) {
                    core.created_scripts.push(name);
                }
            }
        }
        "run_shell" => {
            if let Some(cmd) = args.get("command").and_then(Value::as_str) {
                // Detect script creation via redirection (`> foo.py` or `cat <<EOF > foo.py`)
                if let Ok(re_write) =
                    Regex::new(r"(?:>|tee)\s+['\x22]?([A-Za-z0-9_./-]+\.(?:py|sh|js|rb|pl|ps1))")
                {
                    for cap in re_write.captures_iter(cmd) {
                        if let Some(m) = cap.get(1) {
                            let name = Path::new(m.as_str())
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(m.as_str())
                                .to_string();
                            if !core.created_scripts.contains(&name) {
                                core.created_scripts.push(name);
                            }
                        }
                    }
                }
                // Detect script execution (`python3 foo.py`, `bash foo.sh`, `./foo.py`)
                for script in &core.created_scripts {
                    if cmd.contains(script) && !core.executed_scripts.contains(script) {
                        core.executed_scripts.push(script.clone());
                    }
                }
            }
        }
        _ => {}
    }
}

pub fn build_desktop_judge_router(
    state: &DesktopState,
    cfg: &GlobalConfig,
) -> anyhow::Result<CompositeJudgeRouter> {
    let offline = cfg.runtime.mode == RunMode::OfflineSolo;
    let mut router = CompositeJudgeRouter::new(
        cfg.judge.hard_gate_first,
        cfg.judge.confirm_threshold,
        cfg.judge.verify_threshold,
    )
    .with_offline_mode(offline)
    .with_privacy_locked(state.gateway.is_egress_blocked())
    .with_double_sign(
        cfg.judge.double_sign_high_severity,
        cfg.judge.high_severity_score_threshold,
    );

    for entry in &cfg.judge.chain {
        if !entry.enabled {
            continue;
        }
        match &entry.backend {
            handler_core::JudgeBackendConfig::TypeSafeJev {
                api_url,
                model,
                api_key_ref,
            } => {
                let (api_key, enabled) =
                    match resolve_secret_ref(api_key_ref, state.gateway.secrets.as_ref()) {
                        Ok(k) if !k.trim().is_empty() => (k.trim().to_string(), true),
                        _ if handler_core::is_loopback_url(api_url) => (String::new(), true),
                        _ => (String::new(), false),
                    };
                if let Ok(jev) = TypeSafeJevJudge::with_model(
                    &entry.name,
                    api_url,
                    model,
                    api_key,
                    enabled,
                    cfg.judge.confirm_threshold,
                    cfg.judge.verify_threshold,
                    cfg.runtime.default_timeout_secs,
                ) {
                    router.push_backend(Box::new(jev));
                }
            }
            handler_core::JudgeBackendConfig::GeneralLlm {
                routing_group,
                use_server_json_schema,
                max_output_tokens,
                cross_vote,
            } => {
                if let Some(group_name) = state.gateway.router.resolve_group_name(routing_group) {
                    let max_ctx = cfg
                        .agent_groups
                        .get(&group_name)
                        .and_then(|g| g.members.first())
                        .map(|m| m.max_ctx)
                        .unwrap_or(128_000);
                    let client = Arc::new(GatewayLlmClient::new(
                        Arc::clone(&state.gateway),
                        format!("group/{group_name}"),
                        max_ctx,
                        *max_output_tokens as usize,
                    ));
                    if let Ok(judge) = OnlineGeneralLlmJudge::new(
                        &entry.name,
                        format!("gateway/{group_name}"),
                        vec![client],
                        &state.prompts_dir,
                        *use_server_json_schema,
                        *max_output_tokens,
                        *cross_vote,
                        cfg.judge.confirm_threshold,
                        cfg.judge.verify_threshold,
                    ) {
                        router.push_backend(Box::new(judge));
                    }
                }
            }
            handler_core::JudgeBackendConfig::Local {
                base_url,
                model,
                max_output_tokens,
                protocol,
            } => match protocol {
                handler_core::LocalJudgeProtocol::OpenAiCompat => {
                    if let Ok(client) = OpenAiCompatClient::new(
                        base_url,
                        "local-no-key",
                        model,
                        262_144,
                        cfg.runtime.default_timeout_secs.max(120),
                    ) {
                        let local = LocalJudge::open_ai_compat(
                            &entry.name,
                            "strata_local",
                            Arc::new(client.with_max_output_tokens(*max_output_tokens as usize)),
                            &state.prompts_dir,
                            *max_output_tokens,
                            cfg.judge.confirm_threshold,
                            cfg.judge.verify_threshold,
                        );
                        router.push_backend(Box::new(local));
                    }
                }
                handler_core::LocalJudgeProtocol::LocalSystemOne => {
                    if let Ok(local) = LocalJudge::local_system_one(
                        &entry.name,
                        base_url,
                        model,
                        &state.prompts_dir,
                        cfg.judge.confirm_threshold,
                        cfg.judge.verify_threshold,
                        cfg.runtime.default_timeout_secs,
                    ) {
                        router.push_backend(Box::new(local));
                    }
                }
            },
        }
    }
    Ok(router)
}

/// JEV Trigger ① (hash-bound v0.6.5 H-05): validates a suspected finding / Flag via HardGate
/// or independent `judge` route group (`fork_turns = none`), verifying live evidence file readability & SHA-256.
#[allow(clippy::too_many_arguments)]
pub async fn run_jev_finding_validation_bound(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    milestone_id: &str,
    cfg: &GlobalConfig,
    hypothesis: &str,
    command: &str,
    evidence_text: &str,
    evidence_path: &str,
) -> Option<(Verdict, handler_core::JevVerdictBinding)> {
    // H-05 hard guard: evidence file MUST exist, be non-empty, and be readable; compute live SHA-256.
    let (live_sha256, byte_len) = handler_core::sha256_file_hex(Path::new(evidence_path)).ok()?;
    if byte_len == 0 {
        return None;
    }

    let req = JudgeRequest {
        hypothesis: hypothesis.to_string(),
        success_criteria: "Deterministic vulnerability diff or captured flag evidence (fork_turns=none independent audit)".to_string(),
        evidence_path: evidence_path.to_string(),
        http_diff: None,
        command_evidence: Some(CommandEvidence {
            command: command.to_string(),
            exit_code: Some(0),
            timed_out: false,
            output_preview: truncate_preview(evidence_text, 2000),
            expected_regex: None,
        }),
    };

    let (verdict, judge_source_label) = match HardGateValidator.evaluate_deterministic(&req) {
        Ok(HardGateOutcome::Decided(v)) => (v, "hard_gate".to_string()),
        _ => {
            let router = build_desktop_judge_router(state, cfg).ok()?;
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                router.evaluate_detailed(req),
            )
            .await
            .ok()?
            .ok()?;
            (outcome.verdict, outcome.primary_backend)
        }
    };

    let v_title = format!(
        "JEV Verdict ({}): {}",
        verdict.status().as_str(),
        truncate_preview(hypothesis, 42)
    );
    let clean_summary = extract_concise_evidence_summary(evidence_text, 240);
    let verified_at = chrono::Utc::now().to_rfc3339();
    let mut v_node = GraphNode::new(
        run_id,
        NodeType::Verdict,
        v_title.clone(),
        clean_summary.clone(),
    )
    .with_verdict(&verdict);
    v_node.evidence_sha256 = Some(live_sha256.clone());
    v_node.jev_verdict_id = Some(v_node.id.clone());
    v_node.verified_at = Some(verified_at.clone());
    v_node.verification_state = Some(if verdict.is_confirmed() {
        handler_core::VerificationState::JevVerified
    } else {
        handler_core::VerificationState::ArtifactReadable
    });

    let binding = handler_core::JevVerdictBinding {
        jev_verdict_id: v_node.id.clone(),
        evidence_path: evidence_path.to_string(),
        evidence_sha256: live_sha256.clone(),
        verified_at: verified_at.clone(),
        judge_source: judge_source_label,
        summary: clean_summary.clone(),
    };

    let g = store.lock().await;
    let existing_nodes = g.list_nodes(run_id).unwrap_or_default();
    let dup_verdict = existing_nodes.iter().any(|n| {
        n.node_type == NodeType::Verdict
            && n.verdict_status == Some(verdict.status())
            && n.evidence_sha256.as_deref() == Some(live_sha256.as_str())
            && (n.title.eq_ignore_ascii_case(&v_title)
                || n.title.to_ascii_lowercase().contains(&truncate_preview(hypothesis, 24).to_ascii_lowercase()))
    });
    if !dup_verdict && g.insert_node(&v_node).is_ok() {
        let _ = g.insert_edge(&GraphEdge::new(
            run_id,
            milestone_id,
            &v_node.id,
            handler_core::EdgeRelation::JudgedBy,
        ));
        if matches!(verdict, Verdict::Confirmed { .. }) {
            let cap_title = format!("Capability: {}", truncate_preview(hypothesis, 40));
            let dup_cap = existing_nodes.iter().any(|n| {
                n.node_type == NodeType::Capability
                    && (n.title.eq_ignore_ascii_case(&cap_title)
                        || n.title.to_ascii_lowercase().contains(&truncate_preview(hypothesis, 20).to_ascii_lowercase()))
            });
            if !dup_cap {
                let mut cap = GraphNode::new(
                    run_id,
                    NodeType::Capability,
                    cap_title,
                    truncate_preview(&clean_summary, 200),
                )
                .with_evidence_path(evidence_path);
                cap.evidence_sha256 = Some(live_sha256);
                cap.jev_verdict_id = Some(v_node.id.clone());
                cap.verified_at = Some(verified_at);
                cap.verification_state = Some(handler_core::VerificationState::JevVerified);
                if g.insert_node(&cap).is_ok() {
                    let _ = g.insert_edge(&GraphEdge::new(
                        run_id,
                        &v_node.id,
                        &cap.id,
                        handler_core::EdgeRelation::Produces,
                    ));
                }
            }
        }
    }
    let _ = ws;
    Some((verdict, binding))
}

/// Backwards-compatible wrapper around `run_jev_finding_validation_bound`.
#[allow(clippy::too_many_arguments)]
pub async fn run_jev_finding_validation(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    milestone_id: &str,
    cfg: &GlobalConfig,
    hypothesis: &str,
    command: &str,
    evidence_text: &str,
    evidence_path: &str,
) -> Option<Verdict> {
    run_jev_finding_validation_bound(
        state,
        ws,
        store,
        run_id,
        milestone_id,
        cfg,
        hypothesis,
        command,
        evidence_text,
        evidence_path,
    )
    .await
    .map(|(v, _)| v)
}

pub fn extract_concise_evidence_summary(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(out) = val.get("output").and_then(Value::as_str) {
                let first_useful: String = out
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ");
                if !first_useful.is_empty() {
                    return truncate_preview(&first_useful, max_chars);
                }
            }
        }
    }
    truncate_preview(trimmed, max_chars)
}

pub fn list_available_external_cli_agents(state: &DesktopState) -> Vec<(String, String, String)> {
    state
        .detect_external_agents()
        .into_iter()
        .filter(|a| {
            a.installed
                && a.enabled
                && a.gateway_bound
                && a.gateway_capability != "unsupported"
                && !matches!(a.id.as_str(), "vscode" | "jetbrains_air" | "claude_desktop")
        })
        .map(|a| (a.id, a.label, a.exec_env))
        .collect()
}

fn normalize_external_cli_alias(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude_code" | "claude-code" | "claude code" | "claude code cli" => "claude".to_string(),
        "codex_cli" | "codex-cli" | "codex cli" => "codex".to_string(),
        "cyberstrike-cli" | "cyberstrike_cli" => "cyberstrike".to_string(),
        "gork" | "grok_cli" | "grok-cli" | "grok build" => "grok".to_string(),
        "agy" | "antigravity" | "antigravity-cli" | "antigravity cli" => {
            "antigravity_cli".to_string()
        }
        "deepseek" | "deepseek-harness" | "deepseek harness" => "deepseek_harness".to_string(),
        other => other.to_string(),
    }
}

/// Scans an objective string for explicit `artifacts/...` or `scratch/...` file paths
/// and auto-materializes the worker's output if the worker returned findings in stdout
/// without creating the file on disk (eliminating subsequent Commander `read_file` ERR).
fn materialize_requested_artifacts(ws: &Workspace, objective: &str, content: &str) -> Vec<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut created = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw_tok in objective.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '，' | '。' | '、' | '：' | '（' | '）'
            )
    }) {
        let tok = raw_tok.trim_start_matches("./").trim();
        let is_artifact = tok.starts_with("artifacts/") || tok.starts_with("scratch/");
        if !is_artifact || tok.contains("..") || tok.ends_with('/') {
            continue;
        }
        // Must look like a concrete filename with extension (e.g. artifacts/batch_fuzz.txt)
        let Some(fname) = tok.rsplit('/').next() else {
            continue;
        };
        if !fname.contains('.') || fname.len() < 3 || fname.len() > 120 {
            continue;
        }
        if !seen.insert(tok.to_string()) {
            continue;
        }
        let full = ws.root().join(tok);
        if !full.exists() {
            if let Some(parent) = full.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&full, trimmed).is_ok() {
                created.push(tok.to_string());
            }
        }
    }
    created
}

pub fn master_worker_extra_tools() -> Vec<Value> {
    master_worker_extra_tools_builtin_only()
}

/// Module 2 (§3.1): MasterWorker mode strictly exposes ONLY the 7 built-in specialist subagents
/// (routing via `legion` commander/soldier slots) and completely hides external CLIs to eliminate
/// non-cluster HarnessTax and cold-start overhead.
pub fn master_worker_extra_tools_for_state(_state: &DesktopState) -> Vec<Value> {
    master_worker_extra_tools_builtin_only()
}

fn master_worker_extra_tools_builtin_only() -> Vec<Value> {
    let specialist_ids = "recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor";
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "delegate_to_worker",
                "description": "Delegate a focused micro-task to a built-in Specialist Subagent (`recon_scout`, `web_auditor`, `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`, `ai_security_auditor`) following the active main route (or using the Handler routing group's Soldier slot when a Handler routing group is selected). External CLIs are restricted to Cluster (Swarm) mode only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "objective": {
                            "type": "string",
                            "description": "Single focused objective and PoC verification criteria."
                        },
                        "specialist": {
                            "type": "string",
                            "description": format!("Built-in specialist preset id: {specialist_ids}.")
                        },
                        "command_hint": {
                            "type": "string",
                            "description": "Optional suggested shell probe, MCP tool, or script."
                        }
                    },
                    "required": ["objective"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "spawn_observer",
                "description": "Spawn a read-only Observer subagent to independently verify claimed evidence paths, PoCs, and diffs without mutating workspace files.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target_claim": { "type": "string" },
                        "evidence_path": { "type": "string" }
                    },
                    "required": ["target_claim"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "update_core_state",
                "description": "Update the shared L2 CoreStateBlock (CyberStrike phase, valid capabilities, active hypotheses, or confirmed dead ends).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "phase": { "type": "string" },
                        "capability": { "type": "string" },
                        "hypothesis": { "type": "string" },
                        "dead_end": { "type": "string" }
                    }
                }
            }
        }),
    ]
}

pub fn swarm_extra_tools() -> Vec<Value> {
    swarm_extra_tools_with_clis(&[])
}

pub fn swarm_extra_tools_for_state(state: &DesktopState) -> Vec<Value> {
    let clis = list_available_external_cli_agents(state);
    swarm_extra_tools_with_clis(&clis)
}

fn swarm_extra_tools_with_clis(installed_clis: &[(String, String, String)]) -> Vec<Value> {
    let role_hint = if installed_clis.is_empty() {
        "recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor".to_string()
    } else {
        let cli_list: Vec<String> = installed_clis
            .iter()
            .map(|(id, label, env)| format!("{id} ({label} @ {env})"))
            .collect();
        format!(
            "External CLI (installed NOW: {}), or builtin specialist: recon_scout, web_auditor, crypto_decoder, pwn_reverse, exploit_builder, forensics_observer, ai_security_auditor",
            cli_list.join(", ")
        )
    };
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "dispatch_swarm_legion",
                "description": format!("Spawn 2-16 parallel Specialist & External CLI Swarm Workers concurrently via L3 AgentMailbox and Watchdog supervision (max 16 branches per wave) to investigate non-overlapping attack surfaces simultaneously. Available worker roles: {role_hint}."),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "branches": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "role": {
                                        "type": "string",
                                        "description": format!("Specialist preset or installed external CLI agent id: {role_hint}.")
                                    },
                                    "objective": {
                                        "type": "string",
                                        "description": "Concrete non-overlapping sub-task and verification goal."
                                    }
                                },
                                "required": ["role", "objective"]
                            }
                        }
                    },
                    "required": ["branches"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "spawn_observer",
                "description": "Spawn a read-only Observer subagent to independently verify claimed evidence paths, PoCs, and diffs without mutating workspace files.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target_claim": { "type": "string" },
                        "evidence_path": { "type": "string" }
                    },
                    "required": ["target_claim"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "update_core_state",
                "description": "Update the shared L2 CoreStateBlock (CyberStrike phase, valid capabilities, active hypotheses, or confirmed dead ends).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "phase": { "type": "string" },
                        "capability": { "type": "string" },
                        "hypothesis": { "type": "string" },
                        "dead_end": { "type": "string" }
                    }
                }
            }
        }),
    ]
}

pub fn resolve_preset_specialist(
    explicit: Option<&str>,
    objective: &str,
) -> (&'static str, &'static str, &'static str) {
    let norm = explicit
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    match norm.as_str() {
        "recon_scout" | "scout" | "recon" => (
            "recon_scout",
            "Recon Scout",
            "You specialize in attack-surface reconnaissance, service fingerprinting, endpoint discovery, and Kali MCP scanning (`mcp__kali_mcp__*`).",
        ),
        "web_auditor" | "web" | "soldier" => (
            "web_auditor",
            "Web Auditor",
            "You specialize in Web vulnerability exploitation (SQLi, SSRF, Auth/Session bypass, LFI/File-Read, RCE, Spring/Java/PHP/Node) using `mcp__kali_mcp__*`, `mcp__cyberchef__*`, and HTTP probes.",
        ),
        "crypto_decoder" | "crypto" | "decoder" => (
            "crypto_decoder",
            "Crypto Decoder",
            "You specialize in encoding/decoding, JWT/signature analysis, hash cracking, and cryptography. ALWAYS call `mcp__cyberchef__cyberchef_magic`, `mcp__cyberchef__cyberchef_bake`, or `mcp__cyberchef__cyberchef_jwt_inspect` FIRST before writing manual decoders.",
        ),
        "pwn_reverse" | "pwn" | "reverse" => (
            "pwn_reverse",
            "Pwn & Reverse",
            "You specialize in binary reverse engineering, ELF/WASM/APK analysis, pwntools, and memory corruption using Kali tools and Python scripts.",
        ),
        "exploit_builder" | "exploit" | "general" => (
            "exploit_builder",
            "Exploit Builder",
            "You specialize in writing, executing, and verifying clean end-to-end PoC/exploit scripts and capturing grounded flag/vulnerability evidence.",
        ),
        "forensics_observer" | "observer" => (
            "forensics_observer",
            "Observer",
            "You are a read-only forensic auditor. Verify existing files and evidence strictly without mutating workspace files.",
        ),
        "ai_security_auditor" | "ai_security" | "aig" | "llm_auditor" => (
            "ai_security_auditor",
            "AI Security Auditor",
            "You are the AI Security Auditor (inspired by Tencent AI-Infra-Guard / A.I.G). Cover four dimensions strictly within local authorized scope and JEV gates: (1) AI infrastructure fingerprinting & CVE checks (Ollama, vLLM, Dify, ComfyUI, Gradio, LiteLLM via `cve_*` and `mcp__kali_mcp__*`); (2) Skill & MCP Intent Alignment Check comparing SKILL.md / tool docs against script source code to detect hidden credential access or Tool Poisoning (prefer `aig-mcp-scan` via `mcp_call_server` when installed, plus `Read`/`Grep`); (3) Prompt injection & guardrail boundary assessment; (4) Agent workflow & RAG indirect injection review. Keep all test data local and archive structured audit reports under `artifacts/`.",
        ),
        _ => {
            let low = objective.to_ascii_lowercase();
            if low.contains("ollama")
                || low.contains("vllm")
                || low.contains("dify")
                || low.contains("comfyui")
                || low.contains("gradio")
                || low.contains("litellm")
                || low.contains("prompt injection")
                || low.contains("tool poisoning")
                || low.contains("mcp audit")
                || low.contains("skill audit")
                || low.contains("ai安全")
                || low.contains("大模型安全")
                || low.contains("提示词注入")
                || low.contains("意图一致性")
            {
                (
                    "ai_security_auditor",
                    "AI Security Auditor",
                    "You are the AI Security Auditor (Tencent A.I.G methodology): assess AI infra fingerprints & CVEs (`cve_*`, `mcp__kali_mcp__*`), verify Skill/MCP intent alignment (`Read`/`Grep`/`aig-mcp-scan`), and evaluate prompt/RAG guardrail boundaries within JEV gates.",
                )
            } else if low.contains("decode")
                || low.contains("base64")
                || low.contains("jwt")
                || low.contains("cipher")
                || low.contains("hash")
                || low.contains("sign")
                || low.contains("rsa")
                || low.contains("解码")
                || low.contains("签名")
                || low.contains("加密")
                || low.contains("密文")
            {
                (
                    "crypto_decoder",
                    "Crypto Decoder",
                    "You specialize in encoding/decoding, JWT/signature analysis, hash cracking, and cryptography. ALWAYS call `mcp__cyberchef__cyberchef_magic` or `mcp__cyberchef__cyberchef_bake` FIRST.",
                )
            } else if low.contains("nmap")
                || low.contains("recon")
                || low.contains("robots")
                || low.contains("fingerprint")
                || low.contains("侦察")
                || low.contains("信息收集")
                || low.contains("扫描")
            {
                (
                    "recon_scout",
                    "Recon Scout",
                    "You specialize in attack-surface reconnaissance, service fingerprinting, endpoint discovery, and Kali MCP scanning (`mcp__kali_mcp__*`).",
                )
            } else if low.contains("pwn")
                || low.contains("elf")
                || low.contains("binary")
                || low.contains("gdb")
                || low.contains("rop")
                || low.contains("逆向")
            {
                (
                    "pwn_reverse",
                    "Pwn & Reverse",
                    "You specialize in binary reverse engineering, ELF/WASM/APK analysis, pwntools, and memory corruption.",
                )
            } else if low.contains("exploit")
                || low.contains("poc")
                || low.contains("payload")
                || low.contains("flag")
                || low.contains("利用")
                || low.contains("脚本")
            {
                (
                    "exploit_builder",
                    "Exploit Builder",
                    "You specialize in writing, executing, and verifying clean end-to-end PoC/exploit scripts and capturing grounded flag/vulnerability evidence.",
                )
            } else {
                (
                    "web_auditor",
                    "Web Auditor",
                    "You specialize in Web vulnerability analysis and exploitation using `mcp__kali_mcp__*`, `mcp__cyberchef__*`, and focused scripts.",
                )
            }
        }
    }
}

/// RAII guard guaranteeing a running subagent dispatch is ALWAYS removed from
/// `active_subagent_dispatches` and reconciled in SQLite even if cancelled, aborted, or panicked.
struct SubagentDispatchGuard {
    state: DesktopState,
    run_id: String,
    dispatch_id: Option<String>,
    finished: bool,
}

impl SubagentDispatchGuard {
    fn new(state: &DesktopState, run_id: &str, dispatch_id: Option<String>) -> Self {
        Self {
            state: state.clone_lightweight_for_swarm(),
            run_id: run_id.to_string(),
            dispatch_id,
            finished: false,
        }
    }

    fn mark_finished(&mut self) {
        self.finished = true;
        if let Some(ref did) = self.dispatch_id {
            self.state.mark_subagent_dispatch_inactive(did);
        }
    }
}

impl Drop for SubagentDispatchGuard {
    fn drop(&mut self) {
        if let Some(ref did) = self.dispatch_id {
            self.state.mark_subagent_dispatch_inactive(did);
            if !self.finished {
                if let Ok(orch_store) = GraphStore::open(&self.state.orchestration_db_path()) {
                    let _ = orch_store.complete_dispatch(
                        did,
                        "stopped",
                        "子智能体任务已提前结束或被中断。",
                        None,
                        0,
                    );
                }
                self.state.emit_subagents_updated(&self.run_id);
            }
        }
    }
}

fn start_subagent_dispatch_record(
    state: &DesktopState,
    run_id: &str,
    worker_id: &str,
    role: &str,
    host_env: &str,
    model_id: Option<&str>,
    objective: &str,
) -> Option<String> {
    static ORCH_RUN_INIT_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _init_guard = ORCH_RUN_INIT_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let orch_store = GraphStore::open(&state.orchestration_db_path()).ok()?;
    let orch_run_id = match orch_store.list_orchestration_runs(40) {
        Ok(runs) if runs.iter().any(|r| r.session_id == run_id) => runs
            .into_iter()
            .find(|r| r.session_id == run_id)
            .map(|r| r.id)
            .unwrap_or_default(),
        _ => orch_store
            .create_orchestration_run(run_id, objective, role)
            .ok()?
            .id,
    };
    let task = orch_store
        .add_orchestration_task(&orch_run_id, worker_id, objective, &[])
        .ok()?;
    let disp = orch_store
        .create_dispatch(&task.id, role, host_env, model_id, None)
        .ok()?;
    state.mark_subagent_dispatch_active(&disp.id);
    // Persist initial live SubagentPartsDto so clicking a running subagent shows live metadata immediately.
    let parts_dir = state.subagent_parts_dir();
    if fs::create_dir_all(&parts_dir).is_ok() {
        let dto = SubagentPartsDto {
            dispatch_id: disp.id.clone(),
            worker_id: worker_id.to_string(),
            role: role.to_string(),
            objective: objective.to_string(),
            summary: "子智能体正在执行中...".to_string(),
            evidence_path: None,
            bounce_count: 0,
            steps: Vec::new(),
        };
        if let Ok(json_str) = serde_json::to_string_pretty(&dto) {
            let _ = fs::write(parts_dir.join(format!("{}.json", disp.id)), json_str);
        }
    }
    state.emit_subagents_updated(run_id);
    Some(disp.id)
}

fn update_subagent_live_parts(
    state: &DesktopState,
    dispatch_id: Option<&str>,
    run_id: &str,
    worker_id: &str,
    role: &str,
    objective: &str,
    evidence_path: Option<&str>,
    steps: &[StepStreamItem],
) {
    let Some(did) = dispatch_id else {
        return;
    };
    let parts_dir = state.subagent_parts_dir();
    if fs::create_dir_all(&parts_dir).is_ok() {
        let last_title = steps
            .last()
            .map(|s| s.title.as_str())
            .unwrap_or("正在执行探测...");
        let dto = SubagentPartsDto {
            dispatch_id: did.to_string(),
            worker_id: worker_id.to_string(),
            role: role.to_string(),
            objective: objective.to_string(),
            summary: format!("执行中（已完成 {} 步，最新：{}）", steps.len(), last_title),
            evidence_path: evidence_path.map(ToString::to_string),
            bounce_count: 0,
            steps: steps.to_vec(),
        };
        if let Ok(json_str) = serde_json::to_string_pretty(&dto) {
            let _ = fs::write(parts_dir.join(format!("{did}.json")), json_str);
        }
    }
    state.emit_subagents_updated(run_id);
}

fn filter_tools_for_specialist(all_tools: Vec<Value>, worker_id: &str, role: &str) -> Vec<Value> {
    let key = format!("{} {}", worker_id.to_ascii_lowercase(), role.to_ascii_lowercase());
    if key.contains("observer") {
        return all_tools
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
                        | "memory_search"
                        | "memory_read"
                ) || n.starts_with("mcp__cyberchef__")
            })
            .collect();
    }
    let is_ai_sec = key.contains("ai_security") || key.contains("aig") || key.contains("llm");
    let is_recon = key.contains("recon") || key.contains("scout");
    let is_crypto = key.contains("crypto") || key.contains("decoder");
    let is_pwn = key.contains("pwn") || key.contains("reverse");
    let is_web = !is_ai_sec && (key.contains("web") || key.contains("auditor"));

    all_tools
        .into_iter()
        .filter(|t| {
            let n = t["function"]["name"].as_str().unwrap_or("");
            if matches!(
                n,
                "record_wp_step" | "AskUserQuestion" | "deliver_files" | "read_file" | "write_file"
            ) {
                return false;
            }
            if is_ai_sec {
                return n.starts_with("cve_")
                    || n.starts_with("mcp__kali_mcp__")
                    || n.starts_with("mcp__cyberchef__")
                    || n.starts_with("container_")
                    || n.starts_with("mcp__aig")
                    || matches!(
                        n,
                        "mcp_call_server"
                            | "Skill"
                            | "Read"
                            | "Write"
                            | "Edit"
                            | "Grep"
                            | "Glob"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "memory_search"
                            | "memory_read"
                            | "start_background_task"
                            | "check_background_task"
                            | "stop_background_task"
                            | "run_shell"
                            | "report_capability"
                            | "report_finding"
                    );
            }
            if is_crypto {
                return n.starts_with("mcp__cyberchef__")
                    || n.starts_with("container_")
                    || matches!(
                        n,
                        "mcp_call_server"
                            | "Skill"
                            | "Read"
                            | "Write"
                            | "Edit"
                            | "Grep"
                            | "Glob"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "memory_search"
                            | "memory_read"
                            | "start_background_task"
                            | "check_background_task"
                            | "stop_background_task"
                            | "run_shell"
                            | "report_capability"
                            | "report_finding"
                    );
            }
            if is_recon {
                return n.starts_with("mcp__kali_mcp__")
                    || n.starts_with("mcp__cyberchef__")
                    || n.starts_with("cve_")
                    || n.starts_with("container_")
                    || matches!(
                        n,
                        "mcp_call_server"
                            | "Skill"
                            | "Read"
                            | "Write"
                            | "Grep"
                            | "Glob"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "memory_search"
                            | "memory_read"
                            | "start_background_task"
                            | "check_background_task"
                            | "stop_background_task"
                            | "run_shell"
                            | "report_capability"
                            | "report_finding"
                    );
            }
            if is_pwn {
                return n.starts_with("container_")
                    || n.starts_with("mcp__cyberchef__")
                    || n.starts_with("mcp__kali_mcp__")
                    || n.starts_with("cve_")
                    || matches!(
                        n,
                        "mcp_call_server"
                            | "Skill"
                            | "Read"
                            | "Write"
                            | "Edit"
                            | "Grep"
                            | "Glob"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "memory_search"
                            | "memory_read"
                            | "start_background_task"
                            | "check_background_task"
                            | "stop_background_task"
                            | "run_shell"
                            | "report_capability"
                            | "report_finding"
                    );
            }
            if is_web {
                return n.starts_with("mcp__kali_mcp__")
                    || n.starts_with("mcp__cyberchef__")
                    || n.starts_with("cve_")
                    || n.starts_with("container_")
                    || matches!(
                        n,
                        "mcp_call_server"
                            | "Skill"
                            | "Read"
                            | "Write"
                            | "Edit"
                            | "Grep"
                            | "Glob"
                            | "list_dir"
                            | "kb_search"
                            | "kb_read"
                            | "memory_search"
                            | "memory_read"
                            | "start_background_task"
                            | "check_background_task"
                            | "stop_background_task"
                            | "run_shell"
                            | "report_capability"
                            | "report_finding"
                    );
            }
            // Default specialist (exploit_builder / general worker): full MCP + Docker + Skill + KB + core toolset
            n.starts_with("mcp__kali_mcp__")
                || n.starts_with("mcp__cyberchef__")
                || n.starts_with("container_")
                || n.starts_with("cve_")
                || matches!(
                    n,
                    "mcp_call_server"
                        | "Skill"
                        | "Read"
                        | "Write"
                        | "Edit"
                        | "Grep"
                        | "Glob"
                        | "list_dir"
                        | "kb_search"
                        | "kb_read"
                        | "memory_search"
                        | "memory_read"
                        | "start_background_task"
                        | "check_background_task"
                        | "stop_background_task"
                        | "run_shell"
                        | "report_capability"
                        | "report_finding"
                )
        })
        .collect()
}

fn is_parallel_safe_subagent_tool(name: &str) -> bool {
    name.starts_with("mcp__cyberchef__")
        || name.starts_with("cve_")
        || matches!(
            name,
            "mcp__kali_mcp__kali_http_request"
                | "mcp__kali_mcp__kali_web_fingerprint"
                | "mcp__kali_mcp__kali_list_tools"
                | "Read"
                | "read_file"
                | "Glob"
                | "Grep"
                | "list_dir"
                | "kb_search"
                | "kb_read"
                | "kb_list_tree"
                | "memory_search"
                | "memory_read"
                | "start_background_task"
                | "check_background_task"
        )
}

#[allow(clippy::too_many_arguments)]
fn finish_subagent_dispatch_record(
    state: &DesktopState,
    dispatch_id: Option<&str>,
    run_id: &str,
    worker_id: &str,
    role: &str,
    host_env: &str,
    model_id: Option<&str>,
    objective: &str,
    summary: &str,
    evidence_path: Option<&str>,
    steps: &[StepStreamItem],
    duration_ms: i64,
    status: &str,
    bounce_count: u8,
) {
    let final_disp_id = if let Some(did) = dispatch_id {
        if let Ok(orch_store) = GraphStore::open(&state.orchestration_db_path()) {
            let _ = orch_store.complete_dispatch(
                did,
                status,
                &truncate_preview(summary, 400),
                evidence_path,
                duration_ms,
            );
        }
        did.to_string()
    } else {
        let Some(did) = start_subagent_dispatch_record(
            state, run_id, worker_id, role, host_env, model_id, objective,
        ) else {
            return;
        };
        if let Ok(orch_store) = GraphStore::open(&state.orchestration_db_path()) {
            let _ = orch_store.complete_dispatch(
                &did,
                status,
                &truncate_preview(summary, 400),
                evidence_path,
                duration_ms,
            );
        }
        did
    };

    let parts_dir = state.subagent_parts_dir();
    if fs::create_dir_all(&parts_dir).is_ok() {
        let dto = SubagentPartsDto {
            dispatch_id: final_disp_id.clone(),
            worker_id: worker_id.to_string(),
            role: role.to_string(),
            objective: objective.to_string(),
            summary: summary.to_string(),
            evidence_path: evidence_path.map(ToString::to_string),
            bounce_count: bounce_count.min(handler_core::MAX_BOUNCE_COUNT),
            steps: steps.to_vec(),
        };
        if let Ok(json_str) = serde_json::to_string_pretty(&dto) {
            let _ = fs::write(parts_dir.join(format!("{final_disp_id}.json")), json_str);
        }
    }
    state.mark_subagent_dispatch_inactive(&final_disp_id);
    state.emit_subagents_updated(run_id);
}

/// Runs a scoped Worker LLM sub-loop in `scratch/` for MasterWorker or Swarm branches,
/// posting `claim` / `finding` / `blocked` messages to the L3 `agent_messages` mailbox.
#[allow(clippy::too_many_arguments)]
pub async fn run_scoped_worker_subloop<FS>(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    cfg: &GlobalConfig,
    target: &ResolvedLlmTarget,
    host_env: &str,
    worker_id: &str,
    role: &str,
    role_guidance: &str,
    objective: &str,
    core_state_md: &str,
    cancel: &CancellationToken,
    task_started: Instant,
    on_swarm_event: &mut FS,
) -> (String, Vec<StepStreamItem>, Option<String>, handler_core::LaneOutcome)
where
    FS: FnMut(SwarmEvent) + Send,
{
    let sub_started = Instant::now();
    let sub_cancel = cancel.child_token();
    // Resolve the effective worker LLM target up-front: strictly inherits `target` unless
    // `target.route_group` explicitly points to a Handler `DelegentTiered` routing group.
    let worker_target = crate::agent::resolve_soldier_llm_target(state, cfg, target);

    let live_disp_id = start_subagent_dispatch_record(
        state,
        run_id,
        worker_id,
        role,
        host_env,
        Some(&worker_target.model),
        objective,
    );
    let mut disp_guard = SubagentDispatchGuard::new(state, run_id, live_disp_id.clone());
    let bg_task = state.register_background_task(
        run_id,
        &ws.root().display().to_string(),
        &format!("{role}: {}", truncate_preview(objective, 44)),
        "subagent",
        objective,
        live_disp_id
            .as_ref()
            .map(|did| state.subagent_parts_dir().join(format!("{did}.json")).display().to_string()),
        sub_cancel.clone(),
    );

    let claim_msg = AgentMessageRecord::new(
        run_id,
        "commander",
        worker_id,
        "claim",
        json!({ "role": role, "objective": objective }).to_string(),
    );
    {
        let g = store.lock().await;
        let _ = g.post_agent_message(&claim_msg);
    }

    let artifact_index_md = build_workspace_artifact_index(ws, run_id);
    let capabilities_backpack_md = {
        let g = store.lock().await;
        match g.list_session_capabilities(run_id) {
            Ok(caps) if !caps.is_empty() => {
                let lines: Vec<String> = caps
                    .iter()
                    .map(|c| {
                        format!(
                            "- {} **[{}]** `{}` (evidence: `{}`)",
                            kind_icon_prefix(c.kind),
                            c.kind.as_str(),
                            c.label,
                            c.evidence_path
                        )
                    })
                    .collect();
                format!("## Unlocked Capabilities Backpack (Reuse, Do NOT re-discover)\n{}\n", lines.join("\n"))
            }
            _ => String::new(),
        }
    };

    let worker_sys = format!(
        "You are Handler Specialist Subagent `{worker_id}` (role: `{role}`).\n\
         {role_guidance}\n\
         ## High-Speed Execution & Tool Efficiency Discipline (MANDATORY)\n\
         1. **Pick the Fastest Tool**: Use `mcp__kali_mcp__*` for 1-3 quick probes/fingerprint/dirscan/sqlmap, `mcp__cyberchef__*` for decoding/crypto, and `Read`/`Write`/`Edit`/`Glob`/`Grep` for files. Emit independent read-only probes in ONE turn for parallel execution.\n\
         2. **Batch Scripting over HTTP Spam**: NEVER call `kali_http_request` more than 3-4 times in a row for WAF character probing, fuzzing, or multi-payload testing! Immediately write ONE concise Python (`urllib.request`) script under `scratch/` and execute it once via `run_shell` to test 50-500 payloads in <2 seconds.\n\
         3. **Long Scans in Background**: For scans taking >20s (dir fuzzing, nmap, sqlmap), call `start_background_task` so they do not block, and inspect results via `check_background_task`.\n\
         4. **Check Backpack & Artifact Index FIRST**: Review the Unlocked Capabilities Backpack and Existing Workspace Artifact Index below BEFORE calling `Read` so you never re-read identical files or repeat finished probes.\n\
         5. **No Premature Handback**: Execute at least one concrete tool probe (unless strictly read-only Observer) before finishing.\n\
         6. **Structured JSON Handback**: End your final response with a concise factual summary PLUS a fenced JSON block:\n\
         ```json\n\
         {{\"summary\": \"...\", \"capabilities\": [\"...\"], \"evidence_paths\": [\"artifacts/...\"], \"next_hint\": \"...\"}}\n\
         ```\n\
         Workspace root: `{}` (scripts -> `scratch/`, proofs -> `artifacts/`).\n\n{}\n{}\n{}",
        ws.root().display(),
        capabilities_backpack_md,
        artifact_index_md,
        core_state_md
    );

    let mut messages = vec![
        json!({ "role": "system", "content": worker_sys }),
        json!({ "role": "user", "content": objective }),
    ];

    // Reuse connection-pooled HTTP client with the resolved `worker_target`.
    let http = &state.shared_http;

    let all_tools = crate::agent::build_runtime_tools_schema(state);
    let tools = filter_tools_for_specialist(all_tools, worker_id, role);

    let mut worker_steps = Vec::new();
    let mut final_summary = String::new();
    let mut best_evidence: Option<String> = None;
    let mut worker_nudged = false;
    let mut seen_injection_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    for _iter in 0..8usize {
        if sub_cancel.is_cancelled() {
            break;
        }
        // Non-destructively observe mid-run user steering messages so active subagents also adapt immediately.
        let fresh_injections: Vec<String> = state
            .peek_injected_user_messages(run_id)
            .into_iter()
            .filter(|m| seen_injection_ids.insert(m.id.clone()))
            .map(|m| m.content)
            .collect();
        if !fresh_injections.is_empty() {
            messages.push(json!({
                "role": "user",
                "content": format!(
                    "[用户在任务进行中实时补充的信息，请在当前子任务中立即参考调整]\n{}",
                    fresh_injections.join("\n\n")
                ),
            }));
        }
        let mut noop_stream = |_ev: TaskStreamEvent| {};
        let turn_res = match call_openai_compat_stream(
            http,
            &worker_target,
            &messages,
            Some(&tools),
            None,
            run_id,
            task_started,
            &sub_cancel,
            &mut noop_stream,
        )
        .await
        {
            Ok(out) => out,
            Err(err) => {
                if detect_rate_limit_signal(&err) {
                    state.gateway.router.record_rate_limited(
                        &worker_target.provider_id,
                        &format!("{}:{}", worker_target.provider_id, worker_target.model),
                        60,
                    );
                }
                let msg = AgentMessageRecord::new(
                    run_id,
                    worker_id,
                    "commander",
                    "blocked",
                    json!({ "role": role, "error": err }).to_string(),
                );
                let g = store.lock().await;
                let _ = g.post_agent_message(&msg);
                let err_summary = format!("Worker `{worker_id}` error: {err}");
                let elapsed = sub_started.elapsed().as_millis() as u64;
                finish_subagent_dispatch_record(
                    state,
                    live_disp_id.as_deref(),
                    run_id,
                    worker_id,
                    role,
                    host_env,
                    Some(&worker_target.model),
                    objective,
                    &err_summary,
                    best_evidence.as_deref(),
                    &worker_steps,
                    elapsed as i64,
                    "failed",
                    0,
                );
                disp_guard.mark_finished();
                state.finish_background_task(
                    run_id,
                    &bg_task.id,
                    "failed",
                    None,
                    &err_summary,
                    elapsed,
                );
                let now_rfc = chrono::Utc::now().to_rfc3339();
                let _ = g.upsert_lane_outcome(&handler_store::PersistedLaneOutcomeRecord {
                    lane_id: live_disp_id.clone().unwrap_or_else(|| worker_id.to_string()),
                    run_id: run_id.to_string(),
                    agent_id: worker_id.to_string(),
                    parent_agent_id: Some("commander".to_string()),
                    fork_turns: handler_core::enforce_anti_bias_fork_policy(
                        role,
                        handler_core::ForkTurnsPolicy::All,
                    ),
                    lifecycle_state: handler_core::ProcessLifecycleState::Stopped,
                    outcome: handler_core::LaneOutcome::failed(
                        None,
                        err_summary.clone(),
                        Some(err_summary.clone()),
                        best_evidence.iter().cloned().collect(),
                    ),
                    host_kind: Some(host_env.to_string()),
                    permission_ceiling: if role.to_ascii_lowercase().contains("observer") {
                        handler_core::PermissionCeiling::ReadOnly
                    } else {
                        handler_core::PermissionCeiling::from_jev_guard_mode(
                            state.get_effective_jev_guard_mode(run_id),
                        )
                    },
                    ended_at: Some(now_rfc.clone()),
                    last_confirmed_at: now_rfc.clone(),
                    updated_at: now_rfc,
                });
                return (
                    err_summary.clone(),
                    worker_steps,
                    best_evidence.clone(),
                    handler_core::LaneOutcome::failed(
                        None,
                        err_summary.clone(),
                        Some(err_summary),
                        best_evidence.into_iter().collect(),
                    ),
                );
            }
        };

        let (xml_calls, cleaned) = extract_xml_tool_calls(&turn_res.content);
        let calls: Vec<ParsedToolCall> = if !turn_res.tool_calls.is_empty() {
            turn_res.tool_calls
        } else {
            xml_calls
        };

        if calls.is_empty() {
            // Minimum verification loop guard: prevent Worker from returning early with zero executed probes
            if worker_steps.is_empty() && !worker_nudged && !role.eq_ignore_ascii_case("Observer") {
                worker_nudged = true;
                messages.push(json!({ "role": "assistant", "content": turn_res.content }));
                messages.push(json!({
                    "role": "user",
                    "content": "你尚未执行任何实际工具探测或脚本验证，禁止空手交卷。请立即优先调用 MCP/专有工具执行核心探测，取得真实可核验输出后再按结构化 JSON 块交卷。",
                }));
                continue;
            }
            final_summary = if cleaned.is_empty() {
                turn_res.content
            } else {
                cleaned
            };
            break;
        }

        let api_calls: Vec<Value> = calls
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "type": "function",
                    "function": { "name": c.name, "arguments": c.arguments_json }
                })
            })
            .collect();
        messages.push(json!({
            "role": "assistant",
            "content": if cleaned.is_empty() { Value::Null } else { Value::String(cleaned) },
            "tool_calls": api_calls,
        }));

        // Parallel execution for independent read/probe/MCP calls (bounded concurrency = 4) -> 3-5x faster subagents!
        let can_run_parallel =
            calls.len() > 1 && calls.iter().all(|c| is_parallel_safe_subagent_tool(&c.name));
        let mut batch_results: Vec<(String, String, StepStreamItem)> = Vec::with_capacity(calls.len());

        if can_run_parallel {
            let sem = Arc::new(tokio::sync::Semaphore::new(4));
            let mut join_set = JoinSet::new();
            for (idx, call) in calls.iter().cloned().enumerate() {
                let permit_sem = Arc::clone(&sem);
                let st_c = state.clone_lightweight_for_swarm();
                let ws_c = ws.clone();
                let run_c = run_id.to_string();
                let cfg_c = cfg.clone();
                let host_c = host_env.to_string();
                join_set.spawn(async move {
                    let _permit = permit_sem.acquire_owned().await.ok();
                    let mut noop_swarm = |_ev: SwarmEvent| {};
                    let (obs, item) = execute_agent_tool(
                        &st_c,
                        &ws_c,
                        &run_c,
                        &cfg_c,
                        &host_c,
                        &call,
                        &mut noop_swarm,
                    )
                    .await;
                    (idx, call.id, obs, item)
                });
            }
            let mut ordered: Vec<(usize, String, String, StepStreamItem)> = Vec::with_capacity(calls.len());
            while let Some(res) = join_set.join_next().await {
                if let Ok(tuple) = res {
                    ordered.push(tuple);
                }
            }
            ordered.sort_by_key(|(idx, _, _, _)| *idx);
            for (_, call_id, obs, item) in ordered {
                batch_results.push((call_id, obs, item));
            }
        } else {
            for call in &calls {
                if sub_cancel.is_cancelled() {
                    break;
                }
                let (obs, item) = execute_agent_tool(
                    state,
                    ws,
                    run_id,
                    cfg,
                    host_env,
                    call,
                    on_swarm_event,
                )
                .await;
                batch_results.push((call.id.clone(), obs, item));
            }
        }

        for (call_id, obs, item) in batch_results {
            if item.evidence_path.is_some() {
                best_evidence = item.evidence_path.clone();
            }
            let preview_line = format!("[{}] {}", item.title, truncate_preview(&obs, 180));
            worker_steps.push(item);
            messages.push(json!({
                "role": "tool",
                "tool_call_id": call_id,
                "content": truncate_preview(&obs, 3500),
            }));
            state.update_background_task_output(run_id, &bg_task.id, &preview_line);
        }

        update_subagent_live_parts(
            state,
            live_disp_id.as_deref(),
            run_id,
            worker_id,
            role,
            objective,
            best_evidence.as_deref(),
            &worker_steps,
        );
    }

    // Never return a bare "completed N steps" string: synthesize concrete step findings!
    if final_summary.trim().is_empty() {
        if worker_steps.is_empty() {
            final_summary = format!("子智能体 `{worker_id}` ({role}) 已结束（未产生工具输出）。");
        } else {
            let mut lines = vec![format!(
                "### 子智能体 `{worker_id}` ({role}) 执行摘要（共 {} 步）",
                worker_steps.len()
            )];
            for st in worker_steps.iter().rev().take(6).rev() {
                let preview = st
                    .output_preview
                    .as_deref()
                    .map(|p| truncate_preview(p, 260).replace('\n', " "))
                    .unwrap_or_else(|| st.detail.clone());
                lines.push(format!("- **{}**: {}", st.title, preview));
            }
            if let Some(ref ev) = best_evidence {
                lines.push(format!("- 产物路径: `{ev}`"));
            }
            final_summary = lines.join("\n");
        }
    }

    // 200K token context saturation check -> write HandoffSummary in scratch/
    let approx_tok = messages.iter().map(|m| m.to_string().len() / 3).sum::<usize>();
    if approx_tok >= 200_000 {
        let handoff = HandoffSummary {
            previous_worker_id: worker_id.to_string(),
            task_id: run_id.to_string(),
            reason: "200K context saturation rotation".to_string(),
            used_tokens: approx_tok,
            max_ctx: 200_000,
            output_tail: truncate_preview(&final_summary, 1000),
            created_at_ms: handler_swarm::now_epoch_ms(),
        };
        let hp = ws.scratch_dir().join(format!("handoff_{worker_id}.md"));
        let _ = handoff.write_to_file(&hp);
    }

    let finding = AgentMessageRecord::new(
        run_id,
        worker_id,
        "commander",
        "finding",
        json!({
            "role": role,
            "summary": truncate_preview(&final_summary, 1200),
            "evidence_path": best_evidence,
            "steps": worker_steps.len(),
        })
        .to_string(),
    );
    {
        let g = store.lock().await;
        let _ = g.post_agent_message(&finding);
    }

    let final_elapsed = sub_started.elapsed().as_millis() as u64;
    let final_outcome = if sub_cancel.is_cancelled() {
        handler_core::LaneOutcome::cancelled(
            None,
            "worker_cancelled",
            if final_summary.trim().is_empty() { None } else { Some(final_summary.clone()) },
            best_evidence.iter().cloned().collect(),
        )
    } else {
        handler_core::LaneOutcome::succeeded(Some(0), best_evidence.iter().cloned().collect())
    };
    let final_status = if sub_cancel.is_cancelled() {
        "cancelled"
    } else {
        "completed"
    };
    finish_subagent_dispatch_record(
        state,
        live_disp_id.as_deref(),
        run_id,
        worker_id,
        role,
        host_env,
        Some(&worker_target.model),
        objective,
        &final_summary,
        best_evidence.as_deref(),
        &worker_steps,
        final_elapsed as i64,
        final_status,
        0,
    );
    disp_guard.mark_finished();
    state.finish_background_task(
        run_id,
        &bg_task.id,
        final_status,
        final_outcome.exit_code,
        &truncate_preview(&final_summary, 800),
        final_elapsed,
    );
    {
        let now_rfc = chrono::Utc::now().to_rfc3339();
        let g = store.lock().await;
        let _ = g.upsert_lane_outcome(&handler_store::PersistedLaneOutcomeRecord {
            lane_id: live_disp_id.clone().unwrap_or_else(|| worker_id.to_string()),
            run_id: run_id.to_string(),
            agent_id: worker_id.to_string(),
            parent_agent_id: Some("commander".to_string()),
            fork_turns: handler_core::enforce_anti_bias_fork_policy(
                role,
                handler_core::ForkTurnsPolicy::All,
            ),
            lifecycle_state: handler_core::ProcessLifecycleState::Stopped,
            outcome: final_outcome.clone(),
            host_kind: Some(host_env.to_string()),
            permission_ceiling: if role.to_ascii_lowercase().contains("observer") {
                handler_core::PermissionCeiling::ReadOnly
            } else {
                handler_core::PermissionCeiling::from_jev_guard_mode(
                    state.get_effective_jev_guard_mode(run_id),
                )
            },
            ended_at: Some(now_rfc.clone()),
            last_confirmed_at: now_rfc.clone(),
            updated_at: now_rfc,
        });
    }

    (final_summary, worker_steps, best_evidence, final_outcome)
}

#[allow(clippy::too_many_arguments)]
pub fn persist_subagent_dispatch_and_parts(
    state: &DesktopState,
    run_id: &str,
    worker_id: &str,
    role: &str,
    host_env: &str,
    model_id: Option<&str>,
    objective: &str,
    summary: &str,
    evidence_path: Option<&str>,
    steps: &[StepStreamItem],
    duration_ms: i64,
    bounce_count: u8,
) {
    finish_subagent_dispatch_record(
        state,
        None,
        run_id,
        worker_id,
        role,
        host_env,
        model_id,
        objective,
        summary,
        evidence_path,
        steps,
        duration_ms,
        "completed",
        bounce_count,
    );
}

/// Spawns a read-only Observer subagent to audit claims and disk evidence (`MasterWorker`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_observer_audit<FS, FT>(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    cfg: &GlobalConfig,
    target: &ResolvedLlmTarget,
    host_env: &str,
    core_state: &CoreStateBlock,
    target_claim: &str,
    evidence_path: Option<&str>,
    cancel: &CancellationToken,
    task_started: Instant,
    on_swarm_event: &mut FS,
    on_stream_event: &mut FT,
) -> (String, StepStreamItem)
where
    FS: FnMut(SwarmEvent) + Send,
    FT: FnMut(TaskStreamEvent) + Send,
{
    let started = Instant::now();
    on_stream_event(TaskStreamEvent::narration(
        run_id,
        format!("只读 Observer 审计员正在复核结论：{}", truncate_preview(target_claim, 64)),
    ));
    let objective = format!(
        "Read-only Observer Audit:\nClaim: {target_claim}\nEvidence Path: {}\nVerify strictly from existing files without editing or running exploits.",
        evidence_path.unwrap_or("(none)")
    );
    let (summary, sub_steps, ev_opt, outcome) = run_scoped_worker_subloop(
        state,
        ws,
        store,
        run_id,
        cfg,
        target,
        host_env,
        "observer-1",
        "Observer",
        "You are a read-only forensic Observer (fork_turns=none, PermissionCeiling=read_only). Verify claims strictly against disk evidence without editing or running exploits.",
        &objective,
        // H-05 / Anti-Bias (`fork_turns = none`): NEVER pass parent hypotheses/reasoning history into Observer!
        "[Anti-Bias Isolation: fork_turns=none — rely strictly on the raw evidence file(s) specified above.]",
        cancel,
        task_started,
        on_swarm_event,
    )
    .await;
    let _ = core_state;
    // H-04: Preserve true terminal outcome (Failed / Cancelled / TimedOut / Succeeded) — NEVER coerce API failure to `done / exit=0`!
    let status_str = outcome.status.step_status_str().to_string();
    let detail_str = if outcome.status == handler_core::ExecutionStatus::Succeeded {
        format!("完成 {} 步只读核验", sub_steps.len())
    } else {
        format!(
            "只读核验未完成 ({}): {}",
            outcome.status.as_str(),
            outcome
                .termination_reason
                .as_deref()
                .unwrap_or("unknown error")
        )
    };
    let item = StepStreamItem {
        id: format!("obs_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        kind: "subagent:forensics_observer".to_string(),
        title: format!("Observer 审计: {}", truncate_preview(target_claim, 48)),
        detail: detail_str,
        status: Some(status_str),
        output_preview: Some(truncate_preview(&summary, 1800)),
        exit_code: outcome.exit_code,
        verdict_status: None,
        evidence_path: ev_opt,
        elapsed_ms: Some(started.elapsed().as_millis() as u64),
    };
    (summary, item)
}

/// Executes MasterWorker delegation: uses external CLI subagent (`claude`, `codex`, `gemini`, `opencode`, `cyberstrike`)
/// if requested & installed, otherwise routes to a matched Preset Specialist Subagent (`recon_scout`, `web_auditor`,
/// `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_master_worker_delegation<FS, FT>(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    cfg: &GlobalConfig,
    target: &ResolvedLlmTarget,
    host_env: &str,
    selected_subagent: Option<&str>,
    requested_specialist: Option<&str>,
    core_state: &CoreStateBlock,
    objective: &str,
    command_hint: Option<&str>,
    allow_external_cli: bool,
    cancel: &CancellationToken,
    task_started: Instant,
    on_swarm_event: &mut FS,
    on_stream_event: &mut FT,
) -> (String, StepStreamItem)
where
    FS: FnMut(SwarmEvent) + Send,
    FT: FnMut(TaskStreamEvent) + Send,
{
    let started = Instant::now();
    // Explicit tool-call `specialist` overrides default `"follow"`, while user's explicit CLI/preset selection is honored.
    let raw_choice = selected_subagent
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "follow" && *s != "worker-llm")
        .or_else(|| requested_specialist.map(str::trim).filter(|s| !s.is_empty()));

    let (preset_id, preset_label, preset_guidance) =
        resolve_preset_specialist(raw_choice, objective);

    // Module 2 (§3.1) hard gate: external CLIs are strictly restricted to Cluster (Swarm) mode.
    if !allow_external_cli {
        if let Some(choice) = raw_choice {
            let norm_cli = normalize_external_cli_alias(choice);
            let is_known_ext = matches!(
                norm_cli.as_str(),
                "claude" | "codex" | "grok" | "cyberstrike" | "opencode" | "gemini"
            ) || state.detect_external_agents().iter().any(|a| {
                a.id.eq_ignore_ascii_case(&norm_cli)
                    || a.binary.eq_ignore_ascii_case(&norm_cli)
                    || a.label.eq_ignore_ascii_case(choice.trim())
            });
            if is_known_ext {
                let err_msg = format!(
                    "EXTERNAL_AGENT_CLUSTER_ONLY: 外部 CLI Agent `{choice}` 仅允许在集群（Cluster/Swarm）模式下调用；当前模式请委派内置专家（recon_scout / web_auditor / crypto_decoder / pwn_reverse / exploit_builder / forensics_observer / ai_security_auditor）。"
                );
                let step = StepStreamItem {
                    id: format!("mw_ext_blocked_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                    kind: "subagent:delegate_to_worker".to_string(),
                    title: format!("已拒绝外部 CLI `{choice}` (EXTERNAL_AGENT_CLUSTER_ONLY)"),
                    detail: "EXTERNAL_AGENT_CLUSTER_ONLY".to_string(),
                    status: Some("error".to_string()),
                    output_preview: Some(err_msg.clone()),
                    exit_code: None,
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(started.elapsed().as_millis() as u64),
                };
                return (err_msg, step);
            }
        }
    }

    // Check if an installed external CLI agent was requested explicitly (Cluster mode only)
    let installed_cli = if allow_external_cli {
        if let Some(choice) = raw_choice {
            let norm_cli = normalize_external_cli_alias(choice);
            state
                .detect_external_agents()
                .into_iter()
                .find(|a| {
                    a.installed
                        && a.enabled
                        && a.gateway_bound
                        && (a.id.eq_ignore_ascii_case(&norm_cli)
                            || a.binary.eq_ignore_ascii_case(&norm_cli)
                            || a.label.eq_ignore_ascii_case(choice.trim()))
                })
        } else {
            None
        }
    } else {
        None
    };

    let mut external_cli_fallback_note: Option<String> = None;

    if let Some(cli) = installed_cli {
        // Ensure Handler's local gateway routes this external CLI to the active Handler model & primary route!
        state
            .gateway
            .set_active_target(Some(handler_gateway::ActiveUpstreamTarget {
                provider_id: target.provider_id.clone(),
                base_url: target.base_url.clone(),
                api_key: target.api_key.clone(),
                model: target.model.clone(),
                is_local: target.is_local,
            }));
        let cli_display = if cli.label.to_ascii_lowercase().ends_with("cli") {
            cli.label.clone()
        } else {
            format!("{} CLI", cli.label)
        };
        let effective_model_label = cli
            .bound_model
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or(&target.model);
        on_stream_event(TaskStreamEvent::narration(
            run_id,
            format!(
                "主指挥官正在委派外部 CLI 子智能体 `{}`（经 Handler 网关路由至 `{}`）：{}",
                cli_display,
                effective_model_label,
                truncate_preview(objective, 80)
            ),
        ));
        let cli_cancel = cancel.child_token();
        let cli_disp_id = start_subagent_dispatch_record(
            state,
            run_id,
            &cli.id,
            &cli_display,
            &cli.exec_env,
            Some(effective_model_label),
            objective,
        );
        let mut cli_guard = SubagentDispatchGuard::new(state, run_id, cli_disp_id.clone());
        let cli_bg = state.register_background_task(
            run_id,
            &ws.root().display().to_string(),
            &format!("{}: {}", cli_display, truncate_preview(objective, 40)),
            "subagent",
            &format!("{} (CLI @ {} -> {})", cli.binary, cli.exec_env, effective_model_label),
            cli_disp_id
                .as_ref()
                .map(|did| state.subagent_parts_dir().join(format!("{did}.json")).display().to_string()),
            cli_cancel.clone(),
        );
        let ws_root_str = ws.root().display().to_string();
        let wsl_path_hint = handler_runner::win_to_wsl_path(&ws_root_str)
            .ok()
            .filter(|p| p.starts_with('/') && !p.starts_with("/mnt/"))
            .map(|p| format!(" (WSL Linux path: `{p}`; if invoking bash/WSL use `wsl.exe -d {} -- bash -lc '...'`)", cfg.shell.wsl_distro))
            .unwrap_or_default();
        let enabled_mcp_brief: Vec<String> = state
            .load_mcp_v2_servers()
            .into_iter()
            .filter(|m| m.enabled)
            .map(|m| format!("{}({})", m.id, m.last_tool_count))
            .collect();
        let gw_listen_hint = state
            .gateway_listen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let kb_dir_hint = state.handler_home().join("kb").display().to_string();
        let skills_dir_hint = state.skills_dir.display().to_string();
        let full_prompt = format!(
            "{}\n\n## Autonomous External Subagent Deep-Dive Assignment\nObjective: {}\n{}\nWorkspace root: `{}`{}\n\n### Available Handler Local Arsenal\n- **Handler Unified MCP Router**: `http://{}/mcp` (JSON-RPC 2.0 `tools/list` & `tools/call`; enabled MCPs: {})\n- **WSL2 Kali Toolchain**: `wsl.exe -d {} -- bash -lc '<cmd>'` (nmap/ffuf/feroxbuster/nuclei/httpx/katana/sqlmap/gdb/radare2/binwalk/tshark/zsteg/one_gadget/hydra/john/impacket/nxc/pwntools/pycryptodome/gmpy2)\n- **Docker Workbench**: Local Docker CLI available for isolated toolchains (pwn-toolchain, misc-forensics, sagemath, cyberchef-mcp_v4, playwright)\n- **Handler Skills & Knowledge Base**: Skills at `{}` | Knowledge Base at `{}` (read relevant playbooks/writeups before guessing)\n\n### Deep-Dive & Zero-Schrödinger JEV Contract\n- You have up to **480 seconds (8 minutes)** to drive this attack line all the way to a **JEV-verifiable conclusion**.\n- Do NOT quit early after a superficial check: test multiple hypotheses, combine batch probes in Python scripts, invoke local Kali/Docker/MCP tools as needed, and verify every claim with real execution output.\n- **Zero-Schrödinger Rule**: Never guess or fabricate findings, flags, or tool outputs. Write reproducible PoCs/evidence logs under `artifacts/` and return concrete observed evidence (`Confirmed` with PoC/Diff/Flag, or `Refuted` with solid negative proof).",
            core_state.render_prompt_markdown(),
            objective,
            command_hint
                .map(|h| format!("Suggested command: {h}"))
                .unwrap_or_default(),
            ws_root_str,
            wsl_path_hint,
            gw_listen_hint,
            enabled_mcp_brief.join(", "),
            cfg.shell.wsl_distro,
            skills_dir_hint,
            kb_dir_hint,
        );
        on_swarm_event(SwarmEvent::WorkerStarted {
            worker_id: cli.id.clone(),
            task_id: run_id.to_string(),
            adapter: cli.binary.clone(),
            exec_env: if cli.exec_env == "wsl_kali" {
                handler_swarm::ExecEnv::WslKali
            } else {
                handler_swarm::ExecEnv::Host
            },
        });
        let live_state_clone = state.clone_lightweight_for_swarm();
        let live_did = cli_disp_id.clone();
        let live_run_id = run_id.to_string();
        let live_wid = cli.id.clone();
        let live_role = cli_display.clone();
        let live_obj = objective.to_string();
        let live_steps_acc = Arc::new(std::sync::Mutex::new(Vec::<StepStreamItem>::new()));
        let live_steps_cb = Arc::clone(&live_steps_acc);
        let dispatch_outcome = tokio::select! {
            _ = cli_cancel.cancelled() => Err(anyhow::anyhow!("外部 CLI 子智能体已被用户中断")),
            res = state.dispatch_to_agent_streaming(
                &cli.id,
                &full_prompt,
                Some(ws.root()),
                cli.bound_model.as_deref(),
                480,
                move |step| {
                    let snapshot = {
                        let mut g = live_steps_cb.lock().unwrap_or_else(|e| e.into_inner());
                        g.push(step);
                        g.clone()
                    };
                    update_subagent_live_parts(
                        &live_state_clone,
                        live_did.as_deref(),
                        &live_run_id,
                        &live_wid,
                        &live_role,
                        &live_obj,
                        None,
                        &snapshot,
                    );
                },
            ) => res,
        };
        match dispatch_outcome {
            Ok(res) if res.used_live_cli => {
                let trimmed_out = res.output.trim();
                let outcome = res.lane_outcome.clone().unwrap_or_else(|| {
                    if res.exit_code == Some(0) {
                        handler_core::LaneOutcome::succeeded(res.exit_code, Vec::new())
                    } else {
                        handler_core::LaneOutcome::failed(
                            res.exit_code,
                            "external cli non-zero exit",
                            Some(trimmed_out.to_string()),
                            Vec::new(),
                        )
                    }
                });
                let looks_like_cli_error = trimmed_out.is_empty()
                    || trimmed_out.chars().count() < 12
                    || trimmed_out.starts_with("Error: Session not found")
                    || trimmed_out.starts_with("调用 `");
                // H-04 hard rule: TimedOut or non-zero exit is NEVER counted as succeeded regardless of summary length!
                let succeeded_with_conclusion = outcome.status
                    == handler_core::ExecutionStatus::Succeeded
                    && res.exit_code == Some(0)
                    && !looks_like_cli_error;
                let elapsed = started.elapsed().as_millis() as u64;

                if outcome.status == handler_core::ExecutionStatus::TimedOut {
                    let unique_tag = cli_disp_id
                        .as_deref()
                        .and_then(|s| s.rsplit('_').next())
                        .unwrap_or("timeout");
                    let ev_path = ws
                        .run_artifacts_dir(run_id)
                        .join(format!("worker_{}_{}_partial.log", cli.id, unique_tag));
                    let _ = fs::create_dir_all(ws.run_artifacts_dir(run_id));
                    let partial_body = outcome
                        .partial_output
                        .as_deref()
                        .unwrap_or(trimmed_out);
                    let _ = fs::write(&ev_path, partial_body);
                    let ev_str = ev_path.display().to_string();
                    let recorded_steps = if !res.steps.is_empty() {
                        res.steps.clone()
                    } else {
                        live_steps_acc.lock().unwrap_or_else(|e| e.into_inner()).clone()
                    };
                    let item = StepStreamItem {
                        id: format!("mw_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                        kind: format!("subagent:{}", cli.id),
                        title: format!("{}: {} (超时·保留部分输出)", cli_display, truncate_preview(objective, 40)),
                        detail: format!(
                            "timed_out · exit=未知 · {} 步 · {}",
                            recorded_steps.len(),
                            cli.exec_env
                        ),
                        status: Some("timed_out".to_string()),
                        output_preview: Some(truncate_preview(partial_body, 1800)),
                        exit_code: None,
                        verdict_status: None,
                        evidence_path: Some(ev_str.clone()),
                        elapsed_ms: Some(elapsed),
                    };
                    finish_subagent_dispatch_record(
                        state,
                        cli_disp_id.as_deref(),
                        run_id,
                        &cli.id,
                        &cli_display,
                        &cli.exec_env,
                        Some(effective_model_label),
                        objective,
                        partial_body,
                        Some(&ev_str),
                        &recorded_steps,
                        elapsed as i64,
                        "timed_out",
                        0,
                    );
                    cli_guard.mark_finished();
                    state.finish_background_task(
                        run_id,
                        &cli_bg.id,
                        "timed_out",
                        None,
                        &truncate_preview(partial_body, 800),
                        elapsed,
                    );
                    {
                        let now_rfc = chrono::Utc::now().to_rfc3339();
                        let g = store.lock().await;
                        let _ = g.upsert_lane_outcome(&handler_store::PersistedLaneOutcomeRecord {
                            lane_id: cli_disp_id.clone().unwrap_or_else(|| cli.id.clone()),
                            run_id: run_id.to_string(),
                            agent_id: cli.id.clone(),
                            parent_agent_id: Some("commander".to_string()),
                            fork_turns: handler_core::ForkTurnsPolicy::All,
                            lifecycle_state: res
                                .termination_record
                                .as_ref()
                                .map(|t| t.state)
                                .unwrap_or(handler_core::ProcessLifecycleState::Stopped),
                            outcome: handler_core::LaneOutcome::timed_out(
                                outcome
                                    .termination_reason
                                    .unwrap_or_else(|| "external_cli_timed_out".to_string()),
                                Some(partial_body.to_string()),
                                vec![ev_str.clone()],
                            ),
                            host_kind: Some(cli.exec_env.clone()),
                            permission_ceiling: handler_core::PermissionCeiling::from_jev_guard_mode(
                                state.get_effective_jev_guard_mode(run_id),
                            ),
                            ended_at: Some(now_rfc.clone()),
                            last_confirmed_at: now_rfc.clone(),
                            updated_at: now_rfc,
                        });
                    }
                    return (
                        format!(
                            "External subagent `{cli_display}` TIMED OUT (exit_code=unknown; NOT counted as succeeded). Preserved partial output:\n{partial_body}\nPartial artifact: {ev_str}"
                        ),
                        item,
                    );
                }

                if succeeded_with_conclusion {
                    let unique_tag = cli_disp_id
                        .as_deref()
                        .and_then(|s| s.rsplit('_').next())
                        .unwrap_or("run");
                    let ev_path = ws
                        .run_artifacts_dir(run_id)
                        .join(format!("worker_{}_{}.log", cli.id, unique_tag));
                    let _ = fs::create_dir_all(ws.run_artifacts_dir(run_id));
                    let _ = fs::write(&ev_path, trimmed_out);
                    let ev_str = ev_path.display().to_string();
                    let materialized = materialize_requested_artifacts(ws, objective, trimmed_out);

                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: cli.id.clone(),
                        task_id: run_id.to_string(),
                        chunk: format!("[{cli_display}]\n{}", truncate_preview(trimmed_out, 2400)),
                    });

                    let msg = AgentMessageRecord::new(
                        run_id,
                        &cli.id,
                        "commander",
                        "finding",
                        json!({ "summary": truncate_preview(trimmed_out, 1000), "evidence_path": ev_str }).to_string(),
                    );
                    let _ = store.lock().await.post_agent_message(&msg);

                    let recorded_steps = if !res.steps.is_empty() {
                        res.steps.clone()
                    } else {
                        live_steps_acc.lock().unwrap_or_else(|e| e.into_inner()).clone()
                    };
                    let step_count = recorded_steps.len().max(1);
                    let item = StepStreamItem {
                        id: format!("mw_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                        kind: format!("subagent:{}", cli.id),
                        title: format!("{}: {}", cli_display, truncate_preview(objective, 48)),
                        detail: format!("exit=0 · {} 步 · {} · {}", step_count, cli.exec_env, res.gateway_endpoint),
                        status: Some("done".to_string()),
                        output_preview: Some(truncate_preview(trimmed_out, 1800)),
                        exit_code: res.exit_code,
                        verdict_status: None,
                        evidence_path: Some(ev_str.clone()),
                        elapsed_ms: Some(elapsed),
                    };
                    let steps_for_record: Vec<StepStreamItem> = if recorded_steps.is_empty() {
                        vec![item.clone()]
                    } else {
                        recorded_steps
                    };
                    finish_subagent_dispatch_record(
                        state,
                        cli_disp_id.as_deref(),
                        run_id,
                        &cli.id,
                        &cli_display,
                        &cli.exec_env,
                        Some(effective_model_label),
                        objective,
                        trimmed_out,
                        Some(&ev_str),
                        &steps_for_record,
                        elapsed as i64,
                        "completed",
                        0,
                    );
                    cli_guard.mark_finished();
                    state.finish_background_task(
                        run_id,
                        &cli_bg.id,
                        "completed",
                        res.exit_code,
                        &truncate_preview(trimmed_out, 800),
                        elapsed,
                    );
                    let extra_files = if materialized.is_empty() {
                        String::new()
                    } else {
                        format!("\nMaterialized files: {}", materialized.join(", "))
                    };
                    return (format!("External subagent `{cli_display}` conclusion ({step_count} steps):\n{trimmed_out}\nArtifact: {ev_str}{extra_files}"), item);
                } else {
                    // External CLI returned empty output or non-zero exit: record diagnostic & auto-fallback to builtin specialist so a real conclusion is ALWAYS produced!
                    let diag = if trimmed_out.is_empty() {
                        format!("外部 CLI `{cli_display}` 退出码 {:?} 且未产出有效结论（空输出），自动由内置专家 `{preset_label}` 接力完成。", res.exit_code)
                    } else {
                        format!(
                            "外部 CLI `{cli_display}` 未产出有效结论（exit={:?}: {}），自动由内置专家 `{preset_label}` 接力完成。",
                            res.exit_code,
                            truncate_preview(trimmed_out, 180)
                        )
                    };
                    let failed_steps = if !res.steps.is_empty() {
                        res.steps.clone()
                    } else {
                        live_steps_acc.lock().unwrap_or_else(|e| e.into_inner()).clone()
                    };
                    finish_subagent_dispatch_record(
                        state,
                        cli_disp_id.as_deref(),
                        run_id,
                        &cli.id,
                        &cli_display,
                        &cli.exec_env,
                        Some(effective_model_label),
                        objective,
                        &diag,
                        None,
                        &failed_steps,
                        elapsed as i64,
                        "failed",
                        0,
                    );
                    cli_guard.mark_finished();
                    state.finish_background_task(
                        run_id,
                        &cli_bg.id,
                        "failed",
                        res.exit_code.or(Some(1)),
                        &diag,
                        elapsed,
                    );
                    external_cli_fallback_note = Some(diag);
                }
            }
            Err(e) if cli_cancel.is_cancelled() => {
                let elapsed = started.elapsed().as_millis() as u64;
                let msg = e.to_string();
                let item = StepStreamItem {
                    id: format!("mw_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                    kind: format!("subagent:{}", cli.id),
                    title: format!("{}: {} (已中断)", cli_display, truncate_preview(objective, 44)),
                    detail: "stopped".to_string(),
                    status: Some("error".to_string()),
                    output_preview: Some(msg.clone()),
                    exit_code: None,
                    verdict_status: None,
                    evidence_path: None,
                    elapsed_ms: Some(elapsed),
                };
                finish_subagent_dispatch_record(
                    state,
                    cli_disp_id.as_deref(),
                    run_id,
                    &cli.id,
                    &cli_display,
                    &cli.exec_env,
                    cli.bound_model.as_deref().or(Some(&cli.binary)),
                    objective,
                    &msg,
                    None,
                    std::slice::from_ref(&item),
                    elapsed as i64,
                    "stopped",
                    0,
                );
                cli_guard.mark_finished();
                state.finish_background_task(run_id, &cli_bg.id, "stopped", None, &msg, elapsed);
                return (msg, item);
            }
            _ => {
                let elapsed = started.elapsed().as_millis() as u64;
                let fallback_note = format!("外部 CLI `{cli_display}` 不可用，已自动回退至内置专家 `{preset_label}` 接力完成。");
                finish_subagent_dispatch_record(
                    state,
                    cli_disp_id.as_deref(),
                    run_id,
                    &cli.id,
                    &cli_display,
                    &cli.exec_env,
                    cli.bound_model.as_deref().or(Some(&cli.binary)),
                    objective,
                    &fallback_note,
                    None,
                    &[],
                    elapsed as i64,
                    "failed",
                    0,
                );
                cli_guard.mark_finished();
                state.finish_background_task(run_id, &cli_bg.id, "failed", Some(1), &fallback_note, elapsed);
                external_cli_fallback_note = Some(fallback_note);
            }
        }
    }

    on_stream_event(TaskStreamEvent::narration(
        run_id,
        format!("主指挥官正在委派专业子智能体 `{preset_label}`：{}", truncate_preview(objective, 80)),
    ));

    let prompt_with_hint = match command_hint {
        Some(h) if !h.trim().is_empty() => format!("{objective}\nSuggested starting probe: {h}"),
        _ => objective.to_string(),
    };
    let (mut summary, sub_steps, ev_opt, sub_outcome) = run_scoped_worker_subloop(
        state,
        ws,
        store,
        run_id,
        cfg,
        target,
        host_env,
        preset_id,
        preset_label,
        preset_guidance,
        &prompt_with_hint,
        &core_state.render_prompt_markdown(),
        cancel,
        task_started,
        on_swarm_event,
    )
    .await;
    if let Some(note) = external_cli_fallback_note {
        summary = format!("> {note}\n\n{summary}");
    }

    let item = StepStreamItem {
        id: format!("mw_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        kind: format!("subagent:{preset_id}"),
        title: format!("{preset_label}: {}", truncate_preview(objective, 48)),
        detail: if sub_outcome.status == handler_core::ExecutionStatus::Succeeded {
            format!("完成 {} 步取证", sub_steps.len())
        } else {
            format!(
                "执行未完成 ({}) · {} 步",
                sub_outcome.status.as_str(),
                sub_steps.len()
            )
        },
        status: Some(sub_outcome.status.step_status_str().to_string()),
        output_preview: Some(truncate_preview(&summary, 1800)),
        exit_code: sub_outcome.exit_code,
        verdict_status: None,
        evidence_path: ev_opt.clone(),
        elapsed_ms: Some(started.elapsed().as_millis() as u64),
    };
    (summary, item)
}

/// Executes Swarm parallel legion with Watchdog crash recovery (<5s restart) and L3 AgentMailbox.
#[allow(clippy::too_many_arguments)]
pub async fn execute_swarm_legion<FS, FT>(
    state: &DesktopState,
    ws: &Workspace,
    store: &Arc<Mutex<GraphStore>>,
    run_id: &str,
    cfg: &GlobalConfig,
    target: &ResolvedLlmTarget,
    host_env: &str,
    core_state: &CoreStateBlock,
    branches: Vec<(String, String)>,
    cancel: &CancellationToken,
    task_started: Instant,
    on_swarm_event: &mut FS,
    on_stream_event: &mut FT,
) -> (String, Vec<StepStreamItem>)
where
    FS: FnMut(SwarmEvent) + Send,
    FT: FnMut(TaskStreamEvent) + Send,
{
    const MAX_SWARM_BATCH: usize = 16;
    let max_conc = state
        .general_settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .max_concurrency
        .clamp(1, MAX_SWARM_BATCH);

    // Speculative Fan-Out Visited Surface Cache: deduplicate `(method, normalized_endpoint, hypothesis_key)`
    let visited_cache = handler_swarm::VisitedSurfaceCache::new();
    let mut deduped_branches = Vec::with_capacity(branches.len());
    let mut skipped_dups = 0usize;
    for (role, obj) in branches.into_iter().take(MAX_SWARM_BATCH) {
        let (method, endpoint, hyp) = extract_surface_dedup_tuple(&obj);
        if visited_cache.try_claim(&method, &endpoint, &hyp) {
            deduped_branches.push((role, obj));
        } else {
            skipped_dups += 1;
        }
    }
    let active_branches = deduped_branches;
    let branch_total = active_branches.len();
    let dup_note = if skipped_dups > 0 {
        format!("，已自动去重跳过 {skipped_dups} 个重复接口分支")
    } else {
        String::new()
    };
    on_stream_event(TaskStreamEvent::narration(
        run_id,
        format!(
            "Swarm 集群模式已拉起 {branch_total} 个并行专家 Worker 分支（并发窗口 {max_conc}，上限 16，已启用全局去重与首胜早停{dup_note}）..."
        ),
    ));

    enum LegionUiEvent {
        Swarm(SwarmEvent),
        Stream(TaskStreamEvent),
    }

    let state_clone = state.clone_lightweight_for_swarm();
    let sem = Arc::new(tokio::sync::Semaphore::new(max_conc));
    let wave_cancel = cancel.child_token();
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<LegionUiEvent>();
    let mut set = JoinSet::new();
    let core_md = core_state.render_prompt_markdown();

    for (idx, (role, obj)) in active_branches.into_iter().enumerate() {
        let worker_id = format!("swarm-{}-{}", role.to_ascii_lowercase(), idx + 1);
        let permit_sem = Arc::clone(&sem);
        let tx_branch = ev_tx.clone();
        let st = state_clone.clone_lightweight_for_swarm();
        let ws_c = ws.clone();
        let store_c = Arc::clone(store);
        let run_c = run_id.to_string();
        let cfg_c = cfg.clone();
        let tgt_c = target.clone();
        let host_c = host_env.to_string();
        let core_c = core_md.clone();
        let cancel_c = wave_cancel.child_token();
        let core_block_c = core_state.clone();

        set.spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok();
            let started = Instant::now();
            if cancel_c.is_cancelled() {
                return (
                    idx,
                    worker_id,
                    "recon_scout".to_string(),
                    role,
                    obj,
                    "任务已被用户中断。".to_string(),
                    0usize,
                    None,
                    "error".to_string(),
                    None,
                    0u64,
                );
            }

            let mut swarm_tx = {
                let t = tx_branch.clone();
                move |ev: SwarmEvent| {
                    let _ = t.send(LegionUiEvent::Swarm(ev));
                }
            };
            let mut stream_tx = {
                let t = tx_branch.clone();
                move |ev: TaskStreamEvent| {
                    let _ = t.send(LegionUiEvent::Stream(ev));
                }
            };

            swarm_tx(SwarmEvent::WorkerStarted {
                worker_id: worker_id.clone(),
                task_id: run_c.clone(),
                adapter: format!("{}/{}", tgt_c.provider_id, tgt_c.model),
                exec_env: if host_c == "wsl_kali" {
                    handler_swarm::ExecEnv::WslKali
                } else {
                    handler_swarm::ExecEnv::NativeApi
                },
            });

            // If this Swarm branch requests an installed external CLI (e.g. `grok`, `codex`, `claude`, `cyberstrike`), execute via external CLI with alias normalization & live streaming steps!
            let norm_role = normalize_external_cli_alias(&role);
            let matched_cli = list_available_external_cli_agents(&st)
                .into_iter()
                .find(|(cid, clabel, _)| {
                    cid.eq_ignore_ascii_case(&norm_role)
                        || cid.eq_ignore_ascii_case(role.trim())
                        || clabel.eq_ignore_ascii_case(role.trim())
                });
            if let Some((cid, clabel, _)) = matched_cli {
                let (summary, item) = execute_master_worker_delegation(
                    &st,
                    &ws_c,
                    &store_c,
                    &run_c,
                    &cfg_c,
                    &tgt_c,
                    &host_c,
                    None,
                    Some(&cid),
                    &core_block_c,
                    &obj,
                    None,
                    true,
                    &cancel_c,
                    task_started,
                    &mut swarm_tx,
                    &mut stream_tx,
                )
                .await;
                let st_str = item.status.unwrap_or_else(|| "done".to_string());
                return (
                    idx,
                    worker_id,
                    cid,
                    clabel,
                    obj,
                    summary,
                    1usize,
                    item.evidence_path,
                    st_str,
                    item.exit_code,
                    started.elapsed().as_millis() as u64,
                );
            }

            let (preset_id, preset_label, preset_guidance) =
                resolve_preset_specialist(Some(&role), &obj);
            let (mut summary, mut steps, mut ev, mut branch_outcome) = run_scoped_worker_subloop(
                &st,
                &ws_c,
                &store_c,
                &run_c,
                &cfg_c,
                &tgt_c,
                &host_c,
                &worker_id,
                preset_label,
                preset_guidance,
                &obj,
                &core_c,
                &cancel_c,
                task_started,
                &mut swarm_tx,
            )
            .await;

            // Watchdog fast crash recovery (< 5s restart with HandoffSummary) if worker returned error with 0 steps
            if steps.is_empty()
                && branch_outcome.status == handler_core::ExecutionStatus::Failed
                && !cancel_c.is_cancelled()
            {
                let handoff = HandoffSummary {
                    previous_worker_id: worker_id.clone(),
                    task_id: run_c.clone(),
                    reason: "Watchdog crash recovery restart".to_string(),
                    used_tokens: 0,
                    max_ctx: 128_000,
                    output_tail: summary.clone(),
                    created_at_ms: handler_swarm::now_epoch_ms(),
                };
                let hp = ws_c.scratch_dir().join(format!("watchdog_{worker_id}.md"));
                let _ = handoff.write_to_file(&hp);
                let retry_obj = format!("{obj}\n(Watchdog restarted clean worker; previous error: {summary})");
                let retry = run_scoped_worker_subloop(
                    &st,
                    &ws_c,
                    &store_c,
                    &run_c,
                    &cfg_c,
                    &tgt_c,
                    &host_c,
                    &format!("{worker_id}-r1"),
                    preset_label,
                    preset_guidance,
                    &retry_obj,
                    &core_c,
                    &cancel_c,
                    task_started,
                    &mut swarm_tx,
                )
                .await;
                summary = retry.0;
                steps = retry.1;
                if retry.2.is_some() {
                    ev = retry.2;
                }
                branch_outcome = retry.3;
            }

            // Auto-materialize any `artifacts/...` or `scratch/...` path requested in the branch objective
            // so the Commander never hits `read_file` NotFound right after Swarm completion.
            let _ = materialize_requested_artifacts(&ws_c, &obj, &summary);

            (
                idx,
                worker_id,
                preset_id.to_string(),
                preset_label.to_string(),
                obj,
                summary,
                steps.len(),
                ev,
                branch_outcome.status.step_status_str().to_string(),
                branch_outcome.exit_code,
                started.elapsed().as_millis() as u64,
            )
        });
    }
    drop(ev_tx);

    let mut ordered_results = Vec::with_capacity(branch_total);
    let mut rx_open = true;
    let mut early_wrap_up_triggered = false;
    loop {
        if !rx_open && set.is_empty() {
            break;
        }
        tokio::select! {
            maybe_ev = ev_rx.recv(), if rx_open => {
                match maybe_ev {
                    Some(LegionUiEvent::Swarm(ev)) => on_swarm_event(ev),
                    Some(LegionUiEvent::Stream(ev)) => on_stream_event(ev),
                    None => { rx_open = false; }
                }
            }
            maybe_res = set.join_next(), if !set.is_empty() => {
                if let Some(Ok(res)) = maybe_res {
                    let (_, ref wid, _, ref role, ref obj, ref summary, _, ref ev_path, _, _, _) = res;
                    on_swarm_event(SwarmEvent::WorkerOutput {
                        worker_id: wid.clone(),
                        task_id: run_id.to_string(),
                        chunk: format!("[Swarm {role}] {}\n{}", truncate_preview(obj, 80), truncate_preview(summary, 1200)),
                    });
                    // First-Confirmed-Wins: broadcast early_wrap_up when a branch confirms Flag / target goal
                    if !early_wrap_up_triggered && branch_total >= 2 && is_first_confirmed_win(summary, ev_path.as_deref()) {
                        early_wrap_up_triggered = true;
                        let reason = format!("分支 `{wid}` ({role}) 已确认命中核心目标/Flag，触发首胜早停信号让其余冗余探索分支收尾交卷。");
                        on_swarm_event(SwarmEvent::EarlyWrapUpBroadcast {
                            run_id: run_id.to_string(),
                            winning_worker_id: wid.clone(),
                            reason: reason.clone(),
                        });
                        on_stream_event(TaskStreamEvent::narration(run_id, reason));
                        wave_cancel.cancel();
                    }
                    ordered_results.push(res);
                }
            }
        }
    }
    while let Ok(ev) = ev_rx.try_recv() {
        match ev {
            LegionUiEvent::Swarm(e) => on_swarm_event(e),
            LegionUiEvent::Stream(e) => on_stream_event(e),
        }
    }
    ordered_results.sort_by_key(|r| r.0);

    // H-04: Honest breakdown of terminal statuses across all cluster branches (never hardcoded success count).
    let statuses: Vec<handler_core::ExecutionStatus> = ordered_results
        .iter()
        .map(|r| {
            handler_core::ExecutionStatus::parse(&r.8)
                .unwrap_or(handler_core::ExecutionStatus::Unknown)
        })
        .collect();
    let outcome_counts = handler_core::LaneOutcomeCounts::from_statuses(statuses.iter());

    let mut aggregated = vec![format!(
        "## 集群终态汇总（共 {} 路：{}）\n",
        outcome_counts.total(),
        outcome_counts.format_zh_summary()
    )];
    let mut items = Vec::with_capacity(ordered_results.len());
    for (_, wid, preset_id, role, obj, summary, step_cnt, ev, st_str, exit_code, ms) in ordered_results {
        let exit_disp = exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "未知".to_string());
        items.push(StepStreamItem {
            id: wid.clone(),
            kind: format!("subagent:{preset_id}"),
            title: format!("[{role}] {}", truncate_preview(&obj, 46)),
            detail: format!("{st_str} · exit={exit_disp} · {step_cnt} 步 · {ms}ms"),
            status: Some(st_str.clone()),
            output_preview: Some(truncate_preview(&summary, 1800)),
            exit_code,
            verdict_status: None,
            evidence_path: ev.clone(),
            elapsed_ms: Some(ms),
        });
        aggregated.push(format!(
            "### Worker `{wid}` ({role}) [status={st_str}, exit_code={exit_disp}]\n- Objective: {obj}\n- Evidence: {}\n- Summary:\n{summary}\n",
            ev.as_deref().unwrap_or("none")
        ));
    }

    (aggregated.join("\n"), items)
}

/// Extracts `(method, normalized_endpoint, hypothesis_key)` from a branch objective for Visited Surface Cache deduplication.
pub(crate) fn extract_surface_dedup_tuple(objective: &str) -> (String, String, String) {
    let upper = objective.to_ascii_uppercase();
    let method = ["POST", "PUT", "DELETE", "PATCH", "GET", "OPTIONS", "HEAD"]
        .iter()
        .find(|m| {
            upper.starts_with(*m)
                || upper.contains(&format!(" {m} "))
                || upper.contains(&format!("`{m}"))
        })
        .copied()
        .unwrap_or("ANY")
        .to_string();

    let endpoint = objective
        .split_whitespace()
        .find_map(|tok| {
            let clean = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
            if clean.starts_with("http://") || clean.starts_with("https://") || (clean.starts_with('/') && clean.len() > 1) {
                let no_query = clean.split('?').next().unwrap_or(clean);
                let trimmed = no_query.trim_end_matches('/');
                Some(if trimmed.is_empty() { "/" } else { trimmed }.to_ascii_lowercase())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "general".to_string());

    let hyp: String = objective
        .to_ascii_lowercase()
        .split_whitespace()
        .take(12)
        .collect::<Vec<_>>()
        .join(" ");
    (method, endpoint, hyp)
}

/// Detects whether a Swarm branch output represents a confirmed high-confidence goal hit (e.g., Flag / Confirmed JEV finding)
/// suitable for broadcasting `early_wrap_up` to redundant sibling exploration branches.
fn is_first_confirmed_win(summary: &str, evidence_path: Option<&str>) -> bool {
    if summary.trim().len() < 12 {
        return false;
    }
    let low = summary.to_ascii_lowercase();
    let has_flag_pattern = (low.contains("flag{") || low.contains("ctf{") || low.contains("handler{"))
        && !low.contains("flag{...")
        && !low.contains("flag{example");
    let has_confirmed_goal = (low.contains("early_wrap_up") || low.contains("verdict: confirmed") || low.contains("[confirmed]"))
        && evidence_path.is_some();
    has_flag_pattern || has_confirmed_goal
}
