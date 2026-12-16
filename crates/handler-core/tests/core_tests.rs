use std::fs;
use std::path::PathBuf;

use handler_core::{
    is_wsl_unc_path, resolve_host_path_for_os, CoreError, GlobalConfig, JudgeBackendConfig,
    JudgeSource, LocalJudgeProtocol, RoutingStrategy, RunMode, SecretRef, SkillRegistry, Verdict,
    VerdictStatus, Workspace,
};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root should resolve")
}

#[test]
fn workspace_init_open_duplicate_and_isolation() {
    let temp = TempDir::new().expect("create temp dir");
    let ws_a = Workspace::init(temp.path(), "ctf-web-01").expect("init ws_a");
    let ws_b = Workspace::init(temp.path(), "ctf_pwn_02").expect("init ws_b");

    assert!(ws_a.config_path().is_file());
    assert!(ws_a.graph_dir().is_dir());
    assert!(ws_a.artifacts_dir().is_dir());
    assert!(ws_a.scratch_dir().is_dir());
    assert!(ws_a.reports_dir().is_dir());
    assert_eq!(ws_a.config().project_slug, "ctf-web-01");
    assert_ne!(ws_a.root(), ws_b.root());
    assert_ne!(ws_a.graph_db_path(), ws_b.graph_db_path());

    // Duplicate initialization must fail.
    let dup = Workspace::init(temp.path(), "ctf-web-01");
    assert!(matches!(dup, Err(CoreError::WorkspaceAlreadyExists(_))));

    // Opening existing workspace succeeds and restores config.
    let reopened = Workspace::open(ws_a.root()).expect("reopen ws_a");
    assert_eq!(reopened.config().project_slug, "ctf-web-01");

    // Invalid slugs must be rejected.
    for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad slug"] {
        let err = Workspace::init(temp.path(), bad);
        assert!(
            matches!(err, Err(CoreError::InvalidProjectSlug(_))),
            "expected InvalidProjectSlug for '{bad}'"
        );
    }
}

#[test]
fn verdict_roundtrip_and_validation() {
    let confirmed = Verdict::Confirmed {
        confidence: 0.96,
        source: JudgeSource::HardGate,
        summary: "Boolean SQLi diff verified".to_string(),
        evidence_path: "artifacts/run_1/act_002_diff.json".to_string(),
    };
    confirmed.validate().expect("valid confirmed verdict");
    assert_eq!(confirmed.status(), VerdictStatus::Confirmed);
    assert!(confirmed.is_confirmed());

    let json = serde_json::to_string(&confirmed).expect("serialize verdict");
    let decoded: Verdict = serde_json::from_str(&json).expect("deserialize verdict");
    assert_eq!(decoded, confirmed);

    let invalid_confirmed = Verdict::Confirmed {
        confidence: 1.0,
        source: JudgeSource::HardGate,
        summary: "Missing evidence".to_string(),
        evidence_path: "   ".to_string(),
    };
    assert!(matches!(
        invalid_confirmed.validate(),
        Err(CoreError::InvalidVerdict(_))
    ));

    let invalid_conf = Verdict::NeedsVerify {
        confidence: 1.5,
        next_probe_hint: "Re-run with time-based probe".to_string(),
    };
    assert!(matches!(
        invalid_conf.validate(),
        Err(CoreError::InvalidVerdict(_))
    ));
}

#[test]
fn skill_registry_handles_crlf_lf_scripts_and_duplicates() {
    let temp = TempDir::new().expect("create temp dir");

    let skill_one = temp.path().join("web/alpha");
    fs::create_dir_all(skill_one.join("scripts")).expect("create skill_one scripts");
    fs::write(
        skill_one.join("SKILL.md"),
        "---\r\nname: alpha-probe\r\ncategory: web\r\ntriggers:\r\n  - login\r\nsummary: CRLF skill summary\r\noffline_ready: true\r\n---\r\n\r\n# Alpha SOP\r\nStep 1.\r\n",
    )
    .expect("write alpha SKILL.md");
    fs::write(skill_one.join("scripts/run.sh"), "#!/bin/sh\necho ok\n")
        .expect("write alpha script");

    let skill_two = temp.path().join("recon/beta");
    fs::create_dir_all(&skill_two).expect("create skill_two");
    fs::write(
        skill_two.join("SKILL.md"),
        "\u{feff}---\nname: beta-osint\ncategory: recon\ntriggers:\n  - domain\nsummary: Online OSINT skill\noffline_ready: false\n---\n\n# Beta SOP\nOnline lookup.\n",
    )
    .expect("write beta SKILL.md");

    let missing_dir = temp.path().join("does-not-exist");
    let registry =
        SkillRegistry::scan_dirs(&[temp.path().to_path_buf(), missing_dir]).expect("scan skills");
    assert_eq!(registry.len(), 2);
    assert_eq!(registry.list_offline_ready().len(), 1);

    let alpha = registry.load_body("alpha-probe").expect("load alpha body");
    assert_eq!(alpha.entry.scripts.len(), 1);
    assert!(alpha.body.contains("# Alpha SOP"));

    assert!(matches!(
        registry.load_body("nonexistent"),
        Err(CoreError::SkillNotFound(_))
    ));

    // Duplicate name detection
    let dup_dir = temp.path().join("dup");
    fs::create_dir_all(&dup_dir).expect("create dup dir");
    fs::write(
        dup_dir.join("SKILL.md"),
        "---\nname: alpha-probe\ncategory: web\nsummary: duplicate\n---\nBody\n",
    )
    .expect("write duplicate SKILL.md");

    let dup_res = SkillRegistry::scan_dirs(&[temp.path().to_path_buf()]);
    assert!(matches!(dup_res, Err(CoreError::DuplicateSkillName { .. })));
}

#[test]
fn real_workspace_skills_and_global_config_load() {
    let root = repo_root();
    let cfg = GlobalConfig::load(&root.join("handler.toml")).expect("load handler.toml");
    assert_eq!(cfg.runtime.mode, RunMode::OfflineSolo);
    assert_eq!(cfg.runtime.max_inline_output_bytes, 4096);
    assert_eq!(cfg.skills.max_active_per_task, 2);
    assert_eq!(cfg.mcp_servers.len(), 3);
    assert!(cfg.agent_groups.contains_key("offline_solo"));
    let profile_5080 = &cfg.agent_groups["profile_5080_groy_m"].members[0];
    assert_eq!(profile_5080.max_ctx, 262_144);
    assert_eq!(profile_5080.max_output_tokens, 32_768);

    let registry = SkillRegistry::scan_dirs(&[root.join("skills")]).expect("scan repo skills");
    assert!(
        registry.list_offline_ready().len() >= 3,
        "Phase 1 requires at least 3 offline-ready sample skills"
    );
    assert!(registry.get_index("kali-fast-enum").is_some());
    assert!(registry.get_index("sqli-three-gate").is_some());
    assert!(registry.get_index("jwt-crypto-attack").is_some());
    assert!(registry.get_index("elf-triage").is_some());

    let loaded = registry
        .load_body("sqli-three-gate")
        .expect("load sqli-three-gate body");
    assert!(loaded.body.contains("Three-Gate SQL Injection"));

    // Equivalent relative/canonical paths (e.g. "skills" and "./skills") must not trigger DuplicateSkillName.
    let dedup_registry =
        SkillRegistry::scan_dirs(&[root.join("skills"), root.join("./skills")])
            .expect("equivalent skill dir paths should deduplicate cleanly");
    assert_eq!(dedup_registry.len(), registry.len());
}

#[test]
fn secret_ref_parsing_and_plaintext_detection() {
    assert_eq!(SecretRef::parse(""), SecretRef::None);
    assert_eq!(SecretRef::parse("local-no-key"), SecretRef::None);
    assert_eq!(
        SecretRef::parse("secret://typesafe_api_key"),
        SecretRef::Keyring {
            name: "typesafe_api_key".to_string()
        }
    );
    assert_eq!(
        SecretRef::parse("env://OPENAI_API_KEY"),
        SecretRef::EnvVar {
            name: "OPENAI_API_KEY".to_string()
        }
    );
    assert_eq!(
        SecretRef::parse("custom-token"),
        SecretRef::Inline("custom-token".to_string())
    );

    assert!(SecretRef::looks_like_plaintext_cloud_key("sk-proj-123456"));
    assert!(SecretRef::looks_like_plaintext_cloud_key("sk-ant-api03-abc"));
    assert!(SecretRef::looks_like_plaintext_cloud_key("AIzaSyDummyKey"));
    assert!(!SecretRef::looks_like_plaintext_cloud_key("secret://sk_ref"));
    assert!(!SecretRef::looks_like_plaintext_cloud_key("env://OPENAI_API_KEY"));
    assert!(!SecretRef::looks_like_plaintext_cloud_key("local-no-key"));
}

#[test]
fn v02_config_parses_gateway_judge_chain_and_rejects_plaintext_cloud_keys() {
    let raw_v02 = r#"
[runtime]
mode = "cluster_src"
workspace_root = "~/.handler/workspaces"
default_timeout_secs = 45
max_inline_output_bytes = 4096

[gateway]
listen = "127.0.0.1:6520"
preflight_check = true
secret_store = "dpapi"
privacy_masking = true
block_all_egress_in_offline = true
custom_mask_domains = ["corp.internal"]

[shell]
backend = "auto"
wsl_distro = "kali-linux"
prefer_wsl_native_fs = true
wsl_proxy_inherit = true

[skills]
dirs = ["./skills"]
max_active_per_task = 2

[providers.strata_local]
base_url = "http://127.0.0.1:8081/v1"
api_key_ref = "local-no-key"

[providers.openai_cloud]
base_url = "https://api.openai.com/v1"
api_key_ref = "secret://openai_api_key"

[judge]
hard_gate_first = true
confirm_threshold = 0.85
verify_threshold = 0.40
double_sign_high_severity = true
high_severity_score_threshold = 7.5

[[judge.chain]]
name = "typesafe_jev_online"
kind = "type_safe_jev"
api_url = "https://api.typesafe.ai/v1/systemone"
model = "jev-latest"
api_key_ref = "secret://typesafe_api_key"
enabled = true

[[judge.chain]]
name = "general_llm_arbiter"
kind = "general_llm"
routing_group = "group/ultra-judge"
use_server_json_schema = false
max_output_tokens = 16384
cross_vote = true
enabled = true

[[judge.chain]]
name = "local_strata_fallback"
kind = "local"
base_url = "http://127.0.0.1:8081/v1"
model = "qwen3.8-flash-next-gyro-m"
max_output_tokens = 32768
protocol = "open_ai_compat"
enabled = true

[agent_groups.web_assault]
strategy = "specialty_match"
members = [
    { kind = "cli_agent", adapter = "cyberstrike", exec_env = "wsl_kali", max_concurrency = 2, specialties = ["web"] },
    { kind = "native_llm", provider = "strata_local", model = "qwen3.8-flash-next-gyro-m", max_ctx = 262144, max_output_tokens = 32768 }
]
"#;

    let cfg: GlobalConfig = toml::from_str(raw_v02).expect("parse v0.2 toml");
    cfg.validate().expect("validate v0.2 config");

    assert_eq!(cfg.gateway.listen, "127.0.0.1:6520");
    assert!(cfg.gateway.preflight_check);
    assert_eq!(cfg.gateway.secret_store, "dpapi");
    assert!(cfg.shell.wsl_proxy_inherit);
    assert!(cfg.judge.double_sign_high_severity);
    assert_eq!(cfg.judge.chain.len(), 3);
    assert_eq!(
        cfg.providers["strata_local"].parsed_secret_ref(),
        SecretRef::None
    );
    assert_eq!(
        cfg.providers["openai_cloud"].parsed_secret_ref(),
        SecretRef::Keyring {
            name: "openai_api_key".to_string()
        }
    );
    assert!(cfg.providers["strata_local"].is_loopback());
    assert!(!cfg.providers["openai_cloud"].is_loopback());

    match &cfg.judge.chain[0].backend {
        JudgeBackendConfig::TypeSafeJev { model, api_key_ref, .. } => {
            assert_eq!(model, "jev-latest");
            assert_eq!(api_key_ref, "secret://typesafe_api_key");
        }
        other => panic!("unexpected chain[0]: {other:?}"),
    }
    match &cfg.judge.chain[1].backend {
        JudgeBackendConfig::GeneralLlm {
            routing_group,
            use_server_json_schema,
            max_output_tokens,
            cross_vote,
        } => {
            assert_eq!(routing_group, "group/ultra-judge");
            assert!(!use_server_json_schema);
            assert_eq!(*max_output_tokens, 16_384);
            assert!(*cross_vote);
        }
        other => panic!("unexpected chain[1]: {other:?}"),
    }
    match &cfg.judge.chain[2].backend {
        JudgeBackendConfig::Local {
            model,
            protocol,
            max_output_tokens,
            ..
        } => {
            assert_eq!(model, "qwen3.8-flash-next-gyro-m");
            assert_eq!(*protocol, LocalJudgeProtocol::OpenAiCompat);
            assert_eq!(*max_output_tokens, 32_768);
        }
        other => panic!("unexpected chain[2]: {other:?}"),
    }
    assert_eq!(
        cfg.agent_groups["web_assault"].parsed_strategy(),
        RoutingStrategy::SpecialtyMatch
    );

    // TOML serialization roundtrip check
    let serialized = toml::to_string(&cfg).expect("serialize v0.2 config to toml");
    let reparsed: GlobalConfig = toml::from_str(&serialized).expect("reparse serialized v0.2 toml");
    assert_eq!(reparsed, cfg);

    // Plaintext cloud API key must be rejected by validate().
    let bad_toml = raw_v02.replace("secret://openai_api_key", "sk-live-plaintext-leak");
    let bad_cfg: GlobalConfig = toml::from_str(&bad_toml).expect("parse bad config");
    assert!(matches!(
        bad_cfg.validate(),
        Err(CoreError::InvalidConfig(_))
    ));
}

#[test]
fn v03_execution_mode_reasoning_effort_capability_and_port_6520() {
    use handler_core::{
        ContextBudget, ExecutionMode, GatewayConfig, GraphNode, NodeType, ReasoningEffort,
        DEFAULT_GATEWAY_PORT,
    };

    assert_eq!(DEFAULT_GATEWAY_PORT, 6520);
    assert_eq!(GatewayConfig::default().listen, "127.0.0.1:6520");

    assert_eq!(ExecutionMode::parse("fast"), Some(ExecutionMode::Fast));
    assert!(!ExecutionMode::Fast.uses_tools());
    assert!(!ExecutionMode::Solo.shows_subagent_menu());
    assert!(ExecutionMode::MasterWorker.shows_subagent_menu());
    assert!(ExecutionMode::Swarm.shows_subagent_menu());
    assert_eq!(
        ExecutionMode::parse("master-worker"),
        Some(ExecutionMode::MasterWorker)
    );

    assert_eq!(ReasoningEffort::Low.max_output_tokens(), 2048);
    assert_eq!(ReasoningEffort::Medium.max_output_tokens(), 8192);
    assert_eq!(ReasoningEffort::High.max_output_tokens(), 16384);
    assert_eq!(ReasoningEffort::XHigh.max_output_tokens(), 32768);
    assert_eq!(
        ContextBudget::parse_context_tokens("256K"),
        Some(262_144)
    );

    assert_eq!(NodeType::parse("capability"), Some(NodeType::Capability));
    let mut node = GraphNode::new("run_1", NodeType::Capability, "User JWT", "Obtained JWT");
    assert_eq!(node.revision, 1);
    assert!(!node.is_stale);
    node = node.with_stale("upstream invalidated");
    assert!(node.is_stale);
    assert!(!node.is_confirmed());

    let root = repo_root();
    let skills = SkillRegistry::scan_dirs(&[root.join("skills")]).expect("scan repo skills");
    assert!(
        skills.len() >= 4,
        "expected >= 4 Apache-2.0 built-in skills, got {}",
        skills.len()
    );
    let sqli = skills.get_index("sqli-three-gate").expect("sqli skill");
    assert!(sqli
        .meta
        .required_mcp_tools
        .contains(&"kali_tools:http_three_gate_diff".to_string()));
}

#[test]
fn v04_project_slugify_lifecycle_context_1m_and_lenient_skills() {
    use handler_core::{ContextBudget, McpServerConfig};

    // 1. Chinese + mixed project slugify + init_with_options + metadata roundtrip
    let cn_slug = Workspace::slugify_project_name("内网域控渗透-Phase1");
    assert!(!cn_slug.is_empty());
    assert!(Workspace::validate_slug(&cn_slug).is_ok());
    assert_eq!(
        Workspace::slugify_project_name("My Target App 01"),
        "my-target-app-01"
    );

    let temp = TempDir::new().expect("tempdir");
    let mut ws = Workspace::init_with_options(
        temp.path(),
        "银行核心 API 审计",
        Some("E:/src/bank-api".to_string()),
        Some("wsl_kali".to_string()),
    )
    .expect("init_with_options");
    assert_eq!(ws.config().effective_display_name(), "银行核心 API 审计");
    assert_eq!(ws.config().source_dir.as_deref(), Some("E:/src/bank-api"));
    assert_eq!(ws.config().default_host.as_deref(), Some("wsl_kali"));
    assert!(!ws.config().hidden);

    ws.update_metadata(Some("核心网关审计 v2".to_string()), None, None, Some(true))
        .expect("update_metadata");
    let reopened = Workspace::open(ws.root()).expect("reopen workspace");
    assert_eq!(reopened.config().effective_display_name(), "核心网关审计 v2");
    assert!(reopened.config().hidden);

    // 2. 512K & 1M ContextBudget + local Strata soft-clamping
    assert_eq!(ContextBudget::parse_context_tokens("512K"), Some(524_288));
    assert_eq!(ContextBudget::parse_context_tokens("1M"), Some(1_048_576));
    assert_eq!(
        ContextBudget::clamp_for_model(1_048_576, true, 24_576),
        (24_576, true)
    );
    assert_eq!(
        ContextBudget::clamp_for_model(1_048_576, false, 1_048_576),
        (1_048_576, false)
    );

    // 3. Lenient frontmatter (tags/description) + scan_dirs_merged duplicate disambiguation
    let s1 = temp.path().join("pack_a/ad-enum");
    let s2 = temp.path().join("pack_b/ad-enum");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::write(
        s1.join("SKILL.md"),
        "---\nname: ad-enum\ncategory: lateral\ntags:\n  - kerberos\ndescription: Pack A AD enum\n---\nBody A\n",
    )
    .unwrap();
    fs::write(
        s2.join("SKILL.md"),
        "---\nname: ad-enum\ndescription: Pack B AD enum\n---\nBody B\n",
    )
    .unwrap();

    // Strict scan_dirs still rejects duplicates
    assert!(SkillRegistry::scan_dirs(&[temp.path().join("pack_a"), temp.path().join("pack_b")]).is_err());
    // Merged scan disambiguates cleanly
    let merged = SkillRegistry::scan_dirs_merged(&[temp.path().join("pack_a"), temp.path().join("pack_b")])
        .expect("scan_dirs_merged succeeds");
    assert_eq!(merged.len(), 2);

    // 4. McpServerConfig env roundtrip
    let mcp = McpServerConfig {
        name: "github-security-mcp".to_string(),
        transport: "stdio".to_string(),
        command: Some("npx".to_string()),
        args: vec!["-y".to_string(), "@cyberstrike/github-security-mcp".to_string()],
        url: None,
        env: std::collections::BTreeMap::from([("GITHUB_TOKEN".to_string(), "tok".to_string())]),
        headers: std::collections::BTreeMap::new(),
        offline_safe: false,
    };
    assert_eq!(mcp.env.get("GITHUB_TOKEN").map(String::as_str), Some("tok"));
}

#[test]
fn v05_handler_home_isolation_overrides_dot_handler() {
    use handler_core::expand_tilde_with_handler_home;

    let dev_home = PathBuf::from("/tmp/handler-dev-home");
    assert_eq!(
        expand_tilde_with_handler_home("~/.handler", Some(&dev_home)),
        dev_home
    );
    assert_eq!(
        expand_tilde_with_handler_home("~/.handler/workspaces", Some(&dev_home)),
        dev_home.join("workspaces")
    );
    assert_eq!(
        expand_tilde_with_handler_home("~\\.handler\\brain.db", Some(&dev_home)),
        dev_home.join("brain.db")
    );
}

#[test]
fn v051_default_work_dir_conversation_folder_and_wsl_path_resolution() {
    let cfg = GlobalConfig::load(&repo_root().join("handler.toml")).expect("load handler.toml");
    assert_eq!(cfg.runtime.default_work_dir, "~/.handler/workspaces");

    // Conversation purpose folder derivation
    assert_eq!(
        Workspace::derive_conversation_folder_name("请帮我分析目标网站的 SQL注入 漏洞！"),
        "分析目标网站的-SQL注入-漏洞"
    );
    assert_eq!(
        Workspace::derive_conversation_folder_name("/sqli-three-gate Check login/auth:bypass?"),
        "Check-login-auth-bypass"
    );
    assert_eq!(
        Workspace::derive_conversation_folder_name("   "),
        "conversation"
    );

    let temp = TempDir::new().expect("temp dir");
    let ws1 = Workspace::init_conversation_folder(
        temp.path(),
        "分析 Nginx 配置",
        Some("wsl_kali".to_string()),
    )
    .expect("init conv 1");
    let ws2 = Workspace::init_conversation_folder(
        temp.path(),
        "分析 Nginx 配置",
        Some("wsl_kali".to_string()),
    )
    .expect("init conv 2");
    assert_ne!(ws1.root(), ws2.root());
    assert!(ws1.root().ends_with("分析-Nginx-配置"));
    assert!(ws2.root().ends_with("分析-Nginx-配置-2"));

    assert!(is_wsl_unc_path(std::path::Path::new(
        r"\\wsl.localhost\kali-linux\home\alice\handler-work"
    )));
    assert!(!is_wsl_unc_path(std::path::Path::new(r"C:\Users\alice")));

    let resolved = resolve_host_path_for_os("/home/alice/handler-work", "kali-linux");
    if cfg!(windows) {
        assert_eq!(
            resolved,
            PathBuf::from(r"\\wsl.localhost\kali-linux\home\alice\handler-work")
        );
        assert_eq!(
            resolve_host_path_for_os("/mnt/g/.handler-dev/app/gate.js", "kali-linux"),
            PathBuf::from(r"G:\.handler-dev\app\gate.js")
        );
        assert_eq!(
            resolve_host_path_for_os("/mnt/c", "kali-linux"),
            PathBuf::from(r"C:\")
        );
    } else {
        assert_eq!(resolved, PathBuf::from("/home/alice/handler-work"));
    }
}
