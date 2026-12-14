use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use handler_core::{
    AgentGroupConfig, AgentMemberConfig, GatewayConfig, GlobalConfig, JudgeConfig, ProviderConfig,
    RunMode, RuntimeConfig, ShellConfig, SkillsConfig,
};
use handler_gateway::{
    resolve_secret_ref, serve_on, GatewayLlmClient, GatewayState, MaskingConfig,
    MemorySecretStore, OsKeyringStore, PrivacyMasker, SecretStore,
};
use handler_judge::{
    CompositeJudgeRouter, JudgeRequest, OnlineGeneralLlmJudge, TypeSafeJevJudge,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root should resolve")
}

#[derive(Debug, Clone)]
struct RecordedUpstreamReq {
    auth: Option<String>,
    body: Value,
}

async fn read_http_request(stream: &mut TcpStream) -> (Option<String>, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut content_length = 0usize;
    let mut auth = None;
    for line in headers_str.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body_end = (header_end + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[header_end..body_end]).to_string();
    (auth, body)
}

async fn spawn_mock_upstream(
    status: u16,
    echo_masked_content: bool,
    static_reply: Option<String>,
) -> (String, Arc<Mutex<Vec<RecordedUpstreamReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_bg = Arc::clone(&recorded);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&rec_bg);
            let static_reply = static_reply.clone();
            tokio::spawn(async move {
                let (auth, body_str) = read_http_request(&mut stream).await;
                let parsed: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
                let user_msg = parsed["messages"]
                    .as_array()
                    .and_then(|arr| arr.last())
                    .and_then(|m| m["content"].as_str())
                    .unwrap_or("")
                    .to_string();
                let model = parsed["model"].as_str().unwrap_or("unknown").to_string();
                rec.lock().unwrap().push(RecordedUpstreamReq {
                    auth,
                    body: parsed,
                });

                let (resp_body, extra_header) = if status == 429 {
                    (
                        r#"{"error":"rate limit exceeded"}"#.to_string(),
                        "Retry-After: 30\r\n",
                    )
                } else if let Some(reply) = static_reply {
                    (
                        json!({
                            "id": "chatcmpl-mock",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "message": { "role": "assistant", "content": reply },
                                "finish_reason": "stop"
                            }],
                            "usage": { "prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30 }
                        })
                        .to_string(),
                        "",
                    )
                } else if echo_masked_content {
                    (
                        json!({
                            "id": "chatcmpl-echo",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": format!("ANALYZED: {user_msg}")
                                },
                                "finish_reason": "stop"
                            }],
                            "usage": { "prompt_tokens": 25, "completion_tokens": 15, "total_tokens": 40 }
                        })
                        .to_string(),
                        "",
                    )
                } else {
                    (r#"{"error":"unexpected"}"#.to_string(), "")
                };

                let status_text = match status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_header}Connection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (format!("http://{addr}/v1"), recorded)
}

fn base_test_config() -> GlobalConfig {
    let mut providers = std::collections::BTreeMap::new();
    providers.insert(
        "strata_local".to_string(),
        ProviderConfig {
            base_url: "http://127.0.0.1:8081/v1".to_string(),
            api_key: "local-no-key".to_string(),
            api_key_ref: Some("local-no-key".to_string()),
            protocol: None,
            is_local: Some(true),
            ..Default::default()
        },
    );

    GlobalConfig {
        runtime: RuntimeConfig {
            mode: RunMode::ClusterSrc,
            workspace_root: "~/.handler/workspaces".to_string(),
            default_work_dir: "/home/alice/handler-work".to_string(),
            default_timeout_secs: 15,
            max_inline_output_bytes: 4096,
            max_concurrency: 16,
        },
        gateway: GatewayConfig {
            listen: "127.0.0.1:0".to_string(),
            preflight_check: false,
            secret_store: "dpapi".to_string(),
            privacy_masking: true,
            block_all_egress_in_offline: true,
            cooldown_429_secs: 60,
            custom_mask_domains: vec!["target-corp.example".to_string()],
            custom_mask_terms: Vec::new(),
            ..GatewayConfig::default()
        },
        brain: Default::default(),
        shell: ShellConfig::default(),
        skills: SkillsConfig {
            dirs: vec!["./skills".to_string()],
            max_active_per_task: 2,
            github_mirror_prefix: None,
        },
        providers,
        judge: JudgeConfig {
            hard_gate_first: true,
            online_jev_enabled: false,
            jev_api_url: "https://api.typesafe.ai/v1/systemone".to_string(),
            confirm_threshold: 0.85,
            verify_threshold: 0.40,
            double_sign_high_severity: false,
            high_severity_score_threshold: 7.0,
            default_jev_guard_mode: handler_core::JevGuardMode::RequestReview,
            chain: Vec::new(),
        },
        mcp_servers: Vec::new(),
        agent_groups: std::collections::BTreeMap::new(),
    }
}

#[test]
fn privacy_masking_masks_and_restores_losslessly_with_zero_copy_when_clean() {
    let masker = PrivacyMasker::new(MaskingConfig {
        custom_domains: vec!["secret-target.org".to_string()],
        custom_terms: vec!["PROJECT_PHOENIX".to_string()],
        ..MaskingConfig::default()
    });

    // Clean text returns Cow::Borrowed without allocation.
    let mut clean_sess = masker.new_session();
    let clean_out = clean_sess.mask_str("GET /health HTTP/1.1 200 OK on 127.0.0.1");
    assert!(matches!(clean_out, Cow::Borrowed(_)));
    assert_eq!(clean_sess.replacements(), 0);

    // Sensitive text: private IPs, Cookies, Bearer, JWT, PEM key, custom domain & term.
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigvalue123";
    let input = format!(
        "Target 10.12.34.56 (also 192.168.10.5 and 172.16.8.4) at api.secret-target.org / app.corp.internal\n\
         Cookie: session=super_secret_cookie_999; csrftoken=csrf_val_888\n\
         Authorization: Bearer tok_live_secret_abcdef12345\n\
         Token: {jwt}\n\
         Code: PROJECT_PHOENIX\n\
         {pem}"
    );

    let mut sess = masker.new_session();
    let masked = sess.mask_str(&input);
    assert!(matches!(masked, Cow::Owned(_)));
    assert!(!masked.contains("10.12.34.56"));
    assert!(!masked.contains("192.168.10.5"));
    assert!(!masked.contains("172.16.8.4"));
    assert!(!masked.contains("super_secret_cookie_999"));
    assert!(!masked.contains("tok_live_secret_abcdef12345"));
    assert!(!masked.contains("eyJzdWIiOiJhZG1pbiJ9"));
    assert!(!masked.contains("MIIEpAIBAAKCAQEAtestkeydata"));
    assert!(!masked.contains("secret-target.org"));
    assert!(!masked.contains("app.corp.internal"));
    assert!(!masked.contains("PROJECT_PHOENIX"));
    assert!(masked.contains("HOST_PRIV_"));
    assert!(masked.contains("COOKIE_VAL_"));
    assert!(masked.contains("TOKEN_BEARER_"));
    assert!(masked.contains("JWT_TOKEN_"));
    assert!(masked.contains("PRIVATE_KEY_"));

    let restored = sess.unmask_str(&masked);
    assert_eq!(restored.as_ref(), input.as_str());

    // Nested JSON masking & unmasking roundtrip.
    let mut payload = json!({
        "messages": [
            {"role": "user", "content": "Probe 10.12.34.56 with Cookie: session=abc_123_xyz"}
        ]
    });
    let mut json_sess = masker.new_session();
    let count = json_sess.mask_json_value(&mut payload);
    assert!(count >= 2);
    let serialized = payload.to_string();
    assert!(!serialized.contains("10.12.34.56"));
    assert!(!serialized.contains("abc_123_xyz"));

    json_sess.unmask_json_value(&mut payload);
    assert_eq!(
        payload["messages"][0]["content"].as_str().unwrap(),
        "Probe 10.12.34.56 with Cookie: session=abc_123_xyz"
    );
}

#[test]
fn os_keyring_dpapi_roundtrip_and_cleanup() {
    struct CleanupGuard<'a> {
        store: &'a OsKeyringStore,
        key: String,
    }
    impl Drop for CleanupGuard<'_> {
        fn drop(&mut self) {
            let _ = self.store.delete_secret(&self.key);
        }
    }

    let store = OsKeyringStore::new("handler-gateway-test");
    let key_name = format!("dpapi_test_{}", Uuid::new_v4().simple());
    let _guard = CleanupGuard {
        store: &store,
        key: key_name.clone(),
    };

    let secret_val = "sk-test-dpapi-roundtrip-987654";
    if let Err(err) = store.set_secret(&key_name, secret_val) {
        #[cfg(target_os = "linux")]
        if std::env::var_os("CI").is_some() || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            eprintln!("skipping Linux D-Bus keyring assertion in headless CI: {err}");
            return;
        }
        panic!("store secret in OS DPAPI/keyring: {err}");
    }

    let fetched = store
        .get_secret(&key_name)
        .expect("read secret from OS DPAPI/keyring");
    assert_eq!(fetched.as_deref(), Some(secret_val));

    let ref_str = format!("secret://{key_name}");
    let resolved = resolve_secret_ref(&ref_str, &store).expect("resolve secret:// ref");
    assert_eq!(resolved, secret_val);

    store
        .delete_secret(&key_name)
        .expect("delete secret from OS DPAPI/keyring");
    let after_del = store.get_secret(&key_name).expect("read after delete");
    assert_eq!(after_del, None);
}

#[test]
fn routing_strategies_select_expected_member_order() {
    let mut cfg = base_test_config();
    cfg.providers.insert(
        "p_a".to_string(),
        ProviderConfig {
            base_url: "https://a.invalid/v1".to_string(),
            api_key: String::new(),
            api_key_ref: Some("secret://k_a".to_string()),
            protocol: None,
            is_local: Some(false),
            ..Default::default()
        },
    );
    cfg.providers.insert(
        "p_b".to_string(),
        ProviderConfig {
            base_url: "https://b.invalid/v1".to_string(),
            api_key: String::new(),
            api_key_ref: Some("secret://k_b".to_string()),
            protocol: None,
            is_local: Some(false),
            ..Default::default()
        },
    );

    cfg.agent_groups.insert(
        "quota_pool".to_string(),
        AgentGroupConfig {
            strategy: "quota_first".to_string(),
            members: vec![
                AgentMemberConfig {
                    kind: "native_llm".to_string(),
                    id: Some("m_low".to_string()),
                    provider: "p_a".to_string(),
                    model: "m-a".to_string(),
                    max_ctx: 128_000,
                    max_output_tokens: 4096,
                    specialties: vec!["web".to_string()],
                    quota_limit: Some(100),
                    enabled: true,
                    ..Default::default()
                },
                AgentMemberConfig {
                    kind: "native_llm".to_string(),
                    id: Some("m_high".to_string()),
                    provider: "p_b".to_string(),
                    model: "m-b".to_string(),
                    max_ctx: 128_000,
                    max_output_tokens: 4096,
                    specialties: vec!["code_audit".to_string()],
                    quota_limit: Some(5000),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    );

    cfg.agent_groups.insert(
        "speed_pool".to_string(),
        AgentGroupConfig {
            strategy: "speed_first".to_string(),
            members: cfg.agent_groups["quota_pool"].members.clone(),
            ..Default::default()
        },
    );

    cfg.agent_groups.insert(
        "specialty_pool".to_string(),
        AgentGroupConfig {
            strategy: "specialty_match".to_string(),
            members: cfg.agent_groups["quota_pool"].members.clone(),
            ..Default::default()
        },
    );

    let router = handler_gateway::GatewayRouter::from_global_config(&cfg);

    // 1. quota_first picks m_high (5000 > 100).
    let q_cands = router
        .select_candidates("quota_pool", None, false)
        .expect("quota_pool candidates");
    assert_eq!(q_cands[0].id, "m_high");

    // 2. speed_first picks lower P95 latency.
    router.record_success("speed_pool", "m_low", 450, 10);
    router.record_success("speed_pool", "m_high", 45, 10);
    let s_cands = router
        .select_candidates("speed_pool", None, false)
        .expect("speed_pool candidates");
    assert_eq!(s_cands[0].id, "m_high");

    // 3. specialty_match picks m_low when specialty="web", m_high when specialty="code_audit".
    let web_cands = router
        .select_candidates("specialty_pool", Some("web"), false)
        .expect("web specialty");
    assert_eq!(web_cands[0].id, "m_low");
    let audit_cands = router
        .select_candidates("specialty_pool", Some("code_audit"), false)
        .expect("audit specialty");
    assert_eq!(audit_cands[0].id, "m_high");
}

#[tokio::test]
async fn axum_gateway_429_failover_dpapi_privacy_masking_and_egress_lock() {
    let (up1_url, up1_rec) = spawn_mock_upstream(429, false, None).await;
    let (up2_url, up2_rec) = spawn_mock_upstream(200, true, None).await;
    let (local_url, _local_rec) = spawn_mock_upstream(
        200,
        false,
        Some("LOCAL_STRATA_OK".to_string()),
    )
    .await;

    let mut cfg = base_test_config();
    cfg.providers.insert(
        "strata_local".to_string(),
        ProviderConfig {
            base_url: local_url,
            api_key: "local-no-key".to_string(),
            api_key_ref: Some("local-no-key".to_string()),
            protocol: None,
            is_local: Some(true),
            ..Default::default()
        },
    );
    cfg.providers.insert(
        "cloud_primary".to_string(),
        ProviderConfig {
            base_url: up1_url,
            api_key: String::new(),
            api_key_ref: Some("secret://cloud_key_1".to_string()),
            protocol: None,
            is_local: Some(false),
            ..Default::default()
        },
    );
    cfg.providers.insert(
        "cloud_backup".to_string(),
        ProviderConfig {
            base_url: up2_url,
            api_key: String::new(),
            api_key_ref: Some("secret://cloud_key_2".to_string()),
            protocol: None,
            is_local: Some(false),
            ..Default::default()
        },
    );

    cfg.agent_groups.insert(
        "cloud_pool".to_string(),
        AgentGroupConfig {
            strategy: "drain_then_switch".to_string(),
            members: vec![
                AgentMemberConfig {
                    kind: "native_llm".to_string(),
                    id: Some("acct_1".to_string()),
                    provider: "cloud_primary".to_string(),
                    model: "claude-sonnet".to_string(),
                    max_ctx: 200_000,
                    max_output_tokens: 16_384,
                    specialties: vec!["web".to_string()],
                    quota_limit: Some(100_000),
                    enabled: true,
                    ..Default::default()
                },
                AgentMemberConfig {
                    kind: "native_llm".to_string(),
                    id: Some("acct_2".to_string()),
                    provider: "cloud_backup".to_string(),
                    model: "gpt-5".to_string(),
                    max_ctx: 200_000,
                    max_output_tokens: 16_384,
                    specialties: vec!["web".to_string()],
                    quota_limit: Some(100_000),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    );
    cfg.agent_groups.insert(
        "local_pool".to_string(),
        AgentGroupConfig {
            strategy: "speed_first".to_string(),
            members: vec![AgentMemberConfig {
                kind: "native_llm".to_string(),
                id: Some("strata_1".to_string()),
                provider: "strata_local".to_string(),
                model: "qwen3.8-flash-next-gyro-m".to_string(),
                max_ctx: 262_144,
                max_output_tokens: 32_768,
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        },
    );

    let secrets = Arc::new(MemorySecretStore::new());
    secrets.set_secret("cloud_key_1", "secret-val-1").unwrap();
    secrets.set_secret("cloud_key_2", "secret-val-2").unwrap();

    let state = Arc::new(GatewayState::from_config(cfg, Some(secrets)).expect("gateway state"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_on(listener, state).await;
    });

    let client = reqwest::Client::new();
    let gw_base = format!("http://{gw_addr}");

    // 1. Send request with private IP + Cookie + Bearer JWT to group/cloud_pool.
    let res = client
        .post(format!("{gw_base}/v1/chat/completions"))
        .json(&json!({
            "model": "group/cloud_pool",
            "messages": [{
                "role": "user",
                "content": "Check 10.12.34.56 with Cookie: session=super_secret_cookie_999 and Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.sig"
            }]
        }))
        .send()
        .await
        .expect("send chat via gateway");

    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        res.headers()
            .get("x-handler-failovers")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        res.headers()
            .get("x-handler-member")
            .and_then(|v| v.to_str().ok()),
        Some("acct_2")
    );

    let resp_json: Value = res.json().await.expect("parse gw response");
    let reply_text = resp_json["choices"][0]["message"]["content"]
        .as_str()
        .expect("reply text");

    // Transparently unmasked for caller!
    assert!(reply_text.contains("10.12.34.56"));
    assert!(reply_text.contains("super_secret_cookie_999"));

    // Verify upstream #1 got hit once (with 429) and upstream #2 NEVER saw raw private IP or cookie!
    assert_eq!(up1_rec.lock().unwrap().len(), 1);
    let up2_calls = up2_rec.lock().unwrap();
    assert_eq!(up2_calls.len(), 1);
    assert_eq!(up2_calls[0].auth.as_deref(), Some("Bearer secret-val-2"));
    let up2_body_str = up2_calls[0].body.to_string();
    assert!(!up2_body_str.contains("10.12.34.56"));
    assert!(!up2_body_str.contains("super_secret_cookie_999"));
    assert!(up2_body_str.contains("HOST_PRIV_01"));
    assert!(up2_body_str.contains("COOKIE_VAL_01"));

    // 2. Verify /v1/groups telemetry shows acct_1 cooling down and acct_2 recorded success.
    let groups: Value = client
        .get(format!("{gw_base}/v1/groups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cloud_group = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "cloud_pool")
        .unwrap();
    let acct1 = cloud_group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "acct_1")
        .unwrap();
    assert_eq!(acct1["rate_limited_count"], 1);
    assert_eq!(acct1["cooling_down"], true);

    // 3. Enable egress lock -> cloud_pool returns 403 Forbidden, local_pool still returns 200 OK!
    let lock_resp = client
        .post(format!("{gw_base}/v1/privacy/lock"))
        .json(&json!({"block_all_egress": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status().as_u16(), 200);

    let blocked_cloud = client
        .post(format!("{gw_base}/v1/chat/completions"))
        .json(&json!({
            "model": "group/cloud_pool",
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_cloud.status().as_u16(), 403);

    let local_ok = client
        .post(format!("{gw_base}/v1/chat/completions"))
        .json(&json!({
            "model": "group/local_pool",
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(local_ok.status().as_u16(), 200);
}

#[tokio::test]
async fn gateway_llm_client_integrates_with_composite_judge_router_and_masks_egress() {
    let root = repo_root();
    let judge_reply = r#"<think>Inspecting HOST_PRIV_01 diff.</think>{"noul":0.92,"score":6.0,"choice":"confirm","next_probe_hint":"","reason":"Confirmed SQL error on HOST_PRIV_01"}"#;
    let (cloud_url, cloud_rec) =
        spawn_mock_upstream(200, false, Some(judge_reply.to_string())).await;

    let mut cfg = base_test_config();
    cfg.providers.insert(
        "cloud_judge".to_string(),
        ProviderConfig {
            base_url: cloud_url,
            api_key: String::new(),
            api_key_ref: Some("secret://judge_key".to_string()),
            protocol: None,
            is_local: Some(false),
            ..Default::default()
        },
    );
    cfg.agent_groups.insert(
        "ultra-judge".to_string(),
        AgentGroupConfig {
            strategy: "quota_first".to_string(),
            members: vec![AgentMemberConfig {
                kind: "native_llm".to_string(),
                id: Some("judge_1".to_string()),
                provider: "cloud_judge".to_string(),
                model: "claude-opus".to_string(),
                max_ctx: 200_000,
                max_output_tokens: 16_384,
                quota_limit: Some(1000),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        },
    );

    let secrets = Arc::new(MemorySecretStore::new());
    secrets.set_secret("judge_key", "judge-secret-123").unwrap();
    let gw_state = Arc::new(GatewayState::from_config(cfg, Some(secrets)).unwrap());
    let gw_client = Arc::new(GatewayLlmClient::new(
        gw_state,
        "group/ultra-judge",
        200_000,
        16_384,
    ));

    // Failing TypeSafe Jev -> falls back to GatewayLlmClient-backed OnlineGeneralLlmJudge.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let jev_down = TypeSafeJevJudge::with_model(
        "typesafe_jev_online",
        format!("http://127.0.0.1:{closed_port}/v1/systemone"),
        "jev-latest",
        "unused",
        true,
        0.85,
        0.40,
        1,
    )
    .unwrap();
    let general = OnlineGeneralLlmJudge::new(
        "general_llm_arbiter",
        "gateway/ultra-judge",
        vec![gw_client],
        root.join("prompts"),
        false,
        16_384,
        false,
        0.85,
        0.40,
    )
    .unwrap();

    let router = CompositeJudgeRouter::new(true, 0.85, 0.40)
        .add_backend(Box::new(jev_down))
        .add_backend(Box::new(general));

    let req = JudgeRequest {
        hypothesis: "SQLi on internal host 10.12.34.56".to_string(),
        success_criteria: "Error message on 10.12.34.56".to_string(),
        evidence_path: "artifacts/run_gw/diff.json".to_string(),
        http_diff: None,
        command_evidence: None,
    };

    let outcome = router.evaluate_detailed(req).await.expect("judge via gateway");
    assert_eq!(outcome.primary_backend, "general_llm_arbiter");
    assert!(outcome.verdict.is_confirmed());

    // Upstream cloud judge never saw 10.12.34.56, while caller got restored "10.12.34.56"!
    let sent = cloud_rec.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].body.to_string().contains("10.12.34.56"));
    let summary = match outcome.verdict {
        handler_core::Verdict::Confirmed { summary, .. } => summary,
        other => panic!("expected Confirmed, got {other:?}"),
    };
    assert!(summary.contains("10.12.34.56"));
}

#[test]
fn v05_router_crud_ipv6_masking_and_hot_mask_config() {
    use handler_core::RoutingStrategy;

    let cfg = base_test_config();
    let gw = GatewayState::from_config(cfg.clone(), Some(Arc::new(MemorySecretStore::new())))
        .expect("build gateway state");

    // 1. Router group upsert / strategy update / delete
    let new_grp = AgentGroupConfig {
        strategy: "quota_first".to_string(),
        members: vec![AgentMemberConfig {
            kind: "native_llm".to_string(),
            id: None,
            provider: "strata_local".to_string(),
            model: "qwen3.8-flash-next-gyro-m".to_string(),
            max_ctx: 262_144,
            max_output_tokens: 32_768,
            specialties: vec!["web".to_string()],
            quota_limit: Some(1000),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    gw.router.upsert_group("v05_custom", &new_grp, &cfg.providers);
    let list1 = gw.router.list_group_telemetry();
    let grp_entry = list1.iter().find(|g| g.name == "v05_custom").unwrap();
    assert_eq!(grp_entry.strategy, "quota_first");
    assert_eq!(grp_entry.members.len(), 1);

    assert!(gw
        .router
        .set_group_strategy("v05_custom", RoutingStrategy::SpeedFirst));
    let list2 = gw.router.list_group_telemetry();
    assert_eq!(
        list2.iter().find(|g| g.name == "v05_custom").unwrap().strategy,
        "speed_first"
    );
    assert!(gw.router.delete_group("v05_custom"));
    assert!(!gw
        .router
        .list_group_telemetry()
        .iter()
        .any(|g| g.name == "v05_custom"));

    // 2. Private IPv6 masking & hot MaskingConfig reload
    let sample = "Target fd12:3456:789a::1 and 10.20.30.40 Cookie: session=secret_xyz_123";
    let snap1 = gw.masker_snapshot();
    let mut sess1 = snap1.new_session();
    let masked1 = sess1.mask_str(sample).into_owned();
    assert!(!masked1.contains("fd12:3456:789a::1"));
    assert!(!masked1.contains("10.20.30.40"));
    assert!(!masked1.contains("secret_xyz_123"));
    assert_eq!(sess1.unmask_str(&masked1), sample);

    gw.update_masking_config(MaskingConfig {
        enabled: true,
        mask_private_ips: false,
        mask_cookies: true,
        mask_auth_tokens: true,
        mask_private_keys: true,
        mask_internal_domains: true,
        custom_domains: vec![],
        custom_terms: vec![],
    });
    let snap2 = gw.masker_snapshot();
    let mut sess2 = snap2.new_session();
    let masked2 = sess2.mask_str(sample).into_owned();
    assert!(masked2.contains("fd12:3456:789a::1"));
    assert!(masked2.contains("10.20.30.40"));
    assert!(!masked2.contains("secret_xyz_123"));
}

#[tokio::test]
async fn v062_active_target_and_sse_stream_passthrough_for_external_clis() {
    use axum::http::header::CONTENT_TYPE;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use handler_gateway::{build_router, ActiveUpstreamTarget};
    use std::sync::{Arc, Mutex};

    let seen_models: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_models);

    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let seen = Arc::clone(&seen_clone);
            async move {
                let model = body["model"].as_str().unwrap_or("").to_string();
                let is_stream = body["stream"].as_bool().unwrap_or(false);
                seen.lock().unwrap().push(model.clone());
                if is_stream {
                    let sse = concat!(
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"PONG_\"}}]}\n\n",
                        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"STREAM\"},\"finish_reason\":\"stop\"}]}\n\n",
                        "data: [DONE]\n\n"
                    );
                    ([(CONTENT_TYPE, "text/event-stream")], sse).into_response()
                } else {
                    Json(json!({
                        "id": "chatcmpl-2",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "PONG_JSON"}, "finish_reason": "stop"}],
                        "usage": {"total_tokens": 12}
                    }))
                    .into_response()
                }
            }
        }),
    );

    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, mock_upstream).await;
    });

    let cfg = base_test_config();
    let gw = Arc::new(GatewayState::from_config(cfg, Some(Arc::new(MemorySecretStore::new()))).unwrap());
    gw.set_active_target(Some(ActiveUpstreamTarget {
        provider_id: "handler_main".to_string(),
        base_url: format!("http://{up_addr}/v1"),
        api_key: "sk-test".to_string(),
        model: "auto/handler-primary-model".to_string(),
        is_local: true,
    }));

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let app = build_router(Arc::clone(&gw));
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, app).await;
    });

    let client = reqwest::Client::new();
    // 1. /v1/models exposes active + handler/active
    let models_json: Value = client
        .get(format!("http://{gw_addr}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = models_json["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(ids.contains(&"active") && ids.contains(&"handler/active"));

    // 2. Streaming SSE request with `handler/active` routes to Handler's active model!
    let stream_resp = client
        .post(format!("http://{gw_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "handler/active",
            "stream": true,
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), 200);
    assert_eq!(
        stream_resp
            .headers()
            .get("x-handler-model")
            .and_then(|v| v.to_str().ok()),
        Some("auto/handler-primary-model")
    );
    let stream_text = stream_resp.text().await.unwrap();
    assert!(stream_text.contains("PONG_") && stream_text.contains("STREAM") && stream_text.contains("[DONE]"));

    // 3. Non-streaming JSON request also routes to active model
    let json_resp: Value = client
        .post(format!("http://{gw_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "active",
            "stream": false,
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        json_resp["choices"][0]["message"]["content"].as_str(),
        Some("PONG_JSON")
    );

    let recorded = seen_models.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            "auto/handler-primary-model".to_string(),
            "auto/handler-primary-model".to_string()
        ]
    );

    // 4. OpenAI Responses API (/v1/responses) bridge for Codex CLI (SSE + JSON) routes to active model!
    let resp_sse = client
        .post(format!("http://{gw_addr}/v1/responses"))
        .json(&json!({
            "model": "active",
            "stream": true,
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "ping"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_sse.status(), 200);
    assert_eq!(
        resp_sse
            .headers()
            .get("x-handler-model")
            .and_then(|v| v.to_str().ok()),
        Some("auto/handler-primary-model")
    );
    let sse_body = resp_sse.text().await.unwrap();
    assert!(
        sse_body.contains("event: response.created")
            && sse_body.contains("event: response.output_text.delta")
            && sse_body.contains("PONG_JSON")
            && sse_body.contains("event: response.completed"),
        "unexpected responses SSE body: {sse_body}"
    );
}
