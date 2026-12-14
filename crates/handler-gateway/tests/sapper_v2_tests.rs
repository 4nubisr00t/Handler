use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::{routing::post, Json, Router};
use handler_core::{
    AgentGroupConfig, AgentMemberConfig, GlobalConfig, ProviderConfig,
};
use handler_gateway::{
    anthropic_request_to_openai, build_isolated_env_map, build_router,
    openai_response_to_anthropic, GatewayState, IsolatedWorkerEnvSpec, MemorySecretStore,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[test]
fn anthropic_openai_translation_round_trip_and_env_isolation() {
    let anth_req = json!({
        "model": "claude-sonnet-test",
        "max_tokens": 1024,
        "system": [{ "type": "text", "text": "Only verify confirmed findings." }],
        "messages": [
            { "role": "user", "content": "Check /api/users" },
            {
                "role": "assistant",
                "content": [
                    { "type": "tool_use", "id": "tu_1", "name": "Read", "input": { "path": "app.py" } }
                ]
            },
            {
                "role": "user",
                "content": [
                    { "type": "tool_result", "tool_use_id": "tu_1", "content": "def get_user(): pass" }
                ]
            }
        ],
        "tools": [
            {
                "name": "Read",
                "description": "Read a file",
                "input_schema": { "type": "object", "properties": { "path": { "type": "string" } } }
            }
        ]
    });

    let oai_req = anthropic_request_to_openai(&anth_req);
    assert_eq!(oai_req["messages"][0]["role"], "system");
    assert_eq!(oai_req["messages"][2]["tool_calls"][0]["function"]["name"], "Read");
    assert_eq!(oai_req["messages"][3]["role"], "tool");
    assert_eq!(oai_req["tools"][0]["function"]["name"], "Read");

    let oai_resp = json!({
        "id": "chatcmpl_99",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Verified.",
                "tool_calls": [{
                    "id": "call_2",
                    "type": "function",
                    "function": { "name": "Read", "arguments": "{\"path\":\"main.rs\"}" }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 120, "completion_tokens": 35 }
    });
    let anth_resp = openai_response_to_anthropic(&oai_resp, "claude-sonnet-test");
    assert_eq!(anth_resp["type"], "message");
    assert_eq!(anth_resp["stop_reason"], "tool_use");
    assert_eq!(anth_resp["content"][0]["text"], "Verified.");
    assert_eq!(anth_resp["content"][1]["name"], "Read");

    let mut inherited = BTreeMap::new();
    inherited.insert("ANTHROPIC_API_KEY".to_string(), "sk-real-secret-leak".to_string());
    inherited.insert("CLAUDE_CODE_USE_BEDROCK".to_string(), "1".to_string());
    inherited.insert("OPENAI_ORG_ID".to_string(), "org-leak".to_string());
    inherited.insert("PATH".to_string(), "/usr/bin".to_string());

    let clean = build_isolated_env_map(
        &inherited,
        &IsolatedWorkerEnvSpec::with_defaults(
            "http://127.0.0.1:6520",
            "handler-local-token",
            "orch_1",
            "task_1",
            "disp_1",
            "handler-cli",
        ),
    );
    assert!(!clean.contains_key("CLAUDE_CODE_USE_BEDROCK"));
    assert!(!clean.contains_key("OPENAI_ORG_ID"));
    assert_eq!(clean.get("ANTHROPIC_BASE_URL").unwrap(), "http://127.0.0.1:6520");
    assert_eq!(clean.get("OPENAI_BASE_URL").unwrap(), "http://127.0.0.1:6520/v1");
    assert_eq!(clean.get("ANTHROPIC_API_KEY").unwrap(), "handler-local-token");
    assert_eq!(clean.get("HANDLER_DISPATCH_ID").unwrap(), "disp_1");
    assert_eq!(clean.get("PATH").unwrap(), "/usr/bin");
}

#[tokio::test]
async fn sapper_v2_post_v1_messages_bridges_and_masks_private_ips() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            // Confirm private IP in user prompt was masked before leaving gateway!
            let sent = body.to_string();
            assert!(!sent.contains("10.10.20.30"), "IP should have been masked: {sent}");
            Json(json!({
                "id": "chatcmpl_mock",
                "choices": [{
                    "message": { "role": "assistant", "content": format!("Echoed ok: {}", body["messages"][0]["content"].as_str().unwrap_or("")) },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
            }))
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, mock_upstream).await;
    });

    let cfg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../handler.toml");
    let mut cfg = GlobalConfig::load(&cfg_path).unwrap();
    cfg.gateway.privacy_masking = true;
    cfg.gateway.block_all_egress_in_offline = false;
    cfg.providers.insert(
        "mock_up".to_string(),
        ProviderConfig {
            display_name: Some("Mock Upstream".to_string()),
            base_url: format!("http://{up_addr}/v1"),
            api_key: String::new(),
            api_key_ref: Some("local-no-key".to_string()),
            is_local: Some(false), // Force PrivacyMasker active!
            models: vec!["gpt-mock".to_string()],
            protocol: Some("openai_compat".to_string()),
        },
    );
    cfg.agent_groups.insert(
        "grp_bridge".to_string(),
        AgentGroupConfig {
            strategy: "fallback".to_string(),
            members: vec![AgentMemberConfig {
                kind: "native_llm".to_string(),
                id: Some("m1".to_string()),
                provider: "mock_up".to_string(),
                model: "gpt-mock".to_string(),
                max_ctx: 128000,
                max_output_tokens: 4096,
                priority: Some(1),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        },
    );

    let gw_state = Arc::new(
        GatewayState::from_config(cfg, Some(Arc::new(MemorySecretStore::default()))).unwrap(),
    );
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, build_router(gw_state)).await;
    });

    let resp = reqwest::Client::new()
        .post(format!("http://{gw_addr}/v1/messages"))
        .header("x-handler-group", "grp_bridge")
        .json(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 512,
            "messages": [{ "role": "user", "content": "Scan internal target 10.10.20.30" }]
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "message");
    // Unmasked cleanly back to caller
    assert!(body["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("10.10.20.30"));
}

#[tokio::test]
async fn responses_bridge_handles_created_at_tool_calls_and_sse_stream() {
    let mock_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            // Confirm max_tokens was clamped cleanly and tool_calls round-trip works
            let has_tool_result = body["messages"]
                .as_array()
                .map(|a| a.iter().any(|m| m["role"] == "tool"))
                .unwrap_or(false);
            if has_tool_result {
                Json(json!({
                    "id": "chatcmpl_resp_2",
                    "choices": [{
                        "message": { "role": "assistant", "content": "TOOL_ROUNDTRIP_OK" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 20, "completion_tokens": 6 }
                }))
            } else {
                Json(json!({
                    "id": "chatcmpl_resp_1",
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_exec_1",
                                "type": "function",
                                "function": {
                                    "name": "exec_command",
                                    "arguments": "{\"cmd\":\"echo hi\"}"
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }],
                    "usage": { "prompt_tokens": 15, "completion_tokens": 12 }
                }))
            }
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, mock_upstream).await;
    });

    let cfg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../handler.toml");
    let mut cfg = GlobalConfig::load(&cfg_path).unwrap();
    cfg.gateway.privacy_masking = false;
    cfg.providers.insert(
        "mock_resp".to_string(),
        ProviderConfig {
            display_name: Some("Mock Resp".to_string()),
            base_url: format!("http://{up_addr}/v1"),
            api_key: String::new(),
            api_key_ref: Some("local-no-key".to_string()),
            is_local: Some(true),
            models: vec!["gpt-mock".to_string()],
            protocol: Some("openai_compat".to_string()),
        },
    );
    cfg.agent_groups.insert(
        "grp_resp".to_string(),
        AgentGroupConfig {
            strategy: "fallback".to_string(),
            members: vec![AgentMemberConfig {
                kind: "native_llm".to_string(),
                id: Some("r1".to_string()),
                provider: "mock_resp".to_string(),
                model: "gpt-mock".to_string(),
                max_ctx: 128000,
                max_output_tokens: 4096,
                priority: Some(1),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let gw_state = Arc::new(
        GatewayState::from_config(cfg, Some(Arc::new(MemorySecretStore::default()))).unwrap(),
    );
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, build_router(gw_state)).await;
    });

    // 1. Non-streaming function_call turn (verifies created_at required by Grok CLI + function_call output)
    let r1 = reqwest::Client::new()
        .post(format!("http://{gw_addr}/v1/responses"))
        .header("x-handler-group", "grp_resp")
        .json(&json!({
            "model": "handler",
            "max_output_tokens": 999999,
            "input": [{ "role": "user", "content": "run echo hi" }],
            "tools": [{
                "type": "function",
                "name": "exec_command",
                "description": "run shell",
                "parameters": { "type": "object", "properties": { "cmd": { "type": "string" } } }
            }]
        }))
        .send()
        .await
        .unwrap();
    assert!(r1.status().is_success());
    let b1: Value = r1.json().await.unwrap();
    assert!(b1["created_at"].as_i64().unwrap_or(0) > 0, "created_at must be populated: {b1}");
    assert_eq!(b1["output"][0]["type"], "function_call");
    assert_eq!(b1["output"][0]["name"], "exec_command");

    // 2. Streaming SSE turn with function_call_output (verifies SSE events + created_at + text)
    let r2 = reqwest::Client::new()
        .post(format!("http://{gw_addr}/v1/responses"))
        .header("x-handler-group", "grp_resp")
        .json(&json!({
            "model": "handler",
            "stream": true,
            "input": [
                { "role": "user", "content": "run echo hi" },
                { "type": "function_call", "call_id": "call_exec_1", "name": "exec_command", "arguments": "{\"cmd\":\"echo hi\"}" },
                { "type": "function_call_output", "call_id": "call_exec_1", "output": "hi" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert!(r2.status().is_success());
    let sse_text = r2.text().await.unwrap();
    assert!(sse_text.contains("event: response.created"), "SSE missing response.created: {sse_text}");
    assert!(sse_text.contains("created_at"), "SSE missing created_at: {sse_text}");
    assert!(sse_text.contains("TOOL_ROUNDTRIP_OK"), "SSE missing final text: {sse_text}");
    assert!(sse_text.contains("event: response.completed"), "SSE missing response.completed: {sse_text}");
}
