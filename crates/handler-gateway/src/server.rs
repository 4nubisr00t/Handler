use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_core::Stream;
use handler_collab::{collab_routes, CollabHub};
use handler_core::{
    is_loopback_url, GlobalConfig, PermissionCeiling, RouteMemberRole, RunMode,
    DEFAULT_GATEWAY_PORT, GATEWAY_PORT_PROBE_MAX,
};
use handler_llm::{run_preflight_checks, PreflightEndpoint};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use crate::error::{GatewayError, GatewayResult};
use crate::masking::{MaskingConfig, PrivacyMasker};
use crate::router::{GatewayRouter, GroupTelemetry, MemberRuntimeState};
use crate::secrets::{build_secret_store, resolve_secret_ref, SecretStore};

/// Minimal zero-overhead `futures_core::Stream` adapter for `tokio::sync::mpsc::Receiver`.
struct MpscByteStream(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl Stream for MpscByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Active upstream model/route currently selected in Handler (used by external CLI subagents
/// routed via `http://127.0.0.1:<port>/v1` so every CLI uses Handler's active model & main route).
#[derive(Debug, Clone)]
pub struct ActiveUpstreamTarget {
    pub provider_id: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub is_local: bool,
}

#[derive(Debug, Clone)]
struct ResolvedGatewayCandidate {
    member: MemberRuntimeState,
    direct_api_key: Option<String>,
    is_router_member: bool,
}

/// Result returned by `GatewayState::forward_chat_completion`.
#[derive(Debug, Clone)]
pub struct GatewayChatResult {
    pub response: Value,
    pub group: String,
    pub member_id: String,
    pub model: String,
    pub masked_replacements: usize,
    pub failovers: usize,
}

/// Delegate trait plugged into `GatewayState` so `POST /mcp` serves Handler's
/// unified MCP Router (aggregating enabled builtin & external MCPs with agent auth matrix,
/// MCP-Zero `?profile=<role>` role views, `PermissionCeiling`, and call logging).
#[async_trait::async_trait]
pub trait McpRouterDelegate: Send + Sync {
    async fn handle_mcp_jsonrpc(&self, caller_agent: &str, payload: Value) -> Value;

    /// Extended MCP-Zero JSON-RPC entry receiving optional `?profile=<role>` (`web`, `re`,
    /// `ai_sec`, `osint`, `cluster_ext`) and caller `PermissionCeiling`.
    async fn handle_mcp_jsonrpc_with_context(
        &self,
        caller_agent: &str,
        _profile: Option<&str>,
        _ceiling: Option<PermissionCeiling>,
        payload: Value,
    ) -> Value {
        self.handle_mcp_jsonrpc(caller_agent, payload).await
    }
}

/// Shared state for the local `axum` gateway (`127.0.0.1:6520`).
pub struct GatewayState {
    pub config: GlobalConfig,
    pub router: GatewayRouter,
    pub secrets: Arc<dyn SecretStore>,
    pub masker: RwLock<PrivacyMasker>,
    pub http: reqwest::Client,
    pub collab: Arc<CollabHub>,
    pub block_all_egress: AtomicBool,
    pub privacy_masking_enabled: AtomicBool,
    pub kb_root: RwLock<Option<PathBuf>>,
    pub active_target: RwLock<Option<ActiveUpstreamTarget>>,
    pub mcp_router: RwLock<Option<Arc<dyn McpRouterDelegate>>>,
    pub mcp_router_enabled: AtomicBool,
}

impl GatewayState {
    pub fn from_config(config: GlobalConfig, secrets: Option<Arc<dyn SecretStore>>) -> GatewayResult<Self> {
        let store = secrets.unwrap_or_else(|| build_secret_store(&config.gateway.secret_store));
        let router = GatewayRouter::from_global_config(&config);
        let masker = PrivacyMasker::new(MaskingConfig {
            enabled: config.gateway.privacy_masking,
            mask_private_ips: config.gateway.mask_private_ips,
            mask_cookies: config.gateway.mask_cookies,
            mask_auth_tokens: config.gateway.mask_auth_tokens,
            mask_private_keys: config.gateway.mask_private_keys,
            mask_internal_domains: config.gateway.mask_internal_domains,
            custom_domains: config.gateway.custom_mask_domains.clone(),
            custom_terms: config.gateway.custom_mask_terms.clone(),
        });
        let timeout_secs = config.runtime.default_timeout_secs.max(120);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(16)
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;

        let initial_block = config.runtime.mode == RunMode::OfflineSolo
            && config.gateway.block_all_egress_in_offline;

        Ok(Self {
            privacy_masking_enabled: AtomicBool::new(config.gateway.privacy_masking),
            block_all_egress: AtomicBool::new(initial_block),
            config,
            router,
            secrets: store,
            masker: RwLock::new(masker),
            http,
            collab: Arc::new(CollabHub::new()),
            kb_root: RwLock::new(None),
            active_target: RwLock::new(None),
            mcp_router: RwLock::new(None),
            mcp_router_enabled: AtomicBool::new(false),
        })
    }

    pub fn set_mcp_router_delegate(&self, delegate: Arc<dyn McpRouterDelegate>) {
        let mut guard = self.mcp_router.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(delegate);
    }

    pub fn set_mcp_router_enabled(&self, enabled: bool) {
        self.mcp_router_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_mcp_router_enabled(&self) -> bool {
        self.mcp_router_enabled.load(Ordering::Relaxed)
    }

    pub fn set_active_target(&self, target: Option<ActiveUpstreamTarget>) {
        let mut guard = self.active_target.write().unwrap_or_else(|e| e.into_inner());
        *guard = target;
    }

    pub fn get_active_target(&self) -> Option<ActiveUpstreamTarget> {
        self.active_target
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_kb_root(&self, root: PathBuf) {
        let mut guard = self.kb_root.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(root);
    }

    pub fn get_kb_root(&self) -> Option<PathBuf> {
        self.kb_root
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn masker_snapshot(&self) -> PrivacyMasker {
        self.masker.read().unwrap().clone()
    }

    pub fn update_masking_config(&self, cfg: MaskingConfig) {
        self.privacy_masking_enabled
            .store(cfg.enabled, Ordering::Relaxed);
        let mut guard = self.masker.write().unwrap();
        *guard = PrivacyMasker::new(cfg);
    }

    pub fn is_egress_blocked(&self) -> bool {
        self.block_all_egress.load(Ordering::Relaxed)
    }

    pub fn set_egress_blocked(&self, blocked: bool) {
        self.block_all_egress.store(blocked, Ordering::Relaxed);
    }

    pub fn set_privacy_masking(&self, enabled: bool) {
        self.privacy_masking_enabled.store(enabled, Ordering::Relaxed);
    }

    fn resolve_candidates_for_request(
        &self,
        group_or_model: &str,
        specialty: Option<&str>,
    ) -> GatewayResult<(String, Vec<ResolvedGatewayCandidate>)> {
        let block_egress = self.is_egress_blocked();
        let req_trim = group_or_model.trim();
        let is_active_alias = matches!(
            req_trim.to_ascii_lowercase().as_str(),
            "" | "active"
                | "handler/active"
                | "group/active"
                | "default"
                | "default-model"
                | "auto"
                | "handler"
        );

        // 1. Exact routing group or registered member match (unless explicitly requesting Handler's active model)
        if !is_active_alias {
            if let Some(group_name) = self.router.resolve_group_name(req_trim) {
                let members = self
                    .router
                    .select_candidates(&group_name, specialty, block_egress)?;
                let resolved = members
                    .into_iter()
                    .map(|m| ResolvedGatewayCandidate {
                        member: m,
                        direct_api_key: None,
                        is_router_member: true,
                    })
                    .collect();
                return Ok((group_name, resolved));
            }
        }

        // 2. Active Handler model/route (set by active desktop conversation) + primary routing group failover
        let mut out: Vec<ResolvedGatewayCandidate> = Vec::new();
        let mut group_label = "active".to_string();

        if let Some(active) = self.get_active_target() {
            if !(block_egress && !active.is_local) && !active.base_url.trim().is_empty() {
                out.push(ResolvedGatewayCandidate {
                    member: MemberRuntimeState {
                        order_idx: 0,
                        id: format!("active:{}:{}", active.provider_id, active.model),
                        kind: "native_llm".to_string(),
                        is_http_llm: true,
                        provider: active.provider_id.clone(),
                        model: active.model.clone(),
                        base_url: active.base_url.clone(),
                        api_key_ref: String::new(),
                        is_local: active.is_local,
                        max_ctx: 128_000,
                        max_output_tokens: 16_384,
                        specialties: Vec::new(),
                        quota_limit: None,
                        quota_used: 0,
                        cooldown_until: None,
                        latency_ms_samples: std::collections::VecDeque::new(),
                        total_requests: 0,
                        total_errors: 0,
                        rate_limited_count: 0,
                        enabled: true,
                        role: RouteMemberRole::General,
                        weight: 100,
                    },
                    direct_api_key: Some(active.api_key),
                    is_router_member: false,
                });
            }
        }

        // Direct `provider/model` lookup against configured providers when requested explicitly
        if !is_active_alias && out.is_empty() {
            if let Some((prov_id, model_id)) = req_trim.split_once('/') {
                if let Some(provider) = self.config.providers.get(prov_id) {
                    if !(block_egress && !provider.is_loopback()) && !provider.base_url.trim().is_empty() {
                        out.push(ResolvedGatewayCandidate {
                            member: MemberRuntimeState {
                                order_idx: 0,
                                id: format!("provider:{prov_id}:{model_id}"),
                                kind: "native_llm".to_string(),
                                is_http_llm: true,
                                provider: prov_id.to_string(),
                                model: model_id.to_string(),
                                base_url: provider.base_url.clone(),
                                api_key_ref: provider.effective_key_ref().to_string(),
                                is_local: provider.is_loopback(),
                                max_ctx: 128_000,
                                max_output_tokens: 16_384,
                                specialties: Vec::new(),
                                quota_limit: None,
                                quota_used: 0,
                                cooldown_until: None,
                                latency_ms_samples: std::collections::VecDeque::new(),
                                total_requests: 0,
                                total_errors: 0,
                                rate_limited_count: 0,
                                enabled: true,
                                role: RouteMemberRole::General,
                                weight: 100,
                            },
                            direct_api_key: None,
                            is_router_member: false,
                        });
                        group_label = format!("provider/{prov_id}");
                    }
                }
            }
        }

        // Append primary routing group members as automatic failover / default route
        if let Some(primary_group) = self.router.first_group_name() {
            if let Ok(primary_members) =
                self.router
                    .select_candidates(&primary_group, specialty, block_egress)
            {
                if out.is_empty() {
                    group_label = primary_group;
                }
                for m in primary_members {
                    let already = out
                        .iter()
                        .any(|c| c.member.base_url == m.base_url && c.member.model == m.model);
                    if !already {
                        out.push(ResolvedGatewayCandidate {
                            member: m,
                            direct_api_key: None,
                            is_router_member: true,
                        });
                    }
                }
            }
        }

        if out.is_empty() {
            return Err(GatewayError::GroupNotFound(group_or_model.to_string()));
        }
        Ok((group_label, out))
    }

    /// Routes an OpenAI-compatible `/v1/chat/completions` request across Handler's active model
    /// or routing group with DPAPI key resolution, 429/5xx failover, and reversible privacy masking.
    pub async fn forward_chat_completion(
        &self,
        group_or_model: &str,
        specialty: Option<&str>,
        payload: Value,
    ) -> GatewayResult<GatewayChatResult> {
        let (group_name, candidates) =
            self.resolve_candidates_for_request(group_or_model, specialty)?;
        let block_egress = self.is_egress_blocked();

        let mut failovers = 0usize;
        let mut last_err: Option<GatewayError> = None;

        for resolved in candidates {
            let candidate = resolved.member;
            if block_egress && !candidate.is_local {
                continue;
            }

            let api_key = if let Some(direct) = resolved.direct_api_key {
                direct
            } else {
                match resolve_secret_ref(&candidate.api_key_ref, self.secrets.as_ref()) {
                    Ok(key) => key,
                    Err(err) => {
                        tracing::warn!(
                            group = %group_name,
                            member = %candidate.id,
                            error = %err,
                            "failed to resolve secret for member; failing over"
                        );
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 15);
                        }
                        last_err = Some(err);
                        failovers += 1;
                        continue;
                    }
                }
            };

            let mut upstream_body = payload.clone();
            if let Some(obj) = upstream_body.as_object_mut() {
                obj.insert("model".to_string(), Value::String(candidate.model.clone()));
                obj.insert("stream".to_string(), Value::Bool(false));
            }

            let mask_outbound =
                !candidate.is_local && self.privacy_masking_enabled.load(Ordering::Relaxed);
            let masker_snap = self.masker_snapshot();
            let mut session = masker_snap.new_session();
            let masked_replacements = if mask_outbound {
                session.mask_json_value(&mut upstream_body)
            } else {
                0
            };

            let url = format!("{}/chat/completions", candidate.base_url.trim_end_matches('/'));
            let mut req_builder = self.http.post(&url).json(&upstream_body);
            if !api_key.trim().is_empty() && api_key.trim() != "local-no-key" {
                req_builder = req_builder.bearer_auth(api_key.trim());
            }
            if candidate.base_url.to_ascii_lowercase().contains("opencode.ai") {
                req_builder = req_builder.header(
                    "x-opencode-session",
                    format!("handler-gw-{}-{}", candidate.provider, std::process::id()),
                );
            }

            let start = Instant::now();
            match req_builder.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let retry_after = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let body_text = resp.text().await.unwrap_or_default();
                    let latency_ms = start.elapsed().as_millis() as u64;

                    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        let cooldown = retry_after
                            .unwrap_or(self.config.gateway.cooldown_429_secs)
                            .max(1);
                        tracing::warn!(
                            group = %group_name,
                            member = %candidate.id,
                            cooldown_secs = cooldown,
                            "upstream returned 429; cooling down member and failing over"
                        );
                        if resolved.is_router_member {
                            self.router
                                .record_rate_limited(&group_name, &candidate.id, cooldown);
                        }
                        last_err = Some(GatewayError::UpstreamError {
                            status: 429,
                            body: body_text,
                        });
                        failovers += 1;
                        continue;
                    }

                    if status.as_u16() == 502 || status.as_u16() == 503 || status.as_u16() == 504 {
                        tracing::warn!(
                            group = %group_name,
                            member = %candidate.id,
                            status = status.as_u16(),
                            "upstream transient 5xx; failing over"
                        );
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 15);
                        }
                        last_err = Some(GatewayError::UpstreamError {
                            status: status.as_u16(),
                            body: body_text,
                        });
                        failovers += 1;
                        continue;
                    }

                    if !status.is_success() {
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 0);
                        }
                        return Err(GatewayError::UpstreamError {
                            status: status.as_u16(),
                            body: body_text,
                        });
                    }

                    let mut parsed_resp: Value = serde_json::from_str(&body_text)?;
                    let quota_units = parsed_resp
                        .get("usage")
                        .and_then(|u| u.get("total_tokens"))
                        .and_then(|t| t.as_u64())
                        .unwrap_or(1);

                    if mask_outbound && session.has_mappings() {
                        session.unmask_json_value(&mut parsed_resp);
                    }

                    if resolved.is_router_member {
                        self.router
                            .record_success(&group_name, &candidate.id, latency_ms, quota_units);
                    }

                    return Ok(GatewayChatResult {
                        response: parsed_resp,
                        group: group_name,
                        member_id: candidate.id,
                        model: candidate.model,
                        masked_replacements,
                        failovers,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        group = %group_name,
                        member = %candidate.id,
                        error = %err,
                        "upstream request transport failed; failing over"
                    );
                    if resolved.is_router_member {
                        self.router.record_failure(&group_name, &candidate.id, 15);
                    }
                    last_err = Some(GatewayError::Http(err));
                    failovers += 1;
                }
            }
        }

        Err(last_err.unwrap_or(GatewayError::NoHealthyMember(group_name)))
    }

    /// Real-time SSE passthrough for `"stream": true` `/v1/chat/completions` requests
    /// (required by CyberStrike, OpenCode, Codex CLI, and other streaming OpenAI-SDK clients).
    pub async fn forward_chat_completion_stream(
        &self,
        group_or_model: &str,
        specialty: Option<&str>,
        payload: Value,
    ) -> GatewayResult<Response> {
        let (group_name, candidates) =
            self.resolve_candidates_for_request(group_or_model, specialty)?;
        let block_egress = self.is_egress_blocked();

        let mut failovers = 0usize;
        let mut last_err: Option<GatewayError> = None;

        for resolved in candidates {
            let candidate = resolved.member;
            if block_egress && !candidate.is_local {
                continue;
            }
            let api_key = if let Some(direct) = resolved.direct_api_key {
                direct
            } else {
                match resolve_secret_ref(&candidate.api_key_ref, self.secrets.as_ref()) {
                    Ok(key) => key,
                    Err(err) => {
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 15);
                        }
                        last_err = Some(err);
                        failovers += 1;
                        continue;
                    }
                }
            };

            let mut upstream_body = payload.clone();
            if let Some(obj) = upstream_body.as_object_mut() {
                obj.insert("model".to_string(), Value::String(candidate.model.clone()));
                obj.insert("stream".to_string(), Value::Bool(true));
            }

            let mask_outbound =
                !candidate.is_local && self.privacy_masking_enabled.load(Ordering::Relaxed);
            let masker_snap = self.masker_snapshot();
            let mut session = masker_snap.new_session();
            let masked_replacements = if mask_outbound {
                session.mask_json_value(&mut upstream_body)
            } else {
                0
            };

            let url = format!("{}/chat/completions", candidate.base_url.trim_end_matches('/'));
            let mut req_builder = self.http.post(&url).json(&upstream_body);
            if !api_key.trim().is_empty() && api_key.trim() != "local-no-key" {
                req_builder = req_builder.bearer_auth(api_key.trim());
            }
            if candidate.base_url.to_ascii_lowercase().contains("opencode.ai") {
                req_builder = req_builder.header(
                    "x-opencode-session",
                    format!("handler-gw-{}-{}", candidate.provider, std::process::id()),
                );
            }

            let start = Instant::now();
            match req_builder.send().await {
                Ok(mut resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        let cooldown = resp
                            .headers()
                            .get("retry-after")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .unwrap_or(self.config.gateway.cooldown_429_secs)
                            .max(1);
                        let body_text = resp.text().await.unwrap_or_default();
                        if resolved.is_router_member {
                            self.router
                                .record_rate_limited(&group_name, &candidate.id, cooldown);
                        }
                        last_err = Some(GatewayError::UpstreamError {
                            status: 429,
                            body: body_text,
                        });
                        failovers += 1;
                        continue;
                    }
                    if status.as_u16() == 502 || status.as_u16() == 503 || status.as_u16() == 504 {
                        let body_text = resp.text().await.unwrap_or_default();
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 15);
                        }
                        last_err = Some(GatewayError::UpstreamError {
                            status: status.as_u16(),
                            body: body_text,
                        });
                        failovers += 1;
                        continue;
                    }
                    if !status.is_success() {
                        let body_text = resp.text().await.unwrap_or_default();
                        if resolved.is_router_member {
                            self.router.record_failure(&group_name, &candidate.id, 0);
                        }
                        return Err(GatewayError::UpstreamError {
                            status: status.as_u16(),
                            body: body_text,
                        });
                    }

                    let content_type = resp
                        .headers()
                        .get(CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("text/event-stream; charset=utf-8")
                        .to_string();
                    if resolved.is_router_member {
                        self.router.record_success(
                            &group_name,
                            &candidate.id,
                            start.elapsed().as_millis() as u64,
                            1,
                        );
                    }

                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
                    let unmask_pairs = if mask_outbound && session.has_mappings() {
                        session.owned_unmask_pairs()
                    } else {
                        Vec::new()
                    };
                    tokio::spawn(async move {
                        while let Ok(Some(chunk)) = resp.chunk().await {
                            let out_bytes = if !unmask_pairs.is_empty() {
                                let mut text = String::from_utf8_lossy(&chunk).into_owned();
                                for (placeholder, orig) in &unmask_pairs {
                                    if text.contains(placeholder.as_str()) {
                                        text = text.replace(placeholder.as_str(), orig.as_str());
                                    }
                                }
                                Bytes::from(text)
                            } else {
                                chunk
                            };
                            if tx.send(Ok(out_bytes)).await.is_err() {
                                break;
                            }
                        }
                    });

                    let mut response = Response::new(Body::from_stream(MpscByteStream(rx)));
                    let hdrs = response.headers_mut();
                    if let Ok(v) = HeaderValue::from_str(&content_type) {
                        hdrs.insert(CONTENT_TYPE, v);
                    }
                    hdrs.insert("cache-control", HeaderValue::from_static("no-cache"));
                    if let Ok(v) = HeaderValue::from_str(&group_name) {
                        hdrs.insert("x-handler-group", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&candidate.id) {
                        hdrs.insert("x-handler-member", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&candidate.model) {
                        hdrs.insert("x-handler-model", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&failovers.to_string()) {
                        hdrs.insert("x-handler-failovers", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&masked_replacements.to_string()) {
                        hdrs.insert("x-handler-masked-count", v);
                    }
                    return Ok(response);
                }
                Err(err) => {
                    if resolved.is_router_member {
                        self.router.record_failure(&group_name, &candidate.id, 15);
                    }
                    last_err = Some(GatewayError::Http(err));
                    failovers += 1;
                }
            }
        }

        Err(last_err.unwrap_or(GatewayError::NoHealthyMember(group_name)))
    }

    /// Forwards a TypeSafe System One request with egress guard, DPAPI key resolution, and state masking.
    pub async fn forward_system_one(
        &self,
        api_url: &str,
        api_key_ref: &str,
        mut payload: Value,
    ) -> GatewayResult<(Value, usize)> {
        let is_local = is_loopback_url(api_url);
        if self.is_egress_blocked() && !is_local {
            return Err(GatewayError::EgressBlocked(format!(
                "TypeSafe SystemOne endpoint '{api_url}' blocked while egress lock is active"
            )));
        }

        let api_key = resolve_secret_ref(api_key_ref, self.secrets.as_ref())?;
        let masker_snap = self.masker_snapshot();
        let mut session = masker_snap.new_session();
        let masked_count = if !is_local && self.privacy_masking_enabled.load(Ordering::Relaxed) {
            if let Some(state_val) = payload.get_mut("state") {
                session.mask_json_value(state_val)
            } else {
                0
            }
        } else {
            0
        };

        let mut req_builder = self.http.post(api_url).json(&payload);
        if !api_key.trim().is_empty() && api_key.trim() != "local-no-key" {
            req_builder = req_builder.bearer_auth(api_key.trim());
        }
        let resp = req_builder.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(GatewayError::UpstreamError {
                status: status.as_u16(),
                body,
            });
        }
        let mut parsed: Value = serde_json::from_str(&body)?;
        if !is_local && session.has_mappings() {
            session.unmask_json_value(&mut parsed);
        }
        Ok((parsed, masked_count))
    }

    /// Builds `/v1/models` preflight probes for every configured HTTP provider.
    pub fn build_preflight_endpoints(&self) -> Vec<PreflightEndpoint> {
        let mut out = Vec::new();
        for (name, provider) in &self.config.providers {
            let is_local = provider.is_loopback();
            let required = is_local || !self.is_egress_blocked();
            let api_key = resolve_secret_ref(provider.effective_key_ref(), self.secrets.as_ref())
                .unwrap_or_default();
            let expected_model = self
                .config
                .agent_groups
                .values()
                .flat_map(|g| g.members.iter())
                .find(|m| m.kind == "native_llm" && m.provider == *name && !m.model.is_empty())
                .map(|m| m.model.clone());

            out.push(PreflightEndpoint {
                name: name.clone(),
                base_url: provider.base_url.clone(),
                api_key,
                expected_model,
                required,
            });
        }
        out
    }
}

/// Async Axum middleware injecting gateway headers and recording request telemetry.
async fn request_telemetry_middleware(
    State(state): State<Arc<GatewayState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = Instant::now();
    let mut response = next.run(req).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    let headers = response.headers_mut();
    headers.insert("x-handler-gateway", HeaderValue::from_static("v0.3"));
    let lock_val = if state.is_egress_blocked() {
        HeaderValue::from_static("true")
    } else {
        HeaderValue::from_static("false")
    };
    headers.insert("x-handler-egress-locked", lock_val);

    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        duration_ms,
        "gateway handled request"
    );
    response
}

/// Result of binding the gateway listener with automatic conflict probing (`6520..=6530`).
pub struct BoundGateway {
    pub listener: TcpListener,
    pub actual_addr: String,
    pub port_shifted: bool,
}

/// Port availability & conflict probe result exposed to Tauri Settings UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortProbeResult {
    pub host: String,
    pub port: u16,
    pub status: String,
    pub suggested_port: u16,
    pub detail: String,
}

/// Builds the Axum router for the Handler local gateway (`127.0.0.1:6520`) + `/ws/team`.
pub fn build_router(state: Arc<GatewayState>) -> Router {
    let collab_router = collab_routes(Arc::clone(&state.collab));
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/models", get(handle_models))
        .route("/v1/preflight", get(handle_preflight))
        .route("/v1/groups", get(handle_groups))
        .route("/v1/port-probe", get(handle_port_probe))
        .route("/v1/privacy/lock", post(handle_privacy_lock))
        .route("/v1/privacy/preview", post(handle_privacy_preview))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route(
            "/v1/responses",
            post(crate::responses_bridge::handle_openai_responses),
        )
        .route(
            "/v1/messages",
            post(crate::anthropic_bridge::handle_anthropic_messages),
        )
        .route("/v1/systemone", post(handle_system_one))
        .route("/mcp", post(handle_mcp_router_rpc).get(handle_mcp_router_info))
        .route("/api/kb/asset", get(handle_kb_asset))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            request_telemetry_middleware,
        ))
        .with_state(state)
        .merge(collab_router)
}

/// Binds `preferred_addr` (e.g. `127.0.0.1:6520`); on `AddrInUse`, probes `port+1..=port+10` (capped at `6530` when starting from `6520`).
pub async fn bind_gateway_with_probe(preferred_addr: &str) -> GatewayResult<BoundGateway> {
    match TcpListener::bind(preferred_addr).await {
        Ok(listener) => {
            let actual = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| preferred_addr.to_string());
            Ok(BoundGateway {
                listener,
                actual_addr: actual,
                port_shifted: false,
            })
        }
        Err(first_err) if first_err.kind() == std::io::ErrorKind::AddrInUse => {
            if let Some((host, port)) = split_host_port(preferred_addr) {
                let end_port = if port == DEFAULT_GATEWAY_PORT {
                    GATEWAY_PORT_PROBE_MAX
                } else {
                    port.saturating_add(10)
                };
                for candidate_port in port.saturating_add(1)..=end_port {
                    let candidate_addr = format!("{host}:{candidate_port}");
                    if let Ok(listener) = TcpListener::bind(&candidate_addr).await {
                        let actual = listener
                            .local_addr()
                            .map(|a| a.to_string())
                            .unwrap_or(candidate_addr);
                        return Ok(BoundGateway {
                            listener,
                            actual_addr: actual,
                            port_shifted: true,
                        });
                    }
                }
            }
            Err(GatewayError::Io(first_err))
        }
        Err(err) => Err(GatewayError::Io(err)),
    }
}

/// Probes whether `host:port` is free, already running Handler Gateway, or occupied by another process.
pub async fn probe_gateway_port(host: &str, port: u16) -> PortProbeResult {
    let addr = format!("{host}:{port}");
    if TcpListener::bind(&addr).await.is_ok() {
        return PortProbeResult {
            host: host.to_string(),
            port,
            status: "free".to_string(),
            suggested_port: port,
            detail: format!("端口 {port} 可用"),
        };
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(450))
        .build();
    if let Ok(http) = client {
        if let Ok(resp) = http.get(format!("http://{addr}/health")).send().await {
            if let Ok(val) = resp.json::<Value>().await {
                if val.get("service").and_then(|s| s.as_str()) == Some("handler-gateway") {
                    return PortProbeResult {
                        host: host.to_string(),
                        port,
                        status: "handler_gateway".to_string(),
                        suggested_port: port,
                        detail: format!("端口 {port} 已被运行中的 Handler Gateway 占用，可直接复用"),
                    };
                }
            }
        }
    }

    let mut suggested = port;
    let end_port = if port == DEFAULT_GATEWAY_PORT {
        GATEWAY_PORT_PROBE_MAX
    } else {
        port.saturating_add(10)
    };
    for p in port.saturating_add(1)..=end_port {
        if TcpListener::bind(format!("{host}:{p}")).await.is_ok() {
            suggested = p;
            break;
        }
    }

    PortProbeResult {
        host: host.to_string(),
        port,
        status: "conflict".to_string(),
        suggested_port: suggested,
        detail: format!("端口 {port} 已被其他进程占用，建议切换至 {suggested}"),
    }
}

fn split_host_port(addr: &str) -> Option<(&str, u16)> {
    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.trim().parse::<u16>().ok()?;
    Some((host.trim(), port))
}

/// Serves the gateway on a pre-bound `TcpListener` (ideal for tests and embedded desktop control planes).
pub async fn serve_on(listener: TcpListener, state: Arc<GatewayState>) -> GatewayResult<()> {
    let app = build_router(state);
    axum::serve(listener, app).await?;
    Ok(())
}

/// Binds `state.config.gateway.listen` (or an override address) with port conflict auto-probe and serves until Ctrl+C.
pub async fn serve(state: Arc<GatewayState>, listen_override: Option<&str>) -> GatewayResult<()> {
    let addr = listen_override.unwrap_or(&state.config.gateway.listen);
    let bound = bind_gateway_with_probe(addr).await?;
    tracing::info!(listen = %bound.actual_addr, port_shifted = bound.port_shifted, "Handler gateway listening");
    let app = build_router(state);
    axum::serve(bound.listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn handle_health(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "handler-gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "secret_store": state.secrets.backend_name(),
        "privacy_masking": state.privacy_masking_enabled.load(Ordering::Relaxed),
        "block_all_egress": state.is_egress_blocked(),
        "team_room_open": state.collab.is_room_open()
    }))
}

#[derive(Debug, Deserialize)]
struct PortProbeQuery {
    #[serde(default = "default_probe_host")]
    host: String,
    #[serde(default = "default_probe_port")]
    port: u16,
}

fn default_probe_host() -> String {
    "127.0.0.1".to_string()
}

fn default_probe_port() -> u16 {
    DEFAULT_GATEWAY_PORT
}

async fn handle_port_probe(Query(q): Query<PortProbeQuery>) -> impl IntoResponse {
    Json(probe_gateway_port(&q.host, q.port).await)
}

async fn handle_models(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let mut data = vec![
        json!({
            "id": "active",
            "object": "model",
            "owned_by": "handler-gateway",
            "strategy": "active_route",
        }),
        json!({
            "id": "handler/active",
            "object": "model",
            "owned_by": "handler-gateway",
            "strategy": "active_route",
        }),
    ];
    for group in state.router.list_group_telemetry() {
        data.push(json!({
            "id": format!("group/{}", group.name),
            "object": "model",
            "owned_by": "handler-gateway",
            "strategy": group.strategy,
        }));
    }
    Json(json!({
        "object": "list",
        "data": data
    }))
}

async fn handle_preflight(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let endpoints = state.build_preflight_endpoints();
    let report = run_preflight_checks(endpoints, 3).await;
    let status = if report.all_required_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report))
}

async fn handle_groups(State(state): State<Arc<GatewayState>>) -> Json<Vec<GroupTelemetry>> {
    Json(state.router.list_group_telemetry())
}

#[derive(Debug, Deserialize)]
struct PrivacyLockRequest {
    block_all_egress: bool,
    #[serde(default)]
    privacy_masking: Option<bool>,
}

async fn handle_privacy_lock(
    State(state): State<Arc<GatewayState>>,
    Json(body): Json<PrivacyLockRequest>,
) -> impl IntoResponse {
    state.set_egress_blocked(body.block_all_egress);
    if let Some(masking) = body.privacy_masking {
        state.set_privacy_masking(masking);
    }
    Json(json!({
        "block_all_egress": state.is_egress_blocked(),
        "privacy_masking": state.privacy_masking_enabled.load(Ordering::Relaxed),
    }))
}

#[derive(Debug, Deserialize)]
struct PrivacyPreviewRequest {
    text: String,
}

#[derive(Debug, Serialize)]
struct PrivacyPreviewResponse {
    masked: String,
    restored: String,
    replacements: usize,
}

async fn handle_privacy_preview(
    State(state): State<Arc<GatewayState>>,
    Json(body): Json<PrivacyPreviewRequest>,
) -> Json<PrivacyPreviewResponse> {
    let masker_snap = state.masker_snapshot();
    let mut session = masker_snap.new_session();
    let masked = session.mask_str(&body.text).into_owned();
    let restored = session.unmask_str(&masked).into_owned();
    Json(PrivacyPreviewResponse {
        masked,
        restored,
        replacements: session.replacements(),
    })
}

async fn handle_chat_completions(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> GatewayResult<Response> {
    let group_or_model = headers
        .get("x-handler-group")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            payload
                .get("model")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
        })
        .ok_or_else(|| {
            GatewayError::InvalidConfig("request missing 'model' or 'X-Handler-Group' header".into())
        })?;

    let specialty = headers
        .get("x-handler-specialty")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let want_stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if want_stream {
        return state
            .forward_chat_completion_stream(&group_or_model, specialty, payload)
            .await;
    }

    let res = state
        .forward_chat_completion(&group_or_model, specialty, payload)
        .await?;

    let mut resp = Json(res.response).into_response();
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&res.group) {
        hdrs.insert("x-handler-group", v);
    }
    if let Ok(v) = HeaderValue::from_str(&res.member_id) {
        hdrs.insert("x-handler-member", v);
    }
    if let Ok(v) = HeaderValue::from_str(&res.failovers.to_string()) {
        hdrs.insert("x-handler-failovers", v);
    }
    if let Ok(v) = HeaderValue::from_str(&res.masked_replacements.to_string()) {
        hdrs.insert("x-handler-masked-count", v);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct SystemOneGatewayRequest {
    #[serde(default)]
    api_url: Option<String>,
    #[serde(default)]
    api_key_ref: Option<String>,
    #[serde(flatten)]
    payload: Value,
}

async fn handle_system_one(
    State(state): State<Arc<GatewayState>>,
    Json(body): Json<SystemOneGatewayRequest>,
) -> GatewayResult<Response> {
    let api_url = body
        .api_url
        .unwrap_or_else(|| state.config.judge.jev_api_url.clone());
    let api_key_ref = body
        .api_key_ref
        .unwrap_or_else(|| "secret://typesafe_api_key".to_string());
    let (resp_json, masked) = state
        .forward_system_one(&api_url, &api_key_ref, body.payload)
        .await?;
    let mut resp = Json(resp_json).into_response();
    if let Ok(v) = HeaderValue::from_str(&masked.to_string()) {
        resp.headers_mut().insert("x-handler-masked-count", v);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct KbAssetQuery {
    #[serde(default)]
    doc: String,
    src: String,
}

fn is_kb_secret_blacklisted(rel_norm: &str) -> bool {
    let low = rel_norm.replace('\\', "/").to_ascii_lowercase();
    for seg in low.split('/') {
        if matches!(
            seg,
            ".handler" | ".env" | ".git" | "mcp" | ".ssh" | ".aws" | "secrets"
        ) || seg.starts_with(".env.")
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg == "id_rsa"
            || seg == "id_ed25519"
            || seg == "secrets.json"
            || seg == "handler.toml"
        {
            return true;
        }
    }
    false
}

fn mime_for_asset(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("bmp") => "image/bmp",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("txt") | Some("md") | Some("log") => "text/plain; charset=utf-8",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// Serves local Knowledge Base images & attachments (`GET /api/kb/asset?doc=...&src=...`)
/// with strict canonicalization + root containment + ARTEX `CVE-2026-145661` secret blacklist.
async fn handle_kb_asset(
    State(state): State<Arc<GatewayState>>,
    Query(q): Query<KbAssetQuery>,
) -> Response {
    let Some(kb_root) = state.get_kb_root() else {
        return (StatusCode::NOT_FOUND, "KB root not mounted").into_response();
    };
    let Ok(canon_root) = kb_root.canonicalize() else {
        return (StatusCode::NOT_FOUND, "KB root invalid").into_response();
    };
    let clean_src = q
        .src
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .replace('\\', "/");
    if clean_src.is_empty()
        || clean_src.starts_with("http://")
        || clean_src.starts_with("https://")
        || clean_src.starts_with("data:")
    {
        return (StatusCode::BAD_REQUEST, "Invalid local asset src").into_response();
    }

    let doc_clean = q.doc.trim().replace('\\', "/");
    let doc_dir = if doc_clean.is_empty() {
        canon_root.clone()
    } else {
        canon_root
            .join(&doc_clean)
            .parent()
            .unwrap_or(&canon_root)
            .to_path_buf()
    };

    let candidates = [
        doc_dir.join(&clean_src),
        doc_dir.join("assets").join(&clean_src),
        canon_root.join(&clean_src),
        canon_root.join("assets").join(&clean_src),
    ];

    for cand in candidates {
        let Ok(canon) = cand.canonicalize() else {
            continue;
        };
        if !canon.starts_with(&canon_root) || !canon.is_file() {
            continue;
        }
        let rel_norm = canon
            .strip_prefix(&canon_root)
            .unwrap_or(&canon)
            .to_string_lossy()
            .replace('\\', "/");
        if is_kb_secret_blacklisted(&rel_norm) {
            return (
                StatusCode::FORBIDDEN,
                "Blocked by ARTEX CVE-2026-145661 secret path guard",
            )
                .into_response();
        }
        match tokio::fs::read(&canon).await {
            Ok(bytes) => {
                let mut resp = (StatusCode::OK, bytes).into_response();
                let headers = resp.headers_mut();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    HeaderValue::from_static(mime_for_asset(&canon)),
                );
                headers.insert(
                    axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
                headers.insert(
                    axum::http::header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=300"),
                );
                return resp;
            }
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Read asset failed").into_response(),
        }
    }

    (StatusCode::NOT_FOUND, "KB asset not found").into_response()
}

#[derive(Debug, Default, Deserialize)]
struct McpRouterQuery {
    #[serde(default)]
    profile: Option<String>,
}

fn parse_permission_ceiling_header(headers: &HeaderMap) -> Option<PermissionCeiling> {
    let raw = headers
        .get("x-handler-permission-ceiling")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)?;
    match raw.to_ascii_lowercase().as_str() {
        "read_only" | "readonly" | "read-only" => Some(PermissionCeiling::ReadOnly),
        "request_review" | "requestreview" | "request-review" | "review" => {
            Some(PermissionCeiling::RequestReview)
        }
        "jev_auto" | "jevauto" | "jev-auto" => Some(PermissionCeiling::JevAuto),
        "turbo" | "allow_all" => Some(PermissionCeiling::Turbo),
        _ => None,
    }
}

async fn handle_mcp_router_info(
    State(state): State<Arc<GatewayState>>,
    Query(query): Query<McpRouterQuery>,
) -> impl IntoResponse {
    Json(json!({
        "name": "handler-mcp-router",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "streamable_http",
        "enabled": state.is_mcp_router_enabled(),
        "endpoint": "/mcp",
        "profile": query.profile,
        "supported_profiles": ["web", "re", "ai_sec", "osint", "cluster_ext"]
    }))
}

async fn handle_mcp_router_rpc(
    State(state): State<Arc<GatewayState>>,
    Query(query): Query<McpRouterQuery>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    if !state.is_mcp_router_enabled() {
        let req_id = payload.get("id").cloned().unwrap_or(Value::Null);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": "Handler MCP Router is currently disabled. Enable it in Arsenal -> MCP Bus."
                }
            })),
        );
    }

    let caller_agent = headers
        .get("x-handler-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("external")
        .to_string();

    let profile = query
        .profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-handler-mcp-profile")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let ceiling = parse_permission_ceiling_header(&headers);

    let delegate = state
        .mcp_router
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Some(d) = delegate {
        let resp = d
            .handle_mcp_jsonrpc_with_context(&caller_agent, profile, ceiling, payload)
            .await;
        return (StatusCode::OK, Json(resp));
    }

    let req_id = payload.get("id").cloned().unwrap_or(Value::Null);
    let method = payload
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let fallback = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "handler-mcp-router", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => json!({ "jsonrpc": "2.0", "id": req_id, "result": { "tools": [] } }),
        _ => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("MCP Router delegate unavailable for method '{method}'") }
        }),
    };
    (StatusCode::OK, Json(fallback))
}
