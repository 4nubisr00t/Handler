use std::time::Duration;

use async_trait::async_trait;
use handler_core::GlobalConfig;
use reqwest::Client;
use serde::Deserialize;

use crate::error::{LlmError, LlmResult};
use crate::types::{ChatCompletionRequest, ChatCompletionResponse};

/// Asynchronous interface for OpenAI-compatible / Strata LLM backends.
#[async_trait]
pub trait LlmClient: Send + Sync {
    async fn chat(&self, request: &ChatCompletionRequest) -> LlmResult<ChatCompletionResponse>;
    fn model_name(&self) -> &str;
    fn max_ctx(&self) -> usize;
    fn max_output_tokens(&self) -> usize {
        2048
    }
}

/// OpenAI-compatible HTTP client targeting local Strata or remote gateways.
#[derive(Debug, Clone)]
pub struct OpenAiCompatClient {
    http: Client,
    base_url: String,
    api_key: String,
    model: String,
    max_ctx: usize,
    max_output_tokens: usize,
    session_id: String,
}

impl OpenAiCompatClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        model: impl Into<String>,
        max_ctx: usize,
        timeout_secs: u64,
    ) -> LlmResult<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(LlmError::Config("provider base_url cannot be empty".into()));
        }
        let model = model.into();
        if model.trim().is_empty() {
            return Err(LlmError::Config("model name cannot be empty".into()));
        }

        let http = Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()?;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let session_id = format!("handler-llm-{}-{nanos}", std::process::id());

        Ok(Self {
            http,
            base_url,
            api_key: api_key.into(),
            model,
            max_ctx,
            max_output_tokens: 2048,
            session_id,
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: usize) -> Self {
        self.max_output_tokens = max_output_tokens.max(1);
        self
    }

    /// Builds a client from `GlobalConfig`, selecting `agent_groups[group_name].members[member_index]`.
    pub fn from_global_config(
        cfg: &GlobalConfig,
        group_name: &str,
        member_index: usize,
    ) -> LlmResult<Self> {
        let group = cfg
            .agent_groups
            .get(group_name)
            .ok_or_else(|| LlmError::AgentGroupNotFound(group_name.to_string()))?;

        let member = group.members.get(member_index).ok_or_else(|| {
            LlmError::Config(format!(
                "agent group '{group_name}' has no member at index {member_index}"
            ))
        })?;

        let provider = cfg
            .providers
            .get(&member.provider)
            .ok_or_else(|| LlmError::ProviderNotFound(member.provider.clone()))?;

        let timeout_secs = cfg.runtime.default_timeout_secs.max(300);
        Ok(Self::new(
            &provider.base_url,
            &provider.api_key,
            &member.model,
            member.max_ctx,
            timeout_secs,
        )?
        .with_max_output_tokens(member.max_output_tokens))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Queries `GET <base_url>/models` to inspect available models on the local server.
    pub async fn list_models(&self) -> LlmResult<Vec<String>> {
        let url = format!("{}/models", self.base_url);
        let mut req = self.http.get(&url);
        if !self.api_key.is_empty() {
            req = req.bearer_auth(&self.api_key);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(LlmError::ApiError {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: ModelsResponse =
            serde_json::from_str(&body).map_err(|source| LlmError::JsonParse { source, raw: body })?;
        Ok(parsed.data.into_iter().map(|m| m.id).collect())
    }
}

#[async_trait]
impl LlmClient for OpenAiCompatClient {
    async fn chat(&self, request: &ChatCompletionRequest) -> LlmResult<ChatCompletionResponse> {
        let url = format!("{}/chat/completions", self.base_url);
        let send_once = |payload: &ChatCompletionRequest| {
            let mut req = self.http.post(&url).json(payload);
            if !self.api_key.is_empty() {
                req = req.bearer_auth(&self.api_key);
            }
            if self.base_url.to_ascii_lowercase().contains("opencode.ai") {
                req = req.header("x-opencode-session", &self.session_id);
            }
            req.send()
        };

        let resp = send_once(request).await?;
        let mut status = resp.status();
        let mut body = resp.text().await?;

        if !status.is_success()
            && request.response_format.is_some()
            && body.contains("structured_output_failed")
        {
            tracing::warn!(
                "server rejected response_format with structured_output_failed; retrying without response_format"
            );
            let mut fallback = request.clone();
            fallback.response_format = None;
            let retry_resp = send_once(&fallback).await?;
            status = retry_resp.status();
            body = retry_resp.text().await?;
        }

        if !status.is_success() {
            return Err(LlmError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        let parsed: ChatCompletionResponse =
            serde_json::from_str(&body).map_err(|source| LlmError::JsonParse { source, raw: body })?;
        if parsed.first_content().is_none() {
            return Err(LlmError::EmptyResponse);
        }
        Ok(parsed)
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn max_ctx(&self) -> usize {
        self.max_ctx
    }

    fn max_output_tokens(&self) -> usize {
        self.max_output_tokens
    }
}

#[derive(Debug, Deserialize)]
struct ModelsResponse {
    #[serde(default)]
    data: Vec<ModelEntry>,
}

#[derive(Debug, Deserialize)]
struct ModelEntry {
    id: String,
}
