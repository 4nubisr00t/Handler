use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures_core::Stream;
use handler_core::TelemetryMetric;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::GatewayResult;
use crate::server::GatewayState;

struct SseByteStream(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl Stream for SseByteStream {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Result of checking & translating an OpenAI Responses API request into Chat Completions (`H-03`).
/// Guarantees zero silent dropping of non-text inputs (e.g. images) or unsupported built-in tools.
#[derive(Debug, Clone)]
pub struct ResponsesTranslationReport {
    pub chat_payload: Value,
    /// Items that cannot be losslessly mapped to text-only chat completions (e.g. `input_image`, built-in tools).
    pub unsupported_items: Vec<String>,
    /// Explicit human-readable degradation notes when caller opts into degraded fallback.
    pub degradation_notes: Vec<String>,
}

/// Streaming telemetry separating SSE keepalive heartbeats from real Time-To-First-Content-Token (`H-03`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsesStreamTelemetry {
    /// True whenever a non-streaming upstream completion was buffered and re-emitted as SSE.
    pub buffered: bool,
    /// Number of `: keepalive` heartbeat packets sent prior to real content (NEVER counted as TTFT).
    pub keepalive_packets: u64,
    /// Elapsed milliseconds from request start to first real assistant content/tool_call payload.
    pub ttft_ms: Option<u64>,
    /// Tri-state token usage telemetry distinguishing upstream omission vs measured 0 vs positive count.
    pub cached_tokens: TelemetryMetric,
    pub reasoning_tokens: TelemetryMetric,
}

/// Inspects & converts an OpenAI Responses API (`POST /v1/responses`) payload into Chat Completions,
/// explicitly surfacing any non-text blocks or unsupported built-in tool declarations (`H-03`).
pub fn responses_request_to_chat_checked(payload: &Value) -> ResponsesTranslationReport {
    let mut messages: Vec<Value> = Vec::new();
    let mut unsupported_items: Vec<String> = Vec::new();
    let mut degradation_notes: Vec<String> = Vec::new();

    if let Some(instr) = payload
        .get("instructions")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        messages.push(json!({ "role": "system", "content": instr }));
    }

    match payload.get("input") {
        Some(Value::String(s)) => {
            messages.push(json!({ "role": "user", "content": s }));
        }
        Some(Value::Array(items)) => {
            for item in items {
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("message");
                match item_type {
                    "message" => {
                        let raw_role = item.get("role").and_then(Value::as_str).unwrap_or("user");
                        let role = match raw_role {
                            "developer" | "system" => "system",
                            "assistant" => "assistant",
                            _ => "user",
                        };
                        let (text, block_unsupported) =
                            extract_responses_content_checked(item.get("content"));
                        for u in block_unsupported {
                            degradation_notes.push(format!("message({role}): dropped {u}"));
                            unsupported_items.push(u);
                        }
                        if !text.is_empty() {
                            messages.push(json!({ "role": role, "content": text }));
                        }
                    }
                    "input_image" | "image_url" | "input_audio" | "input_file" => {
                        unsupported_items.push(item_type.to_string());
                        degradation_notes.push(format!(
                            "top-level non-text input block `{item_type}` cannot be losslessly mapped to text chat/completions"
                        ));
                    }
                    "function_call" => {
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("call_1");
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("tool");
                        let args = match item.get("arguments") {
                            Some(Value::String(s)) => s.clone(),
                            Some(other) => other.to_string(),
                            None => "{}".to_string(),
                        };
                        let tc = json!({
                            "id": call_id,
                            "type": "function",
                            "function": { "name": name, "arguments": args }
                        });
                        if let Some(last) = messages.last_mut() {
                            if last.get("role").and_then(Value::as_str) == Some("assistant")
                                && last.get("tool_calls").is_some()
                            {
                                if let Some(arr) = last["tool_calls"].as_array_mut() {
                                    arr.push(tc);
                                    continue;
                                }
                            }
                        }
                        messages.push(json!({
                            "role": "assistant",
                            "content": Value::Null,
                            "tool_calls": [tc]
                        }));
                    }
                    "function_call_output" => {
                        let call_id = item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("call_1");
                        let output = match item.get("output") {
                            Some(Value::String(s)) => s.clone(),
                            Some(other) => {
                                let (txt, unsup) = extract_responses_content_checked(Some(other));
                                for u in unsup {
                                    degradation_notes
                                        .push(format!("function_call_output({call_id}): {u}"));
                                    unsupported_items.push(u);
                                }
                                txt
                            }
                            None => String::new(),
                        };
                        let safe_output = if output.trim().is_empty() {
                            "(ok)".to_string()
                        } else {
                            output
                        };
                        messages.push(json!({
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": safe_output
                        }));
                    }
                    "reasoning" => {
                        // Reasoning summary metadata items are advisory and do not alter user input semantics.
                    }
                    other => {
                        if let Some(text) = item.get("text").and_then(Value::as_str) {
                            if !text.trim().is_empty() {
                                messages.push(json!({ "role": "user", "content": text }));
                            }
                        } else {
                            unsupported_items.push(format!("input_item:{other}"));
                            degradation_notes
                                .push(format!("unsupported input item type `{other}`"));
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if messages.is_empty() {
        messages.push(json!({ "role": "user", "content": "Hello" }));
    }

    let mut out = json!({
        "model": payload.get("model").and_then(Value::as_str).unwrap_or("active"),
        "messages": messages,
        "stream": false,
    });

    if let Some(max_tok) = payload
        .get("max_output_tokens")
        .or_else(|| payload.get("max_tokens"))
        .and_then(Value::as_u64)
    {
        out["max_tokens"] = json!(max_tok.clamp(256, 16384));
    }
    if let Some(temp) = payload.get("temperature").and_then(Value::as_f64) {
        out["temperature"] = json!(temp);
    }

    if let Some(tools) = payload.get("tools").and_then(Value::as_array) {
        let mut mapped_tools: Vec<Value> = Vec::new();
        for t in tools {
            let ttype = t.get("type").and_then(Value::as_str).unwrap_or("");
            if ttype == "function" {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                mapped_tools.push(json!({
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": t.get("description").and_then(Value::as_str).unwrap_or(""),
                        "parameters": t.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                    }
                }));
            } else if !ttype.is_empty() {
                // H-03: Never silently drop unsupported built-in tools (e.g. web_search_preview, file_search, code_interpreter).
                unsupported_items.push(format!("builtin_tool:{ttype}"));
                degradation_notes.push(format!(
                    "built-in Responses tool `{ttype}` is not supported by chat/completions bridge"
                ));
            }
        }
        if !mapped_tools.is_empty() {
            out["tools"] = Value::Array(mapped_tools);
        }
    }

    ResponsesTranslationReport {
        chat_payload: out,
        unsupported_items,
        degradation_notes,
    }
}

/// Converts an OpenAI Responses API (`POST /v1/responses`) request payload into standard
/// OpenAI `/v1/chat/completions` format (thin wrapper over `responses_request_to_chat_checked`).
pub fn responses_request_to_chat(payload: &Value) -> Value {
    responses_request_to_chat_checked(payload).chat_payload
}

fn extract_responses_content_checked(content: Option<&Value>) -> (String, Vec<String>) {
    let Some(val) = content else {
        return (String::new(), Vec::new());
    };
    if let Some(s) = val.as_str() {
        return (s.to_string(), Vec::new());
    }
    if let Some(arr) = val.as_array() {
        let mut parts = Vec::new();
        let mut unsupported = Vec::new();
        for p in arr {
            if let Some(s) = p.as_str() {
                parts.push(s.to_string());
                continue;
            }
            let ptype = p.get("type").and_then(Value::as_str).unwrap_or("");
            match ptype {
                "input_text" | "output_text" | "text" | "" => {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    }
                }
                "input_image" | "image_url" | "input_audio" | "input_file" => {
                    unsupported.push(ptype.to_string());
                }
                other => {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    } else {
                        unsupported.push(format!("content_part:{other}"));
                    }
                }
            }
        }
        return (parts.join("\n"), unsupported);
    }
    (val.to_string(), Vec::new())
}

/// Extracts tri-state `TelemetryMetric` for `cached_tokens` and `reasoning_tokens` from an upstream
/// chat completion response, strictly separating missing (`Unavailable`) from explicit `0` (`MeasuredZero`) (`H-03`).
pub fn extract_usage_metrics(chat_resp: &Value) -> (TelemetryMetric, TelemetryMetric) {
    let usage = chat_resp.get("usage");
    let cached_raw = usage.and_then(|u| {
        u.get("prompt_tokens_details")
            .or_else(|| u.get("input_tokens_details"))
            .and_then(|d| d.get("cached_tokens"))
            .and_then(Value::as_u64)
            .or_else(|| u.get("cached_tokens").and_then(Value::as_u64))
            .or_else(|| u.get("prompt_cache_hit_tokens").and_then(Value::as_u64))
    });
    let reasoning_raw = usage.and_then(|u| {
        u.get("completion_tokens_details")
            .or_else(|| u.get("output_tokens_details"))
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(Value::as_u64)
            .or_else(|| u.get("reasoning_tokens").and_then(Value::as_u64))
    });
    (
        TelemetryMetric::from_optional_u64(cached_raw),
        TelemetryMetric::from_optional_u64(reasoning_raw),
    )
}

/// Converts a standard OpenAI Chat Completion response into an OpenAI Responses API JSON object
/// with H-03 tri-state token telemetry and buffering/TTFT metadata.
pub fn chat_response_to_responses_with_telemetry(
    chat_resp: &Value,
    requested_model: &str,
    telemetry: &ResponsesStreamTelemetry,
) -> Value {
    let resp_id = chat_resp
        .get("id")
        .and_then(Value::as_str)
        .map(|s| format!("resp_{}", s.trim_start_matches("chatcmpl-")))
        .unwrap_or_else(|| format!("resp_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]));
    let choice = chat_resp
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let msg = choice.and_then(|c| c.get("message"));

    let mut output_items: Vec<Value> = Vec::new();
    let mut output_text_joined = String::new();

    if let Some(text) = msg
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        output_text_joined.push_str(text);
        output_items.push(json!({
            "id": format!("msg_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            "type": "message",
            "status": "completed",
            "role": "assistant",
            "content": [{
                "type": "output_text",
                "text": text,
                "annotations": []
            }]
        }));
    }

    if let Some(tcs) = msg.and_then(|m| m.get("tool_calls")).and_then(Value::as_array) {
        for (idx, tc) in tcs.iter().enumerate() {
            let call_id = tc
                .get("id")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            let name = tc
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("tool");
            let arguments = tc
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
                .unwrap_or("{}");
            output_items.push(json!({
                "id": format!("fc_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
                "type": "function_call",
                "status": "completed",
                "call_id": call_id,
                "name": name,
                "arguments": arguments
            }));
        }
    }

    let in_tok = chat_resp
        .get("usage")
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let out_tok = chat_resp
        .get("usage")
        .and_then(|u| u.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tot_tok = chat_resp
        .get("usage")
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(in_tok + out_tok);

    let (cached_metric, reasoning_metric) = extract_usage_metrics(chat_resp);
    let cached_json = match cached_metric {
        TelemetryMetric::Unavailable => Value::Null,
        TelemetryMetric::MeasuredZero => json!(0),
        TelemetryMetric::Value(n) => json!(n),
    };
    let reasoning_json = match reasoning_metric {
        TelemetryMetric::Unavailable => Value::Null,
        TelemetryMetric::MeasuredZero => json!(0),
        TelemetryMetric::Value(n) => json!(n),
    };

    let now_ts = chrono::Utc::now().timestamp();
    json!({
        "id": resp_id,
        "object": "response",
        "created_at": now_ts,
        "status": "completed",
        "error": Value::Null,
        "incomplete_details": Value::Null,
        "instructions": Value::Null,
        "model": requested_model,
        "output": output_items,
        "output_text": output_text_joined,
        "usage": {
            "input_tokens": in_tok,
            "input_tokens_details": { "cached_tokens": cached_json },
            "output_tokens": out_tok,
            "output_tokens_details": { "reasoning_tokens": reasoning_json },
            "total_tokens": tot_tok,
            "telemetry": {
                "cached_tokens": cached_metric,
                "reasoning_tokens": reasoning_metric
            }
        },
        "handler_meta": {
            "buffered": telemetry.buffered,
            "keepalive_packets": telemetry.keepalive_packets,
            "ttft_ms": telemetry.ttft_ms,
            "cached_tokens_metric": cached_metric,
            "reasoning_tokens_metric": reasoning_metric
        }
    })
}

/// Converts a standard OpenAI Chat Completion response into an OpenAI Responses API JSON object.
pub fn chat_response_to_responses(chat_resp: &Value, requested_model: &str) -> Value {
    let (cached_tokens, reasoning_tokens) = extract_usage_metrics(chat_resp);
    let tel = ResponsesStreamTelemetry {
        buffered: false,
        keepalive_packets: 0,
        ttft_ms: None,
        cached_tokens,
        reasoning_tokens,
    };
    chat_response_to_responses_with_telemetry(chat_resp, requested_model, &tel)
}

/// Renders a completed Responses API object as the exact SSE event stream expected by Codex & Grok CLIs.
pub fn format_responses_sse(resp_obj: &Value) -> String {
    let mut out = String::new();
    let resp_id = resp_obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("resp_1");
    let model = resp_obj
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("active");
    let created_at = resp_obj
        .get("created_at")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| chrono::Utc::now().timestamp());

    let mut seq: u64 = 0;
    let mut push_ev = |ev_type: &str, mut payload: Value| {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("sequence_number".to_string(), json!(seq));
        }
        seq += 1;
        out.push_str(&format!("event: {ev_type}\ndata: {payload}\n\n"));
    };

    let base_in_progress = json!({
        "id": resp_id,
        "object": "response",
        "created_at": created_at,
        "status": "in_progress",
        "error": Value::Null,
        "incomplete_details": Value::Null,
        "instructions": Value::Null,
        "model": model,
        "output": []
    });
    push_ev(
        "response.created",
        json!({
            "type": "response.created",
            "response": base_in_progress
        }),
    );
    push_ev(
        "response.in_progress",
        json!({
            "type": "response.in_progress",
            "response": base_in_progress
        }),
    );

    if let Some(items) = resp_obj.get("output").and_then(Value::as_array) {
        for (out_idx, item) in items.iter().enumerate() {
            let item_id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("item_0");
            match item.get("type").and_then(Value::as_str) {
                Some("message") => {
                    let text = item
                        .get("content")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(|c| c.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    push_ev(
                        "response.output_item.added",
                        json!({
                            "type": "response.output_item.added",
                            "output_index": out_idx,
                            "item": {
                                "id": item_id,
                                "type": "message",
                                "status": "in_progress",
                                "role": "assistant",
                                "content": []
                            }
                        }),
                    );
                    push_ev(
                        "response.content_part.added",
                        json!({
                            "type": "response.content_part.added",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "content_index": 0,
                            "part": { "type": "output_text", "text": "", "annotations": [], "logprobs": [] }
                        }),
                    );
                    push_ev(
                        "response.output_text.delta",
                        json!({
                            "type": "response.output_text.delta",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "content_index": 0,
                            "delta": text,
                            "logprobs": []
                        }),
                    );
                    push_ev(
                        "response.output_text.done",
                        json!({
                            "type": "response.output_text.done",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "content_index": 0,
                            "text": text,
                            "logprobs": []
                        }),
                    );
                    push_ev(
                        "response.content_part.done",
                        json!({
                            "type": "response.content_part.done",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "content_index": 0,
                            "part": { "type": "output_text", "text": text, "annotations": [], "logprobs": [] }
                        }),
                    );
                    push_ev(
                        "response.output_item.done",
                        json!({
                            "type": "response.output_item.done",
                            "output_index": out_idx,
                            "item": item
                        }),
                    );
                }
                Some("function_call") => {
                    let call_id = item.get("call_id").and_then(Value::as_str).unwrap_or("call_0");
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("tool");
                    let args = item.get("arguments").and_then(Value::as_str).unwrap_or("{}");
                    push_ev(
                        "response.output_item.added",
                        json!({
                            "type": "response.output_item.added",
                            "output_index": out_idx,
                            "item": {
                                "id": item_id,
                                "type": "function_call",
                                "status": "in_progress",
                                "call_id": call_id,
                                "name": name,
                                "arguments": ""
                            }
                        }),
                    );
                    push_ev(
                        "response.function_call_arguments.delta",
                        json!({
                            "type": "response.function_call_arguments.delta",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "delta": args
                        }),
                    );
                    push_ev(
                        "response.function_call_arguments.done",
                        json!({
                            "type": "response.function_call_arguments.done",
                            "item_id": item_id,
                            "output_index": out_idx,
                            "name": name,
                            "arguments": args
                        }),
                    );
                    push_ev(
                        "response.output_item.done",
                        json!({
                            "type": "response.output_item.done",
                            "output_index": out_idx,
                            "item": item
                        }),
                    );
                }
                _ => {}
            }
        }
    }

    push_ev(
        "response.completed",
        json!({
            "type": "response.completed",
            "response": resp_obj
        }),
    );
    out
}

/// Axum handler implementing `POST /v1/responses` (OpenAI Responses API <-> Handler Unified Gateway).
pub async fn handle_openai_responses(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> GatewayResult<Response> {
    let req_started = Instant::now();
    let want_stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let requested_model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("active")
        .to_string();

    let group_or_model = headers
        .get("x-handler-group")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| requested_model.clone());

    let specialty_owned = headers
        .get("x-handler-specialty")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let allow_degraded = headers
        .get("x-handler-allow-degraded")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    let translation = responses_request_to_chat_checked(&payload);
    // H-03: Never silently drop non-text input blocks (e.g. input_image) or unsupported built-in tools!
    if !translation.unsupported_items.is_empty() && !allow_degraded {
        let body = json!({
            "error": {
                "code": "unsupported_input",
                "type": "invalid_request_error",
                "message": format!(
                    "UnsupportedInput: /v1/responses bridge cannot losslessly map non-text or built-in items: [{}]. Pass `X-Handler-Allow-Degraded: true` to explicitly opt into degraded text-only forwarding.",
                    translation.unsupported_items.join(", ")
                ),
                "unsupported_items": translation.unsupported_items,
                "degradation_notes": translation.degradation_notes
            }
        });
        return Ok((StatusCode::BAD_REQUEST, Json(body)).into_response());
    }

    let degraded_header_val = if !translation.unsupported_items.is_empty() {
        Some(translation.unsupported_items.join(","))
    } else {
        None
    };

    let chat_payload = translation.chat_payload;

    if want_stream {
        // Stream SSE keepalive pings every 5s while waiting on upstream reasoning models.
        // H-03: Mark `buffered: true` AND separate keepalive count from real first-content TTFT!
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
        let state_c = Arc::clone(&state);
        let req_model_c = requested_model.clone();
        let active_model_hdr = state
            .get_active_target()
            .map(|t| t.model)
            .unwrap_or_else(|| requested_model.clone());
        tokio::spawn(async move {
            let fut = state_c.forward_chat_completion(
                &group_or_model,
                specialty_owned.as_deref(),
                chat_payload,
            );
            tokio::pin!(fut);
            let mut ping = tokio::time::interval(Duration::from_secs(5));
            ping.tick().await;
            let mut keepalive_packets: u64 = 0;
            let result = loop {
                tokio::select! {
                    res = &mut fut => break res,
                    _ = ping.tick() => {
                        keepalive_packets += 1;
                        if tx.send(Ok(Bytes::from_static(b": keepalive\n\n"))).await.is_err() {
                            return;
                        }
                    }
                }
            };
            match result {
                Ok(res) => {
                    let ttft_ms = req_started.elapsed().as_millis() as u64;
                    let (cached_tokens, reasoning_tokens) = extract_usage_metrics(&res.response);
                    let tel = ResponsesStreamTelemetry {
                        buffered: true,
                        keepalive_packets,
                        ttft_ms: Some(ttft_ms),
                        cached_tokens,
                        reasoning_tokens,
                    };
                    let resp_obj = chat_response_to_responses_with_telemetry(
                        &res.response,
                        &req_model_c,
                        &tel,
                    );
                    let sse = format_responses_sse(&resp_obj);
                    let _ = tx.send(Ok(Bytes::from(sse))).await;
                }
                Err(err) => {
                    let failed = json!({
                        "type": "response.failed",
                        "response": {
                            "id": "resp_err",
                            "object": "response",
                            "created_at": chrono::Utc::now().timestamp(),
                            "status": "failed",
                            "model": req_model_c,
                            "error": { "code": "gateway_error", "message": err.to_string() },
                            "output": []
                        }
                    });
                    let _ = tx
                        .send(Ok(Bytes::from(format!("event: response.failed\ndata: {failed}\n\n"))))
                        .await;
                }
            }
        });
        let mut resp = Response::new(Body::from_stream(SseByteStream(rx)));
        let hdrs = resp.headers_mut();
        hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        hdrs.insert("cache-control", HeaderValue::from_static("no-cache"));
        hdrs.insert("x-handler-buffered", HeaderValue::from_static("true"));
        if let Some(ref deg) = degraded_header_val {
            if let Ok(v) = HeaderValue::from_str(deg) {
                hdrs.insert("x-handler-degraded", v);
            }
        }
        if let Ok(v) = HeaderValue::from_str(&active_model_hdr) {
            hdrs.insert("x-handler-model", v);
        }
        return Ok(resp);
    }

    let res = state
        .forward_chat_completion(&group_or_model, specialty_owned.as_deref(), chat_payload)
        .await?;
    let ttft_ms = req_started.elapsed().as_millis() as u64;
    let (cached_tokens, reasoning_tokens) = extract_usage_metrics(&res.response);
    let tel = ResponsesStreamTelemetry {
        buffered: false,
        keepalive_packets: 0,
        ttft_ms: Some(ttft_ms),
        cached_tokens,
        reasoning_tokens,
    };

    let resp_obj = chat_response_to_responses_with_telemetry(&res.response, &requested_model, &tel);
    let mut resp = Json(resp_obj).into_response();

    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&res.group) {
        hdrs.insert("x-handler-group", v);
    }
    if let Ok(v) = HeaderValue::from_str(&res.model) {
        hdrs.insert("x-handler-model", v);
    }
    if let Ok(v) = HeaderValue::from_str(&res.masked_replacements.to_string()) {
        hdrs.insert("x-handler-masked-count", v);
    }
    if let Ok(v) = HeaderValue::from_str(&ttft_ms.to_string()) {
        hdrs.insert("x-handler-ttft-ms", v);
    }
    if let Some(ref deg) = degraded_header_val {
        if let Ok(v) = HeaderValue::from_str(deg) {
            hdrs.insert("x-handler-degraded", v);
        }
    }
    Ok(resp)
}
