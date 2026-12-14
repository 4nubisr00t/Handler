use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use handler_core::{McpServerConfig, RunMode};
use handler_runner::spill_if_needed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::builtin::BuiltinMcpServer;
use crate::error::{McpError, McpResult};
use crate::protocol::{ListToolsResult, McpCallOutput, McpCallResult, NamespacedTool};
use crate::transport::{HttpMcpTransport, McpTransport, SseMcpTransport, StdioMcpTransport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpServerState {
    Active,
    SkippedOffline,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerStatus {
    pub name: String,
    pub transport: String,
    pub offline_safe: bool,
    pub state: McpServerState,
    pub tool_count: usize,
    pub reason: String,
}

struct ConnectedServer {
    transport: Box<dyn McpTransport>,
}

/// Global Capture Guard cap (ARTEX 2026-12): prevent MCP output context bloat (>16KB spills to disk).
pub const GLOBAL_MCP_CAPTURE_GUARD_BYTES: usize = 16 * 1024;

/// Multi-MCP client hub managing heterogeneous stdio, HTTP, and built-in Rust MCP servers.
pub struct McpHub {
    servers: BTreeMap<String, ConnectedServer>,
    builtins: BTreeMap<String, Arc<dyn BuiltinMcpServer>>,
    statuses: Vec<McpServerStatus>,
    tools: BTreeMap<String, NamespacedTool>,
}

impl McpHub {
    pub fn empty() -> Self {
        Self {
            servers: BTreeMap::new(),
            builtins: BTreeMap::new(),
            statuses: Vec::new(),
            tools: BTreeMap::new(),
        }
    }

    pub fn register_builtin(&mut self, server: Arc<dyn BuiltinMcpServer>) {
        let name = server.name().to_string();
        let tool_list = server.list_tools();
        let count = tool_list.len();
        for info in tool_list {
            let qualified = format!("{name}:{}", info.name);
            self.tools.insert(
                qualified.clone(),
                NamespacedTool {
                    qualified_name: qualified,
                    server_name: name.clone(),
                    tool_name: info.name,
                    description: info.description,
                    input_schema: info.input_schema,
                },
            );
        }
        self.statuses.retain(|s| s.name != name);
        self.statuses.push(McpServerStatus {
            name: name.clone(),
            transport: "builtin_rust".to_string(),
            offline_safe: true,
            state: McpServerState::Active,
            tool_count: count,
            reason: "native zero-dependency Rust MCP".to_string(),
        });
        self.builtins.insert(name, server);
    }

    /// Connects configured MCP servers while filtering out `offline_safe = false` in `OfflineSolo` mode
    /// and skipping unavailable external stdio scripts (e.g. Python absent on clean Windows).
    pub async fn connect_from_configs(
        configs: &[McpServerConfig],
        mode: RunMode,
        timeout_secs: u64,
        working_dir: Option<&Path>,
    ) -> McpResult<Self> {
        let mut servers = BTreeMap::new();
        let mut statuses = Vec::with_capacity(configs.len());
        let mut tools = BTreeMap::new();

        for cfg in configs {
            if mode == RunMode::OfflineSolo && !cfg.offline_safe {
                tracing::info!(
                    server = %cfg.name,
                    "skipping online-only MCP server in offline_solo mode"
                );
                statuses.push(McpServerStatus {
                    name: cfg.name.clone(),
                    transport: cfg.transport.clone(),
                    offline_safe: cfg.offline_safe,
                    state: McpServerState::SkippedOffline,
                    tool_count: 0,
                    reason: "offline_safe=false skipped in offline_solo mode".to_string(),
                });
                continue;
            }

            let transport_res: McpResult<Box<dyn McpTransport>> = match cfg.transport.as_str() {
                "stdio" => {
                    let command = cfg.command.as_deref().ok_or_else(|| {
                        McpError::Config(format!(
                            "stdio MCP server '{}' is missing 'command'",
                            cfg.name
                        ))
                    })?;
                    StdioMcpTransport::spawn_with_env(
                        command,
                        &cfg.args,
                        &cfg.env,
                        working_dir,
                        timeout_secs,
                    )
                    .await
                    .map(|t| Box::new(t) as Box<dyn McpTransport>)
                }
                "sse" => {
                    let url = cfg.url.as_deref().ok_or_else(|| {
                        McpError::Config(format!(
                            "sse MCP server '{}' is missing 'url'",
                            cfg.name
                        ))
                    })?;
                    SseMcpTransport::connect_with_headers(url, &cfg.headers, timeout_secs)
                        .await
                        .map(|t| Box::new(t) as Box<dyn McpTransport>)
                }
                "http" | "streamable_http" => {
                    let url = cfg.url.as_deref().ok_or_else(|| {
                        McpError::Config(format!(
                            "http MCP server '{}' is missing 'url'",
                            cfg.name
                        ))
                    })?;
                    if url.trim_end_matches('/').ends_with("/sse") {
                        SseMcpTransport::connect_with_headers(url, &cfg.headers, timeout_secs)
                            .await
                            .map(|t| Box::new(t) as Box<dyn McpTransport>)
                    } else {
                        HttpMcpTransport::new_with_headers(url, &cfg.headers, timeout_secs)
                            .map(|t| Box::new(t) as Box<dyn McpTransport>)
                    }
                }
                other => {
                    return Err(McpError::Config(format!(
                        "unsupported MCP transport '{other}' for server '{}'",
                        cfg.name
                    )));
                }
            };

            let transport = match transport_res {
                Ok(t) => t,
                Err(err) => {
                    tracing::warn!(server = %cfg.name, error = %err, "optional MCP server unavailable; skipping");
                    statuses.push(McpServerStatus {
                        name: cfg.name.clone(),
                        transport: cfg.transport.clone(),
                        offline_safe: cfg.offline_safe,
                        state: McpServerState::Unavailable,
                        tool_count: 0,
                        reason: err.to_string(),
                    });
                    continue;
                }
            };

            let init_ok = async {
                let _init = transport
                    .request(
                        "initialize",
                        Some(json!({
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "handler", "version": env!("CARGO_PKG_VERSION")}
                        })),
                    )
                    .await?;
                transport
                    .notify("notifications/initialized", Some(json!({})))
                    .await?;
                let list_val = transport.request("tools/list", Some(json!({}))).await?;
                let list_res: ListToolsResult = serde_json::from_value(list_val)?;
                Ok::<ListToolsResult, McpError>(list_res)
            }
            .await;

            let list_res = match init_ok {
                Ok(r) => r,
                Err(err) => {
                    let _ = transport.shutdown().await;
                    tracing::warn!(server = %cfg.name, error = %err, "MCP server handshake failed; skipping");
                    statuses.push(McpServerStatus {
                        name: cfg.name.clone(),
                        transport: cfg.transport.clone(),
                        offline_safe: cfg.offline_safe,
                        state: McpServerState::Unavailable,
                        tool_count: 0,
                        reason: err.to_string(),
                    });
                    continue;
                }
            };

            let count = list_res.tools.len();

            for info in list_res.tools {
                let qualified = format!("{}:{}", cfg.name, info.name);
                tools.insert(
                    qualified.clone(),
                    NamespacedTool {
                        qualified_name: qualified,
                        server_name: cfg.name.clone(),
                        tool_name: info.name,
                        description: info.description,
                        input_schema: info.input_schema,
                    },
                );
            }

            statuses.push(McpServerStatus {
                name: cfg.name.clone(),
                transport: cfg.transport.clone(),
                offline_safe: cfg.offline_safe,
                state: McpServerState::Active,
                tool_count: count,
                reason: "connected".to_string(),
            });

            servers.insert(cfg.name.clone(), ConnectedServer { transport });
        }

        Ok(Self {
            servers,
            builtins: BTreeMap::new(),
            statuses,
            tools,
        })
    }

    pub fn statuses(&self) -> &[McpServerStatus] {
        &self.statuses
    }

    pub fn list_tools(&self) -> Vec<&NamespacedTool> {
        self.tools.values().collect()
    }

    pub fn get_tool(&self, qualified_name: &str) -> Option<&NamespacedTool> {
        self.tools.get(qualified_name)
    }

    /// Calls a namespaced `<server>:<tool>` and applies global <=16KB Capture Guard artifact spilling.
    pub async fn call_tool(
        &self,
        qualified_name: &str,
        arguments: Value,
        run_id: &str,
        action_id: &str,
        artifacts_dir: &Path,
        max_inline_bytes: usize,
    ) -> McpResult<McpCallOutput> {
        let effective_max_bytes = if max_inline_bytes == 0 {
            GLOBAL_MCP_CAPTURE_GUARD_BYTES
        } else {
            max_inline_bytes.min(GLOBAL_MCP_CAPTURE_GUARD_BYTES)
        };
        let (server_name, tool_name) = qualified_name
            .split_once(':')
            .ok_or_else(|| McpError::InvalidQualifiedTool(qualified_name.to_string()))?;

        if let Some(builtin) = self.builtins.get(server_name) {
            if !self.tools.contains_key(qualified_name) {
                return Err(McpError::ToolNotFound(qualified_name.to_string()));
            }
            let call_res = builtin.call_tool(tool_name, arguments).await?;
            let combined_text = call_res
                .content
                .iter()
                .filter_map(|c| c.text.as_deref())
                .collect::<Vec<_>>()
                .join("\n");
            let run_artifacts_dir = artifacts_dir.join(run_id);
            let filename = format!("{}_mcp.log", sanitize_filename(action_id));
            let spill = spill_if_needed(
                &combined_text,
                effective_max_bytes,
                &run_artifacts_dir,
                &filename,
            )?;
            return Ok(McpCallOutput {
                qualified_name: qualified_name.to_string(),
                is_error: call_res.is_error,
                inline_text: spill.inline_output,
                artifact_path: spill.full_output_path,
                total_bytes: spill.total_bytes,
                truncated: spill.truncated,
            });
        }

        let server = self
            .servers
            .get(server_name)
            .ok_or_else(|| McpError::ServerNotFound(server_name.to_string()))?;

        if !self.tools.contains_key(qualified_name) {
            return Err(McpError::ToolNotFound(qualified_name.to_string()));
        }

        let raw_result = server
            .transport
            .request(
                "tools/call",
                Some(json!({
                    "name": tool_name,
                    "arguments": arguments
                })),
            )
            .await?;

        let call_res: McpCallResult = serde_json::from_value(raw_result)?;
        let combined_text = call_res
            .content
            .iter()
            .filter_map(|c| c.text.as_deref())
            .collect::<Vec<_>>()
            .join("\n");

        let run_artifacts_dir = artifacts_dir.join(run_id);
        let filename = format!("{}_mcp.log", sanitize_filename(action_id));
        let spill = spill_if_needed(
            &combined_text,
            effective_max_bytes,
            &run_artifacts_dir,
            &filename,
        )?;

        Ok(McpCallOutput {
            qualified_name: qualified_name.to_string(),
            is_error: call_res.is_error,
            inline_text: spill.inline_output,
            artifact_path: spill.full_output_path,
            total_bytes: spill.total_bytes,
            truncated: spill.truncated,
        })
    }

    /// Gracefully shuts down all connected MCP transports.
    pub async fn shutdown_all(&self) -> McpResult<()> {
        for server in self.servers.values() {
            server.transport.shutdown().await?;
        }
        Ok(())
    }
}

fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "mcp_action".to_string()
    } else {
        out
    }
}
