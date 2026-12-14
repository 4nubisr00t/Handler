use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StashedAgentConfig {
    pub agent_id: String,
    pub config_path: String,
    pub existed: bool,
    pub original_content: Option<String>,
    pub stashed_at: String,
    /// H-08: SHA-256 of the verified original file prior to Handler modification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha256: Option<String>,
    /// H-08: Protected backup file path (`0600` on Unix / current-user ACL on Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    /// H-08: SHA-256 of the file immediately after Handler wrote its managed block (used for conflict detection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_write_sha256: Option<String>,
}

/// Per-agent conflict-aware restore item (`design-v0-6-5.md` §5.6, H-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreConfigItem {
    pub agent_id: String,
    pub config_path: String,
    pub backup_path: Option<String>,
    /// `"restored"` | `"conflict"` | `"failed"`
    pub status: String,
    pub message: String,
}

/// Structured summary reporting exact `已恢复 / 冲突 / 失败` outcomes (never blanket "无损还原").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRestoreReport {
    pub restored: Vec<RestoreConfigItem>,
    pub conflicts: Vec<RestoreConfigItem>,
    pub failed: Vec<RestoreConfigItem>,
}

impl McpRestoreReport {
    pub fn has_issues(&self) -> bool {
        !self.conflicts.is_empty() || !self.failed.is_empty()
    }

    pub fn summary_zh(&self) -> String {
        format!(
            "恢复结果：已恢复 {} / 冲突 {} / 失败 {}",
            self.restored.len(),
            self.conflicts.len(),
            self.failed.len()
        )
    }
}

/// Writes original file content to a protected backup file under `<handler_home>/config_backups/`,
/// restricts permissions (Unix `0600`), and reads back to verify SHA-256 matches before returning (`H-08`).
/// If backup or verification fails, returns `Err` so caller aborts without touching the original file.
pub fn write_verified_protected_backup(
    handler_home: &Path,
    backup_key: &str,
    original_bytes: &[u8],
) -> anyhow::Result<(PathBuf, String)> {
    let orig_sha = handler_core::sha256_hex(original_bytes);
    let backups_dir = handler_home.join("config_backups");
    fs::create_dir_all(&backups_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&backups_dir, fs::Permissions::from_mode(0o700));
    }
    let safe_key: String = backup_key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let backup_path = backups_dir.join(format!("{safe_key}.bak"));
    let tmp_path = backups_dir.join(format!(
        "{safe_key}.bak.tmp.{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(original_bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp_path, &backup_path)?;

    // Read-back verification: abort if stored bytes do not match original SHA-256!
    let (readback_sha, _) = handler_core::sha256_file_hex(&backup_path)?;
    if !readback_sha.eq_ignore_ascii_case(&orig_sha) {
        anyhow::bail!(
            "backup read-back SHA-256 mismatch for `{}` (expected {orig_sha}, got {readback_sha})",
            backup_path.display()
        );
    }
    Ok((backup_path, orig_sha))
}

/// Atomically writes `content` to `target` via sibling temp file + `sync_all` + rename,
/// then reads back and verifies SHA-256 (`H-08`).
pub fn atomic_write_verified(target: &Path, content: &str) -> anyhow::Result<String> {
    let expected_sha = handler_core::sha256_hex(content.as_bytes());
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(
        ".{fname}.handler.tmp.{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, target) {
        // Windows cross-replace fallback when target exists and rename returns AlreadyExists/PermissionDenied
        if cfg!(windows) {
            let copy_res = fs::copy(&tmp, target);
            let _ = fs::remove_file(&tmp);
            copy_res.map_err(|_| err)?;
        } else {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    let (live_sha, _) = handler_core::sha256_file_hex(target)?;
    if !live_sha.eq_ignore_ascii_case(&expected_sha) {
        anyhow::bail!(
            "atomic write verification failed for `{}` (expected {expected_sha}, got {live_sha})",
            target.display()
        );
    }
    Ok(live_sha)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentStashFile {
    #[serde(default)]
    pub entries: BTreeMap<String, StashedAgentConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDriftReport {
    pub drift_status: String, // "wired" | "env_isolated" | "unwired" | "replaced_by_magpie" | "unreachable"
    pub has_stash: bool,
    pub magpie_detected: bool,
    pub config_path: Option<String>,
    pub install_command: Option<String>,
}

pub fn agent_stash_path(handler_home: &Path) -> PathBuf {
    handler_home.join("agent_stash.json")
}

pub fn load_agent_stash(handler_home: &Path) -> AgentStashFile {
    let path = agent_stash_path(handler_home);
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<AgentStashFile>(&raw) {
            return parsed;
        }
    }
    AgentStashFile::default()
}

pub fn save_agent_stash(handler_home: &Path, stash: &AgentStashFile) -> anyhow::Result<()> {
    let path = agent_stash_path(handler_home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, serde_json::to_string_pretty(stash)?)?;
    Ok(())
}

pub fn native_config_path_for_agent(agent_id: &str, user_home: &Path) -> Option<PathBuf> {
    match agent_id.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude_code" | "claude_desktop" => {
            Some(user_home.join(".claude").join("settings.json"))
        }
        "codex" => Some(user_home.join(".codex").join("config.toml")),
        "opencode" => Some(
            user_home
                .join(".config")
                .join("opencode")
                .join("opencode.json"),
        ),
        "gemini" | "gemini_cli" => Some(user_home.join(".gemini").join("settings.json")),
        "antigravity_cli" | "antigravity" | "agy" => {
            Some(user_home.join(".gemini").join("antigravity").join("settings.json"))
        }
        "grok" | "gork" => Some(user_home.join(".grok").join("config.toml")),
        "openclaw" => Some(user_home.join(".openclaw").join("config.json")),
        "cyberstrike" => Some(user_home.join(".cyberstrike").join("config.toml")),
        "vscode" | "code" => Some(user_home.join(".vscode").join("handler_gateway.json")),
        "pi" => Some(user_home.join(".pi").join("agent").join("settings.json")),
        "hermes" => Some(user_home.join(".hermes").join("config.toml")),
        "deepseek_harness" | "deepseek" => {
            Some(user_home.join(".deepseek").join("config.toml"))
        }
        _ => None,
    }
}

pub fn install_command_for_agent(agent_id: &str) -> Option<&'static str> {
    match agent_id.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude_code" => Some("npm install -g @anthropic-ai/claude-code"),
        "codex" => Some("npm install -g @openai/codex"),
        "opencode" => Some("npm install -g opencode-ai"),
        "gemini" | "gemini_cli" => Some("npm install -g @google/gemini-cli"),
        "antigravity_cli" | "agy" => Some("npm install -g @google/antigravity-cli"),
        "cyberstrike" => Some("npm install -g @cyberstrike-io/cyberstrike"),
        "openclaw" => Some("npm install -g openclaw"),
        "grok" | "gork" => Some("powershell -NoProfile -Command \"irm https://grok.com/install.ps1 | iex\""),
        "vscode" | "code" => Some("winget install Microsoft.VisualStudioCode"),
        "pi" => Some("npm install -g @mariozechner/pi-coding-agent"),
        "hermes" => Some("pip install hermes-agent"),
        "deepseek_harness" | "deepseek" => Some("npm install -g deepseek-harness"),
        _ => None,
    }
}

/// Applies `global_takeover` wiring: stashes original config bytes (never overwriting an existing stash),
/// then writes Handler's gateway endpoint into the agent's native config format.
pub fn apply_global_takeover(
    agent_id: &str,
    endpoint: &str,
    bound_model: Option<&str>,
    handler_home: &Path,
    user_home: &Path,
) -> anyhow::Result<Option<PathBuf>> {
    let Some(cfg_path) = native_config_path_for_agent(agent_id, user_home) else {
        return Ok(None);
    };

    let mut stash = load_agent_stash(handler_home);
    if !stash.entries.contains_key(agent_id) {
        let existed = cfg_path.is_file();
        let (original_content, original_sha256, backup_path) = if existed {
            let orig_raw = fs::read_to_string(&cfg_path)?;
            // H-08: Backup + read-back SHA-256 verify BEFORE mutating original file!
            let (bak_path, sha) = write_verified_protected_backup(
                handler_home,
                &format!("gateway_{agent_id}"),
                orig_raw.as_bytes(),
            )?;
            (
                Some(orig_raw),
                Some(sha),
                Some(bak_path.display().to_string()),
            )
        } else {
            (None, None, None)
        };
        stash.entries.insert(
            agent_id.to_string(),
            StashedAgentConfig {
                agent_id: agent_id.to_string(),
                config_path: cfg_path.display().to_string(),
                existed,
                original_content,
                stashed_at: Utc::now().to_rfc3339(),
                original_sha256,
                backup_path,
                post_write_sha256: None,
            },
        );
        save_agent_stash(handler_home, &stash)?;
    }

    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing_raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let next_raw = render_native_agent_config(agent_id, &existing_raw, endpoint, bound_model)?;
    let post_sha = atomic_write_verified(&cfg_path, &next_raw)?;
    if let Some(entry) = stash.entries.get_mut(agent_id) {
        entry.post_write_sha256 = Some(post_sha);
        save_agent_stash(handler_home, &stash)?;
    }
    Ok(Some(cfg_path))
}

/// Restores the exact pre-Handler config from `agent_stash.json` (or deletes if newly created),
/// and guarantees that all Handler gateway & MCP router injected fields are genuinely stripped
/// from the agent's native config file(s) even without a stash entry.
pub fn disconnect_and_restore_agent(
    agent_id: &str,
    handler_home: &Path,
    user_home: &Path,
) -> anyhow::Result<bool> {
    let mut changed = false;
    let mut stash = load_agent_stash(handler_home);
    if let Some(entry) = stash.entries.remove(agent_id) {
        let cfg_path = PathBuf::from(&entry.config_path);
        if entry.existed {
            if let Some(parent) = cfg_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let raw_orig = entry.original_content.unwrap_or_default();
            let final_orig = if contains_handler_gateway_marker(&raw_orig) {
                strip_all_handler_gateway_fields(agent_id, &raw_orig)
            } else {
                raw_orig
            };
            fs::write(&cfg_path, final_orig)?;
        } else if cfg_path.is_file() {
            let _ = fs::remove_file(&cfg_path);
        }
        changed = true;
    }

    // Always verify & strip any remaining Handler gateway fields from the native config file
    // (covers cases where stash was missing, manually edited, or injected by an earlier version).
    if let Some(cfg_path) = native_config_path_for_agent(agent_id, user_home) {
        if cfg_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if contains_handler_gateway_marker(&raw) {
                    let cleaned = strip_all_handler_gateway_fields(agent_id, &raw);
                    if cleaned != raw {
                        fs::write(&cfg_path, cleaned)?;
                        changed = true;
                    }
                }
            }
        }
    }

    // Also strip any Handler MCP Router entry (`[mcp_servers.handler]` / `mcpServers.handler`) for this agent.
    let mcp_stash_key = format!("mcp_router:{}", agent_id.trim().to_ascii_lowercase());
    let mcp_stash_entry = stash.entries.remove(&mcp_stash_key);
    if strip_handler_mcp_from_agent_file(agent_id, mcp_stash_entry.as_ref(), user_home) {
        changed = true;
    }

    if changed {
        save_agent_stash(handler_home, &stash)?;
    }
    Ok(changed)
}

fn contains_handler_gateway_marker(raw: &str) -> bool {
    raw.contains("# handler:")
        || raw.contains("handler-local-gateway")
        || raw.contains("127.0.0.1:6520")
        || raw.contains("localhost:6520")
        || raw.contains("[model_providers.handler]")
        || raw.contains("[models.handler]")
        || raw.contains("model_provider = \"handler\"")
}

fn strip_all_handler_gateway_fields(agent_id: &str, raw: &str) -> String {
    let lower = agent_id.trim().to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "claude_code" | "claude_desktop" => {
            if let Ok(mut root) = serde_json::from_str::<Value>(raw) {
                if let Some(obj) = root.as_object_mut() {
                    if let Some(env_obj) = obj.get_mut("env").and_then(Value::as_object_mut) {
                        let base_is_handler = env_obj
                            .get("ANTHROPIC_BASE_URL")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.contains("127.0.0.1:6520") || s.contains("localhost:6520"));
                        if base_is_handler {
                            env_obj.remove("ANTHROPIC_BASE_URL");
                        }
                        if env_obj
                            .get("ANTHROPIC_AUTH_TOKEN")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s == "handler-local-gateway")
                        {
                            env_obj.remove("ANTHROPIC_AUTH_TOKEN");
                        }
                    }
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    return pretty;
                }
            }
            raw.to_string()
        }
        "opencode" => {
            if let Ok(mut root) = serde_json::from_str::<Value>(raw) {
                if let Some(obj) = root.as_object_mut() {
                    if let Some(prov) = obj.get_mut("provider").and_then(Value::as_object_mut) {
                        prov.remove("handler");
                    }
                    if obj
                        .get("model")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.starts_with("handler/"))
                    {
                        obj.remove("model");
                    }
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    return pretty;
                }
            }
            raw.to_string()
        }
        "gemini" | "gemini_cli" | "openclaw" | "antigravity_cli" | "vscode" | "pi" => {
            if let Ok(mut root) = serde_json::from_str::<Value>(raw) {
                if let Some(obj) = root.as_object_mut() {
                    obj.remove("handler");
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    return pretty;
                }
            }
            raw.to_string()
        }
        _ => {
            let cleaned = strip_handler_toml_block(raw);
            if cleaned.is_empty() {
                String::new()
            } else {
                format!("{cleaned}\n")
            }
        }
    }
}

fn strip_handler_mcp_from_agent_file(
    agent_id: &str,
    stash_entry: Option<&StashedAgentConfig>,
    user_home: &Path,
) -> bool {
    let aid = agent_id.trim().to_ascii_lowercase();
    let Some(cfg_path) = stash_entry
        .map(|e| PathBuf::from(&e.config_path))
        .or_else(|| mcp_config_path_for_agent(&aid, user_home))
    else {
        return false;
    };
    if !cfg_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return false;
    };
    let next = match aid.as_str() {
        "claude" | "claude_code" => {
            let Ok(mut root) = serde_json::from_str::<Value>(&raw) else {
                return false;
            };
            let removed = root
                .as_object_mut()
                .and_then(|o| o.get_mut("mcpServers"))
                .and_then(Value::as_object_mut)
                .and_then(|s| s.remove("handler"))
                .is_some();
            if !removed {
                return false;
            }
            serde_json::to_string_pretty(&root).unwrap_or(raw.clone())
        }
        "opencode" => {
            let Ok(mut root) = serde_json::from_str::<Value>(&raw) else {
                return false;
            };
            let removed = root
                .as_object_mut()
                .and_then(|o| o.get_mut("mcp"))
                .and_then(Value::as_object_mut)
                .and_then(|s| s.remove("handler"))
                .is_some();
            if !removed {
                return false;
            }
            serde_json::to_string_pretty(&root).unwrap_or(raw.clone())
        }
        _ => {
            if !raw.contains("# handler-mcp:") && !raw.contains("[mcp_servers.handler]") {
                return false;
            }
            let cleaned = strip_handler_mcp_toml_block(&raw);
            if cleaned.is_empty() {
                String::new()
            } else {
                format!("{cleaned}\n")
            }
        }
    };

    if let Some(entry) = stash_entry {
        if entry.existed {
            if let Some(ref orig) = entry.original_content {
                if !contains_handler_gateway_marker(orig)
                    && !orig.contains("# handler-mcp:")
                    && !orig.contains("[mcp_servers.handler]")
                {
                    let _ = fs::write(&cfg_path, orig);
                    return true;
                }
            }
        }
    }

    if stash_entry.is_some_and(|e| !e.existed) && next.trim().is_empty() {
        let _ = fs::remove_file(&cfg_path);
        return true;
    }
    if next != raw {
        let _ = fs::write(&cfg_path, next);
        return true;
    }
    false
}

pub fn probe_agent_drift(
    agent_id: &str,
    installed: bool,
    wiring_mode: &str,
    gateway_bound: bool,
    endpoint: &str,
    handler_home: &Path,
    user_home: &Path,
) -> AgentDriftReport {
    let stash = load_agent_stash(handler_home);
    probe_agent_drift_with_stash(
        agent_id,
        installed,
        wiring_mode,
        gateway_bound,
        endpoint,
        &stash,
        user_home,
    )
}

pub fn probe_agent_drift_with_stash(
    agent_id: &str,
    installed: bool,
    wiring_mode: &str,
    gateway_bound: bool,
    endpoint: &str,
    stash: &AgentStashFile,
    user_home: &Path,
) -> AgentDriftReport {
    let has_stash = stash.entries.contains_key(agent_id);
    let cfg_path = native_config_path_for_agent(agent_id, user_home);
    let raw = cfg_path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();

    let lower = raw.to_ascii_lowercase();
    let magpie_detected =
        lower.contains(":3425") || lower.contains("magpie") || lower.contains("127.0.0.1:3425");
    let points_to_handler = raw.contains(endpoint)
        || raw.contains("127.0.0.1:6520")
        || raw.contains("# handler:")
        || raw.contains("handler-local-gateway");

    let drift_status = if wiring_mode == "global_takeover" {
        if points_to_handler {
            "wired"
        } else if magpie_detected {
            "replaced_by_magpie"
        } else if !installed && cfg_path.as_ref().is_none_or(|p| !p.exists()) {
            "unreachable"
        } else {
            "unwired"
        }
    } else if gateway_bound {
        "env_isolated"
    } else if magpie_detected {
        "replaced_by_magpie"
    } else if !installed {
        "unreachable"
    } else {
        "unwired"
    };

    AgentDriftReport {
        drift_status: drift_status.to_string(),
        has_stash,
        magpie_detected,
        config_path: cfg_path.map(|p| p.display().to_string()),
        install_command: install_command_for_agent(agent_id).map(ToString::to_string),
    }
}

fn render_native_agent_config(
    agent_id: &str,
    existing_raw: &str,
    endpoint: &str,
    bound_model: Option<&str>,
) -> anyhow::Result<String> {
    let lower = agent_id.trim().to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "claude_code" | "claude_desktop" => {
            let mut root: Value = serde_json::from_str(existing_raw).unwrap_or_else(|_| json!({}));
            if !root.is_object() {
                root = json!({});
            }
            let obj = root.as_object_mut().unwrap();
            let env_val = obj.entry("env").or_insert_with(|| json!({}));
            if !env_val.is_object() {
                *env_val = json!({});
            }
            let env_obj = env_val.as_object_mut().unwrap();
            env_obj.insert("ANTHROPIC_BASE_URL".to_string(), json!(endpoint));
            env_obj.insert(
                "ANTHROPIC_AUTH_TOKEN".to_string(),
                json!("handler-local-gateway"),
            );
            if let Some(m) = bound_model.filter(|s| !s.trim().is_empty()) {
                obj.insert("model".to_string(), json!(m));
            }
            Ok(serde_json::to_string_pretty(&root)?)
        }
        "opencode" => {
            let mut root: Value = serde_json::from_str(existing_raw).unwrap_or_else(|_| json!({}));
            if !root.is_object() {
                root = json!({});
            }
            let obj = root.as_object_mut().unwrap();
            let prov = obj.entry("provider").or_insert_with(|| json!({}));
            if !prov.is_object() {
                *prov = json!({});
            }
            prov.as_object_mut().unwrap().insert(
                "handler".to_string(),
                json!({
                    "options": {
                        "baseURL": endpoint,
                        "apiKey": "handler-local-gateway"
                    }
                }),
            );
            if let Some(m) = bound_model.filter(|s| !s.trim().is_empty()) {
                obj.insert("model".to_string(), json!(format!("handler/{m}")));
            }
            Ok(serde_json::to_string_pretty(&root)?)
        }
        "gemini" | "gemini_cli" | "openclaw" | "antigravity_cli" | "vscode" | "pi" => {
            let mut root: Value = serde_json::from_str(existing_raw).unwrap_or_else(|_| json!({}));
            if !root.is_object() {
                root = json!({});
            }
            let obj = root.as_object_mut().unwrap();
            obj.insert(
                "handler".to_string(),
                json!({
                    "base_url": endpoint,
                    "api_key": "handler-local-gateway",
                    "model": bound_model.unwrap_or("default")
                }),
            );
            Ok(serde_json::to_string_pretty(&root)?)
        }
        "codex" => {
            let cleaned = strip_handler_toml_block(existing_raw);
            let model_line = bound_model
                .filter(|s| !s.trim().is_empty())
                .map(|m| format!("model = \"{m}\" # handler:model\n"))
                .unwrap_or_default();
            let top_block = format!(
                "# handler:top:begin\nmodel_provider = \"handler\" # handler:provider\n{model_line}# handler:top:end\n"
            );
            let table_block = format!(
                "# handler:begin\n[model_providers.handler]\nname = \"Handler Local Gateway\"\nbase_url = \"{endpoint}\"\nenv_key = \"OPENAI_API_KEY\"\nwire_api = \"responses\"\n# handler:end\n"
            );
            Ok(merge_toml_top_and_table(&cleaned, &top_block, &table_block))
        }
        "grok" | "gork" | "grok_cli" | "grok-cli" => {
            let cleaned = strip_handler_toml_block(existing_raw);
            let m = bound_model
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("active");
            let top_block = "# handler:top:begin\nmodel = \"handler\" # handler:model\n# handler:top:end\n";
            let table_block = format!(
                "# handler:begin\n[models.handler]\nmodel = \"{m}\"\napi_backend = \"responses\"\nbase_url = \"{endpoint}\"\napi_key_env = \"XAI_API_KEY\"\n# handler:end\n"
            );
            Ok(merge_toml_top_and_table(&cleaned, top_block, &table_block))
        }
        _ => {
            let cleaned = strip_handler_toml_block(existing_raw);
            let model_line = bound_model
                .filter(|s| !s.trim().is_empty())
                .map(|m| format!("model = \"{m}\" # handler:model\n"))
                .unwrap_or_default();
            let block = format!(
                "# handler:begin\nbase_url = \"{endpoint}\" # handler:endpoint\napi_key = \"handler-local-gateway\" # handler:key\n{model_line}# handler:end\n"
            );
            Ok(merge_toml_text(&cleaned, &block))
        }
    }
}

fn merge_toml_top_and_table(cleaned: &str, top_block: &str, table_block: &str) -> String {
    if cleaned.trim().is_empty() {
        format!("{top_block}\n{table_block}")
    } else {
        format!("{top_block}\n{}\n\n{table_block}", cleaned.trim())
    }
}

fn strip_handler_toml_block(raw: &str) -> String {
    let mut out = Vec::new();
    let mut skipping_marker = false;
    let mut skipping_handler_table = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == "# handler:begin" || t == "# handler:top:begin" {
            skipping_marker = true;
            continue;
        }
        if skipping_marker && (t == "# handler:end" || t == "# handler:top:end") {
            skipping_marker = false;
            continue;
        }
        if skipping_marker {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            if t == "[model_providers.handler]" || t == "[models.handler]" {
                skipping_handler_table = true;
                continue;
            } else {
                skipping_handler_table = false;
            }
        }
        if skipping_handler_table {
            continue;
        }
        if t.contains("# handler:")
            || t == "model_provider = \"handler\""
            || t == "model = \"handler\""
            || t.contains("handler-local-gateway")
            || (t.starts_with("base_url") && (t.contains("127.0.0.1:6520") || t.contains("localhost:6520")))
        {
            continue;
        }
        out.push(line);
    }
    out.join("\n").trim().to_string()
}

fn merge_toml_text(cleaned: &str, block: &str) -> String {
    if cleaned.is_empty() {
        block.to_string()
    } else {
        format!("{cleaned}\n\n{block}")
    }
}

/// Returns the MCP configuration file path for supported external CLI agents.
pub fn mcp_config_path_for_agent(agent_id: &str, user_home: &Path) -> Option<PathBuf> {
    match agent_id.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude_code" => Some(user_home.join(".claude.json")),
        "codex" => Some(user_home.join(".codex").join("config.toml")),
        "grok" | "gork" => Some(user_home.join(".grok").join("config.toml")),
        "opencode" => Some(user_home.join(".config").join("opencode").join("opencode.json")),
        "cyberstrike" => Some(user_home.join(".cyberstrike").join("config.toml")),
        _ => None,
    }
}

/// Writes the unified `"handler"` MCP Router entry into connected external Agents' global configs
/// after stashing original bytes into `agent_stash.json` under `mcp_router:<agent_id>`.
pub fn apply_mcp_router_to_external_agents(
    agent_ids: &[String],
    mcp_http_url: &str,
    handler_cli_bin: &str,
    handler_home: &Path,
    user_home: &Path,
) -> anyhow::Result<Vec<String>> {
    let mut stash = load_agent_stash(handler_home);
    let mut wired = Vec::new();

    for raw_id in agent_ids {
        let aid = raw_id.trim().to_ascii_lowercase();
        let Some(cfg_path) = mcp_config_path_for_agent(&aid, user_home) else {
            continue;
        };
        let stash_key = format!("mcp_router:{aid}");
        if !stash.entries.contains_key(&stash_key) {
            let existed = cfg_path.is_file();
            let (original_content, original_sha256, backup_path) = if existed {
                let raw_orig = fs::read_to_string(&cfg_path)?;
                // H-08: Verified protected backup MUST succeed before touching original config!
                let (bak_path, sha) = write_verified_protected_backup(
                    handler_home,
                    &format!("mcp_router_{aid}"),
                    raw_orig.as_bytes(),
                )?;
                (
                    Some(raw_orig),
                    Some(sha),
                    Some(bak_path.display().to_string()),
                )
            } else {
                (None, None, None)
            };
            stash.entries.insert(
                stash_key.clone(),
                StashedAgentConfig {
                    agent_id: aid.clone(),
                    config_path: cfg_path.display().to_string(),
                    existed,
                    original_content,
                    stashed_at: Utc::now().to_rfc3339(),
                    original_sha256,
                    backup_path,
                    post_write_sha256: None,
                },
            );
            // Persist backup record BEFORE mutating target file.
            save_agent_stash(handler_home, &stash)?;
        }

        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let existing = fs::read_to_string(&cfg_path).unwrap_or_default();
        let updated = match aid.as_str() {
            "claude" | "claude_code" => {
                let mut root: Value = serde_json::from_str(&existing).unwrap_or_else(|_| json!({}));
                if !root.is_object() {
                    root = json!({});
                }
                let obj = root.as_object_mut().unwrap();
                let servers = obj.entry("mcpServers").or_insert_with(|| json!({}));
                if !servers.is_object() {
                    *servers = json!({});
                }
                servers.as_object_mut().unwrap().insert(
                    "handler".to_string(),
                    json!({
                        "type": "http",
                        "url": mcp_http_url,
                        "headers": { "X-Handler-Agent": "claude" }
                    }),
                );
                serde_json::to_string_pretty(&root)?
            }
            "opencode" => {
                let mut root: Value = serde_json::from_str(&existing).unwrap_or_else(|_| json!({}));
                if !root.is_object() {
                    root = json!({});
                }
                let obj = root.as_object_mut().unwrap();
                let mcp = obj.entry("mcp").or_insert_with(|| json!({}));
                if !mcp.is_object() {
                    *mcp = json!({});
                }
                mcp.as_object_mut().unwrap().insert(
                    "handler".to_string(),
                    json!({
                        "type": "remote",
                        "url": mcp_http_url,
                        "enabled": true,
                        "headers": { "X-Handler-Agent": "opencode" }
                    }),
                );
                serde_json::to_string_pretty(&root)?
            }
            "codex" | "grok" | "gork" | "cyberstrike" => {
                let cleaned = strip_handler_mcp_toml_block(&existing);
                let escaped_bin = handler_cli_bin.replace('\\', "\\\\");
                let block = format!(
                    "# handler-mcp:begin\n[mcp_servers.handler]\nurl = \"{mcp_http_url}\"\ncommand = \"{escaped_bin}\"\nargs = [\"mcp-proxy\", \"--url\", \"{mcp_http_url}\", \"--agent\", \"{aid}\"]\n# handler-mcp:end\n"
                );
                merge_toml_text(&cleaned, &block)
            }
            _ => continue,
        };
        if let Ok(post_sha) = atomic_write_verified(&cfg_path, &updated) {
            if let Some(entry) = stash.entries.get_mut(&stash_key) {
                entry.post_write_sha256 = Some(post_sha);
            }
            wired.push(aid);
        }
    }

    save_agent_stash(handler_home, &stash)?;
    Ok(wired)
}

/// Conflict-aware restoration of all external Agent configs modified by Handler MCP Router (`H-08`):
/// - Compares current external file SHA-256 against `post_write_sha256`:
///   - Unmodified by user -> atomically restores original backup & verifies SHA-256, then removes backup -> `Restored`.
///   - Modified by user -> marks `Conflict`, preserves BOTH user's file and original backup file untouched -> `Conflict`.
///   - Write/verify failure -> preserves backup untouched -> `Failed`.
pub fn restore_mcp_router_external_agents_detailed(
    handler_home: &Path,
) -> anyhow::Result<McpRestoreReport> {
    let mut stash = load_agent_stash(handler_home);
    let keys: Vec<String> = stash
        .entries
        .keys()
        .filter(|k| k.starts_with("mcp_router:"))
        .cloned()
        .collect();
    let mut report = McpRestoreReport::default();

    for key in keys {
        let Some(entry) = stash.entries.get(&key).cloned() else {
            continue;
        };
        let cfg_path = PathBuf::from(&entry.config_path);
        let backup_path = entry.backup_path.as_ref().map(PathBuf::from);

        // 1. Check whether user manually edited the config file since Handler wrote it.
        if let Some(ref expected_post_sha) = entry.post_write_sha256 {
            if cfg_path.is_file() {
                match handler_core::sha256_file_hex(&cfg_path) {
                    Ok((live_sha, _)) if !live_sha.eq_ignore_ascii_case(expected_post_sha) => {
                        // H-08: User edited the file! Preserve BOTH current file AND backup; NEVER overwrite or delete backup!
                        report.conflicts.push(RestoreConfigItem {
                            agent_id: entry.agent_id.clone(),
                            config_path: entry.config_path.clone(),
                            backup_path: entry.backup_path.clone(),
                            status: "conflict".to_string(),
                            message: format!(
                                "检测到外部配置 `{}` 在启用路由后被手动修改，已保留当前文件与原备份 `{}` 供手工合并。",
                                entry.config_path,
                                entry.backup_path.as_deref().unwrap_or("(stash)")
                            ),
                        });
                        continue;
                    }
                    Err(e) => {
                        report.failed.push(RestoreConfigItem {
                            agent_id: entry.agent_id.clone(),
                            config_path: entry.config_path.clone(),
                            backup_path: entry.backup_path.clone(),
                            status: "failed".to_string(),
                            message: format!("读取外部配置失败，已保留原备份未清除: {e}"),
                        });
                        continue;
                    }
                    Ok(_) => {}
                }
            }
        }

        // 2. Unmodified (or legacy entry without post_write_sha256) -> atomic restore & verify!
        let restore_result: anyhow::Result<()> = if entry.existed {
            let orig_bytes = if let Some(ref bp) = backup_path {
                if bp.is_file() {
                    fs::read_to_string(bp)?
                } else {
                    entry.original_content.clone().unwrap_or_default()
                }
            } else {
                entry.original_content.clone().unwrap_or_default()
            };
            let restored_sha = atomic_write_verified(&cfg_path, &orig_bytes)?;
            if let Some(ref orig_sha) = entry.original_sha256 {
                if !restored_sha.eq_ignore_ascii_case(orig_sha) {
                    anyhow::bail!(
                        "restored SHA-256 mismatch (expected {orig_sha}, got {restored_sha})"
                    );
                }
            }
            Ok(())
        } else if cfg_path.is_file() {
            fs::remove_file(&cfg_path).map_err(Into::into)
        } else {
            Ok(())
        };

        match restore_result {
            Ok(()) => {
                // H-08: Delete backup & stash entry ONLY after verified restore succeeded!
                if let Some(ref bp) = backup_path {
                    let _ = fs::remove_file(bp);
                }
                stash.entries.remove(&key);
                report.restored.push(RestoreConfigItem {
                    agent_id: entry.agent_id.clone(),
                    config_path: entry.config_path.clone(),
                    backup_path: entry.backup_path.clone(),
                    status: "restored".to_string(),
                    message: format!("已原子恢复并校验 SHA-256：`{}`", entry.config_path),
                });
            }
            Err(err) => {
                // Keep backup & stash intact on failure!
                report.failed.push(RestoreConfigItem {
                    agent_id: entry.agent_id.clone(),
                    config_path: entry.config_path.clone(),
                    backup_path: entry.backup_path.clone(),
                    status: "failed".to_string(),
                    message: format!("恢复写入或校验失败（原备份已保留）: {err}"),
                });
            }
        }
    }

    save_agent_stash(handler_home, &stash)?;
    Ok(report)
}

/// Backwards-compatible wrapper returning the list of restored agent IDs.
pub fn restore_mcp_router_external_agents(
    handler_home: &Path,
) -> anyhow::Result<Vec<String>> {
    let report = restore_mcp_router_external_agents_detailed(handler_home)?;
    Ok(report.restored.into_iter().map(|i| i.agent_id).collect())
}

fn strip_handler_mcp_toml_block(raw: &str) -> String {
    let mut out = Vec::new();
    let mut skipping_marker = false;
    let mut skipping_mcp_table = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == "# handler-mcp:begin" {
            skipping_marker = true;
            continue;
        }
        if skipping_marker && t == "# handler-mcp:end" {
            skipping_marker = false;
            continue;
        }
        if skipping_marker {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            if t == "[mcp_servers.handler]" {
                skipping_mcp_table = true;
                continue;
            } else {
                skipping_mcp_table = false;
            }
        }
        if !skipping_mcp_table {
            out.push(line);
        }
    }
    out.join("\n").trim().to_string()
}
