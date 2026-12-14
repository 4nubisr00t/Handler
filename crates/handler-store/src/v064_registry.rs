use std::collections::BTreeMap;

use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::StoreResult;
use crate::store::GraphStore;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillRegistryStateRecord {
    pub slug: String,
    pub source: String, // "builtin" | "skills_sh" | "github" | "local"
    pub installed: bool,
    pub enabled: bool,
    pub uninstalled_builtin: bool,
    pub audit_status: String, // "pass" | "warn" | "fail" | "unchecked"
    pub audit_summary: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerV2Record {
    pub id: String,
    pub name: String,
    pub source: String,    // "builtin" | "discover" | "custom"
    pub transport: String, // "builtin_rust" | "stdio" | "sse" | "streamable_http"
    pub command_or_url: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub enabled: bool,
    pub host_app_path: Option<String>,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    pub last_probe_status: Option<String>, // "ok" | "host_app_stopped" | "error"
    pub last_tool_count: i64,
    #[serde(default)]
    pub last_tools: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default = "default_mcp_startup_timeout")]
    pub startup_timeout_secs: i64,
    #[serde(default)]
    pub docker_image: Option<String>,
    #[serde(default = "default_mcp_runtime_mode")]
    pub runtime_mode: String, // "native" | "docker"
    pub updated_at: i64,
}

fn default_mcp_startup_timeout() -> i64 {
    60
}

fn default_mcp_runtime_mode() -> String {
    "native".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpCallLogRecord {
    pub id: i64,
    pub server_id: String,
    pub tool_name: String,
    pub caller_agent: String,
    pub duration_ms: i64,
    pub success: bool,
    pub error_msg: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpCallStatsRecord {
    pub server_id: String,
    pub total_calls: i64,
    pub success_calls: i64,
    pub failed_calls: i64,
    pub failure_rate: f64,
    pub avg_duration_ms: f64,
    pub last_error: Option<String>,
    pub last_called_at: i64,
}

pub fn default_builtin_mcp_servers_v2() -> Vec<McpServerV2Record> {
    let now = Utc::now().timestamp();
    vec![
        McpServerV2Record {
            id: "cve".to_string(),
            name: "CVE-MCP".to_string(),
            source: "builtin".to_string(),
            transport: "builtin_rust".to_string(),
            command_or_url: "builtin://cve".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
            enabled: true,
            host_app_path: None,
            allowed_agents: vec!["*".to_string()],
            last_probe_status: Some("ok".to_string()),
            last_tool_count: 9,
            last_tools: Vec::new(),
            notes: "Rust 原生漏洞情报（NVD/EPSS/KEV/OSV + 24h SQLite 缓存）".to_string(),
            startup_timeout_secs: 60,
            docker_image: None,
            runtime_mode: "native".to_string(),
            updated_at: now,
        },
        McpServerV2Record {
            id: "kb".to_string(),
            name: "知识库-MCP".to_string(),
            source: "builtin".to_string(),
            transport: "builtin_rust".to_string(),
            command_or_url: "builtin://kb".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
            enabled: true,
            host_app_path: None,
            allowed_agents: vec!["*".to_string()],
            last_probe_status: Some("ok".to_string()),
            last_tool_count: 6,
            last_tools: Vec::new(),
            notes: "5 文件夹离线知识库 + FTS5 全文检索与 CRUD".to_string(),
            startup_timeout_secs: 60,
            docker_image: None,
            runtime_mode: "native".to_string(),
            updated_at: now,
        },
        McpServerV2Record {
            id: "docker".to_string(),
            name: "Docker-MCP".to_string(),
            source: "builtin".to_string(),
            transport: "builtin_rust".to_string(),
            command_or_url: "builtin://docker".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
            enabled: true,
            host_app_path: None,
            allowed_agents: vec!["*".to_string()],
            last_probe_status: Some("ok".to_string()),
            last_tool_count: 6,
            last_tools: Vec::new(),
            notes: "容器工作台与隔离渗透环境管理".to_string(),
            startup_timeout_secs: 60,
            docker_image: None,
            runtime_mode: "native".to_string(),
            updated_at: now,
        },
        McpServerV2Record {
            id: "kali-mcp".to_string(),
            name: "kali-mcp".to_string(),
            source: "builtin".to_string(),
            transport: "builtin_rust".to_string(),
            command_or_url: "builtin://kali_mcp".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
            enabled: true,
            host_app_path: None,
            allowed_agents: vec!["*".to_string()],
            last_probe_status: Some("ok".to_string()),
            last_tool_count: 15,
            last_tools: Vec::new(),
            notes: "Handler 原生 Rust Kali 15 工具总线（绑定 HostExecContext 与 PermissionCeiling，取代重复 codex-kali-mcp）".to_string(),
            startup_timeout_secs: 60,
            docker_image: None,
            runtime_mode: "native".to_string(),
            updated_at: now,
        },
    ]
}

impl GraphStore {
    // ---- skill_registry_state ----

    pub fn upsert_skill_registry_state(&self, rec: &SkillRegistryStateRecord) -> StoreResult<()> {
        let now = if rec.updated_at > 0 {
            rec.updated_at
        } else {
            Utc::now().timestamp()
        };
        self.conn().execute(
            "INSERT INTO skill_registry_state
                (slug, source, installed, enabled, uninstalled_builtin, audit_status, audit_summary, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(slug) DO UPDATE SET
                source = excluded.source,
                installed = excluded.installed,
                enabled = excluded.enabled,
                uninstalled_builtin = excluded.uninstalled_builtin,
                audit_status = excluded.audit_status,
                audit_summary = excluded.audit_summary,
                updated_at = excluded.updated_at",
            params![
                rec.slug,
                rec.source,
                if rec.installed { 1 } else { 0 },
                if rec.enabled { 1 } else { 0 },
                if rec.uninstalled_builtin { 1 } else { 0 },
                rec.audit_status,
                rec.audit_summary,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn get_skill_registry_state(&self, slug: &str) -> StoreResult<Option<SkillRegistryStateRecord>> {
        let row = self
            .conn()
            .query_row(
                "SELECT slug, source, installed, enabled, uninstalled_builtin, audit_status, audit_summary, updated_at
                 FROM skill_registry_state WHERE slug = ?1",
                params![slug],
                |r| {
                    Ok(SkillRegistryStateRecord {
                        slug: r.get(0)?,
                        source: r.get(1)?,
                        installed: r.get::<_, i64>(2)? != 0,
                        enabled: r.get::<_, i64>(3)? != 0,
                        uninstalled_builtin: r.get::<_, i64>(4)? != 0,
                        audit_status: r
                            .get::<_, Option<String>>(5)?
                            .unwrap_or_else(|| "unchecked".to_string()),
                        audit_summary: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_skill_registry_states(&self) -> StoreResult<Vec<SkillRegistryStateRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT slug, source, installed, enabled, uninstalled_builtin, audit_status, audit_summary, updated_at
             FROM skill_registry_state ORDER BY slug ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SkillRegistryStateRecord {
                slug: r.get(0)?,
                source: r.get(1)?,
                installed: r.get::<_, i64>(2)? != 0,
                enabled: r.get::<_, i64>(3)? != 0,
                uninstalled_builtin: r.get::<_, i64>(4)? != 0,
                audit_status: r
                    .get::<_, Option<String>>(5)?
                    .unwrap_or_else(|| "unchecked".to_string()),
                audit_summary: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn list_uninstalled_builtin_slugs(&self) -> StoreResult<Vec<String>> {
        let mut stmt = self.conn().prepare(
            "SELECT slug FROM skill_registry_state WHERE uninstalled_builtin = 1 ORDER BY slug ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn mark_skill_uninstalled(&self, slug: &str, is_builtin: bool) -> StoreResult<()> {
        let now = Utc::now().timestamp();
        let existing = self.get_skill_registry_state(slug)?;
        let source = if is_builtin {
            "builtin".to_string()
        } else {
            existing
                .as_ref()
                .map(|r| r.source.clone())
                .unwrap_or_else(|| "local".to_string())
        };
        let rec = SkillRegistryStateRecord {
            slug: slug.to_string(),
            source,
            installed: false,
            enabled: false,
            uninstalled_builtin: is_builtin,
            audit_status: existing
                .as_ref()
                .map(|r| r.audit_status.clone())
                .unwrap_or_else(|| "unchecked".to_string()),
            audit_summary: existing.and_then(|r| r.audit_summary),
            updated_at: now,
        };
        self.upsert_skill_registry_state(&rec)
    }

    pub fn set_skill_enabled_state(&self, slug: &str, source: &str, enabled: bool) -> StoreResult<()> {
        let now = Utc::now().timestamp();
        let existing = self.get_skill_registry_state(slug)?;
        let rec = SkillRegistryStateRecord {
            slug: slug.to_string(),
            source: existing
                .as_ref()
                .map(|r| r.source.clone())
                .unwrap_or_else(|| source.to_string()),
            installed: true,
            enabled,
            uninstalled_builtin: false,
            audit_status: existing
                .as_ref()
                .map(|r| r.audit_status.clone())
                .unwrap_or_else(|| "unchecked".to_string()),
            audit_summary: existing.and_then(|r| r.audit_summary),
            updated_at: now,
        };
        self.upsert_skill_registry_state(&rec)
    }

    pub fn set_skill_audit_state(
        &self,
        slug: &str,
        source: &str,
        audit_status: &str,
        audit_summary: Option<&str>,
    ) -> StoreResult<()> {
        let now = Utc::now().timestamp();
        let existing = self.get_skill_registry_state(slug)?;
        let rec = SkillRegistryStateRecord {
            slug: slug.to_string(),
            source: existing
                .as_ref()
                .map(|r| r.source.clone())
                .unwrap_or_else(|| source.to_string()),
            installed: existing.as_ref().map(|r| r.installed).unwrap_or(true),
            enabled: existing.as_ref().map(|r| r.enabled).unwrap_or(true),
            uninstalled_builtin: existing
                .as_ref()
                .map(|r| r.uninstalled_builtin)
                .unwrap_or(false),
            audit_status: audit_status.to_string(),
            audit_summary: audit_summary.map(ToString::to_string),
            updated_at: now,
        };
        self.upsert_skill_registry_state(&rec)
    }

    // ---- mcp_servers_v2 ----

    pub fn seed_default_builtin_mcps(&self) -> StoreResult<usize> {
        let mut inserted = 0usize;
        for rec in default_builtin_mcp_servers_v2() {
            let args_json = serde_json::to_string(&rec.args).unwrap_or_else(|_| "[]".to_string());
            let env_json = serde_json::to_string(&rec.env).unwrap_or_else(|_| "{}".to_string());
            let allowed_json = serde_json::to_string(&rec.allowed_agents)
                .unwrap_or_else(|_| "[\"*\"]".to_string());
            let last_tools_json =
                serde_json::to_string(&rec.last_tools).unwrap_or_else(|_| "[]".to_string());
            let n = self.conn().execute(
                "INSERT OR IGNORE INTO mcp_servers_v2
                    (id, name, source, transport, command_or_url, args_json, env_json, enabled, host_app_path, allowed_agents_json, last_probe_status, last_tool_count, last_tools_json, notes, startup_timeout_secs, docker_image, runtime_mode, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    rec.id,
                    rec.name,
                    rec.source,
                    rec.transport,
                    rec.command_or_url,
                    args_json,
                    env_json,
                    if rec.enabled { 1 } else { 0 },
                    rec.host_app_path,
                    allowed_json,
                    rec.last_probe_status,
                    rec.last_tool_count,
                    last_tools_json,
                    rec.notes,
                    rec.startup_timeout_secs.max(5),
                    rec.docker_image,
                    if rec.runtime_mode.is_empty() { "native" } else { &rec.runtime_mode },
                    rec.updated_at,
                ],
            )?;
            inserted += n;
        }
        Ok(inserted)
    }

    pub fn list_mcp_servers_v2(&self) -> StoreResult<Vec<McpServerV2Record>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, name, source, transport, command_or_url, args_json, env_json, enabled, host_app_path, allowed_agents_json, last_probe_status, last_tool_count, notes, startup_timeout_secs, docker_image, runtime_mode, updated_at, last_tools_json
             FROM mcp_servers_v2
             ORDER BY CASE source WHEN 'builtin' THEN 0 WHEN 'discover' THEN 1 ELSE 2 END, name ASC",
        )?;
        let rows = stmt.query_map([], map_mcp_v2_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_mcp_server_v2(&self, id_or_name: &str) -> StoreResult<Option<McpServerV2Record>> {
        let row = self
            .conn()
            .query_row(
                "SELECT id, name, source, transport, command_or_url, args_json, env_json, enabled, host_app_path, allowed_agents_json, last_probe_status, last_tool_count, notes, startup_timeout_secs, docker_image, runtime_mode, updated_at, last_tools_json
                 FROM mcp_servers_v2 WHERE id = ?1 OR name = ?1 LIMIT 1",
                params![id_or_name],
                map_mcp_v2_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn upsert_mcp_server_v2(&self, rec: &McpServerV2Record) -> StoreResult<()> {
        let now = if rec.updated_at > 0 {
            rec.updated_at
        } else {
            Utc::now().timestamp()
        };
        let args_json = serde_json::to_string(&rec.args).unwrap_or_else(|_| "[]".to_string());
        let env_json = serde_json::to_string(&rec.env).unwrap_or_else(|_| "{}".to_string());
        let allowed_json = serde_json::to_string(&rec.allowed_agents)
            .unwrap_or_else(|_| "[\"*\"]".to_string());
        let last_tools_json =
            serde_json::to_string(&rec.last_tools).unwrap_or_else(|_| "[]".to_string());
        self.conn().execute(
            "INSERT INTO mcp_servers_v2
                (id, name, source, transport, command_or_url, args_json, env_json, enabled, host_app_path, allowed_agents_json, last_probe_status, last_tool_count, last_tools_json, notes, startup_timeout_secs, docker_image, runtime_mode, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                source = excluded.source,
                transport = excluded.transport,
                command_or_url = excluded.command_or_url,
                args_json = excluded.args_json,
                env_json = excluded.env_json,
                enabled = excluded.enabled,
                host_app_path = excluded.host_app_path,
                allowed_agents_json = excluded.allowed_agents_json,
                last_probe_status = excluded.last_probe_status,
                last_tool_count = excluded.last_tool_count,
                last_tools_json = excluded.last_tools_json,
                notes = excluded.notes,
                startup_timeout_secs = excluded.startup_timeout_secs,
                docker_image = excluded.docker_image,
                runtime_mode = excluded.runtime_mode,
                updated_at = excluded.updated_at",
            params![
                rec.id,
                rec.name,
                rec.source,
                rec.transport,
                rec.command_or_url,
                args_json,
                env_json,
                if rec.enabled { 1 } else { 0 },
                rec.host_app_path,
                allowed_json,
                rec.last_probe_status,
                rec.last_tool_count,
                last_tools_json,
                rec.notes,
                rec.startup_timeout_secs.max(5),
                rec.docker_image,
                if rec.runtime_mode.is_empty() { "native" } else { &rec.runtime_mode },
                now,
            ],
        )?;
        Ok(())
    }

    pub fn set_mcp_server_v2_enabled(&self, id_or_name: &str, enabled: bool) -> StoreResult<bool> {
        let now = Utc::now().timestamp();
        let n = self.conn().execute(
            "UPDATE mcp_servers_v2 SET enabled = ?1, updated_at = ?2 WHERE id = ?3 OR name = ?3",
            params![if enabled { 1 } else { 0 }, now, id_or_name],
        )?;
        Ok(n > 0)
    }

    pub fn set_mcp_server_v2_allowed_agents(
        &self,
        id_or_name: &str,
        allowed_agents: &[String],
    ) -> StoreResult<bool> {
        let now = Utc::now().timestamp();
        let allowed_json = serde_json::to_string(allowed_agents)
            .unwrap_or_else(|_| "[\"*\"]".to_string());
        let n = self.conn().execute(
            "UPDATE mcp_servers_v2 SET allowed_agents_json = ?1, updated_at = ?2 WHERE id = ?3 OR name = ?3",
            params![allowed_json, now, id_or_name],
        )?;
        Ok(n > 0)
    }

    pub fn update_mcp_server_v2_probe(
        &self,
        id_or_name: &str,
        status: &str,
        tool_count: i64,
    ) -> StoreResult<bool> {
        let now = Utc::now().timestamp();
        let n = self.conn().execute(
            "UPDATE mcp_servers_v2 SET last_probe_status = ?1, last_tool_count = ?2, updated_at = ?3 WHERE id = ?4 OR name = ?4",
            params![status, tool_count, now, id_or_name],
        )?;
        Ok(n > 0)
    }

    pub fn update_mcp_server_v2_probe_with_tools(
        &self,
        id_or_name: &str,
        status: &str,
        tools: &[String],
    ) -> StoreResult<bool> {
        let now = Utc::now().timestamp();
        let tools_json = serde_json::to_string(tools).unwrap_or_else(|_| "[]".to_string());
        let n = self.conn().execute(
            "UPDATE mcp_servers_v2 SET last_probe_status = ?1, last_tool_count = ?2, last_tools_json = ?3, updated_at = ?4 WHERE id = ?5 OR name = ?5",
            params![status, tools.len() as i64, tools_json, now, id_or_name],
        )?;
        Ok(n > 0)
    }

    pub fn delete_mcp_server_v2(&self, id_or_name: &str) -> StoreResult<bool> {
        let n = self.conn().execute(
            "DELETE FROM mcp_servers_v2 WHERE id = ?1 OR name = ?1",
            params![id_or_name],
        )?;
        Ok(n > 0)
    }

    // ---- mcp_call_logs ----

    pub fn record_mcp_call_log(
        &self,
        server_id: &str,
        tool_name: &str,
        caller_agent: &str,
        duration_ms: i64,
        success: bool,
        error_msg: Option<&str>,
    ) -> StoreResult<i64> {
        let now = Utc::now().timestamp();
        self.conn().execute(
            "INSERT INTO mcp_call_logs
                (server_id, tool_name, caller_agent, duration_ms, success, error_msg, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                server_id,
                tool_name,
                caller_agent,
                duration_ms.max(0),
                if success { 1 } else { 0 },
                error_msg,
                now,
            ],
        )?;
        Ok(self.conn().last_insert_rowid())
    }

    pub fn list_mcp_call_logs(
        &self,
        since_epoch: i64,
        limit: usize,
    ) -> StoreResult<Vec<McpCallLogRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT id, server_id, tool_name, caller_agent, duration_ms, success, error_msg, created_at
             FROM mcp_call_logs
             WHERE created_at >= ?1
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_epoch, limit.clamp(1, 500) as i64], |r| {
            Ok(McpCallLogRecord {
                id: r.get(0)?,
                server_id: r.get(1)?,
                tool_name: r.get(2)?,
                caller_agent: r.get(3)?,
                duration_ms: r.get(4)?,
                success: r.get::<_, i64>(5)? != 0,
                error_msg: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn summarize_mcp_call_logs(&self, since_epoch: i64) -> StoreResult<Vec<McpCallStatsRecord>> {
        let mut stmt = self.conn().prepare(
            "SELECT
                server_id,
                COUNT(*) AS total_calls,
                SUM(CASE WHEN success != 0 THEN 1 ELSE 0 END) AS success_calls,
                SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_calls,
                AVG(duration_ms) AS avg_duration_ms,
                MAX(created_at) AS last_called_at,
                (SELECT error_msg FROM mcp_call_logs l2
                 WHERE l2.server_id = l1.server_id AND l2.success = 0 AND l2.created_at >= ?1
                 ORDER BY l2.created_at DESC, l2.id DESC LIMIT 1) AS last_error
             FROM mcp_call_logs l1
             WHERE created_at >= ?1
             GROUP BY server_id
             ORDER BY total_calls DESC",
        )?;
        let rows = stmt.query_map(params![since_epoch], |r| {
            let total: i64 = r.get(1)?;
            let success: i64 = r.get(2)?;
            let failed: i64 = r.get(3)?;
            let avg_ms: f64 = r.get::<_, Option<f64>>(4)?.unwrap_or(0.0);
            let failure_rate = if total > 0 {
                (failed as f64) / (total as f64)
            } else {
                0.0
            };
            Ok(McpCallStatsRecord {
                server_id: r.get(0)?,
                total_calls: total,
                success_calls: success,
                failed_calls: failed,
                failure_rate,
                avg_duration_ms: avg_ms,
                last_called_at: r.get(5)?,
                last_error: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }
}

fn map_mcp_v2_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<McpServerV2Record> {
    let args_raw: String = r.get(5)?;
    let env_raw: String = r.get(6)?;
    let allowed_raw: String = r.get(9)?;
    let last_tools_raw: String = r
        .get::<_, Option<String>>(17)?
        .unwrap_or_else(|| "[]".to_string());
    Ok(McpServerV2Record {
        id: r.get(0)?,
        name: r.get(1)?,
        source: r.get(2)?,
        transport: r.get(3)?,
        command_or_url: r.get(4)?,
        args: serde_json::from_str(&args_raw).unwrap_or_default(),
        env: serde_json::from_str(&env_raw).unwrap_or_default(),
        enabled: r.get::<_, i64>(7)? != 0,
        host_app_path: r.get(8)?,
        allowed_agents: serde_json::from_str(&allowed_raw).unwrap_or_else(|_| vec!["*".to_string()]),
        last_probe_status: r.get(10)?,
        last_tool_count: r.get::<_, Option<i64>>(11)?.unwrap_or(0),
        last_tools: serde_json::from_str(&last_tools_raw).unwrap_or_default(),
        notes: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        startup_timeout_secs: r.get::<_, Option<i64>>(13)?.unwrap_or(60),
        docker_image: r.get(14)?,
        runtime_mode: r
            .get::<_, Option<String>>(15)?
            .unwrap_or_else(|| "native".to_string()),
        updated_at: r.get(16)?,
    })
}
