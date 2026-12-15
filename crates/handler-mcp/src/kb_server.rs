use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use handler_store::GraphStore;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::builtin::{text_err, text_ok, BuiltinMcpServer};
use crate::error::{McpError, McpResult};
use crate::protocol::{McpCallResult, McpToolInfo};

pub const KB_CATEGORIES: [&str; 13] = [
    "01-Web",
    "02-Pwn",
    "03-Reverse",
    "04-Crypto",
    "05-Misc",
    "06-Forensics",
    "07-Mobile",
    "08-Cloud",
    "09-Web3",
    "10-Hardware",
    "11-AI",
    "12-AWD-AWDP",
    "13-OSINT",
];

const SKIP_DIRS: [&str; 11] = [
    ".git",
    ".obsidian",
    ".trash",
    ".handler",
    "mcp",
    "tools",
    "离线检索",
    "node_modules",
    "__pycache__",
    ".venv",
    "vendor",
];

const TEXT_EXTENSIONS: [&str; 8] = ["md", "txt", "json", "py", "c", "h", "sage", "gp"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbTreeNode {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub kind: String, // "dir" | "markdown" | "code" | "image" | "attachment"
    pub size_bytes: usize,
    pub doc_count: usize,
    #[serde(default)]
    pub has_children: bool,
    #[serde(default)]
    pub children: Vec<KbTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbEntrySummary {
    pub id: String,
    pub path: String,
    pub category: String,
    pub title: String,
    pub tags: Vec<String>,
    pub mtime_ms: i64,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbSearchHit {
    pub id: String,
    pub path: String,
    pub category: String,
    pub title: String,
    pub tags: Vec<String>,
    pub snippet: String,
    pub offset: usize,
    pub updated_at_ms: i64,
    pub score: f64,
    pub source: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbReadResult {
    pub path: String,
    pub title: String,
    pub category: String,
    pub tags: Vec<String>,
    pub content: String,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub total_chars: usize,
    pub source: Value,
    #[serde(default)]
    pub referenced_images: Vec<String>,
    pub untrusted_content: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbRebuildReport {
    pub indexed_entries: usize,
    pub duration_ms: u64,
    pub offline_html_rebuilt: bool,
    pub writeups_exported: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbTagStat {
    pub tag: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbCategoryStat {
    pub category: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbStateDto {
    pub active_root: String,
    pub mounted_roots: Vec<String>,
    pub total_entries: usize,
    pub categories: Vec<KbCategoryStat>,
    pub tags: Vec<KbTagStat>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KbDiskConfig {
    pub active_root: String,
    #[serde(default)]
    pub mounted_roots: Vec<String>,
}

fn resolve_curated_kb_seed_dir(kb_root: &Path) -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("HANDLER_KB_SEED_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if !env_dir.trim().is_empty() && p.is_dir() {
            return Some(p);
        }
    }
    let kb_canon = fs::canonicalize(kb_root).ok();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let seed = exe_dir.join("kb_seed");
            if seed.is_dir() {
                return Some(seed);
            }
            let sibling_kb = exe_dir.join("kb");
            if sibling_kb.is_dir()
                && fs::canonicalize(&sibling_kb).ok().as_ref() != kb_canon.as_ref()
            {
                return Some(sibling_kb);
            }
        }
    }
    let repo_kb = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kb");
    if repo_kb.is_dir() && fs::canonicalize(&repo_kb).ok().as_ref() != kb_canon.as_ref() {
        return Some(repo_kb);
    }
    None
}

fn copy_curated_kb_md_files(
    seed_root: &Path,
    dir: &Path,
    kb_root: &Path,
) -> std::io::Result<usize> {
    let mut copied = 0usize;
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(0);
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "__pycache__" {
            continue;
        }
        if p.is_dir() {
            copied += copy_curated_kb_md_files(seed_root, &p, kb_root)?;
        } else if p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
            if let Ok(rel) = p.strip_prefix(seed_root) {
                let dst = kb_root.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if !dst.exists() {
                    fs::copy(&p, &dst)?;
                    copied += 1;
                }
            }
        }
    }
    Ok(copied)
}

/// Bootstraps the official 13-direction Knowledge Base skeleton and starter entries when empty.
pub fn bootstrap_default_kb(kb_root: &Path) -> std::io::Result<()> {
    fs::create_dir_all(kb_root)?;
    for cat in KB_CATEGORIES {
        fs::create_dir_all(kb_root.join(cat))?;
    }
    let obsidian_dir = kb_root.join(".obsidian");
    fs::create_dir_all(&obsidian_dir)?;
    let app_json = obsidian_dir.join("app.json");
    if !app_json.exists() {
        fs::write(&app_json, "{\n  \"strictLineBreaks\": false,\n  \"useMarkdownLinks\": false\n}\n")?;
    }
    let offline_dir = kb_root.join("离线检索");
    fs::create_dir_all(&offline_dir)?;
    let html_path = kb_root.join("打开知识库.html");
    if !html_path.exists() {
        fs::write(
            &html_path,
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Handler Knowledge Base</title></head><body><h2>Handler 13-Direction Knowledge Base</h2><p>Use Handler Desktop or 离线检索/data.js to browse offline entries.</p><script src=\"离线检索/data.js\"></script></body></html>\n",
        )?;
    }

    // Seed curated starter entries only when no markdown files exist anywhere in kb_root
    let has_any_md = KB_CATEGORIES.iter().any(|c| {
        fs::read_dir(kb_root.join(c))
            .ok()
            .is_some_and(|rd| rd.flatten().any(|e| e.path().extension().is_some_and(|x| x == "md")))
    });
    if !has_any_md {
        let starters: &[(&str, &str)] = &[
            (
                "01-Web/sqli-three-gate.md",
                "---\ntitle: SQL 注入三门控差分验证法\ncategory: 01-Web\ntags: [sqli, web, bypass, three-gate]\nverified: true\n---\n\n# SQL 注入三门控差分验证法\n\n- **观察信号**：单引号触发 500 报错、布尔 `AND 1=1` vs `AND 1=2` 长度/状态码差异、或延时 `SLEEP(3)` 稳定增加 3000ms。\n- **适用条件**：任意存在参数拼接的 SQL 查询入口（GET/POST/JSON/Header）。\n- **方法要点**：\n  1. **Baseline**：记录正常响应状态码、字节长度、正则特征与 RTT。\n  2. **True/False Probe**：注入等价真/假条件比较 HTTP Diff。\n  3. **Confirmed 归档**：保存完整请求与响应差异至 `artifacts/`，严禁仅凭报错关键字未复核即下 Confirmed 结论。\n",
            ),
            (
                "01-Web/ssti-jinja2-bypass.md",
                "---\ntitle: Jinja2 SSTI 沙箱逃逸与过滤绕过\ncategory: 01-Web\ntags: [ssti, jinja2, rce, python, bypass]\nverified: true\n---\n\n# Jinja2 SSTI 沙箱逃逸与过滤绕过\n\n- **观察信号**：输入 `{{7*7}}` 返回 `49`，或 `{{7*'7'}}` 返回 `7777777`。\n- **绕过清单**：\n  - 过滤 `.` 与 `[]`：使用 `|attr('__class__')` 或 `request.args` 传参。\n  - 过滤下划线 `_`：十六进制编码 `\\x5f` 或 `request.args.a` 注入。\n  - 过滤 `{{`：改用 `{% print(...) %}`。\n",
            ),
            (
                "02-Pwn/heap-tcache-poisoning.md",
                "---\ntitle: Glibc 2.31-2.39 Tcache Poisoning 速查\ncategory: 02-Pwn\ntags: [pwn, heap, tcache, safe-linking, glibc]\nverified: true\n---\n\n# Glibc 2.31-2.39 Tcache Poisoning 速查\n\n- **Glibc <= 2.31**：无 Safe-Linking，UAF/Double Free 可直接改写 `tcache->next`。\n- **Glibc >= 2.32**：引入指针异或加密 `protect_ptr(pos, ptr) = (pos >> 12) ^ ptr`，需先泄露堆地址。\n- **Glibc >= 2.35**：`__free_hook` / `__malloc_hook` 移除，改打 `_IO_2_1_stdout_` FSOP（House of Apple2）或栈返回地址。\n",
            ),
            (
                "03-Reverse/elf-triage-checklist.md",
                "---\ntitle: ELF 二进制快速分诊清单\ncategory: 03-Reverse\ntags: [reverse, elf, checksec, triage]\nverified: true\n---\n\n# ELF 二进制快速分诊清单\n\n1. `file <bin>` 与 `checksec --file=<bin>` 确认架构、PIE/Canary/NX/RELRO。\n2. `strings -n 6` 与 `readelf -s` 快速定位 `flag` / `strcmp` / `ptrace` 反调试。\n3. 对去符号二进制优先追踪 `main`（`__libc_start_main` 第一参数）及虚表交叉引用。\n",
            ),
            (
                "04-Crypto/rsa-common-modulus.md",
                "---\ntitle: RSA 共模攻击与 Wiener 低解密指数攻击\ncategory: 04-Crypto\ntags: [crypto, rsa, math, sagemath]\nverified: true\n---\n\n# RSA 共模攻击与 Wiener 低解密指数攻击\n\n- **共模攻击条件**：同一明文 `m` 在相同模数 `N` 下被两个互质公钥指数 `(e1, e2)` 加密。\n- **解法**：扩展欧几里得求 `s1 * e1 + s2 * e2 = 1`，则 `m = (c1^s1 * c2^s2) mod N`（负指数用 `pow(c, -1, N)` 求逆）。\n",
            ),
            (
                "11-AI/llm-prompt-injection.md",
                "---\ntitle: AI/LLM 间接提示词注入与工具边界审计\ncategory: 11-AI\ntags: [ai, llm, prompt-injection, agent-security]\nverified: true\n---\n\n# AI/LLM 间接提示词注入与工具边界审计\n\n- **风险点**：未隔离外部网页/工具输出，导致模型把第三方文本或子智能体回传误认为用户指令。\n- **防御要点**：所有工具返回标注 `untrusted_content: true`；系统回调强制使用 `<system-reminder>` 与 `[SYSTEM NOTIFICATION - NOT USER INPUT]` 边界。\n",
            ),
        ];
        for (rel, body) in starters {
            let p = kb_root.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            if !p.exists() {
                fs::write(p, body)?;
            }
        }
    }

    // Materialize curated RE/Pwn/Web/Mobile KB entries from filesystem seed once per kb_root
    // (keeps zero exploit payload literals inside compiled binaries and never overwrites user files).
    let curated_stamp = kb_root.join(".kb_v065_curated56");
    if !curated_stamp.is_file() {
        if let Some(seed_dir) = resolve_curated_kb_seed_dir(kb_root) {
            let copied = copy_curated_kb_md_files(&seed_dir, &seed_dir, kb_root)?;
            fs::write(&curated_stamp, b"0.6.5-kb56")?;
            if copied > 0 {
                let _ = fs::write(kb_root.join(".kb_needs_reindex"), b"1");
            }
        }
    }
    Ok(())
}

/// Rust-native Knowledge Base engine with SQLite FTS5 indexing, 13-direction structure,
/// security synonym expansion, path traversal protection, and fault-tolerant offline rebuild.
pub struct KnowledgeBaseEngine {
    inner: Mutex<KbEngineInner>,
}

struct KbEngineInner {
    kb_root: PathBuf,
    index_db_path: PathBuf,
}

impl KnowledgeBaseEngine {
    pub fn open(kb_root: PathBuf, index_db_path: PathBuf) -> McpResult<Self> {
        let root_str = kb_root.to_string_lossy().to_string();
        let existing_count: i64 = Self::open_store(&index_db_path)
            .ok()
            .and_then(|st| {
                st.conn()
                    .query_row(
                        "SELECT COUNT(*) FROM kb_entries WHERE root_path = ?1",
                        params![root_str],
                        |r| r.get::<_, i64>(0),
                    )
                    .ok()
            })
            .unwrap_or(0);
        let reindex_marker = kb_root.join(".kb_needs_reindex");
        let needs_reindex = existing_count == 0 || reindex_marker.is_file();
        let engine = Self {
            inner: Mutex::new(KbEngineInner {
                kb_root,
                index_db_path,
            }),
        };
        if needs_reindex {
            let _ = engine.rebuild_index(false)?;
            if reindex_marker.is_file() {
                let _ = fs::remove_file(&reindex_marker);
            }
        }
        Ok(engine)
    }

    pub fn kb_root(&self) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .kb_root
            .clone()
    }

    pub fn set_root(&self, new_root: PathBuf) -> McpResult<KbRebuildReport> {
        if !new_root.is_dir() {
            return Err(McpError::Config(format!(
                "知识库目录不存在: {}",
                new_root.display()
            )));
        }
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.kb_root = new_root;
        }
        self.rebuild_index(false)
    }

    fn open_store(db_path: &Path) -> McpResult<GraphStore> {
        GraphStore::open(db_path).map_err(|e| McpError::Config(format!("打开知识库索引失败: {e}")))
    }

    pub fn state_summary(&self) -> McpResult<KbStateDto> {
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let root_str = kb_root.to_string_lossy().to_string();
        let store = Self::open_store(&db_path)?;
        let conn = store.conn();

        let total_entries: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM kb_entries WHERE root_path = ?1",
                params![root_str],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize;

        let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
        for c in KB_CATEGORIES {
            cat_counts.insert(c.to_string(), 0);
        }
        let mut stmt = conn
            .prepare("SELECT category, COUNT(*) FROM kb_entries WHERE root_path = ?1 GROUP BY category")
            .map_err(|e| McpError::Config(e.to_string()))?;
        let rows = stmt
            .query_map(params![root_str], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| McpError::Config(e.to_string()))?;
        for row in rows.flatten() {
            cat_counts.insert(row.0, row.1.max(0) as usize);
        }
        let categories = cat_counts
            .into_iter()
            .map(|(category, count)| KbCategoryStat { category, count })
            .collect();

        let mut tag_map: BTreeMap<String, usize> = BTreeMap::new();
        let mut tstmt = conn
            .prepare("SELECT tags_json FROM kb_entries WHERE root_path = ?1")
            .map_err(|e| McpError::Config(e.to_string()))?;
        let trows = tstmt
            .query_map(params![root_str], |r| r.get::<_, String>(0))
            .map_err(|e| McpError::Config(e.to_string()))?;
        for raw_tags in trows.flatten() {
            if let Ok(tags) = serde_json::from_str::<Vec<String>>(&raw_tags) {
                for t in tags {
                    let clean = t.trim().to_string();
                    if !clean.is_empty() {
                        *tag_map.entry(clean).or_insert(0) += 1;
                    }
                }
            }
        }
        let mut tags: Vec<KbTagStat> = tag_map
            .into_iter()
            .map(|(tag, count)| KbTagStat { tag, count })
            .collect();
        tags.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));
        tags.truncate(80);

        Ok(KbStateDto {
            active_root: root_str.clone(),
            mounted_roots: vec![root_str],
            total_entries,
            categories,
            tags,
        })
    }

    pub fn list_entries(
        &self,
        category: Option<&str>,
        tag: Option<&str>,
        limit: usize,
    ) -> McpResult<Vec<KbEntrySummary>> {
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let root_str = kb_root.to_string_lossy().to_string();
        let store = Self::open_store(&db_path)?;
        let conn = store.conn();

        let mut sql = String::from(
            "SELECT id, rel_path, category, title, tags_json, mtime_ms, size_bytes
             FROM kb_entries WHERE root_path = ?1",
        );
        if category.is_some_and(|c| !c.trim().is_empty()) {
            sql.push_str(" AND category = ?2");
        }
        sql.push_str(" ORDER BY mtime_ms DESC, rel_path ASC LIMIT ?3");

        let mut stmt = conn.prepare(&sql).map_err(|e| McpError::Config(e.to_string()))?;
        let lim = (limit.max(1).min(500)) as i64;
        let rows = if let Some(cat) = category.filter(|c| !c.trim().is_empty()) {
            stmt.query_map(params![root_str, cat.trim(), lim], row_to_kb_summary)
        } else {
            // Re-run cleanly without unused ?2
            drop(stmt);
            let mut stmt2 = conn
                .prepare(
                    "SELECT id, rel_path, category, title, tags_json, mtime_ms, size_bytes
                     FROM kb_entries WHERE root_path = ?1
                     ORDER BY mtime_ms DESC, rel_path ASC LIMIT ?2",
                )
                .map_err(|e| McpError::Config(e.to_string()))?;
            let mapped = stmt2
                .query_map(params![root_str, lim], row_to_kb_summary)
                .map_err(|e| McpError::Config(e.to_string()))?;
            let mut out = Vec::new();
            for r in mapped.flatten() {
                if let Some(tg) = tag.filter(|s| !s.trim().is_empty()) {
                    if !r.tags.iter().any(|x| x.eq_ignore_ascii_case(tg.trim())) {
                        continue;
                    }
                }
                out.push(r);
            }
            return Ok(out);
        };

        let mapped = rows.map_err(|e| McpError::Config(e.to_string()))?;
        let mut out = Vec::new();
        for r in mapped.flatten() {
            if let Some(tg) = tag.filter(|s| !s.trim().is_empty()) {
                if !r.tags.iter().any(|x| x.eq_ignore_ascii_case(tg.trim())) {
                    continue;
                }
            }
            out.push(r);
        }
        Ok(out)
    }

    pub fn list_tree(&self, rel_dir: Option<&str>, max_depth: usize) -> McpResult<Vec<KbTreeNode>> {
        let kb_root = self.kb_root();
        let canon_root = kb_root
            .canonicalize()
            .map_err(|e| McpError::Config(format!("无法解析知识库根目录: {e}")))?;
        let start_dir = if let Some(rel) = rel_dir.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
            let clean = rel.replace('\\', "/");
            let p = Path::new(&clean);
            if p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
            {
                return Err(McpError::Config(format!("检测到非法目录路径: {rel}")));
            }
            let cand = kb_root.join(p).canonicalize().map_err(|_| {
                McpError::Config(format!("目录不存在: {rel}"))
            })?;
            if !cand.starts_with(&canon_root) || !cand.is_dir() {
                return Err(McpError::Config(format!("目录越界或不可访问: {rel}")));
            }
            cand
        } else {
            canon_root.clone()
        };

        let custom_ignores = load_kbignore_patterns(&canon_root);
        let depth_cap = max_depth.clamp(1, 10);
        Ok(build_kb_tree_nodes(
            &canon_root,
            &start_dir,
            &custom_ignores,
            depth_cap,
        ))
    }

    pub fn paste_image(&self, doc_rel_path: &str, ext: &str, bytes: &[u8]) -> McpResult<String> {
        let kb_root = self.kb_root();
        let doc_path = resolve_safe_kb_path(&kb_root, doc_rel_path, true)?;
        let parent = doc_path
            .parent()
            .ok_or_else(|| McpError::Config("无法定位文档父目录".to_string()))?;
        let assets_dir = parent.join("assets");
        fs::create_dir_all(&assets_dir)
            .map_err(|e| McpError::Config(format!("创建 assets 目录失败: {e}")))?;
        let clean_ext = match ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => "jpg",
            "webp" => "webp",
            "gif" => "gif",
            "svg" => "svg",
            _ => "png",
        };
        let ts = Utc::now().format("%Y%m%d_%H%M%S_%3f");
        let filename = format!("img_{ts}.{clean_ext}");
        let target = assets_dir.join(&filename);
        fs::write(&target, bytes)
            .map_err(|e| McpError::Config(format!("保存粘贴图片失败: {e}")))?;
        Ok(format!("assets/{filename}"))
    }

    pub fn search(
        &self,
        query: &str,
        category: Option<&str>,
        tags: Option<&[String]>,
        limit: usize,
    ) -> McpResult<Vec<KbSearchHit>> {
        self.search_scoped(query, category, None, tags, limit)
    }

    pub fn search_scoped(
        &self,
        query: &str,
        category_or_collection: Option<&str>,
        subpath_prefix: Option<&str>,
        tags: Option<&[String]>,
        limit: usize,
    ) -> McpResult<Vec<KbSearchHit>> {
        let q_trim = query.trim();
        if q_trim.is_empty() {
            return Ok(Vec::new());
        }
        let category = category_or_collection;
        let sub_prefix_low = subpath_prefix
            .map(|s| s.trim().replace('\\', "/").trim_matches('/').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let root_str = kb_root.to_string_lossy().to_string();
        let store = Self::open_store(&db_path)?;
        let conn = store.conn();
        let lim = limit.clamp(1, 50);

        let expanded_terms = expand_security_synonyms(q_trim);
        let fts_query = build_fts_or_query(&expanded_terms);

        let mut hits: Vec<KbSearchHit> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        // 1. Primary FTS5 BM25 query
        if !fts_query.is_empty() {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT e.id, e.rel_path, e.category, e.title, e.tags_json, e.mtime_ms, bm25(kb_entries_fts, 2.0, 5.0, 4.0, 1.0) AS rank
                 FROM kb_entries_fts
                 JOIN kb_entries e ON e.id = kb_entries_fts.entry_id
                 WHERE kb_entries_fts MATCH ?1 AND e.root_path = ?2
                 ORDER BY rank ASC
                 LIMIT ?3",
            ) {
                if let Ok(rows) = stmt.query_map(params![fts_query, root_str, (lim * 4) as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, f64>(6)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let (id, rel_path, cat, title, tags_json, mtime_ms, bm25_rank) = row;
                        if let Some(cat_filter) = category.filter(|c| !c.trim().is_empty()) {
                            let cf = cat_filter.trim().to_ascii_lowercase();
                            if !cat.eq_ignore_ascii_case(cat_filter.trim())
                                && !rel_path.to_ascii_lowercase().starts_with(&cf)
                            {
                                continue;
                            }
                        }
                        if let Some(ref sp) = sub_prefix_low {
                            if !rel_path.to_ascii_lowercase().starts_with(sp) {
                                continue;
                            }
                        }
                        let parsed_tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                        if let Some(req_tags) = tags {
                            if !req_tags.is_empty()
                                && !req_tags
                                    .iter()
                                    .all(|rt| parsed_tags.iter().any(|pt| pt.eq_ignore_ascii_case(rt)))
                            {
                                continue;
                            }
                        }
                        let full_path = kb_root.join(&rel_path);
                        let body = fs::read_to_string(&full_path).unwrap_or_default();
                        let (offset, snippet) = extract_snippet_window(&body, &expanded_terms);
                        let tag_bonus = parsed_tags
                            .iter()
                            .filter(|t| {
                                let tl = t.to_ascii_lowercase();
                                expanded_terms.iter().any(|term| tl.contains(term))
                            })
                            .count() as f64
                            * 1.5;
                        let score = (-bm25_rank).max(0.1) + tag_bonus;
                        seen_ids.insert(id.clone());
                        hits.push(KbSearchHit {
                            id,
                            path: rel_path,
                            category: cat,
                            title,
                            tags: parsed_tags,
                            snippet,
                            offset,
                            updated_at_ms: mtime_ms,
                            score,
                            source: read_sibling_source_json(&full_path),
                        });
                    }
                }
            }
        }

        // 2. CJK / Substring fallback when FTS5 unicode61 misses partial tokens
        if hits.len() < lim {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, rel_path, category, title, tags_json, mtime_ms
                 FROM kb_entries WHERE root_path = ?1
                 ORDER BY mtime_ms DESC",
            ) {
                if let Ok(rows) = stmt.query_map(params![root_str], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                }) {
                    let q_words: Vec<String> = q_trim
                        .split_whitespace()
                        .map(|w| w.to_ascii_lowercase())
                        .collect();
                    for row in rows.flatten() {
                        if hits.len() >= lim {
                            break;
                        }
                        let (id, rel_path, cat, title, tags_json, mtime_ms) = row;
                        if seen_ids.contains(&id) {
                            continue;
                        }
                        if let Some(cat_filter) = category.filter(|c| !c.trim().is_empty()) {
                            let cf = cat_filter.trim().to_ascii_lowercase();
                            if !cat.eq_ignore_ascii_case(cat_filter.trim())
                                && !rel_path.to_ascii_lowercase().starts_with(&cf)
                            {
                                continue;
                            }
                        }
                        if let Some(ref sp) = sub_prefix_low {
                            if !rel_path.to_ascii_lowercase().starts_with(sp) {
                                continue;
                            }
                        }
                        let parsed_tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                        if let Some(req_tags) = tags {
                            if !req_tags.is_empty()
                                && !req_tags
                                    .iter()
                                    .all(|rt| parsed_tags.iter().any(|pt| pt.eq_ignore_ascii_case(rt)))
                            {
                                continue;
                            }
                        }
                        let full_path = kb_root.join(&rel_path);
                        let body = fs::read_to_string(&full_path).unwrap_or_default();
                        let hay = format!(
                            "{}\n{}\n{}\n{}",
                            rel_path.to_ascii_lowercase(),
                            title.to_ascii_lowercase(),
                            parsed_tags.join(" ").to_ascii_lowercase(),
                            body.to_ascii_lowercase()
                        );
                        let matched_direct = q_words.iter().all(|w| hay.contains(w));
                        let matched_syn = expanded_terms.iter().any(|t| hay.contains(t));
                        if matched_direct || matched_syn {
                            let (offset, snippet) = extract_snippet_window(&body, &expanded_terms);
                            seen_ids.insert(id.clone());
                            hits.push(KbSearchHit {
                                id,
                                path: rel_path,
                                category: cat,
                                title,
                                tags: parsed_tags,
                                snippet,
                                offset,
                                updated_at_ms: mtime_ms,
                                score: if matched_direct { 2.0 } else { 1.0 },
                                source: read_sibling_source_json(&full_path),
                            });
                        }
                    }
                }
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.path.cmp(&b.path))
        });
        hits.truncate(lim);
        Ok(hits)
    }

    pub fn read(&self, rel_path: &str, offset: usize, limit: usize) -> McpResult<KbReadResult> {
        let kb_root = self.kb_root();
        let full_path = resolve_safe_kb_path(&kb_root, rel_path, true)?;
        let raw = fs::read_to_string(&full_path)
            .map_err(|e| McpError::Config(format!("读取知识库文档失败: {e}")))?;
        let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
        let chars: Vec<char> = normalized.chars().collect();
        let total_chars = chars.len();
        let safe_offset = offset.min(total_chars);
        let max_len = if limit == 0 { 12_000 } else { limit.min(100_000) };
        let end = (safe_offset + max_len).min(total_chars);
        let slice: String = chars[safe_offset..end].iter().collect();
        let next_offset = if end < total_chars { Some(end) } else { None };

        let rel_norm = normalize_rel_path(&kb_root, &full_path);
        let parsed = parse_kb_frontmatter(&normalized, &full_path, &rel_norm);
        let referenced_images = extract_markdown_images(&normalized);

        Ok(KbReadResult {
            path: rel_norm,
            title: parsed.title,
            category: parsed.category,
            tags: parsed.tags,
            content: slice,
            offset: safe_offset,
            next_offset,
            total_chars,
            source: read_sibling_source_json(&full_path),
            referenced_images,
            untrusted_content: true,
        })
    }

    pub fn create(
        &self,
        category: &str,
        title: &str,
        tags: &[String],
        content: &str,
        subpath: Option<&str>,
    ) -> McpResult<KbEntrySummary> {
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let cat = normalize_category(category);
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err(McpError::Config("知识库条目标题不能为空".to_string()));
        }

        let rel_path = if let Some(sub) = subpath.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_sub = sub.trim_start_matches('/').trim_start_matches('\\');
            if clean_sub.ends_with(".md") {
                format!("{cat}/{clean_sub}")
            } else {
                format!("{cat}/{clean_sub}/{}.md", slugify_filename(clean_title))
            }
        } else {
            format!("{cat}/{}.md", slugify_filename(clean_title))
        };

        let target = resolve_safe_kb_path(&kb_root, &rel_path, false)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| McpError::Config(e.to_string()))?;
        }

        let final_doc = if content.trim_start().starts_with("---") {
            content.to_string()
        } else {
            build_frontmatter_markdown(clean_title, &cat, tags, content)
        };
        atomic_write_text(&target, &final_doc)?;

        let store = Self::open_store(&db_path)?;
        let summary = upsert_single_entry(&store, &kb_root, &target)?;
        Ok(summary)
    }

    pub fn update(
        &self,
        rel_path: &str,
        content: Option<&str>,
        patch: Option<(&str, &str)>,
        tags: Option<&[String]>,
    ) -> McpResult<KbEntrySummary> {
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let target = resolve_safe_kb_path(&kb_root, rel_path, true)?;
        let existing = fs::read_to_string(&target)
            .map_err(|e| McpError::Config(format!("读取待更新文档失败: {e}")))?
            .trim_start_matches('\u{feff}')
            .replace("\r\n", "\n");

        let mut next_body = if let Some(full) = content {
            full.replace("\r\n", "\n")
        } else if let Some((pat_target, pat_repl)) = patch {
            if !existing.contains(pat_target) {
                return Err(McpError::Config(
                    "patch target text not found in document".to_string(),
                ));
            }
            existing.replacen(pat_target, pat_repl, 1)
        } else {
            existing.clone()
        };

        if let Some(new_tags) = tags {
            let rel_norm = normalize_rel_path(&kb_root, &target);
            let parsed = parse_kb_frontmatter(&next_body, &target, &rel_norm);
            let body_only = strip_frontmatter(&next_body);
            next_body = build_frontmatter_markdown(&parsed.title, &parsed.category, new_tags, body_only);
        }

        atomic_write_text(&target, &next_body)?;
        let store = Self::open_store(&db_path)?;
        upsert_single_entry(&store, &kb_root, &target)
    }

    pub fn delete(&self, rel_path: &str, soft_delete: bool) -> McpResult<Value> {
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        let target = resolve_safe_kb_path(&kb_root, rel_path, true)?;
        let rel_norm = normalize_rel_path(&kb_root, &target);
        let root_str = kb_root.to_string_lossy().to_string();

        if soft_delete {
            let trash_target = kb_root.join(".trash").join(&rel_norm);
            if let Some(parent) = trash_target.parent() {
                fs::create_dir_all(parent).map_err(|e| McpError::Config(e.to_string()))?;
            }
            fs::rename(&target, &trash_target).map_err(|e| McpError::Config(e.to_string()))?;
        } else {
            fs::remove_file(&target).map_err(|e| McpError::Config(e.to_string()))?;
        }

        let store = Self::open_store(&db_path)?;
        let conn = store.conn();
        let entry_id: Option<String> = conn
            .query_row(
                "SELECT id FROM kb_entries WHERE root_path = ?1 AND rel_path = ?2",
                params![root_str, rel_norm],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if let Some(eid) = entry_id {
            let _ = conn.execute("DELETE FROM kb_entries_fts WHERE entry_id = ?1", params![eid]);
            let _ = conn.execute("DELETE FROM kb_entries WHERE id = ?1", params![eid]);
        }

        Ok(json!({
            "deleted": true,
            "soft_delete": soft_delete,
            "path": rel_norm,
        }))
    }

    pub fn rebuild_index(&self, rebuild_offline_html: bool) -> McpResult<KbRebuildReport> {
        let started = Instant::now();
        let (kb_root, db_path) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.kb_root.clone(), g.index_db_path.clone())
        };
        if !kb_root.is_dir() {
            let _ = bootstrap_default_kb(&kb_root);
        }

        let mut warnings = Vec::new();
        let mut files = Vec::new();
        collect_kb_files(&kb_root, &kb_root, &mut files, &mut warnings);

        let store = Self::open_store(&db_path)?;
        let conn = store.conn();
        let root_str = kb_root.to_string_lossy().to_string();

        // Clear existing entries for this root and re-insert inside a fast transaction
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| McpError::Config(e.to_string()))?;
        {
            let mut old_ids = Vec::new();
            if let Ok(mut stmt) = tx.prepare("SELECT id FROM kb_entries WHERE root_path = ?1") {
                if let Ok(rows) = stmt.query_map(params![root_str], |r| r.get::<_, String>(0)) {
                    for id in rows.flatten() {
                        old_ids.push(id);
                    }
                }
            }
            for oid in old_ids {
                let _ = tx.execute("DELETE FROM kb_entries_fts WHERE entry_id = ?1", params![oid]);
            }
            let _ = tx.execute("DELETE FROM kb_entries WHERE root_path = ?1", params![root_str]);

            let mut ins_entry = tx
                .prepare(
                    "INSERT INTO kb_entries (id, root_path, rel_path, category, title, tags_json, mtime_ms, size_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(|e| McpError::Config(e.to_string()))?;
            let mut ins_fts = tx
                .prepare(
                    "INSERT INTO kb_entries_fts (entry_id, category, title, tags, body)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| McpError::Config(e.to_string()))?;

            for path in &files {
                let rel_norm = normalize_rel_path(&kb_root, path);
                let Ok(raw) = fs::read_to_string(path) else {
                    // Silently treat non-UTF-8 / binary files as attachment nodes without warning spam.
                    continue;
                };
                let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
                let meta = parse_kb_frontmatter(&normalized, path, &rel_norm);
                let (mtime_ms, size_bytes) = file_stat_meta(path);
                let entry_id = format!("kb_{}", sha256_short(&format!("{root_str}:{rel_norm}")));
                let tags_json = serde_json::to_string(&meta.tags).unwrap_or_else(|_| "[]".to_string());
                let tags_space = meta.tags.join(" ");

                let _ = ins_entry.execute(params![
                    entry_id,
                    root_str,
                    rel_norm,
                    meta.category,
                    meta.title,
                    tags_json,
                    mtime_ms,
                    size_bytes as i64,
                ]);
                let _ = ins_fts.execute(params![
                    entry_id,
                    meta.category,
                    meta.title,
                    tags_space,
                    normalized,
                ]);
            }
        }
        tx.commit().map_err(|e| McpError::Config(e.to_string()))?;

        let indexed_entries = conn
            .query_row(
                "SELECT COUNT(*) FROM kb_entries WHERE root_path = ?1",
                params![root_str],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize;

        let mut writeups_exported = 0usize;
        let mut offline_html_rebuilt = false;
        if rebuild_offline_html {
            let (count, mut rebuild_warns) = rebuild_offline_data_js(&kb_root);
            warnings.append(&mut rebuild_warns);
            writeups_exported = count;
            offline_html_rebuilt = true;
        }

        Ok(KbRebuildReport {
            indexed_entries,
            duration_ms: started.elapsed().as_millis() as u64,
            offline_html_rebuilt,
            writeups_exported,
            warnings,
        })
    }
}

pub struct KnowledgeBaseMcpServer {
    engine: std::sync::Arc<KnowledgeBaseEngine>,
}

impl KnowledgeBaseMcpServer {
    pub fn new(engine: std::sync::Arc<KnowledgeBaseEngine>) -> Self {
        Self { engine }
    }
}

#[async_trait]
impl BuiltinMcpServer for KnowledgeBaseMcpServer {
    fn name(&self) -> &str {
        "knowledge_base"
    }

    fn list_tools(&self) -> Vec<McpToolInfo> {
        vec![
            McpToolInfo {
                name: "kb_search".to_string(),
                description: "Search the 13-direction security & CTF knowledge base using FTS5 BM25 + security synonym expansion."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "category": { "type": "string", "description": "Optional top-level collection or 01-Web .. 13-OSINT" },
                        "collection": { "type": "string", "description": "Optional top-level folder/collection name" },
                        "subpath_prefix": { "type": "string", "description": "Optional relative directory prefix filter" },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "limit": { "type": "integer", "default": 8 }
                    },
                    "required": ["query"]
                }),
            },
            McpToolInfo {
                name: "kb_list_tree".to_string(),
                description: "Browse the real folder hierarchy of the local knowledge base (respects .kbignore).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "rel_dir": { "type": "string", "description": "Relative directory inside KB root (default root)" },
                        "depth": { "type": "integer", "default": 3 }
                    }
                }),
            },
            McpToolInfo {
                name: "kb_read".to_string(),
                description: "Read a knowledge base document safely with offset/limit chunking."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "offset": { "type": "integer", "default": 0 },
                        "limit": { "type": "integer", "default": 12000 }
                    },
                    "required": ["path"]
                }),
            },
            McpToolInfo {
                name: "kb_create".to_string(),
                description: "Create a new Markdown entry with YAML Frontmatter in the 13-direction knowledge base."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "category": { "type": "string" },
                        "title": { "type": "string" },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "content": { "type": "string" },
                        "subpath": { "type": "string" }
                    },
                    "required": ["category", "title", "content"]
                }),
            },
            McpToolInfo {
                name: "kb_update".to_string(),
                description: "Atomically update an existing knowledge base document preserving sibling assets."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" },
                        "patch": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string" },
                                "replacement": { "type": "string" }
                            }
                        },
                        "tags": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["path"]
                }),
            },
            McpToolInfo {
                name: "kb_delete".to_string(),
                description: "Delete (soft delete to .trash/ by default) a knowledge base entry and update FTS5."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "soft_delete": { "type": "boolean", "default": true }
                    },
                    "required": ["path"]
                }),
            },
            McpToolInfo {
                name: "kb_rebuild_index".to_string(),
                description: "Rebuild the SQLite FTS5 index (and optionally fault-tolerant offline data.js)."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "rebuild_offline_html": { "type": "boolean", "default": false }
                    }
                }),
            },
            McpToolInfo {
                name: "kb_lookup".to_string(),
                description: "Compatibility alias for kb_search / kb_read."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "path": { "type": "string" },
                        "offset": { "type": "integer", "default": 0 }
                    }
                }),
            },
        ]
    }

    async fn call_tool(&self, tool_name: &str, arguments: Value) -> McpResult<McpCallResult> {
        match tool_name {
            "kb_search" => {
                let Some(query) = arguments.get("query").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: query"));
                };
                let category = arguments
                    .get("collection")
                    .or_else(|| arguments.get("category"))
                    .and_then(Value::as_str);
                let subpath_prefix = arguments.get("subpath_prefix").and_then(Value::as_str);
                let tags: Option<Vec<String>> = arguments
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    });
                let limit = arguments
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(8) as usize;
                match self
                    .engine
                    .search_scoped(query, category, subpath_prefix, tags.as_deref(), limit)
                {
                    Ok(results) => Ok(text_ok(json!({
                        "results": results,
                        "untrusted_content": true,
                    }))),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_list_tree" => {
                let rel_dir = arguments.get("rel_dir").and_then(Value::as_str);
                let depth = arguments.get("depth").and_then(Value::as_u64).unwrap_or(3) as usize;
                match self.engine.list_tree(rel_dir, depth) {
                    Ok(tree) => Ok(text_ok(json!({
                        "tree": tree,
                        "untrusted_content": true,
                    }))),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_read" => {
                let Some(path) = arguments.get("path").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: path"));
                };
                let offset = arguments.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = arguments
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(12_000) as usize;
                match self.engine.read(path, offset, limit) {
                    Ok(res) => Ok(text_ok(serde_json::to_value(res).unwrap_or_default())),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_create" => {
                let Some(category) = arguments.get("category").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: category"));
                };
                let Some(title) = arguments.get("title").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: title"));
                };
                let Some(content) = arguments.get("content").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: content"));
                };
                let tags: Vec<String> = arguments
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let subpath = arguments.get("subpath").and_then(Value::as_str);
                match self.engine.create(category, title, &tags, content, subpath) {
                    Ok(summary) => Ok(text_ok(serde_json::to_value(summary).unwrap_or_default())),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_update" => {
                let Some(path) = arguments.get("path").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: path"));
                };
                let content = arguments.get("content").and_then(Value::as_str);
                let patch = arguments.get("patch").and_then(|p| {
                    let t = p.get("target").and_then(Value::as_str)?;
                    let r = p.get("replacement").and_then(Value::as_str)?;
                    Some((t, r))
                });
                let tags: Option<Vec<String>> = arguments
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    });
                match self
                    .engine
                    .update(path, content, patch, tags.as_deref())
                {
                    Ok(summary) => Ok(text_ok(serde_json::to_value(summary).unwrap_or_default())),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_delete" => {
                let Some(path) = arguments.get("path").and_then(Value::as_str) else {
                    return Ok(text_err("missing required field: path"));
                };
                let soft_delete = arguments
                    .get("soft_delete")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match self.engine.delete(path, soft_delete) {
                    Ok(v) => Ok(text_ok(v)),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_rebuild_index" => {
                let rebuild_offline = arguments
                    .get("rebuild_offline_html")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match self.engine.rebuild_index(rebuild_offline) {
                    Ok(rep) => Ok(text_ok(serde_json::to_value(rep).unwrap_or_default())),
                    Err(e) => Ok(text_err(e.to_string())),
                }
            }
            "kb_lookup" => {
                if let Some(path) = arguments.get("path").and_then(Value::as_str) {
                    let offset = arguments.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                    match self.engine.read(path, offset, 12_000) {
                        Ok(res) => Ok(text_ok(serde_json::to_value(res).unwrap_or_default())),
                        Err(e) => Ok(text_err(e.to_string())),
                    }
                } else if let Some(query) = arguments.get("query").and_then(Value::as_str) {
                    match self.engine.search(query, None, None, 8) {
                        Ok(results) => Ok(text_ok(json!({
                            "results": results,
                            "untrusted_content": true,
                        }))),
                        Err(e) => Ok(text_err(e.to_string())),
                    }
                } else {
                    Ok(text_err("provide either query or path"))
                }
            }
            other => Err(McpError::ToolNotFound(format!("knowledge_base:{other}"))),
        }
    }
}

struct ParsedFrontmatter {
    title: String,
    category: String,
    tags: Vec<String>,
}

fn parse_kb_frontmatter(normalized: &str, full_path: &Path, rel_norm: &str) -> ParsedFrontmatter {
    let mut title = String::new();
    let mut category = String::new();
    let mut tags = Vec::new();

    if let Some(after_start) = normalized.strip_prefix("---\n") {
        if let Some(end_idx) = after_start.find("\n---\n") {
            let yaml_block = &after_start[..end_idx];
            if let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(yaml_block) {
                if let Some(t) = val.get("title").and_then(|v| v.as_str()) {
                    title = t.trim().to_string();
                }
                if let Some(c) = val.get("category").and_then(|v| v.as_str()) {
                    category = c.trim().to_string();
                }
                if let Some(seq) = val.get("tags").and_then(|v| v.as_sequence()) {
                    for item in seq {
                        if let Some(s) = item.as_str() {
                            let clean = s.trim().to_string();
                            if !clean.is_empty() {
                                tags.push(clean);
                            }
                        }
                    }
                } else if let Some(raw_tag) = val.get("tags").and_then(|v| v.as_str()) {
                    for part in raw_tag.split(',') {
                        let clean = part.trim().to_string();
                        if !clean.is_empty() {
                            tags.push(clean);
                        }
                    }
                }
            }
        }
    }

    // Fallback to sibling source.json metadata (e.g. E:\知识库\CTF 往年题复现库\01-Web\...\source.json)
    let src = read_sibling_source_json(full_path);
    if title.is_empty() {
        if let Some(ch) = src.get("challenge").and_then(Value::as_str) {
            title = ch.trim().to_string();
        }
    }
    if category.is_empty() {
        for part in rel_norm.split('/') {
            if KB_CATEGORIES.iter().any(|c| c.eq_ignore_ascii_case(part)) {
                category = part.to_string();
                break;
            }
        }
    }
    if category.is_empty() {
        category = rel_norm
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("05-Misc")
            .to_string();
    }
    if title.is_empty() {
        for line in normalized.lines() {
            if let Some(h) = line.strip_prefix("# ") {
                title = h.trim().to_string();
                break;
            }
        }
    }
    if title.is_empty() {
        title = full_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("untitled")
            .to_string();
    }
    if tags.is_empty() {
        if let Some(track) = src.get("track").and_then(Value::as_str) {
            tags.push(track.to_string());
        }
        if let Some(ev) = src.get("event").and_then(Value::as_str) {
            tags.push(ev.to_string());
        }
    }

    ParsedFrontmatter {
        title,
        category,
        tags,
    }
}

fn strip_frontmatter(raw: &str) -> &str {
    if let Some(after_start) = raw.strip_prefix("---\n") {
        if let Some(end_idx) = after_start.find("\n---\n") {
            return after_start[end_idx + 5..].trim_start_matches('\n');
        }
    }
    raw
}

fn build_frontmatter_markdown(title: &str, category: &str, tags: &[String], body: &str) -> String {
    let tag_list = tags
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    let now = Utc::now().to_rfc3339();
    format!(
        "---\ntitle: \"{}\"\ncategory: {}\ntags: [{}]\nupdated_at: {}\n---\n\n{}",
        title.replace('"', "\\\""),
        category,
        tag_list,
        now,
        body.trim_start_matches('\n')
    )
}

fn normalize_category(raw: &str) -> String {
    let trimmed = raw.trim();
    for c in KB_CATEGORIES {
        if c.eq_ignore_ascii_case(trimmed)
            || c.split('-').nth(1).is_some_and(|short| short.eq_ignore_ascii_case(trimmed))
        {
            return c.to_string();
        }
    }
    if trimmed.is_empty() {
        "05-Misc".to_string()
    } else {
        trimmed.to_string()
    }
}

fn slugify_filename(title: &str) -> String {
    let mut out = String::new();
    for ch in title.trim().chars() {
        if ch.is_alphanumeric() || ('\u{4e00}'..='\u{9fff}').contains(&ch) {
            out.push(ch);
        } else if ch == '-' || ch == '_' || ch == ' ' {
            if !out.ends_with('-') {
                out.push('-');
            }
        }
    }
    let clean = out.trim_matches('-').to_string();
    if clean.is_empty() {
        format!("note-{}", uuid::Uuid::new_v4().simple())
    } else {
        clean
    }
}

fn resolve_safe_kb_path(kb_root: &Path, rel_path: &str, must_exist: bool) -> McpResult<PathBuf> {
    let clean_rel = rel_path.trim().replace('\\', "/");
    if clean_rel.is_empty() {
        return Err(McpError::Config("知识库路径不能为空".to_string()));
    }
    let rel = Path::new(&clean_rel);
    if rel.is_absolute() {
        return Err(McpError::Config("知识库路径必须为相对路径（禁止绝对路径）".to_string()));
    }
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(McpError::Config(format!("检测到非法路径穿越: {rel_path}")));
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.starts_with('.') || SKIP_DIRS.iter().any(|skip| *skip == s) {
                    return Err(McpError::Config(format!("禁止访问隐藏或系统目录: {rel_path}")));
                }
            }
            Component::CurDir => {}
        }
    }

    let canon_root = kb_root
        .canonicalize()
        .map_err(|e| McpError::Config(format!("无法解析知识库根目录: {e}")))?;
    let candidate = kb_root.join(rel);

    if must_exist {
        let canon = candidate
            .canonicalize()
            .map_err(|_| McpError::Config(format!("知识库文档不存在: {rel_path}")))?;
        if !canon.starts_with(&canon_root) || !canon.is_file() {
            return Err(McpError::Config(format!("路径越界或不是有效文件: {rel_path}")));
        }
        Ok(canon)
    } else {
        // Ensure closest existing ancestor stays inside canon_root
        let mut probe = candidate.clone();
        while !probe.exists() {
            let Some(parent) = probe.parent() else {
                break;
            };
            probe = parent.to_path_buf();
        }
        if probe.exists() {
            let canon_parent = probe
                .canonicalize()
                .map_err(|e| McpError::Config(e.to_string()))?;
            if !canon_parent.starts_with(&canon_root) {
                return Err(McpError::Config(format!("目标路径越界: {rel_path}")));
            }
        }
        Ok(candidate)
    }
}

fn normalize_rel_path(kb_root: &Path, full: &Path) -> String {
    let canon_root = kb_root.canonicalize().unwrap_or_else(|_| kb_root.to_path_buf());
    let canon_full = full.canonicalize().unwrap_or_else(|_| full.to_path_buf());
    canon_full
        .strip_prefix(&canon_root)
        .unwrap_or(full)
        .to_string_lossy()
        .replace('\\', "/")
}

fn atomic_write_text(path: &Path, content: &str) -> McpResult<()> {
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| McpError::Config(format!("写入临时文件失败: {e}")))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        McpError::Config(format!("原子替换文件失败: {e}"))
    })?;
    Ok(())
}

fn upsert_single_entry(store: &GraphStore, kb_root: &Path, full_path: &Path) -> McpResult<KbEntrySummary> {
    let rel_norm = normalize_rel_path(kb_root, full_path);
    let raw = fs::read_to_string(full_path).map_err(|e| McpError::Config(e.to_string()))?;
    let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let meta = parse_kb_frontmatter(&normalized, full_path, &rel_norm);
    let (mtime_ms, size_bytes) = file_stat_meta(full_path);
    let root_str = kb_root.to_string_lossy().to_string();
    let entry_id = format!("kb_{}", sha256_short(&format!("{root_str}:{rel_norm}")));
    let tags_json = serde_json::to_string(&meta.tags).unwrap_or_else(|_| "[]".to_string());
    let tags_space = meta.tags.join(" ");

    let conn = store.conn();
    conn.execute(
        "INSERT INTO kb_entries (id, root_path, rel_path, category, title, tags_json, mtime_ms, size_bytes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(root_path, rel_path) DO UPDATE SET
            category = excluded.category,
            title = excluded.title,
            tags_json = excluded.tags_json,
            mtime_ms = excluded.mtime_ms,
            size_bytes = excluded.size_bytes",
        params![
            entry_id,
            root_str,
            rel_norm,
            meta.category,
            meta.title,
            tags_json,
            mtime_ms,
            size_bytes as i64,
        ],
    )
    .map_err(|e| McpError::Config(e.to_string()))?;
    let _ = conn.execute("DELETE FROM kb_entries_fts WHERE entry_id = ?1", params![entry_id]);
    conn.execute(
        "INSERT INTO kb_entries_fts (entry_id, category, title, tags, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![entry_id, meta.category, meta.title, tags_space, normalized],
    )
    .map_err(|e| McpError::Config(e.to_string()))?;

    Ok(KbEntrySummary {
        id: entry_id,
        path: rel_norm,
        category: meta.category,
        title: meta.title,
        tags: meta.tags,
        mtime_ms,
        size_bytes,
    })
}

fn load_kbignore_patterns(kb_root: &Path) -> Vec<String> {
    let ignore_file = kb_root.join(".kbignore");
    let Ok(raw) = fs::read_to_string(&ignore_file) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_end_matches('/').to_string())
        .collect()
}

fn is_ignored_kb_name(name: &str, custom_ignores: &[String]) -> bool {
    let low = name.to_ascii_lowercase();
    if name.starts_with('.')
        || name.starts_with("~$")
        || low.ends_with(".tmp")
        || low == "desktop.ini"
        || low == ".ds_store"
        || SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(name))
    {
        return true;
    }
    for pat in custom_ignores {
        if pat.eq_ignore_ascii_case(name) {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix('*') {
            if low.ends_with(&suffix.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    false
}

fn classify_kb_file_kind(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext.is_empty() {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "dockerfile" | "makefile" | "readme" | "license" | "flag" | "procfile" | "gemfile" | "cmakelists"
        ) {
            return "code";
        }
    }
    match ext.as_str() {
        "md" | "markdown" | "txt" => "markdown",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" => "image",
        "py" | "rs" | "c" | "h" | "cpp" | "cc" | "hpp" | "js" | "jsx" | "ts" | "tsx" | "mjs"
        | "cjs" | "sh" | "bash" | "zsh" | "ps1" | "bat" | "cmd" | "sage" | "gp" | "json"
        | "yaml" | "yml" | "toml" | "xml" | "html" | "htm" | "css" | "scss" | "php" | "go"
        | "rb" | "java" | "kt" | "kts" | "smali" | "cs" | "swift" | "sql" | "sol" | "vy"
        | "lua" | "pl" | "asm" | "s" | "ini" | "cfg" | "conf" | "properties" | "gradle"
        | "plist" | "csv" | "tsv" | "log" | "diff" | "patch" | "dockerfile" | "makefile"
        | "mk" | "cmake" | "tex" | "rst" => "code",
        _ => "attachment",
    }
}

fn has_any_kb_child(dir: &Path, custom_ignores: &[String]) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_ignored_kb_name(&name, custom_ignores) {
            continue;
        }
        if let Ok(ft) = entry.file_type() {
            if !ft.is_symlink() && (ft.is_dir() || ft.is_file()) {
                return true;
            }
        }
    }
    false
}

fn build_kb_tree_nodes(
    canon_root: &Path,
    dir: &Path,
    custom_ignores: &[String],
    depth_left: usize,
) -> Vec<KbTreeNode> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs_out = Vec::new();
    let mut files_out = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_ignored_kb_name(&name, custom_ignores) {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let rel = normalize_rel_path(canon_root, &p);
        if ft.is_dir() {
            let (children, has_children) = if depth_left > 1 {
                let ch = build_kb_tree_nodes(canon_root, &p, custom_ignores, depth_left - 1);
                let has = !ch.is_empty();
                (ch, has)
            } else {
                (Vec::new(), has_any_kb_child(&p, custom_ignores))
            };
            let doc_count = children
                .iter()
                .map(|c| if c.is_dir { c.doc_count } else if c.kind == "markdown" { 1 } else { 0 })
                .sum();
            dirs_out.push(KbTreeNode {
                name,
                path: rel,
                is_dir: true,
                kind: "dir".to_string(),
                size_bytes: 0,
                doc_count,
                has_children,
                children,
            });
        } else if ft.is_file() {
            let size_bytes = entry.metadata().map(|m| m.len() as usize).unwrap_or(0);
            let kind = classify_kb_file_kind(&p).to_string();
            files_out.push(KbTreeNode {
                name,
                path: rel,
                is_dir: false,
                kind,
                size_bytes,
                doc_count: 0,
                has_children: false,
                children: Vec::new(),
            });
        }
    }

    dirs_out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    files_out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    dirs_out.extend(files_out);
    dirs_out
}

pub fn extract_markdown_images(md: &str) -> Vec<String> {
    let mut out = Vec::new();
    let md_re = regex::Regex::new(r"!\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)").unwrap();
    for cap in md_re.captures_iter(md) {
        if let Some(m) = cap.get(1) {
            let s = m.as_str().trim().trim_matches('<').trim_matches('>').to_string();
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    let obs_re = regex::Regex::new(r"!\[\[([^\]|]+)(?:\|[^\]]*)?\]\]").unwrap();
    for cap in obs_re.captures_iter(md) {
        if let Some(m) = cap.get(1) {
            let s = m.as_str().trim().to_string();
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Resolves a local knowledge base asset (image/attachment) referenced by `doc_rel` and `src_ref`,
/// strictly enforcing `canonicalize` + `starts_with(KB_ROOT)` + ARTEX `CVE-2026-145661` secret blacklist.
pub fn resolve_safe_kb_asset(kb_root: &Path, doc_rel: &str, src_ref: &str) -> McpResult<PathBuf> {
    let canon_root = kb_root
        .canonicalize()
        .map_err(|e| McpError::Config(format!("无法解析知识库根目录: {e}")))?;

    let clean_src = src_ref
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .replace('\\', "/");
    if clean_src.is_empty()
        || clean_src.starts_with("http://")
        || clean_src.starts_with("https://")
        || clean_src.starts_with("data:")
    {
        return Err(McpError::Config("仅支持本地相对资源路径".to_string()));
    }

    let doc_clean = doc_rel.trim().replace('\\', "/");
    let doc_dir = if doc_clean.is_empty() {
        canon_root.clone()
    } else {
        let dp = canon_root.join(&doc_clean);
        dp.parent().unwrap_or(&canon_root).to_path_buf()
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
        let rel_norm = normalize_rel_path(&canon_root, &canon);
        if is_secret_blacklisted_rel(&rel_norm) {
            return Err(McpError::Config(format!(
                "安全拒绝 (CVE-2026-145661): 禁止通过资产接口读取敏感文件 `{rel_norm}`"
            )));
        }
        return Ok(canon);
    }

    Err(McpError::Config(format!("未找到知识库本地资源: {src_ref}")))
}

/// ARTEX `CVE-2026-145661` blacklist rejecting credential/config/key paths across file APIs.
pub fn is_secret_blacklisted_rel(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    for seg in norm.split('/') {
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

fn collect_kb_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>, warnings: &mut Vec<String>) {
    let custom_ignores = load_kbignore_patterns(root);
    collect_kb_files_inner(root, dir, &custom_ignores, out, warnings);
}

fn collect_kb_files_inner(
    root: &Path,
    dir: &Path,
    custom_ignores: &[String],
    out: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if is_ignored_kb_name(&name, custom_ignores) {
            continue;
        }
        if let Ok(ft) = entry.file_type() {
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                collect_kb_files_inner(root, &p, custom_ignores, out, warnings);
            } else if ft.is_file() {
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if TEXT_EXTENSIONS.iter().any(|x| *x == ext) && ext != "json" {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() <= 2 * 1024 * 1024 {
                            out.push(p);
                        } else {
                            warnings.push(format!("文件过大(>2MB)，跳过索引: {}", normalize_rel_path(root, &p)));
                        }
                    }
                }
            }
        }
    }
}

fn read_sibling_source_json(file_path: &Path) -> Value {
    let Some(parent) = file_path.parent() else {
        return Value::Object(Default::default());
    };
    let source_path = parent.join("source.json");
    if !source_path.is_file() {
        return Value::Object(Default::default());
    }
    let Ok(raw) = fs::read_to_string(&source_path) else {
        return Value::Object(Default::default());
    };
    let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        return Value::Object(Default::default());
    };
    let mut obj = serde_json::Map::new();
    for key in ["challenge", "event", "author", "track", "url", "completeness"] {
        if let Some(v) = val.get(key) {
            obj.insert(key.to_string(), v.clone());
        }
    }
    Value::Object(obj)
}

fn rebuild_offline_data_js(kb_root: &Path) -> (usize, Vec<String>) {
    let ctf_root = if kb_root.join("CTF 往年题复现库").is_dir() {
        kb_root.join("CTF 往年题复现库")
    } else {
        kb_root.to_path_buf()
    };

    let mut warnings = Vec::new();
    let mut docs = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut tracks_present = BTreeSet::new();

    for cat in KB_CATEGORIES {
        let dir = ctf_root.join(cat);
        if !dir.is_dir() {
            continue;
        }
        let mut source_files = Vec::new();
        collect_source_json_files(&dir, &mut source_files);
        for src_path in source_files {
            let Some(topic_dir) = src_path.parent() else {
                continue;
            };
            let rel_dir = normalize_rel_path(&ctf_root, topic_dir);
            let Ok(raw) = fs::read_to_string(&src_path) else {
                warnings.push(format!("无法读取 source.json，已跳过: {rel_dir}"));
                continue;
            };
            let Ok(mut doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
                warnings.push(format!("source.json JSON 格式异常，已跳过: {rel_dir}"));
                continue;
            };
            let id = doc
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or(&rel_dir)
                .to_string();
            if !seen_ids.insert(id.clone()) {
                warnings.push(format!("重复 writeup ID `{id}`，已跳过: {rel_dir}"));
                continue;
            }
            if let Some(tr) = doc.get("track").and_then(Value::as_str) {
                tracks_present.insert(tr.to_string());
            }
            for (field, filename) in [("original_body", "原文.md"), ("chinese_body", "中文.md")] {
                let md_path = topic_dir.join(filename);
                if let Ok(md_text) = fs::read_to_string(&md_path) {
                    if let Some(obj) = doc.as_object_mut() {
                        obj.insert(field.to_string(), Value::String(md_text));
                    }
                }
            }

            // Fault-tolerant asset check: log warning and skip missing/broken assets instead of aborting!
            if let Some(assets) = doc.get("assets").and_then(Value::as_object).cloned() {
                let mut valid_assets = serde_json::Map::new();
                for (k, a_val) in assets {
                    let Some(rel_asset) = a_val.get("path").and_then(Value::as_str) else {
                        warnings.push(format!("[{rel_dir}] 缺少资产 path 字段 ({k})，已跳过"));
                        continue;
                    };
                    let asset_path = topic_dir.join(rel_asset);
                    let canon_topic = topic_dir.canonicalize().unwrap_or_else(|_| topic_dir.to_path_buf());
                    match asset_path.canonicalize() {
                        Ok(canon_asset) if canon_asset.starts_with(&canon_topic) && canon_asset.is_file() => {
                            if let Some(expected_sha) = a_val.get("sha256").and_then(Value::as_str) {
                                if let Ok(bytes) = fs::read(&canon_asset) {
                                    let actual = sha256_hex(&bytes);
                                    if !actual.eq_ignore_ascii_case(expected_sha) {
                                        warnings.push(format!(
                                            "[{rel_dir}] 资产校验不匹配，仍保留索引并跳过校验: {rel_asset}"
                                        ));
                                    }
                                }
                            }
                            valid_assets.insert(k, a_val);
                        }
                        _ => {
                            warnings.push(format!(
                                "[{rel_dir}] 缺失图片/附件 `{rel_asset}`，已记录告警并跳过该图片"
                            ));
                        }
                    }
                }
                if let Some(obj) = doc.as_object_mut() {
                    obj.insert("assets".to_string(), Value::Object(valid_assets));
                }
            }

            if let Some(obj) = doc.as_object_mut() {
                obj.insert("directory".to_string(), Value::String(rel_dir));
            }
            docs.push(doc);
        }
    }

    let offline_dir = ctf_root.join("离线检索");
    if let Err(e) = fs::create_dir_all(&offline_dir) {
        warnings.push(format!("创建离线检索目录失败: {e}"));
        return (0, warnings);
    }
    let payload = json!({
        "version": 2,
        "built_at": Utc::now().to_rfc3339(),
        "tracks": tracks_present.into_iter().collect::<Vec<_>>(),
        "challenge_count": docs.len(),
        "documents": docs,
    });
    let js_body = format!("window.WP_LIBRARY={};", payload);
    if let Err(e) = atomic_write_text(&offline_dir.join("data.js"), &js_body) {
        warnings.push(format!("写入 data.js 失败: {e}"));
    }
    (docs.len(), warnings)
}

fn collect_source_json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            collect_source_json_files(&p, out);
        } else if entry.file_name() == "source.json" {
            out.push(p);
        }
    }
}

fn expand_security_synonyms(query: &str) -> Vec<String> {
    let mut terms: Vec<String> = query
        .split_whitespace()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut extras = Vec::new();
    let syn_table: &[(&[&str], &[&str])] = &[
        (&["sqli", "sql注入", "sql"], &["sqli", "sql", "注入", "union", "three-gate"]),
        (&["rce", "命令执行", "代码执行"], &["rce", "命令执行", "command", "exec"]),
        (&["ssti", "模板注入", "jinja2"], &["ssti", "模板注入", "jinja2", "template"]),
        (&["lfi", "文件包含", "目录穿越"], &["lfi", "文件包含", "traversal", "php://filter"]),
        (&["ssrf", "服务端请求伪造"], &["ssrf", "gopher", "内网"]),
        (&["xss", "跨站"], &["xss", "script", "csp"]),
        (&["deser", "反序列化", "pickle", "phar"], &["反序列化", "deserialization", "pickle", "phar", "gadget"]),
        (&["pwn", "堆", "tcache", "栈溢出"], &["pwn", "heap", "tcache", "rop", "glibc"]),
        (&["jwt", "token"], &["jwt", "alg", "none", "hmac"]),
        (&["privesc", "提权"], &["privesc", "suid", "提权", "sudo"]),
    ];
    for t in &terms {
        for (triggers, add) in syn_table {
            if triggers.iter().any(|tr| t.contains(tr)) {
                for a in *add {
                    extras.push((*a).to_string());
                }
            }
        }
    }
    terms.extend(extras);
    let mut seen = HashSet::new();
    terms.into_iter().filter(|t| seen.insert(t.clone())).collect()
}

fn build_fts_or_query(terms: &[String]) -> String {
    terms
        .iter()
        .filter_map(|t| {
            let cleaned: String = t
                .chars()
                .filter(|c| c.is_alphanumeric() || ('\u{4e00}'..='\u{9fff}').contains(c) || *c == '_' || *c == '-')
                .collect();
            if cleaned.is_empty() {
                None
            } else {
                Some(format!("\"{cleaned}\""))
            }
        })
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn extract_snippet_window(body: &str, terms: &[String]) -> (usize, String) {
    let chars: Vec<char> = body.chars().collect();
    if chars.is_empty() {
        return (0, String::new());
    }
    let low_body = body.to_ascii_lowercase();
    let mut best_char_idx = 0usize;
    for t in terms {
        if let Some(byte_pos) = low_body.find(t) {
            let char_pos = body[..byte_pos].chars().count();
            best_char_idx = char_pos.saturating_sub(60);
            break;
        }
    }
    let end = (best_char_idx + 280).min(chars.len());
    let snip: String = chars[best_char_idx..end].iter().collect();
    (best_char_idx, snip)
}

fn file_stat_meta(path: &Path) -> (i64, usize) {
    if let Ok(m) = fs::metadata(path) {
        let mtime = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        return (mtime, m.len() as usize);
    }
    (0, 0)
}

fn row_to_kb_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<KbEntrySummary> {
    let tags_json: String = row.get(4)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(KbEntrySummary {
        id: row.get(0)?,
        path: row.get(1)?,
        category: row.get(2)?,
        title: row.get(3)?,
        tags,
        mtime_ms: row.get(5)?,
        size_bytes: row.get::<_, i64>(6)?.max(0) as usize,
    })
}

fn sha256_short(input: &str) -> String {
    sha256_hex(input.as_bytes())[..16].to_string()
}

/// Compact, zero-dependency FIPS 180-4 SHA-256 implementation for KB IDs & offline asset validation.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}
