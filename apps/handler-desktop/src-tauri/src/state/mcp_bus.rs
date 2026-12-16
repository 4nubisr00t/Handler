use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use handler_core::McpServerConfig;
use handler_gateway::McpRouterDelegate;
use handler_mcp::{
    resolve_docker_binary, validate_sse_endpoint_origin, AigMcpServer, BuiltinMcpServer,
    CloudAuditMcpServer, DockerMcpServer, JadxMcpServer, KnowledgeBaseMcpServer, McpError,
    McpHub, McpResult, McpServerState, OsintMcpServer, SemgrepMcpServer, TrivyMcpServer,
    GLOBAL_MCP_CAPTURE_GUARD_BYTES,
};
use handler_store::{GraphStore, McpCallLogRecord, McpCallStatsRecord, McpServerV2Record};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::arsenal::binary_in_path;
use super::{lock_or_recover, DesktopState, PersistentMcpEntry};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRouterDiskState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_router_mode")]
    pub mode: String, // "global_write" | "single_process"
    #[serde(default)]
    pub wired_agents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restore_report: Option<crate::agent_wiring::McpRestoreReport>,
}

fn default_router_mode() -> String {
    "global_write".to_string()
}

impl Default for McpRouterDiskState {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_router_mode(),
            wired_agents: Vec::new(),
            last_restore_report: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerEnvProbeDto {
    pub wsl_available: bool,
    pub kali_available: bool,
    pub docker_available: bool,
    pub linux_native: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLibraryItemDto {
    pub id: String,
    pub name: String,
    pub source: String,
    pub transport: String,
    pub command_or_url: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub enabled: bool,
    pub host_app_path: Option<String>,
    pub allowed_agents: Vec<String>,
    pub last_probe_status: String, // "ok" | "host_app_stopped" | "error"
    pub last_tool_count: usize,
    pub tools: Vec<String>,
    pub summary_hint: String,
    pub notes: String,
    pub startup_timeout_secs: i64,
    pub docker_image: Option<String>,
    pub runtime_mode: String, // "native" | "docker"
    pub docker_env: Option<DockerEnvProbeDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLibraryUpdateRequest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub notes: String,
    pub transport: String, // "stdio" | "http" | "sse" | "builtin_rust"
    pub command_or_url: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub startup_timeout_secs: Option<i64>,
    #[serde(default)]
    pub host_app_path: Option<String>,
    #[serde(default)]
    pub docker_image: Option<String>,
    #[serde(default)]
    pub runtime_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpDiscoverItemDto {
    pub id: String,
    pub name: String,
    pub author: String,
    pub direction: String,
    pub connection_badge: String, // "builtin" | "npx" | "uvx" | "stdio" | "sse" | "docker可选"
    pub dependency_badge: String, // "独立运行" | "需 WSL" | "需本地本体"
    pub description: String,
    pub transport: String,
    pub command_or_url: String,
    pub args: Vec<String>,
    pub download_url: String,
    pub host_hint: String,
    pub docker_image: Option<String>,
    pub installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPreflightCheckDto {
    pub id: String,
    pub name: String,
    pub ready: bool,
    pub missing_runtime: Vec<String>,
    pub missing_host_app: bool,
    pub detected_host_path: Option<String>,
    pub download_url: String,
    pub host_hint: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpInstallDiscoverRequest {
    pub id: String,
    #[serde(default)]
    pub host_app_path: Option<String>,
    #[serde(default)]
    pub install_disabled: bool,
    #[serde(default)]
    pub use_docker_variant: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpBusStateDto {
    pub router_enabled: bool,
    pub router_mode: String,
    pub router_http_endpoint: String,
    pub router_stdio_command: String,
    pub wired_agents: Vec<String>,
    pub library: Vec<McpLibraryItemDto>,
    pub discover: Vec<McpDiscoverItemDto>,
    pub call_stats_7d: Vec<McpCallStatsRecord>,
    pub recent_logs: Vec<McpCallLogRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restore_report: Option<crate::agent_wiring::McpRestoreReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLibraryProbeResultDto {
    pub id: String,
    pub status: String, // "ok" | "host_app_stopped" | "error"
    pub tool_count: usize,
    pub tools: Vec<String>,
    pub latency_ms: u64,
    pub message: String,
}

struct DiscoverSpec {
    id: &'static str,
    name: &'static str,
    author: &'static str,
    direction: &'static str,
    connection_badge: &'static str,
    dependency_badge: &'static str,
    description: &'static str,
    transport: &'static str,
    command_or_url: &'static str,
    args: &'static [&'static str],
    required_runtime: &'static [&'static str],
    requires_host_app: bool,
    download_url: &'static str,
    host_hint: &'static str,
    docker_image: Option<&'static str>,
    docker_extra_args: &'static [&'static str],
}

fn curated_12_mcp_specs() -> Vec<DiscoverSpec> {
    vec![
        DiscoverSpec {
            id: "kali-mcp",
            name: "kali-mcp",
            author: "Handler Official",
            direction: "综合渗透",
            connection_badge: "builtin_rust / WSL",
            dependency_badge: "需 WSL",
            description: "Handler 唯一默认 Rust 原生 Kali 15 工具总线（Web 指纹/目录/三门限差分/JWT/HTTP 复现/Nmap/二进制分诊/反汇编/GDB/PoC/取证/网络诊断），统一绑定 HostExecContext 与 PermissionCeiling。",
            transport: "builtin_rust",
            command_or_url: "builtin://kali_mcp",
            args: &[],
            required_runtime: &["wsl"],
            requires_host_app: false,
            download_url: "https://learn.microsoft.com/windows/wsl/install",
            host_hint: "WSL2 kali-linux 发行版",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "cyberchef-mcp",
            name: "cyberchef-mcp",
            author: "Handler Official / GCHQ",
            direction: "编码与密码",
            connection_badge: "builtin_rust / docker可选",
            dependency_badge: "独立运行",
            description: "默认启用 Handler 原生 Rust 版（零依赖，毫秒级 Magic/Bake/JWT/Hash）；支持一键切换 Docker 全量版 CyberChef MCP v4（23 项完整配方工具）。",
            transport: "builtin_rust",
            command_or_url: "builtin://cyberchef",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/gchq/CyberChef",
            host_hint: "内置 Rust 零依赖引擎（可选 Docker cyberchef-mcp_v4）",
            docker_image: Some("ghcr.io/doublegate/cyberchef-mcp_v4:latest"),
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "osint-mcp-server",
            name: "osint-mcp-server",
            author: "Handler Official / OSINT",
            direction: "资产与 OSINT",
            connection_badge: "builtin_rust",
            dependency_badge: "独立运行",
            description: "零依赖原生 Rust 情报侦察服务，提供 DNS 解析、HTTP 指纹与安全头审计、robots/sitemap 探测、RDAP/WHOIS 与 crt.sh 子域名枚举。",
            transport: "builtin_rust",
            command_or_url: "builtin://osint",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://crt.sh/",
            host_hint: "Handler 原生 Rust 引擎（零外部运行时依赖）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "playwright-mcp",
            name: "playwright-mcp",
            author: "Microsoft / Playwright",
            direction: "Web 动态审计",
            connection_badge: "docker可选 / npx",
            dependency_badge: "独立运行",
            description: "微软官方无头浏览器自动化与 DOM/SPA 动态渲染审计（25 项完整浏览器工具），支持 Docker 容器秒连或本机 npx 启动。",
            transport: "stdio",
            command_or_url: "npx",
            args: &["-y", "@playwright/mcp@latest"],
            required_runtime: &["npx"],
            requires_host_app: false,
            download_url: "https://github.com/microsoft/playwright-mcp",
            host_hint: "Docker (mcr.microsoft.com/playwright/mcp) 或 Node.js npx",
            docker_image: Some("mcr.microsoft.com/playwright/mcp:latest"),
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "semgrep-mcp",
            name: "semgrep-mcp",
            author: "Semgrep Inc. / Handler",
            direction: "白盒代码审计",
            connection_badge: "builtin_rust / docker可选",
            dependency_badge: "独立运行",
            description: "多语言静态代码安全规则扫描（SAST），优先调用本机/WSL Semgrep CLI 并内置 OWASP Top 10 离线引擎，支持一键切换官方 Docker 版。",
            transport: "builtin_rust",
            command_or_url: "builtin://semgrep",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/semgrep/mcp",
            host_hint: "内置 OWASP SAST + 本地 Semgrep CLI / Docker 可选",
            docker_image: Some("semgrep/semgrep:latest"),
            docker_extra_args: &["semgrep", "mcp"],
        },
        DiscoverSpec {
            id: "trivy-mcp",
            name: "trivy-mcp",
            author: "Aqua Security / Handler",
            direction: "容器与供应链",
            connection_badge: "builtin_rust / WSL",
            dependency_badge: "独立运行",
            description: "直接桥接本机或 WSL2 Kali 中的 Trivy 二进制执行目录依赖漏洞、容器镜像 CVE 与 IaC 误配置扫描。",
            transport: "builtin_rust",
            command_or_url: "builtin://trivy",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/aquasecurity/trivy/releases",
            host_hint: "本机或 WSL2 Kali trivy 二进制",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "aig-mcp-scan",
            name: "aig-mcp-scan",
            author: "Tencent Zhuque Lab (A.I.G)",
            direction: "AI 与 MCP 安全",
            connection_badge: "builtin_rust",
            dependency_badge: "独立运行",
            description: "参考腾讯朱雀 A.I.G 方法论，内置 MCP 配置投毒审计、SKILL.md 意图一致性检查、提示词注入检测、AI 基础设施端口探测与密钥泄露扫描。",
            transport: "builtin_rust",
            command_or_url: "builtin://aig",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/Tencent/AI-Infra-Guard",
            host_hint: "Handler 原生 Rust A.I.G 引擎（零外部依赖）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "cloud-audit-mcp",
            name: "cloud-audit-mcp",
            author: "Handler Official / CloudSec",
            direction: "云原生与 K8s",
            connection_badge: "builtin_rust",
            dependency_badge: "独立运行",
            description: "覆盖 Kubernetes Pod/RBAC 清单审计、Dockerfile/Terraform IaC 误配置扫描、本机 Docker 运行时安全基线与云凭证泄露排查。",
            transport: "builtin_rust",
            command_or_url: "builtin://cloud_audit",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://kubernetes.io/docs/concepts/security/",
            host_hint: "Handler 原生 Rust 云安全引擎",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "ghidra-reva-mcp",
            name: "ReVa (Ghidra 12)",
            author: "CyberKaida",
            direction: "Ghidra 反编译",
            connection_badge: "python / stdio",
            dependency_badge: "需 Ghidra 12",
            description: "CyberKaida ReVa v7.3.2 无头 Ghidra 12 MCP 服务（86 项工具：反编译、XREF、符号/类型重命名、调用链与脚本分析）。",
            transport: "stdio",
            command_or_url: "mcp-reva",
            args: &[],
            required_runtime: &["mcp-reva"],
            requires_host_app: true,
            download_url: "https://github.com/cyberkaida/reverse-engineering-assistant/releases",
            host_hint: "本地 Ghidra 12+ 目录（需设置 GHIDRA_INSTALL_DIR，自动探测 F:\\ctf_tools\\reversing\\ghidra_*）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "re-mcp",
            name: "ida-pro-mcp (IDA Pro 9)",
            author: "mrexodia",
            direction: "IDA Pro 反编译",
            connection_badge: "python / stdio",
            dependency_badge: "需本地 IDA",
            description: "mrexodia/ida-pro-mcp v1.4.0，桥接本地 IDA Pro 9.x（已启用 mcp-plugin.py，支持伪代码、汇编、交叉引用、符号重命名与调试控制）。",
            transport: "stdio",
            command_or_url: "ida-pro-mcp",
            args: &[],
            required_runtime: &["ida-pro-mcp"],
            requires_host_app: true,
            download_url: "https://github.com/mrexodia/ida-pro-mcp",
            host_hint: "本地 IDA Pro 9+（已开启 mcp-plugin.py，或手动指定 idalib Python）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "x64dbg-mcp",
            name: "x64dbg-mcp",
            author: "duty1g",
            direction: "Windows 动态调试",
            connection_badge: "sse / http",
            dependency_badge: "需本地 x64dbg",
            description: "duty1g/x64dbg-mcp-server v1.9 原生插件（80 项调试工具：断点、单步、内存/寄存器、调用栈、PE/OEP/Trace，默认 127.0.0.1:9094/sse）。",
            transport: "sse",
            command_or_url: "http://127.0.0.1:9094/sse",
            args: &[],
            required_runtime: &[],
            requires_host_app: true,
            download_url: "https://github.com/duty1g/x64dbg-mcp-server/releases",
            host_hint: "本地运行中的 x64dbg（x64 端口 9094 / x32 端口 9095，自动读取同目录 mcp_config.json AuthToken）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "yakit-mcp",
            name: "yakit-mcp",
            author: "Yaklang / Yakit",
            direction: "抓包与 Fuzz",
            connection_badge: "sse",
            dependency_badge: "需本地本体",
            description: "对接本地 Yakit MITM 抓包历史、Web Fuzzer 与 Yak 脚本引擎（默认监听 127.0.0.1:11432/sse）。",
            transport: "sse",
            command_or_url: "http://127.0.0.1:11432/sse",
            args: &[],
            required_runtime: &[],
            requires_host_app: true,
            download_url: "https://github.com/yaklang/yakit/releases",
            host_hint: "本地运行中的 Yakit 客户端（127.0.0.1:11432/sse）",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "jadx-mcp",
            name: "jadx-mcp",
            author: "JADX / Handler",
            direction: "移动 APK 逆向",
            connection_badge: "builtin_rust / WSL",
            dependency_badge: "独立运行",
            description: "直接调用本机或 WSL2 Kali 中的 JADX 执行无头 APK/DEX 反编译、AndroidManifest.xml 分析与源码正则检索。",
            transport: "builtin_rust",
            command_or_url: "builtin://jadx",
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/skylot/jadx/releases",
            host_hint: "本机或 WSL2 Kali jadx 二进制",
            docker_image: None,
            docker_extra_args: &[],
        },
        DiscoverSpec {
            id: "pwndbg-mcp",
            name: "pwndbg-mcp (GDB / Pwndbg)",
            author: "luantq0",
            direction: "ELF/Pwn 动态调试",
            connection_badge: "wsl / stdio",
            dependency_badge: "WSL GDB+pwndbg",
            description: "luantq0/pwndbg-mcp（PTY 驱动 GDB+pwndbg，支持断点、attach、telescope、vmmap、heap、canary、cyclic 偏移实测与 gdb-multiarch）。",
            transport: "stdio",
            #[cfg(windows)]
            command_or_url: "wsl.exe",
            #[cfg(windows)]
            args: &["-d", "kali-linux", "--", "/usr/local/bin/pwndbg-mcp"],
            #[cfg(not(windows))]
            command_or_url: "pwndbg-mcp",
            #[cfg(not(windows))]
            args: &[],
            required_runtime: &[],
            requires_host_app: false,
            download_url: "https://github.com/luantq0/pwndbg-mcp",
            host_hint: "WSL2 Kali / Linux GDB + pwndbg（/usr/local/bin/pwndbg-mcp）",
            docker_image: None,
            docker_extra_args: &[],
        },
    ]
}

fn detect_local_host_app_path(spec_id: &str) -> Option<String> {
    match spec_id {
        "trivy-mcp" => {
            if binary_in_path("trivy") {
                return Some("trivy (PATH)".to_string());
            }
            None
        }
        "pwndbg-mcp" => {
            if cfg!(windows) {
                if binary_in_path("wsl.exe") {
                    return Some("wsl.exe (kali-linux:/usr/local/bin/pwndbg-mcp)".to_string());
                }
                return None;
            }
            if binary_in_path("pwndbg-mcp") || Path::new("/usr/local/bin/pwndbg-mcp").is_file() {
                return Some("pwndbg-mcp (PATH)".to_string());
            }
            None
        }
        "yakit-mcp" => {
            let addr: SocketAddr = "127.0.0.1:11432".parse().ok()?;
            if TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok() {
                return Some("http://127.0.0.1:11432/sse".to_string());
            }
            None
        }
        "jadx-mcp" => {
            for p in [
                r"D:\Workspace\ctf\apk\jadx\bin\jadx.bat",
                r"G:\apk-reverse\tools\jadx\bin\jadx.bat",
                r"C:\Tools\jadx\bin\jadx.bat",
            ] {
                if Path::new(p).is_file() {
                    return Some(p.to_string());
                }
            }
            for bin in ["jadx-mcp", "jadx", "jadx-gui"] {
                if binary_in_path(bin) {
                    return Some(format!("{bin} (PATH)"));
                }
            }
            None
        }
        "re-mcp" => {
            if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
                let ida_py = PathBuf::from(&home)
                    .join("Desktop")
                    .join("GitHub")
                    .join("REA")
                    .join("runtime")
                    .join("ida-python")
                    .join("python.exe");
                if ida_py.is_file() {
                    return Some(ida_py.display().to_string());
                }
            }
            for bin in ["ida64", "ida", "idat"] {
                if binary_in_path(bin) {
                    return Some(format!("{bin} (PATH)"));
                }
            }
            let win_candidates = [
                r"F:\ctf_tools\reversing\IDA\ida.exe",
                r"F:\ctf_tools\reversing\IDA\idat.exe",
                r"C:\Program Files\IDA Professional 9.4\idat.exe",
                r"C:\Program Files\IDA Professional 9.3\ida.exe",
                r"C:\Program Files\IDA Professional 9.0\ida64.exe",
                r"C:\Program Files\IDA Pro 9.0\ida64.exe",
                r"C:\Program Files\IDA Pro 8.4\ida64.exe",
            ];
            for p in win_candidates {
                if Path::new(p).is_file() {
                    return Some(p.to_string());
                }
            }
            // Generic shallow scan under common security/tools roots for IDA installations
            for root in [
                r"F:\ctf_tools\reversing",
                r"F:\Tools",
                r"C:\Tools",
                r"D:\Tools",
                r"D:\Security\Tools",
                r"E:\Tools",
            ] {
                if let Ok(entries) = fs::read_dir(root) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if !p.is_dir() {
                            continue;
                        }
                        for exe in ["idat.exe", "ida64.exe", "ida.exe"] {
                            if p.join(exe).is_file() {
                                return Some(p.join(exe).display().to_string());
                            }
                        }
                        if let Ok(sub) = fs::read_dir(&p) {
                            for s in sub.flatten() {
                                let sp = s.path();
                                if sp.is_dir() {
                                    for exe in ["idat.exe", "ida64.exe", "ida.exe"] {
                                        if sp.join(exe).is_file() {
                                            return Some(sp.join(exe).display().to_string());
                                        }
                                        if let Ok(ssub) = fs::read_dir(&sp) {
                                            for ss in ssub.flatten() {
                                                let ssp = ss.path();
                                                if ssp.is_dir() && ssp.join(exe).is_file() {
                                                    return Some(ssp.join(exe).display().to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None
        }
        "ghidra-reva-mcp" => {
            if let Ok(env_dir) = std::env::var("GHIDRA_INSTALL_DIR") {
                let p = PathBuf::from(env_dir.trim());
                if p.join("ghidraRun.bat").is_file() || p.join("ghidraRun").is_file() {
                    return Some(p.display().to_string());
                }
            }
            for root in [
                r"F:\ctf_tools\reversing",
                r"F:\Tools",
                r"C:\Tools",
                r"D:\Tools",
                r"D:\Security\Tools",
                r"E:\Tools",
            ] {
                if let Ok(entries) = fs::read_dir(root) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if p.is_dir() && (p.join("ghidraRun.bat").is_file() || p.join("ghidraRun").is_file()) {
                            return Some(p.display().to_string());
                        }
                    }
                }
            }
            if binary_in_path("ghidraRun") {
                return Some("ghidraRun (PATH)".to_string());
            }
            None
        }
        "x64dbg-mcp" => {
            if let Ok(addr) = "127.0.0.1:9094".parse::<SocketAddr>() {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok() {
                    return Some("http://127.0.0.1:9094/sse".to_string());
                }
            }
            for p in [
                r"F:\ctf_tools\reversing\x64dbg\release\x64\x64dbg.exe",
                r"F:\ctf_tools\reversing\x64dbg\release\x32\x32dbg.exe",
            ] {
                if Path::new(p).is_file() {
                    return Some(p.to_string());
                }
            }
            for root in [
                r"F:\ctf_tools\reversing",
                r"F:\Tools",
                r"C:\Tools",
                r"D:\Tools",
                r"D:\Security\Tools",
                r"E:\Tools",
            ] {
                let p = Path::new(root).join("x64dbg").join("release").join("x64").join("x64dbg.exe");
                if p.is_file() {
                    return Some(p.display().to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn is_agent_allowed(allowed_agents: &[String], caller_agent: &str) -> bool {
    if allowed_agents.is_empty() || allowed_agents.iter().any(|a| a == "*") {
        return true;
    }
    let norm = caller_agent.trim().to_ascii_lowercase();
    allowed_agents
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(&norm))
}

/// Live Gateway `/mcp` delegate wiring `DesktopState`'s builtin & external MCP library
/// to external Agents (`claude`, `codex`, `grok`, `cyberstrike`, `opencode`) with call logging.
pub struct DesktopMcpRouterDelegate {
    state: DesktopState,
}

impl DesktopMcpRouterDelegate {
    pub fn new(state: DesktopState) -> Self {
        Self { state }
    }
}

fn resolve_mcp_runtime_env(srv: &McpServerV2Record) -> BTreeMap<String, String> {
    let mut env = srv.env.clone();
    if srv.id.eq_ignore_ascii_case("ghidra-reva-mcp") && !env.contains_key("GHIDRA_INSTALL_DIR") {
        let candidate = srv
            .host_app_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && Path::new(s).is_dir())
            .map(ToString::to_string)
            .or_else(|| {
                detect_local_host_app_path("ghidra-reva-mcp")
                    .filter(|p| Path::new(p).is_dir())
            })
            .or_else(|| std::env::var("GHIDRA_INSTALL_DIR").ok());
        if let Some(dir) = candidate {
            if !dir.trim().is_empty() {
                env.insert("GHIDRA_INSTALL_DIR".to_string(), dir);
            }
        }
    }
    env
}

fn resolve_mcp_runtime_headers(srv: &McpServerV2Record) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    if !srv.id.eq_ignore_ascii_case("x64dbg-mcp") {
        return headers;
    }
    let mut cfg_paths: Vec<PathBuf> = Vec::new();
    if let Some(ref hp) = srv.host_app_path {
        let p = Path::new(hp.trim());
        if p.is_file() {
            if let Some(dir) = p.parent() {
                cfg_paths.push(dir.join("mcp_config.json"));
            }
        } else if p.is_dir() {
            cfg_paths.push(p.join("mcp_config.json"));
        }
    }
    let prefer_x32 = srv.command_or_url.contains(":9095");
    if prefer_x32 {
        cfg_paths.push(PathBuf::from(r"F:\ctf_tools\reversing\x64dbg\release\x32\mcp_config.json"));
        cfg_paths.push(PathBuf::from(r"F:\ctf_tools\reversing\x64dbg\release\x64\mcp_config.json"));
    } else {
        cfg_paths.push(PathBuf::from(r"F:\ctf_tools\reversing\x64dbg\release\x64\mcp_config.json"));
        cfg_paths.push(PathBuf::from(r"F:\ctf_tools\reversing\x64dbg\release\x32\mcp_config.json"));
    }
    for cfg_path in cfg_paths {
        let Ok(raw) = fs::read_to_string(&cfg_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let tok = val
            .get("AuthToken")
            .or_else(|| val.get("auth_token"))
            .or_else(|| val.get("token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(token) = tok {
            headers.insert("Authorization".to_string(), format!("Bearer {token}"));
            break;
        }
    }
    headers
}

fn is_mcp_tool_readonly_safe(server_id: &str, tool_name: &str) -> bool {
    let low = tool_name.to_ascii_lowercase();
    let srv = server_id.to_ascii_lowercase();
    if matches!(srv.as_str(), "cve" | "kb" | "osint-mcp-server" | "cyberchef-mcp") {
        return !low.contains("write") && !low.contains("delete") && !low.contains("update");
    }
    if srv == "pwndbg-mcp" {
        return matches!(
            low.as_str(),
            "pwndbg_status"
                | "breakpoint_list"
                | "inspect_registers"
                | "inspect_memory"
                | "inspect_expression"
                | "telescope"
                | "context"
                | "backtrace"
                | "vmmap"
                | "canary"
                | "checksec"
                | "disassemble"
                | "search_memory"
                | "got_plt"
                | "cyclic_gen"
                | "cyclic_find"
                | "read_from_process"
                | "info_address"
                | "info_symbol"
        );
    }
    let is_mutating = low.contains("write")
        || low.contains("rename")
        || low.contains("patch")
        || low.contains("delete")
        || low.contains("remove")
        || low.contains("set_")
        || low.contains("create")
        || low.contains("eval")
        || low.contains("exec")
        || low.contains("step")
        || low.contains("breakpoint")
        || low.contains("assemble")
        || low.contains("allocate")
        || low.contains("hard_reset")
        || low.contains("load_")
        || low.contains("debug_")
        || low.contains("send_")
        || low.contains("interrupt")
        || low.contains("attach")
        || low.contains("detach")
        || low.contains("watchpoint")
        || low.contains("snapshot")
        || low == "run"
        || low.starts_with("run_");
    if is_mutating {
        return false;
    }
    matches!(
        low.as_str(),
        "kali_env_capabilities"
            | "kali_list_tools"
            | "kali_web_fingerprint"
            | "kali_dir_fuzz"
            | "kali_jwt_cookie_audit"
            | "kali_binary_triage"
            | "kali_disasm_symbols"
            | "kali_artifact_extract"
            | "kali_net_diag"
            | "mcp_discover_tools"
    ) || low.contains("search")
        || low.contains("read")
        || low.contains("list")
        || low.contains("inspect")
        || low.contains("info")
        || low.contains("audit")
        || low.contains("triage")
        || low.contains("enrich")
        || low.contains("decompile")
        || low.contains("disasm")
        || low.contains("disassemble")
        || low.contains("xref")
        || low.contains("callgraph")
        || low.contains("strings")
        || low.contains("imports")
        || low.contains("exports")
        || low.contains("functions")
        || low.contains("symbols")
        || low.contains("registers")
        || low.starts_with("get_")
        || low.starts_with("get-")
}

fn tool_matches_mcp_profile(profile: &str, server_id: &str, tool_name: &str) -> bool {
    let p = profile.trim().to_ascii_lowercase();
    let sid = server_id.trim().to_ascii_lowercase();
    let t = tool_name.trim().to_ascii_lowercase();
    match p.as_str() {
        "web" => {
            matches!(
                t.as_str(),
                "kali_web_fingerprint"
                    | "kali_dir_fuzz"
                    | "kali_sqli_three_gate"
                    | "kali_jwt_cookie_audit"
                    | "kali_http_raw_replay"
                    | "kali_host_exec"
                    | "cve_enrich"
                    | "kb_search"
            ) || (sid.contains("playwright")
                && (t.contains("navigate") || t.contains("snapshot") || t.contains("evaluate") || t.contains("click")))
                || (sid.contains("yakit") && (t.contains("http") || t.contains("mitm") || t.contains("fuzz") || t.contains("scan")))
        }
        "re" | "pwn" => {
            matches!(
                t.as_str(),
                "kali_binary_triage"
                    | "kali_disasm_symbols"
                    | "kali_gdb_batch_probe"
                    | "kali_host_exec"
                    | "kb_search"
            ) || sid.contains("jadx")
                || sid == "re-mcp"
                || sid == "ghidra-reva-mcp"
                || sid == "x64dbg-mcp"
                || sid == "pwndbg-mcp"
                || sid.contains("ida")
                || sid.contains("ghidra")
                || sid.contains("reva")
                || sid.contains("x64dbg")
                || sid.contains("pwndbg")
                || sid.contains("gdb")
                || t.starts_with("jadx_")
        }
        "ai_sec" | "aisec" => {
            sid.contains("aig")
                || sid.contains("semgrep")
                || sid.contains("trivy")
                || sid.contains("cloud-audit")
                || matches!(t.as_str(), "cve_enrich" | "kb_search" | "kali_host_exec")
        }
        "osint" => {
            sid.contains("osint")
                || matches!(
                    t.as_str(),
                    "kali_web_fingerprint" | "kali_port_service_scan" | "cve_enrich" | "kb_search"
                )
        }
        "cluster_ext" | "cluster" => {
            matches!(
                t.as_str(),
                "kali_web_fingerprint"
                    | "kali_dir_fuzz"
                    | "kali_sqli_three_gate"
                    | "kali_binary_triage"
                    | "kali_http_raw_replay"
                    | "kali_host_exec"
                    | "cve_enrich"
                    | "cve_search"
                    | "kb_search"
                    | "kb_read"
                    | "container_exec"
                    | "cyberchef_magic"
                    | "magic"
            )
        }
        _ => true,
    }
}

fn mcp_discover_tools_schema() -> Value {
    json!({
        "name": "mcp_discover_tools",
        "description": "MCP-Zero on-demand tool discovery across all enabled Handler MCP servers. Pass `query` and optional `server_hint`; returns concise tool names, one-line purpose, and required params while respecting PermissionCeiling.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Keyword or capability to search (e.g. 'sqli', 'jwt', 'binary', 'cve', 'semgrep')." },
                "server_hint": { "type": "string", "description": "Optional MCP server id filter (e.g. 'kali-mcp', 'aig-mcp-scan', 'yakit-mcp')." }
            },
            "required": ["query"]
        }
    })
}

fn truncate_one_line(s: &str, max_chars: usize) -> String {
    let first = s.lines().next().unwrap_or(s).trim();
    let mut out = String::new();
    for (i, ch) in first.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[async_trait::async_trait]
impl McpRouterDelegate for DesktopMcpRouterDelegate {
    async fn handle_mcp_jsonrpc(&self, caller_agent: &str, payload: Value) -> Value {
        self.handle_mcp_jsonrpc_with_context(caller_agent, None, None, payload)
            .await
    }

    async fn handle_mcp_jsonrpc_with_context(
        &self,
        caller_agent: &str,
        profile: Option<&str>,
        ceiling: Option<handler_core::PermissionCeiling>,
        payload: Value,
    ) -> Value {
        let req_id = payload.get("id").cloned().unwrap_or(Value::Null);
        let method = payload
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "handler-mcp-router",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "notifications/initialized" | "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => {
                let servers = self.state.load_mcp_v2_servers();
                let mut tools = Vec::new();
                let read_only = ceiling == Some(handler_core::PermissionCeiling::ReadOnly);
                let prof = profile.map(str::trim).filter(|s| !s.is_empty());

                // Always expose MCP-Zero on-demand discovery tool first when a role profile is active.
                if prof.is_some() {
                    tools.push(mcp_discover_tools_schema());
                }

                for srv in servers {
                    if !srv.enabled || !is_agent_allowed(&srv.allowed_agents, caller_agent) {
                        continue;
                    }
                    if srv.transport == "builtin_rust" {
                        if let Some(builtin) = self.state.resolve_builtin_mcp_server(&srv.id) {
                            for info in builtin.list_tools() {
                                if read_only && !is_mcp_tool_readonly_safe(&srv.id, &info.name) {
                                    continue;
                                }
                                if let Some(p) = prof {
                                    if !tool_matches_mcp_profile(p, &srv.id, &info.name) {
                                        continue;
                                    }
                                }
                                tools.push(json!({
                                    "name": format!("{}__{}", srv.id, info.name),
                                    "description": format!("[{}] {}", srv.name, truncate_one_line(&info.description, 160)),
                                    "inputSchema": info.input_schema
                                }));
                            }
                        }
                    } else if !srv.last_tools.is_empty() {
                        let per_srv_cap = if prof.is_some() { 6 } else { 64 };
                        let mut added = 0usize;
                        for tname in srv.last_tools.iter() {
                            if added >= per_srv_cap {
                                break;
                            }
                            if read_only && !is_mcp_tool_readonly_safe(&srv.id, tname) {
                                continue;
                            }
                            if let Some(p) = prof {
                                if !tool_matches_mcp_profile(p, &srv.id, tname) {
                                    continue;
                                }
                            }
                            tools.push(json!({
                                "name": format!("{}__{}", srv.id, tname),
                                "description": format!("[{} · {}] External MCP tool `{}`", srv.name, srv.transport, tname),
                                "inputSchema": { "type": "object", "additionalProperties": true }
                            }));
                            added += 1;
                        }
                    }
                }

                // Cap profile view to 15 tools (keeping `mcp_discover_tools` at index 0) to minimize HarnessTax.
                if prof.is_some() && tools.len() > 15 {
                    tools.truncate(15);
                }

                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": { "tools": tools }
                })
            }
            "tools/call" => {
                let started = Instant::now();
                let raw_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                // Built-in MCP-Zero virtual discovery tool
                if raw_name == "mcp_discover_tools" || raw_name.ends_with("__mcp_discover_tools") {
                    let query = args.get("query").and_then(Value::as_str).unwrap_or("");
                    let hint = args.get("server_hint").and_then(Value::as_str);
                    let discovered = self.state.discover_mcp_tools(query, hint, ceiling);
                    return json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&discovered).unwrap_or_else(|_| "[]".to_string()) }],
                            "isError": false
                        }
                    });
                }

                let (server_id, tool_name) = if let Some((sid, tname)) = raw_name.split_once("__") {
                    (sid.to_string(), tname.to_string())
                } else {
                    ("cve".to_string(), raw_name.to_string())
                };

                // H-07: Enforce PermissionCeiling on MCP Router calls.
                if ceiling == Some(handler_core::PermissionCeiling::ReadOnly)
                    && !is_mcp_tool_readonly_safe(&server_id, &tool_name)
                {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("PermissionCeiling(read_only) denied mutating/active MCP tool `{server_id}__{tool_name}`") }],
                            "isError": true
                        }
                    });
                }

                let servers = self.state.load_mcp_v2_servers();
                let matched = servers
                    .iter()
                    .find(|s| s.id.eq_ignore_ascii_case(&server_id) || s.name.eq_ignore_ascii_case(&server_id));
                let Some(srv) = matched else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": format!("Unknown MCP server `{server_id}`") }
                    });
                };
                if !srv.enabled || !is_agent_allowed(&srv.allowed_agents, caller_agent) {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32003, "message": format!("Agent `{caller_agent}` is not authorized to access `{}`", srv.name) }
                    });
                }

                let call_res: Result<String, String> =
                    if srv.transport == "builtin_rust" {
                        if let Some(builtin) = self.state.resolve_builtin_mcp_server(&srv.id) {
                            match builtin.call_tool(&tool_name, args).await {
                                Ok(res) => {
                                    let txt = res
                                        .content
                                        .into_iter()
                                        .filter_map(|c| c.text)
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    if res.is_error {
                                        Err(txt)
                                    } else {
                                        Ok(txt)
                                    }
                                }
                                Err(e) => Err(e.to_string()),
                            }
                        } else {
                            Err(format!("Builtin MCP `{}` handler not found.", srv.name))
                        }
                    } else {
                        let scfg = McpServerConfig {
                            name: srv.id.clone(),
                            transport: srv.transport.clone(),
                            command: if srv.transport == "stdio" {
                                Some(srv.command_or_url.clone())
                            } else {
                                None
                            },
                            args: srv.args.clone(),
                            url: if srv.transport != "stdio" {
                                Some(srv.command_or_url.clone())
                            } else {
                                None
                            },
                            env: resolve_mcp_runtime_env(&srv),
                            headers: resolve_mcp_runtime_headers(&srv),
                            offline_safe: true,
                        };
                        let mode = lock_or_recover(&self.state.config).runtime.mode;
                        let wd = self
                            .state
                            .config_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty());
                        let timeout = srv.startup_timeout_secs.clamp(15, 120) as u64;
                        let tmp_art = std::env::temp_dir().join("handler-mcp-router");
                        match self
                            .state
                            .call_persistent_mcp_tool(
                                &scfg,
                                mode,
                                timeout,
                                wd,
                                "call_tool",
                                &tool_name,
                                args,
                                "router",
                                "call",
                                &tmp_art,
                                GLOBAL_MCP_CAPTURE_GUARD_BYTES,
                            )
                            .await
                        {
                            Ok((is_err, out_txt)) => {
                                if is_err {
                                    Err(out_txt)
                                } else {
                                    Ok(out_txt)
                                }
                            }
                            Err(e) => Err(format!("External MCP `{}` call failed: {e}", srv.name)),
                        }
                    };

                let elapsed_ms = started.elapsed().as_millis() as i64;
                let (ok, output_text, err_opt) = match call_res {
                    Ok(mut body) => {
                        if body.len() > GLOBAL_MCP_CAPTURE_GUARD_BYTES {
                            body.truncate(GLOBAL_MCP_CAPTURE_GUARD_BYTES);
                            body.push_str("\n...[ARTEX 16KB output guard truncated]");
                        }
                        (true, body, None)
                    }
                    Err(err_msg) => (false, err_msg.clone(), Some(err_msg)),
                };

                if let Ok(store) = GraphStore::open(&self.state.orchestration_db_path()) {
                    let _ = store.record_mcp_call_log(
                        &srv.id,
                        &tool_name,
                        caller_agent,
                        elapsed_ms,
                        ok,
                        err_opt.as_deref(),
                    );
                }

                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": output_text }],
                        "isError": !ok
                    }
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method `{method}` not supported") }
            }),
        }
    }
}

impl DesktopState {
    fn mcp_router_state_path(&self) -> PathBuf {
        self.handler_home().join("mcp_router_state.json")
    }

    pub fn load_mcp_router_disk_state(&self) -> McpRouterDiskState {
        fs::read_to_string(self.mcp_router_state_path())
            .ok()
            .and_then(|s| serde_json::from_str::<McpRouterDiskState>(&s).ok())
            .unwrap_or_default()
    }

    fn save_mcp_router_disk_state(&self, st: &McpRouterDiskState) -> anyhow::Result<()> {
        let p = self.mcp_router_state_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(st)?)?;
        Ok(())
    }

    pub fn init_mcp_router_on_gateway(&self) {
        let disk = self.load_mcp_router_disk_state();
        self.gateway.set_mcp_router_enabled(disk.enabled);
        let delegate = Arc::new(DesktopMcpRouterDelegate::new(
            self.clone_lightweight_for_swarm(),
        ));
        self.gateway.set_mcp_router_delegate(delegate);
    }

    /// MCP-Zero on-demand tool discovery (`design-v0-6-5.md` §3.2): returns concise matches
    /// (server, tool, purpose, required params) across all enabled MCP servers, automatically
    /// filtering out mutating/destructive tools under `PermissionCeiling::ReadOnly`.
    pub fn discover_mcp_tools(
        &self,
        query: &str,
        server_hint: Option<&str>,
        ceiling: Option<handler_core::PermissionCeiling>,
    ) -> Value {
        let q_tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let hint_low = server_hint
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let read_only = ceiling == Some(handler_core::PermissionCeiling::ReadOnly);

        let mut matches: Vec<(usize, Value)> = Vec::new();
        for srv in self.load_mcp_v2_servers() {
            if !srv.enabled {
                continue;
            }
            if let Some(ref h) = hint_low {
                if !srv.id.to_ascii_lowercase().contains(h)
                    && !srv.name.to_ascii_lowercase().contains(h)
                {
                    continue;
                }
            }
            if srv.transport == "builtin_rust" {
                if let Some(builtin) = self.resolve_builtin_mcp_server(&srv.id) {
                    for info in builtin.list_tools() {
                        if read_only && !is_mcp_tool_readonly_safe(&srv.id, &info.name) {
                            continue;
                        }
                        let hay = format!(
                            "{} {} {} {}",
                            srv.id, srv.name, info.name, info.description
                        )
                        .to_ascii_lowercase();
                        let score = if q_tokens.is_empty() {
                            1
                        } else {
                            q_tokens.iter().filter(|tok| hay.contains(tok.as_str())).count()
                        };
                        if score == 0 {
                            continue;
                        }
                        let req_params: Vec<String> = info
                            .input_schema
                            .get("required")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        matches.push((
                            score,
                            json!({
                                "server": srv.id,
                                "tool": info.name,
                                "qualified": format!("{}__{}", srv.id, info.name),
                                "purpose": truncate_one_line(&info.description, 120),
                                "required": req_params,
                            }),
                        ));
                    }
                }
            } else {
                for tname in srv.last_tools.iter().take(64) {
                    if read_only && !is_mcp_tool_readonly_safe(&srv.id, tname) {
                        continue;
                    }
                    let hay = format!("{} {} {}", srv.id, srv.name, tname).to_ascii_lowercase();
                    let score = if q_tokens.is_empty() {
                        1
                    } else {
                        q_tokens.iter().filter(|tok| hay.contains(tok.as_str())).count()
                    };
                    if score == 0 {
                        continue;
                    }
                    matches.push((
                        score,
                        json!({
                            "server": srv.id,
                            "tool": tname,
                            "qualified": format!("{}__{}", srv.id, tname),
                            "purpose": format!("[{}] External MCP tool `{tname}`", srv.name),
                            "required": [],
                        }),
                    ));
                }
            }
        }
        matches.sort_by(|a, b| b.0.cmp(&a.0));
        let items: Vec<Value> = matches.into_iter().take(15).map(|(_, v)| v).collect();
        json!({
            "query": query,
            "server_hint": server_hint,
            "permission_ceiling": ceiling.map(|c| c.as_str()).unwrap_or("unrestricted"),
            "count": items.len(),
            "tools": items,
        })
    }

    pub fn resolve_builtin_mcp_server(&self, id: &str) -> Option<Arc<dyn BuiltinMcpServer>> {
        let distro = self.kali_server.distro().to_string();
        match id.trim().to_ascii_lowercase().as_str() {
            "cve" | "cve-mcp" => Some(Arc::clone(&self.cve_server) as Arc<dyn BuiltinMcpServer>),
            "kb" | "kb-mcp" | "知识库-mcp" => Some(Arc::new(KnowledgeBaseMcpServer::new(Arc::clone(
                &self.kb_engine,
            ))) as Arc<dyn BuiltinMcpServer>),
            "docker" | "docker-mcp" => Some(Arc::new(DockerMcpServer::new(Arc::clone(
                &self.docker_engine,
            ))) as Arc<dyn BuiltinMcpServer>),
            "cyberchef" | "cyberchef-mcp" => {
                Some(Arc::clone(&self.cyberchef_server) as Arc<dyn BuiltinMcpServer>)
            }
            "kali_mcp" | "kali-mcp" => {
                Some(Arc::clone(&self.kali_server) as Arc<dyn BuiltinMcpServer>)
            }
            "aig" | "aig-mcp-scan" => Some(Arc::new(AigMcpServer::new()) as Arc<dyn BuiltinMcpServer>),
            "osint" | "osint-mcp" | "osint-mcp-server" => {
                Some(Arc::new(OsintMcpServer::new()) as Arc<dyn BuiltinMcpServer>)
            }
            "jadx" | "jadx-mcp" => {
                Some(Arc::new(JadxMcpServer::new(distro)) as Arc<dyn BuiltinMcpServer>)
            }
            "trivy" | "trivy-mcp" => {
                Some(Arc::new(TrivyMcpServer::new(distro)) as Arc<dyn BuiltinMcpServer>)
            }
            "semgrep" | "semgrep-mcp" => {
                Some(Arc::new(SemgrepMcpServer::new(distro)) as Arc<dyn BuiltinMcpServer>)
            }
            "cloud-audit" | "cloud-audit-mcp" => {
                Some(Arc::new(CloudAuditMcpServer::new()) as Arc<dyn BuiltinMcpServer>)
            }
            _ => None,
        }
    }

    /// Checks whether `image` already exists locally via `docker image inspect` using the resolved
    /// Docker CLI binary; only runs `docker pull` when missing locally.
    /// Module 6 (§7.1) lightweight regression guard: returns structured `DOCKER_DAEMON_OFFLINE`
    /// with one-click native fallback guidance whenever `npipe` / Docker daemon is unreachable.
    async fn ensure_docker_image_available(
        &self,
        image: &str,
        pull_if_missing: bool,
    ) -> anyhow::Result<PathBuf> {
        let (docker_ok, _, err_hint) = self.docker_engine.check_daemon();
        if !docker_ok {
            let raw_hint = err_hint.unwrap_or_else(|| "Docker Desktop / npipe 未连接".to_string());
            anyhow::bail!(
                "DOCKER_DAEMON_OFFLINE: Docker 引擎或 npipe 管道不可达，无法连接镜像 `{image}`（{raw_hint}）。可点击「保留当前原生版」一键回退，已保存配置不受影响。"
            );
        }
        let docker_bin = resolve_docker_binary();
        let inspect_ok = tokio::time::timeout(
            Duration::from_secs(10),
            handler_runner::hidden_command(&docker_bin)
                .args(["image", "inspect", image])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|st| st.success());

        if inspect_ok {
            return Ok(docker_bin);
        }
        if !pull_if_missing {
            anyhow::bail!("本地未找到 Docker 镜像 `{image}`，请先拉取该镜像");
        }
        let out = tokio::time::timeout(
            Duration::from_secs(300),
            handler_runner::hidden_command(&docker_bin)
                .args(["pull", image])
                .stdin(std::process::Stdio::null())
                .output(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("拉取 Docker 镜像 `{image}` 超时（300s）"))?
        .map_err(|e| anyhow::anyhow!("调用 `{}` pull 失败: {e}", docker_bin.display()))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            anyhow::bail!("拉取 Docker 镜像 `{image}` 失败: {detail}");
        }
        Ok(docker_bin)
    }

    pub fn probe_docker_env_capabilities(&self) -> DockerEnvProbeDto {
        let wsl_available = self.probe_wsl_kali_available();
        let kali_available = wsl_available || (!cfg!(windows) && Path::new("/etc/os-release").is_file());
        let (docker_available, docker_ver, _) = self.docker_engine.check_daemon();
        let linux_native = !cfg!(windows);

        let mut parts = Vec::new();
        if wsl_available && cfg!(windows) {
            parts.push("WSL2 已就绪".to_string());
        }
        if kali_available {
            parts.push("Kali 工具链已感知".to_string());
        }
        if docker_available {
            parts.push(format!(
                "Docker Desktop 在线 ({})",
                docker_ver.unwrap_or_else(|| "ready".to_string())
            ));
        } else {
            parts.push("Docker 未启动（自动优雅降级至 WSL/本机终端）".to_string());
        }
        if linux_native {
            parts.push("Linux 原生环境".to_string());
        }

        DockerEnvProbeDto {
            wsl_available,
            kali_available,
            docker_available,
            linux_native,
            summary: parts.join(" · "),
        }
    }

    pub fn load_mcp_v2_servers(&self) -> Vec<McpServerV2Record> {
        let Ok(store) = GraphStore::open(&self.orchestration_db_path()) else {
            return handler_store::default_builtin_mcp_servers_v2();
        };
        let _ = store.seed_default_builtin_mcps();
        let mut list = store
            .list_mcp_servers_v2()
            .unwrap_or_else(|_| handler_store::default_builtin_mcp_servers_v2());

        // Also mirror any user-added handler.toml external MCPs not yet in mcp_servers_v2
        let legacy_mcps = lock_or_recover(&self.config).mcp_servers.clone();
        let existing_ids: HashSet<String> = list
            .iter()
            .flat_map(|s| vec![s.id.to_ascii_lowercase(), s.name.to_ascii_lowercase()])
            .collect();
        for m in legacy_mcps {
            let low = m.name.to_ascii_lowercase();
            if existing_ids.contains(&low)
                || matches!(low.as_str(), "cve" | "kb" | "docker")
            {
                continue;
            }
            let cmd_or_url = m
                .command
                .clone()
                .or(m.url.clone())
                .unwrap_or_else(|| "configured".to_string());
            let rec = McpServerV2Record {
                id: low.clone(),
                name: m.name.clone(),
                source: "custom".to_string(),
                transport: m.transport.clone(),
                command_or_url: cmd_or_url,
                args: m.args.clone(),
                env: m.env.clone().into_iter().collect(),
                enabled: true,
                host_app_path: None,
                allowed_agents: vec!["*".to_string()],
                last_probe_status: Some("ok".to_string()),
                last_tool_count: 0,
                last_tools: Vec::new(),
                notes: String::new(),
                startup_timeout_secs: 60,
                docker_image: None,
                runtime_mode: "native".to_string(),
                updated_at: Utc::now().timestamp(),
            };
            let _ = store.upsert_mcp_server_v2(&rec);
            list.push(rec);
        }
        list
    }

    pub fn mcp_bus_get_state(&self) -> anyhow::Result<McpBusStateDto> {
        let gw_listen = lock_or_recover(&self.gateway_listen).clone();
        let router_http_endpoint = format!("http://{gw_listen}/mcp");
        let router_stdio_command = format!(
            "handler-cli mcp-proxy --url {router_http_endpoint}"
        );
        let disk = self.load_mcp_router_disk_state();
        let servers = self.load_mcp_v2_servers();
        let docker_env = self.probe_docker_env_capabilities();

        let installed_ids: HashSet<String> = servers
            .iter()
            .flat_map(|s| vec![s.id.to_ascii_lowercase(), s.name.to_ascii_lowercase()])
            .collect();

        let specs_map: BTreeMap<String, DiscoverSpec> = curated_12_mcp_specs()
            .into_iter()
            .map(|sp| (sp.id.to_ascii_lowercase(), sp))
            .collect();

        let mut library = Vec::with_capacity(servers.len());
        for srv in servers {
            let mut tools = srv.last_tools.clone();
            let mut probe_status = srv
                .last_probe_status
                .clone()
                .unwrap_or_else(|| "ok".to_string());
            let mut tool_count = if !tools.is_empty() {
                tools.len()
            } else {
                srv.last_tool_count.max(0) as usize
            };
            let mut summary_hint = if srv.args.is_empty() {
                srv.command_or_url.clone()
            } else {
                format!("{} {}", srv.command_or_url, srv.args.join(" "))
            };
            let mut d_env = None;
            let is_builtin_runtime = srv.transport == "builtin_rust";

            if is_builtin_runtime {
                if let Some(builtin) = self.resolve_builtin_mcp_server(&srv.id) {
                    tools = builtin.list_tools().into_iter().map(|t| t.name).collect();
                    tool_count = tools.len();
                    probe_status = "ok".to_string();
                    match srv.id.as_str() {
                        "cve" => {
                            summary_hint = "Rust 原生漏洞情报（NVD/EPSS/KEV/OSV + 24h SQLite 缓存）".to_string();
                        }
                        "kb" => {
                            summary_hint = "5 文件夹离线知识库 + FTS5 全文检索与 CRUD".to_string();
                        }
                        "docker" => {
                            summary_hint = docker_env.summary.clone();
                            if !docker_env.docker_available {
                                probe_status = "host_app_stopped".to_string();
                            }
                            d_env = Some(docker_env.clone());
                        }
                        "cyberchef-mcp" => {
                            summary_hint = "Handler 原生 Rust CyberChef 引擎（零依赖，支持一键切换 Docker v4 全量版）".to_string();
                        }
                        "kali-mcp" => {
                            summary_hint = "WSL2 Kali 原生 15 工具总线（绑定 HostExecContext 与 PermissionCeiling）".to_string();
                        }
                        "aig-mcp-scan" => {
                            summary_hint = "腾讯朱雀 A.I.G 方法论原生审计引擎（MCP/Skill/提示词注入/AI 基础设施）".to_string();
                        }
                        "osint-mcp-server" => {
                            summary_hint = "原生 Rust OSINT 引擎（DNS/HTTP 指纹/Robots/RDAP/crt.sh）".to_string();
                        }
                        "jadx-mcp" => {
                            summary_hint = "无头 JADX APK 反编译、Manifest 解析与源码检索引擎".to_string();
                        }
                        "trivy-mcp" => {
                            summary_hint = "Trivy 文件系统/镜像/IaC 漏洞与供应链扫描引擎".to_string();
                        }
                        "semgrep-mcp" => {
                            summary_hint = "Semgrep CLI + 内置 OWASP Top 10 离线 SAST 引擎（支持切换 Docker）".to_string();
                        }
                        "cloud-audit-mcp" => {
                            summary_hint = "K8s RBAC/Pod、Dockerfile/Terraform IaC 与 Docker 安全基线审计引擎".to_string();
                        }
                        _ => {}
                    }
                }
            }
            let effective_docker_image = srv
                .docker_image
                .clone()
                .filter(|img| {
                    !matches!(
                        img.trim(),
                        "ghcr.io/gchq/cyberchef:latest"
                            | "ghcr.io/tencent/ai-infra-guard:latest"
                            | "kalilinux/kali-rolling:latest"
                    )
                })
                .or_else(|| {
                    specs_map
                        .get(&srv.id.to_ascii_lowercase())
                        .and_then(|sp| sp.docker_image.map(ToString::to_string))
                });

            library.push(McpLibraryItemDto {
                id: srv.id,
                name: srv.name,
                source: srv.source,
                transport: srv.transport,
                command_or_url: srv.command_or_url,
                args: srv.args,
                env: srv.env,
                enabled: srv.enabled,
                host_app_path: srv.host_app_path,
                allowed_agents: srv.allowed_agents,
                last_probe_status: probe_status,
                last_tool_count: tool_count,
                tools,
                summary_hint,
                notes: srv.notes,
                startup_timeout_secs: srv.startup_timeout_secs.max(5),
                docker_image: effective_docker_image,
                runtime_mode: if srv.runtime_mode.is_empty() {
                    "native".to_string()
                } else {
                    srv.runtime_mode
                },
                docker_env: d_env,
            });
        }

        let discover: Vec<McpDiscoverItemDto> = curated_12_mcp_specs()
            .into_iter()
            .map(|sp| McpDiscoverItemDto {
                id: sp.id.to_string(),
                name: sp.name.to_string(),
                author: sp.author.to_string(),
                direction: sp.direction.to_string(),
                connection_badge: sp.connection_badge.to_string(),
                dependency_badge: sp.dependency_badge.to_string(),
                description: sp.description.to_string(),
                transport: sp.transport.to_string(),
                command_or_url: sp.command_or_url.to_string(),
                args: sp.args.iter().map(|s| (*s).to_string()).collect(),
                download_url: sp.download_url.to_string(),
                host_hint: sp.host_hint.to_string(),
                docker_image: sp.docker_image.map(ToString::to_string),
                installed: installed_ids.contains(&sp.id.to_ascii_lowercase()),
            })
            .collect();

        let seven_days_ago = Utc::now().timestamp() - 7 * 86_400;
        let (call_stats_7d, recent_logs) =
            if let Ok(store) = GraphStore::open(&self.orchestration_db_path()) {
                (
                    store.summarize_mcp_call_logs(seven_days_ago).unwrap_or_default(),
                    store.list_mcp_call_logs(seven_days_ago, 50).unwrap_or_default(),
                )
            } else {
                (Vec::new(), Vec::new())
            };

        Ok(McpBusStateDto {
            router_enabled: disk.enabled,
            router_mode: disk.mode,
            router_http_endpoint,
            router_stdio_command,
            wired_agents: disk.wired_agents,
            library,
            discover,
            call_stats_7d,
            recent_logs,
            last_restore_report: disk.last_restore_report,
        })
    }

    pub fn mcp_router_toggle(
        &self,
        enabled: bool,
        mode: Option<&str>,
    ) -> anyhow::Result<McpBusStateDto> {
        let mut disk = self.load_mcp_router_disk_state();
        let next_mode = mode
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&disk.mode)
            .to_string();
        disk.enabled = enabled;
        disk.mode = next_mode.clone();

        let gw_listen = lock_or_recover(&self.gateway_listen).clone();
        let mcp_url = format!("http://{gw_listen}/mcp");
        let cli_bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(if cfg!(windows) { "handler-cli.exe" } else { "handler-cli" })))
            .filter(|p| p.is_file())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "handler-cli".to_string());

        if enabled {
            if next_mode == "global_write" {
                let installed_agent_ids: Vec<String> = self
                    .detect_external_agents()
                    .into_iter()
                    .filter(|a| a.installed && a.enabled)
                    .map(|a| a.id)
                    .collect();
                let wired = crate::agent_wiring::apply_mcp_router_to_external_agents(
                    &installed_agent_ids,
                    &mcp_url,
                    &cli_bin,
                    &self.handler_home(),
                    &self.user_home_dir,
                )?;
                disk.wired_agents = wired;
                disk.last_restore_report = None;
            } else {
                // Single-process injection mode: conflict-aware restore of any prior global takeover (`H-08`)
                if let Ok(rep) = crate::agent_wiring::restore_mcp_router_external_agents_detailed(
                    &self.handler_home(),
                ) {
                    disk.last_restore_report = Some(rep);
                }
                disk.wired_agents.clear();
            }
        } else {
            if let Ok(rep) = crate::agent_wiring::restore_mcp_router_external_agents_detailed(
                &self.handler_home(),
            ) {
                disk.last_restore_report = Some(rep);
            }
            disk.wired_agents.clear();
        }

        self.save_mcp_router_disk_state(&disk)?;
        self.gateway.set_mcp_router_enabled(enabled);
        self.mcp_bus_get_state()
    }

    pub fn mcp_library_toggle(&self, id: &str, enabled: bool) -> anyhow::Result<McpBusStateDto> {
        let store = GraphStore::open(&self.orchestration_db_path())?;
        let _ = store.seed_default_builtin_mcps();
        store.set_mcp_server_v2_enabled(id, enabled)?;
        if !enabled {
            self.evict_persistent_mcp_hub_best_effort(id);
        }
        if id.eq_ignore_ascii_case("cve") {
            let _ = self.cve_set_settings(super::dto::UpdateCveSettingsRequest {
                enabled,
                nvd_api_key: None,
                github_token: None,
            });
        }
        self.mcp_bus_get_state()
    }

    pub fn mcp_library_set_agents(
        &self,
        id: &str,
        allowed_agents: Vec<String>,
    ) -> anyhow::Result<McpBusStateDto> {
        let store = GraphStore::open(&self.orchestration_db_path())?;
        store.set_mcp_server_v2_allowed_agents(id, &allowed_agents)?;
        self.mcp_bus_get_state()
    }

    pub fn mcp_library_delete(&self, id: &str) -> anyhow::Result<McpBusStateDto> {
        self.evict_persistent_mcp_hub_best_effort(id);
        let store = GraphStore::open(&self.orchestration_db_path())?;
        let _ = store.delete_mcp_server_v2(id)?;
        let _ = self.delete_mcp_server(id);
        self.mcp_bus_get_state()
    }

    /// Updates an installed MCP server's full configuration (Form / JSON detail editor).
    pub fn mcp_library_update(
        &self,
        req: McpLibraryUpdateRequest,
    ) -> anyhow::Result<McpBusStateDto> {
        let clean_id = req.id.trim();
        if clean_id.is_empty() {
            anyhow::bail!("MCP ID 不能为空");
        }
        let clean_name = req.name.trim();
        if clean_name.is_empty() {
            anyhow::bail!("MCP 名称不能为空");
        }
        let norm_transport = match req.transport.trim().to_ascii_lowercase().as_str() {
            "stdio" | "command" | "cmd" => "stdio".to_string(),
            "http" | "streamable_http" => "streamable_http".to_string(),
            "sse" => "sse".to_string(),
            "builtin_rust" | "builtin" => "builtin_rust".to_string(),
            other => other.to_string(),
        };
        let clean_cmd = req.command_or_url.trim().to_string();
        if clean_cmd.is_empty() {
            anyhow::bail!("命令或 URL 不能为空");
        }
        if matches!(norm_transport.as_str(), "sse" | "streamable_http") {
            validate_sse_endpoint_origin(&clean_cmd, &clean_cmd)
                .map_err(|e| anyhow::anyhow!("ARTEX URL 校验失败: {e}"))?;
        }

        let store = GraphStore::open(&self.orchestration_db_path())?;
        let _ = store.seed_default_builtin_mcps();
        let existing = store.get_mcp_server_v2(clean_id)?;
        let rec = McpServerV2Record {
            id: existing
                .as_ref()
                .map(|e| e.id.clone())
                .unwrap_or_else(|| clean_id.to_string()),
            name: clean_name.to_string(),
            source: existing
                .as_ref()
                .map(|e| e.source.clone())
                .unwrap_or_else(|| "custom".to_string()),
            transport: norm_transport.clone(),
            command_or_url: clean_cmd.clone(),
            args: req.args.clone(),
            env: req.env.clone(),
            enabled: existing.as_ref().map(|e| e.enabled).unwrap_or(true),
            host_app_path: req
                .host_app_path
                .or_else(|| existing.as_ref().and_then(|e| e.host_app_path.clone())),
            allowed_agents: existing
                .as_ref()
                .map(|e| e.allowed_agents.clone())
                .unwrap_or_else(|| vec!["*".to_string()]),
            last_probe_status: existing.as_ref().and_then(|e| e.last_probe_status.clone()),
            last_tool_count: existing.as_ref().map(|e| e.last_tool_count).unwrap_or(0),
            last_tools: existing.as_ref().map(|e| e.last_tools.clone()).unwrap_or_default(),
            notes: req.notes,
            startup_timeout_secs: req
                .startup_timeout_secs
                .or_else(|| existing.as_ref().map(|e| e.startup_timeout_secs))
                .unwrap_or(60)
                .clamp(5, 600),
            docker_image: req
                .docker_image
                .or_else(|| existing.as_ref().and_then(|e| e.docker_image.clone())),
            runtime_mode: req
                .runtime_mode
                .or_else(|| existing.as_ref().map(|e| e.runtime_mode.clone()))
                .unwrap_or_else(|| "native".to_string()),
            updated_at: Utc::now().timestamp(),
        };
        store.upsert_mcp_server_v2(&rec)?;

        if norm_transport != "builtin_rust" {
            let cfg_entry = McpServerConfig {
                name: rec.id.clone(),
                transport: norm_transport.clone(),
                command: if norm_transport == "stdio" {
                    Some(clean_cmd.clone())
                } else {
                    None
                },
                args: rec.args.clone(),
                url: if norm_transport != "stdio" {
                    Some(clean_cmd.clone())
                } else {
                    None
                },
                env: rec.env.clone(),
                headers: BTreeMap::new(),
                offline_safe: true,
            };
            let _ = self.upsert_mcp_server(cfg_entry);
        }
        self.evict_persistent_mcp_hub_best_effort(&rec.id);
        self.mcp_bus_get_state()
    }

    pub async fn get_or_connect_persistent_mcp_hub(
        &self,
        scfg: &McpServerConfig,
        mode: handler_core::RunMode,
        timeout_secs: u64,
        working_dir: Option<&Path>,
    ) -> McpResult<Arc<McpHub>> {
        let key = scfg.name.trim().to_ascii_lowercase();
        let fp = mcp_server_config_fingerprint(scfg);

        let stale_hub = {
            let mut map = self.persistent_mcp_hubs.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.fingerprint == fp {
                    return Ok(Arc::clone(&existing.hub));
                }
            }
            map.remove(&key).map(|old| old.hub)
        };
        if let Some(old) = stale_hub {
            let _ = old.shutdown_all().await;
        }

        let hub = McpHub::connect_from_configs(
            std::slice::from_ref(scfg),
            mode,
            timeout_secs,
            working_dir,
        )
        .await?;

        let active = hub
            .statuses()
            .iter()
            .any(|s| s.state == McpServerState::Active);
        if !active {
            let reason = hub
                .statuses()
                .first()
                .map(|s| s.reason.clone())
                .unwrap_or_else(|| format!("MCP server `{}` failed to become active", scfg.name));
            let _ = hub.shutdown_all().await;
            return Err(McpError::Transport(reason));
        }

        let hub_arc = Arc::new(hub);
        let replaced_or_winner = {
            let mut map = self.persistent_mcp_hubs.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.fingerprint == fp {
                    Some((Arc::clone(&existing.hub), true))
                } else {
                    map.insert(
                        key.clone(),
                        PersistentMcpEntry {
                            fingerprint: fp,
                            hub: Arc::clone(&hub_arc),
                        },
                    );
                    None
                }
            } else {
                map.insert(
                    key.clone(),
                    PersistentMcpEntry {
                        fingerprint: fp,
                        hub: Arc::clone(&hub_arc),
                    },
                );
                None
            }
        };

        if let Some((winner, duplicate)) = replaced_or_winner {
            if duplicate {
                let _ = hub_arc.shutdown_all().await;
                return Ok(winner);
            }
        }
        Ok(hub_arc)
    }

    pub async fn evict_persistent_mcp_hub(&self, server_id: &str) {
        let key = server_id.trim().to_ascii_lowercase();
        let removed = {
            let mut map = self.persistent_mcp_hubs.lock().await;
            map.remove(&key)
        };
        if let Some(entry) = removed {
            let _ = entry.hub.shutdown_all().await;
        }
    }

    pub fn evict_persistent_mcp_hub_best_effort(&self, server_id: &str) {
        let key = server_id.trim().to_ascii_lowercase();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pool = Arc::clone(&self.persistent_mcp_hubs);
            handle.spawn(async move {
                let removed = {
                    let mut map = pool.lock().await;
                    map.remove(&key)
                };
                if let Some(entry) = removed {
                    let _ = entry.hub.shutdown_all().await;
                }
            });
        }
    }

    pub async fn call_persistent_mcp_tool(
        &self,
        scfg: &McpServerConfig,
        mode: handler_core::RunMode,
        timeout_secs: u64,
        working_dir: Option<&Path>,
        action: &str,
        tool_name: &str,
        tool_args: Value,
        run_id: &str,
        action_id: &str,
        artifacts_dir: &Path,
        max_inline_bytes: usize,
    ) -> McpResult<(bool, String)> {
        let hub = self
            .get_or_connect_persistent_mcp_hub(scfg, mode, timeout_secs, working_dir)
            .await?;

        if action == "list_tools" {
            let list: Vec<_> = hub
                .list_tools()
                .into_iter()
                .map(|t| json!({"name": t.tool_name, "description": t.description}))
                .collect();
            return Ok((
                false,
                serde_json::to_string_pretty(&list).unwrap_or_default(),
            ));
        }

        let qualified = format!("{}:{tool_name}", scfg.name);
        match hub
            .call_tool(
                &qualified,
                tool_args.clone(),
                run_id,
                action_id,
                artifacts_dir,
                max_inline_bytes,
            )
            .await
        {
            Ok(out) => Ok((out.is_error, out.inline_text)),
            Err(McpError::Transport(_)) => {
                // Child stdio process exited or piped EOF: evict stale hub, reconnect once, and retry.
                self.evict_persistent_mcp_hub(&scfg.name).await;
                let fresh_hub = self
                    .get_or_connect_persistent_mcp_hub(scfg, mode, timeout_secs, working_dir)
                    .await?;
                let out = fresh_hub
                    .call_tool(
                        &qualified,
                        tool_args,
                        run_id,
                        action_id,
                        artifacts_dir,
                        max_inline_bytes,
                    )
                    .await?;
                Ok((out.is_error, out.inline_text))
            }
            Err(err) => Err(err),
        }
    }

    /// Switches a Docker-optional MCP between Native/Builtin mode and Docker Container mode,
    /// optionally pulling the Docker image first and connecting/probing immediately.
    pub async fn mcp_library_switch_docker(
        &self,
        id: &str,
        use_docker: bool,
        pull_image: bool,
    ) -> anyhow::Result<McpBusStateDto> {
        let store = GraphStore::open(&self.orchestration_db_path())?;
        let _ = store.seed_default_builtin_mcps();
        let mut srv = store
            .get_mcp_server_v2(id)?
            .ok_or_else(|| anyhow::anyhow!("未找到资源库 MCP `{id}`"))?;
        let spec_opt = curated_12_mcp_specs()
            .into_iter()
            .find(|s| s.id.eq_ignore_ascii_case(&srv.id));

        if use_docker {
            let image = srv
                .docker_image
                .clone()
                .filter(|img| {
                    !matches!(
                        img.trim(),
                        "ghcr.io/gchq/cyberchef:latest"
                            | "ghcr.io/tencent/ai-infra-guard:latest"
                            | "kalilinux/kali-rolling:latest"
                    )
                })
                .or_else(|| spec_opt.as_ref().and_then(|s| s.docker_image.map(ToString::to_string)))
                .ok_or_else(|| anyhow::anyhow!("`{}` 未配置可用 Docker 镜像", srv.name))?;

            let _docker_bin = self.ensure_docker_image_available(&image, pull_image).await?;

            let mut docker_args = vec![
                "run".to_string(),
                "-i".to_string(),
                "--rm".to_string(),
                image.clone(),
            ];
            if let Some(ref sp) = spec_opt {
                for extra in sp.docker_extra_args {
                    docker_args.push((*extra).to_string());
                }
            }
            srv.transport = "stdio".to_string();
            srv.command_or_url = "docker".to_string();
            srv.args = docker_args;
            srv.docker_image = Some(image);
            srv.runtime_mode = "docker".to_string();
            srv.updated_at = Utc::now().timestamp();
            store.upsert_mcp_server_v2(&srv)?;

            let _ = self.upsert_mcp_server(McpServerConfig {
                name: srv.id.clone(),
                transport: "stdio".to_string(),
                command: Some("docker".to_string()),
                args: srv.args.clone(),
                url: None,
                env: srv.env.clone(),
                headers: BTreeMap::new(),
                offline_safe: true,
            });
        } else {
            if let Some(sp) = spec_opt {
                srv.transport = sp.transport.to_string();
                srv.command_or_url = sp.command_or_url.to_string();
                srv.args = sp.args.iter().map(|s| (*s).to_string()).collect();
                srv.docker_image = sp.docker_image.map(ToString::to_string);
            }
            srv.runtime_mode = "native".to_string();
            srv.updated_at = Utc::now().timestamp();
            store.upsert_mcp_server_v2(&srv)?;
            if srv.transport == "builtin_rust" {
                let _ = self.delete_mcp_server(&srv.id);
            }
        }

        let _ = self.mcp_library_probe(&srv.id).await;
        self.mcp_bus_get_state()
    }

    /// Runs the 1-second pre-flight dependency & local host-app check before adding a Discover MCP.
    pub fn mcp_preflight_discover(&self, id: &str) -> anyhow::Result<McpPreflightCheckDto> {
        let spec = curated_12_mcp_specs()
            .into_iter()
            .find(|s| s.id.eq_ignore_ascii_case(id))
            .ok_or_else(|| anyhow::anyhow!("未找到发现库 MCP `{id}`"))?;

        let mut missing_runtime = Vec::new();
        for rt in spec.required_runtime {
            let ok = if *rt == "wsl" {
                self.probe_wsl_kali_available()
            } else {
                binary_in_path(rt)
            };
            if !ok {
                missing_runtime.push((*rt).to_string());
            }
        }

        let detected_host_path = if spec.requires_host_app {
            detect_local_host_app_path(spec.id)
        } else {
            None
        };
        let missing_host_app = spec.requires_host_app && detected_host_path.is_none();
        let ready = missing_runtime.is_empty() && !missing_host_app;

        let message = if ready {
            format!("前置体检通过：`{}` 所需运行时与本体均已就绪，可直接一键添加到资源库。", spec.name)
        } else if missing_host_app {
            format!(
                "未在本机检测到 `{}` 依赖的本地本体（{}）。你可以：① 手动指定已有本体路径；② 前往官方下载页获取；③ 先以关闭状态加入资源库，装好本体后再点击「探测」亮灯。",
                spec.name, spec.host_hint
            )
        } else {
            format!(
                "缺少前置运行时 `{}`（{}），可先安装运行时或以关闭状态加入资源库。",
                missing_runtime.join(", "),
                spec.host_hint
            )
        };

        Ok(McpPreflightCheckDto {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            ready,
            missing_runtime,
            missing_host_app,
            detected_host_path,
            download_url: spec.download_url.to_string(),
            host_hint: spec.host_hint.to_string(),
            message,
        })
    }

    /// Installs a Discover MCP into `mcp_servers_v2` (and `handler.toml` for external servers)
    /// with ARTEX SSE same-origin validation and graceful handling when the host app is stopped.
    pub async fn mcp_install_discover(
        &self,
        req: McpInstallDiscoverRequest,
    ) -> anyhow::Result<McpBusStateDto> {
        let spec = curated_12_mcp_specs()
            .into_iter()
            .find(|s| s.id.eq_ignore_ascii_case(&req.id))
            .ok_or_else(|| anyhow::anyhow!("未找到发现库 MCP `{}`", req.id))?;

        // ARTEX SSE same-origin check for SSE transport servers
        if spec.transport == "sse" {
            validate_sse_endpoint_origin(spec.command_or_url, spec.command_or_url)
                .map_err(|e| anyhow::anyhow!("ARTEX 安全校验失败: {e}"))?;
        }

        let mut command_or_url = spec.command_or_url.to_string();
        let mut args: Vec<String> = spec.args.iter().map(|s| (*s).to_string()).collect();
        let mut transport = spec.transport.to_string();
        let mut runtime_mode = "native".to_string();
        let mut env_map = BTreeMap::new();

        if req.use_docker_variant {
            if let Some(image) = spec.docker_image {
                let _docker_bin = self.ensure_docker_image_available(image, true).await?;
                transport = "stdio".to_string();
                command_or_url = "docker".to_string();
                args = vec!["run".to_string(), "-i".to_string(), "--rm".to_string(), image.to_string()];
                for extra in spec.docker_extra_args {
                    args.push((*extra).to_string());
                }
                runtime_mode = "docker".to_string();
            }
        } else if let Some(ref custom_path) = req.host_app_path {
            let trimmed = custom_path.trim();
            if !trimmed.is_empty() {
                if spec.id == "ghidra-reva-mcp" {
                    env_map.insert("GHIDRA_INSTALL_DIR".to_string(), trimmed.to_string());
                } else if spec.id == "re-mcp" && trimmed.to_ascii_lowercase().ends_with("python.exe") {
                    command_or_url = trimmed.to_string();
                    args = vec![
                        "-m".to_string(),
                        "ida_pro_mcp.idalib_supervisor".to_string(),
                        "--stdio".to_string(),
                        "--max-workers".to_string(),
                        "1".to_string(),
                    ];
                } else if matches!(spec.id, "trivy-mcp" | "jadx-mcp") {
                    command_or_url = trimmed.to_string();
                }
            }
        }
        if spec.id == "ghidra-reva-mcp" && !env_map.contains_key("GHIDRA_INSTALL_DIR") {
            if let Some(detected) = detect_local_host_app_path("ghidra-reva-mcp") {
                if Path::new(&detected).is_dir() {
                    env_map.insert("GHIDRA_INSTALL_DIR".to_string(), detected);
                }
            }
        }

        let enabled = !req.install_disabled;
        let initial_probe = if req.install_disabled {
            "host_app_stopped".to_string()
        } else {
            "ok".to_string()
        };

        let rec = McpServerV2Record {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            source: "discover".to_string(),
            transport: transport.clone(),
            command_or_url: command_or_url.clone(),
            args: args.clone(),
            env: env_map.clone(),
            enabled,
            host_app_path: req.host_app_path.clone(),
            allowed_agents: vec!["*".to_string()],
            last_probe_status: Some(initial_probe),
            last_tool_count: 0,
            last_tools: Vec::new(),
            notes: spec.description.to_string(),
            startup_timeout_secs: if spec.id == "ghidra-reva-mcp" { 120 } else { 60 },
            docker_image: spec.docker_image.map(ToString::to_string),
            runtime_mode,
            updated_at: Utc::now().timestamp(),
        };

        let store = GraphStore::open(&self.orchestration_db_path())?;
        store.upsert_mcp_server_v2(&rec)?;

        // Sync external stdio/sse servers to handler.toml so McpHub / agent loop sees them seamlessly
        if transport != "builtin_rust" {
            let cfg_entry = McpServerConfig {
                name: spec.id.to_string(),
                transport: transport.clone(),
                command: if transport == "stdio" {
                    Some(command_or_url.clone())
                } else {
                    None
                },
                args: args.clone(),
                url: if transport != "stdio" {
                    Some(command_or_url.clone())
                } else {
                    None
                },
                env: env_map.into_iter().collect(),
                headers: resolve_mcp_runtime_headers(&rec),
                offline_safe: !matches!(spec.id, "osint-mcp-server" | "cloud-audit-mcp"),
            };
            let _ = self.upsert_mcp_server(cfg_entry);
        }

        // Probe immediately if enabled to populate exact tool count & graceful status
        if enabled {
            let _ = self.mcp_library_probe(spec.id).await;
        }

        self.mcp_bus_get_state()
    }

    pub async fn mcp_library_probe(&self, id: &str) -> anyhow::Result<McpLibraryProbeResultDto> {
        let started = Instant::now();
        let store = GraphStore::open(&self.orchestration_db_path())?;
        let _ = store.seed_default_builtin_mcps();
        let srv = store
            .get_mcp_server_v2(id)?
            .ok_or_else(|| anyhow::anyhow!("未找到资源库 MCP `{id}`"))?;

        if srv.transport == "builtin_rust" {
            if let Some(builtin) = self.resolve_builtin_mcp_server(&srv.id) {
                let tools: Vec<String> = builtin.list_tools().into_iter().map(|t| t.name).collect();
                let status = if srv.id == "docker" && !self.docker_engine.check_daemon().0 {
                    "host_app_stopped"
                } else {
                    "ok"
                };
                let _ = store.update_mcp_server_v2_probe_with_tools(&srv.id, status, &tools);
                return Ok(McpLibraryProbeResultDto {
                    id: srv.id,
                    status: status.to_string(),
                    tool_count: tools.len(),
                    tools,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: if status == "ok" {
                        "内置 Rust MCP 握手就绪".to_string()
                    } else {
                        "Docker Desktop 未启动（已优雅提示，可在启动后重新探测）".to_string()
                    },
                });
            }
        }

        // For SSE servers, first do fast TCP reachability check so stopped host apps show amber `host_app_stopped`
        if srv.transport == "sse" || srv.transport == "streamable_http" {
            if let Ok(parsed) = url::Url::parse(&srv.command_or_url) {
                if let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default()) {
                    let target = format!("{host}:{port}");
                    let reachable = tokio::time::timeout(
                        Duration::from_millis(600),
                        tokio::net::TcpStream::connect(&target),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok());
                    if !reachable {
                        let _ = store.update_mcp_server_v2_probe_with_tools(&srv.id, "host_app_stopped", &[]);
                        return Ok(McpLibraryProbeResultDto {
                            id: srv.id,
                            status: "host_app_stopped".to_string(),
                            tool_count: 0,
                            tools: Vec::new(),
                            latency_ms: started.elapsed().as_millis() as u64,
                            message: format!("等待本地本体启动（未检测到 {} 监听）", target),
                        });
                    }
                }
            }
        }

        let cfg = McpServerConfig {
            name: srv.id.clone(),
            transport: srv.transport.clone(),
            command: if srv.transport == "stdio" {
                Some(srv.command_or_url.clone())
            } else {
                None
            },
            args: srv.args.clone(),
            url: if srv.transport != "stdio" {
                Some(srv.command_or_url.clone())
            } else {
                None
            },
            env: resolve_mcp_runtime_env(&srv),
            headers: resolve_mcp_runtime_headers(&srv),
            offline_safe: true,
        };
        let mode = lock_or_recover(&self.config).runtime.mode;
        let wd = self
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);

        let timeout_secs = (srv.startup_timeout_secs.clamp(5, 300) as u64).min(60);
        match McpHub::connect_from_configs(std::slice::from_ref(&cfg), mode, timeout_secs, wd.as_deref()).await {
            Ok(hub) => {
                let tools: Vec<String> = hub
                    .list_tools()
                    .into_iter()
                    .map(|t| t.tool_name.clone())
                    .collect();
                let _ = hub.shutdown_all().await;
                if tools.is_empty() {
                    let _ = store.update_mcp_server_v2_probe_with_tools(&srv.id, "error", &[]);
                    return Ok(McpLibraryProbeResultDto {
                        id: srv.id,
                        status: "error".to_string(),
                        tool_count: 0,
                        tools: Vec::new(),
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: "MCP 握手未返回可用工具，请检查命令、Docker 镜像或运行时环境".to_string(),
                    });
                }
                let _ = store.update_mcp_server_v2_probe_with_tools(&srv.id, "ok", &tools);
                Ok(McpLibraryProbeResultDto {
                    id: srv.id,
                    status: "ok".to_string(),
                    tool_count: tools.len(),
                    tools,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: "MCP 实时握手成功".to_string(),
                })
            }
            Err(err) => {
                let err_str = err.to_string();
                let low = err_str.to_ascii_lowercase();
                let is_stopped = low.contains("connection refused")
                    || low.contains("not found")
                    || low.contains("cannot find the file")
                    || low.contains("os error 2");
                let status = if is_stopped {
                    "host_app_stopped"
                } else {
                    "error"
                };
                let _ = store.update_mcp_server_v2_probe_with_tools(&srv.id, status, &[]);
                Ok(McpLibraryProbeResultDto {
                    id: srv.id,
                    status: status.to_string(),
                    tool_count: 0,
                    tools: Vec::new(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: if is_stopped {
                        format!("等待本体或运行时就绪（{err_str}）")
                    } else {
                        err_str
                    },
                })
            }
        }
    }
}

fn mcp_server_config_fingerprint(scfg: &McpServerConfig) -> String {
    serde_json::to_string(&(
        &scfg.transport,
        &scfg.command,
        &scfg.args,
        &scfg.url,
        &scfg.env,
        &scfg.headers,
        scfg.offline_safe,
    ))
    .unwrap_or_else(|_| format!("{}:{:?}", scfg.transport, scfg.command))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_re_discover_specs_and_profile_routing() {
        let specs = curated_12_mcp_specs();
        for id in ["re-mcp", "ghidra-reva-mcp", "x64dbg-mcp", "jadx-mcp", "pwndbg-mcp"] {
            assert!(specs.iter().any(|s| s.id == id), "missing {id}");
        }
        assert!(tool_matches_mcp_profile("re", "re-mcp", "decompile_function"));
        assert!(tool_matches_mcp_profile("re", "ghidra-reva-mcp", "get-decompilation"));
        assert!(tool_matches_mcp_profile("re", "x64dbg-mcp", "GetAllRegisters"));
        assert!(tool_matches_mcp_profile("re", "jadx-mcp", "jadx_search"));
        assert!(tool_matches_mcp_profile("re", "pwndbg-mcp", "telescope"));
        assert!(tool_matches_mcp_profile("pwn", "pwndbg-mcp", "vmmap"));

        assert!(is_mcp_tool_readonly_safe("re-mcp", "decompile_function"));
        assert!(is_mcp_tool_readonly_safe("ghidra-reva-mcp", "get-functions"));
        assert!(is_mcp_tool_readonly_safe("x64dbg-mcp", "GetAllRegisters"));
        assert!(is_mcp_tool_readonly_safe("pwndbg-mcp", "telescope"));
        assert!(is_mcp_tool_readonly_safe("pwndbg-mcp", "breakpoint_list"));
        assert!(!is_mcp_tool_readonly_safe("pwndbg-mcp", "debug_run"));
        assert!(!is_mcp_tool_readonly_safe("pwndbg-mcp", "attach"));
        assert!(!is_mcp_tool_readonly_safe("pwndbg-mcp", "execute_command"));
        assert!(!is_mcp_tool_readonly_safe("pwndbg-mcp", "write_memory"));
        assert!(!is_mcp_tool_readonly_safe("re-mcp", "rename_function"));
        assert!(!is_mcp_tool_readonly_safe("x64dbg-mcp", "SetBreakpoint"));
        assert!(!is_mcp_tool_readonly_safe("x64dbg-mcp", "WriteMemToAddress"));
    }
}
