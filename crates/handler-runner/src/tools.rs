use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use handler_core::ShellConfig;
use serde::{Deserialize, Serialize};

use crate::error::RunnerResult;
use crate::process::hidden_command;

/// Seven security tool domains defined in Handler v0.4 (`design_v0_4.md` §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    ReconAsset,
    WebEnum,
    VulnScan,
    AuthCrypto,
    PwnBinary,
    LateralAd,
    TrafficAux,
}

impl ToolCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReconAsset => "recon_asset",
            Self::WebEnum => "web_enum",
            Self::VulnScan => "vuln_scan",
            Self::AuthCrypto => "auth_crypto",
            Self::PwnBinary => "pwn_binary",
            Self::LateralAd => "lateral_ad",
            Self::TrafficAux => "traffic_aux",
        }
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::ReconAsset => "资产测绘",
            Self::WebEnum => "Web 枚举",
            Self::VulnScan => "漏洞扫描",
            Self::AuthCrypto => "密码认证",
            Self::PwnBinary => "二进制与 Pwn",
            Self::LateralAd => "内网横向",
            Self::TrafficAux => "流量辅助",
        }
    }

    pub fn all() -> [Self; 7] {
        [
            Self::ReconAsset,
            Self::WebEnum,
            Self::VulnScan,
            Self::AuthCrypto,
            Self::PwnBinary,
            Self::LateralAd,
            Self::TrafficAux,
        ]
    }
}

/// Static specification for a built-in or user-registered penetration tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityToolSpec {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub category: ToolCategory,
    pub safe_args_template: String,
    pub description: String,
    #[serde(default)]
    pub version_flag: Option<String>,
    #[serde(default)]
    pub is_custom: bool,
}

/// Live probed status of a security tool in WSL2 Kali or Host environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityToolStatus {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub category: ToolCategory,
    pub category_label: String,
    pub installed: bool,
    pub version: Option<String>,
    pub location: Option<String>,
    pub exec_env: String,
    pub safe_args_template: String,
    pub description: String,
    pub is_custom: bool,
}

/// Registry of real penetration testing binaries across 7 security categories.
pub struct ToolRegistry;

impl ToolRegistry {
    /// Returns the built-in 36-tool catalog spanning all 7 penetration domains.
    pub fn builtin_catalog() -> Vec<SecurityToolSpec> {
        let rows: Vec<(&str, &str, &str, ToolCategory, &str, &str, Option<&str>)> = vec![
            ("nmap", "Nmap", "nmap", ToolCategory::ReconAsset, "nmap -sV -Pn -T4 {target}", "网络端口与服务指纹探测", Some("--version")),
            ("masscan", "Masscan", "masscan", ToolCategory::ReconAsset, "masscan -p1-65535 --rate=1000 {target}", "高速异步全端口扫描", Some("--version")),
            ("subfinder", "Subfinder", "subfinder", ToolCategory::ReconAsset, "subfinder -d {target} -silent", "被动子域名枚举", Some("-version")),
            ("httpx", "httpx", "httpx", ToolCategory::WebEnum, "httpx -u {target} -status-code -title -tech-detect", "HTTP 存活探测与技术栈识别", Some("-version")),
            ("ffuf", "ffuf", "ffuf", ToolCategory::WebEnum, "ffuf -u {target}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403", "高速 Web 目录与参数 Fuzz", Some("-V")),
            ("feroxbuster", "Feroxbuster", "feroxbuster", ToolCategory::WebEnum, "feroxbuster -u {target} -q --depth 2", "递归 Web 路径与接口发现", Some("--version")),
            ("nuclei", "Nuclei", "nuclei", ToolCategory::VulnScan, "nuclei -u {target} -severity medium,high,critical -silent", "YAML 模板化 CVE 与配置漏洞扫描", Some("-version")),
            ("sqlmap", "sqlmap", "sqlmap", ToolCategory::VulnScan, "sqlmap -u \"{target}\" --batch --level=2 --risk=1", "自动化 SQL 注入检测与取证", Some("--version")),
            ("nikto", "Nikto", "nikto", ToolCategory::VulnScan, "nikto -h {target} -Tuning 123b", "Web 服务器配置与常见漏洞扫描", Some("-Version")),
            ("http_diff", "http_diff.py", "http_diff.py", ToolCategory::VulnScan, "python3 weapons/http_diff.py --base {base_url} --attack {attack_url}", "CyberStrike 三门控 HTTP 响应差分探针", None),
            ("hydra", "Hydra", "hydra", ToolCategory::AuthCrypto, "hydra -L users.txt -P pass.txt {target} ssh", "多协议口令爆破与认证测试", Some("-h")),
            ("john", "John the Ripper", "john", ToolCategory::AuthCrypto, "john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt", "离线哈希审计与口令恢复", Some("--list=build-info")),
            ("hashcat", "Hashcat", "hashcat", ToolCategory::AuthCrypto, "hashcat -m 0 hashes.txt wordlist.txt", "GPU 加速密码哈希破解", Some("--version")),
            ("jwt_tool", "jwt_tool", "jwt_tool", ToolCategory::AuthCrypto, "jwt_tool {token} -M at", "JWT 签名绕过与弱密钥审计", Some("-h")),
            ("gdb", "GDB / pwndbg", "gdb", ToolCategory::PwnBinary, "gdb -q -batch -ex \"info functions\" {binary}", "ELF 动态调试与堆/栈分析", Some("--version")),
            ("radare2", "radare2", "r2", ToolCategory::PwnBinary, "r2 -q -c \"aaa; afl\" {binary}", "反汇编与控制流静态逆向", Some("-v")),
            ("checksec", "checksec", "checksec", ToolCategory::PwnBinary, "checksec --file={binary}", "ELF NX/PIE/Canary/RELRO 保护检查", Some("--version")),
            ("binwalk", "Binwalk", "binwalk", ToolCategory::PwnBinary, "binwalk -e {binary}", "固件与嵌套载荷解包提取", Some("--help")),
            ("upx", "UPX", "upx", ToolCategory::PwnBinary, "upx -d {binary}", "UPX 壳快速识别与脱壳", Some("--version")),
            ("wasm2wat", "WABT (wasm2wat)", "wasm2wat", ToolCategory::PwnBinary, "wasm2wat {binary} -o out.wat", "WebAssembly 二进制反编译为 WAT 文本", Some("--version")),
            ("apktool", "Apktool", "apktool", ToolCategory::PwnBinary, "apktool d {target} -o out_apk", "Android APK 解包、Smali 与资源提取", Some("--version")),
            ("jadx", "JADX", "jadx", ToolCategory::PwnBinary, "jadx -d out_src {target}", "Android DEX/APK 反编译为 Java 源码", Some("--version")),
            ("pycdc", "pycdc (Decompyle++)", "pycdc", ToolCategory::PwnBinary, "pycdc {target}", "Python .pyc 字节码反编译（支持 3.9–3.13）", None),
            ("frida", "Frida CLI", "frida", ToolCategory::PwnBinary, "frida -U -f {target} -l hook.js", "跨平台动态插桩、Hook 与运行时 Dump", Some("--version")),
            ("patchelf", "PatchELF", "patchelf", ToolCategory::PwnBinary, "patchelf --set-interpreter {ld} {binary}", "ELF Interpreter / RPATH 修改与调试对齐", Some("--version")),
            ("qemu-x86_64", "QEMU User", "qemu-x86_64", ToolCategory::PwnBinary, "qemu-x86_64 -g 1234 {binary}", "跨架构用户态仿真执行与 GDB Stub 联调", Some("--version")),
            ("seccomp-tools", "Seccomp Tools", "seccomp-tools", ToolCategory::PwnBinary, "seccomp-tools dump {binary}", "Seccomp BPF 沙箱规则转储与审计", Some("--version")),
            ("pwninit", "pwninit", "pwninit", ToolCategory::PwnBinary, "pwninit --bin {binary} --libc libc.so.6", "CTF Pwn 自动对齐 libc/ld 并生成模板", Some("--version")),
            ("ropper", "Ropper", "ropper", ToolCategory::PwnBinary, "ropper --file {binary} --nocolor", "多架构 ROP/JOP/SYS Gadget 检索", Some("--version")),
            ("qemu-system-x86_64", "QEMU System (Kernel)", "qemu-system-x86_64", ToolCategory::PwnBinary, "qemu-system-x86_64 -kernel bzImage -s", "Linux 内核态 Pwn 虚拟机与 GDB 联调", Some("--version")),
            ("impacket", "Impacket SecretsDump", "impacket-secretsdump", ToolCategory::LateralAd, "impacket-secretsdump {domain}/{user}:{pass}@{target}", "Windows/AD DCSync 与凭据提取", Some("-h")),
            ("nxc", "NetExec (nxc)", "nxc", ToolCategory::LateralAd, "nxc smb {target} -u {user} -p {pass}", "SMB/WinRM/LDAP 内网横向验证", Some("--version")),
            ("chisel", "Chisel", "chisel", ToolCategory::LateralAd, "chisel client {server} R:socks", "HTTP 隧道与内网 SOCKS 代理", Some("--version")),
            ("curl", "cURL", "curl", ToolCategory::TrafficAux, "curl -i -s -k \"{target}\"", "原始 HTTP/HTTPS 请求构造与响应取证", Some("--version")),
            ("mitmproxy", "mitmproxy", "mitmdump", ToolCategory::TrafficAux, "mitmdump -p 8080 -w traffic.flow", "HTTPS 中间人抓包与重放", Some("--version")),
            ("tshark", "TShark", "tshark", ToolCategory::TrafficAux, "tshark -r capture.pcap -Y http -T fields -e http.request.uri", "PCAP 流量解码与特征提取", Some("--version")),
        ];

        rows.into_iter()
            .map(
                |(id, name, binary, category, safe_args_template, description, version_flag)| {
                    SecurityToolSpec {
                        id: id.to_string(),
                        name: name.to_string(),
                        binary: binary.to_string(),
                        category,
                        safe_args_template: safe_args_template.to_string(),
                        description: description.to_string(),
                        version_flag: version_flag.map(ToString::to_string),
                        is_custom: false,
                    }
                },
            )
            .collect()
    }

    /// Returns static catalog entries merged with custom tools without spawning external probes
    /// (suitable for instant < 1.5s bootstrap before async background probing runs).
    pub fn catalog_unprobed(custom: &[SecurityToolSpec], weapons_dir: Option<&Path>) -> Vec<SecurityToolStatus> {
        let mut specs = Self::builtin_catalog();
        for c in custom {
            if !specs.iter().any(|s| s.id == c.id) {
                specs.push(c.clone());
            }
        }
        let bin_names: Vec<&str> = specs.iter().map(|s| s.binary.as_str()).collect();
        let host_bins = resolve_binaries_on_host_path(&bin_names);
        specs
            .into_iter()
            .map(|spec| {
                let is_local_weapon = spec.binary == "http_diff.py"
                    && weapons_dir
                        .map(|d| d.join("http_diff.py").is_file())
                        .unwrap_or(false);
                let host_bin = host_bins.get(&spec.binary.to_ascii_lowercase()).cloned();
                SecurityToolStatus {
                    id: spec.id,
                    name: spec.name,
                    binary: spec.binary,
                    category: spec.category,
                    category_label: spec.category.label_zh().to_string(),
                    installed: is_local_weapon || host_bin.is_some(),
                    version: None,
                    location: if is_local_weapon {
                        Some("weapons/http_diff.py".to_string())
                    } else {
                        host_bin
                    },
                    exec_env: if cfg!(windows) { "wsl_kali" } else { "linux_bash" }.to_string(),
                    safe_args_template: spec.safe_args_template,
                    description: spec.description,
                    is_custom: spec.is_custom,
                }
            })
            .collect()
    }

    /// Probes all penetration tools in a SINGLE batched shell invocation so cold probing stays fast
    /// across Linux Bash and Windows -> WSL2 Kali.
    pub async fn probe_all(
        shell_cfg: &ShellConfig,
        weapons_dir: Option<&Path>,
        custom: &[SecurityToolSpec],
    ) -> RunnerResult<Vec<SecurityToolStatus>> {
        let mut specs = Self::builtin_catalog();
        for c in custom {
            if let Some(slot) = specs.iter_mut().find(|s| s.id == c.id) {
                *slot = c.clone();
            } else {
                specs.push(c.clone());
            }
        }

        let probe_script = build_batch_probe_script(&specs);
        let raw_stdout = run_probe_script(shell_cfg, &probe_script).await;
        let probed_map = parse_probe_output(&raw_stdout);

        let exec_env = if cfg!(windows) || shell_cfg.backend == "wsl_kali" {
            format!("wsl:{}", shell_cfg.wsl_distro)
        } else {
            "host_bash".to_string()
        };

        let mut results = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut installed = false;
            let mut location: Option<String> = None;
            let mut version: Option<String> = None;

            if spec.binary == "http_diff.py" {
                if let Some(dir) = weapons_dir {
                    let p = dir.join("http_diff.py");
                    if p.is_file() {
                        installed = true;
                        location = Some(p.display().to_string());
                        version = Some("v0.4-three-gate".to_string());
                    }
                }
            }

            if !installed {
                if let Some((loc, ver)) = probed_map.get(&spec.id) {
                    installed = true;
                    location = Some(loc.clone());
                    version = ver.clone();
                } else if let Some(host_loc) = binary_on_host_path(&spec.binary) {
                    installed = true;
                    location = Some(host_loc);
                }
            }

            results.push(SecurityToolStatus {
                id: spec.id,
                name: spec.name,
                binary: spec.binary,
                category: spec.category,
                category_label: spec.category.label_zh().to_string(),
                installed,
                version,
                location,
                exec_env: exec_env.clone(),
                safe_args_template: spec.safe_args_template,
                description: spec.description,
                is_custom: spec.is_custom,
            });
        }

        Ok(results)
    }
}

fn build_batch_probe_script(specs: &[SecurityToolSpec]) -> String {
    let mut lines = Vec::with_capacity(specs.len() + 2);
    lines.push("export PATH=\"$PATH:/usr/local/bin:/usr/sbin:/sbin:$HOME/.local/bin:$HOME/go/bin\"".to_string());
    for spec in specs {
        let bin = sanitize_shell_token(&spec.binary);
        let id = sanitize_shell_token(&spec.id);
        let ver_cmd = match spec.version_flag.as_deref() {
            Some(flag) => {
                let safe_flag = sanitize_shell_token(flag);
                format!(
                    "_v=$(\"$p\" {safe_flag} 2>&1 | head -n 1 | tr '\\t\\r\\n' '   ' | cut -c1-80)"
                )
            }
            None => "_v=\"\"".to_string(),
        };
        lines.push(format!(
            "if p=$(command -v {bin} 2>/dev/null); then {ver_cmd}; printf '%s\\t%s\\t%s\\n' '{id}' \"$p\" \"$_v\"; fi"
        ));
    }
    lines.join("\n") + "\n"
}

fn sanitize_shell_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '='))
        .collect()
}

fn parse_probe_output(raw: &str) -> HashMap<String, (String, Option<String>)> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(id) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(loc) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let ver = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        map.insert(id.to_string(), (loc.to_string(), ver));
    }
    map
}

async fn run_probe_script(shell_cfg: &ShellConfig, script: &str) -> String {
    let use_wsl = shell_cfg.backend == "wsl_kali" || (cfg!(windows) && shell_cfg.backend == "auto");
    let mut cmd = if use_wsl {
        let mut c = hidden_command("wsl.exe");
        c.arg("-d")
            .arg(&shell_cfg.wsl_distro)
            .arg("--")
            .arg("bash")
            .arg("-s");
        c
    } else {
        let mut c = hidden_command("/bin/bash");
        c.arg("-s");
        c
    };

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);

    let Ok(mut child) = cmd.spawn() else {
        return String::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(script.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }

    match tokio::time::timeout(std::time::Duration::from_secs(4), child.wait_with_output()).await {
        Ok(Ok(out)) => String::from_utf8_lossy(&out.stdout).to_string(),
        _ => String::new(),
    }
}

fn resolve_binaries_on_host_path(binaries: &[&str]) -> HashMap<String, String> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return HashMap::new();
    };
    let mut keys: Vec<String> = binaries
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    keys.sort();
    keys.dedup();

    static HOST_BIN_CACHE: OnceLock<Mutex<Option<(Instant, OsString, String, HashMap<String, String>)>>> =
        OnceLock::new();
    let cache_key = keys.join(",");
    let lock = HOST_BIN_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((ts, ref cached_path, ref cached_bins, ref map)) = *guard {
        if cached_path == &path_var
            && cached_bins == &cache_key
            && ts.elapsed() < Duration::from_secs(15)
        {
            return map.clone();
        }
    }

    let wanted: HashSet<String> = keys.into_iter().collect();
    let mut found: HashMap<String, String> = HashMap::new();
    for dir in std::env::split_paths(&path_var) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let lower = file_name.to_string_lossy().to_ascii_lowercase();
            let stem = if cfg!(windows) {
                lower
                    .strip_suffix(".exe")
                    .or_else(|| lower.strip_suffix(".cmd"))
                    .or_else(|| lower.strip_suffix(".bat"))
                    .unwrap_or(&lower)
            } else {
                lower.as_str()
            };
            if wanted.contains(stem) && !found.contains_key(stem) {
                found.insert(stem.to_string(), entry.path().display().to_string());
            }
        }
        if found.len() == wanted.len() {
            break;
        }
    }
    *guard = Some((Instant::now(), path_var, cache_key, found.clone()));
    found
}

fn binary_on_host_path(binary: &str) -> Option<String> {
    resolve_binaries_on_host_path(&[binary])
        .get(&binary.to_ascii_lowercase())
        .cloned()
}
