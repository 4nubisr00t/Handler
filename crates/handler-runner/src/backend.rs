use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use handler_core::ShellConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::error::{RunnerError, RunnerResult};
use crate::guard::check_command_safety;
use crate::path_bridge::win_to_wsl_path;
use crate::process::hidden_command;
use crate::spill::{append_audit_log, spill_if_needed, AuditLogEntry};

/// Command execution request scoped to a workspace's `scratch/` and `artifacts/`.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    pub run_id: String,
    pub action_id: String,
    pub command: String,
    pub scratch_dir: PathBuf,
    pub artifacts_dir: PathBuf,
    pub timeout_secs: u64,
    pub max_inline_bytes: usize,
}

/// Execution output with 4KB inline preview and optional spilled artifact path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutput {
    pub backend: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub inline_stdout_stderr: String,
    pub artifact_path: Option<PathBuf>,
    pub total_bytes: usize,
    pub truncated: bool,
}

#[async_trait]
pub trait ShellBackend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn execute(&self, req: &ExecutionRequest) -> RunnerResult<ExecutionOutput>;
}

/// Native Linux `/bin/bash -s` execution backend (script fed via stdin).
#[derive(Debug, Clone, Default)]
pub struct LinuxBashBackend;

#[async_trait]
impl ShellBackend for LinuxBashBackend {
    fn name(&self) -> &'static str {
        "linux_bash"
    }

    async fn execute(&self, req: &ExecutionRequest) -> RunnerResult<ExecutionOutput> {
        let mut cmd = hidden_command("/bin/bash");
        cmd.arg("-s").current_dir(&req.scratch_dir);
        execute_command(self.name(), cmd, req, false).await
    }
}

/// Windows host -> WSL2 Kali Linux transparent execution backend.
#[derive(Debug, Clone)]
pub struct WslKaliBackend {
    pub distro: String,
    pub proxy_inherit: bool,
}

impl WslKaliBackend {
    pub fn new(distro: impl Into<String>) -> Self {
        Self {
            distro: distro.into(),
            proxy_inherit: false,
        }
    }

    pub fn with_proxy_inherit(mut self, enabled: bool) -> Self {
        self.proxy_inherit = enabled;
        self
    }
}

#[async_trait]
impl ShellBackend for WslKaliBackend {
    fn name(&self) -> &'static str {
        "wsl_kali"
    }

    async fn execute(&self, req: &ExecutionRequest) -> RunnerResult<ExecutionOutput> {
        let cwd_str = req.scratch_dir.to_string_lossy();
        let wsl_cwd = win_to_wsl_path(&cwd_str)?;

        // Feed script via `bash -s` stdin rather than `-lc <cmd>` so wsl.exe never
        // mangles quotes, `$VAR` expansions, newlines, or heredocs across the Windows/WSL boundary.
        let mut cmd = hidden_command("wsl.exe");
        cmd.arg("-d")
            .arg(&self.distro)
            .arg("--cd")
            .arg(&wsl_cwd)
            .arg("--")
            .arg("bash")
            .arg("-s");
        execute_command(self.name(), cmd, req, self.proxy_inherit).await
    }
}

/// Selects the appropriate `ShellBackend` from `handler.toml` `[shell]` settings.
pub fn select_backend(cfg: &ShellConfig) -> RunnerResult<Box<dyn ShellBackend>> {
    match cfg.backend.as_str() {
        "auto" => {
            if cfg!(windows) {
                if cfg.wsl_as_host_enabled && crate::windows_shell::is_wsl_distro_usable(&cfg.wsl_distro) {
                    Ok(Box::new(
                        WslKaliBackend::new(&cfg.wsl_distro)
                            .with_proxy_inherit(cfg.wsl_proxy_inherit),
                    ))
                } else {
                    Ok(Box::new(crate::windows_shell::WindowsShellExecutor::new(
                        cfg.windows_shell,
                    )))
                }
            } else {
                Ok(Box::new(LinuxBashBackend))
            }
        }
        "linux_bash" => Ok(Box::new(LinuxBashBackend)),
        "wsl_kali" => Ok(Box::new(
            WslKaliBackend::new(&cfg.wsl_distro).with_proxy_inherit(cfg.wsl_proxy_inherit),
        )),
        "windows_shell" | "windows_powershell" | "powershell" => Ok(Box::new(
            crate::windows_shell::WindowsShellExecutor::new(handler_core::WindowsShellKind::PowerShell),
        )),
        "windows_cmd" | "cmd" => Ok(Box::new(
            crate::windows_shell::WindowsShellExecutor::new(handler_core::WindowsShellKind::Cmd),
        )),
        "windows_git_bash" | "git_bash" => Ok(Box::new(
            crate::windows_shell::WindowsShellExecutor::new(handler_core::WindowsShellKind::GitBash),
        )),
        other => Err(RunnerError::InvalidBackend(format!(
            "unsupported shell backend '{other}' (expected auto | linux_bash | wsl_kali | windows_shell)"
        ))),
    }
}

/// Builds the normalized bash script fed via `bash -s` stdin, optionally prepending a
/// `/dev/shm`-cached WSL2 host proxy inheritance preamble when `wsl_proxy_inherit` is enabled.
pub fn build_stdin_script(command: &str, wsl_proxy_inherit: bool) -> String {
    let mut normalized = command.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    if !wsl_proxy_inherit {
        return normalized;
    }

    const PROXY_PREAMBLE: &str = r#"_HANDLER_PROXY_CACHE="/dev/shm/handler_wsl_proxy.env"
if [ -f "$_HANDLER_PROXY_CACHE" ] && [ $(( $(date +%s) - $(stat -c %Y "$_HANDLER_PROXY_CACHE" 2>/dev/null || echo 0) )) -lt 60 ]; then
  . "$_HANDLER_PROXY_CACHE" 2>/dev/null || true
else
  _HANDLER_DETECTED="${HANDLER_HOST_PROXY:-}"
  if [ -z "$_HANDLER_DETECTED" ]; then
    _HANDLER_GW=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
    if [ -z "$_HANDLER_GW" ]; then
      _HANDLER_GW=$(awk '/^nameserver /{print $2; exit}' /etc/resolv.conf 2>/dev/null)
    fi
    if [ -n "$_HANDLER_GW" ]; then
      for _hp in 7897 7890 10809 10808 1080 8080; do
        if timeout 0.25 bash -c "exec 3<>/dev/tcp/$_HANDLER_GW/$_hp" 2>/dev/null; then
          _HANDLER_DETECTED="http://$_HANDLER_GW:$_hp"
          break
        fi
      done
    fi
  fi
  if [ -n "$_HANDLER_DETECTED" ]; then
    printf 'export http_proxy=%s https_proxy=%s HTTP_PROXY=%s HTTPS_PROXY=%s no_proxy=127.0.0.1,localhost,::1 NO_PROXY=127.0.0.1,localhost,::1\n' "$_HANDLER_DETECTED" "$_HANDLER_DETECTED" "$_HANDLER_DETECTED" "$_HANDLER_DETECTED" > "$_HANDLER_PROXY_CACHE.tmp.$$" 2>/dev/null && mv -f "$_HANDLER_PROXY_CACHE.tmp.$$" "$_HANDLER_PROXY_CACHE" 2>/dev/null || true
    . "$_HANDLER_PROXY_CACHE" 2>/dev/null || true
  else
    printf '# no-host-proxy\n' > "$_HANDLER_PROXY_CACHE.tmp.$$" 2>/dev/null && mv -f "$_HANDLER_PROXY_CACHE.tmp.$$" "$_HANDLER_PROXY_CACHE" 2>/dev/null || true
  fi
fi
"#;

    let mut out = String::with_capacity(PROXY_PREAMBLE.len() + normalized.len());
    out.push_str(PROXY_PREAMBLE);
    out.push_str(&normalized);
    out
}

async fn execute_command(
    backend_name: &str,
    mut cmd: Command,
    req: &ExecutionRequest,
    proxy_inherit: bool,
) -> RunnerResult<ExecutionOutput> {
    check_command_safety(&req.command)?;

    ensure_dir(&req.scratch_dir)?;
    ensure_dir(&req.artifacts_dir)?;

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|source| RunnerError::SpawnFailed {
        command: req.command.clone(),
        source,
    })?;

    let script = build_stdin_script(&req.command, proxy_inherit);

    let mut stdin_pipe = child.stdin.take();
    let stdin_task = tokio::spawn(async move {
        if let Some(mut pipe) = stdin_pipe.take() {
            let _ = pipe.write_all(script.as_bytes()).await;
            let _ = pipe.shutdown().await;
            drop(pipe);
        }
    });

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf).await;
        }
        buf
    });

    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf).await;
        }
        buf
    });

    let timeout_dur = Duration::from_secs(req.timeout_secs.max(1));
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;

    match tokio::time::timeout(timeout_dur, child.wait()).await {
        Ok(wait_res) => match wait_res {
            Ok(status) => exit_code = status.code(),
            Err(source) => {
                stdin_task.abort();
                stdout_task.abort();
                stderr_task.abort();
                return Err(RunnerError::SpawnFailed {
                    command: req.command.clone(),
                    source,
                });
            }
        },
        Err(_) => {
            timed_out = true;
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            stdin_task.abort();
            stdout_task.abort();
            stderr_task.abort();
        }
    }

    let (stdout_bytes, stderr_bytes) = if timed_out {
        (Vec::new(), Vec::new())
    } else {
        let _ = stdin_task.await;
        let out = stdout_task.await.unwrap_or_default();
        let err = stderr_task.await.unwrap_or_default();
        (out, err)
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    let combined = combine_output(&stdout_bytes, &stderr_bytes, timed_out, req.timeout_secs);

    let run_artifacts_dir = req.artifacts_dir.join(&req.run_id);
    let log_filename = format!("{}.log", sanitize_filename(&req.action_id));
    let spill = spill_if_needed(
        &combined,
        req.max_inline_bytes,
        &run_artifacts_dir,
        &log_filename,
    )?;

    let artifact_str = spill
        .full_output_path
        .as_ref()
        .map(|p| p.display().to_string());

    let audit_entry = AuditLogEntry {
        timestamp: Utc::now().to_rfc3339(),
        run_id: req.run_id.clone(),
        action_id: req.action_id.clone(),
        backend: backend_name.to_string(),
        cwd: req.scratch_dir.display().to_string(),
        command: req.command.clone(),
        exit_code,
        timed_out,
        duration_ms,
        total_bytes: spill.total_bytes,
        truncated: spill.truncated,
        artifact_path: artifact_str,
    };
    append_audit_log(&req.artifacts_dir, &audit_entry)?;

    tracing::info!(
        backend = backend_name,
        run_id = %req.run_id,
        action_id = %req.action_id,
        exit_code = ?exit_code,
        timed_out,
        total_bytes = spill.total_bytes,
        "executed shell action"
    );

    Ok(ExecutionOutput {
        backend: backend_name.to_string(),
        exit_code,
        timed_out,
        duration_ms,
        inline_stdout_stderr: spill.inline_output,
        artifact_path: spill.full_output_path,
        total_bytes: spill.total_bytes,
        truncated: spill.truncated,
    })
}

fn ensure_dir(dir: &Path) -> RunnerResult<()> {
    std::fs::create_dir_all(dir).map_err(|source| RunnerError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

fn combine_output(stdout: &[u8], stderr: &[u8], timed_out: bool, timeout_secs: u64) -> String {
    let out_str = String::from_utf8_lossy(stdout);
    let err_str = String::from_utf8_lossy(stderr);

    let mut combined = String::new();
    if !out_str.is_empty() {
        combined.push_str(&out_str);
    }
    if !err_str.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str("[stderr]\n");
        combined.push_str(&err_str);
    }
    if timed_out {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&format!("[timed out after {timeout_secs}s and killed]\n"));
    }
    combined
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
        "action".to_string()
    } else {
        out
    }
}
