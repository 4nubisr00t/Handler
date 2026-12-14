use std::ffi::OsStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use handler_core::{ProcessLifecycleState, ProcessTerminationRecord};
use tokio::process::{Child, Command};
use tokio::sync::watch;

pub use handler_core::hidden_std_command;

/// Default grace period (in seconds) between graceful signal and force kill (`design-v0-6-5.md` §5.3).
pub const DEFAULT_STOP_GRACE_SECS: u64 = 3;

/// Constructs a `tokio::process::Command` that suppresses console windows (`CREATE_NO_WINDOW`) on Windows.
pub fn hidden_command<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        cmd.creation_flags(handler_core::process::CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = &mut cmd;
    cmd
}

/// Configures `cmd` so that spawned child processes live in an isolated process group on Unix
/// (allowing `-pgid` process-tree termination without leaking signals to the parent).
pub fn configure_isolated_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        // SAFETY: `setsid()` is async-signal-safe per POSIX.1-2008 and creates a new session & process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc_setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

#[cfg(unix)]
fn libc_setsid() -> i32 {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe { setsid() }
}

/// Windows Job Object RAII guard (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ensuring all child & grandchild
/// processes are terminated cleanly when cancelled or dropped (`design-v0-6-5.md` §5.3).
#[cfg(windows)]
pub struct WindowsJobGuard {
    handle: *mut std::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for WindowsJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobGuard {}

#[cfg(windows)]
impl WindowsJobGuard {
    /// Creates a Windows JobObject with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and assigns `pid` to it.
    pub fn attach_pid(pid: u32) -> Option<Self> {
        use std::ffi::c_void;
        use std::ptr;

        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
        const PROCESS_SET_QUOTA: u32 = 0x0100;
        const PROCESS_TERMINATE: u32 = 0x0001;

        #[repr(C)]
        #[derive(Default)]
        struct IoCounters {
            read_op: u64,
            write_op: u64,
            other_op: u64,
            read_tx: u64,
            write_tx: u64,
            other_tx: u64,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        extern "system" {
            fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(
                job: *mut c_void,
                info_class: u32,
                info: *const c_void,
                info_len: u32,
            ) -> i32;
            fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> *mut c_void;
            fn AssignProcessToJobObject(job: *mut c_void, proc_handle: *mut c_void) -> i32;
            fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        unsafe {
            let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok_info = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok_info == 0 {
                let _ = CloseHandle(job);
                return None;
            }
            let proc_h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_h.is_null() {
                let _ = CloseHandle(job);
                return None;
            }
            let ok_assign = AssignProcessToJobObject(job, proc_h);
            let _ = CloseHandle(proc_h);
            if ok_assign == 0 {
                let _ = CloseHandle(job);
                return None;
            }
            let _ = TerminateJobObject;
            Some(Self { handle: job })
        }
    }

    pub fn terminate_tree(&self, exit_code: u32) -> bool {
        use std::ffi::c_void;
        extern "system" {
            fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        }
        unsafe { TerminateJobObject(self.handle, exit_code) != 0 }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        use std::ffi::c_void;
        extern "system" {
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        if !self.handle.is_null() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

/// Terminates a spawned process and its entire descendant tree, waiting for REAL OS exit receipt
/// before returning `ProcessLifecycleState::Stopped` (`design-v0-6-5.md` §5.3, H-06).
///
/// - Never fabricates `exit_code = 0` or `Stopped` without an actual `child.wait()` receipt.
/// - If OS exit receipt still times out after escalation, returns `ProcessLifecycleState::Unknown`
///   with `ended_at = None` and `last_confirmed_at = now`.
pub async fn terminate_process_tree_confirmed(
    child: &mut Child,
    grace_secs: u64,
    reason: &str,
) -> ProcessTerminationRecord {
    let grace = Duration::from_secs(grace_secs.max(1));
    let hard_wait = Duration::from_secs(grace_secs.max(2));

    // Check if the child has ALREADY exited before sending any kill signals.
    if let Ok(Some(status)) = child.try_wait() {
        return ProcessTerminationRecord::confirmed_stopped(
            status.code(),
            format!("{reason} (already exited)"),
        );
    }

    let pid_opt = child.id();

    #[cfg(unix)]
    {
        if let Some(pid) = pid_opt {
            // Send SIGTERM to the entire process group (-pgid) first; fall back to pid.
            let pgid_arg = format!("-{pid}");
            let mut term_pg = hidden_std_command("kill");
            term_pg.args(["-TERM", &pgid_arg]);
            let _ = term_pg.output();

            let mut term_pid = hidden_std_command("kill");
            term_pid.args(["-TERM", &pid.to_string()]);
            let _ = term_pid.output();

            if let Ok(Ok(status)) = tokio::time::timeout(grace, child.wait()).await {
                return ProcessTerminationRecord::confirmed_stopped(
                    status.code(),
                    format!("{reason} (graceful SIGTERM confirmed)"),
                );
            }

            // Escalate to SIGKILL on process group & pid.
            let mut kill_pg = hidden_std_command("kill");
            kill_pg.args(["-KILL", &pgid_arg]);
            let _ = kill_pg.output();

            let mut kill_pid = hidden_std_command("kill");
            kill_pid.args(["-KILL", &pid.to_string()]);
            let _ = kill_pid.output();
        } else {
            let _ = child.start_kill();
        }
    }

    #[cfg(windows)]
    {
        if let Some(pid) = pid_opt {
            // Attach to a JobObject if not already assigned so close/terminate sweeps descendants.
            let job = WindowsJobGuard::attach_pid(pid);
            // Graceful attempt first (taskkill without /F sends WM_CLOSE / Ctrl-Break where supported).
            let mut soft = hidden_std_command("taskkill");
            soft.args(["/PID", &pid.to_string(), "/T"]);
            let _ = soft.output();

            if let Ok(Ok(status)) = tokio::time::timeout(grace, child.wait()).await {
                return ProcessTerminationRecord::confirmed_stopped(
                    status.code(),
                    format!("{reason} (graceful Windows termination confirmed)"),
                );
            }

            if let Some(ref j) = job {
                let _ = j.terminate_tree(1);
            }
            let mut hard = hidden_std_command("taskkill");
            hard.args(["/PID", &pid.to_string(), "/T", "/F"]);
            let _ = hard.output();
        } else {
            let _ = child.start_kill();
        }
    }

    let _ = child.start_kill();

    match tokio::time::timeout(hard_wait, child.wait()).await {
        Ok(Ok(status)) => ProcessTerminationRecord::confirmed_stopped(
            status.code(),
            format!("{reason} (forced process-tree termination confirmed)"),
        ),
        Ok(Err(err)) => ProcessTerminationRecord::unknown_timeout(format!(
            "{reason} (wait error; exit receipt unconfirmed: {err})"
        )),
        Err(_) => ProcessTerminationRecord::unknown_timeout(format!(
            "{reason} (exit receipt not received within {}s grace + {}s force wait)",
            grace.as_secs(),
            hard_wait.as_secs()
        )),
    }
}

/// Idempotent four-state stop controller (`Running` -> `Stopping` -> `Stopped` | `Unknown`)
/// guaranteeing repeated Stop clicks reuse the same cancellation channel without contradictory writes (`H-06`).
#[derive(Clone)]
pub struct IdempotentStopController {
    inner: Arc<Mutex<StopControllerInner>>,
    state_tx: watch::Sender<ProcessLifecycleState>,
}

struct StopControllerInner {
    state: ProcessLifecycleState,
    stop_requests: u32,
    exit_code: Option<i32>,
    ended_at: Option<String>,
    last_confirmed_at: String,
    termination_reason: Option<String>,
}

impl Default for IdempotentStopController {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotentStopController {
    pub fn new() -> Self {
        let now = Utc::now().to_rfc3339();
        let (state_tx, _) = watch::channel(ProcessLifecycleState::Running);
        Self {
            inner: Arc::new(Mutex::new(StopControllerInner {
                state: ProcessLifecycleState::Running,
                stop_requests: 0,
                exit_code: None,
                ended_at: None,
                last_confirmed_at: now,
                termination_reason: None,
            })),
            state_tx,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<ProcessLifecycleState> {
        self.state_tx.subscribe()
    }

    pub fn state(&self) -> ProcessLifecycleState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    pub fn stop_request_count(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop_requests
    }

    /// Requests stop idempotently:
    /// - From `Running`: transitions to `Stopping`, returns `true` (caller initiates tree termination).
    /// - From `Stopping` / `Stopped` / `Unknown`: does NOT overwrite state or emit conflicting transition; returns `false`.
    pub fn request_stop(&self, reason: impl Into<String>) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.stop_requests = g.stop_requests.saturating_add(1);
        match g.state {
            ProcessLifecycleState::Running => {
                g.state = ProcessLifecycleState::Stopping;
                g.termination_reason = Some(reason.into());
                let _ = self.state_tx.send(ProcessLifecycleState::Stopping);
                true
            }
            ProcessLifecycleState::Stopping
            | ProcessLifecycleState::Stopped
            | ProcessLifecycleState::Unknown => false,
        }
    }

    /// Records the confirmed OS exit receipt (or `Unknown` if receipt timed out).
    /// Only transitions to `Stopped` with `ended_at = Some(...)` when `record.state == Stopped`.
    pub fn record_termination(&self, record: ProcessTerminationRecord) -> ProcessTerminationRecord {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.state = record.state;
        g.exit_code = record.exit_code;
        g.ended_at = if record.state == ProcessLifecycleState::Stopped {
            record.ended_at.clone().or_else(|| Some(Utc::now().to_rfc3339()))
        } else {
            None
        };
        g.last_confirmed_at = record.last_confirmed_at.clone();
        if record.termination_reason.is_some() {
            g.termination_reason = record.termination_reason.clone();
        }
        let _ = self.state_tx.send(g.state);
        ProcessTerminationRecord {
            state: g.state,
            exit_code: g.exit_code,
            ended_at: g.ended_at.clone(),
            last_confirmed_at: g.last_confirmed_at.clone(),
            termination_reason: g.termination_reason.clone(),
        }
    }

    pub fn snapshot(&self) -> ProcessTerminationRecord {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ProcessTerminationRecord {
            state: g.state,
            exit_code: g.exit_code,
            ended_at: g.ended_at.clone(),
            last_confirmed_at: g.last_confirmed_at.clone(),
            termination_reason: g.termination_reason.clone(),
        }
    }
}
