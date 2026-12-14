pub mod backend;
pub mod error;
pub mod guard;
pub mod path_bridge;
pub mod persistent_shell;
pub mod process;
pub mod spill;
pub mod tools;
pub mod windows_shell;

pub use backend::{
    build_stdin_script, select_backend, ExecutionOutput, ExecutionRequest, LinuxBashBackend,
    ShellBackend, WslKaliBackend,
};
pub use error::{RunnerError, RunnerResult};
pub use guard::check_command_safety;
pub use path_bridge::{win_to_wsl_path, wsl_to_win_path};
pub use persistent_shell::{
    PersistentShellPool, PersistentSshShell, PersistentWslShell, SshConnectionSpec, SshShellPool,
};
pub use process::{
    configure_isolated_process_group, hidden_command, hidden_std_command,
    terminate_process_tree_confirmed, IdempotentStopController, DEFAULT_STOP_GRACE_SECS,
};
pub use spill::{append_audit_log, spill_if_needed, AuditLogEntry, SpillResult};
pub use tools::{SecurityToolSpec, SecurityToolStatus, ToolCategory, ToolRegistry};
pub use windows_shell::{
    decode_wsl_output, detect_windows_shells, encode_powershell_utf16le_base64,
    is_filtered_wsl_distro, is_wsl_distro_usable, parse_wsl_list_quiet, parse_wsl_list_verbose,
    probe_wsl_distros, resolve_cmd_binary, resolve_git_bash_binary, resolve_powershell_binary,
    should_connect_on_launch, WindowsShellAvailability, WindowsShellExecutor, WslDistroProbe,
    WslProbeReport,
};
