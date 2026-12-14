pub mod adapter;
pub mod error;
pub mod orchestrator;
pub mod pty_channel;
pub mod scheduler;
pub mod types;
pub mod watchdog;
pub mod wsl_tmux_channel;

pub use adapter::{
    build_adapters_from_config, parse_sapper_envelope, unified_gateway_env, AdapterExecContext,
    AgentAdapter, CyberStrikeAdapter, NativeStrataAdapter, PtyCliAdapter,
};
pub use error::{SwarmError, SwarmResult};
pub use orchestrator::{
    replay_canonical_events, AgentInboxMessage, AgentSessionState, AgentTurn, AgentTurnContext,
    AgentTurnExecutor, AgentTurnFuture, AgentTurnResult, CanonicalOrchestratorEvent, CliEventSink,
    ManagedAgentSnapshot, OrchestratorEventSink, RecordingEventSink, SpawnAgentRequest,
    UnifiedSwarmOrchestrator, WaitMode,
};
pub use pty_channel::{run_host_pty, PtyCommandSpec, PtyExecutionResult};
pub use scheduler::{
    MasterWorkerConfig, SwarmRunReport, SwarmScheduler, SwarmSchedulerConfig, SwarmTaskReport,
    VisitedSurfaceCache,
};
pub use types::{
    detect_rate_limit_signal, now_epoch_ms, strip_ansi, AgentTaskOutcome, CliAgentKind, ExecEnv,
    HandoffSummary, StepStreamItem, SwarmEvent, SwarmTask, TaskStreamEvent, VisitedSurfaceKey,
    WorkerHeartbeat, WorkerLifecycleState, WorkerOutputChunk, BUILTIN_SPECIALIST_IDS,
};
pub use watchdog::{SupervisionReport, WatchdogConfig, ZeroStrategyWatchdog};
pub use wsl_tmux_channel::{run_wsl_tmux, WslTmuxCommandSpec, WslTmuxExecutionResult};
