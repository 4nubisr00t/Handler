# Changelog

## [v0.6.5] - 2026-12-14

### Architecture & Reliability Defect Zeroing (`H-01` – `H-08`)
- **H-07 Permission Ceiling & Subprocess Env Allowlist (`handler-core`, `handler-gateway`, `state/settings.rs`, `state/arsenal.rs`)**:
  - Enforced unified `PermissionCeiling` (`read_only < request_review < jev_auto < turbo`) across all tool, MCP, and external CLI execution paths with workspace path boundary checks.
  - Fixed `request_tool_permission` fail-closed behavior: missing approval UI handle returns `Denied(ApprovalUiUnavailable)` instead of silently approving.
  - Removed hardcoded permission-bypass and sandbox-disable flags from external CLI launches outside `Turbo`; applied strict `cmd.env_clear()` + allowlisted environment variables (`PATH`, `HOME`/`USERPROFILE`, `TEMP`, `LANG`, `HANDLER_*`) in both `worker_launcher.rs` and `arsenal.rs`.
- **H-06 Process-Tree Real Exit Confirmation (`handler-runner/src/process.rs`, `state/mod.rs`, `BackgroundTasksDrawer.tsx`)**:
  - Implemented 4-state lifecycle (`Running -> Stopping -> Stopped | Unknown`), Windows `JobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) / Unix `setsid` process-group isolation, idempotent stop handling, and confirmed `child.wait()` exit receipt before recording `stopped` + `ended_at` (or explicit `unknown` + `last_confirmed_at` on receipt loss).
- **H-04 Honest Terminal Outcomes (`LaneOutcome`) (`handler-core`, `handler-store`, `agent_modes.rs`, `RightDrawer.tsx`)**:
  - Introduced `LaneOutcome` (`Succeeded | Failed | TimedOut | Cancelled | Unknown`) with `exit_code: Option<i32>` (`None` rendered as `未知`, never fabricated as `0`), preserving `partial_output` on CLI timeouts without counting them as succeeded, and eliminating fake `done / 0` overrides on Observer model API errors.
- **H-05 Hash-Bound Independent JEV Verification (`handler-core`, `handler-store`, `agent.rs`, `agent_modes.rs`, `RightDrawer.tsx`)**:
  - Replaced uncalibrated `0.95` confidence / non-empty-path shortcuts with 4-state `VerificationState` (`Reported` / `ArtifactReadable` / `JevVerified` / `NeedsReverify`) bound to live file SHA-256 and `jev_verdict_id` (plus `jev_verdict_history` archiving on hash drift).
- **H-01 Unified Dual-End Orchestrator & Codex 6 Primitives (`handler-swarm/src/orchestrator.rs`, `handler-cli`, `async_lanes.rs`, `agent.rs`)**:
  - Built `UnifiedSwarmOrchestrator` with `TauriEventSink` and `CliEventSink` for 100% Desktop/CLI behavioral parity.
  - Added Codex-grade collaboration primitives (`spawn_agent`, `send_message`, `followup_task`, `wait_agent`, `interrupt_agent`, `list_agents`, `close_agent`) and explicit `fork_turns = all | none` context policy (hard-locked to `none` for Observer, reviewers, and JEV adjudication to prevent confirmation bias).
- **H-08 Atomic Verified Backup & Conflict-Aware MCP Restore (`agent_wiring.rs`, `state/mcp_bus.rs`, `McpBusPanel.tsx`)**:
  - Added `0600` protected backups with read-back SHA-256 verification before mutating external CLI configs, plus SHA-256 conflict detection during restore reporting `restored / conflicts / failed` while preserving both files on user mid-flight edits.
- **H-02 Four-Dimension External Agent Capability Matrix (`handler-core`, `handler-store`, `state/arsenal.rs`, `ArsenalView.tsx`)**:
  - Exposed independent `installed (+version)` / `routed` / `authenticated` / `verified` dimensions bound to `cli_version` and `session_profile`, marking ephemeral sessions (`codex`, `grok`) as non-resumable and invalidating cached `verified` state upon CLI version upgrades.
- **H-03 Responses API Fidelity & Tri-State Telemetry (`handler-gateway/src/responses_bridge.rs`)**:
  - Rejected unsupported non-text/built-in-tool inputs with `400 UnsupportedInput` (or explicit `X-Handler-Degraded` header when opted in), marked buffered SSE streams with `buffered: true` separating keepalive packets from real `ttft_ms`, and introduced tri-state `TelemetryMetric` (`Unavailable | MeasuredZero | Value(u64)`).

### Platform & Efficiency Upgrades (≥10% Measured Improvement vs v0.6.4)
- **Unified Host Context & 15-Tool Native Rust `kali-mcp` (`handler-mcp/src/kali_server.rs`, `v064_registry.rs`, `state/arsenal.rs`)**:
  - Expanded native Rust `kali-mcp` from 7 to 15 structured tools (`kali_host_exec`, `kali_web_fingerprint`, `kali_dir_fuzz`, `kali_sqli_three_gate`, `kali_jwt_cookie_audit`, `kali_http_raw_replay`, `kali_port_service_scan`, `kali_hash_identify_crack`, `kali_binary_triage`, `kali_disasm_symbols`, `kali_gdb_batch_probe`, `kali_python_poc_run`, `kali_artifact_extract`, `kali_net_diag`, `kali_env_capabilities`) over pure-LF `bash -s` stdin pipe with `HostExecContext` & `PermissionCeiling`.
  - Added dual-path WSL-native-first / Windows `HostCommandWrapper` fallback for Cluster external CLIs.
- **Cluster-Only External CLI Gate & MCP-Zero Role Profiles (`handler-gateway/src/server.rs`, `state/mcp_bus.rs`, `agent.rs`, `Composer.tsx`)**:
  - Restricted external CLI subagents exclusively to Cluster (`Swarm`) mode across tool schemas, backend dispatch (`EXTERNAL_AGENT_CLUSTER_ONLY`), and Composer UI.
  - Added `/mcp?profile=<role>` role views (`web`, `re`, `ai_sec`, `osint`, `cluster_ext`, 10–15 tools) and `mcp_discover_tools(query, server_hint)` respecting `PermissionCeiling`.
- **Route Group Manager Refactor (`legion` / `judge` / `local`) & Strict Subagent Route Inheritance (`handler-core/src/config.rs`, `handler-gateway/src/router.rs`, `agent.rs`, `SettingsView.tsx`)**:
  - Consolidated legacy 7 hardware presets via idempotent v0.6.5 migration into 3 built-in core groups (`legion` with `delegent_tiered` `Commander`/`Soldier` split, `judge`, `local`) while preserving all custom groups, adding one-click role swap and reset-to-default UI.
  - Enforced strict subagent route inheritance (`ResolvedLlmTarget::route_group` + `resolve_subagent_llm_target`): when a direct `<provider>/<model>` is chosen as the main model with subagent set to `跟随主路由`, subagents strictly follow that main model and never silently jump to `legion` / `strata_local`; the `Soldier` slot activates only when a Handler routing group (`auto/<group>`) is selected, and explicit subagent model/group pins are honored across all delegation/swarm lanes.
- **Refined System Prompt, Docker Offline Guard & `handler-bench` (`prompts/master_system.md`, `crates/handler-bench/`, `docs/BENCHMARK_v0.6.5.md`)**:
  - Updated Master System Prompt with dual-coordinate citations and 3-state tool return semantics; added `DOCKER_DAEMON_OFFLINE` guard with one-click native fallback; added offline `handler-bench` suite (`T01`–`T11` + 5 deterministic micro-benchmarks).

## [v0.6.1] - 2026-12-11

### Added & Fixed
- **JEV Dual-Track Defense & Composer Permission Selector (`handler-core` + `state/settings.rs` + `Composer.tsx`)**:
  - Added an icon-only execution permission selector between the context ring and send button (`🔒 Request Review` / `🛡️ JEV Auto-Judge` / `⚠️ Turbo`) via flicker-free `PortalPopover` (`animate-none!`), showing global default vs. session override status.
  - Decoupled Track B (pre-execution dangerous action gate with 15s JEV judge timeout & safe auto-degrade to human approval) from Track A (post-execution anti-hallucination verification + capability/finding extraction, **always enabled even in Turbo mode**).
  - Updated TypeSafe JEV default endpoint (`https://jevtypesafeai.com/api/v1/decide`), loopback judge auto-enable, and real JEV `POST` connectivity probing.
- **Docked Right Workbench Panel (`RightDrawer.tsx` + `SubagentDrawer.tsx` + `BackgroundTasksDrawer.tsx`)**:
  - Eliminated full-screen overlay drawers for Subagents and Background Tasks by embedding them directly into the unified 6-tab resizable Docked Right Panel (`overview`, `files`, `graph`, `terminal`, `subagents`, `background_tasks`), keeping the chat stream, Composer, and sidebar interactive side-by-side.
- **Windows Docker PTY & Volume Mount Fix (`handler-mcp/src/docker_server.rs` + `host_pty.rs` + `InteractivePtyTerminal.tsx`)**:
  - Implemented `resolve_docker_binary()` to strictly resolve `docker.exe` on Windows (fixing `CreateProcessW` `os error 193: %1 is not a valid Win32 application`) and `strip_unc_prefix()` / `canonicalize_clean()` to strip `\\?\` extended-length prefixes before passing `-v <host_path>:/work`.
  - Added fast 2.5s Docker daemon & local image preflight checks with actionable guidance cards (one-click image pull & retry) in `InteractivePtyTerminal`.
- **Multi-Hop Causal TDG Attack Graph, Typed Steps & Dual-Channel Capabilities/Findings (`handler-store` + `agent.rs` + `agent_modes.rs` + `elkLayout.ts` + `RightDrawer.tsx`)**:
  - Replaced rigid 3-level `ROOT → PHASE → leaf` layout with a true multi-hop causal TDG graph (`TargetRoot → Surface → Capability → Finding/Verdict`, 4–8 layers deep, default 6–15 high-value core nodes with click-to-drilldown tool traces and `unlocks`/`requires`/`verifies` edges).
  - Refactored Execution Plan & Steps (`execution_steps`) with globally monotonic `global_seq` (no duplicate `#2` across turns), color-coded `StepKind` pills (`plan`/`recon`/`action`/`exploit`/`verify`/`pivot`/`verdict`), narration noise filtering, and collapsible phase grouping.
  - Upgraded「战果与能力」into a dual-tier **Capabilities Backpack** (`session_capabilities`: `credential`/`file_read`/`file_write`/`endpoint`/`secret`/`rce`, synced into `CapabilityCheckpoint`) + **Confirmed Findings** panel lit by both explicit `report_capability`/`report_finding` tools and always-on Track-A JEV auto-extraction.
- **Non-Blocking GitHub Skill Pull & 6-Dimensional Model State Persistence (`arsenal.rs` + `ArsenalView.tsx` + `App.tsx`)**:
  - Converted GitHub Skill import to fully async non-blocking execution preferring single-file `registry.json` / raw fetch (`connect_timeout = 8s`, `timeout = 25s`, concurrency ≤ 4) with automatic mirror fallback, live progress bar + `CancellationToken` cancel button, and embedded offline registry snapshot fallback.
  - Persisted all 6 dimensions (`model_id`, `subagent_model_id`, `effort`, `context_tier`, `mode`, `jev_guard_mode`) across `Session (SQLite) > Project (project_meta.json) > Global` with zero-flicker restoration across switches and restarts.
- **Coordinator & Specialist Prompt Efficiency (`prompts/*.md` + `agent_modes.rs`)**:
  - Injected Unlocked Capabilities Backpack + Existing Workspace Artifact Index before file reads, enforced Worker minimum verification loop (anti-premature stop) and structured JSON handback, and standardized `scratch/` vs. `artifacts/` paths.

## [v0.6.0] - 2026-12-11

### Added & Upgraded
- **Windows-First Host & Dynamic WSL-as-Host Pool (`handler-runner` + `HostsView`)**: Decoupled Windows out of the box with a 3-way local shell selector (`PowerShell` / `Cmd` / `GitBash`) and UTF-8 `CREATE_NO_WINDOW` hidden execution (`hidden_command`). Made WSL-as-Host optional & toggleable, parsing `wsl.exe -l -v` UTF-16LE output cleanly (filtering `docker-desktop*`), supporting `+ 添加 WSL 发行版` (capsule selector) and safe `Connect on launch`.
- **Docker Workbench & CVE Intel MCP (`handler-mcp` + `DockerWorkbenchView`)**: Added zero-dependency native Rust `docker` MCP (`container_run`, `container_session_start/exec/stop`) with network/workdir guardrails, image/container/archive lifecycle management in Arsenal → 容器环境, and native Rust `cve` MCP (`cve_lookup`, `cve_search`, `cve_enrich`, `cve_prioritize`, `osv_batch`, `cve_trending`, `cvss_parse`, `cve_to_attack`, `cve_save_to_kb`) with 16KB Capture Guard.
- **Built-in CyberChef MCP & Real WSL2 Kali Linux MCP (`handler-mcp` + `agent.rs`)**: Added zero-dependency native Rust `cyberchef` MCP (`cyberchef_magic`, `cyberchef_bake`, `cyberchef_jwt_inspect`, `cyberchef_hash_analyze`, prioritized for all decoding/encoding/JWT/hash tasks) and native `kali_mcp` MCP (`kali_list_tools`, `kali_http_request`, `kali_web_fingerprint`, `kali_nmap_scan`, `kali_web_dir_scan`, `kali_sqlmap_check`, `kali_exec`) wired directly into the LLM tool loop alongside `mcp_call_server` for external stdio/Streamable-HTTP/SSE MCP servers, with per-turn & per-step capability badges (`MCP`, `Skill`, `容器`, `子智能体`, `工具`) rendered directly in chat.
- **Rust Native Knowledge Base MCP (`handler-mcp` + `KnowledgeBaseView`)**: Zero-Python native MCP tools (`kb_search`, `kb_read`, `kb_create`, `kb_update`, `kb_delete`, `kb_rebuild_index`, `kb_lookup`, `kb_list_tree`), SQLite FTS5 + domain synonym expansion + 13-direction auto-bootstrap (`~/.handler/kb/`), infinite-depth lazy folder tree viewer, and hot-mounting of external Obsidian/local KBs.
- **3-Layer KV-Cache Prompt Assembler & Dedicated File Tools (`handler-brain` + `agent.rs`)**: Locked Layer-1 static prefix byte-stable for KV cache hits, injected `AGENTS.md` / `.agent/goal.md` + `Digest(agent)` in Layer 2, isolated async notifications in Layer 3 `<system-reminder>`, added native `Read` (UTF-8 lossy / binary-safe), `Write`, `Edit`, `Glob`, `Grep`, `deliver_files`, `AskUserQuestion`, `Skill`, and `PreToolUse` inline permission approval cards.
- **A-MEM Multi-Agent Shared Memory (`handler-brain` + `memory` MCP + `ProjectOverview`)**: Implemented `everywhere` / `project` / `agent` atomic Markdown notes with file lock, atomic rename, JSONL journal, `Unknown` status on missing/corrupt files, anti-hallucination `Confirmed` + `evidence_path` write gate, and `[[slug]]` bidirectional spreading.
- **True 4-Mode Architecture, Preset Specialist Subagents & Real CLI Dispatch (`handler-core`/`store`/`gateway`/`agent_modes.rs`)**: Enforced distinct toolsets across `Quick`, `Solo`, `MasterWorker`, and `Cluster`; added 6 preset specialist subagents (`recon_scout`, `web_auditor`, `crypto_decoder`, `pwn_reverse`, `exploit_builder`, `forensics_observer`) with custom geometric icons + real Windows/CCR CLI discovery & 180s execution for `claude`, `codex`, `gemini`, `opencode`, `cyberstrike`; added `POST /v1/messages` Anthropic<->OpenAI bridge with `PrivacyMasker` and `handler-cli` `status` / `orchestration` commands.
- **ClawsGO Project Workbench, True 1-to-Many Motivation Tree & Overview Drawers (`apps/handler-desktop`)**:
  - Redesigned `ProjectOverview` with 3-column layout (middle sliding file editor, right Persona/Files/Memory/Capabilities) + `ProjectSettingsModal` and 3-mode `AddMcpServerModal` (`stdio` / `streamable_http` / `sse` + headers).
  - Rebuilt Motivation Graph into a guaranteed-connected 3-level 1-to-many tree (`GOAL ROOT` → `PHASE` hubs → milestone branches) with zero orphan islands and direction-aware handles.
  - Rebuilt `SubagentDrawer` / `SubagentDetailView` (`活跃`/`已结束` + detailed Markdown task report) and added Antigravity-style `BackgroundTasksDrawer` in `Overview`.
  - Fixed PTY `1;2c` DA echo leak, `Agent 输出流` hydration, standalone workspace instant binding & file viewing, per-project file isolation, standalone task pin/rename/delete, real-time per-iteration `handler://context-updated` token ring updates, spring-animated `CapsuleSwitch`, 120fps rAF column splitters, Windows System Tray (`tray-icon`), and Win32 working-set RAM trimming.
- **38 Built-in Apache-2.0 Skills & Anti-White-Flash Startup (`skills/builtin/` + `apps/handler-desktop`)**: Embedded 38 Apache-2.0 skills (~64 KB, excluding AGPL `cyberstrike`) into `build.rs` for zero-setup fresh-PC extraction, dual-env `requires_bins` missing-tool badges, `@[skill:SLUG|LABEL]` chips, and anti-white-flash startup (`visible: false` + `window_bounds.json` + `signal_frontend_ready`).

## [v0.5.4] - 2026-12-10

### Fixed
- **Standalone Release `custom-protocol` Asset Embedding**: Added `custom-protocol = ["tauri/custom-protocol"]` to `apps/handler-desktop/src-tauri/Cargo.toml` and enabled `--features custom-protocol` in both `scripts/install_local.ps1` and `.github/workflows/release.yml`, ensuring the built NSIS installer, portable executable, and local desktop shortcut bundle `dist/` directly instead of trying to connect to `http://localhost:1420`.
- **Fresh-Machine Auto-Bootstrap (`handler.toml` + `prompts/*.md`)**: Embedded default `handler.toml` and all 7 prompt markdown files directly into the desktop binary so first-time launches on a clean PC automatically initialize `~/.handler/handler.toml` and `~/.handler/prompts/` without crashing, and added `~/.handler/startup_error.log` diagnostics if startup fails.
- **NTFS Case-Insensitive Binary Collision Fix (`install_local.ps1`)**: Stopped overwriting CLI `handler.exe` with Desktop `Handler.exe` on Windows NTFS by deploying CLI as `handler-cli.exe` alongside Desktop `Handler.exe`, and added `-ResetConfig` flag to optionally refresh `handler.toml`.

## [v0.5.3] - 2026-12-10

### Fixed & Improved
- **Atomic Tmux `pane_pid` (`handler-swarm`)**: Replaced the two-step `tmux new-session` + `list-panes` probe with `tmux new-session -d -P -F '#{pane_pid}'`, preventing short-lived commands from exiting before PID discovery (`pane_pid = None` race on Linux).
- **Hardened Reliability & Guardrails**: Removed production `Mutex::lock().unwrap()` poison-panic chains across workspace crates and `src-tauri`, eliminated hardcoded developer home paths, split monolithic `state.rs` into focused `state/{mod,dto,arsenal,settings}.rs` modules, and hardened `guard.rs` against variable-spliced `rm -rf`, `base64 -d | sh`, `find -delete`, and Python/Node/Ruby/PowerShell destructive root wipes.
- **Host PTY Terminal Initialization (`host_pty.rs` + `HostsView.tsx`)**: Filtered unsolicited xterm.js/ConPTY VT100 DA, OSC color, and initial CPR/DSR query responses before forwarding to the PTY and cleared ConPTY PowerShell startup banners, fixing stray `[?1;2cS` characters on connect.
- **Long-Running Tool Execution & Context Popover**: Raised default command timeout from `30s` to `120s`, exposed per-call `timeout_secs` (`10–600s`) on `run_shell`, and converted the Composer context usage popover from hover-only to click-to-pin (`PortalPopover`).
- **CTF Writeup Milestone Research Tree (`agent.rs` + `ResearchGraphView.tsx`)**: Added `record_wp_step` and automatic milestone stage progression (`recon` / `analysis` / `exploit` / `pivot` / `confirmed`) so multi-step investigations produce structured Writeup trees instead of collapsing 50+ steps into one card.
- **Standalone Sessions, Concurrent Runs & Target Isolation**: Tagged `+ 新任务` auto-workspaces with `is_standalone = true` and surfaced them under `独立会话` without polluting `项目工作区`; isolated live streams (`liveStreamsByRunId`), `client_run_id`, and `CancellationToken` cancellation per session; and isolated target/goal drafts per conversation.
- **Workspace Cache Slimming (`scripts/clean_workspace.ps1`)**: Added a dedicated PowerShell cleanup script to reclaim tens of gigabytes of Rust `target/` and frontend `dist/` artifacts.

## [v0.5.2] - 2026-12-07

### Fixed & Improved
- **Sidebar & TitleBar Popover/Version Polish**: Moved the workspace/team switcher popover into `PortalPopover` (`document.body` portal) so it is never clipped by sidebar `overflow-hidden`, removed redundant outer click closing interference, tightened header spacing so `LAN Team` + `Cluster` displays cleanly, and updated the top bar version badge to `v0.5.2`.
- **Windows Host Telemetry (`hosts.rs`)**: Replaced broken inline PowerShell variable interpolation (`"MEM:$mu:$mt"`) with UTF-16LE `-EncodedCommand` script forcing UTF-8 output + `encoding_rs` GBK fallback decoding, restoring real CPU load, RAM, C-drive disk usage, OS caption, and uptime reporting.
- **Real Interactive PTY Terminal (`host_pty.rs` + `HostsView.tsx`)**: Replaced the static command request/log box with live `portable-pty` ConPTY (Windows PowerShell), WSL2 Kali Bash, and SSH PTY sessions backed by `@xterm/xterm` + `@xterm/addon-fit` (UTF-8 `Uint8Array` decoding, ANSI colors, Tab completion, arrow history, `Ctrl+C`, Clear, Restart, resize syncing, and live session preservation across host switches).

## [v0.5.1] - 2026-12-07

### Added & Changed
- **Three-Tier Memory Engine & Context Accounting**: Added `session_messages` (L1), `core_state_blocks` (L2), `agent_messages` (L3), and `execution_trace` on `graph_nodes`. Fixed active vs cumulative token accounting (`RunContextUsage`), automatic compaction at 85% saturation, and real-time `handler://context-updated` UI telemetry.
- **Persistent Shell Pool (`<20ms`) & Hosts Management (`主机`)**: Added `PersistentWslShell` / `PersistentSshShell` (`crates/handler-runner/src/persistent_shell.rs`), `hosts.rs` (DPAPI encrypted private keys, managed `# handler-ssh-begin/end` `~/.ssh/config` sync, system telemetry, persistent shell execution), and `HostsView.tsx` between `新任务` and `武器库`.
- **CyberStrike Autonomous Engine & 4-Mode Differentiation**: Upgraded `prompts/master_system.md`, `agent.rs`, and `agent_modes.rs` with Anti-Premature-Stop Guard, 3-stall Anti-Stall Pivot, 3-trigger JEV anti-hallucination arbitration, and cleanly separated `Fast` / `Solo` / `MasterWorker` / `Swarm` execution modes.
- **Non-Destructive Dual-Mode Agent Wiring**: Added `agent_wiring.rs` supporting safe `env_isolated` mode (default, coexists cleanly with existing local gateways) and `global_takeover` mode with `agent_stash.json` lossless restore, drift detection, and copyable install commands in `ArsenalView.tsx`.
- **Concise Milestone Tree Graph & UI Stability**: Hidden noisy raw `action` probes behind a per-milestone Execution Trace Drawer, fixed React 19 StrictMode `listen()` duplication, added 30ms stream coalescing + `event_id`/`seq` deduplication, fixed flexbox overflow wrapping, and eliminated Windows `CREATE_NO_WINDOW` console flashes across background subprocess spawns.

## [v0.5.0] - 2026-12-06

### Added
- **Minimalist Welcome Screen (`WelcomeView`)**: Left-aligned time-aware greeting, asymmetric 3 dark Bento starter cards, and bottom-anchored Composer.
- **Layered Conversational Execution Stream (`TaskWorkbenchView`)**: Top run-summary bar, collapsible `<think>` deep-thinking block (`split_think_and_content`), natural language phase narrations, collapsible grouped step capsules (`TaskStreamEvent`), and grounded Markdown writeup export (`reports/writeup.md`).
- **Context Visualization & Graph-Anchored Lossless Compaction**: Composer SVG circular progress ring + dark hover/click breakdown card, synchronized with `RightDrawer`「总览 → 用量」and SQLite `compaction_anchors` (`compact_run_context`) preserving `CapabilityCheckpoint`, non-stale `Confirmed` findings, and recent turns without deleting disk artifacts.
- **Right Drawer「总览」Accordion**: 5-section collapsible overview (`用量`, `战果与能力`, `步骤`, `交付物`, `子智能体`) with one-click graph node focus.
- **Practical Routing, Secrets & Privacy Panel (`SettingsView`)**: Full Routing Group CRUD (`upsert_routing_group`, `delete_routing_group`, 5 real strategies), DPAPI/Keyring secret asset inventory (never echoing plaintext), and granular privacy defense matrix (including private IPv6 masking and hot-reloadable rules).
- **About & Air-Gap Safe Auto-Updater (`AboutView`)**: GitHub Releases check, streaming download progress pill in `TitleBar`, custom mirror prefix, silent offline skip when `egress_locked` is active, config/log/gateway diagnostics, and Apache-2.0 license viewer.
- **Master System Prompt v0.5 (`prompts/master_system.md`)**: Upgraded with immediate intelligence logging, chain awareness, strict ReAct loop, context-rich delegation rules, `>30s` background script strategy, and grounded reporting.
- **Open-Source Release & Dev/Prod Decoupling**: Apache-2.0 `LICENSE`, `SECURITY.md`, bilingual `README.md`, GitHub Actions Release workflow (`.github/workflows/release.yml`), `HANDLER_HOME` environment isolation, and `scripts/install_local.ps1` standalone Windows deployment with Desktop shortcut.

## [v0.4.0] - 2026-12-06
- Official H brain-shield brand identity, Sapper-v2 unified multi-agent gateway (`:6520`), `ArsenalView` redesign, `SkillOpt-Sleep` constrained distillation, `512K`/`1M` context budgets, and capsule UI polish.

## [v0.3.0] - 2026-12-06
- `:6520` local gateway, 4 execution modes (`Fast`/`Solo`/`MasterWorker`/`Swarm`), Gatyusha revision-aware graph (`STALE` propagation), and LAN Team Room real-time collaboration.

## [v0.2.0] - 2026-12-05
- Cross-workspace second brain (`brain.db` FTS5), reversible privacy masking, OS DPAPI/Keyring secret store, and Three-Mode JEV arbiter chain.

## [v0.1.0] - 2026-12-05
- Initial headless 7-crate Rust core, WSL2 Kali / Linux bash execution bridge, Level-0 HardGate deterministic validator, and SQLite research-flow graph.
