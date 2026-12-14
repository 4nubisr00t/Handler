<div align="center">
  <img src="apps/handler-desktop/src/assets/handler-logo.png" alt="Handler Logo" width="84" />
  <h1>Handler v0.6.5</h1>
  <p>
    <strong>Autonomous Offensive Security Orchestration Engine · Multi-Hop TDG Causal Graph Workbench · Security Second Brain</strong><br/>
    <strong>高性能轻量化自主攻防编排引擎 · 多跳因果攻击图工作台 · 安全第二大脑</strong>
  </p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-12%20Crates-orange.svg" alt="Rust Workspace" />
    <img src="https://img.shields.io/badge/Desktop-Tauri%20v2%20%2B%20React%2019-38bdf8.svg" alt="Tauri v2" />
    <img src="https://img.shields.io/badge/Gateway-127.0.0.1%3A6520-10b981.svg" alt="Gateway 6520" />
    <a href="docs/BENCHMARK_v0.6.5.md"><img src="https://img.shields.io/badge/Bench-T01--T11%20%2B%205%20MicroBench%20PASS-22c55e.svg" alt="Benchmark v0.6.5" /></a>
  </p>
</div>

---

## Overview | 项目简介

**Handler** is a lightweight, evidence-first offensive security orchestration engine built in Rust and Tauri v2 for authorized penetration testing, CTF competitions, personal lab ranges, and compliant SRC research.

**Handler** 面向合法授权的渗透测试、CTF 竞赛、个人靶场与合规 SRC 研究，以 **「零薛定谔证据主义」**（进攻与裁决分离 + 三门控差分验证 + 证据 SHA-256 绑定）与 **版本化科研图谱（`handler.db`）** 为核心，解决传统 Agent 幻觉误报、越权放行、长程上下文漂移与多工具/多智能体割裂问题。

### v0.6.5 Key Highlights | 核心升级

* **Full Reliability & Trust Defect Zeroing (`H-01` – `H-08`)**:
  * **Permission Ceiling & Env Allowlist (`H-07`)**: Enforces `PermissionCeiling` (`read_only < request_review < jev_auto < turbo`) across all tools, MCP servers, and external CLIs; fails closed (`Denied(ApprovalUiUnavailable)`) when no approval UI is attached; strips host secrets via `cmd.env_clear()` + allowlist and removes non-`Turbo` permission-bypass flags.
  * **Confirmed Process-Tree Teardown (`H-06`)**: Four-state lifecycle (`Running → Stopping → Stopped | Unknown`) backed by Windows `JobObject` / Unix `setsid` with idempotent cancel and real `wait()` exit receipts.
  * **Truthful Terminal Outcomes & Hash-Bound JEV (`H-04`, `H-05`)**: Unified `LaneOutcome` (`Succeeded / Failed / TimedOut / Cancelled / Unknown`, missing `exit_code` shown as `未知`, timeout preserves `partial_output` without counting as succeeded); four-state `VerificationState` (`Reported / ArtifactReadable / JevVerified / NeedsReverify`) bound to live file SHA-256 + `jev_verdict_id` with verdict history archiving on hash drift.
  * **Conflict-Aware MCP Restore, 4D CLI Matrix & Responses Fidelity (`H-08`, `H-02`, `H-03`)**: `0600` SHA-256 verified backups reporting `restored / conflicts / failed` on user mid-flight edits; 4-dimension external CLI matrix (`installed+version / routed / authenticated / verified`, invalidating on version upgrade); Responses `/v1/responses` explicit non-text input checking (`400 UnsupportedInput` / `X-Handler-Degraded`), `buffered: true` SSE keepalive/TTFT separation, and tri-state `TelemetryMetric`.
* **Unified Dual-End Orchestrator & Codex-Grade 6 Primitives (`H-01`)**:
  * Single `UnifiedSwarmOrchestrator` (`crates/handler-swarm/src/orchestrator.rs`) driving both Desktop (`TauriEventSink`) and CLI (`CliEventSink`) with 100% parity.
  * Full session lifecycle primitives: `spawn_agent`, `send_message` (inbox cue without burning an inference turn), `followup_task` (warm session reuse), `wait_agent`, `interrupt_agent` (soft interrupt preserving clues), `list_agents`, `close_agent`, plus explicit `fork_turns = all | none` (hard-locked to `none` for Observer, reviewers, and JEV adjudication to eliminate confirmation bias).
* **Unified `HostExecContext` & 15-Tool Native Rust `kali-mcp`**:
  * Expands in-process native Rust `kali-mcp` to 15 structured tools (`kali_host_exec`, `kali_web_fingerprint`, `kali_dir_fuzz`, `kali_sqli_three_gate`, `kali_jwt_cookie_audit`, `kali_http_raw_replay`, `kali_port_service_scan`, `kali_hash_identify_crack`, `kali_binary_triage`, `kali_disasm_symbols`, `kali_gdb_batch_probe`, `kali_python_poc_run`, `kali_artifact_extract`, `kali_net_diag`, `kali_env_capabilities`) over pure-LF `bash -s` stdin pipes.
  * Dual-path Cluster external CLI host consistency: WSL-native preferred with Windows `HostCommandWrapper` + `/mcp?profile=` fallback.
* **Cluster-Only External CLI Gate & MCP-Zero Role Profiles**:
  * Restricts external CLI subagents exclusively to **Cluster (`Swarm`)** mode (`EXTERNAL_AGENT_CLUSTER_ONLY` enforced across schemas, backend dispatch, and Composer UI) to eliminate Solo/MasterWorker HarnessTax.
  * Adds `/mcp?profile=<role>` role views (`web`, `re`, `ai_sec`, `osint`, `cluster_ext`, 10–15 curated tools) and `mcp_discover_tools(query, server_hint)` respecting `PermissionCeiling`.
* **Route Group Manager Refactor (`legion` / `judge` / `local`)**:
  * Consolidates legacy presets via idempotent v0.6.5 migration into 3 built-in core groups — **`legion`** (`delegent_tiered` explicit `Commander` + `Soldier` slots with one-click swap), **`judge`** (independent JEV adjudication), and **`local`** (air-gap/privacy fallback) — while preserving all user custom groups.
* **Offline Regression & Benchmark Suite (`crates/handler-bench`)**:
  * Zero-network `T01`–`T11` acceptance matrix (11/11 PASS) + 5 deterministic security micro-benchmarks verified in [docs/BENCHMARK_v0.6.5.md](docs/BENCHMARK_v0.6.5.md): **+20.0 pp** pass rate, **-77.8%** median latency, **-91.2%** HarnessTax tokens, **-94.3%** frontier model cost (`legion` split), and **0.0%** hallucination rate.

### v0.6.4 – v0.6.0 Highlights | 既往核心能力

* **Magpie-Style MCP Bus, 6 Native Security Engines & 48 Skill Bundles (`v0.6.4`)**: Unified `/mcp` router (Streamable HTTP + SSE + stdio), built-in Rust engines (`kali-mcp`, `cyberchef-mcp`, `cve`, `kb`, `docker`, `aig-mcp-scan`, `osint-mcp-server`, `jadx-mcp`, `trivy-mcp`, `semgrep-mcp`, `cloud-audit-mcp`), 48 Apache-2.0 skill bundles + `skills.sh` / GitHub non-blocking import & intent audit, Kali Tools Store, and `DOCKER_DAEMON_OFFLINE` one-click native fallback guard.
* **Multi-Hop Causal TDG Attack Graph & Docked Right Workbench (`v0.6.1`)**: 4–8 layer causal TDG graph (`TargetRoot → Surface → Capability → Finding/Verdict`), globally monotonic `execution_steps`, dual-tier Capabilities Backpack + Confirmed Findings, and 6-tab resizable right workbench (`总览 / 文件 / 攻击图 / 终端 / 子智能体 / 后台任务`).
* **Windows-First Host Pool, Native Knowledge Base & Shared Memory (`v0.6.0`)**: Zero-flash `PowerShell`/`Cmd`/`GitBash` + multi-distro WSL2 + SSH PTY terminals (`@xterm/xterm`), zero-Python SQLite FTS5 Knowledge Base (`~/.handler/kb/`), A-MEM atomic Markdown shared memory, DPAPI/Keyring secret vault, reversible privacy masking, and LAN Team Rooms (`/ws/team`).

---

## Architecture | 系统架构

```mermaid
flowchart TD
    UI["Tauri v2 Desktop (apps/handler-desktop)<br/>Welcome · TaskWorkbench · RightDrawer · Arsenal · MCP Bus · Settings"]
    CLI["Headless CLI (crates/handler-cli)<br/>run · swarm · orchestration · skills · brain · team · graph"]

    GW["Local Gateway (handler-gateway @ 127.0.0.1:6520)<br/>legion/judge/local Delegent Router · /v1/responses · /v1/messages · /mcp?profile="]
    SWARM["Unified Orchestrator (handler-swarm)<br/>6 Codex Primitives · fork_turns(all|none) · PermissionCeiling · ProcessTree H-06"]
    MCP["Native Rust MCP Bus (handler-mcp)<br/>15-Tool kali-mcp · cyberchef · cve · kb · docker · aig · osint · semgrep · trivy"]
    STORE["Research Graph (handler-store · handler.db)<br/>Hash-Bound JEV · LaneOutcome · Verdict History · Gatyusha STALE"]
    JUDGE["Two-Stage Arbiter (handler-judge)<br/>Level-0 HardGate + Independent judge Group (fork_turns=none)"]
    BRAIN["Second Brain & Bench (handler-brain · handler-bench)<br/>FTS5 Recall · SkillOpt · T01–T11 + 5 Offline Micro-Benchmarks"]

    UI --> GW
    CLI --> GW
    GW --> SWARM
    GW --> MCP
    SWARM --> STORE
    STORE --> JUDGE
    STORE --> BRAIN
```

---

## Quick Start | 快速开始

### 1. Run Tests, Offline Benchmark & Build from Source

```powershell
# Run all Rust workspace tests (12 crates, including handler-bench T01-T11 & 5 micro-benchmarks)
cargo test --workspace

# Run T01-T11 regression matrix & v0.6.5 quantitative benchmark report
cargo test -p handler-bench -- --nocapture

# Run Tauri v2 desktop backend tests
cargo test --manifest-path apps/handler-desktop/src-tauri/Cargo.toml

# Build React + Vite frontend
cd apps/handler-desktop
npm install
npm run build
```

### 2. Standalone Windows Installation (Production vs. Development Isolation)

Handler cleanly isolates your **production second brain (`~/.handler`)** from **development testing (`.handler-dev/`)**:

| Mode | Binary / Entry | Config & Data Directory |
| :--- | :--- | :--- |
| **Standalone Production** | `%LOCALAPPDATA%\Handler\Handler.exe` (Desktop `Handler.lnk`) | `%USERPROFILE%\.handler\` |
| **Isolated Development** | `.\scripts\dev_run.ps1` (`cargo run` / `tauri dev`) | `<repo-parent>\.handler-dev\` (`HANDLER_HOME`) |

Deploy the standalone Windows Release build (`--features custom-protocol`) and create Desktop + Start Menu shortcuts:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_local.ps1
```

Launch isolated development mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\dev_run.ps1
```

### 3. CLI Usage & Core Route Groups (`legion` / `judge` / `local`)

```powershell
# Initialize an isolated workspace
cargo run -p handler-cli -- init my-ctf-target

# Run solo autonomous verification using the local or legion route group
cargo run -p handler-cli -- run `
  --workspace $env:USERPROFILE\.handler\workspaces\my-ctf-target `
  --target http://127.0.0.1:8000 `
  --goal "Verify SQLi differential and capture hash-bound evidence" `
  --group legion `
  --mode solo --effort high --context 256K

# Export Mermaid research graph
cargo run -p handler-cli -- graph <run_id> --workspace $env:USERPROFILE\.handler\workspaces\my-ctf-target --format mermaid
```

---

## Benchmarks & Changelog | 量化基准与更新日志

* **v0.6.5 Quantitative Report**: [docs/BENCHMARK_v0.6.5.md](docs/BENCHMARK_v0.6.5.md)
* **Full Release History**: [CHANGELOG.md](CHANGELOG.md)

## License & Compliance Boundary | 开源协议与合规边界

* **Main Repository License**: **Apache-2.0** (see [LICENSE](LICENSE)).
* **Optional External Skill Packs**: Third-party AGPL-3.0 skill packs (such as CyberStrike's 7,600+ skills) are **not** bundled into this Apache-2.0 repository. Users may optionally index and synchronize them at runtime into `~/.handler/skills/` via `handler skills sync-cyberstrike --source <path>`.
* **Authorized Security Use**: See [SECURITY.md](SECURITY.md) for strict scope and authorized-testing boundaries.
