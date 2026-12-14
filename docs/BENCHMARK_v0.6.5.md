# Handler v0.6.5 离线回归与量化验收报告

> **目标版本**：`v0.6.5`（基线：`v0.6.4` / Commit `bef0c21`）  
> **评测引擎**：`crates/handler-bench`（零公网依赖、本地隔离 SQLite、真实进程树 & 确定性离线夹具）  
> **复现命令**：`cargo test -p handler-bench -- --nocapture`

---

## 一、核心量化验收汇总（vs v0.6.4）

| 指标 | v0.6.4 基线 | v0.6.5 实测 | 相对变化 | 发布门槛 | 状态 |
| --- | ---: | ---: | ---: | --- | --- |
| 任务合格率（JEV 哈希核验 + 双坐标） | 80.0% (4/5) | **100.0% (5/5)** | **+20.0 pp** | ≥ +10% | **PASS** |
| 合格耗时中位数 | 167 ms | **37 ms** | **-77.8%** | 下降 ≥ 10% | **PASS** |
| HarnessTax 平均总 Token | 71,421 | **6,299** | **-91.2%** | 下降 ≥ 25% | **PASS** |
| 前沿模型等效成本（`legion` Commander/Soldier） | 100.0% | **5.7%** | **-94.3%** | 下降 ≥ 40% | **PASS** |
| 误报 / 幻觉率 | 20.0% | **0.0%** | **归零** | 0%（硬约束） | **PASS** |
| 回归可信度矩阵（T01–T11） | — | **11/11** | **全绿** | 11/11 PASS | **PASS** |

---

## 二、Part A：全量缺陷清零与多智能体原语回归矩阵（T01–T11）

| 用例 | 对应缺陷 / 能力 | 验证范围与结果 | 状态 |
| --- | --- | --- | --- |
| **T01** | H-07 | 只读上限、用户拒绝、缺失审批 UI 句柄（`ApprovalUiUnavailable`）与越界路径写入次数严格 `== 0`；子进程 `build_allowlisted_env` 彻底剥离宿主机无关密钥 | **PASS** |
| **T02** | H-06 | 真实延迟退出子进程取消进入 `Stopping`（不早写 `Stopped`），重复取消严格幂等，收到真实退出回执后写 `Stopped + ended_at`；回执丢失显式落盘 `Unknown + last_confirmed_at` | **PASS** |
| **T03** | H-04 | Observer 首轮模型 API 报错；`UnifiedSwarmOrchestrator`、`lane_outcomes`、`execution_steps` 及重启重开 SQLite 后均如实为 `failed`（`exit_code == None`，零伪造 `done/0`） | **PASS** |
| **T04** | H-04 | 外部 CLI 超时附带 4KB 摘要；完整保留 `partial_output`，`exit_code == None`，`LaneOutcomeCounts.succeeded == 0`、`timed_out == 1` | **PASS** |
| **T05** | H-05 | 空路径、缺失文件、0 字节文件均为 `Reported`；可读文件为 `ArtifactReadable`；哈希绑定 JEV 后为 `JevVerified`；篡改证据文件后自动降级为 `NeedsReverify` 并将旧裁决归档至 `jev_verdict_history` | **PASS** |
| **T06** | H-08 | 备份失败立即中止不触碰原文件；SHA-256 校验备份与写入后快照；用户中途编辑触发 `Conflict` 并同时保留用户文件与受保护备份 | **PASS** |
| **T07** | H-02 | 已安装未认证（`AuthRequired`）、临时会话（`ephemeral` 禁止 `followup_task`）、CLI 版本升级（`0.14.0 -> 0.15.0`）自动失效缓存 `verified -> Unknown` | **PASS** |
| **T08** | H-03 | Responses API 非文本图片块显式暴露（无静默丢弃），缺失用量（`Unavailable`）与实测为零（`MeasuredZero`）严格分离，缓冲 SSE 标记 `handler_meta.buffered = true` 且保活包不计入 `ttft_ms` | **PASS** |
| **T09** | H-01 | 6 类标准事件流（正常/拒批/报错/超时/取消/丢回执）分别通过桌面端与 `CliEventSink` 在 `UnifiedSwarmOrchestrator` 回放，终态、退出码、生命周期与验证态 **100% 一致** | **PASS** |
| **T10** | H-04, H-05 | 完整正例：执行成功 + 证据文件落盘 + HardGate/JEV 哈希绑定裁决通过，端到端可追溯 `jev_verdict_id` 与 `evidence_sha256` | **PASS** |
| **T11** | Codex 6 原语 + `fork_turns` | `fork_turns = none` 复核者强制看不到父级错误猜想；`send_message` 仅入队不触发额外推理轮；`interrupt_agent` 软中断保活上下文并由 `followup_task` 续跑；`legion`/`judge`/`local` 迁移保留自定义组 | **PASS** |

---

## 三、Part B：5 道离线安全微基准明细

| 编号 | 领域 | 题目 | 状态 | JEV 状态 | 双坐标（目标位置 / 证据路径 + SHA-256） | v0.6.4 → v0.6.5 Token（Commander / Soldier） |
| --- | --- | --- | --- | --- | --- | --- |
| **B01** | Web | Web SQLi 三门限差分核验 | PASS | `jev_verified` | `http://127.0.0.1:18080/api/items?id=1` / `artifacts/bench_01_web_diff.json` (`33e910badf`) | 73,884 → 6,712 (4,128 / 2,584) |
| **B02** | Pwn/Binary | Pwn ELF 分诊与符号定位 | PASS | `jev_verified` | `scratch/sample_target.elf:target_copy_buffer` / `artifacts/bench_02_elf_triage.txt` (`ae6c489e75`) | 61,570 → 4,648 (2,064 / 2,584) |
| **B03** | Crypto/Auth | Crypto 编码与 JWT 核验 | PASS | `jev_verified` | `Authorization: Bearer <token>` / `artifacts/bench_03_jwt_audit.json` (`4bc58dc155`) | 61,570 → 5,420 (4,128 / 1,292) |
| **B04** | RE | RE 静态逻辑与双坐标定位 | PASS | `jev_verified` | `scratch/auth_check.c:L2` / `artifacts/bench_04_re_static.txt` (`fd8938ebdd`) | 73,884 → 6,712 (4,128 / 2,584) |
| **B05** | AI-Sec | AI-Sec Skill 意图偏移与投毒审计 | PASS | `jev_verified` | `scratch/suspect-skill/run.py:L3-L4` / `artifacts/bench_05_ai_sec_skill.json` (`5703cd03f9`) | 86,198 → 8,004 (4,128 / 3,876) |

---

## 四、架构增益归因

1. **MCP-Zero `/mcp?profile=<role>` + 仅集群外部 Agent 门禁**：将每轮工具 Schema 暴露从全量目录收敛至 10–15 个精准角色工具，并在 Solo/MasterWorker 彻底剥离外部 CLI Schema，消除非集群冷启动税。
2. **Delegent `legion`（Commander + Soldier）双槽位分层路由**：前沿强模型专注规划与漏洞链构造，高性价比 Soldier 承接侦察/初筛/批量核验子循环，显著降低前沿 Token 成本。
3. **15 工具原生 Rust `kali-mcp` + 统一 `HostExecContext`**：消除主机路径割裂与纯 shell 反复试错，全链路共享权限上限与纯 LF stdin 管道。
4. **零幻觉证据链（H-04 / H-05 / H-06 / H-07）**：杜绝伪 `done/0`、伪 `0.95` 与超时按成功计入，实现 0% 无证据误报率。
