---
name: re-triage-static-dynamic
title: "ELF/PE 通用动静结合分诊打法"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [triage, re, ida, ghidra, reva, x64dbg, gdb, pwndbg, main, 调用链, 静态分析, 动态调试]
summary: "先 30 秒画像，再用 re-mcp/ReVa 把入口收敛到主逻辑与关键调用链；静态卡在间接调用/运行时数据时按门限切 gdb 或 x64dbg-mcp 验证猜想；每个函数按双名双轨沉淀到画布并收敛大节点。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, objdump, readelf, checksec, r2]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 ./chall 跑 helper.py triage --json，从 main 只追 2 层调用图，遇到 call rax 才切 gdb 断点抓目标"
  - "对 x.exe 用 x64dbg-mcp LoadBinary → SetBreakpoint(entry) → TraceInto 抓间接调用目标，回填 IDA 注释并落画布"
---

# ELF/PE 通用动静结合分诊打法 (`re-triage-static-dynamic`)

> 打法只有一句：**先用最便宜的观测把范围压到 2~3 个函数，再决定要不要动调**。没有断点清单的动调等于瞎跑。

## 0. 30 秒画像（先跑脚本，再开 IDA）

```bash
python3 scripts/helper.py triage ./chall --json | tee artifacts/triage.json
python3 scripts/helper.py strings ./chall --grep 'flag|correct|wrong|usage|invalid' --json
readelf -dW ./chall | head -20          # ELF：NEEDED / BIND_NOW / FLAGS
checksec --file=./chall
```

要读的四个字段，其余先不看：

| 字段 | 含义 | 决策 |
| --- | --- | --- |
| `entry_file_offset` / `entry_bytes` | 入口字节 | 首字节是 `48 83 EC 28` / `55 48 89 E5` → 编译器出入口；是 `31 ED 49 89 D1` → glibc `_start` |
| `capabilities` | 导入能力分类 | 有 `exec`/`fmt` → 优先追输入输出函数；有 `crypto` → 转 `re-crypto-algo-recovery` |
| `mitigations` | NX/PIE/RELRO/Canary | ELF `ET_DYN` = PIE，静态地址一律按「相对基址」记账 |
| `strings` | 已过滤的可疑串 | `flag|correct|wrong` 类串的 xref 直接给出校验点 |

`strings` 命令不带 `--grep` 时会输出全部可打印串（含 UTF-16LE），已经滤掉高熵节里的伪串，别再自己 `strings -a | grep` 一遍。

## 1. 入口 → 主逻辑：按运行时选套路

`re-mcp`（IDA 9.3）起手三件：

```python
get_metadata()                 # imagebase / arch / 是否 PIE
get_entry_points()
decompile_function(entry_ea)   # 先看入口长什么样，再决定追哪条
```

| 运行时 / 编译器 | 入口到 main 的固定链 | 定位动作 |
| --- | --- | --- |
| ELF + glibc（动态/静态都适用） | `_start` → `__libc_start_main(main, ...)` | `b __libc_start_main` → `p/x $rdi`（x86-64）就是 main |
| ELF 无符号 | 入口 `lea rdi,[rip+main]; call __libc_start_main` | 反编译 `_start`，取 `lea rdi` 的目标地址 |
| PE + MSVC x64 | entry → `__security_init_cookie` → `__scrt_common_main_seh` → `invoke_main` → `main` | 从 entry 一路 `get_callees`，`invoke_main` 里第一个 `call` 之后就是 `main` |
| PE + MinGW | entry → `__tmainCRTStartup` → `main` | `get_callees` 两层即可 |
| Go | `_rt0_*` → `runtime.rt0_go` → `runtime.main` → `main.main` | `go version -m ./chall` 拿 buildinfo；符号在 `runtime.·` 前缀下 |
| Rust | `main` → `std::rt::lang_start` → `lang_start_internal` → `main::{{closure}}` | 找 `lang_start` 的 xref，闭包内的 `call` 是真正的用户 main |
| .NET / JVM | 托管入口不是 native | 直接换 `jadx`/ILSpy，别在 native 层耗 |

ReVa v7.3.2 的工具名是**短横线**风格（符号清单就叫 `get-symbols`），反编译/XREF/重命名各有对应短横线工具，拼写以 `tools/list` 为准，**不要照抄 IDA 的下划线名**。

## 2. 三张图：先建图，再读函数体

1. **字符串-引用图**：`search_strings("...")` → 拿到串 EA → `get_xrefs_to(串EA)` → 落到唯一函数，那就是消息/校验/错误分支的宿主。
2. **调用图（深度 2）**：从 main 出发 `get_callees`，只展开「参数含指针 + 返回值被用于分支」的函数；`get_callers` 反向用于确认某函数是否真被主流程调用（排除死代码）。
3. **间接调用点清单**：`disassemble_function` 里搜 `call rax`/`call [rax+0x..]`/`jmp rax`。IDA 里 XREF 为空的 call 就是动态分派点，把它们抄成动态断点清单：

```
# artifacts/indirect_calls.txt
0x401722  call rax        ; 0x4016F0 里从表 [0x4040A0+idx*8] 取，候选 3 个
0x401B90  call [rbp-0x18] ; 疑似回调注册
```

这一步做完，静态阶段的产出就是：**主逻辑函数 1 个 + 关键分支函数 ≤ 5 个 + 断点清单 N 条**。

读伪代码的固定顺序（按这个顺序能省掉八成时间，别从第一行开始逐行啃）：

1. 先看返回值被谁用：`if (f(...))` 的判断处就是语义边界（成败/开关/长度校验）
2. 找循环上界与索引变量：`for (i=0;i<N;i++)` + 数组访问 = 解析器 / 加密 / 查表
3. 找 `strcmp/memcmp/== 常量`：校验点与魔数比较，flag 题 90% 在这里
4. 找 `write/printf/send/WriteFile`：输出点，输出点的上游就是必读路径
5. 最后才读算术细节；前三步没定位到之前读算术是浪费

编译器指纹（决定你看到的「噪声」是什么）：

| 特征 | 编译器 / 选项 | 对分析的影响 |
| --- | --- | --- |
| `__security_cookie` / `__chkstk` | MSVC | 栈保护，函数尾的 cookie 比较不是业务逻辑 |
| `mov eax,[rip+x]` 密集 | GCC/Clang PIE | 全部相对寻址，rebase 前算的绝对地址会错 |
| `__stack_chk_fail` | GCC `-fstack-protector` | canary 校验固定在同一条 epilogue 上 |
| `.eh_frame` + `_Unwind_Resume` | GCC/Clang C++ | 异常表能反推类层次与虚表布局 |

## 3. 静态何时停手：门限写死，别凭感觉

满足任一即切动态，否则继续静态：

- 间接调用点有 ≥ 2 个候选目标，且找不到 vtable/跳转表的初始化代码
- 出现自解密 / 解密循环 / 运行时拼接的字符串（静态读出来是乱码）
- key 或判定数据来自 `time`/`GetTickCount`/`CPUID`/`rdtsc`/环境变量/网络回包
- 结构体字段含义无法从用法推断（同一个 `+0x18` 既是长度又是指针）
- 需要真实输入才能确认分支走向（协议、文件格式、序列化）

切之前把三件事写进画布：`函数地址`、`断点地址`、`这条断点要回答什么问题`。答不出第三个就别下断点。

## 4. 动态只做「回答那一个问题」

### Linux：gdb + pwndbg（kali-mcp 里跑）

```gdb
# gdb -q -nx -x triage.gdb ./chall
set pagination off
set confirm off
set disassembly-flavor intel
set breakpoint pending on
starti
break __libc_start_main
continue
printf "main = %p\n", $rdi          # x86-64：rdi 即 main；i386 改看栈上第一个参数
```

验证间接调用目标（配合上面抄下来的断点清单）：

```gdb
# gdb -q -nx -x call.gdb ./chall
set pagination off
set confirm off
break *0x401722
commands
 silent
 printf "call rax -> %p | rdi=%p rsi=%p rdx=%p\n", $rax, $rdi, $rsi, $rdx
 x/4gx $rdi
 continue
end
run
```

pwndbg 常用：`telescope $rdi 8`（当结构体看）、`vmmap`（找可写段）、`got`（看是否被改）、`heap`、`cyclic 200`（溢出面）、`search -s "flag"`（运行时内存里找明文）、`retaddr`。

### Windows：x64dbg-mcp（先加载，再断，再读）

```
LoadBinary(path="C:\\work\\chall.exe", args="", current_dir="C:\\work")
run() ; WaitForPause(timeout_ms=3000)
GetAllRegisters()
SetBreakpoint(address="0x140001722")     # 对应静态清单里的间接调用点
run() ; WaitForPause(timeout_ms=3000)
GetAllRegisters()                        # rax 就是真实目标，记下来回填 IDA 注释
ReadMemory(address="0x140005000", size=0x40)
GetCallStack()
```

需要「跑一段看效果」时用 `TraceInto(count=N)`；需要「改一条指令看分支反转」时用 `Assemble(address=..., instruction="jmp 0x...")`（只改内存，落盘另说）。`WaitForPause` 超时 = 进程已退出或断点没命中，先 `GetAllRegisters` 看 RIP 是否还在模块内。

## 5. 动静互哺：动态抓到的每个事实都要回填静态

| 动态事实 | 回填动作（re-mcp） | 画布落点 |
| --- | --- | --- |
| `call rax` 的真实目标 | `set_comment(调用点, "call rax -> 0x401EC0")` + 对新目标 `decompile_function` | 新节点的 `address` + 调用点的 `extracted_data` |
| 结构体字段类型 | `rename_local_variable` / `set_function_prototype` | 节点的 `cleaned_code`（带字段注释） |
| 运行时解密的字符串 | `set_comment(串地址, "运行时明文: flag{...}")` | 串宿主节点的 `extracted_data`，`edge_label="extracts"` |
| 魔数 / 枚举值 | `set_comment` 标注语义，IDB 里建枚举 | `extracted_data` 里写 `{label:"state", value:"3=VERIFIED"}` |
| 被证伪的猜想 | `set_comment(函数, "不是校验点：无输入读取")` | `edge_label="refutes"`，别删 |

回填之后重跑一次 `decompile_function`：`cleaned_code` 应比上一版少一半 `sub_` 与 `vN`，这就是静态收获的度量。

## 6. 画布：双名 + 双轨 + 可点开的证据

```python
canvas_upsert_node(
    node_id="fn_1400012A0",
    title="输入解析 parse_input",
    summary="读 argv[1] → 查表 → 失败走 exit(1)；成功把 48 字节写进 0x140005000。",
    kind="analysis",
    parent_ids=["bin_140000000"],
    edge_label="calls",
    original_name="sub_1400012A0",
    semantic_name="parse_input",
    address="0x1400012A0",
    raw_pseudocode="v3 = sub_1400013C0(a1); if ( v3 ) ...",
    cleaned_code="int parse_input(char *s) { tbl = (uint8_t*)0x140005000; msg = load(s); ... }",
    raw_asm="48 89 5C 24 08   mov [rsp+8], rbx",
    extracted_data=[{"label": "断点", "value": "0x140001722", "note": "call rax 真实目标 0x140001EC0"}],
    evidence_path="artifacts/x64dbg_call_rax.txt",
)
```

- 一个函数 = 一个 `analysis` 节点；`raw_pseudocode` 永远保留 IDA 原样（Agent 复查用），`cleaned_code` 放你整理后的版本（人 review 用）。
- 同层若干函数齐了以后 `canvas_group_nodes(group_id="grp_parse", title="输入解析链", member_ids=[...], collapsed_default=True)` 收敛，画布只留主链。
- `edge_label` 只用 `calls`/`leads_to`/`extracts`/`verifies`/`refutes`，别自创词。

## 7. 交付清单

- [ ] `artifacts/triage.json`：画像 + `next_actions` 快照
- [ ] 主逻辑函数 ≤ 3 跳可达，且节点上有 `semantic_name`
- [ ] 断点清单落地为文件，每条都写「要回答什么问题」
- [ ] 至少 1 条动态事实回填到静态（`set_comment` 前后对比可查）
- [ ] 画布上一条 `bin → 主逻辑 → 关键分支` 的 `leads_to` 链，卡点用 `finding` 节点
- [ ] 结论能用「一条命令 + 一段输出」复现，而不是「我记得是这样」
