# 动静结合分诊 · 核查清单

## 0. 三条命令定范围

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 画像 | `python3 scripts/helper.py triage ./chall --json` | `entry_bytes`、`capabilities`、`mitigations`、`strings` |
| 找关键串 | `python3 scripts/helper.py strings ./chall --grep 'flag|correct|usage' --json` | 命中串的文件偏移，回 IDA 用 VA 搜 |
| 导入能力 | `python3 scripts/helper.py syms ./chall --json` | 哪些 API 值得 `get_xrefs_to` |

## 1. 入口 → main 对照表（都是可复现命令）

| 平台/运行时 | 命令序列 | 结果判读 |
| --- | --- | --- |
| ELF 动态链接 | `gdb -q ./chall` → `set breakpoint pending on` → `b __libc_start_main` → `run` → `p/x $rdi` | rdi = main（x86-64）；i386 看 `[esp+4]` |
| ELF 静态链接 | 同上（`__libc_start_main` 在静态 glibc 里仍是符号） | 同样的 rdi 取法 |
| ELF 被 strip 且无 libc 符号 | `starti` → `x/12i $pc` | 找 `lea rdi,[rip+0x..]` 后紧跟 `call`，目标即 main |
| ELF Rust | `starti` → 找 `std::rt::lang_start` 的 xref | `lang_start` 的第一个参数是 `main` 闭包 |
| PE MSVC x64 | IDA：entry → `get_callees` 两层 → `invoke_main` | `invoke_main` 内第一个 `call` 命中 `main` |
| PE MinGW | entry → `__tmainCRTStartup` → `main` | 两层即可 |
| Go | `go version -m ./chall`；符号搜 `runtime.main` | `runtime.main` 内 `call main.main` |
| Android `.so` | `readelf -d` 看 `JNI_OnLoad`；jadx 侧找 `System.loadLibrary` | 从 `JNI_OnLoad` 的 `RegisterNatives` 表反推 |

## 2. re-mcp（IDA 9.3）高频调用

| 目的 | 调用 | 备注 |
| --- | --- | --- |
| 元信息 | `get_metadata()` | 先确认 imagebase / arch / 是否 PIE |
| 入口 | `get_entry_points()` | 多入口（TLS callback）会列多个 |
| 反编译 | `decompile_function(ea)` | 失败时退回 `disassemble_function(ea)` |
| 函数清单 | `list_functions()` | 大二进制按名字过滤，别整表拉 |
| 交叉引用 | `get_xrefs_to(ea)` | 对字符串数据地址同样有效 |
| 调用关系 | `get_callers(f)` / `get_callees(f)` | BFS 两层就够，别递归到底 |
| 字符串 | `get_strings()` / `search_strings("x")` | 大批量用 `get_strings` |
| 导入导出 | `get_imports()` / `get_exports()` | ELF 看 `(dynsym)` 分组 |
| 改名 | `rename_function` / `rename_local_variable` | 命名立即体现在下一次反编译 |
| 注释 | `set_comment(ea, "…")` | 动态结论回填的唯一入口 |
| 原型 | `set_function_prototype(...)` | 结构体指针化后伪代码可读性翻倍 |

ReVa v7.3.2 是**短横线**命名（符号清单 `get-symbols`），反编译 / XREF / 调用图 / 重命名都有对应短横线工具，逐个用 `tools/list` 对名，不要按 IDA 的名字硬凑。

## 3. x64dbg-mcp 语义与超时

| 工具 | 关键参数 | 语义 / 坑 |
| --- | --- | --- |
| `LoadBinary` | `path`、`args`、`current_dir` | `current_dir` 影响样本读相对路径的行为 |
| `run` / `WaitForPause` | `timeout_ms` | 超时 = 断点没命中或进程已退出；先 `GetAllRegisters` 看 RIP |
| `SetBreakpoint` | `address` | 软件断点会写 `0xCC`，样本若自校验代码会暴露 |
| `SetHardwareBreakpoint` | `address`、`type`(execute/write/read)、`size` | 只有 DR0-DR3 四个，别浪费 |
| `GetAllRegisters` | — | 抓间接调用目标（rax/rdx）与栈指针 |
| `ReadMemory` | `address`、`size` | 结构体一次读 0x40~0x100，比逐字段读省事 |
| `TraceInto` | `count` | 只在「跑一段看效果」时用，别指望它替代断点 |
| `Assemble` | `address`、`instruction` | 只改运行内存；落盘要另存 |
| `GetCallStack` | — | 判断当前停在业务还是 CRTL 里 |

## 4. 伪代码阅读 checklist

- [ ] 返回值被谁用？（`if (f())` 的语义 = 成败/开关/长度）
- [ ] 循环上界是常量还是参数？（常量 → 算法；参数 → 解析器/协议）
- [ ] 有没有 `switch` 跳表？（IDA 显示 `jpt_xxx`，表里每个项都是子命令）
- [ ] 有没有 `call rax` / `call [reg+off]`？（动态分派 → 进断点清单）
- [ ] 结构体访问是否有固定 stride？（`[rax+rcx*8]` → 指针数组，元素大小 8）
- [ ] 字符串是立即数还是运行时拼的？（后者静态读出来是乱码，别硬猜）
- [ ] 有没有 `__security_cookie` / canary 比较？（别把它当业务分支）

## 5. 画布字段规范

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀 + 地址，如 `fn_1400012A0`，别用随机串 |
| `title` | 是 | 人类可读名，带语义（`输入解析 parse_input`） |
| `kind` | 是 | 二进制/函数用 `analysis`，常量表/密文用 `data`，样本本身用 `entity`，绕过能力用 `capability` |
| `original_name` | 函数必填 | IDA 原名 `sub_1400012A0`，供 Agent 复查 |
| `semantic_name` | 函数必填 | 你起的名字，供人 review |
| `address` | 函数必填 | 绝对地址（PIE 标注相对基址） |
| `raw_pseudocode` / `cleaned_code` / `raw_asm` | 至少两项 | raw 保真、cleaned 可读、asm 用于对指令 |
| `extracted_data` | 有事实就填 | `[{label, value, note?}]`，动态结论写这里 |
| `edge_label` | 有父节点时必填 | 只用 `calls`/`leads_to`/`extracts`/`verifies`/`refutes` |
| `evidence_path` | 建议 | `artifacts/xxx.txt`，人点开就能核对 |

## 6. 误报与坑

- `WaitForPause` 超时不等于「没执行到」：先看 `GetAllRegisters` 的 RIP 是否已落到别的模块。
- 软件断点写 `0xCC` 会被「扫自身代码」的反调试抓到 → 改用 `SetHardwareBreakpoint(type="execute")`。
- PIE/ASLR 下静态算的绝对地址每次运行都不同：一律先记 RVA，运行时再加基址。
- `get_callees` 在间接调用处返回空：不是没调用，是 IDA 不知道目标 → 这正是断点清单要补的位置。
- 字符串 xref 全为空：可能是运行时解密，也可能是 `memcmp` 只用了前 N 字节 → 换动态内存搜索。
- Go/Rust 的 `sub_` 函数极多：按 `runtime.`/`std::` 前缀批量改名，别逐个读。
- 反编译里出现 `JUMPOUT`/`__builtin_unreachable`：多半是 switch 未识别的跳表，手工建表后再反编译。

## 7. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/triage.json` | 画像 + `next_actions` 快照 |
| `artifacts/indirect_calls.txt` | 断点清单：地址 / 指令 / 候选 / 要回答的问题 |
| `artifacts/dynamic_trace.log` | gdb 或 x64dbg 的寄存器/内存打印原文 |
| 画布 | `bin → 主逻辑 → 关键分支` 的 `leads_to` 链 + 折叠后的模块 group |
