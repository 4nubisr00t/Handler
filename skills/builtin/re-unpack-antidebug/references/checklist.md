# 加壳脱壳与反调试绕过 · 核查清单

本文件承载细碎指纹表与常量速查，`SKILL.md` 只保留决策链。凡是要落进 `artifacts/` 的记录，都带命令 + 原始输出 + sha256。

## 0. 开题五分钟

| 要拿到什么 | 命令 / 调用 | 记进哪里 |
| --- | --- | --- |
| 文件哈希、格式、基址、EP | `python3 scripts/helper.py scan ./chall --json` | 画布样本根节点 `extracted_data` |
| 编译加固 / 段权限基线 | `checksec --file=./chall`；`readelf -lSW`；PE 用 `objdump -p` | `artifacts/baseline.txt` |
| 入口伪代码与导入表 | `re-mcp`: `get_entry_points()` → `decompile_function(ea)` → `get_imports()` | 壳头节点 `raw_pseudocode` |
| 是否真被 upx 认 | `upx -l ./chall`（报 `not packed` 但文件里有 `UPX!` = 魔改签名） | 判型结论 |

## 1. 壳家族指纹表

| 家族 | 文件层特征 | 快速确认 | 处理 |
| --- | --- | --- | --- |
| UPX（标准） | `UPX!` 签名、`.upx0/.upx1`、EP 在最后一节 | `upx -l` 有输出 | `upx -d`，魔改才动 §2 |
| UPX（魔改） | 有 `UPX!` 但 `upx -l` 报 not packed；`$Info`/节名被改、EP 被挪 | 找 `UPX!` 文件偏移，改回 `55 50 58 21` 再 `upx -d --force` | 常需修 `p_filesz`/`p_memsz` |
| MPRESS | 节名 `.MPRESS1/.MPRESS2`、`MPRESS` 字节 | `strings -a` 可见 | 无现成 unpacker → 走 OEP + dump |
| ASPack / ASProtect | `.aspack`/`.adata`/`.aspr` | 熵 ~7.9、EP 在壳段 | 动态抓 OEP，重定位表常被保留 |
| PECompact | `PEC2`/`PECompact2` 字节 | 尾部签名 | 动态 dump |
| Themida / WinLicense | `.themida`/`.winlice`、VM 化、反调试极多 | 送 x64dbg 前先上 Frida | 先过 §2 再谈 OEP，多数只能 partial dump |
| VMProtect | `.vmp0/.vmp1`、`VMProtect` 字串、超大 `.vmp` | 节熵 > 7.9 | 只 dump，别指望还原 VM 手柄 |
| Enigma / Obsidium | `Enigma`、`.enigma1/.enigma2` | 段数与签名 | 动态抓 OEP |
| 自研 SMC | 无签名、`.text` 可写、EP 处大段 `db`、两次载入字节不同 | `helper.py scan` 的 `wx_sections` + `rdtsc_count` | SKILL §2/§3 |
| ELF UPX | `UPX!` 在 `e_shoff` 附近、段 `WE` | `upx -l ./chall` | `upx -d`；失败见 §8 |
| ELF 自定义壳 | `DT_INIT` 指向 EP 前、`.init_array` 抢跑 | `readelf -d` + `readelf -S` | gdb 断在 `_start` 后 dump |
| Go / Rust 无壳 | 熵高但节权限规矩、导入表正常 | `go version -m`、`.gopclntab` | 按普通 RE，勿当壳 |

## 2. Windows 反调试：检测点 → 绕过

| 技法 | 观测点 | 绕过 |
| --- | --- | --- |
| `IsDebuggerPresent` | x64：`gs:[0x60]`(PEB)`+0x02`；x86：`fs:[0x30]`(PEB)`+0x02` `BeingDebugged` | Frida replace 返回 0；或 x64dbg 里把 `PEB+0x02` 置 0 |
| `CheckRemoteDebuggerPresent` | 内部走 `NtQueryInformationProcess(ProcessDebugPort=7)` | 同时 patch 出参缓冲为 0 且返回 1 |
| `NtQueryInformationProcess(7/0x1E/0x1F)` | DebugPort / DebugObjectHandle / DebugFlags | 见 SKILL §6 的 `onLeave` 三分支 |
| `NtSetInformationThread(0x11)` | ThreadHideFromDebugger | 直接返回 `STATUS_SUCCESS`，别让它真把线程藏了 |
| `NtClose(无效句柄)` | 触发 `EXCEPTION_INVALID_HANDLE`，靠 SEH 分支判定被调试 | hook `NtClose`：句柄非法时返回 `STATUS_INVALID_HANDLE`，不发异常 |
| `NtQueryObject` | 句柄名里出现 `DbgObject`/`Debug` | 返回 `STATUS_INVALID_HANDLE` 或改缓冲区 |
| `PEB.NtGlobalFlag`（x64 `+0xBC`） | heap 标志含 `FLG_HEAP_ENABLE_TAIL_CHECK` 等 | 写 0；同时把 `ProcessHeap+0x70/0x74` 的 `Flags/ForceFlags` 归零 |
| `rdtsc` / `QueryPerformanceCounter` | 两条 rdtsc 差值 > 阈值即判调试 | 见下方补丁片段；QPC 假化步进 |
| `GetTickCount64` 差值 | 单步时时间飞涨 | hook 返回单调 +1 的假时间 |
| SEH：`SetUnhandledExceptionFilter` + `int3`/`0xC0000005` | 回调里 `GetThreadContext` 查 DR/调试寄存器 | 回调首字节改 `C3`；或 hook `GetThreadContext` 清 DR0-DR3 |
| VEH：`AddVectoredExceptionHandler` | 同上 | 让 `AddVectoredExceptionHandler` 返回假句柄 |
| 调试寄存器自检 | 进程读自己的 `DR0-DR3`（`GetThreadContext`） | 少用硬件断点，或 hook 时把 DR 清零再返回 |
| 父进程 / 窗口名检测 | `CreateToolhelp32Snapshot`、`FindWindowA("OLLYDBG"/"x64dbg")` | hook 返回 NULL / 假父 PID |
| 反附加：双进程互护 | `DebugActiveProcess` 失败即退 | 先 `-f` spawn，再在壳线程起来前挂上 |

裸 `rdtsc`（`0F 31`）补丁 —— 先定位、人工确认 jcc 偏移、再打：

```js
// 1) 列点：frida -f C:\work\packed.exe -l rdtsc_scan.js
const base = Module.getBaseAddress('packed.exe');
Memory.scanSync(base, 0x200000, '0f 31').forEach(m => {
  console.log(m.address, hexdump(m.address.readByteArray(24), { ansi: false }));
});
```

```js
// 2) 打点：确认 jcc 位置后（短跳 2 字节补 90 90；近跳 0F 8x 补 6 个 90）
const jcc = Module.getBaseAddress('packed.exe').add(0x0000F307);   // 换成上一步实测地址
Memory.protect(jcc, 8, 'rwx');
jcc.writeByteArray([0x90, 0x90]);
```

PEB / Heap 偏移（读写都要先 `VirtualProtect` 才能改只读页）：

| 字段 | x64（`gs` 基址） | x86（`fs` 基址） |
| --- | --- | --- |
| TEB | `gs:[0x30]` | `fs:[0x18]` |
| `PEB` | `gs:[0x60]` | `fs:[0x30]` |
| `PEB.BeingDebugged` | `gs:[0x60]+0x02` | `fs:[0x30]+0x02` |
| `PEB.NtGlobalFlag` | `gs:[0x60]+0xBC` | `fs:[0x30]+0x68` |
| `PEB.ProcessHeap` | `gs:[0x60]+0x30` | `fs:[0x30]+0x18` |
| `HEAP.Flags` / `HEAP.ForceFlags` | `ProcessHeap+0x70` / `+0x74` | `ProcessHeap+0x40` / `+0x44` |

> x64 的 `fs` 只用于 TLS（`fs:[0x28]` 安全 cookie），**没有** PEB；把 PEB 写成 `fs:[0x30]` 是经典的 x86/x64 串味错误。Unicorn 跑 x64 壳要 `UC_X86_REG_GS_BASE`，跑 x86 壳才用 `UC_X86_REG_FS_BASE`。

## 3. Linux 反调试：检测点 → 绕过

| 技法 | 观测点 | 绕过 |
| --- | --- | --- |
| `ptrace(PTRACE_TRACEME,0,0,0)` | libc 符号或 syscall 101（x86-64）/ 26（i386） | 动态：gdb `break ptrace` + `return (long)0`；静态：把 `0F 05` 补成 `31 C0`；或 shim/Frida |
| `/proc/self/status` 的 `TracerPid` | `fopen`/`open`/`openat` 打开该路径 | 换成 `/tmp/.fstatus`，或内存里把路径改成 `/proc/self/stat` |
| `/proc/self/task/*/status` | 同上，逐线程查 | 同上批量替换 |
| `getppid()` 是 gdb/python | 父进程名或 `SIGCHLD` | `set follow-fork-mode`；或 hook `getppid` 返回 1 |
| 自打信号 `raise(SIGTRAP/SIGILL/SIGSEGV)` + handler | 进程内 `signal`/`sigaction` | 拦截 `raise/tgkill/kill`，把信号号改 0（内核返回 EINVAL） |
| `int3` 扫描（找 `0xCC`） | 扫自身 `.text` 里的软件断点 | gdb 用 `hbreak`（硬件断点）不用 `break` |
| 时序：`rdtsc`/`clock_gettime` 差值 | 单步耗时 | hook `clock_gettime`/`gettimeofday`，或 `set scheduler-locking off` 后直接跳过判定 |
| `inotify` 盯 `/proc/self/maps` | 映射变化 | 破 `inotify_add_watch` 返回 -1 |
| 反调试段在 `.init_array` 抢跑 | EP 前已执行 | gdb 断 `_start` 之前用 `starti`，先 shim 再跑 |

`LD_PRELOAD` shim（动态链接一把梭，静态链接无效——那时用 gdb 内存改串 / Frida）：

```c
/* gcc -shared -fPIC -O2 -o antidbg.so antidbg.c -ldl
 * printf 'Name:\tchall\nState:\tR (running)\nTracerPid:\t0\n' > /tmp/.fstatus
 * LD_PRELOAD=./antidbg.so ./chall                                        */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

long ptrace(int req, ...) { (void)req; return 0; }

static const char *swap(const char *p) {
    return (p && strstr(p, "/proc/self/status")) ? "/tmp/.fstatus" : p;
}

FILE *fopen(const char *path, const char *mode) {
    static FILE *(*real)(const char *, const char *);
    if (!real) real = dlsym(RTLD_NEXT, "fopen");
    return real(swap(path), mode);
}

int open(const char *path, int flags, ...) {
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open");
    mode_t m = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap); }
    return real(swap(path), flags, m);
}

int raise(int sig) {
    if (sig == SIGTRAP || sig == SIGILL || sig == SIGSEGV) return 0;
    static int (*real)(int);
    if (!real) real = dlsym(RTLD_NEXT, "raise");
    return real(sig);
}
```

## 4. 关键常量速查

| 用途 | 值 |
| --- | --- |
| `ProcessInformationClass` | `0` BasicInformation / `7` DebugPort / `0x1E` DebugObjectHandle / `0x1F` DebugFlags |
| `PAGE_*` | `0x01` NOACCESS / `0x02` READONLY / `0x04` READWRITE / `0x20` EXECUTE_READ / `0x40` EXECUTE_READWRITE |
| `mprotect` prot | `1` READ / `2` WRITE / `4` EXEC → RWX = `7` |
| `PTRACE_*` | `0` TRACEME / `12` GETREGS / `13` SETREGS / `16` ATTACH / `17` DETACH / `24` SYSCALL / `0x4206` SEIZE |
| 信号号 | `SIGILL=4` `SIGTRAP=5` `SIGABRT=6` `SIGBUS=7` `SIGFPE=8` `SIGSEGV=11` |
| syscall 号 | x86-64 `ptrace=101`；i386 `ptrace=26`；`syscall` 指令 = `0F 05`（2 字节） |
| `rdtsc` / `rdtscp` | `0F 31` / `0F 01 F9` |
| 块传输 | `jmp [IAT]` = `FF 25`；`call [IAT]` = `FF 15` |
| gdb 常用 | `starti`、`hbreak *ADDR`、`break ptrace` + `return (long)0`、`catch syscall ptrace`（定位 syscall 地址）、`x/2i $rip-2`、`set {char[2]} ADDR = "\061\300"` |
| x64dbg 常用 | `DetectOEP`、`SetHardwareBreakpoint(type=write/execute)`（DR0-DR3 共 4 个）、`FindPattern("0F 31")`、`DumpModule` |

## 5. MCP 工具映射

| 动作 | re-mcp（IDA） | ReVa（Ghidra） | x64dbg-mcp | kali-mcp |
| --- | --- | --- | --- | --- |
| 符号清单 | `list_functions`、`get_function_by_name` | `get-symbols` | — | `nm -D` |
| 反编译 | `decompile_function(ea)` | `decompile-*`（注 1） | — | `r2 -A -qc 'pdf @ ADDR'` |
| 汇编 / 字节 | `disassemble_function`、`get_bytes` | 内存/字节读取类短横线工具 | `ReadMemory`、`Assemble` | `objdump -d` |
| XREF / 调用图 | `get_xrefs_to`、`get_callers`、`get_callees` | `xrefs-*`、`call-graph-*` | `GetCallStack` | — |
| 重命名 / 注释 | `rename_function`、`rename_local_variable`、`set_comment` | `rename-*`、注释类短横线工具 | — | — |
| 断点 | — | — | `SetBreakpoint`、`SetHardwareBreakpoint` | `hbreak` |
| 找 OEP / dump | — | — | `DetectOEP`、`DumpModule`、`DumpMemory` | gdb `dump memory` |
| 批量脚本 | — | Ghidra 脚本类工具 | `TraceInto` | pwntools/unicorn |

> 注 1：ReVa v7.3.2 的工具名是**短横线**风格（符号清单就叫 `get-symbols`），与 IDA 的下划线名不通用；调用前先 `tools/list` 取准确拼写，本文用 `反编译-*` 这类通配只是标明能力归属。

## 6. 误报排除（先读再下结论）

- **熵高 ≠ 壳**：`.rsrc`（图标/PNG）、字体、证书、`.didat` 都可能 7+；只有"末节高熵 + EP 在其中 + 导入表极瘦"才叫压缩壳。
- **`IsDebuggerPresent` / `QueryPerformanceCounter` / `SetUnhandledExceptionFilter`** 是 MSVC CRT 与 CFG/ASan 的常客；`helper.py scan` 无壳上下文时会标 `antidbg-apis-crt-noise`。
- **`rdtsc` 计数**：`0F 31` 在数据段随机出现；必须结合 EP 附近的交叉引用（`get_xrefs_to`）确认。
- **`int3`（`0xCC`）**：绝大多数是编译器的对齐填充（notepad 有近万字节），只有"运行时扫描自身代码"才算反调试。
- **`/proc/self/status`**：Go runtime、监控 agent、cgroup 探测都会读，静态出现字符串不构成反调试。
- **`gdb` / `LD_PRELOAD` 字串**：常见于文档串、错误提示，需看是否被引用。
- **Go / Rust / .NET 单文件**：符号与元数据膨胀导致节大、导入少，别当壳。
- **`.text` 可写**：CFG、反射式加载、JIT（V8/CoreCLR）都会临时改权限。

## 7. dump 之后的自检（8 项，逐条打勾）

1. EP 处字节已不是壳头（`ReadMemory`/`get_bytes` 对比）。
2. 线性反汇编无大段 `(bad)` / `db`：`objdump -D -b binary -m i386:x86-64 dump.bin`。
3. IAT 指针落在已加载模块范围内（`0x7FF...` / `0x180...`），不是全指向壳段。
4. TLS 目录 / TLS callback 仍在（`IMAGE_DIRECTORY_ENTRY_TLS`），否则初始化逻辑会丢。
5. 重定位表是否被剥：被剥则只能固定基址分析；跑起来要关 ASLR（`setarch -R`，x64dbg 关「ASLR」）。
6. overlay / 附加数据段：末尾第二段载荷常藏这里，`helper.py scan` 的 `size` 与 PE 头 `SizeOfImage` 差值偏大就要看。
7. `.text` 的 `rawsize < vsize` 时，dump 要按 `vsize` 取，别按文件大小截断。
8. 校验和 / 数字签名被破坏属正常，别拿它当失败信号。

## 8. 常见坑

- `DetectOEP` 是扫描型启发，对"分块解密 + `Sleep` 拖延"的慢壳无效 → 直接用内存写断点（§SKILL 5③）。
- 硬件断点只有 4 个（DR0-DR3）；数据断点别和"反调试自检读 DR"同时用，会互相打架。
- `Assemble` 改的是**运行内存**，落盘要另存（`DumpModule` / `patch`）。
- Unicorn 跑 32 位壳必须 `UC_MODE_32` + `ImageBase` 用 `<I` 读，栈地址也要换到 32 位空间。
- `upx -d` 失败四件套：签名被魔改、`p_filesz/p_memsz` 被改、EP 被挪、有 overlay。先 `helper.py patch` 还原 `UPX!`，再 `--force`。
- ELF PIE 的 dump 是相对基址的虚拟地址，回灌 IDA 要 rebase（`delta = dump_va - 0`）。
- `patchelf --set-interpreter` 之后段对齐变了，`p_offset` 必须重排，否则 loader 直接拒载。
- 静态链接 ELF 里 `LD_PRELOAD` 完全无效，别浪费时间；用 gdb 把 ptrace 的 `0F 05` 补成 `31 C0`，或 Frida `-f`。
- .NET / Java / 小程序层的"加密"先走 `jadx`/`dnSpy`/`ILSpy`，在 native 层找壳是绕远路。
- VMP/Themida 只看得到 VM 入口，别承诺"还原被虚拟化的算法"；能给的是 dump + 字符串 + 外部行为。
