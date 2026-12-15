---
id: antidebug-linux-ptrace-proc-timing
title: "Linux 反调试：ptrace、TracerPid、SIGTRAP 与 rdtsc 时序"
category: 03-Reverse
subcategory: anti-debug
summary: "识别 ptrace/status/timing/signal 反调试检查，用 LD_PRELOAD、GDB 与补丁绕过。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64]
platform: [linux]
primitives: [syscall-check, procfs, timing, signal]
provides: [linux-antidebug-identification, ptrace-bypass, tracerpid-bypass]
mitigations_bypass: [ptrace-traceme, tracerpid, sigtrap, rdtsc-timing, int3-breakpoint-check]
reliability: medium
verified_on: []
tags: ["ptrace", "PTRACE_TRACEME", "TracerPid", "/proc/self/status", "SIGTRAP", "rdtsc", "LD_PRELOAD", "GDB", "clock_gettime", "catch-syscall", "anti-debug", "int3"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/linux/detect-dbg.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/linux/detect-bp.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/linux/ld_preload.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/anti-analysis.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 检查 | 典型代码 / 运行时判据 | 被调试时的现象 | 直接绕过 |
|---|---|---|---|
| ptrace 自跟踪 | `ptrace(PTRACE_TRACEME, 0, 0, 0) == -1` 即退出 | 已被 gdb/strace 跟踪时返回 `-1`，`errno=EPERM` | LD_PRELOAD 替换 ptrace、GDB 在调用返回后置 `rax=0`、patch 调用/判断 |
| 子进程反向 ptrace | fork 子进程执行 `ptrace(PTRACE_ATTACH, getppid(), 0, 0)` 并循环 `waitpid` | 父进程已被“占用”，调试器无法再附加 | 杀掉 watchdog 子进程，patch `PTRACE_ATTACH`/`fork`，或绕过其判断 |
| TracerPid | 读 `/proc/self/status` 查 `TracerPid:` 是否为 0 | gdb/strace 下为非 0 | 伪造成 0 的状态文件、LD_PRELOAD 拦 `fopen`、挂载命名空间、patch |
| `/proc` 其他检查 | `/proc/self/maps` 查 frida/gdb；`/proc/self/task/*/comm` 查线程名；`readlink("/proc/self/exe")` | 发现分析器库/路径差异 | 根据实际读 API（fopen/open/read）在对应层拦截，或 patch |
| SIGTRAP 自陷 | `signal(SIGTRAP, handler); __asm__("int3");` 看 handler 是否执行 | gdb 未把 SIGTRAP 交给程序时，handler 不执行 | `handle SIGTRAP nostop noprint pass`；或把 `0xCC` 改 `NOP`（仅当 handler 只是置标志） |
| `int3`/断点扫描 | 读取函数首字节是否为 `0xCC`；对 `.text` 做 CRC/哈希校验 | 软件断点/单步修改代码后触发 | 用硬件断点 `hbreak`、patch 校验比较、内存快照比较 |
| rdtsc 时序 | 两次 `rdtsc`/`rdtscp` 差值超阈值即退出 | gdb 停止、单步使差值极大 | 在第二条 rdtsc 后改寄存器、用 hbreak 少停顿、掌控阈值/模拟执行 |
| 时钟 API 时序 | `clock_gettime(CLOCK_MONOTONIC)` / `gettimeofday` 前后比较 | 断点/慢速仿真拉大时间差 | LD_PRELOAD/Frida 固定时间增量；避免在计时窗口内断点 |
| `alarm`/SIGALRM | `alarm(n)` + 超时 SIGALRM 杀进程 | 调试导致超时 | `handle SIGALRM ignore`；patch `alarm`；加速/跳过检查 |
| Trap Flag 自检 | `pushfq; test 0x100; cmovz ...`（TF 位） | 单步时 TF 置位，走错分支 | 用硬件断点，不要 `stepi`；不要在该区域下软件断点 |
| 直接 syscall ptrace | x86_64 直接执行 `syscall`，`rax=101`，绕过 libc 导出 | LD_PRELOAD 钩子不生效 | patch 内联 syscall 或结果判断；gdb catch syscall/模拟执行 |

**前提**：先用 `strings`/静态交叉引用搜索 `ptrace`、`/proc/self/status`、`rdtsc`、`int3`、`alarm`、`SIGTRAP`，再确认哪些路径真正参与判定（检查可能藏在 SIGSEGV/SIGTRAP handler、子线程或子进程里）。二进制可能是静态链接、符号被 strip、直接 syscall；`LD_PRELOAD` 仅适用于动态链接且未被权限/安全策略忽略的场景。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **ptrace 独占**：一个任务同一时刻只能被一个 tracer 跟踪；程序自己 `PTRACE_TRACEME` 时如果已被调试器跟踪就失败。反过来程序也可 fork 子进程 trace 自己形成 watchdog。绕过前先识别是单次 TRACEME、循环检查还是双进程。
- **ptrace 钩子的边界**：LD_PRELOAD 只能截获通过 PLT/动态符号解析的 libc 调用；静态链接、`syscall` 直调、隐藏符号都会绕过。替换函数必须把 `PTRACE_TRACEME` 返回 0，并转发其他 request，否则会破坏程序真实功能或引入无限递归。
- **`/proc` 检查**：`TracerPid` 只是其中一个字段；程序可能用 `fopen/fgets`、`open/read`、`mmap` 读取，还可能检查 `Name`、`PPid`、线程名、`/proc/self/maps`。拦 `fopen` 不够时要用挂载绑定或修改读取后的判断；不要伪造缺字段的假文件，容易造成解析失败。
- **信号语义**：`int3` 触发 SIGTRAP；调试器默认会先收到并可能不转发给程序，导致“有调试器”的判定成立。绕过要保证程序 handler 按未调试路径执行（GDB `handle SIGTRAP nostop noprint pass`），或 patch 掉自陷指令/比较；注意自陷 handler 可能还承载真实解密逻辑，不能盲目 NOP。
- **时序测量**：rdtsc 直接读 TSC，不受 libc 时间钩子影响；调试器断点会显著拉大差值。LD_PRELOAD 可轻松伪造 `clock_gettime/gettimeofday`（返回递增常量即可），但 rdtsc 需要 patch 指令、在第二条读取后强制寄存器、或换用硬件断点/仿真。Windows 同理。
- **软件断点副作用**：gdb 软件断点写入 `0xCC`，会触发断点扫描、代码 CRC、Trap Flag 侧信道；`hbreak` 不写代码但会消耗 DR 寄存器，可能被检测。计时区避免停下来，先定位比较分支再下手。
- **进程/线程级检查**：watchdog 线程、SIGALRM、父进程 waitpid、线程名扫描需要整体处理；只修一个检查会反复从其他路径退出。建议先静态标出所有检查点，再统一 patch 或使用仿真器（Unicorn/QEMU）以无调试器痕迹运行。
- **假阳性**：容器 seccomp 可能让 `ptrace` 返回 `ENOSYS/EPERM`，`ptrace_scope` 限制也可能让 TRACEME 失败；先打印 `errno` 区分环境问题与真实反调试。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```c
/* 1) LD_PRELOAD：绕过 ptrace(TRACEME) 并伪造 /proc/self/status 的 TracerPid
 * 编译：gcc -shared -fPIC -O2 -o hook.so hook.c -ldl
 * 运行：LD_PRELOAD=./hook.so ./TARGET
 * 仅动态链接有效；特殊 request 会被转发，避免破坏正常 ptrace 行为 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#define PTRACE_TRACEME 0

long ptrace(int req, ...) {
    static long (*real_fn)(int, ...);
    if (!real_fn) real_fn = (long (*)(int, ...))dlsym(RTLD_NEXT, "ptrace");
    if (req == PTRACE_TRACEME) return 0;
    va_list ap; va_start(ap, req);
    long pid = va_arg(ap, long), addr = va_arg(ap, long), data = va_arg(ap, long);
    va_end(ap);
    return real_fn(req, pid, addr, data);
}

FILE *fopen(const char *path, const char *mode) {
    static FILE *(*real_fn)(const char *, const char *);
    if (!real_fn) real_fn = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
    if (path && strstr(path, "/proc/self/status")) {
        FILE *f = tmpfile();                 // 保留 TracerPid:0；必要时补充其他字段
        if (!f) return real_fn(path, mode);
        fputs("Name:\tTARGET\nTracerPid:\t0\n", f);
        rewind(f);
        return f;
    }
    return real_fn(path, mode);
}
```

```bash
# 2) GDB：让 ptrace 调用成功、处理信号、仅用硬件断点
gdb -q ./TARGET
# (gdb) b ptrace
# (gdb) run
# (gdb) finish
# (gdb) set $rax = 0
# (gdb) continue
# 自陷/定时器检查：
handle SIGTRAP nostop noprint pass
handle SIGALRM ignore
# 如程序扫描 0xCC 或用时序，尽量改用 hbreak 并在计时区外暂停：
hbreak *CHECK_ADDR
continue
```

```bash
# 3) /proc 伪文件 + 挂载命名空间（需要可用 user/mount namespace；失败则用 patch/仿真）
printf 'Name:\tTARGET\nTracerPid:\t0\n' > /tmp/status.fake
unshare -rm sh -c 'mount --bind /tmp/status.fake /proc/self/status && exec ./TARGET'
# 备选：GDB 在 fopen/open 返回后改读取结果，或直接 patch TracerPid 比较分支
```

```python
# 4) GDB Python：在读取 rdtsc 之后的指令处用硬件断点把 eax/edx 强制成相同值
# 运行：gdb -q -x this.py ./TARGET （先把两个 AFTER_RDTSC 地址换成样本值）
import gdb
class ZeroTsc(gdb.Breakpoint):
    def __init__(self, addr):
        super().__init__(f"*{addr}", type=gdb.BP_HARDWARE_BREAKPOINT)
    def stop(self):
        gdb.execute("set $eax = 0")
        gdb.execute("set $edx = 0")
        return False          # 不停止，让程序继续
ZeroTsc("0xAFTER_RDTSC_1")
ZeroTsc("0xAFTER_RDTSC_2")
gdb.execute("run")
```

```python
# 5) 对照探测：用 strace -f -e trace=ptrace 观察是否进入直接 syscall 路径
# strace 会改变被跟踪状态，仅用于识别检查点，不作为最终绕过手段
# strace -f -e trace=ptrace,openat,read,clock_gettime ./TARGET
# 若没有 ptrace 调用但仍有退出分支，检查内联 syscall / 信号 handler / 线程
```

**静态补丁替代**：用 `objdump -d`/Ghidra 找到 `test eax,eax; js/jz ...` 后，按“ptrace 成功返回 0”的语义把失败分支 NOP/改为跳成功路径；若程序做了直接 syscall，必须改 syscall 后的比较而不只是改 libc 导出。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| LD_PRELOAD 未生效 | 钩子没有输出，程序仍检测到调试 | 检查是否静态链接/setuid/直接 syscall；改用二进制 patch、GDB 返回覆盖或 Unicorn/QEMU 仿真 |
| ptrace 钩子破坏其他调用 | 程序正常功能异常/递归崩溃 | 只对 `PTRACE_TRACEME` 返回 0，其他 request 转发给 `dlsym(RTLD_NEXT,"ptrace")`；避免在钩子里使用被截获的符号 |
| 只 hook `fopen` 但程序用 open/read | TracerPid 仍被读到真实值 | 先 `strace -e trace=openat,read` 确认读取路径；拦 open/openat/read 或用 mount bind 整个伪文件 |
| GDB 断点/单步触发时序或 0xCC 检查 | 一到检查就退出，或断点命中前程序已返回 | 使用硬件断点，避开计时窗口；在 rdtsc 之后强制寄存器；不要用软件断点/频繁 `stepi` |
| 信号处理策略错 | SIGTRAP 被 gdb 吞掉或 SIGALRM 触发退出 | `handle SIGTRAP nostop noprint pass`、`handle SIGALRM ignore`；确认 handler 是否承载真实逻辑，再决定是否 patch 自陷指令 |
| 只修单点、漏掉线程/watchdog/双进程 | 绕过一处后另一分支仍退出 | 全量枚举检查点；处理 fork/子进程与线程；必要时在仿真器中跑完整路径并 hook 所有系统调用 |
