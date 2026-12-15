---
id: emulation-unicorn-and-sidechannel
title: "Unicorn 函数级仿真与指令计数侧信道"
category: 03-Reverse
subcategory: dynamic
summary: "把校验函数剥成可 hook 的孤岛，快照重放并用指令计数逐字节爆破。"
glibc_versions: ["any"]
arch: [x86, amd64, arm64, arm, mips]
platform: [windows, linux, android, firmware]
primitives: [shellcode, firmware, byte-compare]
provides: [function-emulation, side-channel-oracle, snapshot-bruteforce]
mitigations_bypass: [anti-debug, environment-dependency]
reliability: medium
verified_on: []
tags: [Unicorn, unicorn, emulation, side-channel, instruction-count, qemu, qiling, snapshot, brute-force, arm64, syscall]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/unicorn-emulation.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools-emulation.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/tools/simulate-execution/unicorn.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 手上有什么 | 工具 | 典型命令 / 锚点 |
| --- | --- | --- |
| 完整 ELF、需要 libc/文件语义 | qemu-user | `qemu-aarch64 -L /usr/aarch64-linux-gnu -strace ./fw`；`-g 1234` 起 gdbstub |
| 需要真实文件/动态库语义 | Qiling | `Qiling([bin], rootfs="rootfs/arm64")`；装不上就降级 |
| 只有一个校验函数 / 裸固件 / 反调试 | Unicorn | 自行 map 代码、栈、输入；无 OS、无 syscall |
| 逐字节比较的校验器 | Unicorn `UC_HOOK_CODE` / Intel Pin | 数指令，取 argmax |

- 本机已装 **Unicorn 2.1.2**（`python -c "import unicorn; print(unicorn.__version__)"` 核对）；常见 `UcError.errno`：6 READ_UNMAPPED、7 WRITE_UNMAPPED、8 FETCH_UNMAPPED、10 INSN_INVALID、11 MAP、15 ARG（本机常量已核对）。
- 架构常量：x86_64=`Uc(UC_ARCH_X86, UC_MODE_64)`；**ARM64 是 `Uc(UC_ARCH_ARM64, UC_MODE_ARM)`，不是 `UC_MODE_64`**（2.1.2 资料实测）；Thumb 需要 `UC_MODE_THUMB` 且入口地址 `|1`。
- 调用约定：x86_64 入参 `rdi,rsi,rdx,rcx,r8,r9`，返回 `rax`；ARM64 入参 `x0..x7`，返回 `x0`；函数入口 `rsp % 16 == 8`（x86_64 SysV），需在栈上放哨兵返回地址。
- 系统调用拦截（Unicorn 2.1.2 本机实测）：ARM64 `svc #0` 与 x86_64 `int 0x80` 触发 `UC_HOOK_INTR`，进 hook 时 PC 已在下一指令（不要再 `pc += 4/2`）。x86_64 `syscall` 不触发 INTR，用 `UC_HOOK_INSN` + `UC_X86_INS_SYSCALL`；hook 时 PC 指向 syscall，返回后自动到下一指令。其他架构/模式先跑一段最小测试再定。
- 侧信道成立前提：校验器是 `for(i...) if(in[i]!=T[i]) return 0;` 的提前返回；编译器没有把整段比较向量化成 `memcmp`/SIMD；无随机化（canary/时间）；长度已知；charset 覆盖正确字节；末位用返回值或尾部哨兵判定。
- 判定阈值：同一输入重复 3 次指令数 **完全一致**；命中候选比次优高 **≥5%**；随位置单调不减；全候选同数 = 没信号或漏字符。资料/脚本以 Unicorn 的 `UC_HOOK_CODE` 计数为基线。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- Unicorn 只有 CPU，没有 OS/loader/文件系统；函数级仿真的铁律是**只 map 需要的代码、数据和假栈**，其余地址不映射，让越界/缺依赖立刻暴露。把栈映射在 0 附近会让空指针解引用“成功”，要避开 0。
- 函数入口状态必须自己摆好：`rsp` 对齐、返回地址哨兵、参数寄存器、`fs/gs`（若用到 TLS）都要设置；ARM64 的 `lr(x30)` 是返回地址，置为哨兵或未映射地址。典型的 x86_64 入口是 `call` 之后的 `rsp%16==8`。
- `context_save()` 只保存寄存器/flags/段基址等 CPU 状态，**不保存 RAM**。每次候选输入前都要 `mem_read`/`mem_write` 恢复输入缓冲、栈和被函数写过的全局区；只恢复 context 会产生跨输入污染，计数漂移。
- 指令计数用 `UC_HOOK_CODE`（每条指令回调，慢但精确）或 `UC_HOOK_BLOCK`（只看基本块，快 10~30×）。侧信道要对“比较→早退”的每条指令计数，用 `CODE`；只做覆盖统计用 `BLOCK`。hook 可用 `begin/end` 限定在目标函数内，避免初始化代码把噪声算进去。
- 快照/重放：在函数入口、寄存器与栈已初始化后保存 context + 记忆体；每个候选只改输入字节，恢复 context/内存后重新 `emu_start(ENTRY, SENTINEL, timeout=..., count=...)`。这比每次重建 `Uc` 快得多。
- 单向性来自正确前缀每多 1 字节就多执行一轮比较块；如果编译器把条件改成分支预测友好的无分支代码，或者一次 `memcmp` 比完整段，计数与输入无关。先验证“已知前缀正确时计数比错一个字节大”，再跑爆破。
- 若函数依赖外部 callee（`strlen`/`memcmp`）或 RIP-relative 的 `.rodata`，只抠 `.text` 不够：把原 ELF 的 `PT_LOAD` 段按原 VA 映射，或对 callee 写 hook。否则会得到 FETCH_UNMAPPED/READ_UNMAPPED，而不是有效计数。
- qemu-user 是“真 CPU + 用户态 syscall”的补充：`-strace` 先看它读哪个文件、是否依赖 argv；`-g` 连 gdb-multiarch 取寄存器快照。Qiling 的价值在 rootfs/libc 语义，缺 rootfs 时别硬装，降级 Unicorn 仍可做计数侧信道。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# emu_sidechannel.py：x86_64 函数级仿真 + 快照 + 指令计数逐字节爆破
from unicorn import *
from unicorn.x86_const import *
import statistics

BIN, BASE, ENTRY = "checker.bin", 0x400000, 0x400000   # 纯代码 blob；ELF 先按 PT_LOAD 映射
INPUT, INPUT_SIZE = 0x300000, 0x1000
STACK, STACK_SIZE = 0x7FFF0000, 0x20000
SENTINEL = 0x500000
BUF_LEN = 24
CHARSET = bytes(range(0x20, 0x7F))
WRONG = 0x7F
REPS = 3
INSN_LIMIT = 200000
EXTRA_RANGES = []                                       # 例如 [(DATA_ADDR, 0x1000)]

CODE = open(BIN, "rb").read()
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(BASE, (len(CODE) + 0xFFF) & ~0xFFF)
mu.mem_write(BASE, CODE)
mu.mem_map(INPUT, INPUT_SIZE)
mu.mem_map(SENTINEL, 0x1000)
mu.mem_write(SENTINEL, b"\xc3")
mu.mem_map(STACK, STACK_SIZE)
for r in (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
          UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP):
    mu.reg_write(r, 0)
RSP0 = ((STACK + STACK_SIZE - 0x100) & ~0xF) - 8        # 模拟 call 后的入口对齐
mu.reg_write(UC_X86_REG_RSP, RSP0)
mu.mem_write(RSP0, SENTINEL.to_bytes(8, "little"))     # 返回地址哨兵
mu.reg_write(UC_X86_REG_RDI, INPUT)                    # 第 1 参数：输入缓冲
mu.reg_write(UC_X86_REG_RSI, BUF_LEN)                  # 若函数接收长度则用；否则无妨

count = [0]
def on_code(uc, address, size, user_data):
    count[0] += 1
    if count[0] > INSN_LIMIT:
        uc.emu_stop()
mu.hook_add(UC_HOOK_CODE, on_code)

CTX = mu.context_save()
SNAP = [(INPUT, bytes(mu.mem_read(INPUT, INPUT_SIZE))),
        (STACK, bytes(mu.mem_read(STACK, STACK_SIZE)))] + \
       [(a, bytes(mu.mem_read(a, n))) for a, n in EXTRA_RANGES]

def run(buf):
    mu.context_restore(CTX)
    for addr, data in SNAP:
        mu.mem_write(addr, data)
    mu.mem_write(INPUT, bytes(buf))
    count[0] = 0
    try:
        mu.emu_start(ENTRY, SENTINEL, timeout=2_000_000, count=0)
    except UcError:
        return -1, None
    return count[0], mu.reg_read(UC_X86_REG_RAX)

def measure(buf):
    vals = sorted(run(buf)[0] for _ in range(REPS))
    return vals[len(vals) // 2]

buf = bytearray(b"?" * BUF_LEN + b"\0")
for pos in range(BUF_LEN):
    wrong = bytearray(buf)
    wrong[pos] = WRONG
    base_n = measure(wrong)
    scores = []
    for c in CHARSET:
        cand = bytearray(buf)
        cand[pos] = c
        scores.append((measure(cand), c, run(cand)[1]))
    scores.sort(reverse=True)
    top = scores[0]
    gap = (top[0] - scores[1][0]) / max(1, scores[1][0]) if len(scores) > 1 else 0
    buf[pos] = top[1]
    print("pos=%d pick=%r count=%d ret=%r gap=%.3f base=%d" %
          (pos, chr(top[1]), top[0], top[2], gap, base_n))
    if gap < 0.05:
        print("  [warn] separation < 5%%: 比较可能被向量化/长度不对/charset 缺字节")
print("recovered =", bytes(buf[:BUF_LEN]))
```

```bash
# 先取现场，再决定要不要仿真；-strace 看它读什么文件
qemu-aarch64 -L /usr/aarch64-linux-gnu -strace ./fw.elf
# 起 gdbstub；另一个终端
qemu-aarch64 -L /usr/aarch64-linux-gnu -g 1234 ./fw.elf
gdb-multiarch -q -nx -ex 'set architecture aarch64' -ex 'file ./fw.elf' \
  -ex 'target remote :1234' -ex 'info registers pc sp x0 x1 x8' -ex 'x/8i $pc'
# ARM64 切换到 Unicorn 时关键寄存器（详见上面的 x86_64 骨架）
# mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
# x0=INPUT; x1=BUF_LEN; x30=SENTINEL; SP=STACK_TOP; entry=ENTRY
```

```python
# 同输入三次一致性 + 基线扣除（把 run/measure 换成你的实现即可）
a = [run(buf)[0] for _ in range(3)]
print("counts", a, "noise_free=", len(set(a)) == 1)
# 末位若计数不涨：看 run(buf)[1] 返回值，或把模板尾部再加一个已知正确字节当哨兵
# 若 gap 长期 <5%：把 hook 范围缩到比较块，或用 BLOCK 先找热点，再回 CODE 精确计数
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| `UC_ERR_MODE` / 首条指令就错 | ARM64 写成 `UC_MODE_64`；Thumb 入口没 `|1` | ARM64 用 `UC_MODE_ARM`；Thumb 用 `UC_MODE_THUMB` + 地址最低位置 1 |
| 执行顶到指令上限 / PC 原地循环 | `exit` 没 `emu_stop`，或 syscall 桩没写回返回值导致重试；或手动加了 PC 跳错指令 | 用本文件说明的 INTR/INSN hook；ARM64 svc 与 x86 int80 进 hook 时 PC 已是下一条，x86 syscall 由 INSN hook 自动前进；补 read/write/exit |
| 同一输入计数不稳/每条候选都不同 | 只恢复寄存器没恢复 RAM；未初始化寄存器；时间/随机源 | 快照输入、栈、被写全局区；初始化全部寄存器；固定种子/关闭随机化 |
| 计数与输入无关（所有候选同数） | 比较被优化成 `memcmp`/SIMD；长度检查提前失败；charset 漏字节 | 先测已知正确前缀；换更早失败点/hook 比较块；补 charset（含 `}`/`!` 等） |
| 末尾位计数不增或反向 | 成功出口比失败出口短；输入需 NUL 终止 | 用返回值/退出码判定末位；模板尾部加已知哨兵字节；检查 BUF_LEN 与 NUL |
| FETCH/READ_UNMAPPED | 只抠了 `.text`，外部 callee 或 RIP-relative 数据没映射 | 按原 ELF 段映射；或 hook callee；确认代码 VA 与重定位后的基址 |
