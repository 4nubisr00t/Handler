---
id: vm-bytecode-dispatcher-patterns
title: "VM 字节码分发器：switch 跳表、函数指针表与直接线程化"
category: 03-Reverse
subcategory: vm
summary: "识别 switch 跳表、函数指针表与直接线程化分发器，提取 handler 表并反汇编 VM 字节码。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux]
primitives: [bytecode-vm, dispatcher-analysis]
provides: [dispatcher-identification, handler-table-extraction, bytecode-disassembly]
mitigations_bypass: [virtualization, control-flow-obfuscation]
reliability: medium
verified_on: []
tags: ["VM", "bytecode", "dispatcher", "switch", "jump-table", "function-pointer-table", "threaded-dispatch", "opcode", "bytecode-VM", "devirtualization", "handler-table", "VPC"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/vm/vm.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/patterns.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/patterns-ctf.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/windows-hardening/virtualized-payload-execution.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/reversing-tools-basic-methods/README.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 分发器形态 | 机器码/伪代码特征 | 提取方法 | 关键坑 |
|---|---|---|---|
| switch 跳表 | `cmp reg, N; ja default; jmp qword ptr [table+reg*8]`（x64），x86 常见 `[table+reg*4]`；ARM64 `ldr xN,[table,xM,lsl #3]; br xN` | IDA switch 信息/跳表窗口；核对表项是绝对地址还是相对 offset | 编译器把 switch 拆成 `cmp/je` 链时没有表；边界检查与 default 不能漏 |
| switch 比较链 | 一连串 `cmp eax, imm; je handler_i`，状态编号不连续 | 从 CFG 收集比较常量与目标块；按 `case` 重建 handler 映射 | case 常量可能经过加密/异或，先看比较前是否有解码指令 |
| 函数指针表 | `call/jmp [table + idx*8]` 或 `mov rax,[table+idx*8]; call rax` | 定位表基址与元素宽度；dump 后过滤可执行地址 | PIE/ASLR 下为绝对 VA；表可能在 `.data.rel.ro`，运行时才填好 |
| 直接线程化 | 没有中心 switch；每个 handler 尾部 `jmp [next_table+op*8]`/`jmp rax`，handler 很小且大量互跳 | 找“尾跳间接跳转”的 handler 群；hook 每个 handler 记录来源/目标 | 静态搜索分发器循环会失败；要动态跟踪 tail-call 链 |
| RVA 型 handler 表 | 表项是相对 RVA/偏移而非指针；`base + rva` 后跳转 | 对每项做 `base + signed/unsigned offset` 还原；检查重定位 | 32-bit signed offset 的符号拓展；PE32+ 宽度 |
| 状态机 VM | 当前状态是一个大整数，边是 `(state, input) -> next_state`；可能有数万状态 | 找状态转移表/比较树；BFS 找输入路径 | 不是“指令”VM；别硬做字节码反汇编 |
| 加密/自修改分发 | 启动后按 key/LCG 打乱 handler 表，或每个 tick 旋转 opcode 映射 | 在初始化完成后下断点 dump 表；记录执行序列 | 静态表与磁盘上的表会过期；以运行时表为准 |

**VM 上下文常见结构**：`VPC`（虚拟程序计数器）、`VSP`（虚拟栈指针）、虚拟寄存器数组、字节码基址、handler 表、当前 `opcode`。识别方式：分发器附近反复出现“从 `code+VPC` 读 1/2/4 字节 → 查表/switch → 调用 handler → 更新 VPC”的循环；strip 后可通过高熵数据段、解释器循环和间接跳转定位入口。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **取指-译码-执行**：`op = code[VPC]`（或读取定长指令字）；`h = table[decode(op)]`；执行 handler；handler 修改 VPC/虚拟寄存器/栈。**必须确定 opcode 宽度、操作数宽度、VPC 自增顺序以及表项是绝对指针还是 RVA**；任一错位都会导致反汇编漂移。
- **switch 跳表**：编译器用范围检查排除越界，表项通常是代码地址（x64 绝对 8B）或表基址相对 32-bit offset；ARM64 可能先 `sub` 基址再查表。IDA/r2 的跳表识别失败时应手工收集 `case` 常量，或读机器码中 `lea` 得到的表基址。
- **函数指针表**：表本身常被当作数据处理；先确认表地址、元素大小、元素个数，再验证前若干项都落在可执行段/函数边界内。若表在运行时才解密/重定位，必须下断点等到初始化完成后再 dump；不要从磁盘静态表直接映射 VA。
- **直接线程化**：没有统一的分发器，每个 handler 读取下一条指令并直接尾调用下一个 handler；执行流是“handler 链”而不是 switch。定位方法是枚举大量以 `jmp reg`/`jmp [..]` 结尾且共享上下文的 handler，或者动态记录从 VM 入口开始的间接跳转序列。
- **加密/多态映射**：opcode-to-handler 表可能按 build 随机打乱、按 LCG 旋转或逐 tick 更新；静态反汇编出的表可能是解密前数据。应动态在表初始化后抓表，或记录 `(handler_addr, operand, context)` 序列，按实际执行路径逆推算法。
- **handler 语义恢复**：用数据流确定每个 handler 读写哪些虚拟寄存器/栈槽以及是否改 VPC；栈式 VM 关注 `push/pop`，寄存器式 VM 关注 `vreg[idx]`。先用少量输入做差分 trace，再写成 lifter，最后按 VPC 控制流反汇编字节码。
- **自动提表约束**：先做“映射校验”——所有非空 handler 指针都在可执行段，表长与 switch 上界相符，default 指向合法 fallback；否则可能是加密表/无关指针数组。必要时用 Unicorn 仿真或 Frida hook 验证每个 opcode 的真实行为。
- **状态机 VM**：状态数大时用 BFS/DFS 和状态合并，不要暴力枚举输入；利用每一步的输入字符/值作为边标签、目标状态作为节点。反调试 VM 可能在 handler 中检测环境，先定位并绕过检查。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# 1) IDAPython：已知函数指针表 VA、元素宽度和数量，dump 并确认可执行项
import ida_bytes, ida_funcs

TABLE_EA = 0x10004000       # 改成实际 VA（运行时基址未重定位时按 IDA 基址）
COUNT = 64                  # 改成 switch 上界/表项数
WIDTH = 8                   # x64=8, x86=4

get = ida_bytes.get_qword if WIDTH == 8 else ida_bytes.get_dword
for i in range(COUNT):
    v = get(TABLE_EA + i * WIDTH)
    if not v:
        continue
    name = ida_funcs.get_func_name(v)
    print(f"[{i:02d}] {v:#x} {name or '??'}")
    # 可选：if name: ida_bytes.set_cmt(TABLE_EA + i * WIDTH, f"vm_op_{i}", 0)
```

```javascript
// 2) Frida：运行时 dump 可能被重定位/解密的 handler 表（先等初始化完再执行）
const base = Process.mainModule.base;
const TABLE_RVA = 0x4000;   // 改成实际 RVA
const COUNT = 64;
const table = base.add(TABLE_RVA);
const ptrSize = Process.pointerSize;
for (let i = 0; i < COUNT; i++) {
    const p = table.add(i * ptrSize).readPointer();
    if (!p.isNull()) console.log(i, p.sub(base).toString());
}
```

```gdb
# 3) GDB：在分发器/handler 入口记录轨迹；把寄存器名改为目标实际值
# 例：VPC 在 r12，字节码基址在 r13，当前 opcode 由 code[VPC] 读得
b *DISPATCH_ADDR
commands
  silent
  printf "vpc=%#lx op=%#x\n", $r12, *(unsigned char*)($r13 + $r12)
  continue
end
run < input.bin
# 若为直接线程化，改为在所有 handler 的公共入口 hook，记录 $pc 与上一跳来源
```

```python
# 4) 字节码反汇编模板：操作数长度表从 handler 语义逆向得到，逐 opcode 填表
TARGET = "BYTECODE.bin"
code = open(TARGET, "rb").read()
OPLEN = {0x00: 0, 0x01: 1}                 # opcode -> 操作数字节数（示例，需实测）
OPNAME = {0x00: "HALT", 0x01: "MOV_IMM"}   # 换成实际语义

def disasm(code, start=0):
    pc = start
    while pc < len(code):
        op = code[pc]
        if op not in OPLEN:
            print(f"{pc:#06x}: data/unknown {op:#02x}")
            break
        n = OPLEN[op]
        arg = code[pc + 1:pc + 1 + n]
        print(f"{pc:#06x}: {OPNAME.get(op, hex(op)):8s} {arg.hex(' ')}")
        pc += 1 + n

disasm(code)
```

```python
# 5) 已知相对 RVA 表时还原 x64/JumpTable；PIE 下 offset 可正可负
import struct
def resolve_rva_table(blob, base, offset, count):
    out = []
    for i in range(count):
        rva = struct.unpack_from("<i", blob, offset + i * 4)[0]
        out.append((base + rva) & 0xffffffffffffffff)
    return out
# 若是绝对指针表，直接用 struct.unpack_from("<Q" if BITS==64 else "<I", ...)
```

**提表后验证**：① 每个 handler 地址落在可执行段且多数命中函数起点；② `COUNT` 与 switch 的 `cmp` 上界/default 一致；③ 用几个输入跑 trace，VPC 序列和反汇编的 `pc` 完全一致；④ handler 语义必须由指令/数据流解释，不能只看名字。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 忽略 PIE/重定位 | 表项看起来像垃圾地址、只有少量有效 | 加上模块基址/重定位；在运行时 dump，不要直接读磁盘 VA |
| 相对表项当绝对指针 | handler 地址落在非可执行段或指向数据 | 先看 `movsxd`/`add table` 指令；按 signed 32-bit offset + 表基址还原 |
| 操作数长度/VPC 更新错 | 反汇编几条后 `pc` 漂移、出现未知 opcode | 逐个 handler 还原 `VPC += 1 + operand_len`；用动态 trace 对照每条指令的 VPC 变化 |
| 加密/多态 opcode 表 | 静态映射下语义全错，不同运行映射不同 | 在表初始化之后下断点 dump；记录 handler 地址序列；按运行 trace 逆推映射 |
| 把直接线程化当 switch VM | 找不到中心分发循环 | 找 handler 群和尾部间接跳转；hook 公共调用入口或记录每个线程的间接跳转 |
| 表大小/边界错误 | COUNT 过大读到无关数据，或漏掉默认分支 | 找 switch `cmp` 上界与 default；对照表前后数据；过滤可执行地址并核对函数边界 |
| 状态机状态数爆炸 | BFS 内存/时间耗尽 | 合并等价状态、按输入字符/位宽切片、用反向搜索或约束求解；不要穷举整条输入 |
