---
id: obfuscation-ollvm-cff-bcf-sub
title: "OLLVM 混淆：CFF/BCF/SUB 识别与去平坦化"
category: 03-Reverse
subcategory: obfuscation
summary: "用 CFG 星形、状态变量与不透明谓词识别 OLLVM 三类 pass，并给出还原与验证流程。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux, android]
primitives: [pseudo-code, cfg-analysis]
provides: [control-flow-flattening, opaque-predicate, instruction-substitution, deobfuscation]
mitigations_bypass: [control-flow-flattening, bogus-control-flow, instruction-substitution]
reliability: medium
verified_on: []
tags: ["OLLVM", "CFF", "BCF", "SUB", "control-flow-flattening", "bogus-control-flow", "instruction-substitution", "state-variable", "dispatcher", "D-810", "gooMBA", "deobfuscation", "CFG"]
sources:
  - "F:/aikb/kb/core/reverse/obfuscation/ollvm-control-flow-flattening.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/obfuscate/control-flow-flatten.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/obfuscate/junk-code.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/anti-analysis.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/reversing-tools-basic-methods/README.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| Pass | CFG/伪代码判据 | 典型产物 | 快速验证 |
|---|---|---|---|
| CFF（`-fla`） | 单一状态变量被分发器读取、被基本块写入；分发器入度高且被绝大多数块回指；入口先初始化状态 | `while(1){ switch(state){ case ...: ...; state=N; break; } }`；case 编号与原顺序无关 | 统计块入度/出度找星形；列出所有 `case` 与写状态赋值 |
| CFF 编码变体 | 状态不是明文常量，而是 XOR/线性对/寄存器对；可能无间接跳转、用 `cmp` 树和 `cmov` | 两个 64-bit 寄存器保存 XOR 状态；条件块用 `cmovcc` 选一个后继 | 同时跟踪两个寄存器的定义与比较树，条件后继两条都取 |
| BCF（`-bcf`） | 插入不透明谓词（恒真/恒假）和垃圾块/克隆块；一条边不可达 | `if (x*(x+1)%2==0) real else junk`；分支后仍回到主流程 | 用 Z3 证 `Not(cond)` 为 unsat（恒真）；检查假分支是否真正无法到达 |
| SUB（`-sub`） | 不改变 CFG，只用等价繁式替换算术/逻辑指令 | `a+b → a-(-b)`、`~a → -a-1`、`a^b → (a|b)&~(a&b)` 等组合 | 比较替换前后表达式在固定位宽下等价；AST/IR 归一化后消去 |
| 叠加态 | 一个函数同时有平坦化、假分支与替换表达式；状态赋值本身是 MBA | 反编译出现大量 `while` + 复杂布尔表达式 + 不可达块 | 先化简替换/不透明谓词，再做 CFF 恢复；不要直接套 D-810 默认模式 |

**前提与版本差异**：标准 OLLVM 常见 pass flag 为 `-fla`、`-bcf`、`-sub`；不同 fork/LLVM 版本可增加 `-bcf_prob`、`-bcf_loop`、`-sub_loop` 等参数，默认轮数与具体表达式不保证一致。识别必须落到该函数真实 CFG/数据流上；仅凭“函数很大”或“有 switch”会误报普通状态机。需要能恢复间接跳转（跳表）与掌握函数边界（IDA/Ghidra/r2 均可）。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **CFF 还原**：原基本块 `Bi` 直接跳 `Bj`，平坦化后变成 `Bi` 写 `state=f(Bj)` 并回分发器，分发器按 `state` 选块。还原三件套：① 收集状态初值与各块写入值；② 建立 `state → 基本块`；③ 把每个块末尾的分发器出口改写到目标块。默认分支/不可达 case 不要当成原始逻辑。
- **状态变量未必直观**：可能被换成栈槽、寄存器、XOR 编码对或 MBA 表达式；也可能被编译器拆成多个副本。此时先做常量传播/死代码消除，或动态在分发器记录状态轨迹；`cmov` 条件写要同时取两个后继，不能只看显式跳转。
- **BCF 的“不透明”是相对于输入域而言**：`x*(x+1)` 恒偶只在固定位宽模运算和正确类型下成立；若谓词读取全局变量、时间、环境或外部参数，不能静态判恒真。清理前用 Z3 证明并确认被删分支无副作用；否则只能记录分支实际走向，或用符号执行裁剪。
- **SUB 与 MBA 的界限**：SUB 侧重语法等价替换，很多表达式就是 MBA 恒等式；通用代数化简忽略位宽、补码、溢出会给出错误结果。保持位宽（8/16/32/64）和内存语义，用随机差分 + Z3 双验证。
- **执行顺序**：SUB 化简（含状态表达式）→ BCF 清理（先证谓词）→ CFF 恢复（重建 CFG）。反过来常因假边/复杂条件导致分发器识别失败。建议对函数副本或 IDB 备份操作。
- **工具约束**：D-810（IDA 插件）对 OLLVM CFF 最成熟，也支持多种 patcher 模式；gooMBA（IDA）可联合处理 MBA；Triton/angr 适合小函数精确符号执行；msynth/CoBRA 做表达式化简。工具结果必须人工核对，尤其含异常处理、间接调用、内联和 C++ 虚函数的函数。
- **架构差异**：x86/x64 常见跳表或 `cmp` 链；ARM64 常见 `cmp/w` + `b.cond`、`csel` 或 `br x?`。状态可能被优化进 32-bit 子寄存器；大端/小端比较常量不同但语义一致。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# IDAPython: 在已分析数据库里找高入度的分发器候选（副本人眼确认，不直接改库）
import idautils, ida_funcs, ida_gdl

def find_dispatchers(min_blocks=8, ratio=0.5):
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if not f:
            continue
        fc = ida_gdl.FlowChart(f)
        blocks = list(fc)
        if len(blocks) < min_blocks:
            continue
        indeg = {b.start_ea: 0 for b in blocks}
        for b in blocks:
            for s in b.succs():
                if s.start_ea in indeg:
                    indeg[s.start_ea] += 1
        top = max(blocks, key=lambda b: indeg[b.start_ea])
        if indeg[top.start_ea] >= max(4, int(len(blocks) * ratio)):
            print(f"func={f.start_ea:#x} blocks={len(blocks)} "
                  f"dispatcher={top.start_ea:#x} indeg={indeg[top.start_ea]}")

find_dispatchers()
# 之后手工：列出 dispatcher 的 switch/cmp 常数 -> state 初值/写入值 -> 重建块图
# 插件路线：备份 IDB；Edit -> Plugins -> D-810；先默认配置，再对失败函数换 patcher 模式
```

```python
# Z3: 判断 BCF/不透明谓词在固定位宽下是否恒真/恒假（把表达式改成反编译结果）
from z3 import BitVec, Solver, Not, sat, unsat

def prove(cond, expect_always_true=True, timeout_ms=3000):
    s = Solver()
    s.set("timeout", timeout_ms)
    s.add(Not(cond) if expect_always_true else cond)
    r = s.check()
    if r == unsat:
        return True
    if r == sat:
        print("counterexample:", s.model())
    return False

x = BitVec("x", 32)
print(prove(((x * (x + 1)) & 1) == 0, True))   # True: 相邻整数积恒偶
print(prove(((x | ~x) == -1), True))            # True: 按位或补恒全 1
# 错误示例：x*x & 1 == 0 并非恒真（奇数 x 时为 1），Z3 会给 counterexample
```

```gdb
# GDB: 静态还原卡住时记录分发器状态轨迹（把地址/寄存器改成目标）
b *DISPATCHER_ADDR
commands
  silent
  printf "state=%#x rax=%#x\n", $eax, $rax
  continue
end
run < input.txt
# 离线去重状态序列 -> 与实际块写入值对齐；若状态编码，先记录编码前的比较值
```

**CFF 去平坦化检查表**：入口状态初值 → dispatcher 跳表/cmp 树 → 每个 case 的写状态常量/表达式 → 条件块（含 `cmov`/`csel`）两条后继 → 重建图与原图/运行轨迹对拍。若 switch 被拆成多个跳表，合并所有 case 后再做映射；若函数本身就有真实 switch，则只处理回边经统一分发器的块。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 状态变量被编码或藏在寄存器对 | 找不到直接 `state=N`，只有复杂表达式 | 先化简 MBA/做常量传播；动态在 dispatcher 记录状态；对寄存器对同时跟踪并用比较树映射 |
| 把真实 switch/状态机误判成 CFF | D-810 还原后逻辑更乱、原功能损坏 | 检查是否只有一个支配全函数的主导发器、是否全部块回指同一分发器；优先在小函数/副本试 |
| BCF 谓词并非恒真 | Z3 给出 sat，或清理后程序行为变化 | 不删该分支；检查谓词是否依赖全局/环境/参数；仅清理已证明且无副作用的垃圾块 |
| 位宽/符号性错误 | Z3 证明错误，或 SUB 化简后溢出结果不一致 | 使用最终机器位宽（32/64）与对应 `BitVec`，避免混用有符号数学；随机差分测试补验 |
| 条件块只用 `cmov`（无跳转） | 还原出的 CFG 缺边、状态轨迹对不上 | 把设置标志的指令与两条 `cmovcc`/`csel` 都纳入，提取两个可能的后继状态 |
| D-810/Triton 失败或崩溃 | 函数嵌套、异常、间接调用导致超时/异常 | 先切小函数、调整 patcher 模式，备份 IDA；对不可处理部分只做局部还原或改用运行时轨迹 |

**未核对项**：本机未对具体 OLLVM 样本编译/完整去平坦化；示例代码为可改参模板，`D-810`/gooMBA 的菜单名与模式随插件版本可能变化。
