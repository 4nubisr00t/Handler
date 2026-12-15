---
id: obfuscation-mba-and-opaque-predicates
title: "MBA 与不透明谓词：化简、Z3 等价验证与虚假控制流清理"
category: 03-Reverse
subcategory: obfuscation
summary: "固定位宽下化简混合布尔算术，用 Z3 证明等价/恒真，并清理虚假控制流。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux]
primitives: [pseudo-code, bitvector-smt]
provides: [mba-simplification, opaque-predicate-proof, branch-patching]
mitigations_bypass: [mixed-boolean-arithmetic, opaque-predicate, bogus-control-flow]
reliability: medium
verified_on: []
tags: ["MBA", "混合布尔算术", "Z3", "opaque-predicate", "不透明谓词", "msynth", "gooMBA", "SiMBA", "CoBRA", "BitVec", "SMT", "简化", "虚假控制流"]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/mba-simplification.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/anti-analysis.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/reversing-tools-basic-methods/README.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/obfuscate/junk-code.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 构造 | 典型形式（固定 32-bit 模运算） | 识别判据 | 验证方式 |
|---|---|---|---|
| 线性 MBA | `(x^y)+2*(x&y) == x+y`；`(x&y)+(x|y) == x+y`；`(x|y)-(x&y) == x^y` | 同一组变量上混杂 `^ & | ~` 与 `+ - *`、小常数 | 随机差分 + Z3 证明 `f != g` 为 unsat |
| 半线性 MBA | `(x&0xFF)+(x&0xFF00) == x`（16-bit 域） | 位掩码原子与算术相加，掩码覆盖互补位段 | 用最终位宽构造 BitVec；位掩码常量必须保留 |
| 多项式/混合 MBA | `(x&y)*(x|y)+(x&~y)*(~x&y) == x*y`（32-bit 域随机测试可复核） | 乘积与位运算交错、重复子表达式多 | Z3 可能慢；先随机差分过滤，再分段求解 |
| 不透明谓词（恒真） | `((x*(x+1)) & 1) == 0`；`(x & ~x) == 0`；`(x | ~x) == 0xFFFFFFFF` | 分支条件只依赖输入/局部变量，代数值与程序状态无关 | Z3 `Not(cond)` 为 unsat 即恒真；`cond` 为 unsat 即恒假 |
| 不透明谓词（恒假） | `((x*(x+1)) & 1) == 1`；`x < 0 && x > 0` | 同上；但分支可能通往垃圾块 | 同上，证明后检查 fake 路径无副作用 |
| 虚假控制流 | 条件跳转后一条路径是 junk/克隆块、最终汇合；BCF 常伴随循环与冗余块 | 不透明谓词 + 双胞胎块 + 回边；`if` 分支两侧语义趋同 | 先去 MBA/证明谓词，再用 CFG 合并去重 |
| 伪装常量 | 真实依赖被 MBA 恒等式消掉，如整字节求值只有一种输出 | 对 8-bit 全域枚举输出集合大小为 1 | 消除输入后当常量；SMT 证 `f(x)!=f(x')` 不可满足 |

**前提**：必须拿到最终机器语义（SMT 位向量、decompiler IR 或汇编），明确位宽与有/无符号；反编译伪 C 中的 `int` 位宽只是提示。必须知道“哪条分支是真、哪条是假”的目标（静态证明或运行时验证），且不能破坏异常/副作用。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **固定位宽语义**：MBA 恒等式依赖模 `2^w` 算术与按位补码 `~x = -x-1 (mod 2^w)`；把表达式当整数环上的多项式或忽略溢出会化简错。用 `z3.BitVec`/`BitVecVal`，除法/取模按原指令区分 `UDiv/SDiv`、`URem/SRem`。
- **线性/半线性/多项式分类**：线性 MBA 是位运算原子的线性组合，可借助位向量基与系数插值恢复；半线性含常量掩码；多项式/混合含乘积，需先拆乘积/重复子表达式再化简。分类决定用 oracle 查表还是合成搜索。
- **工具行为**：msynth 的 `Simplifier` 需要预先构建的 `oracle.pickle` 做查表；`oracle_path=None` 时只剩 SimBA 类重写，复杂式会化简不足。`Synthesizer(use_smir=True).simplify` 是随机局部搜索，慢且不保证最优，预算 `timeout`/`num_samples`。CoBRA 用 `--bitwidth` 指定宽度、`--verify` 调 Z3 验证。
- **验证是强制的**：任何化简结果都要过两层——大量随机输入差分测试只负责快速排错，最终等价性用 Z3 证 `f(x)!=g(x)` unsat；若 sat，`model()` 就是反例。随机测试通过不代表全称正确。
- **不透明谓词证明**：`Solver` 加 `Not(cond)`，unsat=恒真；加 `cond`，unsat=恒假；sat=存在反例，不能删分支。若条件读取全局变量、时间、段寄存器或系统环境，先把它建模为符号；无法建模时只能在目标环境动态采集，不能声称恒真。
- **清理约束**：恒真分支用无条件跳转（或按语义删 fallthrough），恒假分支 NOP 掉 Jcc；`jcc/jmp` 不写通用寄存器，但会依赖此前标志位，NOP 后必须确认后续不再读取这些标志，或同步清理死代码。不能删除含 `call`、写内存、异常副作用的分支块。
- **避免 Z3 非线性爆炸**：`x*y` 约束在 32/64-bit 可能卡死；先截到实际字节范围或拆成小切片，使用 `SolverFor("QF_BV")` 与 `timeout`，再通过随机测试/反例迭代。SMT 超时不等于等价。
- **伪 C 与真实语义差异**：decompiler 会做类型提升、符号拓展、死代码消除；应从 lifted IR/汇编提取最终表达式，特别是移位、比较、窄化与有符号溢出。只用伪代码文本做正则替换风险高。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# 1) Z3 等价/恒真验证：把 a/b 换成从汇编或 IR 提取的表达式
from z3 import BitVec, BitVecs, BitVecVal, SolverFor, Not, sat, unsat

def equivalent(a, b, timeout_ms=5000):
    s = SolverFor("QF_BV"); s.set("timeout", timeout_ms)
    s.add(a != b)
    r = s.check()
    if r == unsat:
        return True
    if r == sat:
        print("counterexample:", s.model())
    else:
        print("unknown:", s.reason_unknown())
    return False

def is_always(cond, value=True, timeout_ms=5000):
    s = SolverFor("QF_BV"); s.set("timeout", timeout_ms)
    s.add(Not(cond) if value else cond)
    return s.check() == unsat

x, y = BitVecs("x y", 32)
assert equivalent((x ^ y) + 2 * (x & y), x + y)
assert equivalent((x & y) + (x | y), x + y)
assert equivalent((x | y) - (x & y), (x | y) & ~(x & y))
x8 = BitVec("x8", 8)
print(is_always(((x8 * (x8 + 1)) & 1) == 0))   # True
print(is_always(((x8 * (x8 + 1)) & 1) == 1))   # False
```

```python
# 2) 快速差分自测：Python 语义作为位宽掩码，失败立刻打印输入
import random
def same(f, g, bits=32, n=20000, seed=0xC7F):
    rng, mask = random.Random(seed), (1 << bits) - 1
    for _ in range(n):
        a, b = rng.getrandbits(bits), rng.getrandbits(bits)
        if (f(a, b) & mask) != (g(a, b) & mask):
            print("MISMATCH", hex(a), hex(b), hex(f(a, b) & mask), hex(g(a, b) & mask))
            return False
    return True
if __name__ == "__main__":
    assert same(lambda a, b: (a ^ b) + 2 * (a & b), lambda a, b: a + b)
    print("random differential test OK")
```

```bash
# 3) msynth 安装与使用（版本敏感：miasm 需固定提交，详见 mba-simplification 源文）
uv pip install "msynth @ git+https://github.com/mrphrazer/msynth.git" z3-solver
uv pip install "miasm @ git+https://github.com/cea-sec/miasm.git@1dc5fa9"
python -c "from msynth import Simplifier, Synthesizer, parse_infix_expr; print('msynth OK')"
# CoBRA 命令：位宽必须显式，能带 --verify 就让 Z3 复核
cobra-cli --mba "(x&y)+(x|y)"
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

```python
# 4) msynth Python：有 oracle 走查表，没有 oracle 时只做轻量重写；输出仍必须 Z3 验证
from pathlib import Path
from msynth import Simplifier, Synthesizer, parse_infix_expr

simp = Simplifier(oracle_path=Path("oracle.pickle"))
print(simp.simplify(parse_infix_expr("(x ^ y) + 2 * (x & y)")))
# 无 oracle 时：Synthesizer(use_smir=True).simplify(expr, num_samples=10, timeout=60)
```

```python
# 5) 证明后强制分支：只用于副本；先确认该 Jcc 所在块无必须保留的副作用
from pwn import ELF

def force_jcc(path, out, addr, taken=True):
    e = ELF(path, checksec=False)
    b = e.read(addr, 6)
    if b[0] == 0x0F and 0x80 <= b[1] <= 0x8F:      # near Jcc rel32 (6 B)
        e.write(addr, (b"\xe9" + b[2:6]) if taken else b"\x90" * 6)
    elif 0x70 <= b[0] <= 0x7F:                     # short Jcc rel8 (2 B)
        e.write(addr, (b"\xeb" + b[1:2]) if taken else b"\x90" * 2)
    else:
        raise ValueError("not a Jcc opcode")
    e.save(out)

# force_jcc("TARGET", "TARGET.clean", 0x401234, taken=True)   # PIE 需按实际 VA 换算
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 位宽或符号性错 | 化简结果在部分输入失败，Z3 sat | 用 BitVec w/ 正确宽度；区分有符号/无符号 `Div/Rem`；以 sat 的 model 为反例修正表达式 |
| 随机测试通过就下结论 | 大量输入对但边界输入错 | 必须补 Z3 证明；随机测试只作快速过滤；至少覆盖 0、全 1、单比特、进位边界 |
| msynth 无 oracle | 复杂 MBA 化简不出或超时 | 构建/提供 `oracle.pickle`；改用 CoBRA/合成器并加预算；小切片后手工还原 |
| 把依赖环境的分支当恒真 | 静态证明 sat，或清理后运行异常 | 把全局/系统参数纳入符号模型；不能建模就动态跟踪，不删分支；检查谓词来源 |
| 清理 Jcc 破坏后续逻辑 | 程序崩溃或结果改变 | 证明分支无副作用；检查标志位后续使用；保留原副本，用仿真/单元测试对比替换前后 |
| Z3 非线性超时/unknown | 长时间无结果，误判为等价 | 缩小位宽/输入域、分片、先随机测试；用 `SolverFor("QF_BV")` 与 timeout；unknown 不算证明 |
