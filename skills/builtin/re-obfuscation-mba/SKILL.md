---
name: re-obfuscation-mba
title: "控制流平坦化、花指令与 MBA 化简"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [ollvm, flatten, bcf, opaque, mba, junk, 平坦化, 花指令, 不透明谓词]
summary: "先按指纹判出 OLLVM 平坦化 / BCF / 花指令 / MBA 四层，再用 state 常量还原真实块序、用 mba-check 判恒真并剪边、用 Unicorn 块模拟证明化简没改语义，最后 raw_asm 与 cleaned_code 双轨沉淀到画布。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 ./chall 跑 helper.py junk-scan --json 命中 E8 00000000 与 74 xx 75 xx；re-mcp 反编译看到 while(1)+switch(state)，按块尾 mov [rbp-0x1C], imm 还原 9 个真实块顺序"
  - "把 BCF 谓词 (x*(x+1))&1 丢进 mba-check --b 0 --bits 32 拿到 proved=True，set_comment 标记后把 jnz 剪成 jmp，再复跑 decompile_function 对比 JUMPOUT 数量"
  - "对 MBA 膨胀块用 mba-check 判 (x^y)+2*(x&y) 与 x+y 等价（z3 unsat），再用 Unicorn 块模拟 64 组样本复验输出一致后落 canvas 双轨节点"
---

# 控制流平坦化、花指令与 MBA 化简 (`re-obfuscation-mba`)

> 一句话：混淆不是加密——每一层都能用「常量 + 数据流」换回结构。先认出机制，再用最少的字节修回来，最后**用样本证明你没改语义**。

## 0. 30 秒判型：先认器，再动手

| 指纹 | 怎么认 | 判定 |
| --- | --- | --- |
| 分发器骨架 | `decompile_function` 头部就是 `while (1) { switch (state) { ... } }` | OLLVM 平坦化 |
| state 有常量落点 | 每个块尾都是 `mov dword [rbp-0x1C], 3` 这类写回 | 平坦化可自动还原 |
| 间接跳表 | `cmp ecx, 9; ja default; jmp ds:[rcx*8+0x404080]` | 表基址是还原顺序的钥匙 |
| 常量算术噪声 | 表达式里出现 `x^x`、`x-x`、`2*(x&y)`、`(x^y)+2*(x&y)` | MBA |
| 恒真分支 | `if ((x*(x+1)) & 1) A else B`，A/B 等价 | BCF |
| 字节噪声 | `junk-scan` 命中 `EB 00` / `E8 00000000` 成片，`density` > 2% | 花指令 |
| 反汇编错位 | 伪代码里 `db 0E8h`、`JUMPOUT`、整块 invalid | 花指令把反汇编器带偏了 |

```bash
python3 scripts/helper.py junk-scan ./chall --json     # 看 verdict / density / by_pattern / hard_cases
```

`verdict=junk-heavy` 就先清字节层再开 IDA：函数边界本身是错的时候，反编译结果不值得读。

## 1. OLLVM 平坦化：把 switch 拆回顺序块

```
loc_4011A0:
    mov  eax, [rbp+var_1C]        ; ← state；落点有 4 种，见下表
    mov  [rbp+var_18], eax
    cmp  [rbp+var_18], 0Ah
    ja   loc_401310               ; 越界 → 默认块（常是 return）
    mov  ecx, [rbp+var_18]
    mov  eax, ds:0x404080[rcx*8]  ; ← 跳表：真实块地址表
    jmp  rax
```

state 落点判定表（决定你用哪条正则去扫写回）：

| 落点 | 特征 | 取常量方式 |
| --- | --- | --- |
| 栈槽 `[rbp-0x1C]` | 块尾 `mov dword [rbp-0x1C], imm` | 扫 `mov [rbp-0x..], imm`，imm 即后继 state |
| callee-saved 寄存器 | 函数头 `push rbx`，块尾 `mov ebx, imm` | 改扫 `mov ebx/r12d, imm` |
| 结构体字段 | 有 `a1` 指针参与，多条 `mov [rax+0x18], imm` | 先 `set_function_prototype` 标 `ctx*`，再读 `mov [rcx+0x18], imm` |
| `cmov`/`setcc` 混合 | 块尾不是纯 imm，而是 `cmovz eax, ebx; jmp rax` | 静态只给候选集，真值靠 §4 Unicorn |

按 state 常量还原真实块顺序（4 步，全部可机器执行）：

1. `disassemble_function(ea)` 导出全文，正则抓 `mov [rbp±0x..], imm`，得到 `(块首, 下一 state)` 对。
2. `get_xrefs_to(跳表基址)`：唯一引用即分发器；表项数 = `cmp` 上界 + 1。
3. 建 `state → 块首` 映射，把块尾 imm 当有向边，从 `state=0` 的块开始 DFS，得到唯一顺序链。
4. `set_comment(块首, "state=3 → 4")` + `rename_local_variable(state, "ollvm_state")`，再 `decompile_function` 复跑：IDA 会按注释重建 case，`v3` 这类变量名应大幅减少。

```python
import re
pat = re.compile(r"mov\s+(?:dword ptr\s+)?\[(?:rbp|ebp)([-+]0x[0-9a-fA-F]+)\],\s*([0-9a-fA-F]+)h?")
for line in asm_text.splitlines():
    m = pat.search(line)
    if m:
        print(line.split()[0], "->", m.group(2))    # 块地址 -> 下一 state
```

`cmov` 分发不给单一常量：每条候选边先记进 `extracted_data`，再用 §4 的块模拟跑真值，别在静态里猜。

ReVa v7.3.2 的工具名是**短横线**风格（符号清单就叫 `get-symbols`），反编译 / XREF / 反平坦化脚本各有对应短横线名，拼写一律按 `tools/list` 对，别照抄 IDA 的下划线名。

## 2. 虚假控制流（BCF）：不透明谓词只认实测

| 形态 | 结论 | 判定命令（`--bits 32`） |
| --- | --- | --- |
| `(x*(x+1)) & 1`（源码常写作 `x*(x+1) % 2 == 0`） | 恒真 0（相邻整数必有一偶） | `mba-check --a "(x*(x+1))&1" --b 0` → True |
| `(x*x - x) & 1` | 恒真 0 | `mba-check --a "(x*x-x)&1" --b 0` → True |
| `(x^1) & 1` | ≡ `~x & 1` | `mba-check --a "(x^1)&1" --b "~x&1"` → True |
| `x ^ x` | 恒真 0 | `mba-check --a "x^x" --b 0` → True |
| `7*y*y - 1` | **不恒负**（y≠0 时为正） | `truth-table --expr "(7*y*y-1)>>31&1" --bits 4 --sar` → 只有 `0x0` 行是 1 |

最后一行最值钱：BCF 样本里「看起来恒负/恒真」的算术子式，一半是**真条件**。别按论文照抄结论，一条 `mba-check` 就能否决，而且反例是现成的。

剪枝动作固定五步，别自由发挥：

1. 谓词原式（带位宽）进 `mba-check`，拿 `equivalent` / `proved`。
2. `proved=true` 且与常量等价 → `set_comment(谓词地址, "BCF 恒真: (x*(x+1))&1 == 0")`。
3. 只剪**控制流边**：`jnz junk_block` 改 `jmp real_block`（`Assemble` 或 patch 文件），**不要删字节**——地址一挪，跳表全废；等价做法是把谓词原地常量折叠成 `0`/`1` 再让 IDA 重跑优化。
4. 复跑 `decompile_function`：`if (v3) goto LABEL_9;` 结构消失、`JUMPOUT` 减少，才算剪对。
5. 被证伪的也别删，留 `finding` + `edge_label="refutes"`，下一个人不重走。

## 3. 花指令：先修反汇编，再谈读代码

| 形态 | 字节 | 识别 | 修法 |
| --- | --- | --- | --- |
| getpc | `E8 00 00 00 00` | 紧跟 `58`..`5F` 的 pop | **不能只 NOP**：整组改 `lea reg,[rip+0]`，或按 `[reg+disp]` 重标定 |
| 短跳空转 | `EB 00` | 跳到紧邻下一条 | `90 90`（保长度） |
| 互补跳（同目标） | `74 xx 75 (xx-2)` | 两跳落同一地址 | 改 `EB xx 90 90`，等价于 `jmp` |
| 互补跳（异目标） | `74 xx 75 yy` | 两跳各指一处 | fall-through 不可达；判真后继后折成单跳，死块整段 `90` |
| 伪 nop | `0F 1F 00`、`66 90` | 语义为空 | `90`；成片出现按 stride 删 |
| CC 填充 | `CC`×N | 死块 / int3 | 保长度改 `90`；CC 也是软件断点字节，先排调试残留 |
| push/pop 噪声 | `50 58` | 同寄存器且栈平衡 | no-op 可 `90`；先确认后面没有 `[rsp]` 相对寻址 |
| 老式 getpc | `call $+5; add dword [esp],8; ret` | 32 位栈上取址 | 手工算目标后 `Assemble` 成 `mov reg, imm` |

`call $+5; add [esp],8; ret` 是 32 位壳最常见的一招：`ret` 之后 RIP 落在 `call` 后第 8 字节。静态算一次就够，别在调试器里单步猜。

反汇编错位的症状与修法：

| 症状 | 原因 | 修法 |
| --- | --- | --- |
| `db 0E8h` / `db 68h` 夹在指令中间 | 上一条花指令让线性扫描错位 | 跳到正确边界 `C`（MakeCode），原 `U` 掉的字节自动重新解码 |
| 函数被切两段，中间一段 `align` | `jmp $+N` 跳过垃圾字节 | 在跳转目标 `C`，垃圾区 `U` 后整段 `90` |
| 整块 `invalid` / `JUMPOUT` | 反汇编器吃进半个指令 | `raw_asm` 取原始字节，按 §4 手工读 |

## 4. 何时果断放弃反编译（门限写死）

满足任意 2 条即停，别对着伪代码猜：

| 信号 | 判据 | 说明 |
| --- | --- | --- |
| `JUMPOUT` 密度 | 单函数 ≥ 20 处，或每 10 行伪代码 1 处 | 跳表/间接跳转都没识别 |
| `db` 混排 | 函数体被切成 ≥ 3 段且中间夹 `db` | 字节层已错位，伪代码是假的 |
| 栈变量复用 | 同一 `[rbp-0x20]` 既是长度又是指针 | 变量合并，类型推导全错 |
| CFG 自环 | 基本块自环 ≥ 5，或回边数 > 顺序边 | `while(1)+switch` 结构化失败 |
| 表达式不可读 | 单赋值右值嵌套 > 6 层且含 ≥ 3 个 `&`/`^` | MBA 膨胀，先化简再看 |
| 反编译耗时 | 单函数 > 60s 或 OOM | 工具在做无用枚举 |

改手工读 + Unicorn 块模拟（顺序固定，别跳步）：

```bash
objdump -D -b binary -m i386:x86-64 --adjust-vma=0x4011A0 -M intel blk.bin   # 按边界读原始字节
python3 -c "open('blk.bin','wb').write(open('chall','rb').read()[0x11a0:0x11d0])"
```

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64              # pip install unicorn
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RSP
BASE, STACK = 0x400000, 0x700000
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(BASE, 0x10000); uc.mem_map(STACK, 0x10000)
uc.mem_write(BASE + 0x11A0, open("blk.bin", "rb").read())
uc.reg_write(UC_X86_REG_RBP, STACK + 0x8000)
uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
uc.reg_write(UC_X86_REG_RAX, 0x1234)          # 输入放寄存器/栈槽
try:
    uc.emu_start(BASE + 0x11A0, BASE + 0x11D0, count=200)
except Exception as exc:                       # 缺页/非法指令都靠这个抓
    print("stop:", exc)
print("out:", hex(uc.reg_read(UC_X86_REG_RAX)))
```

三条纪律：① 每块都要有「输入 → 输出」样本，没样本的化简等于猜；② 缺页缺导入就 `mem_map` + 造假值，别去加载整进程；③ 化简后的式子必须在同一张样本表上复现原输出（§7 硬指标）。

## 5. MBA 化简：恒等式 → 真值表 → Z3 → Unicorn 采样

常用恒等式（全部用 `mba-check --bits 32` 跑过，`proved=True` 表示 Z3 给了 `unsat`）：

| 恒等式 | 命令片段 |
| --- | --- |
| `x+y = (x^y) + 2*(x&y)` | `--a "(x^y)+2*(x&y)" --b "x+y"` |
| `x-y = (x^(-y)) + 2*(x&(-y))` | `--a "(x^(-y))+2*(x&(-y))" --b "x-y"` |
| `x^y = (x\|y) - (x&y)` | `--a "(x\|y)-(x&y)" --b "x^y"` |
| `x^y = (x\|y) & ~(x&y)` | `--a "(x\|y)&~(x&y)" --b "x^y"` |
| `~(x^y) = ~x ^ y` | `--a "~x^y" --b "~(x^y)"` |
| `-x = ~x + 1` | `--a "~x+1" --b "-x"` |
| `x-y = x + ~y + 1` | `--a "x+~y+1" --b "x-y"` |
| `x&y = ~(~x \| ~y)` | `--a "~(~x\|~y)" --b "x&y"` |
| `(x>>1)<<1 = x & ~1` | `--a "(x>>1)<<1" --b "x&~1"` |
| `~(x+y) = ~x - y` | `--a "~x-y" --b "~(x+y)"` |

按变量数 × 位宽选手段（门限是硬的）：

| n 变量 × b 位宽 | 组合数 | 手段 | 命令 | 算不算证明 |
| --- | --- | --- | --- | --- |
| n·b ≤ 20（如 2×8=16） | ≤ 2^20 | 全枚举 | `mba-check --bits 8`（自动 enumeration） | 是，覆盖全域 |
| 20 < n·b，n ≤ 4 | 巨大 | 边界 + 10 万采样 | 同上，自动切 `sampling` | 否，需 Z3 补 |
| 含乘/移位的大位宽 | — | Z3 位向量 | 自动（`import z3` 成功即跑） | 是，`unsat` |
| 含内存读/表查找 | — | Unicorn 采样 | 自写脚本（§4） | 否，只能样本级等价 |

Z3 最小证明（比任何「看起来对」都可靠）：

```python
from z3 import BitVec, Solver, unsat
x, y = BitVec("x", 32), BitVec("y", 32)
s = Solver(); s.add((x ^ y) + 2 * (x & y) != x + y)
print(s.check())        # unsat → 对全部 2^64 组输入等价，不是"抽样没找到"
```

真值表用在变量 ≤ 3、位宽 ≤ 4 的场合：`truth-table --expr "(x&y)|(x^y)" --bits 4 --vars 2` 是 256 行，扫一遍比读伪代码快，也能直接看出是 `and`/`or`/`xor` 的哪种组合。

Unicorn 采样的用法：混淆块原样跑 N 次（输入覆盖 `0/1/2/全1/最高位1/随机`），得 `输入→输出` 表；候选化简式跑同一张表。差异为零只能写 `equivalent-on-samples`，没有 `unsat` 就不许写「等价」。

## 6. 画布：raw_asm 与 cleaned_code 双轨

```python
canvas_upsert_node(
    node_id="blk_4011A0_state0",
    title="平坦化块 state=0 (4011A0)",
    summary="分发器入口块；块尾 mov [rbp-0x1C], 3 决定后继是 401240。",
    kind="analysis",
    parent_ids=["fn_401180_ollvm"],
    edge_label="leads_to",
    original_name="loc_4011A0",
    semantic_name="dispatch_entry",
    address="0x4011A0",
    raw_asm="8B 45 E4   mov eax,[rbp-0x1C]\n83 F8 0A   cmp eax,0xA\n77 6A      ja  loc_401310",
    cleaned_code="if (state > 0xA) return -1;\nstate = 3;              // 块尾写回，等价于 goto L_401240",
    extracted_data=[{"label": "state", "value": "0x3", "note": "下一块 0x401240；跳表 0x404080[3]"}],
    evidence_path="artifacts/re-mcp/dispatch_4011A0.json",
)
```

- 一个真实块 = 一个 `analysis` 节点；`raw_asm` 永远留原始字节（Agent 复查用），`cleaned_code` 放还原后的语句（人 review 用）。
- 同一函数的块凑齐后 `canvas_group_nodes(group_id="grp_401180_cfg", title="401180 反平坦化", member_ids=[...], collapsed_default=True)` 收敛，画布只留主链。
- `kind` 只用 `entity/data/analysis/group/finding/capability`，`edge_label` 只用 `calls/extracts/decrypts/leads_to/verifies/refutes`。

## 7. 验收清单

- [ ] `junk-scan` 的 `hard_cases`（`nop_safe=false`）逐条有处理结论，不是清零了事
- [ ] state 映射表落地成文件，DFS 出来的顺序链与块数对得上（块数 = `cmp` 上界 + 1）
- [ ] 每个被剪的谓词都有 `proved=true` 的 `mba-check` 输出，或明确标注「未证明」
- [ ] 化简前后在同一张 Unicorn 样本表上输出逐位一致（≥ 64 组，含 0/全 1/最高位）
- [ ] 真机复验：原样本与 patch 后样本跑同一输入，stdout/返回码一致
- [ ] 画布上每个块都有 `raw_asm` + `cleaned_code`，且 `refutes` 节点没被删
- [ ] 结论能用「一条命令 + 一段输出」复现，不是「我记得是这样」
