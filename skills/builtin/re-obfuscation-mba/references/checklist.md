# 平坦化 / 花指令 / MBA 化简 · 核查清单

## 0. 三条命令定范围

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 字节层花指令 | `python3 scripts/helper.py junk-scan ./chall --json` | `verdict`、`density`、`by_pattern`、`hard_cases`、每条的 `suggestion` |
| 谓词恒真/等价 | `python3 scripts/helper.py mba-check --a "<原式>" --b "<候选式>" --bits 32 --json` | `equivalent`、`proved`、`method`、`counterexample` |
| 小位宽人眼复核 | `python3 scripts/helper.py truth-table --expr "<式>" --bits 4 --vars 2` | 逐行输出，直接看是不是 `and`/`or`/`xor` |

`junk-scan` 的 `hard_cases` = `nop_safe=false` 的条数（getpc、异目标互补跳）。这些命中是语义的一部分，必须逐条处理，不能整段 `90`。

## 1. 判型指纹

| 现象 | 判型 | 下一步 |
| --- | --- | --- |
| `while (1) { switch (state) }` + `jmp ds:[rcx*8+表]` | OLLVM 平坦化 | §3 还原 state 顺序 |
| 每个块尾 `mov [rbp-0x1C], imm` / `mov ebx, imm` | 同上，可自动还原 | 扫写回，建映射 |
| 块尾是 `cmov*` 而非纯 imm | 平坦化 + 混淆分发 | 只给候选集，Unicorn 定真值 |
| `if ((x*(x+1)) & 1)`、`if (x^x)`、`if ((x^1)&1)` | BCF | `mba-check` 判恒真后剪边 |
| `x^x`、`x-x`、`x & ~x`、`2*(x&y)` 密集 | MBA | §6 化简链 |
| `EB 00` / `E8 00000000` / `74 xx 75 xx` 成片 | 花指令 | 先修字节层再开 IDA |
| 伪代码 `db 0E8h`、`JUMPOUT`、整块 invalid | 反汇编错位 | 跳边界 `C`/`U` 或 `raw_asm` |

判型不做完不要改字节：平坦化样本的 `EB 00` 有一半是分发器自带的，先改会把跳表打乱。

## 2. re-mcp（IDA 9.3）高频调用

| 目的 | 调用 | 备注 |
| --- | --- | --- |
| 元信息 | `get_metadata()` | imagebase / arch / 是否 PIE，先确认再算地址 |
| 反编译 | `decompile_function(ea)` | 平坦化后必然难看，先看骨架不看细节 |
| 反汇编 | `disassemble_function(ea)` | 抓 `mov [rbp+state], imm` 与 `cmp/ja/jmp rax` |
| 交叉引用 | `get_xrefs_to(跳表基址)` | 唯一引用 = 分发器；也用于确认某块是否真被调用 |
| 调用图 | `get_callers(f)` / `get_callees(f)` | 深度 2 就够，别递归到底 |
| 注释 | `set_comment(ea, "state=3 → 4")` | 反平坦化唯一可持续的产出方式 |
| 变量改名 | `rename_local_variable(state, "ollvm_state")` | 复跑反编译后 `vN` 应减半 |
| 原型 | `set_function_prototype(...)` | 把 `a1` 标成 `ctx*` 后 `[rax+0x18]` 才可读 |
| 原始字节 | `raw_asm`（画布字段 / 反汇编区间） | 反编译不可信时的唯一真值来源 |

ReVa v7.3.2 是**短横线**命名（符号清单 `get-symbols`），反编译 / XREF / 反平坦化各有短横线工具，逐个用 `tools/list` 对名，不要按 IDA 的下划线名硬凑。

## 3. state 还原检查表

- [ ] `cmp` 上界 + 1 == 跳表项数 == 真实块数（三者不一致就是还有一层）
- [ ] 跳表基址有且只有一个 `get_xrefs_to` 引用（多于一个 → 表被复用，先分清哪张是哪张）
- [ ] 每个块的写回 imm 都落在 `[0, 上界]` 内（越界说明常量是算出来的，不是 imm）
- [ ] DFS 从 `state=0` 出发能一次走完全部块（走不完 → 有 `cmov` 或间接边）
- [ ] 还原后的顺序链与「返回值/校验调用」的位置自洽（校验点不该出现在垃圾块里）
- [ ] `set_comment` 后再 `decompile_function`：`switch` 的 case 数与块数一致

## 4. 花指令字节对照（junk-scan 覆盖全集）

| 模式 | 字节 | `nop_safe` | 正确处理 |
| --- | --- | --- | --- |
| getpc | `E8 00 00 00 00` | false | 整组改 `lea reg,[rip+0]`，或按 `[reg+disp]` 重标定 |
| 短跳空转 | `EB 00` | true | `90 90` |
| 互补跳同目标 | `74 xx 75 (xx-2)` | false | `EB xx 90 90`（等价 `jmp`） |
| 互补跳异目标 | `74 xx 75 yy` | false | fall-through 不可达，判真后继后折单跳 |
| near 互补跳 | `0F 84 rel32` + `0F 85 rel32` | false | 同上，改 `E9 rel32` 后补 `90` |
| 伪 nop | `0F 1F 00`、`0F 1F 44 00 00`、`66 90` | true | `90`；按 stride 成片删 |
| CC 填充 | `CC`×N | true | 保长度改 `90`（先排调试残留） |
| push/pop 噪声 | `50 58`（同寄存器） | true | `90 90`，先确认无 `[rsp]` 相对寻址 |
| 死跳 | `E9 00 00 00 00` | true | `90`×5 |

`--include-noise` 才输出 push/pop（低置信），默认不输出，避免正常编译器产物淹没真命中。

## 5. 反编译不可信信号（命中 2 条即停）

- [ ] 单函数 `JUMPOUT` ≥ 20 处，或每 10 行伪代码 1 处
- [ ] 函数体被切成 ≥ 3 段，中间夹 `db`
- [ ] 同一栈槽既当长度又当指针（变量被合并）
- [ ] 基本块自环 ≥ 5，或回边数 > 顺序边
- [ ] 单赋值右值嵌套 > 6 层且含 ≥ 3 个 `&`/`^`（先化简再看）
- [ ] 单函数反编译 > 60s 或 OOM

停下来以后的动作顺序：`raw_asm` 取字节 → `objdump -b binary -M intel --adjust-vma=入口VA` → Unicorn 块模拟取样本 → 才回头改代码。

## 6. MBA 门限与恒等式速查

| n 变量 × b 位宽 | 手段 | `method` 字段 | 能否当证明 |
| --- | --- | --- | --- |
| n·b ≤ 20 | 全枚举（≤ 2^20 组） | `enumeration` | 能 |
| n·b > 20，n ≤ 4 | 边界池 + 10 万采样 | `sampling` | 不能，等 `proved` |
| 任意，`import z3` 成功 | 位向量 `unsat` | `... +z3` | 能（`proved=true`） |
| 含内存/查表 | Unicorn 采样 | 自写 | 只能标 `equivalent-on-samples` |

恒等式（`--bits 32` 实测 `proved=true`）：

| 式子 | 命令片段 |
| --- | --- |
| `x+y = (x^y)+2*(x&y)` | `--a "(x^y)+2*(x&y)" --b "x+y"` |
| `x-y = (x^(-y))+2*(x&(-y))` | `--a "(x^(-y))+2*(x&(-y))" --b "x-y"` |
| `x^y = (x\|y)-(x&y)` | `--a "(x\|y)-(x&y)" --b "x^y"` |
| `x^y = (x\|y)&~(x&y)` | `--a "(x\|y)&~(x&y)" --b "x^y"` |
| `~(x^y) = ~x ^ y` | `--a "~x^y" --b "~(x^y)"` |
| `-x = ~x+1` | `--a "~x+1" --b "-x"` |
| `x-y = x+~y+1` | `--a "x+~y+1" --b "x-y"` |
| `x&y = ~(~x \| ~y)` | `--a "~(~x\|~y)" --b "x&y"` |
| `(x>>1)<<1 = x&~1` | `--a "(x>>1)<<1" --b "x&~1"` |
| `~(x+y) = ~x-y` | `--a "~x-y" --b "~(x+y)"` |

恒真谓词（可直接剪）：`(x*(x+1))&1 == 0`、`(x*x-x)&1 == 0`、`x^x == 0`、`(x^1)&1 == ~x&1`。

## 7. 画布字段规范

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀 + 地址，如 `blk_4011A0_state0`，不用随机串 |
| `title` | 是 | 人读名，带 state 或语义（`平坦化块 state=3 (4012C0)`） |
| `kind` | 是 | 只用 `entity/data/analysis/group/finding/capability` |
| `original_name` | 块必填 | IDA 原名 `loc_4011A0` / `sub_401180`，供 Agent 复查 |
| `semantic_name` | 块必填 | 你起的名字，供人 review |
| `address` | 必填 | 绝对地址；PIE 标相对基址 |
| `raw_asm` | 必填 | 原始字节 + 助记符，**永不覆盖** |
| `cleaned_code` | 必填 | 化简/还原后的语句，与 `raw_asm` 逐块对应 |
| `extracted_data` | 有事实就填 | `[{label, value, note?}]`：state 映射、恒真结论、样本数 |
| `edge_label` | 有父节点必填 | 只用 `calls/extracts/decrypts/leads_to/verifies/refutes` |
| `evidence_path` | 建议 | `artifacts/xxx.json`，点开即核 |

## 8. 误报与坑

- 正常 MSVC PE 里函数间全是 `CC` 填充、`0F 1F 44 00 00` 对齐 nop：这两类归 `kind=padding`，不计入 `density`，别当花指令汇报。
- `E8 00 00 00 00` 在数据区/重定位区会大量撞出：先按 `section` 过滤，只认真 `.text`，且要看紧跟的 `pop`。
- `74 xx 75 yy` 两跳**异目标**时 fall-through 确实不可达（z 与 !z 覆盖全部分支），但这是真分支不是垃圾——先判谓词再剪。
- `7*y*y-1` 并不恒负（y≠0 时为正）：`truth-table --expr "(7*y*y-1)>>31&1" --bits 4 --sar` 一看就穿，别照抄论文结论。
- `>>` 语义要问清：`shr`（逻辑）与 `sar`（算术）在负数上结论相反，反编译里是 `sar` 时必须加 `--sar`。
- 比较运算优先级按 C（比 `&`/`^`/`|` 紧）：写谓词请显式加括号，如 `(x*x-x)==0`。
- `mba-check` 不支持 `/` 与 `%`：商/余数不是位运算，混淆器也几乎不用它们做 MBA；真遇到就把判据改写成位运算式。
- `z3` 大位宽含乘法常返回 `unknown`（20s 超时）：此时 `proved=false`，结论只能写「采样等价」。
- `cmov` 分发的块尾没有 imm：静态只能给候选边，别硬编顺序。
- 剪 BCF 时改边不删字节：删字节会让跳表里的绝对地址全部偏移。

## 9. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/junk_scan.json` | 花指令命中 + `nop_plan` + `next_actions` |
| `artifacts/state_map.json` | `state → 块首 → 后继 state`，DFS 顺序链 |
| `artifacts/mba_proof.json` | 每条化简的 `mba-check --json` 原始输出（含 `proved`） |
| `artifacts/unicorn_samples.tsv` | `输入 → 原式输出 → 化简式输出`，≥ 64 行 |
| 画布 | `样本 → 平坦化块群（折叠）→ 化简后函数` 的 `leads_to` 链 + `refutes` 节点 |
| 结论 | 一条命令 + 一段输出即可复现，不靠记忆 |
