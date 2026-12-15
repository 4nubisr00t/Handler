# 完整推演：OLLVM 平坦化 + BCF + MBA 的 check_flag

样本：`D:\ctf\obf.exe`（PE32+/x64，sha256 `3c7f9a...e21d`），目标是把 `check_flag` 还原成线性代码并证明化简没改语义。
所有 `canvas_*` 调用都是可直接复制的参数形态；`node_id` 用语义前缀 + 地址，不用随机串。

## Step 0 判型：先扫字节层，再开 IDA

```text
$ python3 scripts/helper.py junk-scan ./obf.exe --json
verdict      : junk-present      density=0.31%     hard_cases=4
by_pattern   : 多字节 nop 0F 1F 44 00 00 x612, 连续 CC 填充 x37, jmp $+2 (EB 00) x86,
               互补跳 jz/jnz（异目标）x19, call $+5 (getpc) x2
nop_plan     : 11 段（kind=junk 的命中合并后）
```

`.text` 里 `EB 00` 86 处、`74 xx 75 yy` 19 处，密度远高于编译器产物 → 字节层有花指令，但**先不改**：这 86 个 `EB 00` 有一半是分发器自己带的，改字节会打乱跳表。先拿到分发器结构。

```python
canvas_upsert_node(
    node_id="sample_obf_3c7f9a",
    title="样本根 obf.exe",
    summary="PE32+/x64；.text 密集 EB 00 与互补跳，EntryPoint 之前无壳段，判定为编译期 OLLVM+BCF 插桩而非加壳。",
    kind="entity",
    original_name="obf.exe",
    address="0x400000",
    extracted_data=[
        {"label": "sha256", "value": "3c7f9a...e21d"},
        {"label": "ImageBase", "value": "0x400000", "note": "非 PIE，全文地址可直接引用"},
        {"label": "junk density", "value": "0.31%", "note": "0F 1F 对齐 nop 已按 padding 剔除，不计密度"},
        {"label": "关键串", "value": "Wrong / Correct", "note": "xref 都落在 0x401180 一个函数里"},
    ],
    evidence_path="artifacts/junk_scan.json",
)
```

## Step 1 定位分发器：`while(1) + switch(state)`

```python
get_metadata()                       # imagebase=0x400000, arch=x86_64
get_xrefs_to(0x404010)               # "Correct" 串 → 唯一引用 0x401180
decompile_function(0x401180)         # 头部就是 while(1){ switch(state) }
disassemble_function(0x401180)       # 抓 state 写回与跳表
```

反编译骨架（IDA 9.3 原样，未整理）：

```c
while ( 1 ) {
    switch ( v7 ) {
      case 0:  v3 = sub_403100(); v7 = 1; break;
      case 1:  v4 = v3 ^ a2;  v7 = 2; break;
      ...
      case 6:  sub_403900(); v7 = 7; break;         /* 垃圾块 */
      case 8:  return 0;
      default: return 0xFFFFFFFF;
    }
}
```

反汇编里三件事一起确认：

```text
0x4011A0  mov  eax, [rbp-0x1C]        ; state 栈槽
0x4011A3  mov  [rbp-0x18], eax
0x4011A6  cmp  [rbp-0x18], 8          ; 上界 8 → 9 个块
0x4011AA  ja   0x401440               ; 越界 → default
0x4011AC  mov  ecx, [rbp-0x18]
0x4011AF  mov  rax, ds:0x404080[rcx*8]  ; 跳表，9 项，0x404080..0x4040C7
0x4011B7  jmp  rax
```

```python
get_xrefs_to(0x404080)               # 1 条：0x4011AF，确认只有这一个分发器用这张表
set_comment(0x4011AF, "OLLVM 跳表 base=0x404080, 9 entries, state@[rbp-0x1C]")
```

```python
canvas_upsert_node(
    node_id="fn_401180_ollvm",
    title="check_flag（平坦化后）",
    summary="while(1)+switch(state)；state 在 [rbp-0x1C]，跳表 0x404080 共 9 项，default 0x401440 返回 -1。",
    kind="analysis",
    original_name="sub_401180",
    semantic_name="check_flag_flattened",
    address="0x401180",
    raw_asm="8B 45 E4   mov eax,[rbp-0x1C]\n83 F8 08   cmp eax,8\n77 8E      ja 0x401440\n48 8B 04 CD 80 40 40 00  mov rax,[rcx*8+0x404080]",
    cleaned_code=(
        "for (;;) {\n"
        "    switch (state) {            // state@[rbp-0x1C]，9 个 case\n"
        "      ...                       // 真实块序见 state_map.json\n"
        "      default: return -1;       // 0x401440\n"
        "    }\n"
        "}"
    ),
    extracted_data=[
        {"label": "state 落点", "value": "[rbp-0x1C]", "note": "块尾均为 mov dword [rbp-0x1C], imm"},
        {"label": "跳表", "value": "0x404080", "note": "9 项 × 8B，唯一 xref 0x4011AF"},
        {"label": "上界", "value": "0x8", "note": "block 数 = 8 + 1 = 9"},
    ],
    evidence_path="artifacts/re-mcp/check_flag_flat.json",
)
```

## Step 2 按 state 常量还原真实块顺序

```bash
$ python3 scripts/helper.py --help >/dev/null   # 只用到 §1 的采集正则，脚本内联在下面
```

```python
import re
pat = re.compile(r"mov\s+(?:dword ptr\s+)?\[(?:rbp|ebp)([-+]0x[0-9a-fA-F]+)\],\s*([0-9a-fA-F]+)h?")
writes = []
for line in asm_text.splitlines():          # disassemble_function(0x401180) 的全文
    m = pat.search(line)
    if m and m.group(1) == "-0x1C":
        writes.append((line.split()[0], int(m.group(2), 16)))
print(writes)
```

```text
[('0x401200', 1), ('0x401240', 2), ('0x4012C0', 4), ('0x401300', 5),
 ('0x401340', 8), ('0x401380', 7), ('0x4013C0', 7)]
```

只抓到 7 条、且 `0x401280`（state2）不在列表里：它的块尾不是 imm 而是 `mov [rbp-0x1C], edx`——条件写回，正是 Step 3 要处理的那条假边。**写回不是纯 imm 的块就是 BCF 的落脚点**，这个空位本身就是线索。

配 `state → 块首` 映射（跳表 9 项逐项读）：

```text
state : 0       1       2       3       4       5       6       7       8
block : 401200  401240  401280  4012C0  401300  401340  401380  4013C0  401400
```

DFS 结果（`state=0` 出发，块尾 imm 当边）：

```text
0x401200 (state0) -> 1 -> 0x401240 -> 2 -> 0x401280 -> 3 -> 0x4012C0
-> 4 -> 0x401300 -> 5 -> 0x401340 -> 8 -> 0x401400 (ret 0)
```

结论：真实链是 `0→1→2→[运行时]→3→4→5→8`；`state 6 (0x401380)` 与 `state 7 (0x4013C0)` 不在链上（`7→7` 是自环），它们只由 Step 3 的不透明谓词进入，是垃圾块。DFS 能一次走完全部真块、剩下 2 个孤立，说明没有别的 `cmov` 间接边。

注意 `0x401400`（state8）是退出块，块尾没有 imm 写回，正则抓不到它——**没有写回的块通常是 return/exit，别当成漏抓**。

```python
for ea, st in [(0x401200, 1), (0x401240, 2), (0x4012C0, 4),
               (0x401300, 5), (0x401340, 8), (0x401400, 0xFFFFFFFF)]:
    set_comment(ea, "state 链: -> %s" % (hex(st) if st != 0xFFFFFFFF else "ret 0"))
set_comment(0x401280, "state 链: -> 3（条件写回，见 Step 3）")
rename_local_variable(0x401180, "v7", "ollvm_state")
decompile_function(0x401180)         # 复跑：case 标签变可读，v7 全变 ollvm_state
```

## Step 3 剪 BCF：谓词先证，再改边

state2 块的尾巴（`0x4012A8` 起）是一团算术 + 条件写回：

```c
v5 = (a2 * (a2 + 1)) & 1;
ollvm_state = 3;                      /* 0x4012B4  mov edx, 3   真后继 0x4012C0 */
if ( v5 != 0 ) ollvm_state = 6;       /* 0x4012BD  mov edx, 6   垃圾块 0x401380 */
```

```text
0x4012A8  8B 45 FC            mov  eax, [rbp-0x4]      ; a2
0x4012AB  8D 48 01            lea  ecx, [rax+1]
0x4012AE  0F AF C1            imul eax, ecx
0x4012B1  83 E0 01            and  eax, 1
0x4012B4  BA 03 00 00 00      mov  edx, 3
0x4012B9  85 C0               test eax, eax
0x4012BB  74 05               je   0x4012C2            ; eax==0 → 保持 3
0x4012BD  BA 06 00 00 00      mov  edx, 6            ; 永不到达
0x4012C2  89 55 E4            mov  [rbp-0x1C], edx
```

```text
$ python3 scripts/helper.py mba-check --a "(x*(x+1))&1" --b "0" --bits 32 --json
equivalent      : true
proved          : true
method          : sampling+z3
checked_samples : 100030
z3              : unsat - a != b 不可满足 → 两式位向量等价
```

`proved=true`（Z3 `unsat`）→ 谓词恒 0，`je` 必然跳走，`0x4012BD` 的 `mov edx, 6` 永远不执行。

```python
set_comment(0x4012A8, "BCF 恒真: (a2*(a2+1))&1 == 0 (mba-check proved=true, z3 unsat)")
set_comment(0x401380, "垃圾块 state6：跳表 0x404080[6] 的落点，代码里无直接引用")
get_xrefs_to(0x401380)                # 0 条代码 xref —— 引用只在跳表数据里
```

改边不删字节（跳表里全是绝对地址，删块会让整张表错位）：

```text
x64dbg-mcp: Assemble(address="0x4012BD", instruction="mov edx, 3")     # 两条路都写 3
```

改完 `0x4012BD` 的 5 字节立即数，长度不变，跳表、块偏移全部不动；`mov edx,6` 这条路径从此不存在，`state=6` 成为不可达块，可以从 CFG 里删掉。

```text
$ # 复跑前后对比（同一 IDB）
before: JUMPOUT=37  invalid=112  db 段=4   v7 分支=9
after : JUMPOUT=12  invalid=0    db 段=0   v7 分支=7
```

```python
canvas_upsert_node(
    node_id="bcf_4012A8",
    title="不透明谓词 (x*(x+1))&1 恒 0（state6 假边）",
    summary="谓词 Z3 证 unsat → je 必跳，mov edx,6 永不到达；改成立即数 3 后 state6 不可达，JUMPOUT 37→12。",
    kind="finding",
    parent_ids=["fn_401180_ollvm"],
    edge_label="refutes",
    address="0x4012A8",
    raw_asm="8B 45 FC   mov eax,[rbp-0x4]\n8D 48 01   lea ecx,[rax+1]\n0F AF C1   imul eax,ecx\n83 E0 01   and eax,1\nBA 03 00 00 00  mov edx,3\n85 C0      test eax,eax\n74 05      je  0x4012C2\nBA 06 00 00 00  mov edx,6",
    cleaned_code="// (a2*(a2+1))&1 ≡ 0  →  条件恒假，两种写回等价\nstate = 3;              // 原 mov edx,3 + 恒不成立的 mov edx,6",
    extracted_data=[
        {"label": "判定", "value": "恒 0", "note": "mba-check --bits 32, proved=true"},
        {"label": "剪枝", "value": "Assemble(0x4012BD, \"mov edx, 3\")", "note": "5 字节等长替换，块偏移与跳表不动"},
        {"label": "复验", "value": "JUMPOUT 37→12, invalid 112→0"},
        {"label": "垃圾块", "value": "0x401380 (state6) 仅由跳表 0x404080[6] 引用"},
    ],
    evidence_path="artifacts/mba_proof.json",
)
```

## Step 4 MBA 化简：Z3 证明 + Unicorn 复验

`0x401280`（state=2）里是一段膨胀算术：

```c
v10 = a2 ^ a3;
v11 = 2 * (a2 & a3);
v12 = v10 + v11 + a4 - a5;      /* 反编译里还散布着 (x^1)&1 之类的噪声子式 */
```

```text
$ python3 scripts/helper.py mba-check --a "(x^y)+2*(x&y)+z-w" --b "x+y+z-w" --bits 32 --json
equivalent      : true
proved          : true
method          : sampling+z3
checked_samples : 150685
z3              : unsat - a != b 不可满足 → 两式位向量等价
```

Z3 最小版（自己复现用）：

```python
from z3 import BitVec, Solver
x, y, z, w = (BitVec(v, 32) for v in "xyzw")
s = Solver(); s.add((x ^ y) + 2 * (x & y) + z - w != x + y + z - w)
print(s.check())        # unsat
```

证明归证明，还要证明**块级**语义没改：原块与化简块同输入各跑 64 组（含 0/全 1/最高位/随机）。

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RSP
import random

def run_block(blob, xv, yv, zv, wv):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x400000, 0x10000); uc.mem_map(0x700000, 0x10000)
    uc.mem_write(0x401280, blob)
    uc.reg_write(UC_X86_REG_RBP, 0x708000); uc.reg_write(UC_X86_REG_RSP, 0x708000)
    # 4 个入参按 32 位小端写栈槽 [rbp-0x4]..[rbp-0x10]
    for off, val in ((-0x4, xv), (-0x8, yv), (-0xC, zv), (-0x10, wv)):
        uc.mem_write(0x708000 + off, val.to_bytes(4, "little"))
    uc.emu_start(0x401280, 0x4012C0, count=64)
    return uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF

orig, simp = open("blk_401280.bin", "rb").read(), open("blk_401280_simp.bin", "rb").read()
rng, bad = random.Random(0xC0FFEE), 0
for i in range(64):
    args = (rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32))
    if run_block(orig, *args) != run_block(simp, *args):
        bad += 1
        print("MISMATCH", args)
print("samples=64 mismatch=%d" % bad)
```

```text
$ head -3 artifacts/unicorn_samples.tsv        # 列：x y z w | 原块 | 化简块
x          y          z          w          | orig       | simp
0x00000000 0x00000000 0x1F2E3D4C 0x00000000 | 0x1F2E3D4C | 0x1F2E3D4C
0xFFFFFFFF 0x00000001 0x00000000 0x00000002 | 0xFFFFFFFE | 0xFFFFFFFE
samples=64 mismatch=0
```

```python
canvas_upsert_node(
    node_id="blk_401280_state2",
    title="平坦化块 state=2 (401280) MBA 膨胀",
    summary="(x^y)+2*(x&y)+z-w 等价 x+y+z-w；Z3 unsat 证明 + 64 组 Unicorn 样本输出逐位一致。",
    kind="analysis",
    parent_ids=["fn_401180_ollvm"],
    edge_label="verifies",
    original_name="loc_401280",
    semantic_name="mix_input_state2",
    address="0x401280",
    raw_asm="33 D0      xor edx,eax\n23 C8      and ecx,eax\n8D 04 09   lea eax,[rcx+rcx]\n03 D0      add edx,eax\n2B D6      sub edx,esi",
    cleaned_code="state2_input = x + y + z - w;    // 原式 (x^y)+2*(x&y)+z-w，Z3 unsat 等价",
    extracted_data=[
        {"label": "原式", "value": "(x^y)+2*(x&y)+z-w"},
        {"label": "化简式", "value": "x+y+z-w"},
        {"label": "证明", "value": "z3 unsat", "note": "mba-check --bits 32, checked_samples=150685"},
        {"label": "块级复验", "value": "Unicorn 64 样本 mismatch=0"},
    ],
    evidence_path="artifacts/unicorn_samples.tsv",
)
```

## Step 5 画布收敛：块群折叠成一条链

```python
canvas_group_nodes(
    group_id="grp_401180_unflatten",
    title="check_flag 反平坦化（9 块 → 7 块）",
    summary="state 链 0→1→2→3→4→5→8；BCF 剪掉 state6/7 两条死边；state2 的 MBA 已证等价。"
            "复现：junk-scan 判型 → 扫 [rbp-0x1C] 写回建 state_map → mba-check 证谓词 → Unicorn 64 样本复验。",
    member_ids=["fn_401180_ollvm", "bcf_4012A8", "blk_401280_state2", "blk_401400_ret"],
    parent_ids=["sample_obf_3c7f9a"],
    collapsed_default=True,
)
```

折叠后画布只剩三层：`样本根` → `反平坦化（折叠）` → `还原后的线性函数`。要看证据就展开 `blk_401280_state2`：`raw_asm` 是原始字节，`cleaned_code` 是一行化简式，`extracted_data` 里有 `unsat` 与样本数——两条轨道永远并排。

退出块单独一个节点，方便后续 patch 对比：

```python
canvas_upsert_node(
    node_id="blk_401400_ret",
    title="退出块 state=8 (401400)",
    summary="唯一返回 0 的块；与 default 0x401440 的 return -1 成对，用于判断校验成败。",
    kind="analysis",
    parent_ids=["fn_401180_ollvm"],
    edge_label="leads_to",
    original_name="loc_401400",
    semantic_name="ret_ok",
    address="0x401400",
    raw_asm="31 C0      xor eax,eax\n5D         pop rbp\nC3         ret",
    cleaned_code="return 0;    // 校验通过",
    extracted_data=[{"label": "对照", "value": "0x401440 返回 -1", "note": "default 分支即失败"}],
)
```

## 复盘

| 阶段 | 耗时 | 结论 |
| --- | --- | --- |
| junk-scan 判型 | 4 min | 多字节 nop 与 CC 属 padding，不计密度；真花指令是 86 个 `EB 00` |
| 定位分发器 + 跳表 | 9 min | `state@[rbp-0x1C]`、9 项表、唯一 xref |
| 扫写回 + DFS 还原 | 12 min | 9 块里 7 块成链，state6/7 孤立 → 直接指向 BCF |
| 谓词证明 + 剪边 | 15 min | `(x*(x+1))&1` proved=true；JUMPOUT 37→12，invalid 112→0 |
| MBA 化简 + Unicorn | 18 min | Z3 unsat + 64 样本 mismatch=0，才敢写进 `cleaned_code` |
| 画布收敛 | 5 min | 1 个 group + 4 个节点，双轨并存 |

错路记录（写进画布，别写进脑子）：

1. 一上来把 86 个 `EB 00` 全改成 `90 90`，跳表偏移全错，反编译直接崩 —— 花指令必须晚于结构分析。
2. 按 `74 xx 75 yy` 的常见形态（同目标）去套 `74 05 75 05`，误判成"两跳同址"；实际 `junk-scan` 报的是「异目标」，fall-through 不可达的结论完全不同。
3. 曾把 `7*y*y-1` 当恒负直接剪边，`truth-table --expr "(7*y*y-1)>>31&1" --bits 4 --sar` 打出 `0x1` 行是 0 才发现它只在 y=0 时为负 —— 未证明的谓词一律不许剪。
