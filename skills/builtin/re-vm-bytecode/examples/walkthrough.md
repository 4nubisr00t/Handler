# Walkthrough：48 项 opcode 的自定义 VM，从 stat 到还原校验

样本：`./vm_runner`（ELF x86-64，非 PIE，stripped，18432 字节）
输入：`./bytecode.bin`（960 字节）经 `argv[1]` 读入后 `mmap(0x404100, 0x3C0, PROT_RWX)`
目标：跑通还原后的校验逻辑，求出 30 字节输入

## 1. `stat`：先判编码，别急着开 IDA

```bash
python3 scripts/helper.py stat ./bytecode.bin --top 12 --json > artifacts/vm_stat.json
```

```json
{"length": 960, "entropy": 7.6214, "distinct": 256, "low40_ratio": 0.5167,
 "filler": null,
 "guess": {"layout": "encrypted-or-compressed", "confidence": "high",
           "reason": "熵逼近 8 且低位字节占比低 → 统计之前先解密，别直接解码"}}
```

熵 7.62、256 个符号全满 → 明文不可能长这样。`objdump` 搜到 0x4011C7 的 `xor al,[rsi]; inc rsi`，`rsi` 指向 0x404020，8 字节 key = `8B 3C 5A 91 24 FF 00 6E`。用 Python 循环按 8 字节滚动解一次，写回 `bytecode.dec`：

```bash
python3 scripts/helper.py stat ./bytecode.dec --top 12
# entropy : 4.9871  distinct=94  low40=0.8431  high=0.0212
# guess   : variable-length (high) —— opcode 密集落在 0..0x3f，高位字节像立即数
```

`low40_ratio` 从 0.52 跳到 0.84 → 确认变长编码，opcode 大概率集中在 0..0x3f。

## 2. 定位 dispatcher：从入口摸到那张表

```python
get_metadata()                       # imagebase 0x400000, ET_EXEC，非 PIE → 地址可写死
get_entry_points()                   # 0x401080
get_callers(0x4011C0)                # [0x4012A0]：main 读文件后唯一调用者
get_xrefs_to(0x404060)               # [0x4011CF]：全二进制只有这一处读表
disassemble_function(0x4011C0)
```

```
0x4011C0  mov     rbx, [r15]              ; r15 = ctx，+0x00 是 VPC
0x4011C4  movzx   eax, byte ptr [rbx]
0x4011C7  xor     al, byte ptr [rsi]      ; 每字节先解密
0x4011C9  inc     rsi
0x4011CC  inc     rbx                     ; VPC 前进 1 → 字节流
0x4011CF  jmp     qword ptr [0x404060+rax*8]
```

三条判据同时成立：`rbx` 只被 `inc` 写、`rsi` 单调递增（key 游标）、`[0x404060+rax*8]` 是 8 字节绝对地址表 → dispatcher = 0x4011C0，表 = 0x404060，`table_kind=abs64`。

## 3. 静态提表：48 项，2 个反编译失败、3 个别名、2 个洞

按表项逐个 `decompile_function(handler)`：

- 46 项成功；`0x2b → 0x4018C0`、`0x33 → 0x401A40` 反编译出 `JUMPOUT`（handler 尾部被 IDA 当数据）→ 退 `disassemble_function`，手读 9 / 14 条指令
- 别名：`0x05 ≡ 0x00 → 0x4012E0`（push）、`0x22 ≡ 0x12 → 0x4015C0`（mov reg,imm32）、`0x3F ≡ 0x31 → 0x401C80`（ret）
- 洞：idx `0x08`、`0x2C` 为 NULL → 落到 0x401D00 打印 `bad opcode` 后 `exit(2)`

按起始地址排序取相邻差：最小 9 字节（`push reg`），最大 43 字节（`mov reg,imm32` 含边界检查）→ **长度不齐 = 变长指令**。落盘：

```json
{"dispatcher": "0x4011C0", "table": "0x404060", "table_kind": "abs64", "count": 48,
 "decrypt": {"kind": "rolling-xor", "key_addr": "0x404020", "key_len": 8},
 "entries": [
   {"opcode": 0,  "handler": "0x4012E0", "size": 9,  "operands": ["reg"]},
   {"opcode": 18, "handler": "0x4015C0", "size": 43, "operands": ["reg","imm32"]},
   {"opcode": 46, "handler": "0x401950", "size": 12, "operands": ["reg"], "notes": "疑似双 fetch"}]}
```

## 4. 两轮 trace：第一轮证伪"表是全的"，第二轮拿到 handler 热度

第一轮断在分发器出口，只回答"实际走了哪些 opcode"：

```gdb
set pagination off
set disable-randomization on
set logging file artifacts/trace1.txt
set logging on
dprintf *0x4011CF, "0x%lx op=0x%02x vpc=0x%lx\n", $pc, *(unsigned char*)$rbx, $rbx
run ./bytecode.bin
```

```bash
python3 scripts/helper.py trace-stat artifacts/trace1.txt --top 5 --json
# parsed=2048  unique_pcs=1  unique_opcodes=45  duplicate_pairs=2048
# opcode_hist: 0x12:31.4%  0x00:18.9%  0x10:11.2%  0x21:7.6%  0x2e:2.1%
# next_actions: 只有 1 个不同 pc → 采的是单点分发器，handler 内部未展开
```

结论三条：表里 48 项只有 45 个被执行；**`0x2e` 在 trace 里出现 43 次但我静态只给了 1 字节宽度**（`0x401950` 反编译只有 6 条指令、以 `ret` 收尾）→ 它是双 fetch 指令：先读 opcode，再读 1 字节内联操作数，handler 自己再跳回分发器。这正是"表对、宽度错"的典型错位。

第二轮把断点铺到 46 个 handler 入口（脚本从 `opcodes.json` 生成），得到 handler 级热度：

```bash
python3 scripts/helper.py trace-stat artifacts/trace2.txt --top 5
# hot handlers: 0x4015c0 643(31.4%)  0x4012e0 387(18.9%)  0x401340 229(11.2%)
# runs   : max=6 mean=1.71 → 无连续同 pc，说明 trace 没漏采
# top_transitions: 0x12 -> 0x12 187 次 → mov 后紧跟 mov，符合常量装载序列
```

`runs.max=6` 与变长判断互证：指令平均 2.6 字节，最长 43 字节，run 全落在短指令上。把 `0x2e` 的 `size` 从 1 改成 2、给 `0x2b`/`0x33` 补上从反汇编抄来的操作数后，表定稿。

## 5. 生成反汇编器：`unknown` 归零才算表对

映射表节选 9 项（定稿共 48 项，别名已合并到主 opcode）：

```json
{"endian": "le",
 "opcodes": {
   "0x00": {"mnemonic": "push", "operands": ["reg"]},
   "0x10": {"mnemonic": "rol",  "operands": ["reg", "imm8"]},
   "0x12": {"mnemonic": "mov",  "operands": ["reg", "imm32"]},
   "0x21": {"mnemonic": "cmp",  "operands": ["reg", "imm8"]},
   "0x2b": {"mnemonic": "xor",  "operands": ["reg", "reg"]},
   "0x2e": {"mnemonic": "movi", "operands": ["reg", "imm8"]},
   "0x31": {"mnemonic": "ret",  "operands": []},
   "0x40": {"mnemonic": "load", "operands": ["reg", "reg", "reg2nib"]},
   "0x1f": {"mnemonic": "jmp",  "operands": ["addr16"]}}}
```

```bash
python3 scripts/helper.py disasm ./bytecode.dec --map artifacts/opcodes.json --json > artifacts/disasm.json
# count=372  unknown=0  bytes_consumed=960  tail_bytes=0
```

`unknown=0` 且 `tail_bytes=0` 是硬门槛：两条有任一条不为 0，就回第 4 步补 trace，不要往下还原。

## 6. 还原校验逻辑

反汇编里定位 `cmp` 密集段（0x01D0~0x0250）：

> 节选里的 `[0x4040A0+i]` 是内存操作数的语义渲染（`mov` 的 mem 变体），其余字段与 `opcodes.json` 严格一致。

```
0x01d0  mov      v1, 0x0          ; i
0x01d6  mov      v2, 0x1e         ; len = 30
0x01dc  mov      v3, 0x0          ; acc
0x01e2  load     v4, v0, v1, v0   ; v4 = in[i]
0x01e6  rol      v3, 0x3          ; acc = rol8(acc,3)
0x01e9  xor      v3, v4           ; acc ^= in[i]
0x01ec  add      v3, [0x4040A8+i] ; + KEY[i & 7]
0x01f2  cmp      v3, [0x4040A0+i] ; == TARGET[i]
0x01f5  jmp      @0x0250          ; 不等 → 失败出口
```

即：`acc = rol8(acc,3) ^ in[i]; (acc + KEY[i%8]) & 0xff == TARGET[i]`。`acc` 跨轮依赖 → 逐字节穷举退化成整链搜索（256^30），**Z3 是唯一现实解**：

```python
from z3 import BitVec, Solver, sat
xs = [BitVec("x%d" % i, 8) for i in range(30)]
s, acc = Solver(), 0
for i in range(30):
    acc = ((acc << 3) | (acc >> 5)) & 0xFF if i else 0     # rol8，首次 acc=0
    acc = acc ^ xs[i]
    s.add((acc + KEY[i % 8]) & 0xFF == TARGET[i])
print(s.check())                                            # sat
print(bytes(s.model()[x].as_long() for x in xs))             # 30 字节
```

得到 `flag{vm_bytec0de_r3v_2024_ok!}`（30 字节），回灌 `./vm_runner bytecode.bin` 输出 `correct` → 还原链闭合。KEY/TARGET 都从 0x4040A0 起 dump，不是猜的。

## 7. 画布沉淀（真参数）

```python
canvas_upsert_node(node_id="vm_dispatch_4011C0", title="VM 分发器 vm_dispatch", kind="analysis",
    summary="fetch VPC 字节 → xor key 解密 → 表 0x404060 取 8 字节绝对地址 → jmp；48 项，无 VPC 上界检查。",
    parent_ids=["bin_401000"], edge_label="leads_to",
    original_name="sub_4011C0", semantic_name="vm_dispatch", address="0x4011C0",
    raw_pseudocode="v5 = *(_BYTE *)ctx->vpc ^ *ctx->key++; ctx->vpc++; jmp qword_404060[v5];",
    cleaned_code="op = *vpc++ ^ *key++; goto *handler_tbl[op];",
    raw_asm="0F B6 03 32 06 48 FF C6 48 FF C3 FF 24 C5 60 40 40 00",
    extracted_data=[{"label": "opcode_count", "value": "48"},
                    {"label": "decrypt", "value": "rolling-xor", "note": "key@0x404020 len=8"},
                    {"label": "vpc_reg", "value": "rbx", "note": "ctx+0x00"}],
    evidence_path="artifacts/dispatcher_4011C0.txt")

canvas_upsert_node(node_id="vm_opmap_404060", title="Opcode 映射表（48 项）", kind="data",
    summary="opcode→handler 绝对地址；3 个别名，2 个 NULL 陷阱项（0x08/0x2C → 0x401D00 bad opcode）。",
    parent_ids=["vm_dispatch_4011C0"], edge_label="extracts",
    original_name="qword_404060", semantic_name="opcode_map", address="0x404060",
    raw_pseudocode="qword_404060[0] = 0x4012E0; qword_404060[18] = 0x4015C0; ... /* 48 项 */",
    cleaned_code="static void *handler_tbl[48] = { [0x00]=0x4012E0, [0x12]=0x4015C0, [0x2E]=0x401950 };",
    raw_asm="E0 12 40 00 00 00 00 00  C0 15 40 00 00 00 00 00",
    extracted_data=[{"label": "entry_0x2e", "value": "0x401950", "note": "movi reg,imm8 双 fetch"},
                    {"label": "alias", "value": "0x05→0x00, 0x22→0x12, 0x3F→0x31"},
                    {"label": "entries", "value": "48"}],
    evidence_path="artifacts/opcodes.json")

canvas_upsert_node(node_id="vm_key_404020", title="字节码 rolling-xor key（8 字节）", kind="data",
    summary="fetch 后每字节 xor 一次，游标 rsi 单调递增，与 VPC 同步。",
    parent_ids=["vm_dispatch_4011C0"], edge_label="decrypts",
    original_name="unk_404020", semantic_name="bytecode_key", address="0x404020",
    raw_pseudocode="al = *vpc ^ byte_404020[key_off & 7]; key_off++;",
    cleaned_code="static const uint8_t bytecode_key[8] = {0x8B,0x3C,0x5A,0x91,0x24,0xFF,0x00,0x6E};",
    raw_asm="8B 3C 5A 91 24 FF 00 6E",
    extracted_data=[{"label": "key_len", "value": "8"}, {"label": "mode", "value": "rolling"}],
    evidence_path="artifacts/trace1.txt")

canvas_upsert_node(node_id="vm_check_401DC0", title="还原后校验逻辑 vm_check_input", kind="analysis",
    summary="30 轮：acc = rol8(acc,3) ^ in[i]；cmp (acc + KEY[i%8]) & 0xff, TARGET[i]；不等走失败出口。",
    parent_ids=["vm_opmap_404060"], edge_label="verifies",
    original_name="sub_401DC0", semantic_name="vm_check_input", address="0x401DC0",
    raw_pseudocode="v10 = rol8(v10, 3) ^ v4; if ( (v10 + KEYS[i & 7]) != TARGET[i] ) goto fail;",
    cleaned_code="acc = rol8(acc,3) ^ in[i]; require((acc + KEY[i % 8]) & 0xff == TARGET[i]);",
    raw_asm="C1 C3 03   rol ebx, 3",
    extracted_data=[{"label": "input_len", "value": "30"},
                    {"label": "target", "value": "0x4040A0", "note": "30 字节"},
                    {"label": "flag", "value": "flag{vm_bytec0de_r3v_2024_ok!}"}],
    evidence_path="artifacts/disasm.json")

canvas_upsert_node(node_id="find_401950_double_fetch", title="0x2E 是双 fetch 指令（静态宽度错判）", kind="finding",
    summary="静态按 1 字节宽解码会在 43 次执行后整体错位；trace 出现频率 2.1% 暴露此问题。",
    parent_ids=["vm_opmap_404060"], edge_label="verifies",
    original_name="sub_401950", semantic_name="op_movi_imm8", address="0x401950",
    raw_pseudocode="v3 = *vpc++; regs[a1] = v3; return;      // 少算 1 字节操作数",
    cleaned_code="movi vN, imm8   // 2 字节：opcode + 立即数", raw_asm="0F B6 03 48 FF C3 C3",
    extracted_data=[{"label": "actual_size", "value": "2", "note": "静态初判 1"}],
    evidence_path="artifacts/trace2.txt")

canvas_group_nodes(group_id="grp_vm_core", title="VM 核心：分发器 + 表 + key + 校验",
    summary="一条链走完：dispatcher 解密取址 → 表解析 → 校验逻辑还原 → flag。",
    member_ids=["vm_dispatch_4011C0", "vm_opmap_404060", "vm_key_404020", "vm_check_401DC0"],
    parent_ids=["bin_401000"], collapsed_default=True)

canvas_group_nodes(group_id="grp_handler_family", title="handler 家族（46 个有效项）",
    summary="按语义分族：常量装载 / 栈操作 / 算术位运算 / 控制流 / 内存访问 / 陷阱。",
    member_ids=["vm_opmap_404060", "find_401950_double_fetch"],
    parent_ids=["bin_401000"], collapsed_default=True)
```

## 8. 复盘

| 阶段 | 耗时 | 最值钱的一步 | 下次怎么更快 |
| --- | --- | --- | --- |
| stat 判型 | 2 min | `entropy 7.62` 直接判加密，省掉一轮瞎解码 | 见到 `high_bit_ratio` 高 + 无明文 opcode 就先找 key |
| 定位 dispatcher | 6 min | `get_xrefs_to(0x404060)` 只一处引用，一锤定音 | 先搜 `jmp qword [..+rax*8]` 再谈 switch |
| 静态提表 | 25 min | 相邻 handler 长度差直接给出"变长"结论 | 46 项批量 decompile 用脚本，别手点 |
| 动态 trace | 15 min | 第二轮 handler 断点把 `0x2e` 频率顶出来 | 首轮就该同时打 `$rbx` 与 `[rbx+1]`，宽度错位当场可见 |
| 反汇编器 | 10 min | `unknown=0` + `tail_bytes=0` 双门槛 | 表一改就重跑，别攒着 |
| 求解 | 20 min | 发现 `acc` 跨轮依赖，立刻弃穷举上 Z3 | 先读算式依赖关系再选手段 |

三个教训：

1. **静态表能"对"到 48 项却不"准"**：`0x2e` 宽度错了 1 字节，靠 trace 频率才抓出来。宽度必须由动态证据背书。
2. **别名不合并会多出假分支**：`0x05/0x22/0x3F` 三对别名若各建节点，还原图里会出现三个永远走不到的分支。
3. **断点击中率比断点数量重要**：第一轮 2048 行只覆盖 45 个 opcode，说明有 3 个只在别的输入路径上；要全覆盖就得换输入重采，而不是加断点。
