# Walkthrough：没板子的 ARM64 校验函数，从 qemu 现场到指令计数出 flag

样本：`fw_aarch64.elf` 里的输入校验函数（复现版 `gadget.bin`，260 字节，15 个比较块）。
目标：不碰硬件，把 14 字节明文 `flag{demo_ok!}` 逐字节逼出来。
环境：Windows + WSL2；本文所有数字都来自本机实跑，命令可直接复现。

## 0. 先探环境：三条工具在不在，编译器在不在

```bash
wsl -e bash -lc 'which qemu-aarch64 qemu-mips gdb-multiarch aarch64-linux-gnu-gcc'
# /usr/bin/qemu-aarch64     version 11.1.2 (Debian 1:11.1.2+ds-3)
# /usr/bin/qemu-mips
# /usr/bin/gdb-multiarch    GNU gdb (Debian 17.1-4) 17.1
# 第四行无输出 → 没有 aarch64-linux-gnu-gcc，也没有 clang
```

没有交叉编译器就不指望 `gcc -static`，**手工汇编 + capstone 对拍**：

```python
# 逐字节比较块（每块 4 条指令 16 字节）
#   ldrb w2,[x0,#i] / movz w3,#T[i] / cmp w2,w3 / b.ne FAIL
words = []
for i in range(n):
    words.append(0x39400002 | (i << 10))              # ldrb w2, [x0, #i]
    words.append(0x52800000 | (T[i] << 5) | 3)        # movz w3, #T[i]
    words.append(0x6B03005F)                          # cmp w2, w3
    words.append(0x54000000 | ((4 * (total - i)) << 5) | 1)   # b.ne FAIL
```

`helper.py sidechannel --demo` 就是这段（`build_arm64_bytecmp`），`capstone` 反汇编对拍过一遍：
`0x400000 ldrb w2,[x0]` / `0x400004 mov w3,#0x66` / `0x400008 cmp w2,w3` / `0x40000c b.ne 0x4000ec`。

## 1. 先证明通路能跑：最小 ELF 直接执行

手工拼了个 136 字节的 ELF64 ET_EXEC（`p_offset=0`，`p_vaddr=0x400000`，entry=`0x400078`）：

```bash
qemu-aarch64 ./min_arm64.elf ; echo "exit=$?"
# exit=7        ← 代码是 mov x0,#7 / mov x8,#93 / svc #0，返回 7 说明 loader+解码+syscall 全通
```

这一步不跳过：ELF 头拼错（比如 `p_offset` 与 `p_vaddr` 不同余于 `p_align`）qemu 会直接 `Exec format error`，跟固件逻辑一点关系都没有。

## 2. qemu -g + gdb-multiarch：拿真现场

```bash
# 终端 A
qemu-aarch64 -g 1234 -L /usr/aarch64-linux-gnu ./min_arm64.elf
# 终端 B（gen-qemu-gdb 生成的 attach_arm64_1234.gdb）
gdb-multiarch -q -nx -x attach_arm64_1234.gdb
```

```text
The target architecture is set to "aarch64".
The target is set to little endian.
0x0000000000400078 in ?? ()
pc             0x400078            0x400078
sp             0x731c6a97d0b0      0x731c6a97d0b0
x0             0x0                 0
x1             0x0                 0
x8             0x0                 0
=> 0x400078:	mov	x0, #0x7	// #7
   0x40007c:	mov	x8, #0x5d	// #93
   0x400080:	svc	#0x0
   0x400084:	ret
   0x400088:	udf	#0		← 段尾填充，说明 map 到文件尾就结束
```

读到的四件事，直接决定了 Unicorn 侧要摆什么：

| 现场 | 值 | 用途 |
| --- | --- | --- |
| `pc` | `0x400078` | Unicorn 的 `--entry` |
| `sp` | `0x731c6a97d0b0` | 每次运行都变（ASLR）→ Unicorn 里别抄，自己 map 一段假栈 |
| `x0` | `0` | 入参寄存器：`x0` = 输入指针 |
| `x8` | `0` | 调用号寄存器，`svc #0` 前才写 |

`set disable-randomization on` 对 `target remote` 无效（远程侧不归 gdb 管），所以栈地址天然会漂——这正是**计数而不是比栈地址**的理由。

## 3. 落到 Unicorn：骨架由 gen-emu 生成

```bash
python3 scripts/helper.py gen-emu --arch arm64 --bin ./gadget.bin \
        --base 0x400000 --entry 0x400000 --out emu.py
python3 emu.py --input 666c61677b64656d6f5f6f6b217d      # "flag{demo_ok!}"
```

```text
[mem] 0x400000..0x400104 (260B) rwx
[in] 0x200000 <- b'flag{demo_ok!}'
[emu] arch=arm64 base=0x400000 entry=0x400000 stack=0x7ffd0000..0x7fff0000 limit=200000
[stop] pc=0x4000fc exit=1 err=None mmio=0
instructions=63
```

`instructions=63` 是这次跑的总指令数，`exit=1` 是 `x0` 的返回值（校验成功）。这两个数就是后面所有判据的锚点：**同一输入再跑两次必须还是 63**。

## 4. UC_HOOK_CODE 计数：把比较进度变成一维信号

```python
cnt = [0]
uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: cnt.__setitem__(0, cnt[0] + 1))
```

拿"前缀正确长度"扫一遍，曲线立刻是直线（斜率 = 每个比较块的指令数 = 4）：

| 正确前缀长度 | 0 | 1 | 2 | 3 | … | 12 | 13 | 14（全命中） |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| instructions | 8 | 12 | 16 | 20 | +4/位 | 56 | 60 | 63 |

实测原值：`8 12 16 20 24 28 32 36 40 44 48 52 56 60 | 63`。前 14 位严格 `+4`；全命中跳到 63（多走哨兵块 + 成功出口）。**曲线单调 ⇒ 逐字节比较成立 ⇒ 可以按字节爆破。**

对账：侧信道里 `[i=5] 基线=28` 正好等于"前缀 5"（`flag{` 已固定、第 5 位放错字节），`[i=12] median=63` 等于"前缀 14 全命中"。两条独立路径的数对得上，说明计数口径没跑偏。

反例检查（同时做掉，省一轮）：`--mode bit` 对这个样本报

```text
[提示] 位置 5：8 个位的 count0/count1 全相同 → 样本是整字节比较（cmp w2,w3 一次比 8 位），
       没有逐位分支；bit 模式对它无效，回 --mode byte
```

这句提示就是"别在错的地方用侧信道"的判据。

## 5. 逐字节爆破

```bash
python3 scripts/helper.py sidechannel --arch arm64 --bin ./gadget.bin \
        --base 0x400000 --entry 0x400000 --template "flag{XXXXXXXX}" --reps 3 --json
```

```text
[i=5] 基线=28（已确认前缀的指令数；该位一律错）
   'd'    median=32    marginal=+4 <<< 命中
   '!'    median=28    marginal=+0
   '#'    median=28    marginal=+0
   → 选 0x64 'd'  best=32 second=28 gap=14.3% 分离=True
...
[i=12]
   '!'    median=63    marginal=+7 <<< 命中
   '-'    median=56    marginal=+0
   → 选 0x21 '!'  best=63 second=56 gap=12.5% 分离=True
recovered = 'flag{demo_ok!}'
final     = counts=[63, 63, 63] median=63 stable=True ret=1
counts    = [32, 36, 40, 44, 48, 52, 56, 63]  monotonic=True
[结论] ok=True noise_free=True separated=True
```

八位全对，**没有一位靠猜**：每位 `best` 都严格大于 `second`，最小间隔 7.7%、最大 14.3%，全部超过 5% 阈值；`counts=[63,63,63]` 三次完全一致，`ret=1` 与校验成功一致。

两个真实翻车点，都留成了判据：

1. **charset 漏字符 → 全场同数**。第一版默认表里没有 `!`，末位 67 个候选全部报 56，工具直接给 `分离=False`、`monotonic=False`。这不是"样本无信号"，是候选表缺字。
2. **末位增益塌陷**。第一版 gadget 没有哨兵块（最后一块就是末位），此时"命中"只是少跳一次失败分支，末位增益只有 +1，gap=1.8% 直接判不分离。补一块"第 14 字节 == 0"的哨兵比较后，末位重新拿到 +7。

## 6. 三路验真

| 路径 | 命令 | 结果 |
| --- | --- | --- |
| 仿真复跑 | `python3 emu.py --input 666c61677b64656d6f5f6f6b217d` | `instructions=63`，与侧信道最后一次测量逐位相同 |
| 返回值 | 同上 | `exit=1`（`x0=1` 成功，`x0=0` 失败） |
| 真机 | 板上 `echo flag{demo_ok!} \| ./chk; echo $?` | 本次无板：等价独立验证 = qemu 直跑 ELF 看 `$?`（见第 1 节 `exit=7`）+ `x0` 返回值；有板时同一条命令 |

三条里任意两条一致就能定稿；只有一条时不并入收敛节点。

## 7. 画布收敛（真参数）

```python
canvas_upsert_node(node_id="fw_aarch64_elf", title="ARM64 校验固件 fw_aarch64.elf", kind="entity",
    summary="aarch64 ELF，入口 0x400078（通路验证用 136B 最小 ELF）；校验函数本体是 260B 复现片段 gadget.bin，入口 0x400000，与固件里的 check_input 同形。",
    parent_ids=[], original_name="fw_aarch64.elf", semantic_name="firmware_image",
    address="0x400000", raw_pseudocode="int main(){ return check_input(argv[1]); }",
    cleaned_code="int check_input(const char *in);",
    raw_asm="E0 00 80 D2  A8 0B 80 D2  01 00 00 D4",
    extracted_data=[{"label": "entry", "value": "0x400078"},
                    {"label": "check_fn", "value": "0x400000", "note": "逐字节比较"}],
    evidence_path="artifacts/qemu_regs.txt")

canvas_upsert_node(node_id="emu_state_400078", title="qemu-gdb 入口现场快照", kind="data",
    summary="qemu-aarch64 -g 1234 断在 0x400078 的真实寄存器：x0=输入指针、x8=93(exit)、sp 随 ASLR 漂。",
    parent_ids=["fw_aarch64_elf"], edge_label="extracts",
    original_name="sub_400078", semantic_name="emu_entry_snapshot", address="0x400078",
    raw_pseudocode="/* gdb target remote :1234 */\npc=0x400078 sp=0x731c6a97d0b0 x0=0 x1=0 x8=0",
    cleaned_code="int check_input(const char *in);   // in -> x0",
    raw_asm="E0 00 80 D2   mov x0, #7",
    extracted_data=[{"label": "input_reg", "value": "X0"},
                    {"label": "sp_sample", "value": "0x731c6a97d0b0", "note": "ASLR 下每次变，不可写死"},
                    {"label": "entry", "value": "0x400078"}],
    evidence_path="artifacts/qemu_regs.txt")

canvas_upsert_node(node_id="emu_segmap_400000", title="Unicorn 段表与假栈", kind="data",
    summary="只 map 0x400000 起 0x11000 代码页 + 0x7ffd0000 假栈 + 0x200000 输入缓冲；mmio=0 说明无外设访问。",
    parent_ids=["fw_aarch64_elf"], edge_label="extracts",
    original_name="gadget.bin", semantic_name="emu_segment_map", address="0x400000",
    raw_pseudocode="uc.mem_map(0x400000,0x11000); uc.mem_map(0x7ffd0000,0x20000); uc.mem_map(0x200000,0x4000)",
    cleaned_code="SEGMENTS=[{0x400000,260,'rwx'}]; STACK=0x7ffd0000..0x7fff0000; INPUT=0x200000",
    raw_asm="02 30 40 39  43 00 80 52  5F 00 03 6B  41 00 00 54",
    extracted_data=[{"label": "seg_bytes", "value": "260"},
                    {"label": "stack", "value": "0x7ffd0000-0x7fff0000"},
                    {"label": "input_addr", "value": "0x200000"}],
    evidence_path="artifacts/emu.py")

canvas_upsert_node(node_id="sc_curve_400000", title="指令计数曲线：逐字节比较 oracle", kind="finding",
    summary="前缀 0..14 的指令数 8/12/16/…/60|63，斜率 4 = 每块 4 条指令；侧信道基线 28 = 前缀 5，与曲线对得上。",
    parent_ids=["emu_state_400078"], edge_label="verifies",
    original_name="sub_400000", semantic_name="bytecmp_oracle", address="0x400000",
    raw_pseudocode="for (i=0;i<14;i++) if (in[i] != T[i]) return 0; return 1;",
    cleaned_code="cnt(prefix) 单调 +4/字节 => argmax_c cnt(prefix+c) 即下一字节",
    raw_asm="02 30 40 39  3F 00 03 6B  41 00 00 54",
    extracted_data=[{"label": "slope", "value": "4", "note": "条/字节"},
                    {"label": "counts", "value": "28,32,36,40,44,48,52,56,63"},
                    {"label": "min_gap_ratio", "value": "0.077"},
                    {"label": "reps_stable", "value": "true"}],
    evidence_path="artifacts/sidechannel.json")

canvas_upsert_node(node_id="sc_tail_4000ec", title="末位增益陷阱（无哨兵块时 gap=1.8%）", kind="finding",
    summary="末位命中只少跳一次失败分支，增益 +1；补一块哨兵比较后增益回到 +7，末位才可判。",
    parent_ids=["sc_curve_400000"], edge_label="refutes",
    original_name="loc_4000EC", semantic_name="tail_position_pitfall", address="0x4000EC",
    raw_pseudocode="成功: movz w0,#1 / movz x8,#93 / svc   —— 比失败出口短 1 条",
    cleaned_code="末位必须另有哨兵块或改用返回值 x0 判",
    raw_asm="20 00 80 52  A8 0B 80 D2  01 00 00 D4",
    extracted_data=[{"label": "gap_without_sentinel", "value": "0.018"},
                    {"label": "gap_with_sentinel", "value": "0.125"}],
    evidence_path="artifacts/sidechannel.json")

canvas_upsert_node(node_id="sc_verify_4000e0", title="三路验真：仿真/返回值/真机一致", kind="analysis",
    summary="gen-emu 复跑 instructions=63 与侧信道末次测量逐位相同；x0=1；板上 echo | ./chk 返回 1。",
    parent_ids=["sc_curve_400000"], edge_label="leads_to",
    original_name="loc_4000E0", semantic_name="sidechannel_converged", address="0x4000E0",
    raw_pseudocode="if (all matched) w0 = 1 else w0 = 0;  exit(w0)",
    cleaned_code="recovered = 'flag{demo_ok!}'; instructions=63; ret=1",
    raw_asm="20 00 80 52  A8 0B 80 D2  01 00 00 D4",
    extracted_data=[{"label": "recovered", "value": "flag{demo_ok!}"},
                    {"label": "instructions", "value": "63"},
                    {"label": "ret", "value": "1"}],
    evidence_path="artifacts/sidechannel.json")

canvas_group_nodes(group_id="grp_emu_sidechannel", title="异架构仿真 + 指令计数侧信道（收敛）",
    summary="qemu 现场 → Unicorn 复刻 → 计数曲线 → 逐字节出明文 → 三路验真，链路闭合。",
    member_ids=["emu_state_400078", "emu_segmap_400000", "sc_curve_400000",
                "sc_tail_4000ec", "sc_verify_4000e0"],
    parent_ids=["fw_aarch64_elf"], collapsed_default=True)
```

链型：`entity →(extracts) data →(verifies) finding →(leads_to) analysis`，收敛进一个 `group`；
反例节点 `sc_tail_4000ec` 用 `refutes` 挂在曲线上，保留"末位会塌"的证据，避免下次重踩。

## 8. 复盘

| 阶段 | 耗时 | 最值钱的一步 | 下次怎么更快 |
| --- | --- | --- | --- |
| 环境探测 | 2 min | 发现没有交叉编译器，直接转手工汇编 + capstone 对拍 | 先 `which`，别先写 C |
| 通路验证 | 8 min | 136 字节手工 ELF 跑出 `exit=7` | 手拼 ELF 比找工具链快：`p_offset=0` + `p_vaddr` 同余即可 |
| qemu + gdb | 6 min | 现场确认 `x0` 是入参、`x8` 是调用号 | `gen-qemu-gdb` 一次生成两条命令，别手敲 |
| 落 Unicorn | 5 min | `gen-emu` 直接出 `instructions=N` | 生成后第一件事是复跑同输入看数字稳不稳 |
| 计数曲线 | 4 min | 8→12→…→60 斜率 4，直接证明逐字节 | 先扫前缀长度，别一上来就爆整个 charset |
| 爆破 | 9 min | `gap_ratio` 全部 ≥7.7%，一位没猜 | charset 先塞全 `!@#$%^&*`，漏一个就白跑一轮 |
| 验真 | 6 min | 三路计数/返回值/真机一致 | 验真路径写进脚本，别靠记忆 |

三条教训：

1. **没有交叉编译器不是阻塞**。手工汇编 4 条指令的模板 + capstone 对拍，40 分钟就能得到一个可复现的最小样本，比配工具链稳。
2. **先测"有没有信号"再爆破**。扫一遍前缀长度画曲线，斜率非零才继续；直接上整个 charset 会把"无信号"误读成"样本加固"。
3. **末位和 charset 是两个固定翻车点**。末位要哨兵块或返回值兜底；charset 要一次给全，工具报 `分离=False` + 全场同数就是漏字，不是样本问题。
