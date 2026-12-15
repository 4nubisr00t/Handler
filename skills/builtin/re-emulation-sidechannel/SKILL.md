---
name: re-emulation-sidechannel
title: "异架构仿真与指令计数侧信道"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [qemu, unicorn, qiling, mips, arm, riscv, firmware, sidechannel, 指令计数, 仿真]
summary: "没板子就借 CPU 的嘴说话：qemu-user 把固件跑起来取现场，Unicorn 把校验函数剥成可 hook 的孤岛，再用 UC_HOOK_CODE 数指令——逐字节比较的校验器会把「正确前缀有多长」写成执行条数，最大值就是下一个字节；量不出 ≥5% 间隔就是噪声没压干净，不是结论。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb-multiarch, qemu-aarch64, qemu-mips, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, x64dbg-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "ARM64 固件无板子：qemu-aarch64 -g 1234 + gdb-multiarch 取到校验函数入口与入参寄存器，落到 Unicorn 后 UC_HOOK_CODE 计数，逐字节爆破 12 位得到 flag{Arm64_emul8}"
  - "MIPS 大端路由器固件：qemu-mips -L sysroot -strace 先看它读哪个文件，再用 helper.py gen-emu 生成骨架 map 固件基址，MMIO 兜底看到 0xB8000000 的读，确认校验在用户态后直接数指令"
---
# 异架构仿真与指令计数侧信道 (`re-emulation-sidechannel`)

> 一句话：**没有硬件不等于没有动态证据**。qemu-user 给你一个真 CPU，Unicorn 给你一个可单步、可计数、可重放的 CPU；指令计数侧信道把「比较到第几字节才失败」变成可测量的一维信号。
## 0. 起手三条命令（先跑，再读代码）

```bash
python3 scripts/helper.py gen-qemu-gdb --arch arm64 --bin ./fw.elf --port 1234 --json   # 两条命令直接执行
python3 scripts/helper.py gen-emu --arch arm64 --bin ./fw.elf --out emu.py && python emu.py
python3 scripts/helper.py sidechannel --demo --json                                     # 无样本也能验证侧信道链路
```

| 手上有什么 | 用什么 | 拿到什么 |
| --- | --- | --- |
| 完整 ELF + 能跑 qemu | qemu-user + gdb-multiarch | 真寄存器/真栈/真 syscall 序列 |
| 只有函数片段或代码段 dump | Unicorn 函数级 | 可控入参、可计数、可重放 |
| 有 rootfs 想要 libc/文件语义 | Qiling（装得上时） | `open/write` 真文件、动态库加载 |
| 校验器是逐字节比较 | 指令计数侧信道 | 明文，一位一位 |

判型先看一件事：**校验器失败时是不是"提前返回"**。逐字节 `if (in[i] != T[i]) return 0;` 才有计数信号；整段 `memcmp` + 单一 `return` 的分支在现代编译器里会被向量化，信号会塌成 0（第 4 节给了判据）。
## 1. 无硬件怎么动调：qemu-user 三种用法

```bash
qemu-aarch64 ./fw.elf                      # 1) 直接跑：先看它崩在哪、读哪个文件
qemu-aarch64 -strace ./fw.elf              # 2) syscall 轨迹：open/read/write 的参数与返回值
qemu-aarch64 -g 1234 -L /usr/aarch64-linux-gnu ./fw.elf    # 3) 起 gdbstub，停在入口等调试器
```

`-strace` 是零成本侦察：先确认它要 `/etc/config`、`/dev/mtd0` 还是 `argv[1]`，再决定要不要真调试。静态链接的样本 `-L` 可省；动态链接缺交叉库时必给 sysroot，否则报 `Could not open '/lib/ld-linux-aarch64.so.1'`。

gdb-multiarch 侧（`gen-qemu-gdb` 生成的就是这套）：

```bash
gdb-multiarch -q -nx -ex 'set architecture aarch64' -ex 'file ./fw.elf' \
              -ex 'target remote :1234' -ex 'info registers pc sp x0 x1 x8' \
              -ex 'x/8i $pc' -ex 'x/4gx $sp'
```

| 动作 | 命令 | 判读 |
| --- | --- | --- |
| 定架构 | `set architecture aarch64`（或 `arm` / `mips`） | 连上先看 `pc` 是否落在 `e_entry`，不对就是架构/端序选错 |
| 载符号 | `file ./fw.elf` | stripped 样本 `info functions` 为空是正常的，改用 `-strace` + 立即数特征定位 |
| 下断 | `b *0x400078` 或 `b *$pc+0x120` | 远程断点靠 gdbstub 写软件断点，自校验代码会读到 0xD4 陷阱 |
| 快照 | `info registers` + `x/4gx $sp` | 栈顶三条通常是 `argc/argv/envp`，函数级入口则是 LR 与保存寄存器 |
| 单步 | `stepi 8` / `x/4i $pc-8` | 换个架构先跟 8 条确认解码方向（ARM64 定长 4 字节，ARM 可能 thumb） |

sysroot 两种给法等价：命令行 `-L /usr/aarch64-linux-gnu`，或环境变量 `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`。判断缺库的硬信号是 qemu 打印 `Could not open`；此时别急着 `apt install`，先 `readelf -l ./fw.elf | grep interpreter` 确认它到底要哪个 loader。
## 2. Unicorn：三层，按需要往下切
### 2.1 裸片级（固件无 OS、寄存器直接对外设）
```python
uc.mem_map(0x400000, 0x400000); uc.mem_write(0x400000, fw)      # 固件基址，别用 0x1000 凑
uc.reg_write(UC_ARM64_REG_PC, 0x400000); uc.reg_write(UC_ARM64_REG_SP, 0x7FFF0000)
uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mmio)          # 外设落在未映射区 → 必挂
```
`UC_HOOK_MEM_UNMAPPED` 里做两件事：打印 `(方向, 地址, 宽度, pc)`，然后 `uc.mem_map(page, 0x1000)` 返 `True` 让流程继续。**MMIO 一定要打印**：固件多半先轮询 `0xB8000000` 之类的状态寄存器，看到地址就能对上 SoC 手册，比读反汇编快十倍。
### 2.2 函数级（只要一个校验函数，不要整个系统）
```python
# 只 map 需要的段 + 一段假栈，其余全不映射：越界访问立刻暴露
uc.mem_map(0x400000, 0x1000); uc.mem_write(0x400000, text)
uc.mem_map(0x7FFD0000, 0x20000); uc.reg_write(UC_ARM64_REG_SP, 0x7FFF0000)
uc.reg_write(UC_ARM64_REG_X0, 0x200000)                          # 入参：输入缓冲指针
```
函数级铁律：**返回值寄存器与栈必须自己摆好**。ARM64 入参 `x0..x7`、返回值 `x0`、第 9 个入参之后走栈；x86-64 `rdi/rsi/rdx/rcx/r8/r9`，返回值 `rax`；MIPS o32 `a0..a3`，返回值 `v0`。函数结尾 `ret` 会跳到 LR（ARM64 `x30`），把 LR 置 0 让它落到未映射区收尾，或直接塞一个"出口哨兵"页。
### 2.3 syscall 桩：三种架构三条路
```python
uc.hook_add(UC_HOOK_INTR, on_intr)     # ARM64/ARM/MIPS 的 svc/syscall 真触发这个
```
ARM64 的约定写死：**调用号在 `x8`，参数 `x0..x5`，返回值写回 `x0`**（`svc #0`）。`read=63 write=64 openat=56 exit=93 exit_group=94`。桩必须实现至少三个：

| nr | 实现要点 | 返回值 |
| --- | --- | --- |
| `write(64)` | `mem_read(buf, len)` 打到 stdout，越界读到 `-14` | 字节数 |
| `read(63)` | 把预备的输入写进 `buf`，不够补 0 | 字节数 |
| `exit(93)` | 记退出码 → `uc.emu_stop()` | 不写回 |

**两个实测坑（Unicorn 2.1.2）**：① ARM64 的 mode 必须写 `UC_MODE_ARM`，写 `UC_MODE_64` 直接 `UC_ERR_MODE`；② x86 系的 `int 0x80`/`syscall`/`sysenter` **不触发 `UC_HOOK_INTR`**，必须在 `UC_HOOK_CODE` 里匹配字节特征（`0F 05` / `CD 80` / `0F 34`）后手动 `pc += len`。`helper.py gen-emu` 已按架构把两条路都铺好。

`svc` 之后 PC 不会自动前进，桩里要自己 `pc += 4`，否则原地死循环跑到单步上限——症状是 `instructions=200000` 加 `pc` 不动。
## 3. Qiling：装得上就用，装不上就走 Unicorn 单干

```python
from qiling import Qiling
ql = Qiling(["/path/fw.elf"], rootfs="/path/rootfs/arm64")   # rootfs 里要有 /lib /usr/lib
ql.run()
ql.hook_address(lambda q: q.reg.read("x0"), 0x4007A0)         # 断点：读入参
ql.mem.read(0x200000, 16)                                      # 读缓冲
```
Qiling 值钱在**文件与动态库语义**：`open("/etc/passwd")` 会真去 rootfs 里找，`mmap`/`brk`/`libc` 版本问题它兜。代价是体积大、启动慢、跟 glibc 版本绑得紧。

降级判据：`import qiling` 失败、或 `ql.run()` 报 `No loader found` / `rootfs` 缺 libc、或样本根本不走 libc（裸片固件）→ 直接降级到第 2 节 Unicorn，别为了 Qiling 补 rootfs 补两小时。**降级不是妥协**：侧信道只需要「同一段代码 + 不同输入 + 可数指令」，Unicorn 全满足。
## 4. 指令计数侧信道
### 4.1 原理：把"比较到第几字节"变成可测量
```c
for (i = 0; i < n; i++)
    if (in[i] != target[i]) return 0;     // 逐字节比较，命中即继续
return 1;
```
正确前缀长 1 位 → 多跑一轮比较块（`ldrb/movz/cmp/b.ne` 4 条）。于是：**指令数 = f(正确前缀长度)，单调递增**。最大值对应的候选字节就是答案。这不是时序侧信道，不需要高精度计时器，指令计数天然可重放、零抖动。

失效条件（先排除再动手）：
- 编译器把它改成 `memcmp`/SIMD/位运算整段比较 → 计数与输入无关（信号 0）
- 校验前有长度检查且长度未知 → 先爆破长度，或从 `qemu -strace`/反汇编拿到期望长度
- 有随机化（canary、随机栈、时间种子）→ 同一输入两次计数不同，侧信道不成立
### 4.2 采集：三种计数器
```python
cnt = [0]
uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: cnt.__setitem__(0, cnt[0] + 1))   # Unicorn
```
Intel Pin 是第二条路（比 Python hook 快两个数量级，但要自己装）。*Pin 不预装，别假装有*：官网下载 `pin-3.x-gcc-linux.tar.gz`（`https://www.intel.com/content/www/us/en/developer/articles/tool/pin-a-dynamic-binary-instrumentation-tool.html`），解包后 `pin.exe -t <tool>.dll -- ./fw.elf`；自带例子 `inscount0` 直接输出指令数（`pin.exe -t source/tools/ManualExamples/obj-intel64/inscount0.dll -- ./fw.elf`，32 位换 `obj-ia32`）。判定口径：**以 Unicorn 的 `UC_HOOK_CODE` 计数为基线**，Pin 只在"真实进程里 Unicorn 化不了"时上。

gdb 也能数（慢但零依赖）：`dprintf` 每个循环体入口、或 `set $c=0` + `commands` 里 `set $c=$c+1`，最后 `p $c`。样本量上千就别用。
### 4.3 判定：曲线、间隔、噪声
| 判据 | 阈值 | 不满足时怎么办 |
| --- | --- | --- |
| 同输入重复 3 次 | 指令数**完全一致** | 有抖动 → 关 `ASLR`/`set disable-randomization on`、固定随机种子、换 Unicorn |
| 命中 vs 次优 | 相对间隔 **≥5%** | 挖深一层（改 hook 范围只数比较块）、加大 reps、或换 `--mode bit` |
| 曲线形状 | 随位置单调不减 | 中间塌陷 → 该位被 SIMD 合并，或前缀没锁定，回退重测上一字节 |
| 候选覆盖 | charset 必须含正确字节 | 全候选同数 → 大概率漏字符（工具会报 `分离=False`） |
| 末位 | 命中增益可能只有 +1 甚至反向 | 末位单独用**返回值**判（`x0=1` 成功 / `x0=0` 失败），或在模板尾部加一个已知固定字节当哨兵 |

噪声三件套写进脚本：**固定种子**（Unicorn 无随机，但 MIPS delay slot 与未初始化寄存器会漂，初始化所有用到的寄存器）、**重复 3 次取中位数**、**基线扣除**（基线 = 已确认前缀 + 该位放一个必定错的字节，差值才是这一位的边际成本）。
### 4.4 逐字节骨架
```python
def count(data):                                  # 一次仿真 = 一次测量
    return sc_run_once(arch, base, entry, blob, data, INPUT_ADDR, "X0", None, LIMIT)[0]

for pos in UNKNOWN:                               # 按位置从左到右，锁死已确认字节
    base_n = median([count(cur[:pos] + b"\x00" + cur[pos+1:]) for _ in range(3)])
    scored = [(median([count(cur[:pos] + bytes([c]) + cur[pos+1:]) for _ in range(3)]), c)
              for c in CHARSET]
    scored.sort(reverse=True)
    best, second = scored[0][0], scored[1][0]
    assert best == scored[0][0] and (best - second) / second >= 0.05, "分离度不足：查噪声/charset"
    cur[pos] = scored[0][1]
```
### 4.5 逐位骨架（校验器按位分支时才用，如 `bt`/`tst` + 逐位跳转）
```python
for pos in UNKNOWN:
    byte = 0
    for bit in range(7, -1, -1):
        c0 = median([count(cur[:pos] + bytes([byte]) + cur[pos+1:]) for _ in range(3)])
        c1 = median([count(cur[:pos] + bytes([byte | 1 << bit]) + cur[pos+1:]) for _ in range(3)])
        if c1 > c0: byte |= 1 << bit
    cur[pos] = byte
```
位模式对整字节 `cmp` 的校验器**无效**（8 个位全同数）：`helper.py sidechannel --mode bit` 会把 `count0==count1` 全相同翻译成"该样本是整字节比较"，直接回 `--mode byte`。
## 5. 画布沉淀：仿真现场 → 曲线 → 收敛

```python
canvas_upsert_node(node_id="emu_state_400078", title="仿真现场快照 0x400078", kind="data",
    summary="qemu -g 断在入口的真实寄存器：pc=0x400078 x0=0(输入指针) x8=93 sp=0x7e13..；这是 Unicorn 复刻的锚点。",
    parent_ids=["fw_aarch64_elf"], edge_label="extracts",
    original_name="sub_400078", semantic_name="emu_entry_snapshot", address="0x400078",
    raw_pseudocode="// qemu-aarch64 -g 1234 现场\npc=0x400078 x0=0x0 x8=0x5d sp=0x7e13075fe0b0",
    cleaned_code="int check(const char *in);   // x0 = in",
    raw_asm="E0 00 80 D2   mov x0, #7",
    extracted_data=[{"label": "input_reg", "value": "X0"},
                    {"label": "stack_top", "value": "0x7e13075fe0b0"},
                    {"label": "insn_count", "value": "63", "note": "输入 flag{demo_ok!} 时"}],
    evidence_path="artifacts/qemu_regs.txt")

canvas_upsert_node(node_id="sc_curve_400050", title="侧信道命中曲线（12 位）", kind="finding",
    summary="逐字节计数：32→36→40→…→63，每位命中比次优高 ≥7%，重复 3 次完全一致 → 逐字节比较成立。",
    parent_ids=["emu_state_400078"], edge_label="verifies",
    original_name="sub_400050", semantic_name="bytecmp_oracle", address="0x400050",
    raw_pseudocode="for (i=0;i<14;i++) if (in[i]!=T[i]) return 0; return 1;",
    cleaned_code="cnt = |{insn executed}|; argmax_c cnt(prefix + c) → next byte",
    raw_asm="02 30 40 39  3F 00 03 6B",
    extracted_data=[{"label": "positions", "value": "5..12"},
                    {"label": "gap_ratio_min", "value": "0.071"},
                    {"label": "recovered", "value": "flag{demo_ok!}"}],
    evidence_path="artifacts/sidechannel.json")

canvas_group_nodes(group_id="grp_emu_sidechannel", title="异架构仿真 + 指令计数侧信道（收敛）",
    summary="qemu 现场 → Unicorn 复刻 → 计数曲线 → 明文；三步计数一致（63/63/63）且返回值 x0=1，链路闭合。",
    member_ids=["emu_state_400078", "sc_curve_400050", "sc_final_4000e0"],
    parent_ids=["fw_aarch64_elf"], collapsed_default=True)
```
| 层 | kind | edge_label | 放什么 |
| --- | --- | --- | --- |
| 入口现场 | `data` | `extracts` | 寄存器、栈顶、段基址、`instructions=N` |
| 侧信道曲线 | `finding` | `verifies` | 位置→计数、gap、charset、reps |
| 收敛结论 | 并入 `group` | — | 曲线 + 验真 + 复跑一致性 |

`kind` 只取 `entity/data/analysis/group/finding/capability`；`edge_label` 只取 `calls/extracts/decrypts/leads_to/verifies/refutes`。仿真产物是**观测**，用 `data`/`finding`；真机复现成功才升级成 `group` 收敛节点，别把"跑通了"画成"验真了"。
## 6. 验收清单（硬指标）
- [ ] 同一输入重复 3 次，`instructions` **完全一致**（`hard_metrics.noise_free=true`），否则先解决抖动
- [ ] 命中字节计数比次优候选高 **≥5%**，且 ≥2 个候选间有明显间隔（不是三者挤在一起）
- [ ] 曲线随位置单调不减；出现回退就重测上一位，别硬往下推
- [ ] `charset` 含正确字节：全候选同数 = 漏字符，不是"样本无信号"
- [ ] syscall 桩覆盖 `read/write/exit` 三个，`svc` 后 PC 手动前进；x86 用字节特征截停
- [ ] 裸片级路径有 MMIO 打印（地址+宽度+pc），且能对上外设基址
- [ ] 侧信道结果回灌 `gen-emu` 生成的骨架，`instructions` 与侧信道最后一次测量**逐位相同**（交叉验真）
- [ ] 真机/规格书/固件内明文任一独立来源对上，才把 `finding` 并入 `group`
- [ ] 画布：`入口现场(data/extracts) → 曲线(finding/verifies) → 收敛(group)` 一条链可点开，证据路径可追
## 7. 坑表

| 症状 | 真因 | 处理 |
| --- | --- | --- |
| `UC_ERR_MODE` | ARM64 写了 `UC_MODE_64` | 改 `UC_MODE_ARM` |
| `instructions` 顶到上限、pc 不动 | `svc` 后没 `pc += 4` | INTR 桩里手动前进 |
| x86 的 `int 0x80` 被当空指令 | Unicorn 不触发 INTR | `UC_HOOK_CODE` 匹配 `CD 80`/`0F 05` |
| 计数与输入无关 | 编译器把比较向量化了 | 只 hook 比较块、或换更早的失败分支 |
| 所有候选同数 | charset 漏字符 / 前缀没锁 | 补 charset、回退上一位重测 |
| 末位增益 +1 或反向 | 成功出口比失败出口短 | 模板尾部加已知哨兵字节，或改用返回值判 |
| qemu 报 `Could not open /lib/ld-*` | 缺交叉 sysroot | `-L /usr/aarch64-linux-gnu` 或 `QEMU_LD_PREFIX` |
| gdb 连上但 pc 不对 | 架构/端序没设 | `set architecture mips` + `set endian big` |
| `--bin` 给了 Windows 盘符路径 | qemu/gdb 在 WSL 里跑 | 换成 `/mnt/g/...`；helper 会提示 |
## 8. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/qemu_regs.txt` | `qemu -g` + gdb 的寄存器/栈快照（复刻锚点） |
| `artifacts/trace_strace.txt` | `-strace` 原始输出（syscall 边界与文件依赖） |
| `artifacts/emu.py` | `gen-emu` 产物，能复跑并打印 `instructions=N` |
| `artifacts/sidechannel.json` | 曲线、gap、`hard_metrics`、`recovered` |
| 画布 | `入口现场(data/extracts) → 曲线(finding/verifies) → 收敛(group)` |
