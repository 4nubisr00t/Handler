---
name: pwn-cross-arch-mips-arm
title: "跨架构 Pwn：AArch64/MIPS/RISC-V"
category: binary-pwn
stages: [recon, exploitation, verification]
triggers: [cross-arch, aarch64, arm32, mips, riscv, qemu-user, gdb-multiarch, delay-slot, thumb, endian]
summary: "e_machine/e_flags/端序先定运行时口径，再用 qemu-user + gdb-multiarch 把偏移和链子落成实测数字；AArch64 的 x30 与 16 字节栈对齐、MIPS 的 delay slot 与 I-Cache、ARM 的 Thumb 位、RISC-V 的 2 字节 gadget 边界，任何一格算错链子就整条错位。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, qemu-user, gdb-multiarch, qemu-aarch64, qemu-mipsel, ROPgadget, readelf, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对一个手搓的 AArch64 静态 ELF（0x400078 入口，vuln 帧 0x30、buf=sp+0x10、read(0,buf,0x200)）：cyclic 实测 x29 偏移 0x20、x30 偏移 0x28，且链子落点不是 x30+8 而是 buf+0x50（`ldp x29,x30,[sp],#0x30` 把 sp 一次推了 0x30）；最终 openat/read/write 三段 ORW 打出 flag{aarch64_x30_postindex_0x50}"
  - "对一个 mipsel o32 的 busybox 风格目标：identify 判出 EI_DATA=big→qemu-mips、-L /usr/mips-linux-gnu、gdb `set architecture mips`；ROP 链按 8 字节一格（gadget + delay slot）排，$ra 覆盖后先执行 delay slot 里的 nop 才真正跳"
---

# 跨架构 Pwn：ARM/AArch64/MIPS/RISC-V 落地 (`pwn-cross-arch-mips-arm`)

> 一句话：**先让二进制在 qemu-user 里真的跑起来，再谈偏移。** `e_machine` + `EI_DATA` + `e_flags` 决定你手上是哪个 ABI、要不要交叉 sysroot、payload 该按哪种粒度打包；这三件没定，后面的 cyclic 和 gadget 全是废数。

## 0. 判据表：现在能不能往下走

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| 只知道"这是 ARM 的题" | ✗ | `EI_CLASS`（32/64）、`EI_DATA`（armeb 大端？）、`e_flags`（EABI 版本 + ABI_FLOAT） |
| 有 `readelf -h` 输出但没跑起来 | ✗ | `qemu-<arch> -L <libroot>` 跑通的证据（至少打印一行 banner） |
| qemu 报 `No such file or directory`（文件明明在） | ✗ | 缺 `-L`：动态链接目标找不到 `ld.so`，不是路径写错 |
| 目标跑起来了，gdb attach 后反汇编是乱码 | ✗ | `set architecture` / `set endian` 没对齐；MIPS 大端最常踩 |
| 有 cyclic 崩点但 `$pc`/`x30`/`$ra` 值对不上 pattern | ✗ | 崩的可能是调用者帧，或 MIPS delay slot 吃掉了第一格 |
| 偏移 + 控流点 + gadget 缺口全部实测 | ✓ | — |
| ROP 打通但 `svc`/`syscall` 后没回显 | ✗ | 静态目标里没有 libc：execve("/bin/sh") 在 qemu 下多半失败，改 ORW |
| 静态目标上还在算 libc base | ✗ | 无 `PT_INTERP` 就没有 libc 可泄露，回 §2.4 |

判定口径写死：**架构口径来自 ELF 结构，偏移来自 qemu+gdb 实测，gadget 来自真实反汇编。** 三者任一为"猜"，退回 §1。

## 1. 起手：先定运行时口径，再开 IDA

```bash
python3 scripts/helper.py identify --elf ./busybox-mipsel        # 架构/端序/e_flags/ABI/qemu 名/gdb arch/库根
python3 scripts/helper.py qemu-cmd --elf ./bin --port 1234 --lib /usr/mips-linux-gnu --strace --gdb-script --out t.gdb
qemu-mipsel -L /usr/mips-linux-gnu ./busybox-mipsel              # 能打出 banner 才算"跑起来了"
```

`identify` 出的是**可复核的结构事实**，不是猜测：`e_machine`（40 ARM / 183 AArch64 / 8 MIPS / 243 RISC-V / 3 i386 / 62 x86-64）、`EI_CLASS`（ELF32/64）、`EI_DATA`（大端 MIPS 在路由器固件里极常见）、`e_flags` 拆解（ARM 的 EABI 版本 + `ABI_FLOAT` 决定 armhf/armel；MIPS 的 `EF_MIPS_ARCH` 位决定 MIPS32/MIPS64 与 o32/n32/n64）、`PT_INTERP` 在不在（静态还是动态）。

### 1.1 静态怎么认
`readelf -h` 看 `Flags` 那一行最容易漏：ARM 的 `0x5000400` = EABI5 + hard-float；MIPS 的 `0x70001001` = MIPS64 + o32 + CPIC。`readelf -l` 里没有 `INTERP` 段就是静态链接——**静态意味着没有 libc 可泄露，攻击路线直接从 ret2libc 掉到 syscall ORW。**

### 1.2 动态怎么证
qemu-user 起来之后第一件事不是打 payload，是 `-strace` 观察 syscall 序列：`read(0,buf,0x200)` 的行号一旦出现，说明你已经走到漏洞点，偏移的"可信度"从纸面升到现场。

### 1.3 数字怎么记
记三行：`qemu 命令（含 -L）`、`gdb 的 set architecture + set endian`、`libroot 是否存在`。这三行在任何一次复现里都必须一字不差，否则"昨天能打通"会变成玄学。

## 2. AArch64：x30 是返回地址，sp 必须 16 字节对齐

### 2.1 静态怎么认
函数尾部一定是 `ldp x29, x30, [sp], #0x10 ; ret` 或 `ldp x29, x30, [sp], #0x30 ; ret`。`ret` 等价于 `br x30`——**它不从栈上取地址**。这是 AArch64 与 x86 最大的思维差：x86 的 `ret` 是 `pop rip`，AArch64 的 `ret` 是 `br x30`，栈只是数据，x30 才是下一跳。

### 2.2 动态怎么证
```bash
qemu-aarch64 -g 1234 ./aarch64_rop &            # 阻塞等 gdb
gdb-multiarch -q ./aarch64_rop -ex 'set architecture aarch64' \
  -ex 'set sysroot /usr/aarch64-linux-gnu' -ex 'target remote :1234' \
  -ex 'b *0x4000c0' -ex 'c' -ex 'info registers x0 x1 x8 x30 sp' -ex 'x/12gx $sp'
```
两条都必须显式给：`set architecture`（qemu stub 不带架构描述）与 `set sysroot`（动态目标要它才能把 `ld.so` 的符号对到正确的根；静态目标给 `.` 也行，但留空会让 `info sharedlibrary` 报错）。
断点一律 `b *0x...`：qemu-user 侧没有可供 gdb 解析的符号上下文，`b main` 在 remote 模式下经常 settle 到错误地址。大端目标还要 `set endian big`，否则反汇编整段错位。

### 2.3 数字怎么记
偏移公式必须写成 `ret_off = (vuln_frame + 8) - buf_off`，并注明"这是**调用者**的 saved x30"：帧里 saved x29/x30 在 `[sp+0]`/`[sp+8]`，缓冲区在 `sp+0x10` 之后，所以前向溢出先踩到的是**上一层**的返回地址。

链子落点单算一格：`ldp x29,x30,[sp],#0x30` 会一次性把 sp 推 0x30，因此 epilogue 之后 sp 落在 `buf + (vuln_frame + caller_frame - buf_off)`，不是 `x30 槽位 + 8`。

### 2.4 对齐：一条 `stp` 就能让你怀疑人生
AAPCS64 要求 sp 全程 16 字节对齐。差 8 字节时 `stp x29, x30, [sp, #-0x10]!` 触发 **alignment fault**，在 Linux 上报的是 `SIGBUS` 而不是 `SIGSEGV`，现象是"payload 明明对，一进去就炸，gdb 里连栈都没变"。修法只有两个：链首补一格 8 字节占位，或用 `ldp`（不写内存）替代 `stp` 做跳板。

## 3. ARM32：Thumb 位与 `pop {r0, pc}`

### 3.1 静态怎么认
`bx`/`blx` 的目标地址最低位 = 1 表示"按 Thumb 解释"。所以 `e_entry & 1` 是 ARM 二进制最廉价的一条元信息：`identify` 会直接告诉你入口是不是 Thumb。函数 epilogue 常见 `pop {r4, pc}`——`pc` 可以被 pop 直接覆盖，这是 ARM32 比 AArch64 好打的地方。

### 3.2 动态怎么证
`gdb-multiarch -ex 'set architecture arm'`，`x/10i $pc` 看反汇编是 4 字节还是 2 字节指令流；`info registers cpsr` 的 `T` 位（bit5）为 1 即 Thumb 状态。

### 3.3 数字怎么记
gadget 地址记两个版本：`arm_addr`（末位 0）与 `thumb_addr = arm_addr | 1`。栈对齐按 AAPCS 记 8 字节。`bx r3` 之后立刻 `SIGILL` → 99% 是把 ARM 地址当 Thumb 跳了，或反之。

## 4. MIPS：delay slot、`$gp`/PIC、I-Cache 三件套

### 4.1 静态怎么认
`jalr $t9` / `jr $ra` 后面紧跟的那条指令**先执行**，这就是 delay slot。ROP 链上体现为每格 8 字节：`[gadget][delay_slot]`，少算一格整条链子平移 4 字节。PIC 代码里叶子函数会先 `lw $t9, %call16(f)($gp)` 再 `jalr $t9`——`$gp` 不对就跳到垃圾，所以打这类函数的 gadget 前要么恢复 `$gp`，要么专门找非 PIC 的 `jr $ra` gadget。

### 4.2 动态怎么证
`gdb-multiarch` 下 `x/8i $pc` 一眼就能看见 `nop` 紧跟跳转；`p/x $ra` 与 `$sp` 同时看，才能区分"崩在 gadget"与"崩在 delay slot"。

自修改代码/跳栈 shellcode 必须处理 I-Cache：MIPS 的 D-Cache 与 I-Cache 不同步，写完立刻跳会执行到旧指令。顺序是 `mprotect(PROT_READ|WRITE|EXEC)` → 写 → `cacheflush(addr, len)`（syscall `cacheflush`，o32 号 4147）→ 跳。

### 4.3 数字怎么记
`$ra` 是返回地址，syscall 号走 `$v0`（o32 的 execve = 4011），参数 `$a0-$a3`。大端 MIPS 的 payload 必须 `p32(x, endian='big')`，pwntools 的 `context.endian` 也要显式设 `'big'`——**漏这一步的表现是"程序崩在离谱地址"，因为每个字段都被字节反了**。

## 5. RISC-V：2 字节边界与 `ecall`

`ra`(x1) 是返回地址，`a0-a5` 传参，`a7` 放 syscall 号，`ecall` 进内核。RV64GC 默认开 C 扩展：栈上/代码里到处是 2 字节压缩指令，gadget 可能落在 **2 字节** 边界，`ROPgadget` 要开 `--multibr` 才认；手工扫 gadget 时步进必须是 2 而不是 4。栈对齐 16 字节。

## 6. 架构差异矩阵（写链子前逐格对齐）

| 维度 | x86-64 | i386 | AArch64 | ARM32 | MIPS o32 | RISC-V RV64 |
| --- | --- | --- | --- | --- | --- | --- |
| 传参 | rdi,rsi,rdx,r10,r8,r9 | ebx,ecx,edx,esi,edi,ebp（栈） | x0-x5 | r0-r3 | `$a0-$a3` | a0-a5 |
| 返回地址存放 | 栈（`pop rip`） | 栈 | **x30(lr)** | lr(r14) | **`$ra`($31)** | ra(x1) |
| 控 PC 的 gadget | `pop rdi; ret` | `pop x; ret` | `ldp x29,x30,[sp],#0x10; ret` | `pop {r0,pc}` | `jr $ra` + delay slot | `ld x1, off(sp)` 型 |
| syscall | `syscall`（rax） | `int 0x80`（eax） | `svc #0`（x8） | `svc #0`（r7，EABI） | `syscall`（`$v0`） | `ecall`（a7） |
| 栈对齐 | 16 | 16 | **16（违者 alignment fault/SIGBUS）** | 8 | 8 | 16 |
| 每格链长 | 8 | 4 | 16（`ldp` 成对吃） | 8（`pop` 可多寄存器） | **8（gadget+delay slot）** | 8（但 gadget 可能 2 字节对齐） |
| 独有坑 | `movaps` 崩在 libc 内 | `ret2dlresolve` 结构 | x30 不从栈取；`ldp` 带 post-index | Thumb 位 | delay slot / `$gp` / I-Cache | C 扩展 2 字节边界 |

**没有 libc 的场合**（静态 ARM/MIPS 固件）直接跳到 §7 的 ORW 口径，别在 `system`/`one_gadget` 上耗时间。

## 7. 三条落地路线（按目标性质选）

| 目标 | 路线 | 判据 |
| --- | --- | --- |
| 动态 + 有 libc + 有 `system` | ret2libc / `system("/bin/sh")` | `readelf -d` 有 `libc.so.6` 且 `-L` 指对 |
| 动态 + seccomp 只放 open/read/write | ORW 链（open→read→write 或 openat） | `seccomp-tools dump` 的 BPF 白名单 |
| 静态 / 无 libc | syscall 直出 ORW | 无 `PT_INTERP`，且 `readelf -s` 无 `system` |

ORW 的 AArch64 最小骨架（实测跑通的那一份，见 walkthrough）：每个 gadget 都以 `ldp x29, x30, [sp], #0x10 ; ret` 收尾，因为**每一跳都要从栈上重新装填 x30**。

### 7.1 ORW 的参数排布（跨架构最容易错的一格）

| 架构 | openat 号 | 参数顺序 | read 号 | write 号 | 每段占几格 |
| --- | --- | --- | --- | --- | --- |
| AArch64 | 56（x8） | x0=AT_FDCWD(-100), x1=path, x2=flags, x3=mode | 63 | 64 | 6 qword：a0-a3 + x29 + x30 |
| ARM32 | 322（r7，open 是 5） | r0=dirfd, r1=path, r2=flags, r3=mode | 3 | 4 | 5-6 word，取决于 gadget 形态 |
| MIPS o32 | 4288（`$v0`） | `$a0`=dirfd, `$a1`=path, `$a2`=flags, `$a3`=mode | 4003 | 4004 | 2 word/格 ×（gadget+delay slot） |
| RISC-V | 56（a7） | a0=AT_FDCWD, a1=path, a2=flags, a3=mode | 63 | 64 | 4 qword/格 + ra |

三条硬规矩：**①** `AT_FDCWD` 是 `-100`，写进 payload 时要用 `p64(-100 & (2**64-1))`，直接 `p64(-100)` 会抛异常；**②** open 返回的 fd 由内核分配，链子里写死 3 只在"进程没有别的 fd"时成立，qemu 带 `-g` 时会变成 6（实测记录见 walkthrough）；**③** 静态题里 path 字符串直接放目标自己的 `.rodata`/`.text`（段是 RWX），省掉往栈上写的麻烦。

## 8. 上游衔接：怎么消费 handoff.json 与画布

`artifacts/handoff.json`（由 `re-to-pwn-handoff` 产出）里与本 skill 直接相关的字段：

| 字段 | 用法 |
| --- | --- |
| `arch` / `machine_id` / `bits` / `endian` | 与 `identify` 交叉验证；不一致以 `identify` 的 ELF 结构事实为准 |
| `interp` | 为 `null` → 静态，`-L` 可省，路线转 syscall ORW |
| `protections.nx` | 关 → 可跳栈上 shellcode（但仍要过 I-Cache/对齐） |
| `protections.pie` | 开 → qemu 下基址固定，但**远端不一定**，别把本地基址当结论 |
| `sections[]` 的 `.text` | 手算 gadget 搜索范围，别全文件扫（MIPS 的数据段会被当指令） |
| `next_actions` | 里面若提到 `qemu`，直接喂给本 skill 的 `qemu-cmd` |

没有交接包时的三条自补命令：

```bash
readelf -h -l ./bin | head -40                  # e_flags / PT_INTERP / 端序
python3 scripts/helper.py identify --elf ./bin   # 同一份事实的结构化版本
strings -a ./bin | grep -i 'ld-linux\|gnueabi'   # 交叉校验库根（armhf vs armel）
```

## 画布记录：利用链落点

节点 id 命名沿用全局约定：`ev_*` / `cap_*` / `act_*` / `find_*`；边只许 `leaks / escalates / pivots / verifies / refutes`。`canvas_meta` 必须落三样：**偏移公式 + gdb 快照 + 当前卡点**。

```python
canvas_upsert_node(node_id="ev_a64_elf_0x400078", title="证据：AArch64 静态 ELF（入口 0x400078）",
    kind="evidence",
    summary="ELF64/EM_AARCH64/LE/EXEC/无 PT_INTERP；e_flags=0，应使用 -L /usr/aarch64-linux-gnu（实际可省）；"
            "qemu-aarch64 直跑，gdb set architecture aarch64。",
    parent_ids=["bin_aarch64_rop"], edge_label="leaks",
    original_name="aarch64_rop", semantic_name="static_aarch64_target",
    address="0x400078",
    extracted_data=[{"label": "machine", "value": "EM_AARCH64(183)"},
                    {"label": "endian", "value": "little"},
                    {"label": "interp", "value": "null", "note": "静态：无 libc 泄露面"},
                    {"label": "qemu", "value": "qemu-aarch64"},
                    {"label": "gdb", "value": "set architecture aarch64"}],
    evidence_path="artifacts/handoff.json")

canvas_upsert_node(node_id="cap_x30_ovf_0x28", title="能力：两帧溢出 → 可控 x30 @offset 0x28",
    kind="capability",
    summary="vuln 帧 0x30、buf=sp+0x10、read 0x200；前向溢出越过本帧踩到调用者 saved x29(0x20)/x30(0x28)。"
            "cyclic 实测 x29=0x6161616a61616169、x30=0x61616c6161616b，三次一致。",
    parent_ids=["sink_vuln_read_0x4000a4"], edge_label="escalates",
    original_name="vuln", semantic_name="caller_x30_overflow",
    address="0x4000a4",
    extracted_data=[{"label": "ret_off", "value": "0x28",
                     "note": "ret_off=(0x30+8)-0x10；不是 0x20，也不是帧大小"},
                    {"label": "chain_off", "value": "0x50",
                     "note": "ldp x29,x30,[sp],#0x30 把 sp 一次推 0x30"},
                    {"label": "align", "value": "16", "note": "sp 未对齐→alignment fault(SIGBUS)"}],
    evidence_path="artifacts/identify_aarch64.json")

canvas_upsert_node(node_id="act_orw_chain_0x4000c0", title="动作：openat/read/write 三段 ORW",
    kind="action",
    summary="g_open@0x4000c0 / g_read@0x4000d8 / g_write@0x4000f0，每段 6×qword（4 参数 + x29 + x30）。"
            "实测回显 flag{aarch64_x30_postindex_0x50}。",
    parent_ids=["cap_x30_ovf_0x28"], edge_label="verifies",
    original_name="build_payload", semantic_name="orw_rop_chain",
    address="0x4000c0",
    extracted_data=[{"label": "hop_size", "value": "0x30", "note": "6 qword：a0-a3 + x29 + x30"},
                    {"label": "flag", "value": "flag{aarch64_x30_postindex_0x50}"}],
    evidence_path="artifacts/exp_aarch64.py")
```

```python
canvas_group_nodes(group_id="grp_crossarch_aarch64", title="利用链：AArch64 两帧溢出 → ORW",
    summary="结构口径 → 两帧溢出能力 → ORW 链，三段闭环；卡点：链子最后一跳 x30=0 必然崩在 0x0，属预期。",
    member_ids=["ev_a64_elf_0x400078", "cap_x30_ovf_0x28", "act_orw_chain_0x4000c0"],
    parent_ids=["bin_aarch64_rop"], collapsed_default=True)
```

失败/回退路径也要落 `refutes` 边，别让下一个人重踩：

```python
canvas_upsert_node(node_id="find_execve_deadend_0x4000bc", title="结论：execve('/bin/sh') 在 qemu-user 下必死",
    kind="finding",
    summary="qemu-aarch64 执行 /bin/sh 时，/bin/sh 是宿主的 x86-64 二进制 → execve 返回 ENOEXEC，"
            "随后 ret 到 x30=0 崩在 0x0。判据：-strace 里 execve 返回 -8(ENOEXEC)。改 ORW。",
    parent_ids=["act_orw_chain_0x4000c0"], edge_label="refutes",
    extracted_data=[{"label": "strace", "value": "execve(\"/bin/sh\") = -8"},
                    {"label": "fix", "value": "改 openat/read/write ORW 或塞同架构静态 shell"}],
    evidence_path="artifacts/gdb_aarch64.gdb")
```

## 9. 环境搭建与自证（WSL/Kali，一次装好长期用）

```bash
sudo apt install -y qemu-user qemu-user-static gdb-multiarch \
                    gcc-aarch64-linux-gnu gcc-arm-linux-gnueabihf \
                    gcc-mipsel-linux-gnu gcc-riscv64-linux-gnu
qemu-aarch64 --version && gdb-multiarch --version      # 两条都要出版本号
ls -d /usr/aarch64-linux-gnu /usr/arm-linux-gnueabihf  # 交叉 sysroot 在不在
```

只有 `qemu-user` 没交叉工具链也能做题（题目给的就是成品二进制），但**没法自己造复现样本**；反之只有交叉工具链没有 `qemu-user` 则一行都跑不起来。装机后第一件事是拿目标 `--strace` 跑一次，看 syscall 序列对不对——这比任何静态判断都快。

自造复现样本（本 skill 的 AArch64 演练就是这么来的，`keystone` 逐条编码 + 手写 ELF 头，全程不依赖交叉编译器）：

```bash
pip install keystone-engine            # 只为造样本，helper.py 本身零第三方依赖
python3 build_a64.py                   # 见 examples/walkthrough.md 的完整脚本
qemu-aarch64 ./aarch64_rop < /dev/null ; echo rc=$?   # 无输入 → read 返回 0 → ret 到 x30=0 崩
```

判据：样本能跑到"崩在 0x0"，说明入口、read、epilogue 三处编码全对；崩在别处就是编码错了，先修样本再做 exploit。

## 10. gadget 供求表（跨架构，按"能不能拿控制流"排）

| 用途 | x86-64 | AArch64 | ARM32 | MIPS | RISC-V |
| --- | --- | --- | --- | --- | --- |
| 控 1 个参数 | `pop rdi; ret` | `ldp x0,x1,[sp],#0x10; ret`（成对吃） | `pop {r0,pc}` | `lw $a0,off($sp); jr $ra` + delay slot | `ld a0,off(sp); ...` |
| 控 PC | `ret` 本身 | `ldp x29,x30,[sp],#0x10; ret` | `pop {...,pc}` | `jr $ra`（**后面还有一格**） | `ld ra,off(sp); ret` |
| 搬返回值到参数 | `mov rdi,rax; ...; ret` | `mov x0,x19; blr x20` 型 | `mov r0,r0`（多数无用） | `move $a0,$v0` 型 | `mv a0,a1` 型 |
| syscall | `syscall; ret` | `svc #0; ret` | `svc #0; bx lr` | `syscall` + delay slot | `ecall; ret` |
| 栈迁移 | `leave; ret` / `xchg rsp,rax` | `mov sp,x0; ...; ret` | `mov sp,r0; pop {...}` | `move $sp,$a0` 型 | `mv sp,a0` 型 |

判据：**表里"控 1 个参数"那一行如果目标里一条都没有，先做栈迁移或找 `ldr`+`blr` 组合，别硬堆 `pop`。** AArch64 尤其缺单寄存器 gadget，实际做题常常直接跳到函数入口（`system`/`mprotect`）而不是拼 gadget。

## 11. 与其它 skill 的边界（不归我管的部分）

| 手上的东西 | 归谁 |
| --- | --- |
| 伪代码还原、去混淆、脱壳、反反调试 | `re-*` 系列（`re-unpack-antidebug` / `re-obfuscation-mba`） |
| 保护面五项（NX/PIE/Canary/RELRO/FORTIFY）的取证与交接包 | `re-to-pwn-handoff`（本 skill 只做跨架构那部分增量） |
| 有 seccomp 但还没 dump BPF | `pwn-shellcode-seccomp-orw`（本 skill 只给跨架构的 ORW 链骨架） |
| 堆题（tcache/unsorted/FSOP） | `pwn-heap-*` 系列；跨架构只改"每格几字节"，不改堆逻辑 |
| 桥接/横向/C2 | `kali-mcp` 侧 skill |

跨架构 + 堆的组合题，先按本 skill 定运行时口径，再回堆 skill 用它的偏移；两边口径（bits/endian/word size）必须同源，否则 tcache 的 `fd` 掩码会算错（safe-linking 的 `>>12` 在 32 位上是 `>>12` 不变，但指针宽度变 4）。

## 12. 坑点自查（现象 → 根因 → 处置）

1. **`qemu-arm: No such file or directory`，文件明明存在** → 动态目标缺 `-L`，`ld.so` 找不到 → `qemu-arm -L /usr/arm-linux-gnueabihf ./bin`。静态目标不会报这个。
2. **gdb attach 后反汇编全是 `udf`/乱码** → `set architecture`/`set endian` 没对齐（大端 MIPS 尤其）→ `set architecture mips` + `set endian big`，再 `x/8i $pc` 复核。
3. **AArch64 链子跑到某一跳后原地打转** → 用了 `p64(next_gadget)` 直接接在栈上，但 `ret` 读的是 x30 → 每个 gadget 必须以 `ldp x29,x30,[sp],#0x10 ; ret` 收尾，让 x30 从栈上重装填。
4. **AArch64 `SIGBUS` 且栈没变** → sp 16 字节未对齐，`stp` 触发 alignment fault → 链首补 8 字节占位。
5. **ARM 跳过去立刻 `SIGILL`** → Thumb 位搞反：Thumb gadget 要 `|1`，ARM 指令末位必须 0。
6. **MIPS 链子整体错位 4 字节，gadget 一个个都对** → 漏算 delay slot：每格 8 字节（gadget + delay slot）。
7. **大端 MIPS payload 崩在离谱地址** → `p32()` 用了小端 → `p32(x, endian='big')`，`context.endian='big'`。
8. **"本地无 ASLR 所以不用泄露"上线就崩** → qemu-user 不模拟**映像**的 ASLR（ET_EXEC 基址恒 0x400000），但**栈地址仍随宿主 ASLR 变**（实测三次崩溃 `$sp` = `0x73c8…`/`0x755c…`/`0x7121…`，内容一致、地址不同）→ 本地验证用 `setarch -R` 固定，远端必须留泄露段，且别把本地栈地址写死进 payload。
9. **往栈上写 shellcode 后跳过去执行到旧指令** → MIPS I-Cache 不同步 → `mprotect(PROT_EXEC)` + `cacheflush`，或直接用 ROP 不落 shellcode。
10. **`p64(-100)` 直接抛 `pack_8byte` 异常** → `AT_FDCWD` 是负数，pwntools 不接受负值 → `p64(-100 & (2**64-1))`（AArch64）/ `p32(-100 & 0xffffffff)`（ARM/MIPS）。
11. **openat 返回的 fd 链子里写死 3，本地能过远端不过** → qemu 带 `-g` 或宿主开了别的 fd，fd 号会漂（实测从 3 变 6）→ 要么在链子里用 open 的返回值（多数架构做不到，缺 `mov` gadget），要么先 `close(0..2)` 或用固定 fd 的 `open` 变体无解时改 ORW 顺序先 `dup2`。
12. **`gdb-multiarch` 里 `b *0x4000c0` 命中但寄存器是上一跳的值** → 断点下在 gadget 第一条指令**之前**，`ldp` 还没执行 → 想看参数就先 `stepi 2` 或把断点下在 `svc` 那条上。

## 13. 验收清单（逐条可判定）

- [ ] `identify` 输出的 `machine_id` / `EI_DATA` / `e_flags` 三格与 `readelf -h` 完全一致（不一致说明解析有 bug，先修工具）
- [ ] qemu 命令行能原样复制跑通，且**带 `-L`（动态）或不带（静态）的理由写在旁边**
- [ ] gdb attach 命令包含 `set architecture`，大端目标额外含 `set endian big`
- [ ] 断点全部是 `b *0x...` 形式，没有 `b main`
- [ ] `ret_off` 由 cyclic 实测得出，且写出公式（含"这是谁家的 saved 寄存器"）
- [ ] 链子首格落点（sp 在 epilogue 之后的位置）单独记录，不是 `ret_off + 8`
- [ ] AArch64：sp 对齐 16 已核；ARM：Thumb 位已核；MIPS：delay slot 已核；RISC-V：gadget 边界步进已核
- [ ] 大端目标：`p32/p64(..., endian='big')` 或 `context.endian='big'` 已显式设置
- [ ] 静态目标不再计算 libc base，路线是 syscall ORW 或纯 ROP
- [ ] exp 里 `LOCAL/REMOTE/GDB` 三态可切，且 `LOCAL` 分支就是 qemu 命令行
- [ ] 崩点连续三次一致（`pc`/`x30`/`$ra` 同一值），三次输出归档
- [ ] 画布 `cap_*` 的 `canvas_meta` 含偏移公式、gdb 快照、当前卡点三样
