---
name: pwn-shellcode-seccomp-orw
title: "Shellcode 与 seccomp 沙箱 ORW 逃逸"
category: binary-pwn
stages: [recon, exploitation, verification]
triggers: [seccomp, orw, shellcode, openat, bpf, sandbox, badbyte, retfq, mprotect]
summary: "判据是'dump 出来逐号求值 + 路线按允许集选 + shellcode 字节与坏字节约束对齐'：seccomp-tools 的 raw 行要真跑 BPF 解释器算出每个 syscall 的落点（ALLOW/ERRNO/KILL 三者对利用结论完全不同），ORW 骨架要真能在沙箱里把 flag 打出来，坏字节要先扫再编码。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, gdb, seccomp-tools, objdump, readelf, strace]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "sandbox 样本（RWX 页 + prctl 装 BPF）跑 seccomp-tools dump 得 13 条规则：allow=read/write/open/exit/openat，其余 RET_ERRNO(1)；helper.py parse-seccomp 逐号求值确认 execve 落在 ERRNO 而非 KILL，i386 探针全部 KILL_PROCESS → retain 32 位路线判死"
  - "helper.py orw --variant openat 产出 83 字节骨架（lea rsi,[rip+path] + mov rax,257 + AT_FDCWD -100），喂进 sandbox 读同目录 flag，回显 FLAG{orw_ok_2f9a}；再用 encode --find-key 得 key=2，19 字节解码 stub + 83 字节编码体（共 102 字节）同样打通"
---

# Shellcode 与 seccomp 沙箱 ORW 逃逸 (`pwn-shellcode-seccomp-orw`)

> 一句话：**沙箱题的第一步不是写 shellcode，是把 dump 逐号求值成"哪些 syscall 能过"。** ALLOW / ERRNO / KILL 三者的结论完全相反，判错一次就把"能打"写成"不能打"，或者反过来浪费几小时。

## 0. 判据表：现在能不能动手写 shellcode

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| 看到 `prctl(38,1,...)` 或 `prctl(22,2,&prog)` | ✗ | **`prctl-only` 不等于有 seccomp**：`PR_SET_NO_NEW_PRIVS` 单独出现只是为容器化做准备，必须拿 `PR_SET_SECCOMP` 或 `seccomp_load` 才叫真的装了过滤器 |
| `.rodata` 里有 `SCMP_ACT_*` 字符串 | ✗ | 实际规则：`seccomp-tools dump ./bin` 或 `break seccomp_load` 后 dump BPF |
| 有 dump 文本，只肉眼看了几行 | ✗ | 逐号求值（0..0x1ff 每个 syscall 的落点），人眼数 jt/jf 必错 |
| 求值出 ALLOW/ERRNO/KILL 三个集合 | ✗ | 落点选型：直接 execve？ORW？sendfile？mprotect-JIT？ |
| 选了 ORW，但不知道约束（坏字节/长度/输入方式） | ✗ | 输入通道（`read` 能吃 `\x00`，`strcpy`/`%s` 不能）+ 长度上限 |
| 路线 + shellcode + 坏字节全部对齐，且本地沙箱打过 flag | ✓ | — |

判定写死：**没 dump 过 = 写"未知"，不许写"应该没有"；dump 过但没逐号求值 = 只算了一半。**

## 1. 读 dump：把 BPF 当程序跑，不要当文本念

### 1.1 静态怎么认
`seccomp-tools dump ./bin` 输出两列关键信息：raw 四字段（`CODE JT JF K`）与可读注释。**raw 是真源**，注释是渲染结果（不同版本 seccomp-tools 的措辞会变，别拿注释做判据）。

```
 line  CODE  JT   JF      K
=================================
 0000: 0x20 0x00 0x00 0x00000004  A = arch
 0001: 0x15 0x01 0x00 0xc000003e  if (A == ARCH_X86_64) goto 0003
 0002: 0x06 0x00 0x00 0x80000000  return KILL_PROCESS
 0003: 0x20 0x00 0x00 0x00000000  A = sys_number
 0004: 0x35 0x00 0x01 0x40000000  if (A < 0x40000000) goto 0006
 0005: 0x06 0x00 0x00 0x80000000  return KILL_PROCESS
 0006: 0x15 0x05 0x00 0x00000101  if (A == openat) goto 0012
 0007: 0x15 0x04 0x00 0x00000002  if (A == open) goto 0012
 0008: 0x15 0x03 0x00 0x00000000  if (A == read) goto 0012
 0009: 0x15 0x02 0x00 0x00000001  if (A == write) goto 0012
 0010: 0x15 0x01 0x00 0x0000003c  if (A == exit) goto 0012
 0011: 0x06 0x00 0x00 0x00050001  return ERRNO(1)
 0012: 0x06 0x00 0x00 0x7fff0000  return ALLOW
```

### 1.2 动态怎么证
`helper.py parse-seccomp` 用内置 BPF 解释器对 `0..0x1ff` 每个号真跑一遍（LD/LDX/ST/ALU/JMP/RET/MISC 子集），输出三张表：

```bash
$ python3 scripts/helper.py parse-seccomp --in artifacts/seccomp_dump.txt
instructions: 13   arch=ARCH_X86_64(0xc000003e)  arch_check=True  bits=64
verdict     : openat+read+write 放行：走 ORW，读 flag 输出，别碰 execve
ALLOW (5)   : read(0) write(1) open(2) exit(60) openat(257)
ERRNO (507) : close(-1) stat(-1) fstat(-1) lstat(-1) poll(-1) lseek(-1) mmap(-1) mprotect(-1) ...
KILL  (0)   : 前 16 条
i386 probe  : exit=KILL_PROCESS read=KILL_PROCESS write=KILL_PROCESS open=KILL_PROCESS ...
```

### 1.3 数字怎么记
记四样：**ALLOW 集合**（能用的 syscall）、**ERRNO 集合**（看似能用其实返回 -1）、**KILL 动作名**（`KILL_PROCESS` 还是 `KILL_THREAD`）、**有没有 arch 校验**。这份 dump 是 `5 ALLOW / 507 ERRNO / 0 KILL + arch 校验`。

## 2. `SECCOMP_RET_ERRNO` 不等于"被禁" —— 这是最容易写反的一格

### 2.1 静态怎么认
`0x00050000 | errno` 是 `RET_ERRNO`：内核**放行这次调用**，只是把返回值改成 `-errno`。也就是说进程不崩、继续跑，但那个 syscall 什么也没干。

### 2.2 动态怎么证
在真实沙箱里发一段 `execve("/bin/sh")` + `write(1,"ALIVE\n")` 的代码，看回显：

```bash
$ ./sandbox < execve.bin | cat -v
sc> run
ALIVE                       # execve 没杀进程，只是返回 -1；后面的 write 照常执行
```

同一份 dump 里 `execve` 落在 `0011: return ERRNO(1)`，所以结论是 **"execve 被过滤成失败"**，不是"execve 被 KILL"。两者的利用后果：

| 落点 | 真实含义 | 利用结论 |
| --- | --- | --- |
| ALLOW | 正常执行 | 能用 |
| ERRNO(n) | 调用返回 `-n`，进程活着 | **不能用**；但也不会崩，硬写 `execve` 只会静默失败，最容易误判成"题目环境有问题" |
| KILL_THREAD | 杀当前线程（多线程程序可能只死一个线程） | 不能用，且一碰就断 |
| KILL_PROCESS | 杀整个进程 | 绝对不能碰 |
| TRAP | 触发 SIGSYS（可被 `SA_SIGINFO` handler 捕获） | 特殊利用点：handler 里能改 `ucontext` 的寄存器 |

### 2.3 数字怎么记
写交接单就一行：`execve → ERRNO(1)（不是 KILL）；read/write/open/openat/exit → ALLOW；i386 arch → KILL_PROCESS`。

## 3. 路线选型：从允许集反推 shellcode 形态

`helper.py recommend` 把允许集翻成路线，并把"为什么通/为什么不通"写在旁边：

```
$ python3 scripts/helper.py recommend --in artifacts/seccomp_dump.txt
best        : orw-openat
  [死] direct-execve  execve 的动作是 ERRNO：ERRNO 只会让它返回 -1，程序仍跑，但拿不到 shell
  [通] orw-openat     openat+read+write 全放行：openat(AT_FDCWD,'flag',0) → read → write(1,...)
  [通] orw-open       open(2) 放行（x86-64 上 open=2 仍在）：amd64 直接 open，比 openat 短 3 字节
  [死] orw-i386       有 arch 校验 → retfq 切 32 位后 arch=ARCH_I386，会被第一条 JEQ 送进 KILL_PROCESS
  [通] sendfile       sendfile 放行且能 open：一次调用把文件搬到 stdout
```

| 允许集 | 路线 | 关键约束 |
| --- | --- | --- |
| `execve` 在 ALLOW | 直接 `execve("/bin/sh")` | 别多此一举写 ORW |
| `execveat` 在 ALLOW 但 `execve` 被禁 | `execveat(AT_FDCWD, path, 0, 0, 0)` | 大量题目漏封这条 |
| `openat`+`read`+`write` | ORW（amd64 首选） | 只用白名单 syscall，不碰 arch 校验 |
| `open`(2) 在 ALLOW | amd64 直接 `open`（短 3 字节）；或 i386 `int 0x80` 的 `open=5` | i386 路线**必须先确认无 arch 校验** |
| `sendfile` 在 ALLOW 且有 `open/openat` | `sendfile(1, fd, NULL, n)` | 少一次用户态拷贝 |
| `mprotect`+`read` 在 ALLOW | `mprotect(page, 0x1000, 7)` 后 `read` 第二段再跳 | JIT/VM 题的标准路线，要求**手上有一个可写指针**且地址页对齐 |
| 只有 `rt_sigreturn` + 少量 syscall | SROP 设满寄存器再 ORW | 省 gadget，但要求能控制 `rax=15` |

## 4. shellcode 的三条硬约束

### 4.1 坏字节：先扫，再决定编码
```bash
$ python3 scripts/helper.py sc-check --hex <shellcode-hex> --bad 00,0a,0d
sc-check : len=83 hits=18 bytes=['0x0'] printable=0.72 alnum=0.31
```
`mov rax, 257` 这类立即数天然带 `\x00`。**`read(0, buf, n)` 直接吃二进制，`\x00` 无所谓；`strcpy`/`scanf("%s")`/`gets` 一遇 `\x00` 就截断**，这才是要处理的场景。

### 4.2 XOR 编码：key 必须自己也不违规
`helper.py encode --find-key` 暴力找"编码后无坏字节且 key 本身也不是坏字节"的单字节 key（key 要出现在解码 stub 的立即数里）：

```
raw=83B key=2 stub=19B full=102B verify=ok encoded_bad=[]
```
stub 是自定位的 19 字节：

```asm
48 8d 35 0c000000   lea rsi, [rip+12]        ; rsi = 编码体起点（stub 恰好 19 字节）
b9 <len32>          mov ecx, len
80 74 0e ff <key>   xor byte [rsi+rcx-1], key
e2 f9               loop -7
```

**可见字符（alnum）约束别硬编码**：真正的 alphanumeric encoder 需要指令等价改写（每条指令都要有 ASCII 表示），不是"XOR 一下就行"。本 skill 只做**校验器 + 解码 stub**：`sc-check` 给出 `alnum_ratio`，不够就说明得换编码方案或换 gadget 等价序列，不许假装能编。

### 4.3 长度：≤0x20 时上 stager
| 输入上限 | 策略 |
| --- | --- |
| ≥ 0x60 | 一把 ORW（本 skill 的 openat 版 83 字节含 path） |
| 0x20 ~ 0x60 | 压字节：`push` 路径到栈、`xor` 代替 `mov imm32`、省掉 `exit` |
| ≤ 0x20 | 二段：第一段只 `read(0, bss/rwx, n)` + `jmp`，第二段放完整 ORW。第一段能压到 12~18 字节 |

压字节的具体手法：`push 0x67616c66` 把 `"flag"` 塞栈（`68 66 6c 61 67`，5 字节）比 `lea rsi,[rip+path]` + 字符串尾巴省空间；`xor edx,edx`（2 字节）代替 `mov rdx,0`；`xor eax,eax` + `mov al,5` 代替 `mov rax,5`。

## 5. `retfq` 切 32 位：只在没有 arch 白名单时成立

### 5.1 机制
`retfq`（`48 cb`）从栈上弹 `rip` 与 `cs`：`cs=0x23` → 32 位用户态代码段，`cs=0x33` → 64 位。切过去之后所有 syscall 走 `int 0x80`，编号语义变成 i386 表（`open=5/read=3/write=4/execve=11`）。

### 5.2 判据
| 条件 | 结论 |
| --- | --- |
| dump 里有 `if (A == ARCH_X86_64) goto ...` 且 else 是 KILL | **retfq 死**：切过去后 `arch = AUDIT_ARCH_I386 (0x40000003)`，第一条 JEQ 就不等，直接 KILL_PROCESS |
| 无 arch 校验，但 32 位 syscall 号落在"未列出 → 默认动作"分支 | 看默认动作：默认 ALLOW 才能走，默认 KILL 也死 |
| 无 arch 校验 + 默认 ALLOW 或显式放行 i386 号 | retfq 可用 |
| 需要写 GS/FS 或 64 位段描述符不全 | 段选择子 `0x23`/`0x33` 已由内核 GDT 固定；关键是返回时栈里要摆好 `cs` 与 `rip` |

本 skill 的沙箱实测：`i386 probe : exit=KILL_PROCESS read=KILL_PROCESS ... open=KILL_PROCESS` —— 全部被第一条 arch 校验拦死，所以 `recommend` 直接把这条路线判死。**看到 arch 校验就不要再写 i386 shellcode，那是纯浪费时间。**

## 6. 架构差异矩阵

| 架构 | syscall 指令 | 传参 | open 系列号 | 备注 |
| --- | --- | --- | --- | --- |
| x86-64 | `syscall` | `rdi,rsi,rdx,r10,r8,r9` | `open=2`, `openat=257`, `sendfile=40` | `r10` 传第 4 参（不是 `rcx`，`syscall` 会毁 `rcx`） |
| i386 | `int 0x80` | `ebx,ecx,edx,esi,edi,ebp` | `open=5`, `openat=295`, `sendfile=187` | 走 `int 0x80` 时内核按 `AUDIT_ARCH_I386` 判 arch |
| AArch64 | `svc #0` | `x0-x5`, `x8` = 号 | `openat=56`, `read=63`, `write=64` | `svc` 后 `x8` 保留号；无 `open`，只有 `openat` |
| ARM32 | `swi #0` / `svc #0` | `r0-r6`, `r7` = 号 | `open=5`, `openat=322` | Thumb 模式指令对齐不同 |
| RISC-V | `ecall` | `a0-a5`, `a7` = 号 | `openat=56` | — |

## 7. 上游衔接：怎么消费交接包

| `handoff.json` 字段 | 用法 |
| --- | --- |
| `seccomp.verdict` | `present` → 立刻 dump；`prctl-only` → **只看到 no_new_privs，不能当成"有过滤器"**，要继续找 `PR_SET_SECCOMP`/`seccomp_load`；`absent` → 可以直接 shell |
| `protections.nx` | NX on + 无 `mprotect` 允许 → 别指望执行栈上的 shellcode，走纯 ROP 的 ORW |
| `imports.dangers[].symbol == "mmap"` | mmap 存在且可写 → JIT 题的 RWX 页线索 |
| `next_actions` | 通常已含 `seccomp-tools dump ./bin` |

没有交接包时自补：`seccomp-tools dump ./bin`（拿不到就 gdb `catch syscall seccomp` + 读 `prog.filter`）+ `strings -a ./bin | grep -i scmp` + `objdump -d | grep -n seccomp`。

```python
canvas_upsert_node(node_id="ev_seccomp_dump_13", title="证据：13 条 BPF，ALLOW=read/write/open/exit/openat",
    kind="evidence",
    summary="seccomp-tools dump 原文 13 行；逐号求值得 5 ALLOW / 507 ERRNO / 0 KILL；arch 校验在 0001。",
    parent_ids=["bin_sandbox_401000"], edge_label="verifies",
    address="0x401000",
    canvas_meta={"offset_formula": "seccomp_data.nr=0, arch=4, args[0]=16",
                 "gdb": "pwndbg> catch syscall seccomp -> stopped at prctl(PR_SET_SECCOMP)",
                 "blocker": "execve 落 ERRNO(1) 而不是 KILL，不能按'被杀'处理"},
    extracted_data=[{"label": "allowed", "value": "read,write,open,exit,openat"},
                    {"label": "errno", "value": "execve=-1"},
                    {"label": "arch_check", "value": "0xc000003e"}],
    evidence_path="artifacts/seccomp_dump.txt")
```

## 8. 画布记录：利用链落点

```python
canvas_upsert_node(node_id="cap_orw_openat_83", title="能力：83 字节 openat+read+write 骨架可过过滤器",
    kind="capability",
    summary="openat(AT_FDCWD,'flag',0)→read(0x100)→write(1) 共 83 字节，只用 ALLOW 集合里的号；沙箱实测打出 FLAG{orw_ok_2f9a}。",
    parent_ids=["ev_seccomp_dump_13"], edge_label="escalates",
    address="0x0",
    canvas_meta={"offset_formula": "lea rel32 = path_off - (lea_off+7) = 0x4e-7 = 0x47",
                 "gdb": "pwndbg> x/20i $pc (在 RWX 页上单步)",
                 "blocker": "18 处 \\x00，若输入走 strcpy 必须先 XOR 编码"},
    extracted_data=[{"label": "len", "value": "83"},
                    {"label": "syscalls", "value": "257,0,1"},
                    {"label": "hex_head", "value": "488d354700000048c7c001010000"}],
    evidence_path="artifacts/orw_openat.txt")
```

```python
canvas_upsert_node(node_id="act_encode_key2_19", title="动作：XOR key=2 + 19 字节自定位解码 stub",
    kind="action",
    summary="--find-key 得 key=2（编码后 0 处坏字节），stub=lea rsi,[rip+12]+mov ecx,len+xor [rsi+rcx-1],key+loop，共 102 字节，沙箱同样打通。",
    parent_ids=["cap_orw_openat_83"], edge_label="escalates",
    address="0x0",
    canvas_meta={"offset_formula": "stub 长 19 = 7(lea)+5(mov ecx)+5(xor)+2(loop)",
                 "gdb": "pwndbg> si 19 次后断在编码体首字节",
                 "blocker": "stub 自己的 lea 里有 3 个 \\x00，只能配 read 类输入"},
    extracted_data=[{"label": "key", "value": "2"}, {"label": "stub_len", "value": "19"},
                    {"label": "full_len", "value": "102"}],
    evidence_path="artifacts/encode_key2.txt")
```

```python
canvas_upsert_node(node_id="find_flag_orw_ok", title="结论：ORW 在沙箱里打出 flag",
    kind="finding",
    summary="原始 83 字节与 XOR 编码后的 102 字节各跑一次，均输出 FLAG{orw_ok_2f9a}；execve 对照组只输出 ALIVE。",
    parent_ids=["cap_orw_openat_83", "act_encode_key2_19"], edge_label="verifies",
    address="0x0",
    extracted_data=[{"label": "flag", "value": "FLAG{orw_ok_2f9a}"},
                    {"label": "control", "value": "execve → ALIVE（ERRNO 生效）"}],
    evidence_path="artifacts/sandbox_run.log")
```

```python
canvas_group_nodes(group_id="grp_seccomp_orw", title="利用链：dump → ORW → flag",
    summary="dump 逐号求值 → 选 openat 路线 → 83 字节骨架 → 编码过坏字节 → 沙箱验真。",
    member_ids=["ev_seccomp_dump_13", "cap_orw_openat_83", "act_encode_key2_19",
                "find_flag_orw_ok"],
    parent_ids=["bin_sandbox_401000"], collapsed_default=True)
```

## 9. 坑点自查（现象 → 根因 → 处置）

| 现象 | 根因 | 处置 |
| --- | --- | --- |
| 写了 `execve("/bin/sh")` 却不回 shell、进程还活着 | `execve` 落 `RET_ERRNO`，只有返回值是 -1 | 逐号求值确认真实动作；转 ORW，别反复调 |
| `retfq` 过去立刻 SIGSYS/被杀 | dump 有 arch 白名单，32 位 arch 值不匹配 | 放弃 i386 路线；用 amd64 的 `open(2)`（若允许） |
| ORW 里 `read` 读不到东西 | `openat` 返回 -1（路径错/`O_RDONLY` 没设对），后续把 -1 当 fd 用 | 先只做 `openat` + `write` 回显 fd 值；`-100` 是 `AT_FDCWD` 不是 fd |
| 回显 `?`/乱码而不是 flag | `write` 的长度用了常量而非 `read` 的返回值 | `mov rdx, rax`（read 返回 n）后立刻 `syscall` |
| shellcode 灌进去就段错误 | 页不可写/不可执行，或输入长度超过页 | `mprotect` 路线要求页对齐 + 可写指针；输入上限 ≤ 页大小 |
| 编码后跑飞 | XOR key 选在了坏字节表里，或 stub 的 `len` 写错 | `--find-key` 自动排除坏 key；`verify` 必须是 `ok` |
| `parse-seccomp` 说 `unknown_ret` | dump 里有本工具不认识的 `SECCOMP_RET_*` | 看 raw 的 `K` 字段低 16 位（errno/data），按 `action_of` 的口径手判 |
| `seccomp-tools dump` 拿不到规则 | 程序在装过滤器前就 fork/exec，或 dump 时机太早 | `catch syscall seccomp` / 断 `seccomp_load` 再 dump |
| 只看到 `prctl(38,1,...)` 就认定"有 seccomp" | `PR_SET_NO_NEW_PRIVS` 不是过滤器 | 继续找 `PR_SET_SECCOMP(22,2,&prog)` 或 `seccomp_load`，找不到就写 `prctl-only` |

## 10. 验收清单（逐条可判定）

- [ ] dump 来源写明（`seccomp-tools dump ./bin` 的原始文本，或 `break seccomp_load` 后读 `prog.filter`），文件落在 `artifacts/`
- [ ] 逐号求值覆盖 0..0x1ff，ALLOW / ERRNO / KILL 三张表都给出，未知号写 `unknown(N)`
- [ ] arch 校验结论明确（值 + 有无），并据此写明 retfq 可行或不可行
- [ ] 路线选择与允许集一致：允许集里出现的每个 syscall 都能对应到骨架里的一条实际调用
- [ ] shellcode 字节以 hex 落盘（`artifacts/orw_*.txt`），长度与页/输入上限对照过
- [ ] 坏字节扫描结果与处置成对出现（要么说明"输入走 read 不用管"，要么给出编码方案与 key）
- [ ] 编码路径 `verify == ok`，且解码后的字节与原始 hex 完全一致
- [ ] 沙箱里真跑通：能看到 flag 原文，且对照组（被禁的 syscall）行为与 dump 结论一致
- [ ] 若用 `mprotect` 路线：页地址、长度、权限三元组与 `vm_flags` 写清，不用"应该可写"
- [ ] 画布节点 `ev_` / `cap_` / `act_` / `find_` 齐全，`member_ids` 全部指向已存在节点

## 11. 与其它 skill 的边界

- 只做"沙箱之后怎么拿数据"：溢出点、偏移、保护面归 `re-to-pwn-handoff` 与 `pwn-stack-rop-ret2libc`。
- 需要把 shellcode 落到堆上（`__free_hook`/FSOP 收尾）→ `pwn-heap-fsop-iofile`。
- 有 seccomp 但连任意写都没有 → 回 `pwn-env-triage-patch` 补原语，别在 shellcode 上耗。
- 内核态 seccomp 绕过（`PTRACE`/`userfaultfd` 侧信道）不在本 skill 范围，归内核题专项。
