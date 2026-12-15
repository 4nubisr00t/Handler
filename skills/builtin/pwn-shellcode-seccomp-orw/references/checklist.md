# Shellcode 与 seccomp 沙箱 ORW 逃逸 · 核查清单

## 1. 触发判据：什么样本落到本 skill

| 现象 | 判据强度 | 下一步 |
| --- | --- | --- |
| 导入 `seccomp_init`/`seccomp_rule_add`/`seccomp_load`（libseccomp） | 强 | `catch syscall seccomp` 或 `break seccomp_load`，dump 已装载的 BPF |
| 手写 `struct sock_filter[]` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` | 强 | `seccomp-tools dump ./bin` 直接出表 |
| `.rodata` 有 `SCMP_ACT_*`/`SECCOMP_RET_*` 字符串 | 中 | 规则内容仍需 dump 确认 |
| 程序 `mmap` 一块 RWX 后 `read` + 调用 | 强（shellcode 沙箱题） | dump 之后按允许集选 ORW 骨架 |
| 反编译见 `prctl(38, PR_SET_NO_NEW_PRIVS, 1, ...)` | **弱** | 这只是 no_new_privs，**不能当成装了过滤器**；继续找 `PR_SET_SECCOMP`(22) 或 `seccomp_load` |

### 反向判据：这些情况不归本 skill

| 现场 | 该转哪里 |
| --- | --- |
| 有 seccomp 但连控制流都拿不到 | `re-to-pwn-handoff` 找原语 + `pwn-stack-rop-ret2libc` |
| 需要先 ROP 才能执行 shellcode | `pwn-stack-rop-ret2libc` 出链，ORW 部分再回本 skill |
| 需要把 shellcode 落到堆上并触发（hook/FSOP 收尾） | `pwn-heap-fsop-iofile` |
| 过滤器里有 `SECCOMP_RET_TRAP` 且程序装了 `SIGSYS` handler | 先按本 skill 求值确认 TRAP 落点，再进 ROP/SROP 改 `ucontext` |
| 目标架构是 AArch64/RISC-V 的沙箱 | 本 skill 的骨架只覆盖 amd64/i386；架构骨架转 `pwn-cross-arch-mips-arm` |

## 2. 关键结构与版本矩阵

### 2.1 `struct seccomp_data` 字段偏移（BPF 里 `ld [k]` 的 k）

| 偏移 | 字段 | 宽度 | 来源 |
| --- | --- | --- | --- |
| `0x00` | `nr`（syscall 号） | 4 | `uapi/linux/seccomp.h`（内核 ABI，稳定） |
| `0x04` | `arch`（AUDIT_ARCH_*） | 4 | 同上 |
| `0x08` | `instruction_pointer` | 8 | 同上 |
| `0x10 + 8*i` | `args[i]`（i=0..5） | 8 | 同上 |

### 2.2 `struct sock_filter`（raw BPF 一条 8 字节）

| 偏移 | 字段 | 类型 | 备注 |
| --- | --- | --- | --- |
| `0x00` | `code` | `u16` | `0x20`=LD|W|ABS，`0x15`=JMP|JEQ|K，`0x35`=JMP|JGE|K，`0x06`=RET|K |
| `0x02` | `jt` | `u8` | 条件真时跳过的指令数 |
| `0x03` | `jf` | `u8` | 条件假时跳过的指令数 |
| `0x04` | `k` | `u32` | 立即数/偏移 |

`helper.py` 的 `parse_raw_bpf` 按 `<HBBI` 解包，长度不是 8 的倍数直接 rc=2。

### 2.3 `SECCOMP_RET_*` 动作码（`ret & 0xffff0000`）

| 值 | 名称 | 语义 | 对利用的含义 |
| --- | --- | --- | --- |
| `0x00000000` | `KILL_THREAD` | 杀当前线程 | 一碰就断（多线程时进程可能还活着） |
| `0x00010000` | `KILL`（老别名） | 同 KILL_THREAD | 同上 |
| `0x00030000` | `TRAP` | 发 SIGSYS | 有 handler 时可改 `ucontext` → 特殊利用点 |
| `0x00050000` | `ERRNO` | 返回 `-errno` | **进程活着但调用无效**，最容易误判 |
| `0x7FC00000` | `USER_NOTIF` | 交给 supervisor | 需要另一个进程应答，一般题里见不到 |
| `0x7FF00000` | `TRACE` | 交给 ptrace 者 | 调试场景 |
| `0x7FFC0000` | `LOG` | 记日志后放行 | **等价 ALLOW**，别判成禁止 |
| `0x7FFF0000` | `ALLOW` | 放行 | 能用 |
| `0x80000000` | `KILL_PROCESS` | 杀整个进程 | 绝对不能碰 |

来源：`uapi/linux/seccomp.h`；本文的沙箱 dump 实测出现 `0x80000000`（KILL_PROCESS）、`0x00050001`（ERRNO(1)）、`0x7fff0000`（ALLOW）三种。

### 2.4 syscall 号对照（只列本 skill 用到的）

| 名字 | x86-64 | i386 | 参数（x86-64） |
| --- | --- | --- | --- |
| `read` | 0 | 3 | `(fd, buf, count)` |
| `write` | 1 | 4 | `(fd, buf, count)` |
| `open` | 2 | 5 | `(path, flags, mode)` |
| `openat` | 257 | 295 | `(dirfd, path, flags, mode)` |
| `sendfile` | 40 | 187 | `(out_fd, in_fd, offset*, count)` |
| `mmap` | 9 | 90 | `(addr, len, prot, flags, fd, off)` |
| `mprotect` | 10 | 125 | `(addr, len, prot)` |
| `execve` | 59 | 11 | `(path, argv, envp)` |
| `execveat` | 322 | 322 | `(dirfd, path, argv, envp, flags)` |
| `exit` | 60 | 1 | `(status)` |
| `rt_sigreturn` | 15 | 173 | `(void)` |
| `getdents64` | 217 | 220 | `(fd, dirp, count)` |

`AT_FDCWD = -100`；`O_RDONLY = 0`；`PROT_READ|WRITE|EXEC = 7`；`MAP_PRIVATE|ANONYMOUS = 0x22`。

### 2.5 架构差异

| 架构 | ARCH 值 | syscall 指令 | 是否有 `open` |
| --- | --- | --- | --- |
| x86-64 | `0xC000003E` | `syscall` | 有（2），现代 libc 已不用 |
| i386 | `0x40000003` | `int 0x80` | 有（5） |
| AArch64 | `0xC00000B7` | `svc #0` | **没有**，只有 `openat`(56) |
| ARM32 | `0x40000028` | `swi #0` | 有（5） |
| RISC-V 64 | `0xC00000F3` | `ecall` | 只有 `openat`(56) |

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| 调 `execve` 后进程不退出也不回 shell | `RET_ERRNO` 生效（返回 -1） | `helper.py parse-seccomp --in dump.txt` 看 `execve` 落哪组 | 转 ORW；别怀疑环境 |
| `retfq` 后立刻被杀 | dump 有 arch 白名单 | 看 `parse-seccomp` 的 `i386 probe` 行 | 放弃 32 位路线 |
| ORW 输出空 | `openat` 返回 -1 被当 fd | 先只 `openat`+`write` 回显 fd | 检查路径字符串与 `O_RDONLY`/`AT_FDCWD` |
| 输出被截断/多乱码 | `write` 长度用了常量而非 `read` 返回值 | `objdump -D -b binary -m i386:x86-64 sc.bin` | `mov rdx, rax` 后再 `syscall` |
| 沙箱里段错误在 shellcode 首字节 | 页不可执行或 `read` 长度超页 | `gdb -ex 'info proc mappings'` | 换 `mprotect` 路线，或限制长度 |
| 编码后跑飞 | key 落在坏字节表里 / `len` 写错 | `helper.py encode --hex ... --find-key --json` 看 `verify` | 用 `--find-key`；`verify` 必须 `ok` |
| `unknown_ret(0x...)` | 遇到不认识的 `SECCOMP_RET_*` | 看 raw `K` 低 16 位 | 按 `ret & 0xffff0000` 手判，别猜 |
| dump 只有 `prctl` 没有过滤器 | 程序只设了 `no_new_privs` | `strings -a ./bin \| grep -i seccomp` | 结论写 `prctl-only`，按无沙箱处理 |
| `raw BPF 长度不是 8 的倍数` | 传的不是 `sock_filter[]`（可能是 `sock_fprog` 结构或文本） | `xxd bpf.bin \| head -3` | 用 `--in dump.txt` 走文本解析，或截掉 `sock_fprog` 头 |
| `parse-seccomp` 说 `架构不支持` | `e_machine` 不在骨架覆盖范围 | `readelf -h ./bin \| grep Machine` | amd64/i386 之外转 `pwn-cross-arch-mips-arm` |

## 4. 交付物与画布字段

| 项 | 要求 |
| --- | --- |
| `artifacts/seccomp_dump.txt` | `seccomp-tools dump` 的**原始文本**（不许手抄摘要） |
| `artifacts/orw_*.txt` | shellcode hex + 逐条汇编 + 偏移（`orw --out` 直接产出） |
| `artifacts/encode_*.txt` | key、编码体、stub、`verify` 结论 |
| `artifacts/sandbox_run.log` | 沙箱实跑回显（含 flag 原文与对照组） |
| 画布节点 | `ev_seccomp_dump_*` / `cap_orw_*` / `act_encode_*` / `find_*` |
| 边标签 | dump → 能力 `verifies`；能力 → 编码/触发 `escalates`；实跑 → `verifies` |

`canvas_meta` 三件套；`offset_formula` 写清 BPF 求值口径（如 `nr=0, arch=4, args[0]=16`）或 shellcode 里 `rel32` 的算式，`gdb` 写 `catch syscall seccomp` 的断点回显，`blocker` 写当前卡点（如"execve 落 ERRNO，不能按被杀处理"）。

## 5. shellcode 输入通道与长度上限

| 输入方式 | `\x00` | `\x0a` | 长度上限 | 处理 |
| --- | --- | --- | --- | --- |
| `read(0, rwx_page, n)` | 能吃 | 能吃 | 页大小 / `n` | 直接用，`bad_count` 只作记录 |
| `recv` | 能吃 | 能吃 | 缓冲区 | 同上 |
| `strcpy`/`gets`/`scanf("%s")` | **截断** | **截断** | 无 | 必须先 XOR/等价改写，且 `verify == ok` |
| 环境变量（`envp`） | 不能 | 不能 | 受 `ARG_MAX` | 只能用可见字符编码，本 skill 不给编码器 |
| `mmap(PROT_EXEC)` 后自读 | 能吃 | 能吃 | 页大小 | 注意读长度用返回值，不用常量 |

编码后的判断标准只有两条：`encoded_bad == []`（编码体无坏字节）与 `verify == "ok"`（解回来与原文逐字节相同）。**"看起来像 ASCII" 不算证据**，`alnum_ratio` 只是参考。

## 6. 施工顺序（照这个顺序做）

1. `seccomp-tools dump ./bin`（或 `catch syscall seccomp` 后读 `prog.filter`）把原文落到 `artifacts/`。
2. `helper.py parse-seccomp --in dump.txt`：先看 `arch_check`，再看 `ALLOW` 行，最后看 `ERRNO` 里有没有 `execve`。
3. `helper.py recommend --in dump.txt`：确认 `best`，把被判死的路线记下来（尤其 `orw-i386` 是否因为 arch 校验死掉）。
4. `helper.py orw --arch .. --variant .. --path ..`：生成骨架，确认汇编清单里每条 syscall 的号都在 ALLOW 集合里。
5. `helper.py sc-check --hex ... --bad ...`：按实际输入通道决定要不要编码。
6. 需要编码就 `helper.py encode --find-key --bad ...`，确认 `verify == ok` 且 `encoded_bad == []`。
7. 本地沙箱实跑：先给 flag 文件，再 `./sandbox < sc.bin`；能打印 flag 原文才算过。
8. 跑对照组：把被禁的 syscall（本 skill 的样本是 `execve`）放进 shellcode，确认它"返回 -1 但不杀进程"，与 dump 判读一致。

## 7. 常见误判（看似结论，其实没证据）

| 说法 | 为什么不成立 | 正确的说法 |
| --- | --- | --- |
| "看到 `prctl` 就有 seccomp" | `PR_SET_NO_NEW_PRIVS` 只是准备条件 | "只在 `PR_SET_SECCOMP`/`seccomp_load` 之后才有过滤" |
| "`execve` 被禁了" | 可能是 `ERRNO`（放行但失败）或 `TRAP`（可捕获） | "execve 落 `ERRNO(1)`：返回 -1，不杀进程" |
| "dump 里没列出 `openat` 就是不能用" | 未列出的号走默认分支，可能默认 ALLOW | "逐号求值，默认动作也要算" |
| "切 32 位就能绕过" | 有 arch 校验时直接 KILL_PROCESS | "arch 校验存在 → retfq 必死，改用 amd64 的 open(2)" |
| "shellcode 里没有 `\x00` 就一定行" | 还可能撞 `\x0a`/`\x0d`、长度超页、目标页不可执行 | "按输入通道的坏字节集合扫，长度对照页大小" |
| "ORW 写 `write(1, buf, 0x100)` 最省事" | 会把 flag 后面的垃圾一起打出来 | "`mov rdx, rax` 用 `read` 的返回值" |
| "`openat` 第一参数随便填" | 必须是 `dirfd`（`AT_FDCWD = -100`），不是 fd | "`mov rdi, -100`" |
| "本地通了远端就通" | 远端 arch/内核版本/过滤器可能不同 | "远端再 dump 一次，别复用本地结论" |
