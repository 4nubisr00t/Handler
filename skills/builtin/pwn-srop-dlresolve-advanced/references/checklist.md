# pwn-srop-dlresolve-advanced · 检查清单

## 1. 触发判据

### 1.1 落到本 skill 的现象

| 现象 | 判据 | 本 skill 的动作 |
| --- | --- | --- |
| 保护面读出来 `NX=on`、`PIE=off`、`RELRO=full`，`got_writable=false` | 改 GOT 路线被封 | 走 SROP 或 ret2dlresolve，别再试"写 `.got.plt`" |
| `ROPgadget --only 'syscall'` 有命中，但 `pop rdi`/`pop rsi` 一个都没有 | 寄存器控制为零 | SROP（`syscall` 一个 gadget 顶 20 个寄存器） |
| `grep -c syscall` = 0，但 `.plt`/`.dynsym`/`.bss` 齐全 | 没有 `syscall` | ret2dlresolve（fake `Elf64_Sym`+`Rela`，loader 替你解析） |
| 程序只 `write`/`puts` 固定字符串，无格式化字符串、无 `write(1, ptr, n)` | 无 leak 原语 | 保留部分覆盖 / BROP；不要幻想"先泄露再 ROP" |
| 目标由 xinetd/socat `-T` 拉起，`ps -ef` 里能看到 `fork` 循环 | fork 型 | BROP 可用（每次连接同一份 ASLR） |
| 服务已是"单进程常驻"，崩一次服务就没了 | 非 fork | BROP 不可用，转部分覆盖 / 一次成型链 |
| 已有 `environ`/stack 泄露但还差 `pop rdi` | 半个原语 | `partial` 把返回地址挪回可控点；或 SROP 直接一次成型 |
| 只有 `leave; ret`，没有 `pop`/`syscall` | gadget 面极窄 | 先 `ROPgadget` 全表数一遍；真没有就 `partial` 回主循环，再等一次 `read` |
| `read` 的第三参数是常量 0x200，但缓冲区只有 0x40 | 溢出确定 | 先量 `ret_off`（序幕反汇编），再谈走哪条路 |
| 目标 ELF 只有 `.plt` 4 个桩、`.dynsym` 5 个符号 | dlresolve 可用但名字受限 | `elfinfo` 看 `.dynstr` 里有没有 `system`/`execve`/`sh` 子串 |

### 1.2 反向判据：不归本 skill

| 手上的状态 | 该转去 |
| --- | --- |
| 有稳定 leak（`puts@got` 回显）+ 充足 gadget | `pwn-stack-rop-ret2libc`（ret2libc/ret2csu 更短） |
| 需要 `%n` 写 GOT / 改返回地址 | `pwn-fmtstr-exploitation` |
| 堆 UAF / tcache / FSOP | `pwn-heap-tcache-fastbin`、`pwn-heap-fsop-iofile` |
| seccomp 只放行 `open/read/write`，SROP 之后要 ORW | `pwn-shellcode-seccomp-orw` |
| 栈溢出点、偏移、保护面都还没实测 | `re-to-pwn-handoff`（先交接再谈利用） |
| 只是要稳定 exp 三态模板与重试 | `pwn-exploit-stabilize-debug` |
| 目标架构是 MIPS/ARM 且要 qemu 联调 | `pwn-cross-arch-mips-arm` |
| 溢出点在堆（`malloc` 后写越界） | `pwn-heap-tcache-fastbin` |
| 需要绕过 canary（fork 爆破 / TLS 泄露） | 本 skill 的 BROP 章节可复用 oracle，但主体归 `pwn-stack-rop-ret2libc` |

## 2. 关键结构体偏移与版本矩阵

### 2.1 amd64 `rt_sigreturn` frame（0xF8 字节）

来源：本仓库 `scripts/helper.py srop` 的槽位表，与 pwntools `SigreturnFrame(arch='amd64')` 的 `registers` 字典逐项对齐，并在本地同构靶子上真打验证（`bytes.fromhex(helper) == bytes(fr)` 为 True，且 `execve("/bin/sh")` 成功）。

| 槽位 | 偏移 | 宽度 | 说明 |
| --- | --- | --- | --- |
| `uc_flags` | 0x00 | 8 | 一般 0 |
| `&uc` | 0x08 | 8 | 一般 0 |
| `uc_stack.ss_sp` | 0x10 | 8 | 不参与恢复，可 0 |
| `uc_stack.ss_flags` | 0x18 | 8 | 同上 |
| `uc_stack.ss_size` | 0x20 | 8 | 同上 |
| `r8`~`r15` | 0x28~0x60 | 8×8 | 顺序 r8,r9,r10,r11,r12,r13,r14,r15 |
| `rdi` | 0x68 | 8 | 第 1 参数 |
| `rsi` | 0x70 | 8 | 第 2 参数 |
| `rbp` | 0x78 | 8 | — |
| `rbx` | 0x80 | 8 | — |
| `rdx` | 0x88 | 8 | 第 3 参数 |
| `rax` | 0x90 | 8 | execve=59 / read=0 / write=1 |
| `rcx` | 0x98 | 8 | — |
| `rsp` | 0xA0 | 8 | **必须 > frame 基址**，否则恢复后 `ret` 弹到帧内部 |
| `rip` | 0xA8 | 8 | 恢复后的 pc |
| `eflags` | 0xB0 | 8 | 0x202（缺 IF 会立刻异常） |
| `csgsfs` | 0xB8 | 8 | `cs｜gs<<16｜fs<<32｜ss<<48` = `0x2b000000000033` |
| `err` | 0xC0 | 8 | 0 |
| `trapno` | 0xC8 | 8 | 0 |
| `oldmask` | 0xD0 | 8 | 0 |
| `cr2` | 0xD8 | 8 | 0 |
| `&fpstate` | 0xE0 | 8 | 0（非 0 会让内核去读 FPU 状态） |
| `__reserved` | 0xE8 | 8 | 0 |
| `sigmask` | 0xF0 | 8 | 0 |

### 2.2 i386 / AArch64 最小可用子集

| 架构 | 长度 | 关键槽 | 说明 |
| --- | --- | --- | --- |
| i386 | 0x50 | `eax@0x2C` `eip@0x38` `cs@0x3C` `eflags@0x40` `ss@0x48` | 参数走栈：`esp@0x1C` 指向参数区；`cs=0x23`、`ss=0x2b` |
| AArch64 | 0x258 | `x0@0x138` `sp@0x230` `pc@0x238` `magic@0x250` | `magic` 必须 `0x1000000`；最小子集 x0~x2+sp+pc+magic |

### 2.3 ret2dlresolve 结构

| 项 | amd64 | i386 | 来源 |
| --- | --- | --- | --- |
| 符号结构 | `Elf64_Sym` 24 字节：`st_name(4) st_info(1) st_other(1) st_shndx(2) st_value(8) st_size(8)` | `Elf32_Sym` 16 字节：`st_name(4) st_value(4) st_size(4) st_info(1) st_other(1) st_shndx(2)` | `elf.h` |
| 重定位结构 | `Elf64_Rela` 24：`r_offset(8) r_info(8) r_addend(8)` | `Elf32_Rel` 8：`r_offset(4) r_info(4)` | `elf.h` |
| `r_info` | `(sym_index << 32) ｜ 7` | `(sym_index << 8) ｜ 7` | `ELF64_R_INFO` |
| `reloc_index` | `(rela_addr - DT_JMPREL) / 24` | `(rela_addr - DT_JMPREL) / 8` | `reloc_offset()` |
| `sym_index` | `(sym_addr - DT_SYMTAB) / 24` | `(sym_addr - DT_SYMTAB) / 16` | `_dl_fixup` 指针算术 |
| `st_name` | `str_addr - DT_STRTAB`（32 位有符号，须 >0） | 同 | 同上 |
| `r_offset` | 解析结果落点，`_dl_fixup` 会写入 | 同 | 需可写 |
| 类型常量 | `R_X86_64_JUMP_SLOT = 7` | `R_386_JUMP_SLOT = 7` | `elf.h` |

夹具实测（`vuln`，`--addr 0x404100`）：`sym@0x404108 / str@0x404120 / rela@0x404138`，`st_name=0x3c48`、`sym_index=654`、`reloc_index=631`。`.dynstr` 实测长度仅 145 字节，而 `st_name` 要 15432 → **靠的是 loader 不校验上界，不是算错**。

### 2.4 保护面与路线

| 保护面 | 取值 | 对 SROP | 对 ret2dlresolve |
| --- | --- | --- | --- |
| NX | on | 无影响（SROP 是 syscall，不放 shellcode） | 无影响 |
| PIE | off | 全链地址立即数可用 | 必须 off，否则 `.bss`/`plt0` 都要先泄露 |
| RELRO | partial | 无影响 | 可用（更快：直接 `free@got=system`） |
| RELRO | full（`-z now`） | 无影响 | **仍可用**：走 `link_map` 兜底路径，`plt0` 照样进 `_dl_runtime_resolve` |
| Canary | on | 需要先泄露或爆破 | 同 |
| FORTIFY | on | 无影响 | `read` 变 `__read_chk` 时注意参数顺序 |

### 2.5 内核版本差异（SROP 侧）

| 内核/场景 | 现象 | 口径 |
| --- | --- | --- |
| ≥5.x x86-64 | `rt_sigreturn` 要求整段 0xF8 且 `cs` 合法 | 本 skill 实测（本地 6.x 上 0xF8 全字段通过） |
| 帧短于 0xF8 | `SIGSEGV` 在 `restore_sigcontext`，`rip` 保留旧值 | 实测确认（按 0x100 发送时必崩） |
| `x32` ABI | syscall 号要 `｜0x40000000` | 本 skill 不覆盖，遇 `__X32_SYSCALL_BIT` 转 `pwn-cross-arch-mips-arm` |
| AArch64 | `magic=0x1000000` 缺失直接 `EINVAL` | 实测确认 |

### 2.6 地址账本：一次 dlresolve 涉及的全部数字（夹具实测）

| 名字 | 值 | 怎么核对 |
| --- | --- | --- |
| `DT_SYMTAB` | `0x4003b8` | `readelf -d` + `elfinfo --json` 的 `anchors.dynsym` |
| `DT_STRTAB` | `0x4004d8` | 同上，须与 `.dynstr` 节地址一致 |
| `DT_STRSZ` | `145` | `readelf -d`；用来证明 `st_name` 越界是"故意的" |
| `DT_JMPREL` | `0x400610` | 与 `.rela.plt` 节地址一致才说明没有 `DT_REL`/`RELA` 混用 |
| `DT_PLTRELSZ` | `192` | `192 / 24 = 8` 个 PLT 重定位 |
| `DT_PLTREL` | `RELA`(7) | 决定读 24 还是 8 字节/项 |
| `DT_PLTGOT` | `0x403f98` | `.got.plt` 起点；`GOT[1]=link_map`、`GOT[2]=_dl_runtime_resolve` |
| `.plt` 基址 | `0x401020` | `plt0`；桩步长 `0x10` |
| `read@plt` | `0x401060` | `plt0 + 0x10*(3+1)`，`push 3` 与 `.rela.plt[3]` 对齐 |
| `st_name` | `0x3c48` (15432) | `str_addr - DT_STRTAB` |
| `sym_index` | `654` (0x28e) | `(sym_addr - DT_SYMTAB) / 24`，必须整除 |
| `reloc_index` | `631` (0x277) | `(rela_addr - DT_JMPREL) / 24`，必须整除且 ≤ `0x7fffffff` |
| `r_info` | `0x28e00000007` | `(sym_index << 32) ｜ 7` |
| `r_offset` | `0x404150` | 解析结果落点，必须在可写页、且不压 sym/str/rela |

### 2.7 BROP 的成本账

| 搜索目标 | 空间 | 单次探测成本 | 备注 |
| --- | --- | --- | --- |
| stop gadget | `.text` 全段（约 4KB/页） | 1 次连接 | 命中判据："连上去不崩、能读到 banner/超时不断" |
| PLT 泄露器 | `(plt_end - plt_base) / 0x10` | 每项 1 次 | 只扫已知 `.plt` 区间，别全段扫 |
| `pop rdi; ret` | 字节约 `0x5f 0xc3`，可先本地搜字节再远程验证 | 每个候选 1 次 | 远程验证 > 本地假设：远程 libc 可能不同 |
| libc 基址 | 由泄露器读 `GOT.read` 反查 | 1 次 | 需要 libc-database 匹配尾部 3 nibble |

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `SIGSEGV` 在 `restore_sigcontext`，`rip` 是旧值 | 帧不完整 / `cs=0` | `x/32gx $rsp` 看 `0xb8` 处是否 `0x2b000000000033` | `srop --out` 重新生成整段 0xF8 |
| `rt_sigreturn` 后 `rip=0x2b` 或 `0x33` | frame 的 `rsp` 指回帧内部 | `p/x *(unsigned long*)($rsp+0xa0)` | `rsp = frame_addr + 0x100` 之上 |
| `rax` 是 `0xf8` 而不是 `0xf` | 两次 `read` 抢字节 | `p/x $rax`（在 syscall gadget 上断） | 分两次 `send`，中间 `sleep(0.2)` |
| `SIGSEGV` 在 `syscall` 这条指令本身，`rax=0x3b` 但 `rdi` 是 0 | frame 的 `rip` 指向 `syscall` 但 `execve` 参数没进 frame | `p/x $rdi $rsi $rdx` | 用 `--set` 逐字段核对，`rdi` 指向真实 `/bin/sh\0` |
| `_dl_fixup` 里 abort `unexpected reloc type` | `r_info` 低位不是 7（i386 忘了 `<<8`） | `x/gx <rela_addr>+8` | 照抄 helper 输出的 `r_info` |
| `_dl_fixup` 里 `SIGSEGV` 在 `_dl_lookup_symbol_x`/`strlen` | `st_name` 指向不可读地址（伪造串低于 `DT_STRTAB`，或偏移超 2^31） | `p/x $rsi`（此时是 `strtab+st_name`） | 伪造串放到 `.bss`（地址高于 `.dynstr`） |
| `jmp [got+8]` 直接崩、`rip=0` | 伪造区压到 `GOT[1]/GOT[2]` | `x/4gx <got_plt>` | `--addr` 换到 `.bss`，跑一遍 `elfinfo` 看 `writable` |
| `system` 执行了但参数是垃圾 | `rdi` 在跳 `plt0` 之前没摆好（amd64） | 在 `system` 上断，`p/x $rdi` | 链顺序：`pop rdi` → `/bin/sh` 地址 → `plt0` → `reloc_index` |
| partial 16 次全失败 | 目标高位与泄露值高位不一致 | `helper.py partial ... --json` 看 `reachable` | 换目标（同页）或补泄露 |
| BROP 每次结果都不同 | 不是 fork 服务 | `ps -ef ｜ grep -E 'xinetd｜socat'` | 换 `socat TCP-LISTEN:9999,reuseaddr,fork` 起靶子 |
| `probe()` 永远 True | 崩了但连接不断 | 判据换"回显含关键串" | 加 `p.recvrepeat(0.3)` 再判 |
| `*** stack smashing detected ***` | canary 未处理 | `p/x $fs_base+0x28` 对比写入值 | 先泄露 canary，或改走堆 |
| `partial` 打过去落到 `0x...00` 段错误 | 覆盖 2 字节时把页内偏移也改了 | `info proc mappings` 看原值与目标是否同页 | 目标必须与原值共享低 12 位 |
| frame 里 `rsp` 指向 `0x404060`（frame 自己） | 写 frame 时把 `rsp` 设成了 frame 基址 | `helper.py srop --json` 看 `rsp` 槽 | `rsp = frame + 0x100` 以上 |
| `syscall` 直接返回 `-EFAULT`（`rax=0xffffffffffffffea`） | `rsi` 指向不可写地址 | `p/x $rsi` + `vmmap` | frame 的落点必须是 `rw-p` 页 |
| `_dl_fixup` 断点没命中，先撞 `unexpected PLT reloc type` | `DT_PLTREL` 是 REL 却按 RELA 读 | `readelf -d ｜ grep PLTREL` | i386 样本优先按 `Elf32_Rel` 算 |
| `system` 跑完进程直接退出、拿不到交互 shell | `/bin/sh` 的 `argv[0]` 为空导致 dash 立即退出 | exp 里 `echo` 前置一个命令试试 | 传 `"/bin/sh"` 地址而不是 `"/bin/sh -c"` 结构 |

## 4. 上机前 60 秒核查

1. `checksec --file=<bin>`：`PIE` 决定能不能用立即数地址；`RELRO` 只影响 GOT 路线。
2. `objdump -d | grep -c syscall`：0 → 不能 SROP；≥1 → 记下地址并看后一条指令。
3. `ROPgadget --only 'pop|ret'`：`pop rdi` 有没有，决定 dlresolve 的 `rdi` 怎么摆。
4. `readelf -W -S | grep -E '\.bss|\.data'`：找 ≥0x100 字节可写区（SROP 要 0xF8）。
5. `info proc mappings`：确认可写区是整页 `rw-p`，别按节边界判断。
6. 序幕反汇编量 `ret_off`：`sub rsp,0xNN` + 8，且要看有没有 `push rbx`。
7. `elfinfo --json | jq .anchors`：`dynsym/dynstr/jmprel/plt0` 四件齐 → dlresolve 可行。
8. `dlresolve --addr <可写地址>`：输出的 `warnings` 必须为空。
9. `srop --out frame.txt`：`len(hex)/2 == 0xF8`，`csgsfs == 0x2b000000000033`。
10. `selftest --json`：`failed=0` 才允许把 helper 的数字抄进 exp。
