# pwn-cross-arch-mips-arm · 检查清单

三块内容：**触发判据（谁该走这个 skill）** / **结构事实与版本差异矩阵（偏移从哪来）** / **排错表（现象 → 一条命令定位）**。

---

## 1. 触发判据

### 1.1 落到本 skill 的样本长什么样

| 现象 | 判据（可判定） |
| --- | --- |
| `file ./bin` 输出含 `ARM aarch64` / `ARM EABI5` / `MIPS` / `RISC-V` | 非 x86 系 → 本 skill 起始 |
| `readelf -h` 的 `Flags` 非 0（ARM `0x5000400`、MIPS `0x70001001`） | `e_flags` 有 ABI 信息，必须先拆 |
| `readelf -h` 的 `Data` 是 `2's complement, big endian` | 大端目标（MIPS/PPC 常见），payload 打包口径要改 |
| 题目给了 `run.sh` 里的 `qemu-arm -L ...` 或 Dockerfile 的 `qemu-user-static` | 运行环境已定，直接进 §2 |
| `ldd ./bin` 报 `not a dynamic executable` 且架构非 x86 | 静态跨架构：无 libc 泄露面 |
| 手上二进制能在宿主直接跑（`./bin` 成功） | **不是**本 skill：x86 系走 `pwn-stack-rop-ret2libc` / `pwn-env-triage-patch` |

### 1.2 反向判据（该转哪个 skill）

| 手上的状态 | 不归本 skill，转 |
| --- | --- |
| 还没拿到保护面五项（NX/PIE/Canary/RELRO/FORTIFY）与危险导入 | `re-to-pwn-handoff`（本 skill 只消费它的 `handoff.json`） |
| 伪代码看不懂、需要脱壳/去混淆/绕反调试 | `re-unpack-antidebug`、`re-obfuscation-mba` |
| 有 seccomp 但没 dump 出 BPF 规则 | `pwn-shellcode-seccomp-orw`（dump 与坏字节编码归它） |
| 漏洞在堆上（tcache/unsorted/FSOP）且跨度只差"每格几字节" | `pwn-heap-tcache-fastbin` / `pwn-heap-fsop-iofile` 为主，本 skill 只提供运行时口径 |
| 有格式化字符串原语，但还没规划最小增量写 | `pwn-fmtstr-exploitation` |
| 目标已拿到 shell，要做跳板/横向 | `kali-mcp` 侧 skill |

### 1.3 进 skill 后的三个硬前置

1. `qemu-<arch>` 能在本机跑起目标（`--version` 出版本号 + 目标能打印 banner）。
2. `gdb-multiarch` 能 attach 上 gdb stub（`target remote :1234` 不 refused）。
3. `identify` 输出的 `machine_id`/`EI_DATA`/`e_flags` 与 `readelf -h` 完全一致。

三条缺任何一条，先补环境（SKILL.md §9），别急着算偏移。

---

## 2. 结构事实矩阵（偏移与取值的来源）

### 2.1 `e_machine` → 运行时口径（来源：`helper.py identify`，与 `readelf -h` 一致）

| e_machine | 名字 | 32/64 | qemu 名（LE/BE） | gdb `set architecture` | 推荐 `-L` |
| --- | --- | --- | --- | --- | --- |
| 3 | i386 | 32 | qemu-i386 / qemu-i386 | `i386` | 无（x86 宿主原生） |
| 62 | x86-64 | 64 | qemu-x86_64 / qemu-x86_64 | `i386:x86-64` | 无 |
| 40 | ARM | 32 | qemu-arm / **qemu-armeb** | `arm` | `/usr/arm-linux-gnueabihf`（hard）/ `...gnueabi`（soft） |
| 183 | AArch64 | 64 | qemu-aarch64 / **qemu-aarch64_be** | `aarch64` | `/usr/aarch64-linux-gnu` |
| 8 | MIPS | 32 | **qemu-mipsel** / qemu-mips | `mips`（大端要 `set endian big`） | `/usr/mipsel-linux-gnu` / `/usr/mips-linux-gnu` |
| 8 | MIPS | 64 | qemu-mips64el / qemu-mips64 | `mips:isa64` | `/usr/mips64el-linux-gnuabi64` / `.../mips64-linux-gnuabi64` |
| 243 | RISC-V | 64 | qemu-riscv64 | `riscv:rv64` | `/usr/riscv64-linux-gnu` |
| 243 | RISC-V | 32 | qemu-riscv32 | `riscv:rv32` | `/usr/riscv32-linux-gnu` |

判据：**表里"BE"列只在大端目标上生效**，判据是 `EI_DATA == 2`，不是文件名（`busybox` 叫什么都可能是 BE）。

### 2.2 `e_flags` 拆解表（来源：`<elf.h>` 的 `EF_*` 常量；value 为实测样本值）

| 架构 | 位域 | 掩码 | 含义（实测值示例） |
| --- | --- | --- | --- |
| ARM | EABI 版本 | `0xFF000000 >> 24` | `0x5` = EABI5（现代 armhf/armel）；`0x0` = 未标注，可能 OABI（syscall 号口径不同） |
| ARM | `EF_ARM_ABI_FLOAT_SOFT` | `0x200` | soft-float → `/usr/arm-linux-gnueabi` |
| ARM | `EF_ARM_ABI_FLOAT_HARD` | `0x400` | hard-float → `/usr/arm-linux-gnueabihf`（实测样本 `0x5000400`） |
| ARM | `EF_ARM_BE8` / `EF_ARM_LE8` | `0x00800000` / `0x00400000` | BE8：指令大端、数据小端，别一律按大端打包 |
| MIPS | `EF_MIPS_ARCH` | `0xF0000000 >> 28` | 6 = MIPS32、7 = MIPS64、1..5 = MIPS I..V、9/10 = 32r2/64r2 |
| MIPS | `EF_MIPS_ABI` | `0x0000F000` | `0x1000`=o32、`0x2000`=o64、`0x3000`=eabi32、`0x4000`=eabi64 |
| MIPS | `EF_MIPS_ABI2` | `0x00000020` | n32（32 位指针 + 64 位寄存器，`-L` 要用 `...gnuabin32`） |
| MIPS | `EF_MIPS_NAN2008` / `EF_MIPS_PIC` / `EF_MIPS_CPIC` | `0x400` / `0x2` / `0x1` | NAN2008 影响浮点常量；PIC/CPIC 意味着 `$gp` 要正确才跳得进叶子函数 |
| RISC-V | `EF_RISCV_RVC` | `0x1` | 置位 → 存在 2 字节压缩指令，gadget 可能落 2 字节边界 |
| RISC-V | `EF_RISCV_FLOAT_ABI` | `0x6` | 0=soft、2=single、4=double（`lp64d` 最常见）、6=quad |
| AArch64 | （无 ABI 位） | — | `e_flags` 恒 0，ABI 只能从 `EI_CLASS` + `PT_INTERP` 推 |

### 2.3 传参/返回寄存器（来源：各架构 psABI；`helper.py regmap --json`）

| 架构 | syscall 号 | 传参 | 返回 | 返回地址 | 指令 | execve 号 | 栈对齐 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| x86-64 | rax | rdi,rsi,rdx,r10,r8,r9 | rax | 栈 (`$rsp`) | `syscall` | 59 | 16 |
| i386 | eax | ebx,ecx,edx,esi,edi,ebp | eax | 栈 (`$esp`) | `int 0x80` | 11 | 16 |
| AArch64 | x8 | x0-x5 | x0 | **x30(lr)** | `svc #0` | 221 | **16** |
| ARM32 | r7 | r0-r3（r4-r5 备） | r0 | lr(r14) | `svc #0` | 11（EABI） | 8 |
| MIPS o32 | `$v0`($2) | `$a0-$a3` | `$v0` | **`$ra`($31)** | `syscall` | 4011 | 8 |
| RISC-V RV64 | a7(x17) | a0-a5 | a0(x10) | ra(x1) | `ecall` | 221 | 16 |

来源标注：AArch64/ARM 的号与 `asm-generic/unistd.h` 对得上；MIPS o32 的 4011 = `4000 + 11`（o32 偏移 4000），n32/n64 号不同，**换 ABI 必须重查**。

### 2.4 结构类偏移（跨架构题真正会用到的那几个）

| 对象 | 字段 | 来源 | 说明 |
| --- | --- | --- | --- |
| AArch64 栈帧 | saved x29 `[sp+0]`、saved x30 `[sp+8]`、buf 常在 `sp+0x10` | AAPCS64 + 编译器 epilogue | 前向溢出先踩到**调用者**的 saved 寄存器 |
| ARM32 栈帧 | `pop {r4-r7, pc}` 形态 | 编译器 epilogue | `pc` 可直接 pop，控流不需要 `bx` |
| MIPS 栈帧 | `$ra` 保存在 `addiu $sp,$sp,-N` 之后的 `sw $ra,N-4($sp)` | `objdump -d` 可见 | 覆盖点 = 帧顶 - 4，别忘了 delay slot 那一格 |
| RISC-V 栈帧 | `sd ra, off(sp)` / `ld ra, off(sp)` | RVC 下 `c.sdsp` 只编码部分偏移 | 压缩指令让偏移表更花，以反汇编为准 |

> 这三格**不是**从某份 libc 的 `pahole` 输出抄来的，而是 psABI 的调用约定 + 编译器 epilogue 形态；具体题目仍以 `x/12gx $sp` 实测为准。

### 2.5 结构判定 vs 常见误区（每条都能用一条命令证伪）

| 直觉判断 | 事实 | 一条命令证伪 |
| --- | --- | --- |
| 文件名叫 `busybox` 就是小端 | 路由器固件里 BE 版很常见 | `readelf -h ./busybox \| grep Data` |
| 静态链接一定跑不起来 | 静态目标 qemu 直接跑，不需要 `-L` | `readelf -l ./bin \| grep -c INTERP`（0=静态） |
| ARM 目标一律 armhf | armel（soft-float）在嵌入式里同样常见 | `readelf -h ./bin \| grep Flags`（看 `0x200`/`0x400`） |
| 64 位 MIPS 就是 n64 | 还有 n32（32 位指针 + 64 位寄存器） | `readelf -h ./bin \| grep Flags`（`0x20`=ABI2） |
| `e_entry` 就是 `_start` | ARM 的入口末位为 1 表示 Thumb | `readelf -h ./bin \| grep Entry`（末位） |
| qemu 里地址固定 = 没有 ASLR 也能打远端 | qemu-user 只在本地不模拟 ASLR | 看题目是否有 `setarch -R`，或远端两次 `cat /proc/self/maps` |
| `gdb` 能 attach 就能下符号断点 | remote 模式没有符号上下文 | `b main` 后 `info break` 看是否 settle 到 0x0 |

---

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `qemu-arm: No such file or directory`（文件存在） | 动态目标缺 `-L`，`ld.so` 找不到 | `readelf -l ./bin \| grep INTERP` | `qemu-arm -L /usr/arm-linux-gnueabihf ./bin` |
| `qemu: uncaught target signal 4 (Illegal instruction)` | Thumb 位搞反 / 跳了数据区 | `gdb-multiarch -ex 'set architecture arm' -ex 'x/4i $pc'` | Thumb 地址 `|1`；ARM 指令末位必须 0 |
| gdb 反汇编全是 `udf #0` / `b.n` 乱码 | 端序没设 | `set endian big` 后再 `x/8i $pc` | 大端目标必须显式 `set endian big` |
| `Program received signal SIGBUS` 且栈没变 | AArch64 sp 未 16 字节对齐 | `p/x $sp & 0xf` | 链首补 8 字节占位，或换 `ldp` 跳板 |
| 断点 `b *0x...` 反复命中同一处 | gadget 末尾用 `ret` 但 x30 没更新 | `x/6i $pc` 看 epilogue 是否 `ldp x29,x30,...` | 每个 gadget 必须以 `ldp x29,x30,[sp],#0x10; ret` 收尾 |
| 链子整体差 4 字节，单个 gadget 都对 | MIPS delay slot 少算一格 | `x/4i $pc` 看跳转后是否紧跟 `nop` | 每格按 8 字节（gadget + delay slot）排 |
| 大端 MIPS payload 崩在 `0x6e69622f` 这类"字符串地址" | `p32()` 用了小端 | `python3 -c "print(p32(0xdeadbeef, endian='big').hex())"` | `p32(x, endian='big')`，并设 `context.endian='big'` |
| 本地稳定远端必崩、且本地无 ASLR | qemu-user 不模拟 ASLR | `cat /proc/sys/kernel/randomize_va_space`（宿主）对比 | 本地验证用 `setarch -R`；远端必须留泄露段 |
| `execve("/bin/sh")` 返回 -8（ENOEXEC） | qemu 拿宿主 x86 的 `/bin/sh` 去执行 | `qemu-aarch64 -strace ./bin` | 改 ORW，或塞同架构静态 shell |
| 往栈写 shellcode 后跳过去执行旧指令 | MIPS I-Cache 不同步 | `strace -e mprotect` 看有无 PROT_EXEC | 先 `mprotect(PROT_EXEC)` + `cacheflush` 再跳 |
| `-strace` 里 `read(0,...,0x200)` 之后没有任何 syscall | 链子第一跳就崩了 | `gdb-multiarch -ex 'b *0x...' -ex c` | 先核 x30/`$ra` 覆盖值本身是否规范地址 |
| `gdb-multiarch` 报 `Remote connection closed` | qemu 先退出了（比如被 `read` 的 EOF 打死） | 看 qemu 侧 stderr | qemu 必须在 gdb attach 前保持阻塞（`-g`），输入用文件重定向 |
| `ROPgadget` 在 AArch64 上只找到几条 | 默认只搜 `pop/ret` 形态，AArch64 没有 | `ROPgadget --binary ./bin \| grep 'ldp x29, x30'` | 改按 `ldp/ldr/br/blr` 搜；必要时 `--multibr` |
| RISC-V 上 gadget 地址差 2 字节 | C 扩展的 2 字节压缩指令 | `x/2i 0x<gadget>` 看是否落在指令中间 | `ROPgadget --multibr`；手工扫按 2 字节步进 |
| ARM32 `pop {r0, pc}` 跳过去 SIGSEGV 在 0x0 | `pc` 被 pop 但栈上那格是 0 | `x/6wx $sp` 定位 `pc` 槽 | payload 里 `pc` 槽必须填真实 gadget 地址 |
| `qemu-mipsel` 报 `Invalid ELF image for this architecture` | `e_machine` 对但 ABI/端序不匹配（如拿 mips 跑 mipsel） | `python3 scripts/helper.py identify --elf ./bin` | 按 `EI_DATA` 换 `qemu-mipsel` / `qemu-mips` |
| ORW 打出空内容但 `write` 返回正数 | `read` 的 fd 取错（open 返回的 fd 不是 3） | `-strace` 看 `openat(...) = ?` 的实际返回值 | 链子里用实际 fd，或先 `dup2` 到固定号 |

---

## 4. 交付前自检（脚本化）

```bash
python3 scripts/helper.py identify --elf ./bin --json        # 三格事实
python3 scripts/helper.py qemu-cmd --elf ./bin --strace --gdb-script --out t.gdb
python3 scripts/helper.py regmap --arch aarch64 --json        # 传参/返回地址口径
python3 scripts/helper.py gen-exp --arch aarch64 --offset 0x28 --out exp.py
python3 scripts/helper.py selftest --json                    # failed 必须为 0
```

四条都过，才把 `cap_*` 节点落画布；任何一条不过，说明运行时口径还没定，先回去补 §1.3 的三个硬前置。

### 4.1 归档要求（给下一个人用，不给自己看）

| 产物 | 内容 | 判据 |
| --- | --- | --- |
| `artifacts/identify_<arch>.json` | `identify --json` 原样输出 | 含 `machine_id`/`ei_data`/`e_flags.raw`/`runtime.qemu` 四键 |
| `artifacts/gdb_<arch>.gdb` | `qemu-cmd --gdb-script` 产物 | 含 `set architecture`、`target remote :PORT`、`b *0x...` |
| `artifacts/exp_<arch>.py` | `gen-exp` 骨架 | `context.arch/endian/bits` 三行直接可见 |
| `artifacts/<arch>_crash.txt` | 三次崩点的 gdb 文本 | 三次 `$pc`/x30/`$ra` 完全一致 |

四条归档缺任意一条，等于把"能打通"降级成"我记得能打通"。
