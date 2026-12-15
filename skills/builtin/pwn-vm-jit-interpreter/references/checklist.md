# `pwn-vm-jit-interpreter` 检查清单

## 1. 触发判据

### 1.1 落到本 skill（满足任一条）

| 现象 | 具体形态 |
| --- | --- |
| 二进制带一个"取字节 → 查表 → jmp"的循环 | `movzx eax,[vpc]` + `jmp qword [tbl+rax*8]`，或 `switch` 编译出的 `jpt_` 跳表 |
| 输入是"字节码/脚本/指令流"而不是明文 | 程序读文件或 `read(0,...)` 后按字节迭代，人读不懂但结构稳定 |
| handler 里有 VM 栈/寄存器数组 | `[r12+r13*8]` 成对自增自减，`[r14+rax*4]` 定 stride |
| 有 `mmap(PROT_READ\|WRITE\|EXEC)` 或运行时 `mprotect` | JIT/翻译缓存；`grep -i 'rwx' /proc/<pid>/maps` 有 `rwxp` 段 |
| 越界现象出现在"下标来自字节码"的位置 | `LOAD/STORE/PUSH/POP` 的操作数直接当索引用，中间无 `cmp` |

### 1.2 反向判据（不是本 skill，转出去）

| 现象 | 归谁 | 理由 |
| --- | --- | --- |
| opcode 表还没落地，只有疑似 dispatcher | `re-vm-bytecode` | 表要从跳表/trace 取证，本 skill 只消费表 |
| 样本是 VMProtect/Themida 那类商用虚拟化壳 | `re-unpack-antidebug` | 那是脱壳 + 反调试，不是自定义 VM 的语义漏洞 |
| VM 是 `QuickJS`/`Lua`/`WASM` 这类成熟解释器，漏洞在 JIT 优化器 | 按 CVE 走具体 exp，本 skill 只借 `§3` 的探测方法 | 那类漏洞是编译器 bug（类型混淆/寄存器分配），不是"索引没检查" |
| 有栈溢出但没有字节码入口 | `pwn-stack-rop-ret2libc` | 常规 ROP 链，不需要 VM 语义 |
| seccomp 规则拿到了但要构造 ORW 字节流 | `pwn-shellcode-seccomp-orw` | 本 skill 只决定"要不要 ORW"，shellcode 本体归它 |
| 越界落在堆上且要靠 tcache 布局 | `pwn-heap-tcache-fastbin` | 只有 §2.4 的 `realloc` 旧指针交界处两边都要写，写在哪边见下表 |

交界处的写法：**VM 语义（谁是索引、索引从哪来）归本 skill；chunk 布局（fd/bk/size 怎么摆）归堆 skill。**
两边都要时，本 skill 的产物是"一块仍可读写的旧 chunk 地址"，交给堆 skill 当起点。

### 1.3 三条快速分流（看一句话就能定）

| 你手上的一句话 | 去向 |
| --- | --- |
| "这程序的字节码我解不开" | `re-vm-bytecode`（表还没落地） |
| "字节码解开了，`LOAD` 的 idx 能传负数" | 本 skill §2.1 |
| "字节码解开了，但有个 `if (idx*8 < len)`" | 本 skill §2.2（`solve-wrap`） |
| "有个 `PATCH` 但总报 out of range" | 本 skill §1.9 + §2.1（改长度全局） |
| "有 RWX 段但不知道怎么把字节送进去" | 本 skill §3.2 |
| "有 RWX 段、seccomp 只放 read/write" | `pwn-shellcode-seccomp-orw`（ORW 本体）+ 本 skill §5（顺序） |

## 2. 结构体偏移与版本矩阵

### 2.1 `vm_ctx` 字段（判据同 `re-vm-bytecode` §2，偏移因编译器而异，必须实测）

| 偏移 | 字段 | 判据 | 来源 |
| --- | --- | --- | --- |
| +0x00 | `vpc`（fetch 指针） | 全函数唯一的 `add reg,N` 写它 | 实测确认（每样本不同） |
| +0x08 | `stack_base` | 与 `sp` 相乘寻址的基址 | 实测确认 |
| +0x10 | `sp` | 成对 `inc/dec`，参与 `[base+sp*8]` | 实测确认 |
| +0x18 | `regs` | 定 stride 数组，`and eax,0x3f` 后的下标 | 实测确认 |
| +0x20 | `flags` | `setcc` → `mov [ctx+0x20+k], al` | 实测确认 |
| +0x28 | `key`/解密状态 | fetch 后每字节过一次 `xor/rol` | 实测确认 |

**结构体大小与相邻全局的相对布局比字段顺序更重要**：ASLR 下字段绝对地址每次都变，
`jit_fn_delta = jit_fn - vm_stack` 这类差值才是不变量。

### 2.2 相邻全局的典型布局（示例来自本 skill 的 `vm_runner` 夹具，非通用常量）

| 地址 | 符号 | 内容 | 来源 |
| --- | --- | --- | --- |
| 0x4050e0 | `jit_fn` | `jit_code + 0x800`（函数指针，`HALT` 后 `call`） | `readelf -s` + `gdb p &jit_fn` |
| 0x4050e8 | `jit_len` | `0x40`（`PATCH` 的 `off+len` 上界） | `gdb x/gx &jit_len` |
| 0x4050f0 | `jit_code` | `mmap` 返回值，RWX | `gdb` 里 `finish` 后 `p/x $rax` |
| 0x4050f8 | `op_count` | `0xb`（dispatch 的 `cmp` 上界） | 反编译里 `cmp eax,0xb` |
| 0x405100 | `vm_stack[64]` | 512 字节，`sp` 基址 | `readelf -S` 的 `.bss` 偏移 |

索引换算：`index = (target - vm_stack) / elem_size`；上表对应 `-4/-3/-2/-1`。
换编译器/换结构体后必须重算，**不允许按上表硬编码**。

### 2.3 索引宽度 → 可达范围（`helper.py oob` 的判定口径）

| 索引类型 | 元素 8 字节时可达 | 能踩 `.bss` 内全局？ | 能踩栈？ | 备注 |
| --- | --- | --- | --- | --- |
| `int8` | ±0x400 | 视布局 | 否 | 只够栈内小范围，通常用于改 `sp` |
| `int16` | ±0x1FFFF | 视布局 | 否 | 常见于 `imm16` 的 VM |
| `int32` | ±16GB（±0x400000000） | 是 | **否**（与栈差 0x7fff... 量级） | 主力；`movsxd` 才成立 |
| `uint32` | 0..32GB | 是（只能往上） | 否 | 负索引不可用，改走 §2.3 的单位错配 |
| `int64` | 全地址空间 | 是 | 是 | 需要一次栈泄漏才知道 `base` |

`helper.py oob --json` 里的 `reach.covers_all=true` 就是"任意地址都能凑"，
这时画布上不要写"可达区间"，直接写"任意地址读写"。

### 2.3.1 常见 VM 指令宽度速查（`gen-disasm` 输出的 width 列，示例表）

| opcode | 名字 | 操作数布局 | 指令长度 | 判读 |
| --- | --- | --- | --- | --- |
| 0x00 | `NOP` | 无 | 1 | 最常见的"填充/对齐"项，别当未知 |
| 0x01 | `PUSH` | `imm32` | 5 | 立即数宽度 = 索引宽度的下限 |
| 0x02/0x03 | `ADD`/`SUB` | 无 | 1 | 栈机：无操作数 |
| 0x10/0x11 | `LOAD`/`STORE` | `reg8,imm32` | 6 | **本 skill 的主战场**，`imm32` 是否有符号决定方向 |
| 0x12 | `SETR` | `reg8,imm32` | 6 | 给 AAW 准备立即数 |
| 0x20 | `JNZ` | `addr16` | 3 | `addr16` 说明代码段 ≤64KB，`pc` 高位不可控 |
| 0x30 | `PATCH` | `imm32,imm8` + payload | 6 + len | **变长**：后面跟 len 字节数据，反汇编器必然打出 `db` |
| 0x40 | `PRINT` | `reg8` | 2 | 泄漏通道；无它就得靠崩溃/侧信道 |
| 0xff | `HALT` | 无 | 1 | 触发点（`call jit_fn`）常在它后面 |

宽度不齐（1/3/5/6 混排）= **变长编码**：任何"按固定 4 字节切"的假设都会错位，
`helper.py gen-disasm` 的 `width` 列就是给这件事用的。

### 2.4 glibc 版本交集（VM 题通常与 tcache 无关，仅列会碰到的三处）

| 版本 | 变化 | 对 VM 题的影响 |
| --- | --- | --- |
| 2.31 | 无 Safe-Linking，hooks 在 | `realloc` 旧指针路线可直接写 `__free_hook` |
| 2.32+ | Safe-Linking 生效 | 旧 chunk 的 `fd` 写入要先算 `(pos>>12)^ptr` |
| 2.34+ | hooks 移除 | 旧指针路线只能落到 `_IO_list_all`/`setcontext`，或干脆回 JIT |

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `pop rdi` 处 SIGSEGV，`$pc` = `0x2e747874`（ASCII 片段） | 字节码里数据被当指令执行：变长指令边界错了 | `x/10i $pc-32` 回看边界；对 `helper.py gen-disasm` 的输出 | 修表宽度，或给 payload 指令加 `--` 分隔的 `db` 处理 |
| `jmp rax` 后 SIGSEGV，`$rax=0` | 跳表某项为 NULL：非法 opcode 陷阱 | `x/4wx $rcx+$rax*4`；`gdb p $rcx` | 别用那个 opcode；若表可写，把它改成合法 handler |
| `LOAD` 读到的值与预期差 8 倍 | 单位错配：检查按字节、取址按元素 | `x/3i` 看 `imul rax,rax,0x8` 是否在 `cmp` 之后 | 按 §2.3 重新算索引，别只调 `+1` 试 |
| `-4` 索引读出来是 `4294967292` | `imm32` 被零扩展（`mov eax`）而非 `movsxd` | `gdb p/d $rax` 在 handler 内 | 改用回绕（`solve-wrap`）或往前只走正索引 |
| `PATCH` 报 `out of range`，但 `off` 看着很小 | `jit_len` 是全局且初值小（`0x40`） | `gdb x/gx &jit_len` | 先 AAW 改 `jit_len`（§1.9），再 `PATCH` |
| 跳 RWX 段执行到一半 SIGSEGV | 段被重译覆盖，或落在 prologue 中间 | `x/6i $jit_fn` 与 `x/6i $jit_code` 对比 | 换 `+0x800` 之后的位置；写完立刻触发 |
| `mmap` 返回 `0xffffffffffffffff` | `PROT_EXEC` 被 SELinux/`mseal`/容器策略拒绝 | `strace -e trace=mmap,mprotect ./vm_runner` | 远端允许时改走 `mprotect` 老段；仍被拒则本 skill 的 JIT 路线不可用 |
| 三轮本地打通、远端第一包就 EOF | 远端字节码入口格式不同（长度前置/魔数） | `pwnlib` 里 `p.recvuntil` 看 banner；比对本地 `read` 的字节数 | 入口头按远端格式补；用 `helper.py gen-asm` 重拼字节码 |
| `seccomp-tools dump` 里出现 `openat` 但 shellcode 用 `open` | syscall 号不同（`open` 被禁，只放 `openat`） | `seccomp-tools dump ./vm_runner \| grep -E 'open'` | shellcode 换 `openat`（`257`，`r10` 传 `AT_FDCWD`） |
| `PRINT` opcode 无输出但程序不崩 | 该 handler 只在 `#ifdef DEBUG` 编译进去 | `objdump -d \| grep -A6 'case 0x40'`；或直接看跳表项是否为 default | 换泄漏通道（崩溃回显/时间侧信道/别的 print 型 opcode） |
| `helper.py oob` 说"不是元素宽度整数倍" | 目标是字节级偏移（结构体字段），不是数组槽位 | `oob --elem-size 1` 再算一次 | 用元素索引先落到槽位，再用 VM 的字节写指令补偏移 |
| `gcc` 编 C 反汇编器报 `format '%04zx' expects size_t` | 交叉编译到 32 位（`size_t` 是 4 字节） | `gcc -m32` 时的告警 | 32 位样本把格式串换成 `%04x` 并显式转 `unsigned` |

## 4. helper 速查（每条都要出真数，不是"跑一下看看"）

| 目的 | 命令 | 输出里必须核对的那一列 |
| --- | --- | --- |
| 把 opcode 表变成可用脚手架 | `helper.py gen-disasm --opcodes "LOAD:0x10:reg8,imm32" --lang c --out artifacts/vm_disasm.c` | `width` 列（指令长度）+ 生成后 `unknown` 是否为 0 |
| 把表变成组装器 | `helper.py gen-asm --opcodes ... --out artifacts/vm_asm.py` | 每个方法的 opcode 字节 + 操作数宽度是否与表一致 |
| 有 `idx*m < len` 检查时求越界输入 | `helper.py solve-wrap --op mul --factor 8 --width 32 --limit 0x40` | `x`（最小越界输入）、`result`（回绕后的值）、`wrapped=true` |
| 索引能踩到哪些目标 | `helper.py oob --base 0x405100 --elem-size 8 --index-type int32 --target "jit_fn=abs:0x4050e0"` | `index` 是否在 `[index_min,index_max]`、`reachable` |
| 负长度/符号扩展 | `helper.py solve-wrap --op cast --width 32 --limit 0x40` | `x=-1 → 0xffffffffffffffff` |
| 找 RWX 段 | `helper.py jit --probe --maps artifacts/maps.txt` | `rwx_count` 与 `first_rwx`（页对齐） |
| 生成写 shellcode 的骨架 | `helper.py jit --lang py --bin ./vm_runner --host H --port P` | `sc_len` 必须 ≤ 目标 RWX 页剩余空间 |

JSON 口径统一：`--json` 输出的 `reachable`/`bypassable` 是布尔，`*_hex` 是十六进制字符串；
不要自己再从人类输出里抠数字，两种渲染可能措辞不同，字段名不变。

## 5. 交付前自检（5 条，任一条否就回退）

- [ ] `helper.py selftest --json` 的 `failed` 为 0，`checks` ≥ 15
- [ ] `gen-disasm` 生成的 C 用 `gcc -O1 -Wall -Wextra` 无警告，`gen-disasm --lang py` 的产物能直接跑
- [ ] 画布上的 `index → addr` 映射表至少 4 行，且 `-1` 槽位标了"别碰"
- [ ] AAR/AAW 各有一条"写后读回"或"两次读交叉校验"的证据行
- [ ] shellcode 用到的 syscall 集合 ⊆ `seccomp-tools dump` 的放行集合
