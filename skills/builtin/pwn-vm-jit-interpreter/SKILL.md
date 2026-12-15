---
name: pwn-vm-jit-interpreter
title: "自定义 VM/解释器/JIT：OOB 转 AAR-AAW 与 RWX 覆盖"
category: binary-pwn
stages: [recon, exploitation, verification]
triggers: [vm, bytecode, opcode, interpreter, jit, oob, aar, aaw, dispatch, rwx]
summary: "VM 题的漏洞面只有三个数：索引的符号位、乘法/移位的宽度、执行段的权限。三个数钉死就能把 `stack[sp+idx]` 变成 AAR/AAW；钉不死就别写 exp，先回去把 imm 的 movsxd 和 imul 步长量出来。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, gdb, checksec, readelf, objdump, seccomp-tools]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "./vm_runner 的 LOAD/STORE 索引是 imm32 且用 movsxd 符号扩展：vm_stack@0x405100、jit_len@0x4050e8，index=-3 时 STORE 把 jit_len 从 0x40 改成 0x1000，PATCH 0x800 才写得进 RWX 段 jit_code=0x7ffff7fce000+0x800，HALT 时 call jit_fn 直接进 ORW shellcode"
  - "对 `if (idx*8 < len)` 形态：helper.py solve-wrap --op mul --factor 8 --width 32 --limit 0x40 给 x=0x20000000，回绕成 0，比较通过而真实偏移是 0x100000000；idx 走 int32 时 0x404000 的 GOT 够不到（差 17592185516521 个元素），换 int64 索引才可达"
---

# 自定义 VM / 解释器 / JIT 的 Pwn（`pwn-vm-jit-interpreter`）

> 一句话：**VM 题的漏洞面只有三个数 —— 索引的符号、乘法的宽度、执行段的权限。** 三个数里任意一个没钉死，AAR/AAW 就只是猜测。

本 skill 只做 pwn 侧：把解释器的越界原语变成任意读写，再把执行流送到 RWX 段。
opcode→handler 表的批量还原、反调试、虚拟化壳的伪代码清理归 `re-vm-bytecode`（§6 写明转派口径）。

## 0. 判据表：现在能不能开始写 exp

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| 只看出"有个大 switch / 跳表"，handler 表还没落地 | ✗ | 先回 `re-vm-bytecode` 出 opcode 表（本 skill 的 `gen-disasm` 只是把表变成脚手架，产不出表） |
| 有 opcode 表，但操作数宽度和符号位没量 | ✗ | 每条 handler 的 `movzx`/`movsxd` 与 `imul rax,rax,0x8` 步长（§1.2） |
| 确认 `LOAD/STORE` 的索引来自指令、且上游没有 `cmp` 约束 | ✓ | 但基址与目标偏移还没算 → `helper.py oob` 一次出表（§2.1） |
| 有 AAR，能读 8 字节，但读到的不是指针 | ✗ | 换索引瞄准 `.bss` 里的函数指针/长度/基址全局（§1.1 的相邻布局） |
| 有 AAW，目标页是 `r--p`/`rw-p` | ✗ | RWX 段地址：`grep rwx /proc/<pid>/maps`，或 `b mprotect` 看返回值（§3.1） |
| 有 AAW + RWX 段，但不知道写什么 | ✓ | 先决定 seccomp 下是 shell 还是 ORW（`seccomp-tools dump`），再按 §5 定顺序 |
| 崩溃在 `dispatch` 内部 `jmp rax` 的下一行 | ✗ | 那是跳表下标越界（§1.4），不是栈/堆原语；改用 opcode 越界读跳表 |

判定纪律：**索引类型、元素宽度、目标页权限，三件事各自有工具输出才算数**。缺一件就写 exp，等于把调试时间换成猜。

## 1. VM 题的真漏洞面清单（十项，逐项给"怎么认 / 怎么证 / 记什么"）

### 1.1 `stack[sp + idx]` 无界：VM 栈是最好用的 AAR/AAW 基座

- **静态怎么认**：handler 里是 `mov rax,[r12 + r13*8]` 或 `mov [r15+rax*8], rdx`，而 `rax` 直接来自 `[vpc+1]` 的 `movsxd`，中间**没有任何 `cmp`/`cmov`/`and`**。IDA 里表现为 `*(_QWORD *)(a1 + 8 * v5)`，`v5` 是从字节码取的 `int`。
- **动态怎么证**：`gdb -q ./vm_runner -ex 'b *vm_run+0x1a0' -ex run`，喂 `LOAD r0, -4`，看 `x/gx $r12 + 8*(-4)` 是否等于 `p &jit_fn`。落点对得上，OOB 成立。
- **数字怎么记**：`vm_stack` 基址、元素宽度（8）、相邻全局的布局（下面这张表就是记账模板）。

```text
0x4050e0  jit_fn     函数指针（RWX 段入口，HALT 后 call 它）
0x4050e8  jit_len    size_t，PATCH 的边界：off + len <= jit_len
0x4050f0  jit_code   void*，mmap(RWX) 的返回值
0x4050f8  op_count   uint32，dispatch 的合法 opcode 上界
0x405100  vm_stack[64]  ← sp 的基址，往上（正索引）才是正常栈
```

基址下方的四个全局就是"负索引三连击"：`-1/-2/-3/-4` 分别踩 `op_count`/`jit_code`/`jit_len`/`jit_fn`。

### 1.2 `regs[r]` 的 `r` 来自字节码且无掩码

- **静态怎么认**：`mov rax, [rbx + rcx*8]`，`rcx = *vpc++`，**后面没有 `and ecx, 0x7` / `and ecx, 0x3f`**。反过来，带 `and eax, 0x3f` 的那条就是有掩码的，别当漏洞。
- **动态怎么证**：喂 `reg=0xff` 的指令，`x/4gx $rbx + 8*0xff` 落在 `regs` 之外的槽位，且不崩 → 越界读成立。
- **数字怎么记**：`regs` 基址 + 元素宽度 + 相邻是谁（常见是 `vm_ctx` 本身或 `sp`），一条 `regs_base - 0x20` 就够写出"踩谁"。

### 1.3 `memcpy(vm_mem + off, src, len)`：off/len 都来自指令

- **静态怎么认**：`call memcpy@plt` 前三条 `mov`：`lea rdi,[vm_mem + off*8]`、`mov rsi, vpc+5`、`mov edx, *vpc`。**`off` 和 `len` 都不在 `cmp` 的管辖里**才算。
- **动态怎么证**：给 `off = 0x200`、`len = 0x100`，在 `memcpy@plt` 下断，`x/2gx $rdi` 与 `p &vm_mem` 的差就是真实 off —— 源码看着像 `off < 0x100` 的检查经常只查了 `len`。
- **数字怎么记**：`off_max`、`len_max`、`vm_mem` 到下一个全局的距离。三数一比就知道能踩到什么。

### 1.4 `opcode` 越界：跳表下标没上界

- **静态怎么认**：`movzx eax, byte [vpc]; lea rcx,[rip+tbl]; movsxd rax,[rcx+rax*4]; add rax,rcx; jmp rax` —— 中间没有 `cmp eax, OP_COUNT`。
- **动态怎么证**：喂 `0xEE`（表里没有），崩在 `jmp rax` 的目标为垃圾地址；`x/40wx $rcx` 看跳表后面紧跟的是哪个节（常常是 `handler 地址` 或 `.rodata` 里可控的 4 字节）。
- **数字怎么记**：`tbl` 基址、项宽 4、`opcode_max = (下一个节起点 - tbl) / 4`。这个数决定"能不能把 opcode 变成受控跳转"。

### 1.5 `pc` 可写

- **静态怎么认**：`vpc` 存在 `vm_ctx` 里（`+0x00`）而 `vm_ctx` 本身可被 OOB 写到；或某条 `JMP` 用的是**绝对 addr 且不校验 ≥ code_len**。字节码流里能直接跳进数据段。
- **动态怎么证**：`JMP 0x10000`，`x/6i $pc` 到翻译循环里看 `vpc` 越界后能不能被写回；能回写就是把"代码指针"变成可控量。
- **数字怎么记**：`pc_slot` 地址、`code_base`、`code_len`。可写 pc 的价值是把"线性解释"变成"任意地址解释"，通常用来跳过校验块。

### 1.6 立即数符号扩展（`movsxd`）——负索引的真正来源

- **静态怎么认**：`movsxd rax, dword [vpc+1]`（有符号）vs `mov eax, dword [vpc+1]`（零扩展，`idx` 只会往前越）。差一条指令，原语差一个方向。
- **动态怎么证**：喂 `imm32 = 0xfffffffc`，`p/d $rax` 得 `-4`（`movsxd`）或 `4294967292`（`mov eax`）。
- **数字怎么记**：写进画布 `signed: true/false` + 一条实测寄存器值。

### 1.7 单位错配：byte vs element

- **静态怎么认**：边界检查用**字节**（`if (off < mem_len)`），地址计算用**元素**（`&mem[off*8]`）；或者反过来。两处单位不一致就是 8 倍/1/8 倍越界。
- **动态怎么证**：`mem_len = 0x100`，`off = 0x100`（恰好等于字节长度、看起来"刚好越界"），实际落地是 `mem + 0x800`。
- **数字怎么记**：`check_unit` / `use_unit` / 倍数。三样写清，后面所有偏移都要乘这个倍数。

### 1.8 `realloc` 后指针未更新

- **静态怎么认**：`p = realloc(p, n)` 之后，**旧 `p` 被拷到 `vm_ctx.mem`**，而另一个分支仍按 `vm_ctx.mem` 读写；或者 `vm_ctx.mem_len` 更新了但 `vm_ctx.mem` 没更新。
- **动态怎么证**：让 `realloc` 真的搬家（`gdb` 里 `b realloc` → `finish` → 比较前后 `rax`），旧指针 `x/2gx` 已进 tcache，`fd` 就是新地址。
- **数字怎么记**：旧 chunk 大小、新旧地址差、tcache 槽位。旧指针仍可读写 = 拿到一块会被复用的 chunk，等于 UAF。

### 1.9 长度类全局（`limit`/`len`/`count`）是可写靶子

- **静态怎么认**：所有 `if (off + len <= X)` 里的 `X` 都是 `.bss` 变量而不是常量，且在 OOB 范围内。
- **动态怎么证**：`p &jit_len` 与 `vm_stack` 相减，除以元素宽度得到索引；`set {size_t}&jit_len = 0x1000` 后 `PATCH 0x800` 是否通过。
- **数字怎么记**：`X_addr`、`X_old`、`X_new`、放宽后能写到的 `off`。这是"用 AAW 换更大 AAW"的最短路径。

### 1.10 handler 表里的 NULL / 默认分支

- **静态怎么认**：跳表某几项指向 `dispatcher` 自身或 `0`（`JUMPOUT`）。
- **动态怎么证**：喂那些 opcode，看是 `SIGSEGV` 还是"安静退出"——安静退出通常说明有 `default: break`，那 1 字节被当数据吃掉，后续全部错位。
- **数字怎么记**：非法 opcode 列表 + 错位后的字节数。错位是可利用的：它让"数据"变成"指令"。

## 2. AAR / AAW 的四种构造（选一种能落地的，别四种都写）

四种构造的统一前提：**索引类型、元素宽度、基址**三个数已实测。

### 2.1 构造一：负索引（最常用，一次到位）

```bash
# 基址 = vm_stack，元素 8 字节，索引 int32；把相邻全局当成"负下标数组"
python3 scripts/helper.py oob --base 0x405100 --elem-size 8 --index-type int32 \
    --target "jit_fn=abs:0x4050e0,jit_len=abs:0x4050e8,jit_code=abs:0x4050f0" --json
# → jit_fn  delta=-0x20  index=-4  可达 @0x4050e0
#   jit_len delta=-0x18  index=-3  可达 @0x4050e8
#   jit_code delta=-0x10 index=-2  可达 @0x4050f0
```

- **AAR**：`LOAD r0, -4` → `PRINT r0` → 拿到 `jit_fn`（= RWX 基址 + 0x800）。
- **AAW**：`SETR r0, 0x1000` + `STORE r0, -3` → `jit_len` 从 `0x40` 变 `0x1000`。
- **数字怎么记**：索引 → 地址的映射表（下表就是画布 `data` 节点的内容）。

| index | addr | 字段 | 旧值 | 新值 | 用途 |
| --- | --- | --- | --- | --- | --- |
| -1 | 0x4050f8 | `op_count` | 0xb | — | 别动，动了 dispatch 全乱 |
| -2 | 0x4050f0 | `jit_code` | 0x7ffff7fce000 | — | AAR 读出即 RWX 基址 |
| -3 | 0x4050e8 | `jit_len` | 0x40 | 0x1000 | 放宽 PATCH 边界 |
| -4 | 0x4050e0 | `jit_fn` | jit_code+0x800 | jit_code+0x800 | AAR 交叉校验 |

### 2.2 构造二：整数回绕（有 `idx * 8 < len` 检查时）

```bash
python3 scripts/helper.py solve-wrap --op mul --factor 8 --width 32 --limit 0x40
# 输入 x  : 0x20000000  (十进制 536870912)
# 回绕结果: 0x0
# 为什么  : 32 位下 536870912*8 = 0x100000000 回绕成 0x0，`if (x*8 < len)` 通过，
#           真实偏移却是 0x100000000 → 索引落点完全由回绕前的乘法决定
```

判据：`x * 8` 在 **32 位**里算（`imul eax, eax, 8`）而在 **64 位**里用（`movsxd rax, eax`）。
两边宽度不一致才有回绕空间；两边都是 64 位就老老实实找负索引。
`--signed` 只保留有符号视图为正的解 —— 因为 `if (idx > 0)` 也是常见检查。

### 2.3 构造三：单位错配（byte vs element）

```bash
python3 scripts/helper.py oob --base 0x405000 --elem-size 8 --index-type uint16 \
    --target "byte_len=abs:0x100" "elem_at=abs:0x800"
# 0x100 是"字节长度"检查的上界，0x800 是同一个值按元素解释后的落点 → 差 8 倍
```

判据：`cmp` 用的是 `mem_len`（字节），`lea` 用的是 `mem_len * 8`（元素），中间没有移位/乘法对齐。
这一类不需要负索引，纯正整数就能越界，所以在 `uint` 索引 + `cmp` 齐全的样本上优先试。

### 2.4 构造四：`realloc` 后指针未更新

- 触发顺序：先让容器长到触发 `realloc` 搬家，再用**旧指针**写一次，最后让新指针被使用。
- 数字：旧 chunk `0x1010`、新 chunk `0x2010`、tcache index `(0x1010-0x10)/0x10 = 0x100`（> 64 时走 unsorted，别按 tcache 算）。
- 与堆 skill 的分工：这一层之后的 tcache/unsorted 链构造转 `pwn-heap-tcache-fastbin`；本 skill 只负责"VM 语义下的指针不更新"。

## 3. JIT：`PROT_EXEC` 的覆盖点在哪

### 3.1 覆盖点三条（按命中率排序）

1. **`mprotect` 之后的第一段指令**：`mprotect(page, len, PROT_READ|WRITE|EXEC)` 返回后，`page` 的头 `len` 字节就是可写且可执行 —— 覆盖点 = `mprotect` 的 `rdi`（返回值在 `rax`，通常相同）。`b mprotect` → `finish` → `info registers rax` 一次拿到。
2. **翻译缓存的入口偏移**：`jit_fn = jit_code + prologue_len`，prologue 常见 `0x800`（对齐）或 `0x40`（函数头）。`x/6i $jit_fn` 与 `x/6i $jit_code` 一减就知道。
3. **RWX 段首字节**：`mmap(PROT_READ|WRITE|EXEC)` 的返回值（`p/x $rax` after `finish`）。这一段通常整页可执行，偏移随便挑，优先挑**不与正在执行的翻译代码重叠**的位置（`+0x800`），否则会把自己踩掉。

```bash
python3 scripts/helper.py jit --probe --maps artifacts/maps.txt
# rwx 段: 1 / 全部段 8
#   0x7ffff7fce000..0x7ffff7fd0000 rwxp
```

### 3.2 写进 RWX 的两条路

- **VM 自带写入**（`PATCH`/`LOAD-STORE`/`memcpy`）：最省事，前提是长度检查可放宽（§1.9）。放不宽就先 AAW 改 `jit_len`，再 `PATCH`。
- **ROP 到 `mprotect` 再写**：没有 VM 写原语时用。链形态 `pop rdi/ rsi/ rdx → mprotect → read(0, rwx, n) → jmp rwx`。`helper.py jit --lang py` 生成的就是这份骨架（`chain_write_then_jump()`）。

判据：**写完必须立刻触发**。JIT 段常被后续 `translate()` 覆写，隔一条指令再跳就已经不是你写的字节了。

### 3.3 调试三件套（VM 里最快定位的三条）

```gdb
# ① 在翻译循环里看"下一步要执行什么"：dispatch 命中后 vpc 前移，pc 指向 handler
gdb -q ./vm_runner -ex 'b *vm_run+0x2c' -ex run -ex 'x/10i $pc' -ex 'x/4gx $r12'

# ② 打印每条 opcode：源码/编译期开关最省事（下面 §3.3 的 -DDISASM 就是为这个）
# ③ 跳表下标越界时，直接看 jmp rax 前的 rax 与表基址
gdb -q ./vm_runner -ex 'b *dispatch+0x4a' -ex run -ex 'p/x $rax' -ex 'x/4wx $rcx+$rax*4'
```

`-DDISASM` 打桩（改自己编译的样本，不改别人的二进制）：

```c
#ifdef DISASM
# define DBG(fmt, ...) fprintf(stderr, "[vm] pc=%04lx " fmt "\n", ctx->pc, ##__VA_ARGS__)
#else
# define DBG(fmt, ...) do {} while (0)
#endif
/* dispatch 里：DBG("op=0x%02x sp=%lu", op, ctx->sp); */
```

`gcc -DDISASM -g -O0` 之后每条指令一行的日志，比 gdb 单步快一个数量级；
日志里 `pc` 与 `helper.py gen-disasm` 输出的 `pc:` 列**同一套编号**，可以直接对齐。

### 3.4 反汇编器自己也要验

```bash
python3 scripts/helper.py gen-disasm --opcodes "LOAD:0x10:reg8,imm32;STORE:0x11:reg8,imm32" --lang c --out artifacts/vm_disasm.c
gcc -O1 -Wall -Wextra -o /tmp/vm_disasm artifacts/vm_disasm.c && /tmp/vm_disasm leak.bin
# 0000: 10 00 fffffffc ; load r0, #0xfffffffc
# 0006: 40 00 ; print r0
```

三条判据：`unknown == 0`、`--json` 与人类输出条数一致、同一段字节的 C 与 Python 两个产物逐行相同。
`PATCH` 这种"操作数后面还跟 payload"的指令**必然**让 `unknown > 0`，那是正常现象，别为了消掉它去改表。

## 4. glibc / 架构差异矩阵

本 skill 的差异主要来自**索引宽度、地址空间、执行段申请方式**，不是 tcache 版本。

| 架构 | 索引宽度常态 | OOB 可达范围 | JIT/执行段 | 陷阱 |
| --- | --- | --- | --- | --- |
| x86-64 | `imm32` + `movsxd` | `int32 × 8` = ±16GB，够到 `.bss`/GOT/堆，够不到栈 | `mmap(PROT_READ\|WRITE\|EXEC)` 或 `mprotect` | 栈目标要 `int64` 索引 + 一次栈泄漏 |
| i386 | `imm32`，指针 32 位 | `idx × 4` 覆盖 4GB 的绝大部分（32 位下越界即可任意地址） | `mmap2` / `mprotect` | 32 位地址空间小，反而更容易；`ret2dlresolve` 比 JIT 省事 |
| AArch64 | `imm32` 常见 | `x?` 寄存器 64 位，`sxtw` 才是符号扩展 | `mmap` + `mprotect`，I-Cache 由内核同步 | 需要 `dc cvau`/`ic ivau` 的样本极少，别自己加 |
| ARM32 | `imm12`/`imm8` | `idx*4`，32 位回绕极易 | `mmap2` | Thumb 位：跳 RWX 段要 `addr\|1` |
| RISC-V | `imm32` | `idx*8`，`sext.w` 与 `addw` 决定符号 | `mmap` + `mprotect` | `fence.i` 才能保证指令可见 |

glibc 侧只需三行（VM 题很少碰 hook）：

| 版本 | 与 VM 题的交集 | 后果 |
| --- | --- | --- |
| ≤2.31 | `__free_hook`/`__malloc_hook` 在 | 如果 VM 有 free 且能写堆，可走 hook；否则与本 skill 无关 |
| 2.32-2.33 | Safe-Linking 上；hooks 仍在 | §2.4 的 `realloc` 旧指针路线要算 `(pos>>12)^ptr` |
| ≥2.34 | hooks 移除 | 只能 FSOP / `setcontext` / JIT 覆盖；`realloc` 路线写到 `_IO_list_all` 或直接回 JIT |

## 5. `fork` / `seccomp` 下的利用顺序

- **`fork` 型服务（每连接一个子进程）**：ASLR 在每个子进程里**不变**（fork 复制父进程的地址空间）。所以"先 leaked 再写"可以拆成**两个连接**：连接 A 只做 AAR（读 `jit_fn`/`jit_code`），连接 B 带着已知地址做 AAW。好处是 A 崩了不影响 B。
- **非 fork（`exec` 重启）**：地址每次变，leak 与 write 必须在同一连接内完成，中间不能崩。
- **seccomp**：`seccomp-tools dump ./vm_runner` 一次定生死。
  - 放行 `execve` → 直接 `/bin/sh`。
  - 只放 `open/read/write`（或 `openat/sendfile`）→ ORW，`helper.py jit` 生成的 shellcode 位置就是给这个用的。
  - 只放 `read/write` → 连 `open` 都没有，先找 `openat` 是否被放行，否则只能读已经打开的 fd（`/flag` 常已 `open` 但 fd 未知，从 3 开始试）。
- **顺序写死**：`leak → 算目标 → 写（放宽边界 + 写 payload）→ 立刻触发 → 收 flag`。
  中间任何一步做二次 leak 都会把"写完立刻触发"的窗口拖长，JIT 段被重译覆盖的概率直线上升。

## 6. 上游衔接：吃 `handoff.json` 与 `capability`

```bash
python3 scripts/helper.py --help                       # 本 skill 的入口
# 上游产物（re-to-pwn-handoff 生成）里本 skill 真正消费的字段：
#   protections.pie / got_addr       → OOB 目标能不能写死地址
#   seccomp.verdict                  → shell 还是 ORW（§5）
#   sections[] 里 .bss 的 addr+size  → vm_stack / 全局的布局基准
#   imports.dangers 里的 memcpy/mmap → JIT 与拷贝点线索
```

没有交接包时自己补三件：`checksec --file=./vm_runner`（保护面）、`readelf -S`（`.bss` 起止）、
`gdb -ex 'p &vm_stack' -ex 'p &jit_fn'`（相对布局）。**相对布局比绝对地址重要**：ASLR 下只有差值不变。

画布上消费 `capability` 节点的口径：上游给的 `cap_stack_ovf_88` 这类"栈溢出"能力**不能直接用在 VM 题上**——
VM 的输入是字节码，栈溢出要么先翻译出越界字节码，要么改 `vpc`。转派规则写在 `references/checklist.md` 第一块。

## 7. 画布记录：利用链落点

```python
canvas_upsert_node(node_id="ev_vm_ops_4013a0", title="证据：11 条 opcode 表 + 操作数宽度",
    kind="evidence",
    summary="跳表 jpt_4013a0 共 11 项，项宽 4；LOAD/STORE 的操作数是 reg8+imm32，imm 用 movsxd 符号扩展 → 负索引成立。",
    parent_ids=["vm_dispatch_4011c0"], edge_label="extracts",
    original_name="jpt_4013A0", semantic_name="opcode_table", address="0x4013a0",
    extracted_data=[{"label": "op_count", "value": "11"},
                    {"label": "imm_ext", "value": "movsxd", "note": "@0x401512"},
                    {"label": "elem_size", "value": "8"},
                    {"label": "signed_index", "value": "true"}],
    evidence_path="artifacts/vm_ops.json")

canvas_upsert_node(node_id="cap_vm_oob_aar", title="能力：LOAD 负索引 → AAR 8 字节",
    kind="capability",
    summary="LOAD r0,idx 无 cmp 约束；vm_stack=0x405100，idx=-4 时命中 jit_fn@0x4050e0，读出 RWX 段指针 0x7ffff7fce800。",
    parent_ids=["ev_vm_ops_4013a0"], edge_label="escalates",
    address="0x401512",
    extracted_data=[{"label": "base", "value": "0x405100"},
                    {"label": "index", "value": "-4"},
                    {"label": "leaked", "value": "0x7ffff7fce800", "note": "jit_fn = jit_code+0x800"},
                    {"label": "gdb_snapshot", "value": "x/gx 0x4050e0 → 0x7ffff7fce800"}],
    evidence_path="artifacts/oob.json")

canvas_upsert_node(node_id="cap_vm_aaw_jitlen", title="能力：STORE 负索引 → AAW 改 jit_len",
    kind="capability",
    summary="STORE r0,-3 把 jit_len 0x40 改成 0x1000，PATCH 的边界从 0x40 放到 0x1000，0x800 处可写。",
    parent_ids=["cap_vm_oob_aar"], edge_label="escalates",
    extracted_data=[{"label": "target", "value": "0x4050e8"},
                    {"label": "old", "value": "0x40"}, {"label": "new", "value": "0x1000"}],
    evidence_path="artifacts/oob.json")

canvas_upsert_node(node_id="act_jit_overwrite", title="动作：PATCH 0x800 写 ORW shellcode → HALT 触发",
    kind="action",
    summary="PATCH off=0x800 len=0x2c 写入 ORW（open+sendfile），HALT 后 call jit_fn 直接落到 shellcode。",
    parent_ids=["cap_vm_aaw_jitlen"], edge_label="pivots", address="0x7ffff7fce800",
    extracted_data=[{"label": "off", "value": "0x800"}, {"label": "sc_len", "value": "0x2c"},
                    {"label": "trigger", "value": "HALT → call [jit_fn]"},
                    {"label": "seccomp", "value": "openat/read/write 白名单"}],
    evidence_path="artifacts/exp.py")

canvas_group_nodes(group_id="grp_vm_jit_chain", title="利用链：vm_runner（VM OOB → JIT）",
    summary="opcode 表 → 负索引 AAR/AAW → 放宽 jit_len → PATCH RWX → HALT 触发 ORW。",
    member_ids=["ev_vm_ops_4013a0", "cap_vm_oob_aar", "cap_vm_aaw_jitlen", "act_jit_overwrite"],
    parent_ids=["bin_vm_runner_400000"], collapsed_default=True)
```

`canvas_meta` 三样必落：偏移公式（`jit_fn_delta = 0x4050e0 - 0x405100 = -0x20 → index = -4`）、
gdb 快照（`x/gx 0x4050e0` 的真实回显）、当前卡点（一句话，例如"PATCH 0x800 被 jit_len 挡住"）。

## 8. 坑点自查

| 现象 | 根因 | 处置 |
| --- | --- | --- |
| `gen-disasm` 输出 unknown 一大片 | 指令表不完整，或遇到 PATCH 这类"带 payload"的变长指令 | 先把 payload 段按 `db` 剥掉再喂；`unknown` 只允许出现在 payload 区 |
| `LOAD r0,-4` 读到的不是 `jit_fn` | 索引是零扩展（`mov eax`）而不是 `movsxd`，`-4` 变成 `4294967292` | `p/d $rax` 看符号；零扩展就只能用回绕（§2.2）或单位错配（§2.3） |
| `STORE` 写完程序立刻 SIGSEGV | 写到了 `op_count` 或跳表本身 | 目标表先列出来再动手，`-1` 槽位永远别碰 |
| `PATCH 0x800` 返回 "out of range" | `jit_len` 还是初始 `0x40` | 先 AAW 改 `jit_len`（§1.9），顺序不能反 |
| 跳到 RWX 段后 SIGSEGV，`x/4i $pc` 看着像自己的字节 | 段被后续 `translate()` 覆写，或 offset 与 prologue 重叠 | 换到 `+0x800` 之后；写完立刻触发，中间别再做 leak |
| 本地能打通、远端 `call jit_fn` 直接崩 | 远端 glibc 的 `mmap` 对齐/`mprotect` 页大小不同 | 页大小从 `getconf PAGE_SIZE` 取，地址一律按页对齐后再 `mprotect` |
| 反汇编器解出来的第一条就不对 | 立即数端序错了（变长 VM 常有大端字段） | `gen-disasm --big-endian`；用 handler 里有没有 `bswap`/`shl 24|16|8` 交叉验证 |
| `PRINT` 通道被过滤（无回显） | 该 opcode 只在调试构建里启用 | 改用"崩溃回显"或时间侧信道；或找第二处 `write` 型 opcode |

## 9. 验收清单（逐条可判定，缺一条不算打通）

- [ ] opcode 表项数与 `jmp rax` 前的 `cmp` 上界一致，或明确写出"无上界"
- [ ] `LOAD`/`STORE` 的操作数宽度与符号扩展指令（`movsxd`/`movzx`）有实测寄存器值
- [ ] `helper.py oob` 的输出进了画布，索引 → 地址映射表至少 4 行，含 `-1` 槽位（别碰的那个）
- [ ] AAR 至少两次交叉校验：`LOAD -4` 与 `LOAD -2` 的差 = prologue 长度（实测 `0x800`）
- [ ] AAW 至少一次"写后读回"：改完 `jit_len` 再 `LOAD -3` 读回 `0x1000`
- [ ] RWX 段地址来自 `/proc/<pid>/maps` 的 `rwxp` 行或 `mprotect` 返回值，不是猜的
- [ ] shellcode 与 seccomp 结论匹配（`seccomp-tools dump` 的放行集合 ⊆ shellcode 用到的 syscall）
- [ ] 写完到触发的指令数 ≤ 3（`PATCH` → `HALT` → `call`），中间没有第二次 leak
- [ ] 本地 `python3 exp.py` 三次连打都出 flag；远端一次跑通
- [ ] `helper.py gen-disasm` 产物 `unknown=0`（PATCH 类 payload 除外，且已在注释里写明）
