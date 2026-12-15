# pwn-heap-unsorted-largebin · 检查表

## 1. 触发判据

### 1.1 落到本 skill 的样本

| 现象 | 判据 | 第一步 |
| --- | --- | --- |
| `malloc` 的 size 来自输入，能到 `> 0x410` | tcache 装不下，必然进 unsorted/largebin | 打满 tcache 后 `free`，看 `bins` |
| `free` 之后还能读该块（`show`/`view`/`printf`） | 泄露载体存在 | 读 chunk 前 0x10 字节，找 fd/bk |
| 写入长度是 `size + 1`，或 `buf[n] = 0` | off-by-NULL | 算 `clipped` 与 `prev_size` |
| `free` 后 `bk`/`fd_nextsize` 侧仍在被写 | largebin attack 入口 | 确认 bin 里有没有更大的块 |
| 堆块尺寸横跨 0x400~0x40000 | largebin 分档带 | `largebin-index` 认 bin 号 |
| 目标能 free 一块"不是 malloc 来的"地址 | House of Spirit 候选 | 校验 size/对齐/bin 索引 |

### 1.2 反向判据（不归本 skill）

| 情况 | 该去哪 |
| --- | --- |
| 只有 `size <= 0x410` 的 tcache/fastbin 原语 | `pwn-heap-tcache-fastbin` |
| 目标 glibc ≥ 2.34 且 `__free_hook` 已无调用点 | `pwn-heap-fsop-iofile`（FSOP / Apple 2 / setcontext） |
| 漏洞点是栈溢出、栈上格式化字符串 | `pwn-stack-rop-ret2libc` / `pwn-fmtstr-exploitation` |
| 有 seccomp 限制、需要 ORW | `pwn-shellcode-seccomp-orw`（堆侧只提供写原语） |
| 连保护面与危险导入都没测 | 回 `pwn-env-triage-patch` + `re-to-pwn-handoff` 补交接 |
| 样本被混淆/反调试挡住进不到堆逻辑 | 回 `re-*` 系列，不在这里硬啃 |

### 1.3 转派要带的三样东西

1. `libc_base` 与泄露出处（哪次 `show`、哪个 chunk 地址）；
2. 重叠块地址区间（`[start, end)`）与产生方式（off-by-NULL / largebin / tcache dup）；
3. 当前 glibc 版本判定依据（`bins` 输出里的 `main_arena` 偏移，或远端版本串）。

## 2. 关键结构体偏移 / 版本差异矩阵

### 2.1 chunk 头（x86-64 / i386）

| 字段 | x86-64 | i386 | 来源 |
| --- | --- | --- | --- |
| `prev_size` | 0x0（8 字节） | 0x0（4 字节） | glibc `malloc.c` 的 `struct malloc_chunk` |
| `size` | 0x8 | 0x4 | 同上；低 3 位是 `PREV_INUSE|IS_MMAPPED|NON_MAIN_ARENA` |
| `fd` | 0x10 | 0x8 | 同上 |
| `bk` | 0x18 | 0xc | 同上 |
| `fd_nextsize` | 0x20 | 0x10 | `largebin` 专用 |
| `bk_nextsize` | 0x28 | 0x14 | `largebin` 专用 |
| `MINSIZE` | 0x20 | 0x10 | `offsetof(struct malloc_chunk, fd_nextsize)` |
| `MALLOC_ALIGNMENT` | 0x10 | 0x8（i386 实测） | `2 * SIZE_SZ`，i386 上 long double 对齐是 4 |
| tcache 上限（默认） | 0x410 | 0x410 | `MAX_TCACHE_SIZE` 由 `tcache_max_bytes` 推 |

`i386` 走 `largebin_index_32_big`（`MALLOC_ALIGNMENT == 2*SIZE_SZ == 8`），`--bits 32big` 才是实测口径；
`--bits 32`（16 对齐）只用于 long double 对齐到 16 的 32 位构建。

### 2.2 largebin 分档（`largebin_index_64` 真实区间，对齐值）

| bin | size 区间 | 步长 | 备注 |
| --- | --- | --- | --- |
| 64 | 0x400 .. 0x430 | 0x40 | 首档；`sz>>6 == 16` 起 |
| 65 | 0x440 .. 0x470 | 0x40 | |
| 80 | 0x800 .. 0x830 | 0x40 | `sz>>6 == 32` |
| 96 | 0xc00 .. 0xc30 | 0x40 | 0x40 步长段结束（`sz>>6 == 48`） |
| 97 | 0xc40 .. 0xe30 | 0x200 | 换 0x200 步长（`sz>>9`） |
| 99 | 0x1040 .. 0x1230 | 0x200 | 0x1000 落在这里，不是 98 |
| 111 | 0x27c0 .. 0x29b0 | 0x200 | |
| 112 | 0x29c0 .. 0x39b0 | 0x1000 | 换 0x1000 步长（`sz>>12`） |
| 120 | 0x7a00 .. 0x89f0 | 0x8000 | |
| 123 | 0x28000 .. 0x3fff0 | 0x40000 | |
| 126 | 0x40000 以上 | 0x40000 / log2 | 最后一档，全走 nextsize 链 |

来源：`largebin_index_64` 宏逐分支展开后由 `helper.py largebin-index` 二分反算；
`pwndbg bins` 显示的是未对齐上界（如 bin 64 显示到 0x43f），两者差 0xf 属正常。

### 2.3 unlink 校验的版本差异

| 版本 | `unlink_chunk` 的检查 | 后果 |
| --- | --- | --- |
| ≤2.27 | `fd->bk == P && bk->fd == P` 两条 | 造两个"自指"指针即可过；`fd = &P-0x18` 型手法可用 |
| 2.29+ | 先 `chunksize(P) != prev_size(next)` → `corrupted size vs. prev_size`；再两条双链表 | `size` 与 `next->prev_size` 必须逐字节一致 |
| 2.31 | 同 2.29；largebin 分支另有 `fd_nextsize` 交叉校验 | 动 `bk_nextsize` 要保证 `fd_nextsize` 自环 |

来源：`glibc malloc.c` 的 `unlink_chunk`（2.29 起重构）+ 实测 abort 串。
`P/fd/bk` 的偏移由 `helper.py unlink --bits 32/64` 按 `SIZE_SZ` 切换，不要写死 0x10/0x18。

### 2.4 abort 串 → 检查点

| abort 串 | 检查点 | 版本 |
| --- | --- | --- |
| `malloc(): invalid size (unsorted)` | 取出 unsorted 时的 `size` 范围 | 2.23+（2.29 加强） |
| `malloc(): invalid next size (unsorted)` | `next_chunk` 的 `size` | 2.29+ |
| `corrupted size vs. prev_size while consolidating` | `chunksize(fake) == prev_size(victim)` | 2.29+ |
| `corrupted double-linked list` | `fd->bk == P && bk->fd == P` | 全版本 |
| `malloc(): corrupted top size` | top chunk size 被写坏 | 2.29+ |
| `double free or corruption (fasttop)` | fastbin 头重复 | ≤2.26 |
| `free(): invalid next size (fast)` | fastbin 相邻块 size 被踩 | ≤2.26 |

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `free` 后只有 `tcachebins` 有计数 | size ≤ 0x410 且 tcache 未满 | `bins` | 打满 7 个再 free，或改用 > 0x410 的块 |
| 泄露值不是 `0x7f..` 开头 | 读到的是 heap 上的 nextsize 或已清空的 fd | `x/4gx CHUNK` | 只认 `fd == bk` 的那次；否则换泄露源 |
| 泄露低 12 位 ≠ `0xbe0`（2.31） | `main_arena` 偏移记错或版本不符 | `helper.py unlink --glibc` 打印版本要点 | 用 `libc-database` 按泄露反查版本 |
| `corrupted size vs. prev_size while consolidating` | `prev_size` ≠ 前块真实 size | `hea_audit` 的 `prev_size_chain` | `offbyone --prev-chunk-size` 对齐 |
| `malloc(): invalid next size (unsorted)` | `victim + clipped` 处不是合法 chunk 头 | `x/2gx VICTIM+CLIPPED` | 在重叠区自己写一对 `prev_size/size` |
| `malloc(): memory corruption`（largebin 插入） | 2.30+ 改了 `bk` 而非 `bk_nextsize` | `x/6gx VICTIM+0x10` | 换 nextsize 链；保证 bin 里有更大块 |
| `double free or corruption (fasttop)` | 2.26 及以前无 tcache key | `bins` + `x/2gx CHUNK` | 走 unsorted/largebin，不要 fastbin dup |
| `malloc(): unaligned tcache chunk detected` | 伪造的 tcache fd 未 16 对齐 | `x/gx CHUNK` | 目标地址按 0x10 对齐 |
| 重叠块拿到了但写不进去 | 两次 malloc 命中同一 tcache key，第二次被丢弃 | `tcachebins` 的计数 | 清 `key` 字段或换 size |
| `system` 里 `SIGILL`/`SIGSEGV on movaps` | 栈 16 字节未对齐 | `x/2gx $rsp` | 补一个 `ret` 做对齐 |
| 只回显不回 shell | `system` 参数不是 `/bin/sh`，或 seccomp 拦 `execve` | `seccomp-tools dump ./pwn` | 改 ORW（转 `pwn-shellcode-seccomp-orw`） |
| `one_gadget` 三个约束全不满足 | 本地 libc 与远端不一致 | `strings libc.so.6 | grep 'GNU C Library'` | 用泄露反推版本重取 |

## 4. 布局速查：size → bin → 这道题能不能用

| 请求大小 | chunk size | 归属 | 对利用的含义 |
| --- | --- | --- | --- |
| 0x10 ~ 0x18 | 0x20 ~ 0x30 | tcache/fastbin | 只能做 tcache dup，做不了泄露 |
| 0x68 | 0x70 | tcache/fastbin | 最常用的"投毒小块"，`fd` 就在 user 起始 8 字节 |
| 0xf8 | 0x100 | tcache/fastbin | 打满 7 个后进 unsorted，是**小 size 泄露**的标准做法 |
| 0x408 | 0x410 | tcache 上限 | 临界值：再大就绕过 tcache 直进 unsorted |
| 0x428 | 0x430 | unsorted → largebin | 泄露主力；`bins` 里出现 `unsorted bin` 行 |
| 0x438 | 0x440 | largebin | 2.30+ nextsize attack 的"更大的那个块" |
| 0x1f8 | 0x200 | unsorted → largebin bin 99 | 题目里最容易被当成"大块"的档位 |
| 0x420 以上 free 两块 | — | largebin | `fd_nextsize` 非空才谈 nextsize 链 |

判据：**先决定要泄露还是要重叠**。要泄露 → 0x430 一次性 free；要重叠 → 两个相邻块（0x120 + 0x100）
中间夹一个 0x430 的前块，才有"清低字节后仍拼得上 prev_size"的空间。

## 5. 交接与证据清单

| 证据 | 文件 | 必须含的三个数 |
| --- | --- | --- |
| 泄露 | `artifacts/heap_audit.gdb` 的回显 | leak、libc_base、main_arena 偏移 |
| 重叠 | `artifacts/offbyone.json` | `clipped`、`prev_size`、`write_offset` |
| 攻击 | `artifacts/exp.py` 的运行日志 | target、写入值、触发后的 `rip` |
| 版本 | `artifacts/version.txt` | `GNU C Library` 串、libc sha256、`main_arena` 实测量 |

交接给下游（`pwn-heap-fsop-iofile` 或 `pwn-exploit-stabilize-debug`）时必须带：libc 版本判定依据、
重叠块区间、以及"哪些偏移是实测、哪些是 libc-database 查的"。只写"已拿到任意写"不算交接。

## 6. 三个最容易把它们混起来的判据

| 看起来像 | 其实不是 | 区分办法 |
| --- | --- | --- |
| `fd` 是 `0x7f..` 就当 libc 泄露 | largebin 的 `fd_nextsize` 也指向 chunk（`0x55..`） | 看高 4 位：libc 是 `0x7f`，堆是 `0x55`（PIE 下也可能是 `0x55/0x56`） |
| 清 0 后进程没崩就是成功 | PREV_INUSE 被清后 glibc 会读 prev_size | `hea_audit` 的 `prev_size_chain` 必须 PASS |
| `malloc` 返回了重叠地址 | 可能只是两次拿到同一个 tcache 块 | 两次返回地址相同**且**另一索引仍指向该地址区间 |

## 7. helper 子命令 → 该在什么时候跑

| 阶段 | 命令 | 只认哪个字段 |
| --- | --- | --- |
| 认 bin | `largebin-index --size 0x430 --json` | `bin_index` / `range.min_size` 与 `pwndbg bins` 分段一致 |
| 判 unlink | `unlink --p --fd --bk --bin-addr --glibc` | `verdict == "能过"` 或 `failed` 为空 |
| 判 off-by-NULL | `offbyone --mode einherjar --prev-chunk-size` | `feasible == true` 且 `failed` 为空 |
| 判重叠价值 | `overlap --a-size --b-size --a-off --b-off` | `fit_a_in_b` / `overlap.covers_b_fd` |
| 落脚本 | `gdb-script --chunk ... --bin ... --out artifacts/x.gdb` | 脚本里 `hea_audit` 段全 PASS |
