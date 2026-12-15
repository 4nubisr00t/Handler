# pwn-heap-tcache-fastbin · 检查清单

## 1. 触发判据

### 1.1 落到本 skill 的现象

| 现象 | 判据 | 本 skill 的动作 |
| --- | --- | --- |
| `free(p)` 后 `p` 的字段仍被读写 | UAF（写） | 量 chunk 尺寸 → 算 tcache/fastbin 下标 |
| 同一指针出现两次 `free(p)` | double free | 按版本决定"要不要清 key"（2.29+ 要） |
| `malloc(0x68)` 这类固定请求 + 菜单式 `add/edit/show/del` | 经典 tcache 题 | 先找"能写 freed chunk 的 edit"，那就是 fd 写入口 |
| `realloc(p, n)` 后旧指针仍被用 | stale pointer | 旧 chunk 可能已被 tcache 回收 → 等价 UAF |
| 溢出能改到下一个 chunk 的 `size` | 相邻 chunk 可控 | overlapping / Botcake / poison-null-byte |
| 程序里有 `free` 但没有 `free(p); p=NULL` | 系统性 UAF | 一次 UAF 就够做 poisoning，不需要 double free |
| 目标 glibc ≥2.34 且题面给了 libc | hooks 已移除 | 直接按 FSOP 设计落点，别在 `__free_hook` 上浪费时间 |

### 1.2 反向判据：不归本 skill

| 手上的状态 | 该转去 |
| --- | --- |
| chunk 尺寸 >0x410（x64）或走 largebin | `pwn-heap-unsorted-largebin` |
| 目标是 stdout/stderr 劫持、House of Apple 2 三层伪造 | `pwn-heap-fsop-iofile` |
| 溢出在栈上（有 `read(0,buf,n)`） | `pwn-stack-rop-ret2libc` / `pwn-srop-dlresolve-advanced` |
| 只拿到 UAF 但 chunk 尺寸/可控字段偏移都没量 | `re-to-pwn-handoff` |
| 需要 `seccomp` 后 ORW | `pwn-shellcode-seccomp-orw` |
| 需要稳定 exp（重试/对齐/远端 libc 指纹） | `pwn-exploit-stabilize-debug` |

## 2. 关键结构体偏移与版本矩阵

### 2.1 chunk 头与 tcache_entry

| 字段 | 偏移（x64） | 偏移（i386） | 说明 |
| --- | --- | --- | --- |
| `prev_size` | chunk+0x0 | chunk+0x0 | 前一块 free 时才有效 |
| `size` | chunk+0x8 | chunk+0x4 | 低 4 位标志：`PREV_INUSE=1` `IS_MMAPPED=2` `NON_MAIN_ARENA=4` |
| userdata | chunk+0x10 | chunk+0x8 | **tcache/fastbin 里链接的都是这个地址** |
| `tcache_entry.next` (fd) | userdata+0x0 | userdata+0x0 | 2.32+ 是 mangled 值 |
| `tcache_entry.key` | userdata+0x8 | userdata+0x4 | 2.29+ 才有；free 时写入 `tcache` 指针 |

来源：glibc `malloc/malloc.c` 的 `tcache_entry` 定义 + 本机实测（`p/x &chunk->fd` 与 `heap` 视图地址吻合）。

### 2.2 tcache_perthread_struct

| 版本 | counts 位置/宽度 | entries 结构内偏移 | 结构 chunk 尺寸 | 来源 |
| --- | --- | --- | --- | --- |
| 2.26–2.29 | +0x00，u8 | +0x50 | 0x250 | SPEC §6 口径（32 位下尺寸 ×0.5，实测确认） |
| 2.30–2.41 | +0x00，u16 | +0x90 | 0x290 | SPEC §6 + 本 skill 口径（2.31 落地用这行） |
| 2.42+ | +0x00，u16（bins 扩到 large） | +0x98 | 0x300 | **本机 2.43 实测**：`&entries[0]-tcache=0x98`、结构 chunk `Size: 0x300`，但位置不固定（靶子里 `tcache-heap=0xf0`） |

绝对地址公式（≤2.41：`heap_base` = 堆起始，结构体是第一块 chunk；2.42+ 用 `p/x (char*)tcache` 取结构体基址）：

```text
counts[i]  = heap_base + 0x10 + i * counts_width
entries[i] = heap_base + 0x10 + entries_off + i * 8      # i386 把 8 换成 4
```

2.31 实测代入：`entries[5] = heap+0x10+0x90+0x28 = heap+0xc8`；`counts[5] = heap+0x1a`。

### 2.3 bin 下标与上限

| 项 | x64 | i386 | 公式 |
| --- | --- | --- | --- |
| tcache 下标 | 0…63 | 0…63 | `(size & ~0xf - 0x20) / 0x10`；i386 `(size&~0xf - 0x10)/0x8` |
| tcache 覆盖 chunk | 0x20…0x410 | 0x10…0x208 | `MINSIZE + align*63` |
| fastbin 下标 | 0…6 | 0…6 | `size/align - 2` |
| fastbin 覆盖 chunk | 0x20…0x80 | 0x10…0x40 | `(FASTBIN_BINS+1)*align` |
| `request 0x68` → chunk | 0x70 | 0x70 | `align_up(req+8, 0x10)` |

### 2.4 libc 符号（实测 readelf，Ubuntu 包）

| 符号 | 2.35（Ubuntu 3.13） | 2.39（Ubuntu 8.7） | 备注 |
| --- | --- | --- | --- |
| `system` | `0x50d70` | `0x58750` | 落点 |
| `__free_hook` | `0x2214a8` | `0x20a148` | **符号仍在，free() 不再调用**（实测确认：`disassemble __libc_free` 无 hook 取指） |
| `__malloc_hook` | `0x2214a0` | `0x20a140` | 同上 |
| `_IO_list_all` | `0x21b680` | `0x2044c0` | FSOP 链头 |
| `_IO_2_1_stdout_` | `0x21b780` | `0x2045c0` | 泄露/伪造常用 |
| `_IO_wfile_jumps` | `0x2170c0` | `0x202228` | House of Apple 2 |
| `environ` | `0x222200` | `0x20ad58` | 栈地址泄露 |
| `setcontext` | `0x539e0` | `0x4a960` | +61 起 `rdi` 可控时可直接改 `rsp` |

2.31（Ubuntu 20.04，题目常见）的格子：`__free_hook≈0x1eeb28`、`system≈0x55410`、`__malloc_hook≈0x1ebb70`、`main_arena≈0x1ebb80`——**落地前必须用目标 libc 的 `readelf -sW libc.so.6 | grep -E 'free_hook| system'` 复核（本机无 2.31 样本，标实测确认）**。

### 2.5 版本矩阵（防线）

| 版本 | tcache | key | safe-linking | hooks 生效 | 建议原语 |
| --- | --- | --- | --- | --- | --- |
| 2.23 | ✗ | — | ✗ | ✓ | fastbin dup / unsorted attack |
| 2.26–2.28 | ✓ | ✗ | ✗ | ✓ | tcache poisoning 一步到位 |
| 2.29–2.31 | ✓ | ✓ | ✗ | ✓ | 清 key + 明文 fd → `__free_hook` |
| 2.32–2.33 | ✓ | ✓ | ✓ | ✓ | mangle + 清 key → `__free_hook` |
| 2.34–2.35 | ✓ | ✓ | ✓ | ✗ | FSOP（Apple 2 / Kiwi） |
| 2.36–2.39 | ✓ | ✓ | ✓ | ✗ | FSOP；2.39 起 `_exit_funcs` 需 `PTR_MANGLE` |
| 2.42+ | ✓ + large bins | ✓ | ✓ | ✗ | 结构变大，先实测 entries 偏移 |

### 2.6 报错原文 → 版本/路径判定（背原文，别猜）

| 报错原文 | 落在哪个分支 | 能反推的版本 | 处置 |
| --- | --- | --- | --- |
| `free(): double free detected in tcache 2` | `tcache` 的 key 检查 | ≥2.29 | 清 key 或换 bin |
| `double free or corruption (fasttop)` | `fastbin` 顶部检查 | 全版本 | 中间 free 别的块 |
| `double free or corruption (!prev)` | `_int_free` 的 prev 一致性 | 全版本 | 检查 `prev_size`/`PREV_INUSE` |
| `malloc(): memory corruption (fast)` | fastbin 取出时的 size 一致性 | ≥2.31 | 别改 size 骗 bin |
| `malloc(): unaligned tcache chunk detected` | `tcache_get` 的对齐检查 | ≥2.32 | fd 要 mangle，`pos` 用 fd 字段地址 |
| `malloc(): invalid size (unsorted)` | unsorted 取出时的 size 校验 | ≥2.29 | 伪造 size 要合法（对齐/≥MINSIZE） |
| `corrupted size vs. prev_size` | 合并时 size 与 prev_size 不符 | 全版本 | 别只改一半 |
| `free(): invalid pointer` | free 收到非 userdata | 全版本 | 检查指针偏移与是否被改 |
| `malloc(): unsorted double linked list corrupted` | unsorted `fd/bk` 被破坏 | ≥2.29 | 伪造 unsorted 块要成对写 fd/bk |

### 2.7 命令速查（每一步都用得上）

| 目的 | 命令 | 判读 |
| --- | --- | --- |
| 看堆布局 | `heap` | `Size:` 带标志位；`Addr:` 是 userdata |
| 看链 | `bins` | `[N]` = counts；链上都是 userdata |
| 看结构体位置 | `p/x (char*)tcache` | ≤2.41 通常在 `heap+0x10` |
| 看 entries 偏移 | `p/x (char*)&tcache->entries[0] - (char*)tcache` | 2.31=0x90、2.42+=0x98 |
| 看 key | `x/2gx <victim>` | 第 2 个 qword = 0 才是清干净 |
| 确认 hook 是否还生效 | `disassemble __libc_free` | 没有 `__free_hook` 取指 = ≥2.34 |
| 确认 libc 版本 | `strings -a libc.so.6 ｜ grep 'GNU C Library'` | 与题目附件对齐 |
| 验证 mangle | `p/x ((<pos>>>12) ^ <target>)` | 与 helper 的 `safe-link` 输出对齐 |

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `free(): double free detected in tcache 2` | 2.29+ key 未清 | `x/2gx <victim>`（第 2 个 qword 应为 0） | UAF 写 0 / 改 size 换 bin |
| `double free or corruption (fasttop)` | fastbin 顶部就是这块 | `bins` 看 fastbin 头 | 中间 free 一块别的 |
| `malloc(): memory corruption (fast)` | fastbin size 一致性校验（2.31+） | `heap` 看该 chunk `Size:` 与 bin 名是否一致 | 别改 size 骗 bin，走完整路径 |
| `malloc(): unaligned tcache chunk detected` | fd 没 mangle / mangle 用了 chunk 头地址 | `p/x <victim>`、`p/x &victim->fd` | `(fd_addr>>12) ^ target` |
| `malloc(): invalid size (unsorted)` | 伪造 chunk 的 size 非法（未对齐/<MINSIZE） | `x/2gx <fake>` | size = 主体对齐 0x10，低 4 位放标志 |
| `corrupted size vs. prev_size` | 改了 `prev_size` 但没配 `PREV_INUSE` | `x/4gx <chunk>` | 要么整块伪造，要么别动 prev_size |
| `free(): invalid pointer` | free 的地址不是 userdata（错用了 chunk+0x0 或被改过） | `p/x <ptr>` 与 `heap` 对齐 | free 只吃 userdata |
| tcache 链上显示 `0x405` 这种半截值 | 2.32+ 的 mangled 值 | `p/x (pos>>12) ^ 0x405` | 解码后再判链 |
| 往 `__free_hook` 写完 `free()` 无反应 | glibc ≥2.34 | `disassemble __libc_free` | 换 FSOP 落点 |
| `double free` 后 `bins` 里看不到两块 | 2.32+ 的 tcache entries 也加密，链正常但显示怪 | `tcachebins` 头部 `[N]` 与 `counts` 二分核对 | 先看 `[N]` 再看链 |
| Botcake 第 7 步没触发 double free | B 没被 stash 回 tcache（A/B 不相邻或 size 不同） | `bins` 看 unsorted 是否有一块 0x120 | 用 9 个连续 malloc 保证相邻 |
| `tcachebins` 命中 7 后 still 进 tcache | `counts[idx]` 是 u16（2.30+），读成 u8 会看错 | `x/16hx <heap+0x10>` | 按 §2.2 的宽度读 |
| 改了 `counts[idx]` 但链没变长 | 写错了宽度（u8/u16）或写到了隔壁 bin | `bins` 对比 `[N]` 与实际节点数 | 按版本宽度写（2.30+ 是 u16） |
| 2.42+ 上照 `heap+0x10` 定位结构体，读出一堆垃圾 | 结构体不在堆起始（本机实测 `heap+0xf0`） | `p/x (char*)tcache` | 一律实测，别套公式 |

## 4. 上机前 60 秒核查

1. `checksec --file=<bin>`：canary/RELRO 只影响前置原语，堆路线主要看 libc 版本。
2. `strings -a libc.so.6 | grep 'GNU C Library'`：版本不对，后面全是白工。
3. `heap`：确认 chunk 尺寸（含标志位）与 userdata 地址。
4. `bins`：确认链长 `[N]` 与链上节点数一致，`fastbins` 是否 empty。
5. `python3 scripts/helper.py index --size <chunk>`：拿到 tcache/fastbin 下标，别口算。
6. `python3 scripts/helper.py defense --glibc <版本> --size <chunk>`：拿到"要不要清 key/要不要 mangle/hook 在不在"。
7. 2.29+：`x/2gx <victim>` 确认 key 位置（第 2 个 qword）。
8. 2.32+：`p/x (char*)tcache` 确认结构体地址，再算 `pos>>12`。
9. ≥2.34：`disassemble __libc_free` 里搜 `free_hook`，搜不到就换 FSOP 落点。
10. 收尾：`selftest --json` 的 `failed=0`；`bins`/`heap` 快照进 `artifacts/`。
