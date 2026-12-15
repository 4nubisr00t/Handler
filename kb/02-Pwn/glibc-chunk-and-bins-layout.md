---
id: glibc-chunk-and-bins-layout
title: "glibc chunk 头、size 计算与 tcache/fastbin/smallbin/largebin 分档表"
category: 02-Pwn
subcategory: heap
summary: "64/32 位 glibc chunk 头、size 计算、标志位与各类 bin 分档速查。"
glibc_versions: [">=2.23", "<=2.39"]
arch: [amd64, i386]
platform: [linux]
primitives: []
provides: [chunk-layout, size-class-table, macro-reference]
mitigations_bypass: []
reliability: medium
verified_on: []
tags: [glibc-heap, chunk-layout, size-bits, request2size, tcache, fastbin, smallbin, largebin, unsorted-bin, glibc-2.26, glibc-2.39]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/heap/ptmalloc2/heap-structure.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/binary-exploitation/libc-heap/bins-and-memory-allocations.md"
  - "D:/MyMarkdown/CTF-Resources/how2heap/glibc_2.27/tcache_metadata_poisoning.c"
  - "D:/MyMarkdown/CTF-Resources/how2heap/glibc_2.31/tcache_metadata_poisoning.c"
  - "D:/MyMarkdown/CTF-Resources/how2heap/glibc_2.32/tcache_poisoning.c"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/heap/ptmalloc2/implementation/tcache.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

**x86_64 chunk 视图（chunk 基址 C，`mem2chunk(p)=p-0x10`）**

| 偏移 | 字段 | 说明 |
|---|---|---|
| C+0x00 | `prev_size` | 前一个物理 chunk 空闲时记录其大小；否则可被前一个 chunk 的用户数据复用 |
| C+0x08 | `size` | chunk 总大小（含头）；低 3 位为 flags |
| C+0x10 | `fd` / tcache `next` / 用户区起点 | 指针 C 的“用户指针”即 C+0x10 |
| C+0x18 | `bk` / tcache `key` | tcache 中第二字用于 2.29+ 的 double-free 检查 |
| C+0x20 | `fd_nextsize` | 仅 largebin 使用 |
| C+0x28 | `bk_nextsize` | 仅 largebin 使用 |

| 标志 | 值 | 含义 |
|---|---|---|
| `PREV_INUSE` | 0x1 | 前一个物理 chunk 正在使用；free 时通常还需检查它 |
| `IS_MMAPPED` | 0x2 | 该 chunk 由 mmap 分配；不要按普通 arena bin 处理 |
| `NON_MAIN_ARENA` | 0x4 | 属于非主 arena |
| `SIZE_BITS` | 0x7 | `chunksize(p) = chunksize_nomask(p) & ~SIZE_BITS` |

| 对象/槽位 | x86_64 常量或公式 | 备注 |
|---|---|---|
| chunk header 大小 | amd64 0x10；i386 头 0x8、2.26+ 对齐可到 0x10 | `SIZE_SZ=8/4`；`MALLOC_ALIGNMENT` 64 位 0x10 |
| `MINSIZE` | 0x20（64 位） | 小于它按 0x20 分 |
| `request2size(req)` | 64 位：`max(0x20, align16(req+8))` | 源宏为 `(req+SIZE_SZ+MALLOC_ALIGN_MASK<MINSIZE)?MINSIZE:...&~MALLOC_ALIGN_MASK` |
| 请求→chunk 示例 | req 0x0–0x18→0x20；0x19–0x28→0x30；0x29–0x38→0x40 | `malloc(0x28)` 实际 chunk 0x30，不是 0x28+0x10=0x38 |
| 普通可用大小 | 通常 `chunksize - 8`（64 位） | 下一块 `prev_size` 可复用；以 `malloc_usable_size()` 为准 |
| `tcache` bin 数 | 64，索引 0..63 | 每档默认最多 7 个：`mp_.tcache_count` |
| tcache `csize2tidx(x)` | `(x-0x20+0xf)/0x10`，64 位 | x 为 `chunksize()`，不是用户请求 |
| tcache 最大档（默认） | chunk 0x410（用户请求 0x408） | 请求 0x409/0x410 已落到 0x420，不进 tcache |
| tcache metadata | counts 在 0；entries 偏移 0x40 或 0x80 | 2.27 本地示例 `char[64]` 整块 0x240；2.31/2.35 示例 `uint16_t[64]` 整块 0x280；按目标 libc 核对 |
| fastbin 默认上限 | 64 位 0x80；32 位 0x40 | `DEFAULT_MXFAST=64*SIZE_SZ/4`；`global_max_fast` 可被调高 |
| fastbin 索引 | 64 位 `(size>>4)-2`；32 位 `(size>>3)-2` | 默认 64 位使用 idx0..6：0x20/0x30/0x40/0x50/0x60/0x70/0x80 |
| fastbin 容量 | `fastbinsY[10]` | 默认只用前 7 档；提高 `global_max_fast` 后可到 0x90..0xb0（64 位） |
| smallbin | 62 档，索引 2..63，固定大小 | 64 位覆盖 0x20..0x3f0；`MIN_LARGE_SIZE=0x400` |
| largebin | 63 档，索引 64..126，区间大小不等 | 按大小排序；含 `fd_nextsize`/`bk_nextsize` 环 |
| unsorted bin | 索引 1 | 非 fastbin/tcache 的空闲块先放这里，等待一次 malloc 分类 |

**关键结构语义**：tcache 的 `next` 指向**下一个空闲块的用户区**（即 C+0x10）；fastbin 的 `fd` 指向**下一个块的 chunk 头**（即 C），释放时 LIFO。fastbin 中的块保持“前一相邻块/下一相邻块 in-use”的表观状态，不直接合并；tcache 中的块也不合并。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **先算 chunk size 再查 bin**：`malloc(req)` 先用 `request2size` 得到 chunk size，再算 tcache/fastbin 索引；用用户请求直接套索引是最常见错误。
- **优先级**：`malloc` 命中非空 tcache 先取 tcache；否则 `_int_malloc` 依次处理 fastbin、smallbin、unsorted、largebin、top。`free` 先在 tcache 未满且尺寸适配时入 tcache，再考虑 fastbin 或合并后入 unsorted。
- **tcache 上限**：默认每档计数 7；把一个块送进 unsorted/fastbin 之前，必须填满对应 tcache bin 或让块大于 0x410。可用 `GLIBC_TUNABLES=glibc.malloc.tcache_count=0` 在本地关闭 tcache 做对照实验。
- **对齐与 flags**：所有正常 chunk 基址按 `MALLOC_ALIGNMENT` 对齐；2.32+ tcache/fastbin 返回路径增加对齐检查。伪造 size 时 `chunksize()` 会清掉低 3 位，但 `malloc()`/`free()` 的 `aligned_OK(size)` 仍要求 size 为对齐倍数。
- **指针语义不同**：已释放 tcache 块的用户数据当前两字是 `next`、`key`，从 2.32 起 `next` 为 `PROTECT_PTR(&next, ptr)`；fastbin `fd` 在用户区起始，但值指向下一 chunk 头，同样在 2.32+ 编码。写回填时不要混用两种指针。
- **largebin/unsorted 检查**：2.29+ unsorted 对 chunk size、next size、next prev_size、next prev_inuse 做检查；2.30+ largebin 插入检查 `bk_nextsize`/`fd_nextsize` 互链。任何改 size 的利用都要考虑这些检查，而不是只看 `index`。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```c
/* layout_calc.c: 编译：gcc -O0 -g layout_calc.c -o layout_calc (x86_64 glibc) */
#include <stdint.h>
#include <stdio.h>
#define ALIGN 0x10UL
#define MINSIZE 0x20UL
static size_t req2size(size_t req) {
    size_t x = req + 8 + ALIGN - 1;
    return x < MINSIZE ? MINSIZE : (x & ~(ALIGN - 1));
}
int main(void) {
    size_t reqs[] = {0, 8, 0x18, 0x19, 0x28, 0x408, 0x409};
    for (size_t i = 0; i < sizeof(reqs)/sizeof(reqs[0]); i++) {
        size_t sz = req2size(reqs[i]);
        size_t tidx = (sz - MINSIZE + ALIGN - 1) / ALIGN;
        printf("req=%#zx chunk=%#zx tcache_idx=%zu\n", reqs[i], sz, tidx);
    }
    return 0;
}
```

```python
# pwntools/GDB 辅助：始终以 chunk size 为入参；sizes 为实际 chunksize()。
def request2size(req, align=0x10, size_sz=8, minsize=0x20):
    x = req + size_sz + align - 1
    return minsize if x < minsize else (x & ~(align - 1))

def csize2tidx(sz, align=0x10, minsize=0x20):
    return (sz - minsize + align - 1) // align

def fastbin_index(sz, is64=True):
    return (sz >> (4 if is64 else 3)) - 2

# 2.32+ 指针编解码：pos 是 fd/next 字段本身的内存地址
protect = lambda pos, ptr: ptr ^ (pos >> 12)
reveal  = lambda pos, enc: enc ^ (pos >> 12)
```

```gdb
# 有调试符号时直接看 chunk 与 tcache；无符号时用原始内存
set $p = (char *)0x5555555592a0
x/8gx $p-0x10
set $tc = (void *)tcache
p/x $tc
x/2gx $tc
# 检查 freed chunk 的 size 和 next/key
p/x ((mchunkptr)($p-0x10))->size
p/x ((tcache_entry *)$p)->key
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

1. **用请求大小当 chunk size**：`malloc(0x408)` 是 0x410 档，`malloc(0x410)` 是 0x420 档；先跑 `request2size()` 或看 `malloc_usable_size()+8`。
2. **把 chunk 头/用户指针混用**：fastbin `fd` 写下一个 chunk 头，tcache `next` 写下一个用户区；错 0x10 会导致 `malloc(): memory corruption (fast)` 或取到错位地址。
3. **在 32 位仍按 0x80 当 fastbin 上限**：32 位默认 `global_max_fast=0x40`；先查架构与 `mallopt` 是否改动 `global_max_fast`。
4. **tcache metadata 偏移套错**：`char[64]` 与 `uint16_t[64]` 的 entries 分别落在 0x40/0x80；不要跨 libc 复用 `tcache_metadata_poisoning` 的偏移。
5. **unsorted/largebin 插入崩溃**：先看报错字符串，2.29+ 的 `mismatching next->prev_size (unsorted)` 和 2.30+ 的 largebin 检查会直接终止；用匹配 libc 的 `_int_malloc` 反汇编核对，而不是硬编码“改 size 即可”。
