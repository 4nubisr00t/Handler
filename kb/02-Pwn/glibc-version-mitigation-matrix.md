---
id: glibc-version-mitigation-matrix
title: "glibc 堆防护与利用路线版本矩阵（2.23–2.39）"
category: 02-Pwn
subcategory: heap
summary: "按 glibc 版本查堆防护门槛、tcache/safe-linking 变化与可用利用路线。"
glibc_versions: [">=2.23", "<=2.39"]
arch: [amd64]
platform: [linux]
primitives: [uaf, oob-write, double-free]
provides: [version-matrix, technique-lookup]
mitigations_bypass: [tcache-key, safe-linking]
reliability: medium
verified_on: []
tags: [glibc-heap, glibc-2.23, glibc-2.32, glibc-2.34, glibc-2.35, glibc-2.39, tcache, tcache_key, tcache-key, safe-linking, main_arena, main-arena, _IO_FILE_plus, fsop, malloc-hook]
sources:
  - "D:/MyMarkdown/CTF-Resources/how2heap/README.md"
  - "D:/MyMarkdown/CTF-Resources/how2heap/glibc_ChangeLog.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/binary-exploitation/libc-heap/tcache-bin-attack.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/heap/ptmalloc2/off-by-one.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| glibc | 堆机制关键变化 | 对利用链路的影响 |
|---|---|---|
| 2.23 | 无 tcache；`unlink` 已有 fd/bk 双向检查，但还没有 `chunksize(P) != prev_size(next_chunk(P))` | fastbin dup、unsorted bin attack、poison null byte、overlapping chunks、`__malloc_hook`/`__free_hook` 终点均可走 |
| 2.25 | 沿用 2.23 无 tcache 基线；how2heap 记录“所有攻击至少在此版本可用” | 优先按 2.23/2.25 路线选择经典原语 |
| 2.26 | tcache 代码引入（Ubuntu 构建自 2.27 才默认启用）；`unlink` 增加 `chunksize(P) != prev_size(next_chunk(P))` 检查；32 位对齐可变为 0x10 | 仍可用旧 unsorted/unlink 路线，但必须考虑 tcache 分流与 size 一致性 |
| 2.27 | Ubuntu 18.04 默认启用 tcache；`malloc_consolidate` 增加 fastbin 大小一致性检查 | free 优先进入 tcache；做 fastbin/unsorted 前必须填满或绕过对应 tcache bin |
| 2.29 | tcache `key` 双重释放检查；取 chunk 需要有效 count（单节点投毒要先垫一块）；补丁 77dc0d 系列；unsorted 完整性检查；后向合并检查 `chunksize(p) != prevsize` | 旧 `unsorted_bin_attack`、无偿改 size 的 `overlapping_chunks`、传统 off-by-null 失效或被显著收紧；Botcake、House of Einherjar 2.0 等绕过出现 |
| 2.30 | 大块插入 smallbin/largebin 时新增两处 largebin 双向链表检查；`tcache_relative_write` 以 >=2.30 为适用范围 | 经典 largebin attack 受限，需要走较新的 nextsize 落脚路径；不能把 2.29 的 largebin 写法直接搬来 |
| 2.31 | Ubuntu 20.04 常用基线；本地 how2heap 未针对同一技术再分叉 | 沿用 2.29/2.30 规则；`__free_hook` 仍可作为终点 |
| 2.32 | safe-linking 加入：tcache `next` 与 fastbin `fd` 存 `(pos>>12)^ptr`；返回 chunk 的对齐检查 | 直接裸地址投毒会崩；需要 heap leak 求真实地址，或利用同页逆推/元数据/重复保护路径 |
| 2.33 | key 仍为 tcache 元数据指针（House of Io 适用范围到 2.33） | House of Io 仍可用；safe-linking 与 2.32 相同 |
| 2.34 | tcache key 不再是 tcache 元数据指针（House of Io 文件在 2.34 目录中消失）；旧 malloc hooks 退出默认 API | 不能靠 tcache key 读元数据；`__malloc_hook`/`__free_hook` 不应作为现代默认目标；改看 FSOP、exit/TLS 或应用指针 |
| 2.35 | Ubuntu 22.04 基线；`tcache_poisoning`/`house_of_botcake`/`poison_null_byte` 沿用 2.32 改写；`fastbin_dup_consolidate` 仍可用 | 采用 safe-linking 版本的 Botcake/投毒；继续用精确 libc 换 `main_arena` 偏移 |
| 2.37 | 本地 how2heap 2.37 保留 tcache/Botcake/fastbin 同名 PoC（按 2.32+ 写法） | 按 2.32+ 规则；精确检查发行版是否回移检查，不假定 safe-linking 失效 |
| 2.38 | 本地 how2heap 2.38 仍保留同名基础 PoC；未见随附的额外门槛说明 | 按 2.32+ 规则，以目标 libc 错误串和实际布局为准 |
| 2.39 | 本地 how2heap 2.39 保留 tcache/Botcake/off-by-null 同名 PoC，新增 `sysmalloc_int_free.c`；没有随附 `malloc.c` | 只能据本地 PoC 判定这些基础链路仍适用；“不存在其他新增检查”不应超出来源范围下结论 |

**注**：2.29 的 off-by-null 合并检查在本地 CTF Wiki 中定位为 2.29，HackTricks 泛称 2.28；若目标发行版有 backport，以 `strings libc.so.6` 中的 `corrupted size vs. prev_size while consolidating`、`unaligned tcache chunk detected` 等错误串和实际反汇编为准。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **泄漏门槛**：2.32+ 的 tcache/fastbin 单链表指针必须带精确 `pos`（存放 `next`/`fd` 字段的地址）编码；仅有 `heap_base` 不足以跨页伪造时，必须先得到页号或目标字段地址。
- **重分配门槛**：2.29+ 的 tcache 双重释放会查 `e->key`；纯 double-free 需要清掉/覆盖 key，或先用 Botcake/合并让 key 被 bin 元数据覆盖。
- **分流门槛**：tcache 未满时 free 先进 tcache；绕到 fastbin/unsorted 前必须让对应 tcache bin 满（默认 7）或使用大于 0x410 的 chunk。
- **检查门槛**：2.29+ 对 unsorted 的 size/next size/prev_size/prev_inuse 有显式检查；2.30+ 对 largebin 插入有链表一致性检查，不能只按 2.27 的“随便改 size”写。
- **终点门槛**：2.34+ 默认不再有 malloc hook；需要从 `_IO_FILE_plus`/vtable、exit funcs/TLS、栈上可执行控制流或程序对象函数指针找落点。
- **偏移门槛**：`main_arena` 的 libc 内偏移不是跨版本常量；必须用与远程一致的 `libc.so.6` 和符号/调试信息提取，再以 unsorted 泄漏验证。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
# 1) 固定目标 libc（不要用宿主机版本代替题目 libc）
LIBC=./libc.so.6
strings -a "$LIBC" | grep -m1 'GNU C Library'
readelf -n "$LIBC" | grep -A1 'Build ID'
readelf -Ws "$LIBC" | grep -E '__malloc_hook|__free_hook' || echo 'hooks not exported'

# 2) 有本地符号时提取 main_arena
nm -an "$LIBC" | awk '$3=="main_arena"{print "main_arena=0x" $1}'

# 3) stripped 但拿到匹配 debuginfo 时
readelf -Ws /usr/lib/debug/.build-id/XX/YYYY.debug | awk '$8=="main_arena"{print "main_arena=0x" $2}'

# 4) 检查 off-by-null/tcache 对齐门槛是否在
strings -a "$LIBC" | grep -E 'corrupted size vs. prev_size while consolidating|unaligned tcache chunk detected'
```

```c
/* glibc_version.c: 先确认题目二进制运行时使用的版本，而不是 shell 默认版本。 */
#include <features.h>
#include <gnu/libc-version.h>
#include <stdio.h>
int main(void) {
    printf("headers=%d.%d runtime=%s\n", __GLIBC__, __GLIBC_MINOR__, gnu_get_libc_version());
    return 0;
}
```

```python
# leak 到 unsorted bin 头后反推 libc base；main_arena_off 必须来自同一个 libc。
main_arena_off = 0x21ac80          # 示例占位，替换为 nm/readelf 的真实值
unsorted_head_off = 0x58           # x86_64 默认 NFASTBINS=10 时 main_arena+0x58
libc_base = leak - main_arena_off - unsorted_head_off
print(hex(libc_base))

# 2.32+ tcache/fastbin 编码：pos 必须是存放 next/fd 的字段地址
def protect(pos, ptr):
    return ptr ^ (pos >> 12)
def reveal(pos, enc):
    return enc ^ (pos >> 12)
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

1. **版本猜错**：`ldd --version` 是宿主机版本，不是题目运行版本。用 `ldd ./vuln`、`vmmap`、`/proc/<pid>/maps` 和匹配 libc 的 Build ID 固定环境。
2. **2.32+ 忘编码**：写入裸 `target` 后在下一次 malloc 崩在 `unaligned tcache chunk detected` 或未知地址。用 `target ^ (pos>>12)`，并用同一 libc 下 GDB 检查 `pos` 是 `&entry->next` 而非 chunk 头。
3. **2.29+ 直接 double free**：出现 `free(): double free detected in tcache 2`。改为 Botcake 合并覆盖 key，或在有 UAF 写时把 key qword 清零；清 key 只绕过“key 相等”分支，仍需满足后续 tcache 检查。
4. **2.34+ 仍打 hook**：符号缺失或调用路径不再经过。先用 `readelf -Ws` 确认 hook 是否存在，再改用 FSOP/exit/TLS 或程序可控函数指针。
5. **偏移套用错误**：用别的 libc 的 `main_arena` 偏移导致 base 算错。用目标 libc 的 `nm`/`readelf` 或匹配 debuginfo 提取，并用 freed unsorted chunk 的 fd 实测校验。
