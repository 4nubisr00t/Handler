---
id: glibc-io-file-struct-offsets
title: "glibc FILE 结构偏移查表：_IO_FILE_plus、_IO_wide_data 与 wide_vtable"
category: 02-Pwn
subcategory: fsop
summary: "给出 x86_64 下 FILE/宽流结构的相对字段偏移，并说明从精确 libc 提取符号偏移的方法。"
glibc_versions: [">=2.35", "<=2.39"]
arch: [amd64]
platform: [linux]
primitives: [libc-leak, arbitrary-write]
provides: [fsop, structure-layout-reference]
mitigations_bypass: [full-relro]
reliability: medium
verified_on: []
tags: [glibc-2.35, glibc-2.38, _IO_FILE_plus, _IO_wide_data, _wide_vtable, _IO_wfile_jumps, _IO_file_jumps, _IO_list_all, vtable, offset-table]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/io-file/introduction.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/io-file/fsop.md"
  - "D:/MyMarkdown/CTF-Resources/modern-pwn-docs/code.execution.on.last.libc/libc.so.6"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/user-mode/io-file/exploit-in-libc2.24.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

**先区分两种“偏移”**

- **结构体内部偏移**（本页表一/表二/表三）：字段相对于 `FILE*`、`_IO_wide_data*` 或 vtable 基址，属于 glibc 公开头文件布局；表中数值按 x86_64 64 位 ABI 给出。
- **libc 符号偏移**（表四示例）：`symbol` 相对于 libc 映射基址，随编译选项、发行版补丁和版本变化。必须从题目实际使用的 libc 提取，不能拿本页或宿主机的数值当通用常量。

**表一：`_IO_FILE_plus` 字段（x86_64，2.35–2.39 的稳定布局）**

| 偏移 | 类型 | 字段 |
|---:|---|---|
| 0x00 | `int` | `_flags`（高 16 位魔数 `0xfbad`，低 16 位状态位） |
| 0x04 | — | 4 字节对齐填充 |
| 0x08 | `char*` | `_IO_read_ptr` |
| 0x10 | `char*` | `_IO_read_end` |
| 0x18 | `char*` | `_IO_read_base` |
| 0x20 | `char*` | `_IO_write_base` |
| 0x28 | `char*` | `_IO_write_ptr` |
| 0x30 | `char*` | `_IO_write_end` |
| 0x38 | `char*` | `_IO_buf_base` |
| 0x40 | `char*` | `_IO_buf_end` |
| 0x48 | `char*` | `_IO_save_base` |
| 0x50 | `char*` | `_IO_backup_base` |
| 0x58 | `char*` | `_IO_save_end` |
| 0x60 | `void*` | `_markers` |
| 0x68 | `FILE*` | `_chain`（FSOP 文件流链表） |
| 0x70 | `int` | `_fileno` |
| 0x74 | `int` | `_flags2` |
| 0x78 | `off_t` | `_old_offset` |
| 0x80 | `unsigned short` | `_cur_column` |
| 0x82 | `signed char` | `_vtable_offset`（现代构建通常为 0） |
| 0x83 | `char[1]` | `_shortbuf` |
| 0x88 | `_IO_lock_t*` | `_lock` |
| 0x90 | `off64_t` | `_offset` |
| 0x98 | `_IO_codecvt*` | `_codecvt` |
| 0xa0 | `_IO_wide_data*` | `_wide_data` |
| 0xa8 | `FILE*` | `_freeres_list` |
| 0xb0 | `void*` | `_freeres_buf` |
| 0xb8 | `size_t` | `__pad5` |
| 0xc0 | `int` | `_mode` |
| 0xc4 | `char[20]` | `_unused2` |
| 0xd8 | `_IO_jump_t*` | `vtable`（属于 `_IO_FILE_plus`，不是 `_IO_FILE`） |

**表二：`_IO_wide_data` 的常用字段（x86_64）**

| 偏移 | 字段 | 作用 |
|---:|---|---|
| 0x00/0x08/0x10 | `_IO_read_ptr/end/base` | 宽流读指针 |
| 0x18/0x20/0x28 | `_IO_write_base/ptr/end` | 宽流写指针；`write_ptr > write_base` 触发输出 |
| 0x30/0x38 | `_IO_buf_base/buf_end` | 宽流缓冲区；为 NULL 时走 `_IO_wdoallocbuf` |
| 0x40/0x48/0x50 | `_IO_save_base/backup_base/save_end` | 备份区 |
| 0x58/0x60 | `_IO_state`、`_IO_last_state` | `mbstate_t` |
| 0x68 | `_codecvt` | 宽/窄转换状态（大小 0x70） |
| 0xd8 | `_shortbuf` | 短缓冲 |
| 0xe0 | `_wide_vtable` | **宽流函数表指针**，不是 `FILE+0xd8` 的普通 vtable |

**表三：`_IO_jump_t` 槽位（x86_64 普通/宽 vtable 通用槽布局）**

| 槽偏移 | 名称 | 槽偏移 | 名称 |
|---:|---|---:|---|
| 0x00 | dummy | 0x08 | dummy2 |
| 0x10 | `__finish` | 0x18 | `__overflow` |
| 0x20 | `__underflow` | 0x28 | `__uflow` |
| 0x30 | `__pbackfail` | 0x38 | `__xsputn` |
| 0x40 | `__xsgetn` | 0x48 | `__seekoff` |
| 0x50 | `__seekpos` | 0x58 | `__setbuf` |
| 0x60 | `__sync` | 0x68 | `__doallocate` |
| 0x70 | `__read` | 0x78 | `__write` |
| 0x80 | `__seek` | 0x88 | `__close` |
| 0x90 | `__stat` | 0x98 | `__showmanyc` |
| 0xa0 | `__imbue` | — | — |

**表四：一个具体 libc 的符号偏移示例（仅对下列文件有效）**

文件：`D:/MyMarkdown/CTF-Resources/modern-pwn-docs/code.execution.on.last.libc/libc.so.6`  
版本字符串：`GNU C Library (Ubuntu GLIBC 2.38-1ubuntu5) stable release version 2.38.`  
SHA256：`3A8BD290CC145BA20744000DDA62F85CA72192ED6E2A768898A01E332A91B40E`

| 符号 | `st_value` / 说明 |
|---|---:|
| `_IO_file_jumps` | 0x1fd270 |
| `_IO_wfile_jumps` | 0x1fd468 |
| `_IO_2_1_stderr_` | 0x1ff6c0 |
| `_IO_2_1_stdout_` | 0x1ff7a0 |
| `_IO_list_all` | 0x1ff6a0 |
| `_IO_wfile_overflow` | 0x88690 |
| `_IO_wdoallocbuf` | 0x867a0 |
| `system` | 0x55230 |
| `setcontext` | 0x487e0（`+0x3d=0x4881d`） |
| `initial` | 0x2001a0（局部符号，非动态导出） |
| `__exit_funcs` | 0x1fe860（局部符号，非动态导出） |

- 表四数值与字段偏移不能混用：运行时字段地址是 `libc_base + st_value(_IO_2_1_stdout_) + 0x20`，不是 `libc_base + 0x20`。
- 普通 vtable 需通过 `IO_validate_vtable`：必须落在 `__libc_IO_vtables` 段范围内。`_IO_wfile_jumps+0x30` 仍在该段内，所以能通过检查并让 `__overflow` 槽指向 `_IO_wfile_seekoff`；本机 2.38 的 `.data.rel.ro` 覆盖该段，加载后为只读，不能直接改写。
- 宽流回调 `_wide_vtable` 在 2.38 的 `_IO_wdoallocbuf` 反汇编中直接 `mov 0xe0(%rax),%rax; call *0x68(%rax)`，没有调用 `_IO_vtable_check`；这是 Apple2/Cat 能用堆上伪宽表的前提，仍应在目标构建上复核。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **结构基址**：`_IO_2_1_stdin_`、`_IO_2_1_stdout_`、`_IO_2_1_stderr_` 是 `_IO_FILE_plus` 对象；`stdin/stdout/stderr` 是保存其地址的全局指针。要替换流对象本身，写 `_IO_2_1_*`；要让 `fflush(stderr)` 看向伪对象，写 `stderr` 指针或覆盖原对象内容。
- **`FILE*` 和 `_IO_FILE_plus*` 地址相同**，但 vtable 字段在 `+0xd8`；宽流的 `_wide_vtable` 在 `_wide_data+0xe0`，两处不要混。
- **`_mode`** 在 `+0xc0`：`_mode <= 0` 走普通写指针判断；`_mode > 0` 且 `_vtable_offset == 0` 时走 `_wide_data` 的写指针判断。
- **`_vtable_offset`** 在 `+0x82`：现代对象必须为 0；非零会让宏在计算跳转表地址时偏移，导致 vtable 校验/取槽错误。
- **`_lock`** 在 `+0x88`：`fflush`、`printf`、`__fxprintf` 等可能持有/释放该锁；使用伪 FILE 时给它一个可写、对齐的地址。
- **`_IO_write_base`/`_IO_write_ptr`** 的条件必须按无符号指针差判断；伪造时让 `write_base=0`、`write_ptr=1` 或 `write_ptr > write_base` 且两者都可比较。
- 不要按偏移做“跨版本字符串搜索”代替符号解析：结构字段相对偏移稳定，符号基址不稳定；`_IO_wfile_overflow` 等函数的执行路径还受 2.35–2.39 的补丁影响。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
# 1) 绑定精确构建
LIBC=./libc.so.6
readelf -n "$LIBC" | grep -i 'Build ID'
strings -a "$LIBC" | grep -m1 'GNU C Library'
sha256sum "$LIBC"

# 2) 动态导出符号；局部符号（initial/__exit_funcs）需带符号的 libc 或反汇编定位
nm -D --defined-only "$LIBC" | grep -E '_IO_(wfile|file)_jumps|_IO_2_1_(stdout|stderr)_|_IO_list_all|_IO_wfile_overflow|_IO_wdoallocbuf|setcontext|system'
readelf -Ws "$LIBC" | awk '$8 ~ /^(_IO_wfile_jumps|_IO_file_jumps|setcontext|system|initial|__exit_funcs)/ {print $2, $4, $8}'

# 3) radare2 读取宽流函数表/函数头
r2 -q -c 'aa; s sym._IO_wfile_jumps; pxq 0x20; s sym._IO_wdoallocbuf; pd 20' "$LIBC"
```

**GDB：按结构偏移验证目标对象**

```gdb
set $base = (unsigned long)&system - 0x55230   # 仅演示表四构建
set $fp   = (char *)&_IO_2_1_stdout_
printf "flags @%p, wide_data @%p, vtable @%p\n", \
       *(unsigned int*)$fp, *(void**)($fp+0xa0), *(void**)($fp+0xd8)
x/28gx $fp
x/6gx *(void**)($fp+0xa0)
```

**pwntools：始终用符号求基址，用常量求字段**

```python
from pwn import ELF, p64

libc = ELF("./libc.so.6", checksec=False)
stdout_fp = libc.sym["_IO_2_1_stdout_"] + libc.address
wide_ptr  = stdout_fp + 0xa0          # 字段存储位置
vtable_slot = stdout_fp + 0xd8
flags_slot  = stdout_fp + 0x00
# 例：只改 _flags；_IO_NO_WRITES=0x8、_IO_CURRENTLY_PUTTING=0x800、_IO_IS_APPENDING=0x1000
leak_payload = p64(0xfbad1800) + p64(0) * 3 + b"\x00"  # 后接 write_base LSB 清零
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 失败模式 | 症状 | 直接修法 |
|---|---|---|
| 拿了宿主机的 libc 偏移 | 本地能跑，远端/题目地址偏移全错 | 对题目 libc 重新执行 `strings/readelf/nm`，并把 libc base 与字段偏移分开计算 |
| 把 `_IO_wfile_jumps` 当成固定小偏移 | 2.35 与 2.38 的符号地址不一致，取到错位代码 | 始终 `libc_base + libc.sym[...]`；没有符号时用 Build ID/版本对应数据库 |
| 普通 vtable 指到堆上 | `Fatal error: glibc detected an invalid stdio handle` | 普通 vtable 必须位于 `__libc_IO_vtables` 内；用合法表内偏移，或改走 `_wide_vtable` 路径 |
| 把 `_wide_vtable` 放在 `FILE+0xe0` | `_wide_data` 解引用后取到错误地址，或崩溃 | 先读 `fp+0xa0` 得到 wide_data，再在 `wide_data+0xe0` 放 wide_vtable |
| 忘记 `_mode` / `_vtable_offset` | 分支不进，或 vtable 校验在错误位置触发 | 需要宽路径时设 `_mode=1`、`_vtable_offset=0`；窄路径保持 `_mode<=0` 并满足普通写指针条件 |
