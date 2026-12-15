# pwn-heap-fsop-iofile · 检查表

## 1. 触发判据

### 1.1 落到本 skill 的样本

| 现象 | 判据 | 第一步 |
| --- | --- | --- |
| `checksec`/`readelf` 显示目标 glibc ≥ 2.34（或远端 libc 里 `__free_hook` 无调用点） | hook 路线已断 | 走 FSOP / setcontext |
| 有 "写 8 字节到 libc 地址" 的原语（tcache poison、overlap、任意写） | 能改 `_IO_list_all` / `_exit_funcs` | `offsets --libc` 取符号偏移 |
| 能控制一段连续 ≥ 0x1c8 字节的堆内容且知道其地址 | Apple 2 载体够 | `apple2` 生成布局 |
| 第五个菜单项是 `exit`/`quit`，或 main 正常 `return` | flush 触发点存在 | `b _IO_flush_all_lockp` |
| 程序里有 `siglongjmp`/`setjmp`/协程 | `setcontext` 可能直接可达 | 转 3.1 的 pivot 实测 |
| 泄露到 libc 但只能写 0x10 字节 | 打 `_exit_funcs`/`_IO_str_jumps` 比 Apple 2 省空间 | 见 §2.3 |

### 1.2 反向判据（不归本 skill）

| 情况 | 该去哪 |
| --- | --- |
| glibc < 2.34 且 `__free_hook` 可写 | `pwn-heap-unsorted-largebin`（hook 更短） |
| 只有栈溢出，没有堆写 | `pwn-stack-rop-ret2libc` / `pwn-srop-dlresolve-advanced` |
| 有 seccomp 只放行 `open/read/write` | 本 skill 只给执行流，ORW 内容交 `pwn-shellcode-seccomp-orw` |
| 目标是 musl / 静态链接 | 不适用（`_IO_FILE` 布局完全不同） |
| 需要稳定重放与远程对齐 | `pwn-exploit-stabilize-debug` |

### 1.3 转派要带的三样

1. 目标 libc 的 `_IO_list_all` / `_IO_wfile_jumps` / `setcontext` 三个真实偏移（附 `readelf` 行）；
2. 伪造结构的三层地址（file / wide / vtable）与 `[vtable+0x68]` 的值；
3. 一次 `b _IO_wfile_overflow` 的命中证据（`$rdi == fake_file`）。

## 2. 关键结构体偏移 / 版本差异矩阵

### 2.1 `_IO_FILE`（x86-64）

| 字段 | 偏移 | 来源 |
| --- | --- | --- |
| `_flags` | 0x00 | 2.31/2.35/2.42 一致（`ptype /o struct _IO_FILE` 复核） |
| `_IO_read_ptr/_read_end/_read_base` | 0x08 / 0x10 / 0x18 | 同上 |
| `_IO_write_base/_write_ptr/_write_end` | 0x20 / 0x28 / 0x30 | 同上 |
| `_IO_buf_base/_buf_end` | 0x38 / 0x40 | 同上 |
| `_chain` | 0x68 | 同上；2.35+ 遍历时必须是合法 FILE 或 0 |
| `_fileno` / `_flags2` | 0x70 / 0x74 | 同上 |
| `_lock` | 0x88 | 同上；`_IO_flush_all`（do_lock=1）才会读 |
| `_offset` / `_codecvt` | 0x90 / 0x98 | 同上 |
| `_wide_data` | 0xa0 | 同上；**与 ucontext 的 rsp 槽同偏移** |
| `_freeres_list` | 0xa8 | 同上；与 ucontext 的 rip 槽同偏移 |
| `_mode` | 0xc0 | 同上；>0 走 wide 判据 |
| `vtable` | 0xd8 | 同上 |
| `sizeof(_IO_FILE_plus)` | 0xe0 | 0xd8 + 8 |

### 2.2 `_IO_wide_data` / `_IO_jump_t`（2.42 实测）

| 字段 | 偏移 | 来源 |
| --- | --- | --- |
| `_IO_write_base` | 0x18 | 2.42 实测：`_IO_wfile_overflow` 读 `[rdi+0xa0]` 再读 `[rcx+0x18]` |
| `_IO_write_ptr` | 0x20 | 同上 |
| `_IO_write_end` | 0x28 | 同上 |
| `_IO_buf_base` | 0x30 | 2.42 实测：`_IO_wdoallocbuf` 首判 `cmp qword [rax+0x30],0` |
| `_IO_buf_end` | 0x38 | 同上 |
| `_wide_vtable` | 0xe0 | 2.42 实测：`mov rax,[rax+0xe0]` |
| `_IO_jump_t.__finish` | 0x10 | 2.42 实测 = `_IO_file_finish` |
| `_IO_jump_t.__overflow` | 0x18 | 2.42 实测 = `_IO_file_overflow` / `_IO_wfile_overflow` |
| `_IO_jump_t.__uflow` | 0x20 | 2.42 实测 = `_IO_file_underflow` / `_IO_wfile_underflow` |
| `_IO_jump_t.__xsputn` | 0x38 | 2.42 实测 = `_IO_file_xsputn`（`-0x20` 变体打这一格） |
| `_IO_jump_t.__sync` | 0x60 | 2.42 实测 = `_IO_file_sync` |
| `_IO_jump_t.__doallocate` | **0x68** | 2.42 实测 = `_IO_file_doallocate`；`_IO_wdoallocbuf` 里 `ff 50 68` = `call [rax+0x68]` |
| `_IO_strfile._s._allocate_buffer` | 0xe0 | `ptype /o struct _IO_strfile` 复核 |
| `_IO_strfile._s._free_buffer` | 0xe8 | 同上 |

**常被写错的格子**：`__doallocate` 是 0x68 不是 0x60（0x60 是 `__sync`）。用 `helper.py offsets` 的 `jump_fields` 对照。

### 2.3 ucontext 槽位（2.42 实测，`setcontext + 0x35` 起加载）

| 槽 | 偏移 | 槽 | 偏移 |
| --- | --- | --- | --- |
| r8 | 0x28 | rdi | 0x68 |
| r9 | 0x30 | rsi | 0x70 |
| r12 | 0x48 | rbp | 0x78 |
| r13 | 0x50 | rbx | 0x80 |
| r14 | 0x58 | rdx | 0x88 |
| r15 | 0x60 | rax | 0x90（**2.42 被 `xor eax,eax` 清零**） |
| rcx | 0x98 | rsp | 0xa0 |
| rip | 0xa8 | | |

`setcontext` 入口路径的两个硬前置（2.42 实测字节）：`fnstcw [base+0xe0]`（写 2 字节，`[base+0xe0]` 必须是可写指针）、
`ldmxcsr [base+0x1c0]`（读 4 字节）→ 伪造块 ≥ 0x1c8。

### 2.4 版本差异矩阵

| 版本 | `_IO_list_all` | `_IO_str_overflow` | `setcontext` pivot | 备注 |
| --- | --- | --- | --- | --- |
| 2.31 | `_IO_FILE_plus *` | 无 vtable 距离校验 | 常用 `+0x3d`（rdi 基址，需实测） | hook 仍在，FSOP 作备份 |
| 2.35 | `_IO_FILE_plus *`，`_chain` 必须可解引用 | 加距离校验 | 常引 `+0x3d`，基址 rdi（实测确认） | Apple 2 主力 |
| 2.39 | 同上 | 同上 | 实测确认 | 内部步进有改动 |
| 2.42 | 同上 | 同上 | **实测 +0x35，基址 rdx**，`xor eax,eax` 清 rax | 本文档实施例 |

`__free_hook` 在 2.42 实测仍是导出符号（`0x1ee1c8`），但 `_int_free` 不读它 —— **符号在 ≠ 有效**。

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `_IO_wfile_overflow` 断点不中 | vtable shift 与触发的槽不匹配 | `x/8gx (vtable+0x10)` | `apple2 --vtable-slot` 重算：0x18→0、0x38→-0x20 |
| 断点中了但 `$rdi` 是别的地址 | `_IO_list_all` 写成了 `fake+8` | `x/gx &_IO_list_all` | 写 fake 的基址（`_IO_FILE_plus` 起点） |
| 进了函数立刻返回 | `_flags & 0x8` 置了（_IO_NO_WRITES） | `p/x *(int*)$rdi` | `_flags` 用 `"  sh;"` 或显式给值 |
| 崩在 `_IO_wdoallocbuf` 的 `cmp [rax+0x30],0` 之后 | `_IO_buf_base` 非 0 → 函数直接 ret | `x/6gx $wide` | wide 0x30 清 0 |
| 崩在 `call [rax+0x68]` 之前 | `_wide_vtable` 指向不可读 | `x/gx $wide+0xe0` | 指到你自己的堆表 |
| `_IO_flockfile` 里崩 | 走了 `_IO_flush_all()`，`_lock`=0 | `bt` 看栈顶 | `_lock` 给可写地址或置 `_flags & 0x8000` |
| 2.42 上按 `+0x61` 跳崩在 `mov rsp,[rdi+0xa0]` | 该版本基址是 rdx | `setcontext-scan --libc libc.so.6` | 用实测 `+0x35`，或跳 `setcontext` 入口 |
| 设了 rax 无效 | 2.42 结尾 `xor eax,eax` | `x/6i setcontext+0x70` | 用 rdi/rsi/rdx/rcx 槽 |
| stdout 泄露输出为空 | 没 flush，或 `write_end < write_ptr` | `p/x *(FILE*)$stdout` | `fflush(stdout)`；`write_end = write_ptr` |
| 泄露后程序输出全乱 | `_flags` 没还原 | — | 写回 `0xfbad2887` 并复位 `write_base/ptr` |
| `__exit_funcs` 写进去不跳 | 值没 `PTR_MANGLE` | `p/x *(unsigned long*)($fs_base+0x30)` | `ptr-mangle --value p --guard g` |
| `exit()` 后什么都没发生 | 写 `_IO_list_all` 的时候 `exit` 已经走过 | `b exit` 看顺序 | 触发点放到 `exit` 之前（菜单选择阶段） |

## 4. 触发点一览（选错等于白做）

| 触发方式 | 走到哪 | 前提 | 判据 |
| --- | --- | --- | --- |
| `exit()` / `main` 返回 | `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp(0)` | `_IO_list_all` 已被改 | `b _IO_flush_all_lockp` 命中 |
| `_IO_flush_all()`（部分程序主动调用） | `_IO_flush_all_lockp(1)`，会 `_IO_flockfile` | `_lock`(0x88) 可写或 `_flags & 0x8000` | `bt` 第一帧是 `_IO_flockfile` 就说明走了这条 |
| `__malloc_assert`（House of Kiwi） | `fflush(stderr)` → `_IO_file_jumps` | `_IO_2_1_stderr_` 已改、`_IO_file_jumps` 有效 | `b __malloc_assert` 命中 |
| `abort()` | `_IO_flush_all_lockp` 之后 `_exit` | 同上，但 `abort` 里 SIGABRT 可能先杀 | 不如 `exit` 稳 |
| `fclose`/`fwrite` 到被改的 FILE | `_IO_file_xsputn` → `__xsputn` 槽 | vtable shift 要按 0x38 算（-0x20） | `x/gx vtable+0x38` == `_IO_wfile_overflow` |

`_exit()` / `_Exit()` **不跑 flush** —— 见到 `_exit@plt` 就说明这个触发点选不了。

## 5. `_IO_strfile` / `_exit_funcs` 结构（两条备用门）

| 结构 | 字段 | 偏移 | 来源 |
| --- | --- | --- | --- |
| `_IO_strfile` | `_f`（内嵌 `_IO_FILE_plus`） | 0x00 | `ptype /o struct _IO_strfile` |
| `_IO_strfile` | `_s._allocate_buffer` | 0xe0 | 同上；`_IO_str_overflow` 里被当作函数指针调用 |
| `_IO_strfile` | `_s._free_buffer` | 0xe8 | 同上 |
| `exit_function` | `flavor` | 0x00（每条 0x18 字节） | `ptype /o struct exit_function` |
| `exit_function` | `func` / `arg` | 0x08 / 0x10 | 同上 |
| `exit_function_list` | `next` / `idx` / `fns[]` | 0x00 / 0x08 / 0x10 | 同上 |
| TLS | `__pointer_chk_guard` | `fs:0x30` | `p/x *(unsigned long*)($fs_base+0x30)` |

2.34+ 的 `_exit_funcs` 链上 `flavor` 存的是 **mangled 函数指针**（`rol(p ^ guard, 17)`），
所以写入前必须用 `ptr-mangle --guard <实测值> --mode mangle` 算一遍；guard 每进程随机，不能写死。
`_IO_str_overflow` 在 2.34+ 会校验 vtable 与 `_IO_str_jumps` 的距离 → 伪造 vtable 指堆会被拒，
只能"用真实 `_IO_str_jumps` 家族地址 + 改 `_allocate_buffer` 字段"。

## 6. 证据清单（缺一条就不要往画布上写结论）

| 证据 | 文件 | 必须含 |
| --- | --- | --- |
| 偏移 | `artifacts/offsets.json` | `--libc` 解析出的符号偏移 + 版本串 |
| 落点 | `artifacts/setcontext_scan.txt` | pivot 偏移、基址寄存器、rax 是否被清 |
| 布局 | `artifacts/apple2_layout.txt` | 三层地址 + `[vtable+0x68]` 的值 |
| 命中 | gdb 会话记录 | `b _IO_wfile_overflow` 的 `$rdi == fake_file` |
| 结果 | `artifacts/exp.log` | ORW 打出的 flag 或 shell 回显 |
