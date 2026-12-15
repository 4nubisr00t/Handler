---
id: rust-reverse-panic-and-enums
title: "Rust 符号还原、panic 锚点与 Option/Result/Vec 内存布局"
category: 03-Reverse
subcategory: language
summary: "用 rustfilt 与 panic 串定位业务函数，按当前 rustc 实测布局核对枚举和容器。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux, any]
primitives: [elf, pe, enum-layout]
provides: [symbol-recovery, layout-recovery, panic-xref]
mitigations_bypass: [stripped-binary, monomorphization]
reliability: medium
verified_on: []
tags: [rust, Rust-demangle, rustfilt, panic, panicked-at, option, result, vec, string, niche, symbol-recovery]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/languages-compiled.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/languages-platforms.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 证据 | 形态 / 位置 | 判读 |
| --- | --- | --- |
| `panicked at ` + `.rs:` 路径 | `.rodata` 字符串 | Rust panic location；release 也常保留 |
| `core::panicking::panic` / `panic_bounds_check` / `unwrap_failed` | 符号或字符串 | 所有边界检查、Option/Result 解包的汇聚点 |
| `_ZN...17h<16 hex>E` | 旧版 legacy mangling | `nm ./chall \| rustfilt` 可还原 `mod::fn` |
| `_R...` | v0 mangling（新 rustc） | rustfilt / llvm-nm --demangle 均可尝试 |
| `/rustc/<commit>/library/`、`rustc version` | 源码路径/`.comment` | 确认 Rust 与工具链版本 |
| `.eh_frame`（ELF）/ `.pdata`（PE x64） | 异常处理元数据 | strip 后仍可列函数起止；`readelf --debug-dump=frames` |

**当前 rustc 实测布局**（本机 `rustc 1.100.1 (20ddd0171 2026-11-25)`，x86_64-pc-windows-msvc；只作“如何核对”的参照，不是稳定 ABI）：

| 类型 | sizeof | 实测原始字节 / 字段 |
| --- | --- | --- |
| `Option<u8>` | 2 | `None=[0,0]`；`Some(7)=[1,7]`（tag 在 +0，payload 在 +1） |
| `Option<bool>` | 1 | `None=[2]`；`Some(false)=[0]`；`Some(true)=[1]` |
| `Option<&u8>` | 8 | `None` 原始值 `0x0`（空指针 niche，无独立 tag） |
| `Result<u8,u8>` | 2 | `Ok(1)=[0,1]`；`Err(2)=[1,2]` |
| `Result<u64,u64>` | 16 | tag 占 +0 的 8B，payload 在 +8；`Ok(1)=[00×8, 01 00…]` |
| `Vec<u8>` | 24 | 实测槽位 `[cap, ptr, len]`：+0 cap、+8 ptr、+16 len |
| `String` | 24 | 与 `Vec<u8>` 同布局；`with_capacity(32)` + `"hello"` 得 `[0x20, ptr, 5]` |

- `&str` 是 `(ptr,len)` 16B；`String` 是拥有所有权的 24B 容器；两者都没有 `\0` 终点。`String` 的内容保证 UTF-8，`&[u8]` 不保证。
- **panic 串格式随版本变化**：本机 rustc 1.100.1 输出 `thread 'main' (<tid>) panicked at PATH:line:col:` 后另起一行写 message；旧版常见 `thread 'main' panicked at 'message', FILE:line:col`。匹配用 `panicked at ` + `.rs:`，不要写死整句。
- `panic_bounds_check` 的 “the len is … but the index is …” 是运行时格式化，不是 `.rodata` 中的完整整数常量。定位后应在 `panic_bounds_check` 调用点读 index/len 实参，别在字符串里找数字。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- Rust 没有稳定的 `repr(Rust)` ABI：枚举 tag 大小/位置、字段排序、niche 优化都随 rustc 版本、目标三元组和编译选项变化。**本表只代表上述实测工具链**；分析目标时用相同 rustc/target 重编译探针，或在目标构造点（Vec/String 构造函数、Option/Result 生产者）核对偏移。
- 泛型单态化会为每个类型复制一份代码，函数名相同/相似但语义不同；按 panic 串、调用点和具体类型区分，不能只按名字合并。
- panic 锚点路线：`search_strings("panicked at")` → `get_xrefs_to` → 落在 `core::panicking::panic*` 时再反查 caller；`unwrap_failed` / `panic_bounds_check` 的 caller 列表就是候选业务函数（剔除 `std::`/`core::`/`alloc::`）。源码路径出现在 panic location 串中，常直接指向业务文件。
- `Option<u8>` 有 2 字节（tag+payload）；`Option<bool>` 为 1 字节三态（0/1/2）；`Option<&T>` 利用空指针 niche，根本没有第二个 tag 字节。硬找 “tag==1” 的代码只能说明是前一类；看到 `if (!p)` 先考虑 niche。
- `Result<T,E>` 的 tag 通常 0=Ok、1=Err；负载是否在 +8 取决于 tag 大小和对齐，不能从 `sizeof` 反推字段。用 `match` 生产点或调试器读原字节确认。
- 容器布局不是标准：当前 rustc 的 `Vec/String` 实测是 `(cap, ptr, len)`，与某些文章写的 `(ptr,len,cap)` 不同；这也说明不能跨工具链硬编码 `+8/+16`。先确认 ptr 槽（通常是指向缓冲区的用户态地址）再判 cap/len，len 是当前元素数、cap 是容量。
- ELF 入口链一般为 `_start → __libc_start_main → main(shim) → std::rt::lang_start → 用户 main`；`lang_start` 调用点前 `lea` 的目标就是用户 main 闭包。strip 后结构仍在，但优化/内联会改变具体形态；Windows 入口形态不同，以实际为谁调用 `lang_start` 为准。
- 取函数边界优先 `.eh_frame` FDE 的 `pc=` 范围；对 `-C panic=abort` 或去调试信息的样本仍可用 FDE（若存在）和反汇编调用图互证。
- 反编译器中的 `String`/`Vec` 常量字符串不会自动以 NUL 结尾；验证字符串必须使用 `(ptr,len)`，不要调用 C `strlen`。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
# 判型与字符串锚点
strings -a ./chall | grep -E 'panicked at |core::panicking|/rustc/' | head
strings -a -t x ./chall | grep 'panicked at ' | head       # file offset
# 符号恢复（legacy/v0 都先试 rustfilt；llvm-nm 也可 demangle）
nm ./chall 2>/dev/null | rustfilt | grep -E '::(main|check|verify)' | head
llvm-nm --demangle ./chall 2>/dev/null | grep -E '::(main|check)' | head
# 函数边界：ELF
readelf --debug-dump=frames ./chall 2>/dev/null | grep -oE 'pc=[0-9a-f]+'
```

```python
# IDAPython：列出 panic 相关串及其引用（File -> Script file）
import idautils, idc
KEYS = ("panicked at ", "index out of bounds", "Option::unwrap", "unwrap_failed", "Result::unwrap")
for s in idautils.Strings():
    t = str(s)
    if not any(k in t for k in KEYS):
        continue
    print(hex(s.ea), t[:140])
    for x in idautils.XrefsTo(s.ea):
        print("  xref", hex(x.frm), idc.get_func_name(x.frm))
```

```rust
// layout_probe.rs：用目标同版本 rustc 重编译，核对本文件的布局结论
use std::mem::{size_of, transmute};
fn main() {
    let o: Option<u8> = None;
    let b: [u8; 2] = unsafe { transmute(o) };
    println!("Option<u8> size={} None={:?}", size_of::<Option<u8>>(), b);
    let o: Option<u8> = Some(7);
    let b: [u8; 2] = unsafe { transmute(o) };
    println!("Option<u8> Some(7)={:?}", b);
    let o: Option<bool> = None;
    let b: [u8; 1] = unsafe { transmute(o) };
    println!("Option<bool> None={}", b[0]);
    let o: Option<&u8> = None;
    let p: [usize; 1] = unsafe { transmute(o) };
    println!("Option<&u8> None raw={:#x}", p[0]);
    let r: Result<u64, u64> = Ok(1);
    let b: [u8; 16] = unsafe { transmute(r) };
    println!("Result<u64,u64> Ok(1)={:02x?}", b);
    let mut v: Vec<u8> = Vec::with_capacity(32);
    v.extend_from_slice(b"hello");
    let vp = v.as_ptr();
    let raw: [usize; 3] = unsafe { transmute(v) };
    println!("Vec raw={:#x?} ptr={:p} (看哪个槽等于 vp)", raw, vp);
    let mut s = String::with_capacity(32);
    s.push_str("hello");
    let sp = s.as_ptr();
    let raw: [usize; 3] = unsafe { transmute(s) };
    println!("String raw={:#x?} ptr={:p} len=5 cap=32", raw, sp);
}
```

- 实际逆向：在 `panic_bounds_check` / `unwrap_failed` 调用点设置断点，读调用者传入的 index/len/tag；这比从 panic 全文里猜常量可靠。若 `panicked at` 的 xref 落在通用 panic shim（源码路径由参数传入），沿 caller 再退一层。
- `lang_start` 路线：在 `__libc_start_main` 拿到的 shim `main` 上下断，单步第一条 `call`，看 `$rdi`（ELF x86-64）即用户 main 闭包；优化后改在 `lang_start_internal` 的第一个参数处取。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| 找 `Option<u8>` 的 tag==1 没问题，但按 1 字节读 payload 错位 | 实际是 2 字节（tag+payload）；别的类型可能是 niche | 用探针确认 `sizeof`；`Option<u8>` 看 +1，`Option<&T>` 只看空指针 |
| `Option<bool>` 判 `tag > 1` 却分支反了 | 当前布局是 0=Some(false), 1=Some(true), 2=None；不同 rustc 顺序可能变 | 在构造/匹配点读原始字节；不要跨版本背三态顺序 |
| Vec/String 字段偏移对不上 | 当前是 `(cap,ptr,len)`，其他资料写 `(ptr,len,cap)`；版本/目标不同 | 用同版本首选探针；看构造函数的写入顺序和指针是否落在堆区 |
| 找不到 `panicked at` 整句 | 新版 panic 格式拆成两行/含线程 id，或已 `panic=abort`/被裁剪 | 搜 `panicked at ` 与 `.rs:` 两段；看 `panic_bounds_check`/`unwrap_failed` 的 caller |
| 反编译器把所有类型混在一起 | 单态化生成大量同名函数 | 按 panic 串、调用者和具体类型分组；用 FDE/调用图划边界 |
| `nm` 全是 `_ZN` / `_R` 看不懂 | 未 demangle，或符号被剥掉 | `rustfilt`/`llvm-nm --demangle`；全剥时走 panic 串、`.eh_frame` 与构造点 |
