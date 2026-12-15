---
id: re-to-pwn-primitive-audit
title: "逆向转 Pwn：栈/堆/整数/格式化字符串原语的精确特征审计"
category: 03-Reverse
subcategory: audit
summary: "用反编译特征、汇编指令与动态实测，把疑似漏洞收敛为可交接的 pwn 原语。"
glibc_versions: [">=2.26"]
arch: [amd64, x86, arm64]
platform: [linux, windows, android]
primitives: [stack-overflow, heap-overflow, uaf, integer-overflow, format-string, oob-read]
provides: [primitive-audit, exploit-handoff, protection-matrix]
mitigations_bypass: [aslr, canary, pie, relro, nx]
reliability: medium
verified_on: []
tags: [pwn, re, stack-overflow, heap, uaf, double-free, integer-overflow, format-string, cyclic, checksec, seccomp]
sources:
  - "F:/aikb/kb/core/pwn/glibc/heap/tcache-poisoning.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-pwn/overflow-basics.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-pwn/format-string.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-pwn/SKILL.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 原语 | 反编译特征（伪代码） | 汇编 / 动态确认 | 交接最低条件 |
| --- | --- | --- | --- |
| 栈溢出 | `gets(v4)`；`strcpy(v4,src)`；`read(0,&v4,0x200)` 而 `v4[64]`；`sprintf(v4,...)`；`scanf("%s",v4)`；`alloca(n)` | `sub rsp,0x50`；`lea rax,[rbp-0x50]`；gdb `p/x &v4`；`cyclic` 实测 | 长度来源（常量/链）+ 实测返回地址偏移 |
| 栈信息泄露/overread | `write(1,buf,len)`、`send(fd,buf,len)` 的 `len` 来自输入且大于缓冲；`printf("%s",nonNUL)` | 读长度与缓冲边界；观察输出是否夹带栈/指针 | 可控起点 + 可读目标（canary/return/libc） |
| 堆溢出 | `malloc(n)` 后 `memcpy(chunk,src,m)` 且 `m>n`；`strcpy(chunk,src)` | chunk size 来自 `malloc` 实参；用户指针=chunk+0x10（x86-64 glibc） | chunk 尺寸 + 溢出长度 + 可覆盖的下一 chunk 字段 |
| UAF | `free(p)` 后仍 `p->field` 读写；`p=realloc(p,n)` 后旧指针在另一分支复用 | `call free` 后的基本块仍使用同一指针；gdb 观察 | 释放/复用点地址 + 可控字段偏移 + chunk 大小 |
| Double Free | 同一路径两条 `free(p)` 中间无赋值；或 free 后未清空指针 | 两次 free 地址一致；查看 tcache key/检查 | 两次 free 地址 + 目标 bin 状态 |
| 整数问题 | `int n; if(n>0x100)return; read(0,buf,n);`；`size_t n=atoi(s)`；`malloc(a*b)` 无上限 | `movsxd`（符号扩展）/`movzx`（零扩展）；`jl/jge`（有符号）vs `jb/jae`（无符号）；`imul` | 哪个值能过检查、转 size_t 后的大小、能拷贝多少 |
| 格式化字符串 | `printf(v4)`、`fprintf(fp,v4)`、`syslog(3,v4)`、`__printf_chk(1,v4)` 且 `v4` 来自 `read/recv/fgets` | 在 printf 入口看 `rdi` 指向栈还是堆；`%N$p` 探针 + gdb 栈/寄存器保存区 | 可控格式串 + 实测 `%N$n` 槽位 + 写目标 |
| 数组越界 | `v4[idx]`，`idx` 溯源到 `atoi/scanf/recv` 且无 `and`/比较；负数索引 | `imul rax,rax,8` 等步长；`movzx` 宽 1 字节；查表基址 | 索引上限/下限 + 步长 + 越界第一个敏感对象 |
| seccomp 线索 | `prctl(38,1,...)` + `prctl(22,2,&prog)`；`seccomp_init/rule_add/load`；`.rodata` 的 `SCMP_ACT_*` | `seccomp-tools dump ./bin` 或断在 `seccomp_load` 取 BPF | 只能写 `无/ORW/允许 execve` 三档；未 dump = 未知 |

**保护面（来自 ELF，不靠猜）**：

| 项 | 判据 | 对利用的后果 |
| --- | --- | --- |
| NX | `PT_GNU_STACK` 无 `PF_X` | 栈/堆不可执行，走 ROP/ORW |
| PIE | `ET_DYN` + `PT_INTERP` | 地址随机，需要泄露或部分覆盖低 12 位 |
| Canary | 符号 `__stack_chk_fail`/`__stack_chk_guard`，或反汇编 `fs:0x28` | 溢出止于 canary：泄露/爆破/改走堆 |
| RELRO | `PT_GNU_RELRO`；`DT_BIND_NOW`/`DF_1_NOW` → full | partial 可写 `.got.plt`；full 改打 libc/其他可写钩子 |
| FORTIFY | `__read_chk`/`__printf_chk` 等 `__*_chk` | 参数仍可被污染；`printf` 变量格式串仍可能有效 |

**glibc 版本分界**：tcache 自 2.26；tcache key 检查自 2.29；safe-linking 自 2.32（链表 next 存 `(slot_addr>>12)^target`，链表位置与目标地址含义别搞反）；`__free_hook`/`__malloc_hook` 在 2.34 之后不再作为常规利用目标（形参/环境相关）。先 `ldd`/libc 版本串确认，再选路线。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 交接标准不是“我看懂了”，而是四件齐备：**原语地址、实测偏移、保护面、可复现最小输入**；saved rbp/return/canary 的位置以实测为准。五段链写作：输入源 → 长度计算 → 拷贝点 → 覆盖目标，每段都要地址 + 表达式。
- 栈帧大小 ≠ 返回地址偏移。`char buf[64]` 在 `-O0` 下可能配合 `sub rsp,0x50`，实际偏移会以 8 对齐/编译器填充而变化；用 `cyclic` 实测，pattern 长度必须 > 偏移 + 16，同一输入三次崩点一致才落盘。
- 覆盖 saved rbp 时，`leave; ret` 可能先把 rbp 灌进 rsp 再炸在 `ret` 指令上；`$pc` 不动不等于“没覆盖到返回地址”，要看 `[rsp]` 或 `$rbp`。写崩点常用 `0xdeadbeef`（零扩展规范地址）便于 grep。
- canary 判定要看运行期栈布局，不只看符号：动态链接的 `__stack_chk_fail` 通常能检出；静态/裁剪/自定义 canary 需要反汇编 `fs:0x28` 校验或动态观察。FORK 服务可逐字节爆破 canary，非 fork 环境通常要泄露。
- 堆：x86-64 glibc 的 chunk 头是 `prev_size@-0x10`、`size@-0x8`，malloc 返回用户指针 = chunk+0x10；tcache entry 的 `next`/`key` 位于用户区开头（+0/+8，2.29+）。UAF 只有“free 后没清空”不够，必须给出 chunk 尺寸、可控字段偏移和可复用性；realloc 旧指针、double free 与 `realloc(p,0)` 也要按版本检查。
- 整数：先确认声明是 `int` 还是 `size_t`/`unsigned`；有符号比较 `jl/jge` 与无符号 `jb/jae` 的差别决定负数能否绕过。`movsxd` 是符号扩展信号；负的 `int` 传给 `read/malloc` 会转成巨大 `size_t`。乘法/加法溢出要检查是否在分配前回绕成小值、之后按大值写。
- 格式化字符串的 `%N$` 是 1 起始；参数位置取决于 ABI、编译器和格式串所在位置。x86-64 前几个变参走寄存器，之后在栈；在 printf 入口用 `x/20gx $rsp` 配合 `%N$p` 逐个验证。格式串在堆/`.bss` 时，仅把地址附在字符串末尾未必是参数槽，可能需要栈/指针链；FORTIFY 的 `__printf_chk` 仍可能在格式串可控时出问题。
- 只要出现 `%n/%hn/%hhn/%lln`，写入宽度分别是 4/2/1/8 字节；x86-64 GOT 是 8 字节，用 4 字节 `%n` 会留下高 32 位旧值。用 `%lln` 清高位或 `%hhn` 分字节写；写目标（GOT/钩子/函数指针）要在当前 glibc/RELRO 下可达。
- seccomp 未 dump 只能写“未知”：`计` 结论三档为无 → 直接 shell、只放行 open/read/write → ORW、放行 execve → 仍可直接 shell。保护面要与 `readelf` 原始结构交叉，`checksec` 不一致时以 readelf 为准。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
checksec --file=./chall                       # 五项保护（交叉验证）
readelf -W -l -S -d ./chall | grep -E 'GNU_STACK|GNU_RELRO|BIND_NOW|NOW|\.got'
readelf -sW ./chall | grep -E 'stack_chk|_chk' # canary/FORTIFY 符号线索
seccomp-tools dump ./chall                    # 有 seccomp 时必须 dump BPF
ldd ./chall; strings ./libc.so.6 | grep 'GNU C Library'   # libc 版本
# cyclic 实测返回地址偏移（用目标进程真实的输入通道替换 stdin）
python3 -c "from pwn import cyclic; open('pattern.bin','wb').write(cyclic(300))"
gdb -q -nx -batch -ex 'run < pattern.bin' -ex 'info registers rip rsp rbp' -ex 'x/8gx $rsp' ./chall
cyclic -l <崩点pc或rsp中的pattern值>
```

```python
# IDAPython：列出危险调用及其 caller，先定位再逐个 decompile
import idautils
DANGER = ("gets", "strcpy", "strcat", "sprintf", "scanf", "read", "recv",
          "memcpy", "memmove", "free", "realloc", "alloca", "printf")
for ea, name in idautils.Names():
    low = name.lower()
    if not any(k in low for k in DANGER):
        continue
    xrefs = [x.frm for x in idautils.XrefsTo(ea)]
    if xrefs:
        print("%-32s %#x <- %s" % (name, ea, ", ".join(hex(x) for x in xrefs[:12])))
```

```gdb
# 格式化字符串现场：先在 printf 入口停，再数寄存器保存区/栈槽
set pagination off
break printf
run < input.txt
info registers rdi rsi rdx rcx r8 r9
x/24gx $rsp
# 用 probe 逐个确认：发送 "%N$p" 看输出是否等于已知标记/缓冲地址
# 确认槽位后再用 %N$n / %N$hn / %N$hhn 写入；x86-64 注意 8 字节 GOT
```

```python
# pwntools：格式化字符串偏移确认 + 生成写入 payload（仅审计时用）
from pwn import *
context.log_level = "error"
# io = process("./chall")
# io.sendline(b"%1$p.%2$p.%3$p.%4$p.%5$p.%6$p.%7$p.%8$p")
# 找到包含你的标记地址/缓冲地址的 N 后：
offset = 8                                  # 实测值，不要照抄
writes = {0x404018: 0x4011f6}               # 示例：printf@GOT -> win
payload = fmtstr_payload(offset, writes, write_size="byte")
print(len(payload), payload[:80])
```

- 交接模板（填地址/实测值后再交 pwn）：`at: call read @0x... ; len: mov edx,0x... @0x... ; dst: rbp-0x... ; target: rbp+0x... / saved_rip`；附 `offset_ret`、canary/PIE/RELRO/NX、libc 版本、seccomp 结论、最小 PoC 三次崩点。
- 堆题另记：`chunk_size`、可控字段偏移、是否可进 tcache/unsorted、safe-linking 是否存在；GOT 是否可写由 RELRO 决定，别默认“覆盖 GOT 就行”。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| 偏移总差 8/16 字节，PoC 不崩/崩错 | 用 `sub rsp` 或源码数组大小估算；编译器填充/对齐；pattern 太短 | 用 `cyclic` 实测；pattern 长度 > 偏移+16；看 `[rsp]`/`$rbp` 而非只看 `$pc` |
| 溢出恰好撞 canary，没意识到 | 只看了 checksec，或 canary 在静态/裁剪下没被检出；以为数组长度就是可写长度 | 反汇编查 `fs:0x28` 校验；先泄露/爆破 canary，或改走堆/部分覆盖；FORK 服务可逐字节试 |
| `printf` 写了但目标没变/崩 | `%N$` 槽位算错；格式串在堆上，地址没进参数；`%n` 写宽不够；FORTIFY 拦截 | 用 `%N$p` 实测槽位；`%hhn` 分字节写；确认目标在当前 libc/RELRO 可写；查 `__printf_chk` |
| UAF 观察到了却写不出指针 | 没给 chunk 尺寸/复用偏移；tcache safe-linking 把 next 编码；`free` 后 key 检查 | 给出 chunk 大小与复用路径；2.29+ 查 key，2.32+ 按 `(slot>>12)^target` 解码/编码再写 |
| 整数绕过失败 | `size_t`/无符号比较使负数不通过；转换点在别处；乘法没有溢出 | 看声明与 `jl/jb`、`movsxd/movzx`；追踪长度变量每次赋值，找能同时“过检查 + 进拷贝”的值 |
| seccomp 解释错/利用链断 | 把“有 prctl”当“没 seccomp”，或只看了 import | `seccomp-tools dump` 或断 `seccomp_load` 取 BPF；只有放行集明确后才决定 shell/ORW |
