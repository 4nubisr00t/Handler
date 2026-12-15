---
name: re-to-pwn-handoff
title: "逆向转 Pwn：原语定位与能力交接"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [pwn, exploit, overflow, uaf, seccomp, rop, handoff, 原语, 交接]
summary: "逆向的终点不是看懂，是交出 pwn 能直接消费的四件凭据：原语地址、cyclic 实测偏移、PT_GNU 头判出的保护面、可复现的最小输入；四件不齐就等于没交。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, checksec, readelf, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, x64dbg-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 ./notes 跑 helper.py handoff-prep --json：NX=on PIE=off Canary=off RELRO=partial、read@plt=0x401030；反编译定位 read(0,&buf,0x200)、buf 在 rbp-0x50，cyclic 实测偏移 88（不是估算的 72），PoC 三次崩在 pc=0xdeadbeef，落 capability(unlocks) 交接"
  - "UAF 样本：free 后未置空 + realloc 后旧指针仍在用，可控字段落在 tcache safe_link 前 8 字节，capability 直接建议 double-free → tcache poisoning，而不是回头再逆一遍"
---

# 逆向转 Pwn：原语定位与能力交接 (`re-to-pwn-handoff`)

> 一句话：**RE 的交付物不是"我看懂了"，是"别人照着能打通"。** 原语地址、实测偏移、保护面、最小复现输入，四件齐了才叫交接。

## 0. 交接判据：现在能不能交给 pwn
| 手上的状态 | 能否交接 | 缺的那一件 |
| --- | --- | --- |
| 只看到 `gets`/`read` 存在，长度没追来源 | ✗ | 长度表达式（常量?变量?谁写它） |
| 追到 `read(0,&buf,0x200)`，`buf` 是 `char[64]` | ✗ | saved rbp 到 buf 的真实距离 |
| 距离靠"64+8"算出来 | ✗ | `cyclic -l` 实测（编译器会多给 16 字节对齐，见 §4） |
| 实测偏移 + 保护面 + 输入格式 + 崩点地址 | ✓ | — |
| 有原语但 seccomp 没 dump | ✗ | `seccomp-tools dump` 或 `break seccomp_load` 的 BPF |
| 堆题只有"free 后没置空"的观察 | ✗ | chunk 大小、可控字段偏移、tcache 链是否可写 |

判定口径写死：**偏移必须来自工具实测，保护面必须来自 ELF 结构，seccomp 必须来自 dump。** 三者任一为"猜"，交接退回 RE。

## 1. 起手三条命令（先量化，再开反编译）
```bash
python3 scripts/helper.py handoff-prep ./notes --json > artifacts/handoff.json
readelf -W -l -S -d ./notes | head -60          # PT_GNU_STACK / GNU_RELRO / BIND_NOW 复核
checksec --file=./notes                        # 与 handoff.json 交叉验证；不一致以 readelf 为准
```
`handoff-prep` 给的是**可复核的结构事实**：`arch/bits/endian/type(PIE?)/entry`、NX（`PT_GNU_STACK` 无 `PF_X`）、RELRO（`PT_GNU_RELRO` + `DT_BIND_NOW`/`DF_1_NOW`）、Canary（`__stack_chk_fail` 符号）、PIE（`ET_DYN` + `PT_INTERP`）、危险导入的 `plt_index`/`plt`/`got`、seccomp 线索、`next_actions`。它不做判断，只出证据。

## 2. 原语识别清单（每条：反编译里怎么认 + 用哪个 MCP 调用钉死）

### 2.1 栈溢出：先问长度从哪来，再问离返回地址多远
反编译里认三样：`read(0, &v4, 0x200)` 这种**长度与缓冲区尺寸不匹配**；栈帧视图里 `char v4[64]` 与 `sub rsp, 0x50` 并列；`gets/strcpy/fgets/strcat/sprintf/memcpy` 家族里长度参数的来源。

| 家族 | 危险点 | 反编译里长什么样 |
| --- | --- | --- |
| `gets` | 无界，不回写长度 | `gets(v4)`，v4 是 `char[64]` |
| `strcpy/strcat/sprintf` | 长度 = 源内容，补 NUL | `strcpy(v4, v5)`，v5 来自 `recv`/`fgets` |
| `fgets/recv/read` | 有长度但可大于栈缓冲 | `read(0, v4, 0x200)`，v4 是 `char[64]` |
| `scanf/sscanf` | `%s` 无宽度 | `__isoc99_scanf("%s", v4)` |
| `memcpy/memmove` | dst/size/src 三段皆变量 | `memcpy(v4, v5, v6)`，v6 参与过算术 |
| `alloca` | 帧深度可控，可跳过 canary | `alloca(v5)`，v5 来自输入 |

确认链（IDA 9.3 / re-mcp）：
```python
get_xrefs_to(read_ea)                 # 谁在调 read；返回调用点列表
decompile_function(caller_ea)         # 看第三个参数是常量还是变量
disassemble_function(caller_ea)       # 定格：mov edx,0x200 / mov rsi,rax / call read
get_xrefs_to(buf_stackvar_ea)         # 有没有第二处写入（先写 canary 再溢出？）
```
偏移的真值不在这里算：`sub rsp,0xNN` 只是帧大小，**buf 起点由变量布局决定**。IDA 栈帧窗口给 `v4` 相对 rbp 的偏移（`rbp-0x50`），gdb 里 `p/x &v4` 复核，最终以 §4 的 `cyclic` 实测为准。

### 2.2 堆：结构体布局、UAF、Double Free、realloc 旧指针
反编译里认四样：`malloc(0x20)` 后紧跟 `*(_QWORD*)p = ...` 的**字段写入**（这是结构体布局）；`free(p)` 之后仍有 `p->field`（UAF）；同一变量出现两次 `free`（Double Free）；`p = realloc(p, n)` 之后旧指针仍被别的路径引用（stale pointer）。

| 现象 | 反编译特征 | 交接时要写 |
| --- | --- | --- |
| 结构体布局 | `*(p+0x10)`/`*((_DWORD*)p+3)` 连续偏移写入 | 字段大小+对齐、哪个字段来自输入 |
| UAF | `free(v3)` 之后 `v3[1]` 仍被读/写 | 释放后第几条语句复用、复用时偏移 |
| Double Free | 两条 `free(v3)` 无中间赋值 | 两次 free 的地址、`tcache` key 是否被清 |
| realloc 旧指针 | `v3 = realloc(v3, n)` 与另一分支的 `v3` 共用 | 旧 chunk 是否被回收、是否落回 tcache |
| 越界写进堆 | `memcpy(chunk, src, n)`，n 大于 chunk | 相邻 chunk 的 `size`/`fd` 能否被写 |

```python
get_callers(malloc_ea); get_xrefs_to(free_ea)     # 分配/释放点全图
decompile_function(alloc_wrapper_ea)             # 包一层的样本要看 wrapper
get_xrefs_to(chunk_global_ea)                    # 全局指针：UAF 的常见载体
set_function_prototype(...) + 建结构体            # 把 +0x10 变成字段名，布局才读得出来
```
判据：**能写出「第 N 字节起是可控字段」才算拿到堆原语**，只写"free 后没置空"不算。

### 2.3 格式化字符串：先确认 buf 可控，再数第几个 `%n` 落在哪
反编译里认 `printf(v4)` / `fprintf(fp, v4)` / `syslog(3, v4)` —— **格式串是变量，不是字面量**。再确认 v4 的写入源（`read`/`recv`/`fgets` 直接落地）。

确认参数位置（不要背公式，实测）：
```python
decompile_function(fmt_caller_ea)     # 拿 call 前的寄存器/栈参数与偏移
disassemble_function(fmt_caller_ea)   # 看 rdi 指向的是栈上 buf 还是堆
```
gdb 侧一次到位：在 `printf@plt` 下断，`x/20gx $rsp` 数出 `buf` 落在第几个 8 字节槽 → `%<n>$p` 验证，`%<n>$n` 才能写。**槽位号必须实测**：同一函数换个编译参数就漂 1~2 格。

### 2.4 整数问题：符号扩展与负数长度
反编译里认三样：`int` 变量直接进 `malloc/read`；`size_t` 与 `int` 混用时的隐式转换；`if (len > 0x100) return;` 之后才 `read(0, buf, len)`（`len` 是 `int` → 负数通过检查，转 `size_t` 后变巨值）。

| 形态 | 伪代码 | 判据 |
| --- | --- | --- |
| 负数长度绕过 | `if ( n > 0x100 ) return -1; read(0, buf, n);` | n 是 `int`：传 `-1` 通过检查，`read` 收 `0xffffffff...` |
| 符号扩展 | `malloc(4 * v5)`，v5 是 `int` | v5 为负 → 乘积为负 → 转 size_t 巨大，分配失败或溢出 |
| 截断 | `size_t n = atoi(argv[1]); char *p = malloc((unsigned int)n);` | 高位被截，后续按原 n 拷贝 → 堆溢出 |
| 乘法溢出 | `malloc(a * b)` 无上限检查 | `a*b` 回绕成小值 → 后面按大尺寸写 |

```python
decompile_function(site_ea)           # 看变量声明类型（int vs size_t vs unsigned）
disassemble_function(site_ea)         # 定格 movsxd（符号扩展）/ movzx（零扩展）区分写法
get_xrefs_to(len_var_ea)              # 长度变量的每一次赋值，找哪次能被输入影响
```

### 2.5 数组越界：索引来自输入且无上界
反编译里认 `v4[idx]` 且 `idx` 溯源到 `atoi/scanf/recv`；再确认读写宽度（1/4/8 字节）与元素数组的边界（`.bss` 全局表 / 栈上数组 / 函数指针表）。

```python
decompile_function(site_ea)           # 索引表达式是否被 and/mask 或 cmp 约束
disassemble_function(site_ea)         # imul rax,rax,0x8 → 8 字节步长；movzx → 1 字节
get_xrefs_to(table_ea)                # 表被谁引用，越界能踩到什么（GOT/函数指针/返回地址）
```
交接必须写：**索引上限（有/无）、步长、越界第一个能踩到的敏感对象**。踩到函数指针表 = 直接拿执行流；踩到 `.bss` 标志位 = 逻辑绕过。

### 2.6 seccomp：判定 ORW 还是能直接 shell
反编译里认三条线索：`prctl(38, 1, ...)`（`PR_SET_NO_NEW_PRIVS`）紧跟 `prctl(22, 2, &prog)`（`PR_SET_SECCOMP`）；`seccomp_init(SCMP_ACT_KILL)` 一族（libseccomp）；`.rodata` 里的 `SECCOMP_RET_*`/`SCMP_ACT_*` 字符串与 `libseccomp.so` 依赖。

```python
get_xrefs_to(seccomp_init_ea)         # libseccomp 路线：规则在哪几条 seccomp_rule_add
decompile_function(filter_builder_ea) # 读规则里的 syscall 常量：open/read/write？execve？
get_xrefs_to(prctl_ea)                # 手写 BPF 路线：看 prog 数组内容
```
结论只有三种，写清楚：`无 seccomp → 直接 system('/bin/sh')`；`只放行 open/read/write → ORW 链`；`放行 execve → 仍可直接 shell`。**没 dump 过就写"未知"，不许写"应该没有"。** 补 dump：`seccomp-tools dump ./bin`，或 gdb `break seccomp_load` 后 dump 已装载的 BPF。

## 3. 精确标注：把「输入源 → 长度计算 → 拷贝点 → 覆盖目标」四段串成一条链
交接文档里每一段都要**地址 + 表达式**，不接受"这里有一点问题"：

| 段 | 要找的东西 | 写法（示例，非 PIE） | 怎么拿 |
| --- | --- | --- | --- |
| ① 输入源 | `read@plt` 的 fd 与调用者；或 `argv[1]` | `read@plt=0x401030`，调用点 `0x40113f` | `get_xrefs_to` |
| ② 长度计算 | 第三参数的来源与写入点 | `mov edx,0x200 @0x401132`，常量 512 | `disassemble_function` |
| ③ 拷贝点 | 落地缓冲区与偏移 | `lea rax,[rbp-0x50] @0x40112e` | `decompile_function` + 栈帧视图 |
| ④ 覆盖目标 | saved rbp / return addr / canary / 函数指针 | `return addr = rbp+0x8`（= buf+0x58） | 栈帧视图 + `p/x &v4` 复核 |

四段齐全后立刻做交叉校验：`ropgadget --binary ./bin | grep 'pop rdi'` 确认拿得到 gadget；`readelf -s ./bin | grep -i ' system\| execve'` 确认导入面。**gadget 缺口同样属于交接内容。**

ReVa v7.3.2 用**短横线**工具名（`get-symbols` 打头，其余以 `tools/list` 为准）；x64dbg-mcp 走 `LoadBinary`/`SetBreakpoint`/`GetAllRegisters`/`ReadMemory`，地址按 PIE 基址 + RVA 记账。

## 4. 最小 Crash 验真：偏移只认 `cyclic -l`
WSL/Kali 侧走 kali-mcp 执行（`gdb -q -batch` 即为 kali-mcp 的落点），本机 Windows 样本走 x64dbg-mcp。

```bash
python3 scripts/helper.py gen-crash --arch x86_64 --offset 200 --raw --out pattern.bin   # 纯 pattern 喂入
gdb -q -nx -batch -ex 'run < pattern.bin' -ex 'x/8gx $rsp' -ex 'info registers rip rbp' ./notes
python3 scripts/helper.py gen-gdb --bin ./notes --offset OFFSET --out t.gdb              # 脚本化复现
```
判读分三种，别混：

| 现场 | 含义 | 下一步 |
| --- | --- | --- |
| `$pc` 是 pattern 字节（如 `0x6161616a…`） | 返回地址被整段覆盖，崩在 `ret` 之后 | `cyclic -l $pc` 直出偏移 |
| `$pc` 停在 `ret` 指令上，`[rsp]` 是 pattern | 覆盖的是**保存的 rbp**：`leave` 把 rbp 灌进 rsp，`ret` 取到非规范地址触发 #GP | `p/x *(unsigned long*)$rsp` 再 `cyclic -l 0x…`（实测本例即 88） |
| `SIGSEGV` 发生在 libc/`strlen` 内部 | 越界读而非写，或 heap 结构被踩 | 先确认是不是 UAF/越界读，别记成栈溢出 |

实测纪律：`cyclic 200` 长度必须大于偏移 + 16；**偏移三次运行一致**才落盘；`gen-crash` 生成的 PoC 崩点写死 `0xdeadbeef`（零扩展成规范地址 → `$pc` 恰为 `0xdeadbeef`，可 grep）。源码 `char buf[64]` 常常实测 88 而不是 72 —— 编译器在 `-O0` 下给 `sub rsp,0x50`，多出来的 16 字节就是"估算必错"的来源。

## 5. 保护面矩阵：把 checksec 五项翻译成攻击路径
| 项 | 取值判据 | 对 pwn 的直接后果 |
| --- | --- | --- |
| NX | `PT_GNU_STACK` 无 `PF_X` → 开 | 栈/堆不放 shellcode，只能 ROP/ORW |
| PIE | `ET_DYN` + `PT_INTERP` | 所有地址随机：先要泄露，或部分覆盖低 12 位 |
| Canary | 符号 `__stack_chk_fail`/`__stack_chk_guard` | 溢出止于 canary：泄露、单字节爆破（fork 服务）、或改走堆 |
| RELRO | `PT_GNU_RELRO`；`+DT_BIND_NOW/DF_1_NOW` → full | partial：`.got.plt` 可写（改 GOT 拿执行流）；full：只能打 `__free_hook`/`__malloc_hook`/FSOP |
| FORTIFY | `__*_chk` 符号 | `read`/`sprintf` 被换带 size 版本，但 size 参数本身仍可被污染 |

配套变量一次问清，缺一项 ROP 链就是废的：ASLR（`setarch -R ./bin` 关掉复现；线上概率靠爆破/泄露）、libc 版本（`ldd ./bin` + `strings libc.so.6 | grep 'GNU C Library'`；本地 libc ≠ 远端时 `one_gadget` 全废）、seccomp（§2.6）、架构（x86-64 有 `pop rdi; ret`；AArch64 用 `ldp x29,x30`+`br x?`，gadget 稀缺 → 优先 `system` 直跳）。

## 6. 交接产物：`capability` 落画布，`finding` 记崩点
```python
canvas_upsert_node(node_id="cap_stack_ovf_88", title="能力：栈溢出 → 可控 RIP @offset 88", kind="capability",
    summary="read(0,&buf,0x200) 写 512 字节进 80 字节栈帧；buf=rbp-0x50，return addr=offset 88。cyclic 实测 88，三次一致；崩点 pc=0xdeadbeef。",
    parent_ids=["sink_read_40113f"], edge_label="unlocks",
    original_name="sub_401126", semantic_name="main_stack_overflow", address="0x40113f",
    extracted_data=[{"label": "offset_ret", "value": "88", "note": "cyclic -l 0x6161617861616177"},
                    {"label": "offset_rbp", "value": "80"}, {"label": "buf", "value": "rbp-0x50"},
                    {"label": "len_src", "value": "0x200 常量 @0x401132"},
                    {"label": "prot", "value": "NX=on PIE=off Canary=off RELRO=partial"},
                    {"label": "libc", "value": "GLIBC_2.39（本地）", "note": "远端待取"},
                    {"label": "next", "value": "ret2plt: read@plt=0x401030 → 泄露后 ret2libc"}],
    evidence_path="artifacts/handoff.json")
```
`edge_label="unlocks"` 是本 Skill 专用的交接边（漏洞点 → 能力）；其余仍只用 `calls/extracts/decrypts/leads_to/verifies/refutes`。最小 Crash 用 `kind="finding"` + `verifies` 指回同一 capability：崩点是能力的**证据**，不是能力本身。

## 7. 画布收敛
```python
canvas_group_nodes(group_id="grp_handoff_notes", title="交接包：notes（栈溢出）",
    summary="输入源→长度→拷贝点→覆盖目标四段 + 保护面 + 最小 PoC + 偏移实测。",
    member_ids=["fn_main_401126", "sink_read_40113f", "cap_stack_ovf_88", "find_sigsegv_deadbeef"],
    parent_ids=["bin_notes_401000"], collapsed_default=True)
```
主链只留 `entity →(calls) analysis →(unlocks) capability →(verifies) finding` 一条，其余进程/断点类节点折叠进 group。

## 8. 验收清单（硬指标，逐条打勾才能交接）
- [ ] 偏移由 `cyclic -l`（或 `cyclic -l *(unsigned long*)$rsp`）实测得出，**不是 `帧大小+8`**，且附原始 gdb 输出
- [ ] 最小 PoC 连续三次运行崩溃点一致（`pc`/`[rsp]` 同一值），三次输出都进 `artifacts/`
- [ ] 保护面五项来自 ELF 结构（`PT_GNU_STACK`/`PT_GNU_RELRO`/`DT_BIND_NOW`/符号表/`ET_DYN`），与 `checksec` 不一致时写明差异原因
- [ ] seccomp 结论来自 dump（BPF/规则），或明确写"未 dump，未知"
- [ ] 四段链每段都有地址 + 表达式（输入源/长度/拷贝点/覆盖目标），没有"大概在栈上"
- [ ] `capability` 含六要素：漏洞点地址、可控偏移、保护面、最小复现输入、libc 版本、下一步建议
- [ ] 堆题另含：chunk 尺寸、可控字段偏移、tcache/unsorted 链是否可写
- [ ] gadget 供求写清（`pop rdi`/`syscall`/`leave` 有没有，缺哪条）
- [ ] 画布 `capability` 用 `unlocks`、`finding` 用 `verifies`，`member_ids` 全部真实存在
- [ ] 复现命令能被他人在干净机器上原样跑通（路径用相对路径，libc 附 sha256）

## 9. 坑（每条都踩过）
- **帧大小 ≠ 偏移**：`sub rsp,0x50` 而源码 `char[64]`，偏移 88 不是 72。永远实测。
- **崩在 `ret` 上**：保存的 rbp 被覆盖时 `$pc` 不变，只看 `$pc` 会误判成"没覆盖到返回地址"。
- **非规范标记**：`0xdeadbeefdeadbeef` 触发 #GP 且 `$pc` 不动；用零扩展的 `0xdeadbeef` 才能 `pc` 直达。
- **`cyclic` 太短**：pattern 短于偏移就落回 26^4 重复区，`cyclic -l` 给出的是第一次出现位置（偏小）。
- **本地 libc 冒充远端**：`__free_hook` 偏移差一版就全崩；接管前先比 `GLIBC` 版本串与 sha256。
- **`-z now` + ifunc**：`.rela.plt` 里混 IRELATIVE，`helper.py` 的 `plt_index` 会记 `?`，那是正确降级，不是 bug。
- **PIE 下写死地址**：`handoff.json` 的 `entry`/`plt` 都是 RVA，交接文档要写明基址约定。
- **堆题只写"UAF"**：不给 chunk 尺寸与可控字段偏移，等于把活推回给下一个人。
