---
name: pwn-env-triage-patch
title: "Pwn 起手环境对齐与保护面体检"
category: binary-pwn
stages: [recon, verification]
triggers: [checksec, patchelf, pwninit, libc, ld, interp, relro, seccomp, handoff]
summary: "起手三件事一次做完：ELF 结构出保护面（不信 checksec 口述）、patchelf/pwninit 把 libc+ld 换成题目那一份并用 ldd 复核、消费 re-to-pwn-handoff 的 handoff.json 补缺口；seccomp 没 dump 一律记未知。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, readelf, objdump, checksec, patchelf, pwninit, seccomp-tools, ldd, strings]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 G:\\Handler\\temp\\_pwn-spec\\fixtures\\vuln 跑 triage：sha256 87b1171de02d…、EXEC 非 PIE、NX=on、full RELRO（DT_BIND_NOW + FLAGS_1 NOW）、无 canary、interp=/lib64/ld-linux-x86-64.so.2、needed=[libc.so.6]；patch-plan 用夹具 libc.so.6(2.42-13) 配系统 ld(2.43-8) 直接判 FAIL：libc=2.42 ld=2.43，提示 startup 会 undefined symbol __nptl_change_stack_perm。"
  - "vuln_canary 是 ET_DYN+PT_INTERP → PIE=on，PT_GNU_RELRO 在但无 BIND_NOW → RELRO=partial，__stack_chk_fail 在 dynsym → Canary=on，.got 可写 @0x3fc0：路线从改 GOT 转成先泄露 canary。"
  - "把 libc.so.6 的 NEEDED 用 patchelf --replace-needed 指到 /usr/lib32/libc.so.6，运行直接 error while loading shared libraries: /usr/lib32/libc.so.6: wrong ELF class: ELFCLASS32 —— 位数对齐不是可选项。"
---

# Pwn 起手环境对齐与保护面体检 (`pwn-env-triage-patch`)

> 一句话：**在写第一行 exp 之前，把"二进制长什么样"变成可复核的字段：保护面来自 ELF 结构、libc 身份来自 sha256+版本串、跳板来自 ldd 实测的解析结果。**

这份 skill 只做三件在打之前必须钉死的事：

1. **保护面**（NX / PIE / Canary / RELRO / FORTIFY）——从 ELF 头、程序头、动态段、符号表推，不从"我记得"推。
2. **libc 与 ld 的对齐**——题目给的那一份 libc/ld 换成运行时真的加载的那一份，且两者必须同源。
3. **交接包消费**——吃 `re-to-pwn-handoff` 的 `handoff.json`，把缺的那一件补上或退回上游。

## 0. 判据表：现在能不能往下写 exp

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| `checksec` 输出五项都有，但没看过 `readelf -l/-d` | ✗ | 结构证据：`PT_GNU_STACK` 的 flags、`PT_GNU_RELRO` 是否在、`DT_BIND_NOW`/`DF_1_NOW` 是否有 |
| 只有 `libc.so.6` 文件，没算 sha256、没取版本串 | ✗ | `sha256sum` + `strings | grep 'GNU C Library'` 两条 |
| 有 libc 但没 ld | ✗ | `ld-linux-x86-64.so.2`；glibc 的 libc 与 ld 必须同 build |
| 打了 `--set-interpreter` 就以为换好了 | ✗ | `ldd ./bin` 的输出（解析到哪一份 libc 才是事实） |
| `handoff.json` 有 `protections` 但 `seccomp.verdict=absent` 且 `hits=[]` | ✗ | `seccomp-tools dump` 或 gdb `break seccomp_load` 的 BPF |
| 保护面 + libc 身份 + 跳板全齐，`ldd` 指向题目 libc | ✓ | — |
| 有 `handoff.json` 且 `plt_index` 出现 `"?"` | ✓（降级） | 说明该 PLT 项是 IRELATIVE/ifunc，别拿它当 `puts` 用 |

判定口径写死：**保护面来自结构、libc 身份来自哈希与版本串、跳板来自 ldd。任一为"应该是"，就还在 §0 第二行。**

## 1. 起手四条命令（先量化，再开反编译）

```bash
python3 scripts/helper.py triage --elf ./vuln --json > artifacts/triage.json
readelf -W -l -d ./vuln | egrep 'INTERP|GNU_STACK|GNU_RELRO|BIND_NOW|FLAGS|NEEDED'
checksec --file=./vuln
sha256sum ./libc.so.6 && strings -a ./libc.so.6 | grep -m1 'GNU C Library'
```

`triage` 出的是**可复核字段**，不是结论：

- `interp` = `PT_INTERP` 里的字符串（`vaddr_to_off` 后读，缺失即 `None`）
- `needed` = `DT_NEEDED` 逐个查 `DT_STRTAB + DT_STRSZ` 的串表（sstrip 样本也能取；退路是节表 `.dynstr`）
- `protections.evidence` 里逐条写清依据，例如 `NX ← PT_GNU_STACK 存在（PF_X=off）`
- `imports.dangers[*].plt_index` 来自 `.rela.plt`（`DT_JMPREL`+`DT_PLTRELSZ`）的顺序号，`plt` 用 `.plt` 首址 + `stride*(idx+1)` 算

### 1.1 checksec 与 readelf 不一致时的仲裁规则

**永远以 readelf（结构）为准**，checksec 只是解析同一份结构的另一个实现。已知会分歧的三类：

| 分歧形态 | 谁的锅 | 仲裁动作 |
| --- | --- | --- |
| checksec 说 `Full RELRO`，readelf -d 里既无 `BIND_NOW` 也无 `FLAGS_1 NOW` | checksec 把 `PT_GNU_RELRO` 存在当成 full | 记 `partial`；`.got.plt` 仍可写，改 GOT 路线还活着 |
| checksec 说 `No PIE`，可执行文件是 `ET_DYN` 且**没有** `PT_INTERP` | 那是 PIE 关闭的现代布局（`-pie -no-pie` 混合产物/共享对象） | 用 `kind` 字段区分：有 `SONAME` 的是 DSO（`libc.so.6` 自己就带 `PT_INTERP`），不是可执行 |
| checksec 说 `Canary found`，但 dynsym 里没有 `__stack_chk_fail` | 静态链接/自定义 `__stack_chk_guard` | 按符号表记；gdb 里 `p __stack_chk_fail` 复核一次 |

`triage` 输出的 `kind` 就是这个判定的落点：`exec` / `exec-pie` / `dso(shared-library)`。夹具里 `libc.so.6` 有 `PT_INTERP` 也有 `SONAME`，`helper.py` 判成 `dso` 而不是 `exec-pie`——这是对的，别拿 `pie` 字段吓自己。

## 2. libc / ld 版本对齐（这一节决定 exp 里的每个偏移是否有意义）

### 2.1 三条身份命令，缺一条就不算对齐

```bash
ldd --version | head -1                              # 运行时 glibc 版本，例：ldd (Debian GLIBC 2.43-8) 2.43
strings -a ./libc.so.6 | grep -m1 'GNU C Library'     # GNU C Library (Debian GLIBC 2.42-13) stable release version 2.42.
sha256sum ./libc.so.6 /usr/lib/x86_64-linux-gnu/libc.so.6
```

本机实测过的真实事故：夹具里的 `libc.so.6` 是 `60e497cc…f4ec61`（GLIBC **2.42-13**，2014472 字节），而系统在同一天被 apt 升到 `2c8b2f03…f2757d9`（GLIBC **2.43-8**，2014248 字节）。用 2.42 的 `puts=0x82060` 去算 2.43 的运行镜像，`system` 落点整个偏掉——**exp 崩在 `do_system` 里而不是拿到 shell**。`--json` 的 `checks` 第一条就是干这个的：

```json
{"name": "libc↔ld 同源（版本串一致）", "ok": false, "detail": "libc=2.42 ld=2.43"}
```

### 2.2 ld 的版本串前缀不是 `GNU C Library`

`ld-linux-x86-64.so.2` 里那行是 `ld.so (Debian GLIBC 2.43-8) stable release version 2.43.`。只 grep `GNU C Library` 会得到空，然后误判"ld 没有版本"。`helper.py` 的正则是 `(?:GNU C Library|ld\.so) \(…\)\s*stable release version`，两种 banner 都吃。

### 2.3 glibc 与 ld 必须同源

同源 = **同一 build**（版本串一致，理想情况 sha256 分属 libc/ld 两个不同文件但同批产出）。不同源的稳定症状（本机实跑）：

```
/tmp/patA/vuln_mix: symbol lookup error: /tmp/patA/lib239/libc.so.6:
    undefined symbol: __nptl_change_stack_perm, version GLIBC_PRIVATE
```

这是 2.39 的 libc 配 2.42 的 ld 的结果。看到 `GLIBC_PRIVATE` 的 undefined symbol，第一反应就是"libc 与 ld 不是一对"，而不是"我打错了"。

## 3. patchelf 与 pwninit：换 libc 的两种写法

### 3.1 手写 patchelf 三件套

```bash
patchelf --set-interpreter /abs/ld-linux-x86-64.so.2 ./vuln        # 1) 换 loader
patchelf --set-rpath /abs/libdir ./vuln                            # 2) 指 libc 所在目录（默认写 DT_RUNPATH）
patchelf --replace-needed libc.so.6 /abs/libdir/libc.so.6 ./vuln    # 3) 可选：NEEDED 硬指绝对路径
patchelf --print-interpreter ./vuln && patchelf --print-rpath ./vuln
ldd ./vuln                                                         # 4) 唯一有效的验收
```

本机实测（patchelf 0.18.0）的四个必须知道的行为：

| 动作 | 实测结果 | 后果 |
| --- | --- | --- |
| `--set-rpath /tmp/patA/lib` | `readelf -d` 里是 `RUNPATH`（tag `0x1d`） | `LD_LIBRARY_PATH` 优先于它；且不作用于"依赖的依赖" |
| `--force-rpath --set-rpath …` | 变成 `RPATH`（tag `0xf`） | 先于 `LD_LIBRARY_PATH`，对依赖也生效；调试更"硬" |
| rpath 目录里**没有** libc | 程序照常启动，`ldd` 回落到 `/lib/x86_64-linux-gnu/libc.so.6` | RUNPATH 不是"强制"，**不打 ldd 就等于没换** |
| ld 与 libc 放同一个 rpath 目录 | `ldd` 多出一行 `/tmp/patA/lib/ld-linux-x86-64.so.2 => /lib64/ld-linux-x86-64.so.2` | libc 的 `DT_NEEDED` 里有 ld-linux，它被当依赖再解析一遍；ld 单独放目录 |
| `--replace-needed libc.so.6 /usr/lib32/libc.so.6` | `error while loading shared libraries: … wrong ELF class: ELFCLASS32` | 位数对齐 |
| `--replace-needed libc.so.6 libc.so.7` | `error while loading shared libraries: libc.so.7: cannot open shared object file` | 库名对齐 |
| 对 `libc.so.6` 本身 `--set-interpreter` | `readelf -l libc.so.6` 真的多出 `INTERP` 段 | 把 DSO 弄成"可执行"的典型误用，别做 |

`patch-plan` 把这些变成可执行命令组 + 复核清单，并在 `--out` 时落 `patch.sh`：

```bash
python3 scripts/helper.py patch-plan --elf ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2 --out artifacts
```

退出码语义：所有 `checks.ok` 为真 → `0`；有一条不过（典型是 libc↔ld 版本不一致）→ `1`。**rc=1 时不要往下打**，先换文件。

### 3.2 pwninit 路线与差异

```bash
pwninit --bin ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2 --no-template
```

| 维度 | pwninit | 手写 patchelf |
| --- | --- | --- |
| interpreter | 自己设 | 你要显式 `--set-interpreter` |
| rpath | 指向它建的 libc 目录 | 你要显式 `--set-rpath` |
| libc/ld 重命名 | 会把 `libc.so.6`、ld 统一改名到工作目录 | 不改名，`NEEDED` 名对不上就 `--replace-needed` |
| exp 模板 | 默认生成 `solve.py`（`--no-template` 关掉） | 无 |
| 适合 | 快速起手、标准 glibc 题 | 需要精确控制 RUNPATH/RPATH、或样本已被 patch 过 |

两者都不替代 `ldd` 复核。`pwninit` 生成的 `solve.py` 里 `elf.libc = ELF('./libc.so.6')`，**它不会替你核对 sha256**。

## 4. 保护面 → 攻击路线映射（triage 的 next_actions 就是从这张表来的）

| 项 | 结构判据（helper 里怎么判） | 直接后果 |
| --- | --- | --- |
| NX | `PT_GNU_STACK` 存在且 `flags & PF_X == 0` | 栈/堆不放 shellcode；走 ROP/ORW。`PF_X=on` 时可以先把 shellcode 放栈上 |
| PIE | `e_type == ET_DYN` **且** 有 `PT_INTERP` **且** 无 `SONAME` | 地址全随机：先泄露，或部分覆盖低 12 位 |
| Canary | dynsym 里有 `__stack_chk_fail`（UND） | 溢出止于 canary：泄露 / fork 单字节爆破 / 改走堆 |
| RELRO | `PT_GNU_RELRO` 存在 + (`DT_BIND_NOW` 或 `DF_BIND_NOW` 或 `DF_1_NOW`) | full：`.got` 只读（夹具 `.got` @0x403f98 只读）；partial：改 `.got.plt` 拿执行流 |
| FORTIFY | dynsym 里 `__*_chk` 符号（UND） | `read/sprintf` 换成带 size 版本，但 size 参数本身仍可被污染 |

配套必须一次问清（缺一项 ROP 链就是废的）：ASLR（`setarch -R ./bin` 本地关掉复现）、libc 版本（§2）、seccomp（§5）、架构（x86-64 有 `pop rdi; ret`；AArch64 得 `ldp x29,x30`）。

## 5. seccomp：结论只能来自 dump

静态只出"线索"，三态写清楚：

| 静态看到什么 | 记作 | 允许说的一句话 |
| --- | --- | --- |
| dynsym 有 `seccomp_init`/`seccomp_rule_add`/`seccomp_load` | `present` | "有规则痕迹，先 dump" |
| 只有 `prctl` 导入 | `prctl-only` | "可能是 `PR_SET_NO_NEW_PRIVS`，也可能手写 BPF，没 dump 前记未知" |
| 都没有 | `absent` | "静态未见；仍建议 dump（静态链接 libseccomp 会漏）" |

补 dump 的两条路：

```bash
seccomp-tools dump ./vuln                       # 首选：给 BPF 原文与允许的 syscall 列表
gdb -q ./vuln -ex 'b seccomp_load' -ex run -ex 'p (int)prctl(22,2,0,0,0)'  # 或 break prctl 看第二参数
```

**没 dump 就不许写"应该没有 seccomp"。** `helper.py triage --json` 里 `seccomp.source` 固定标注 `static-scan（未经 dump 的一切结论都只是线索）`。

## 6. 上游衔接：消费 `artifacts/handoff.json`

`re-to-pwn-handoff` 的 `handoff-prep` 产出 §5.1 契约。本 skill 的 `consume-handoff` 做三件事：

1. **字段完整性**：`file/size/arch/bits/endian/type/pie/entry/interp/needed/protections/imports/seccomp/next_actions` 缺哪个列哪个；`protections.relro ∈ {none,partial,full}` 之外的写 `wrong_types`。
2. **降级识别**：`imports.dangers[*].plt_index` 可能是字符串 `"?"`（IRELATIVE/ifunc），代码里必须 `isinstance(pi, int)` 守卫；这类项不能当"确知 PLT 号"用。
3. **转派建议**：`pie && 无 dangers` → 回 RE 找回显面；`canary` → 转 `pwn-stack-rop-ret2libc`；`seccomp=present` → 转 `pwn-shellcode-seccomp-orw`；`relro=full` → 关掉"改 GOT"路线。

没有交接包时的自补顺序：`triage` → `cyclic` 定位崩点 → `gdb` 看 `$pc`/`[rsp]` → 有了偏移和保护面再回填自己的 `handoff.json`。

## 画布记录：利用链落点

节点类型 `evidence / capability / action`，边标签 `leaks / escalates / pivots / verifies / refutes`。`canvas_meta` 三样必写：偏移公式、gdb/vmmap 快照、当前卡点。

```python
canvas_upsert_node(node_id="ev_prot_vuln_elf", title="证据：vuln 保护面（ELF 结构）",
    kind="evidence",
    summary="EXEC 非 PIE；PT_GNU_STACK RW → NX=on；PT_GNU_RELRO + DT_BIND_NOW + FLAGS_1 NOW → full RELRO；dynsym 无 __stack_chk_fail → 无 canary。",
    parent_ids=["bin_vuln_401000"], edge_label="verifies",
    address="0x403f98",
    extracted_data=[{"label": "nx", "value": "on", "note": "PT_GNU_STACK flags=0x6"},
                    {"label": "relro", "value": "full", "note": "DT_BIND_NOW + DF_1_NOW"},
                    {"label": "canary", "value": "off", "note": "dynsym 无 __stack_chk_fail"},
                    {"label": "got", "value": "0x403f98", "note": "RELRO 后只读"}],
    evidence_path="artifacts/triage.json")

canvas_upsert_node(node_id="ev_libc_id_243", title="证据：运行时 libc 身份（2.43-8）",
    kind="evidence",
    summary="sha256 2c8b2f03…f2757d9 / GLIBC 2.43-8 / puts@0x81d60 / system@0x541b0；夹具里的 2.42-13 不是运行时那一份。",
    parent_ids=["ev_prot_vuln_elf"], edge_label="verifies",
    extracted_data=[{"label": "sha256", "value": "2c8b2f031b1fc37d…", "note": "运行时"},
                    {"label": "fixture_sha256", "value": "60e497ccae98697a…", "note": "2.42-13，不同源"}],
    evidence_path="artifacts/patch_plan.json")

canvas_upsert_node(node_id="act_patch_libc_ld", title="动作：patchelf 换 libc+ld 并 ldd 复核",
    kind="action",
    summary="--set-interpreter ld + --set-rpath libdir + --replace-needed；验收只看 ldd 是否解析到 /abs/libdir/libc.so.6。",
    parent_ids=["ev_libc_id_243"], edge_label="pivots",
    extracted_data=[{"label": "cmd", "value": "patchelf --set-interpreter /abs/ld --set-rpath /abs/lib ./vuln"},
                    {"label": "verify", "value": "ldd ./vuln | grep libc.so.6"},
                    {"label": "pitfall", "value": "rpath 目录缺库会静默回落系统 libc"}])

canvas_group_nodes(group_id="grp_env_vuln", title="环境面：vuln（换 libc 前）",
    summary="结构保护面 + libc 身份 + 跳板验收三件；卡点：夹具 libc 与运行时不同源。",
    member_ids=["ev_prot_vuln_elf", "ev_libc_id_243", "act_patch_libc_ld"],
    parent_ids=["bin_vuln_401000"], collapsed_default=True)
```

主链只留 `entity →(verifies) evidence →(pivots) action` 一条；`group` 折叠进程细节。节点 id 与 §1/§2 里出现过的地址、哈希一致。

## 7. 坑点自查（现象 → 根因 → 处置）

| 现象 | 根因 | 处置 |
| --- | --- | --- |
| `patchelf --set-interpreter` 后 `./bin` 照跑，但偏移全错 | 只换了 ld，rpath 没换 → 回落到系统 libc | `ldd ./bin` 看实际解析路径；补 `--set-rpath` |
| `error while loading shared libraries: libc.so.6: cannot open shared object file` | rpath 目录里确实没有该库，或 `--force-rpath` 后依赖搜索顺序变了 | `patchelf --print-rpath` + `ls` 目录，确认文件名与 `DT_NEEDED` 完全一致 |
| 启动即 `symbol lookup error: … undefined symbol: __nptl_change_stack_perm, version GLIBC_PRIVATE` | libc 与 ld 不同源（2.39 libc + 2.42 ld 实测） | 换成一配对；`patch-plan` 的 checks 第一条会直接 FAIL |
| `wrong ELF class: ELFCLASS32` | `--replace-needed` 指到了 i386 libc（`/usr/lib32/libc.so.6`） | 位数对齐：`readelf -h` 看 `Class` |
| `checksec` 说 Full RELRO，改 GOT 却没反应 | 实际是 partial（`PT_GNU_RELRO` 在、`BIND_NOW` 不在），或者打的是 `.got` 不是 `.got.plt` | `readelf -d | egrep 'BIND_NOW\\|FLAGS'` |
| `strings libc.so.6 | grep 'GNU C Library'` 空 | 你看的是 ld 或者被 strip 的发行包 | 换 `strings -a`；ld 的前缀是 `ld.so (` |
| `handoff.json` 里 `plt_index` 是 `"?"`，脚本 `int()` 崩 | IRELATIVE/ifunc 项没有静态 PLT 号 | `isinstance(pi, int)` 守卫，或直接用 `plt` 地址 |
| `seccomp.verdict=absent` 但题跑起来 `execve` 被杀 | 静态扫描漏了静态链接 libseccomp | 必须 `seccomp-tools dump`；结论以 dump 为准 |
| 样本被 patchelf 改过，`readelf -l` 多了 `LOAD` | patchelf 会新增段重排布局 | 打补丁后**重新 triage 一次**，别拿旧偏移 |

## 8. 验收清单

- [ ] `triage` 的 `protections.evidence` 至少五种保护面每条都有结构依据（`PT_GNU_STACK`/`PT_GNU_RELRO`/`DT_BIND_NOW`/`__stack_chk_fail`/`ET_DYN+PT_INTERP`）
- [ ] `checksec` 与 `readelf` 不一致处，写明以哪个为准、为什么（§1.1 三条）
- [ ] libc 身份三件套齐：`sha256sum`、`strings | grep 'GNU C Library'`、`ldd --version`
- [ ] libc 与 ld 版本串一致（`checks` 第一条 `ok=true`），或写明为何用不同源文件
- [ ] `patch-plan` 生成的每条命令都在干净副本上跑过，且 `ldd` 输出解析到目标 libc 的绝对路径
- [ ] 打完补丁的二进制重新 `triage` 一次，`phdrs` 变化有记录
- [ ] `seccomp` 结论有 dump 原文（BPF/规则），否则明确写"未 dump，未知"
- [ ] `handoff.json` 的 `missing` / `wrong_types` 为空，或已回退上游补齐
- [ ] `imports.dangers[*].plt_index` 有 `isinstance(int)` 守卫，`"?"` 项不当 PLT 号用
- [ ] 画布 `evidence` 用 `verifies`、`action` 用 `pivots`，`member_ids` 全部真实存在

## 9. 与相邻 skill 的边界（不归本 skill 管的，别在这里耗）

- 伪代码还原、脱壳、反调试、字符串解密 → `re-*` 系列（本 skill 只读结构，不读逻辑）。
- 偏移实测与 ROP 链 → `pwn-stack-rop-ret2libc`（本 skill 只给"有没有 canary/RELRO"这种前置条件）。
- `%n` 写入规划 → `pwn-fmtstr-exploitation`。
- seccomp dump 之后的 ORW 构造 → `pwn-shellcode-seccomp-orw`。
- 堆原语与 glibc 版本专项 → `pwn-heap-*`。
- 远程稳定性、libc 指纹漂移比对 → `pwn-exploit-stabilize-debug`。
- 跳板、隧道、横向 → `kali-mcp` 侧 skill。

转派判据一句话：**本 skill 的产物是"参数表"，不是"攻击代码"。** 谁要写代码，谁接走。

## 10. `helper.py` 子命令速查（含退出码语义）

| 子命令 | 作用 | 关键参数 | 退出码 |
| --- | --- | --- | --- |
| `triage` | 保护面 + interp/needed/rpath/runpath + seccomp 线索 + 危险导入 PLT 号 | `--elf`、`--json` | 0 成功；2 文件/魔数错 |
| `patch-plan` | patchelf 命令组 + libc↔ld 同源检查 + pwninit 等价命令 | `--elf`、`--libc`、`--ld`、`--out`（落 `patch.sh`）、`--force-rpath` | 0 全 ok；1 有 check 不过；2 文件错 |
| `gen-skeleton` | pwntools 联调骨架（LOCAL/REMOTE/GDB 三态） | `--bin`、`--libc`、`--brk`、`--out` | 0；2 文件错 |
| `consume-handoff` | 校验 `handoff.json` 字段/类型/relro 取值，给转派建议 | `--handoff`、`--json` | 0 齐全；1 有缺失/类型错；2 JSON 不合法 |
| `selftest` | 纯内存断言（合成 ELF + 版本串 + handoff 校验） | `--json` | 0 `failed=0`；1 有断言失败 |

三条使用纪律：

1. **`--json` 一律给下游程序吃**，人类输出只用于当场判断；两套渲染走同一份数据。
2. **地址/偏移字段都带 `source`**（`elf.rela.plt` / `elf.dynsym` / `user`），交接时能追溯。
3. **输出可 diff**：不写时间戳、不写随机值；同一样本两次运行必须字节一致（本 skill 的自测就是在守这条）。

## 11. 架构差异（只列与环境面相关的部分）

| 架构 | `PT_INTERP` 形态 | 判 NX 的坑 | 备注 |
| --- | --- | --- | --- |
| x86-64 | `/lib64/ld-linux-x86-64.so.2` | 无 | 本 skill 的主场 |
| i386 | `/lib/ld-linux.so.2` | 老样本可能**没有** `PT_GNU_STACK` → 内核默认**可执行栈** | 别把"段缺失"当 NX=on |
| AArch64 | `/lib/ld-linux-aarch64.so.1` | 同 x86-64 | gadget 稀缺，保护面判完优先想 `system` 直跳 |
| ARM32 / MIPS | `/lib/ld-linux-armhf.so.3` / `/lib/ld.so.1` | 大端 MIPS 要按 `endian` 解析动态段 | `helper.py` 用 `e_ident[5]` 选端序 |
| RISC-V | `/lib/ld-linux-riscv64-lp64d.so.1` | 无 | `PT_GNU_STACK` 语义一致 |
