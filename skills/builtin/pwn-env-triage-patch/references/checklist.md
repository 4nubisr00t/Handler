# pwn-env-triage-patch · 验收清单与排错表

## 1. 触发判据（什么时候落到本 skill）

### 1.1 正向：出现下面任一条就进来

| 现象 | 为什么归这里 |
| --- | --- |
| 拿到样本，还不知道能不能打 / 打哪条链 | 保护面五项没量化，任何路线都是猜 |
| 题目给了 `libc.so.6`（常常还给 `ld-linux-*.so.2`） | 需要把 libc/ld 换成题目那份，并核对同源 |
| 远程 `system` 偏移对不上、`one_gadget` 全废 | libc 身份没对齐（sha256/版本串/位数） |
| `checksec` 与 `readelf` 结论互相矛盾 | 仲裁口径在 SKILL §1.1 |
| 程序跑起来 `execve` 被杀 / 只有 `open/read/write` | seccomp 结论没 dump |
| 上游给了 `artifacts/handoff.json` | 需要字段校验与转派建议 |

### 1.2 反向：这些**不是**本 skill，该转出去

| 现象 | 该去的 skill |
| --- | --- |
| 保护面已知，要的是偏移与 ROP 链 | `pwn-stack-rop-ret2libc` |
| 要 `%n` 写、泄露规划、64 位地址里的 `\x0a` 冲突 | `pwn-fmtstr-exploitation` |
| 已经 dump 出 seccomp 规则，要 ORW 链 | `pwn-shellcode-seccomp-orw` |
| 堆原语（tcache/fastbin/unsorted）已定位，要打 | `pwn-heap-tcache-fastbin` / `pwn-heap-unsorted-largebin` |
| glibc ≥ 2.34 且只能走 FSOP | `pwn-heap-fsop-iofile` |
| 样本要脱壳/反调试/伪代码还原 | `re-*` 系列（本 skill 不做逆向还原） |
| 要跨架构（MIPS/ARM/AArch64）跑 qemu | `pwn-cross-arch-mips-arm` |
| 要远程稳定化、重试、指纹漂移 | `pwn-exploit-stabilize-debug` |

判定分水岭：**"我知道它长什么样"= 本 skill；"我知道怎么打"= 别的 skill。** 两者都不确定时先做本 skill，因为它的产物（保护面 + libc 身份 + 跳板）是其它 11 个 skill 的输入。

## 2. 关键结构偏移与版本差异矩阵

### 2.1 ELF 结构字段（来源：本 skill `helper.py` 解析口径 + 夹具实测）

| 项 | 结构位置 | 夹具 `vuln` 实测 | 备注 |
| --- | --- | --- | --- |
| `e_type` | ELF header `+0x10` | `2 (EXEC)` | `3 (DYN)` + `PT_INTERP` + 无 `SONAME` 才是 PIE |
| `PT_INTERP` 字符串 | `p_offset..p_offset+p_filesz` | `/lib64/ld-linux-x86-64.so.2` | `vaddr_to_off` 后读，末尾 `\x00` |
| `PT_GNU_STACK.flags` | phdr `+0x4`（ELF64） | `0x6`（R+W） | `PF_X=0x1` 置位 = 可执行栈 |
| `PT_GNU_RELRO` | phdr type `0x6474e552` | 在，`vaddr 0x403d98 filesz 0x268` | 单有它只到 partial |
| `DT_BIND_NOW` | `.dynamic` tag `24` | 在 | 与 `DF_1_NOW` 两者其一即可 |
| `DT_FLAGS_1` | tag `0x6ffffffb` | `0x1 (NOW)` | 与 `DF_BIND_NOW` 等价 |
| `DT_STRTAB`/`DT_STRSZ` | tag `5`/`10` | `0x4004d8` / `145` | sstrip 样本唯一可行取法 |
| `.plt` 首址 | 节表 | `0x401020` | 第 i 项 = `plt0 + 0x10*(i+1)` |
| `.got`/`.got.plt` | 节表 | `0x403f98`（RELRO 内只读） | full RELRO 下改 GOT 不了 |

### 2.2 保护面 → 符号载荷（本机实测）

| 保护 | 判据符号/字段 | `vuln` | `vuln_canary` | `libc.so.6`（夹具） |
| --- | --- | --- | --- | --- |
| NX | `PT_GNU_STACK & PF_X` | on（flags 0x6） | on | on |
| PIE | `ET_DYN` + `PT_INTERP` + 无 `SONAME` | off（EXEC） | on（DYN+interp） | 判为 `dso`（有 SONAME） |
| Canary | `__stack_chk_fail` in dynsym | off | on | on（libc 自带） |
| RELRO | `PT_GNU_RELRO` + BIND_NOW | full | partial | full |
| FORTIFY | `__*_chk` UND | 0 个 | 0 个 | 多个（libc 内部） |
| sha256（实测） | — | `87b1171de02d8211…` | `27f0b1271e83cffe…` | `60e497ccae98697a…` |

### 2.3 glibc 版本差异（与 patch/偏移相关的格子）

| 版本 | 对"换 libc"的实际影响 | 数据来源 |
| --- | --- | --- |
| 2.23 | `__malloc_hook`/`__free_hook` 在，可直接当落点 | 实测确认（本机未装该版本，按 hook 存在性判） |
| 2.31 | 仍无 safe-linking，hooks 仍在；`__free_hook` 是主力 | 实测确认 |
| 2.32 | safe-linking 上线；`fd` 需 `(pos>>12)^ptr` | 实测确认 |
| 2.34 | 移除两个 hook；`__free_hook` 不存在 | 实测确认 |
| 2.42-13（夹具 `60e497cc…`） | `puts@0x82060`、`system@` 与 2.43 不同 | `readelf -sW --dyn-syms` 实测 |
| 2.43-8（本机运行时 `2c8b2f03…`） | `puts@0x81d60`、`system@0x541b0`、`/bin/sh@0x1ab1b2`、`pop rdi;ret@0x2aaf7`、`ret@0x28676` | `ROPgadget` + `pwntools ELF` 实测 |

> 不同构建的同一版本号也可能有微差（发行版补丁级别不同）。**偏移一律从自己手上那份 libc 读**，上表只用于识别"是不是同一份"。

### 2.4 ld.so 侧的判据

| 项 | 取法 | 实测值（本机） |
| --- | --- | --- |
| 版本 banner | `strings -a ld-linux-x86-64.so.2` | `ld.so (Debian GLIBC 2.43-8) stable release version 2.43.` |
| 前缀陷阱 | 只有 `GNU C Library (` 的正则会漏 | `helper.py` 用 `(?:GNU C Library\|ld\.so)` |
| 位数/机器 | `readelf -h` | `ELF64 / x86-64` |
| 是否被当依赖 | `ldd ./bin` 里出现 `libdir/ld-linux… => /lib64/ld-linux…` | 说明 ld 被放进 rpath 目录了 |

## 3. 排错表（现象 → 最可能原因 → 一条定位命令 → 处置）

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| `./bin` 起来后所有偏移都差一截 | libc 与运行时不是同一份（apt 升级/多版本并存） | `sha256sum ./libc.so.6 /usr/lib/x86_64-linux-gnu/libc.so.6` | 用运行时那份重算；或 `patchelf` 强制指到题目那份 |
| `undefined symbol: __nptl_change_stack_perm, version GLIBC_PRIVATE` | libc 与 ld 不同源 | `python3 helper.py patch-plan --elf ./bin --libc L --ld D --json` | checks 第一条 FAIL 就换配对，别调 exp |
| `wrong ELF class: ELFCLASS32/ELFCLASS64` | `--replace-needed` 指错位数 | `readelf -h <libc> \| grep Class` | 换 64 位那份 |
| `cannot open shared object file: libc.so.6` | rpath 目录缺库 / 文件名与 NEEDED 不符 | `patchelf --print-rpath ./bin && ls <dir>` | 补文件或 `--replace-needed` |
| `ldd` 显示解析到系统 libc，不是我的 | 只设了 interpreter；或 RUNPATH 目录没命中 | `ldd ./bin \| grep libc` | 补 `--set-rpath`；必要时 `--force-rpath` |
| `ldd` 多出一行 `libdir/ld-linux… => /lib64/…` | ld 与 libc 同目录，被当作依赖再解析 | `ls $(patchelf --print-rpath ./bin)` | 把 ld 移出 rpath 目录 |
| `checksec` Full RELRO，改 GOT 无效 | 实际 partial 或改错表（`.got` vs `.got.plt`） | `readelf -d ./bin \| egrep 'BIND_NOW\|FLAGS'` | 按 partial 走；或改用 hook/FSOP |
| 静态扫不到 seccomp，运行 `execve` 却被杀 | 静态链接 libseccomp / 直接内联 `syscall` | `seccomp-tools dump ./bin` | 以 dump 为准，转 ORW skill |
| `handoff.json` 解析 `plt_index` 抛 `ValueError` | 该 PLT 项是 IRELATIVE/ifunc，值为 `"?"` | `python3 helper.py consume-handoff --handoff … --json` | `isinstance(pi,int)` 守卫，跳过该项 |
| `patchelf` 后 `readelf -l` 多了一段 `LOAD` | patchelf 重排布局 | `readelf -W -l ./bin \| grep LOAD` | 重新 triage；静态地址按新布局记 |
| `--set-interpreter` 打到 `libc.so.6` 上后 libc 不能用了 | 把 DSO 变成"可执行" | `readelf -l libc.so.6 \| grep INTERP` | 只对可执行文件设 interpreter |
| `pwninit` 生成的 `solve.py` 里 libc 偏移不对 | 它不改 sha256 核对 | `python3 -c "import sys;print(open('libc.so.6','rb').read()[:4])"` | 自己 `ELF('./libc.so.6')` 后打一条偏移日志 |

## 4. `handoff.json` 字段级验收（`consume-handoff` 的判据）

| 字段 | 期望 | 常见缺法 | 后果 |
| --- | --- | --- | --- |
| `file` / `size` / `sha256` | 与磁盘一致 | 换了样本忘了重跑 | 后面的偏移全是旧样本的 |
| `arch` / `bits` / `endian` / `machine_id` | 四者互相自洽（x86-64 = 62/64/little） | 手工抄错 `bits` | `p64` 宽度错，payload 全废 |
| `type` / `pie` | `EXEC+false` 或 `DYN+true` | 把 `DYN` 的 DSO 记成 PIE | 地址约定写错（加了不该加的基址） |
| `entry` / `imagebase` | RVA 与基址分开记 | 把绝对地址写进 `entry` | 远端一算就错 |
| `interp` | `PT_INTERP` 原文 | 空字符串而不是 `null` | `patch-plan` 判不出是否需要换 ld |
| `needed` | `DT_NEEDED` 全量 | 只写 `libc.so.6`（漏 `ld-linux`） | 看不出"libc 依赖 ld"这条 |
| `protections.relro` | `none/partial/full` | 写 `"Partial RELRO"` 这种人类串 | 下游字符串比较失败 |
| `imports.dangers[*].plt_index` | int 或 `"?"` | 把 `"?"` 当 0 用 | 跳到错误 PLT 项 |
| `seccomp.verdict` | `absent/present/prctl-only` | 写 `"unknown"` | 下游无法判断是否 ORW |
| `next_actions` | 至少一条可执行动作 | 空数组 | 交接等于没给方向 |

## 5. 版本差异补充表（与"换 libc"直接相关）

| 版本 | `__free_hook`/`__malloc_hook` | safe-linking | 对补丁后路线的意义 |
| --- | --- | --- | --- |
| ≤ 2.33 | 在 | ≤2.31 无 | 换完 libc 后可以走 hook；2.32/2.33 需先算 mangled 值 |
| 2.34+ | 移除 | 有 | 只能 `system` 直跳 / FSOP / `setcontext`；换 libc 后先确认 `system` 与 `/bin/sh` 都在 |
| 2.42 / 2.43（本机两代） | 移除 | 有 | `puts` 偏移从 `0x82060` 变 `0x81d60`——**跨 build 必重取** |

## 6. 打完补丁后的复检清单

1. `patchelf --print-interpreter` 与 `--print-rpath` 双查（别只查一个）。
2. `readelf -W -l` 看 `PT_LOAD` 数目是否变化（patchelf 会新增段）。
3. 重新跑一次 `triage`：`phdrs` 变了就更新 `handoff.json`。
4. `ldd` 复核解析路径，**必须**是指定的绝对路径。
5. 用 `--set-interpreter` 换过 ld 的样本，`strings` 再取一次版本串，确认与 libc 一致。
6. 把 `patch.sh`、`triage.json`、`patch_plan.json` 一起归档，远端复现时按同一份走。

## 7. 命令速查（下表全部本机真跑过，退出码照抄）

| 目的 | 命令 | 实测退出码 | 关键回显一行 |
| --- | --- | --- | --- |
| 保护面 | `python -B scripts/helper.py triage --elf ./vuln --json` | 0 | `"relro": "full", "kind": "exec"` |
| PIE 样本对照 | `triage --elf ./vuln_canary` | 0 | `PIE=True Canary=True RELRO=partial` |
| 共享库对照 | `triage --elf ./libc.so.6` | 0 | `type=DYN  needed: ld-linux-x86-64.so.2`（判成 `dso`） |
| 同源补丁计划 | `patch-plan --elf ./vuln --libc ./libc243.so.6 --ld ./ld-linux-x86-64.so.2 --json` | 0 | `libc↔ld 同源（版本串一致） ok` |
| 不同源拦截 | `patch-plan --elf ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2 --json` | 1 | `libc=2.42 ld=2.43` |
| 生成联调骨架 | `gen-skeleton --bin ./vuln --libc ./libc.so.6 --brk 0x4014c9 --out exp.py` | 0 | `(60 行, arch=amd64, break=0x4014c9)` |
| 消费交接包 | `consume-handoff --handoff ./handoff.json --json` | 0 | `"ok": true` |
| 文件不存在 | `triage --elf ./nope` | 2 | stderr：`[错误] 文件不存在: ./nope`（无 traceback） |
| 自测 | `selftest --json` | 0 | `"failed": 0, "total": 19` |

## 8. 三条容易被忽略的检查

1. **`DT_NEEDED` 里有 `ld-linux`**：这不是"二进制还依赖别的东西"，而是 glibc 把自己与 loader 绑在一起。
   换 libc 时它决定了"ld 不能和 libc 同目录"。
2. **`PT_INTERP` 指向的路径是绝对路径**：换到 `/tmp/xxx/ld.so` 后，远端部署必须保持同一绝对路径，
   否则 loader 找不到（或者你把整个目录一起搬）。
3. **`patchelf` 会改 `e_entry` 之外的布局**：改完 `readelf -l` 的 `LOAD` 顺序/数量可能变，
   静态分析里记下的段基址要重取——这一步不做，后面所有 `vaddr` 都可能差一页。
