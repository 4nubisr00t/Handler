---
name: pwn-kernel-lpe-basics
title: "Linux 内核提权入门：QEMU + UAF → creds"
category: binary-pwn
stages: [recon, exploitation, verification]
triggers: [kernel, lpe, qemu, initramfs, cpio, smep, smap, kpti, kaslr, msg-msg, modprobe]
summary: "先解析 run.sh 定保护面（KASLR/SMEP/SMAP/KPTI 四项决定路线），再解 initramfs 找到漏洞设备，最后在 vmlinux 上抽符号把 commit_creds 链或 modprobe_path 链落到实测地址；四项里任何一项判错，exp 的失败形态都长一样（静默 panic）。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, gcc, qemu-system-x86_64, cpio, pahole, ROPgadget, gdb, extract-vmlinux]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "run.sh 解析：-append 'root=/dev/ram rw console=ttyS0 oops=panic panic=1 quiet kaslr' + -cpu kvm64,+smep,+smap + -s → KASLR=on SMEP=on SMAP=on KPTI=unknown；结论是要泄露 kernel_base、要 ROP 到内核 gadget、回用户态走 swapgs_restore_regs_and_return_to_usermode+22；quiet 还会压掉 dmesg 泄露点"
  - "initramfs.cpio.gz（头 1f 8b）→ gunzip 得裸 cpio → cpio -idmv 解出 /init，改 setsid cttyhack + chmod 777 /flag + insmod vuln.ko 顺序，重打包 find . -print0 | cpio --null -ov --format=newc | gzip -9；漏掉 mdev -s 则 /dev/vuln 不存在，exp 一 open 就 -ENOENT"
---

# Linux 内核提权入门：QEMU + UAF → creds (`pwn-kernel-lpe-basics`)

> 一句话：**内核题的"环境"就是一半的题面。** `-append` 里的四个开关决定你能不能 ret2usr、要不要泄露、回用户态走哪条路；`initramfs` 里 `/init` 的三行决定漏洞设备在不在；`vmlinux` 的符号表决定地址从哪来。三样没对齐，exp 崩起来全是一个样（静默 panic，无回显）。

## 0. 判据表：现在能不能往下走

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| 只有 `bzImage`，没有 `run.sh` | ✗ | 启动参数（`-append`/`-cpu`）决定保护面，猜不出来 |
| 有 `run.sh` 但没跑过 | ✗ | 先 `./run.sh` 看到串口输出与登录 shell，才有"能调试"这回事 |
| 能进 shell，`ls /dev` 里没有目标节点 | ✗ | `/init` 里缺 `insmod` 或 `mdev -s`（解 initramfs 补） |
| `cat /proc/kallsyms \| head` 全是 0 | ✗ | `kptr_restrict=1/2`：换泄露点（`seq_operations`/`pipe_buffer`/`MSG_COPY`） |
| 知道有 UAF，但没算清可控字段偏移 | ✗ | 对象尺寸 + 可控偏移 + 相邻对象的布局（§3） |
| KASLR/SMEP/SMAP/KPTI 四项全部实测 + 符号地址 + 可控偏移 | ✓ | — |
| exp 能提权但读不到 `/flag` | ✗ | 权限位（`chmod 777`）或 ORW 路径；`id` 已经是 0 就只是文件权限 |
| 只知道"内核题一般打 commit_creds" | ✗ | 先看 `CONFIG_*`：`modprobe_path` 路线常常比 ROP 短 |

判定口径写死：**保护面来自 `-append` 原文（带行号），地址来自 vmlinux 符号表，偏移来自实测。** 三者任一为"网上抄的"，回 §1。

## 1. 环境解构：run.sh → 保护面 → 攻击面

```bash
python3 scripts/helper.py boot-parse --run ./run.sh          # 结构化保护面 + 每条参数的行号
python3 scripts/helper.py cpio --img ./initramfs.cpio.gz     # 格式判定 + 解包/重打包命令 + /init 清单
```

### 1.1 静态怎么认
`-append` 里的开关是**唯一权威**：`nokaslr` / `nosmep` / `nosmap` / `nopti` 出现即关，没出现**不代表关**（`helper.py` 对没写的项一律给 `unknown`，绝不脑补）。`-cpu kvm64,+smep,+smap` 是第二条证据：即便 cmdline 没写，CPU 暴露了特性内核就会用。`-s` 等价 `-gdb tcp::1234`。

### 1.2 动态怎么证
进 shell 后三件事，按顺序做：

```bash
cat /proc/cmdline                 # 确认 -append 真的生效（不是被 qemu 改写）
cat /proc/cpuinfo | grep -o 'smep\|smap' | sort -u
cat /proc/kallsyms | head -5      # 全 0 → kptr_restrict；有值 → 直接白拿 kernel_base
dmesg | tail -30                  # 有 quiet 时这里基本空的（这本身就是信息）
```

### 1.3 数字怎么记
记四行：`KASLR=on/off`、`SMEP=on/off`、`SMAP=on/off`、`KPTI=on/off`，每行后面跟"证据来源（行号或命令）"。这四行直接映射到 §2 的路线表，写错就是白干一小时。

### 1.4 initramfs 的三处必改（改错就"改了不生效"）

| 位置 | 改什么 | 判据（怎么知道生效了） |
| --- | --- | --- |
| `/init` 末尾 | `setsid cttyhack /bin/sh` | `-nographic` 下看到提示符，而不是只有 printk |
| `/init` 中段 | `insmod vuln.ko` 放在 `mount -t devtmpfs` / `mdev -s` **之后** | `ls /dev/vuln` 存在 |
| `/flag` 权限 | `chmod 777 /flag`（或提权后 `cat`） | 提权前 `cat /flag` 报 EACCES，提权后成功 |

重打包必须 `chown -R root:root rootfs` + `/init` 0755：用普通用户解包再打包，`/init` 属主变成 1000，
内核找不到 init 直接 panic，报错是 `No working init found`（看不出是权限问题）。

## 2. 四个开关 → 四条路线（选错就静默 panic）

| 保护面 | 后果 | 路线 |
| --- | --- | --- |
| KASLR 关（`nokaslr`） | 符号地址 = vmlinux 里的固定值 | 不需要泄露；有任意写就能直接改函数指针 |
| KASLR 开 | 每次启动内核基址随机 | 先泄露：`/proc/kallsyms` 可读 → 直接拿；否则 `seq_operations`/`pipe_buffer.ops`/`MSG_COPY` 越界读/`perf_event_open` |
| SMEP 关（`nosmep`） | 内核可执行用户页 | **ret2usr**：返回地址指向 `mmap` 的 shellcode，最短路径 |
| SMEP 开 | 内核不能执行用户页 | ROP 到内核 gadget，或直接调 `commit_creds(prepare_kernel_cred(0))` |
| SMAP 关（`nosmap`） | 内核可读写用户页 | 链子可以直接传用户缓冲区地址（省掉 copy_from_user  gadget） |
| SMAP 开 | 内核碰用户指针就 oops | 链子里只用内核地址；要读用户内存先 `native_write_cr4` 或走 `copy_from_user` |
| KPTI 关（`nopti`） | 用户页映射在内核页表里 | ROP 末尾直接 `swapgs; iretq` 回用户态 |
| KPTI 开 | 内核页表不含用户映射 | 必须走 `swapgs_restore_regs_and_return_to_usermode + 22` + iretq 五件套 |

**KPTI trampoline 的 +22 是什么**：该函数前 22 字节是 `mov rdi, rsp` 与两次 `pop`（恢复 `rbx`/`rbp` 的现场），
从 +22 进去正好落在 `swapgs` → `iretq` 之前，于是栈上要按 `rip/cs/rflags/rsp/ss` 五件套排好。
写错的表现：`iretq` 时 `cs` 非法 → `general protection fault`，且寄存器看起来全对。

## 3. 原语：对象、偏移、可控字段

### 3.1 对象选择（按"能不能稳定占位"排）

| 对象 | 分配点 | 用来做什么 | 关键偏移（x86-64） |
| --- | --- | --- | --- |
| `msg_msg` | `msgsnd` → `kmalloc(size)` | 越界读（改 `m_ts`）、任意读、堆喷 | `m_ts=0x18`、`next=0x20`、`mtext=0x30` |
| `seq_operations` | `open("/proc/self/stat")` | 直接控 `show` 拿 RIP | `show=0x18`，整对象 0x20（kmalloc-32） |
| `pipe_buffer` | `pipe()` + `write` | `ops` 泄 kernel_base、`len` 越界读写 | `ops=0x10`、`len=0x0c` |
| `tty_struct` | `open("/dev/ptmx")` | UAF 后劫持 `ops` | `ops=0x18`（4.19/5.x/6.x） |
| `sk_buff` | socket 收发 | 数据区可控、配合 `skb_shared_info` | 别硬编码，`pahole` 现抽 |

### 3.2 静态怎么认
反编译里看三样：`kmalloc(size)` 的 size 是否来自输入；结构体字段的写入顺序（`*(p+0x18)=...` 这类就是布局）；`free` 之后指针有没有被置空。
`pahole -C msg_msg vmlinux` 或 `gdb vmlinux -ex 'ptype /o struct msg_msg'` 是唯一可信的偏移来源。

### 3.3 动态怎么证
在 qemu 里 `cat /proc/slabinfo | grep -E 'kmalloc-32|kmalloc-64'` 看目标 slab 有没有活动；
gdb attach 后 `p *(struct msg_msg*)$rdi`（断在 `do_msgsnd`/`free_msg`）确认字段。

### 3.4 数字怎么记
`对象尺寸 / 可控偏移 / 相邻对象` 三件套。少任何一件，"UAF"就只是一句观察，不是原语。

### 3.5 泄露点优先级（KASLR 开着时按这个顺序试）

1. `cat /proc/kallsyms`（`kptr_restrict=0` 且非 root 可读时白拿）
2. `dmesg`（`dmesg_restrict=0` 时 oops 里常有地址；`quiet` 会压掉）
3. `seq_operations` 越界读（UAF + `MSG_COPY` 最稳，不需要真出队）
4. `pipe_buffer.ops`（拿到 `.rodata` 里的 `anon_pipe_buf_ops`，减偏移即 base）
5. `perf_event_open` / `MSG_COPY` 组合（受 `perf_event_paranoid` 影响）
6. 都不行 → 只能 partial overwrite 爆破（低成功率，先确认 `oops=panic` 已关）

### 3.6 堆喷手法表（占位成功率比"能不能写"更重要）

| 手法 | 调用 | 特点 | 新内核注意 |
| --- | --- | --- | --- |
| `msgsnd` | `msgsnd(qid, buf, size, 0)` | 载荷完全可控、可精确控制大小、可反复喷 | >0x1000 会走段链（`msg_msgseg`），偏移要重算 |
| `pipe_buffer` | `pipe()` + `write(fd, buf, n)` | 自带内核指针（`ops`），一次泄 base | 每 pipe 有限额（默认 16 页 × 缓冲区） |
| `setxattr` | `setxattr(path, name, val, size, 0)` | 大块可控、生命周期短 | tmpfs 上才稳；`user.` 前缀才免 root |
| `add_key` | `add_key("user", desc, payload, plen, KEY_SPEC_PROCESS_KEYRING)` | 可指定大小、长期驻留 | 5.x 起有配额（`/proc/sys/kernel/keys/*`） |
| `socket`/`sk_buff` | `socketpair` + `send` | 天然带 `skb_shared_info` | 常见于"越界读到 skb 头"的题 |

判据：**喷之前先 `cat /proc/slabinfo | grep kmalloc-<size>` 看目标 cache 的活跃对象数**。
活跃对象数远大于你的喷量，说明槽位抢不到，先调对象大小或换手法。


## 4. 两条收尾路线

### 4.1 `commit_creds(prepare_kernel_cred(0))` + KPTI trampoline

```
[填充 offset] 
pop rdi ; ret
0
prepare_kernel_cred
mov rdi, rax ; ... ; ret
commit_creds
swapgs_restore_regs_and_return_to_usermode + 22
0, 0                                  ← trampoline 里 pop rax / pop rdi 的占位
get_shell, user_cs, user_rflags, user_sp, user_ss
```

`save_state()` 必须在**提权前**跑，把 `cs/ss/rsp/rflags` 存到全局变量；`user_sp` 要指向一块还没被覆盖的栈。
`iretq` 五件套顺序写错一格，表现就是 `general protection fault` 且 `rip` 看着对。

### 4.2 `modprobe_path` 覆盖（更短，但要求任意写）

```bash
# 目标侧验证链：改 /proc/sys/kernel/modprobe 看它对应哪条路径
cat /proc/sys/kernel/modprobe          # 通常是 /sbin/modprobe
```

路线：任意写把 `modprobe_path`（256 字节）改成 `/tmp/x` → 落一个 `chmod 777 /flag` 的脚本 →
`execve` 一个**内核不认识格式**的文件（`\xff\xff\xff\xff` 就够）→ `call_usermodehelper` 以 root 跑你的脚本。
判据：`dmesg` 里出现 `request_module` 相关行；不出现说明 `modprobe_path` 没写对（或 `CONFIG_MODULES=n`）。

## 5. 内核版本差异矩阵（写之前先对表，别抄别人的偏移）

| 版本节点 | 关键变化 | 对利用的影响 |
| --- | --- | --- |
| < 4.15 | 无 KPTI、`userfaultfd` 随便用 | 回用户态直接 `swapgs; iretq`；UAF 用 uffd 卡位最省事 |
| 4.15+ | KPTI 默认开 | 必须走 trampoline + 五件套 |
| 5.11+ | `unprivileged_userfaultfd=0`（默认禁用非特权 uffd） | uffd 卡位失效 → 改 `FUSE` 或 `msgsnd`/`pipe` 阻塞 |
| 5.14+ | `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 在部分发行版开启 | 刚分配的对象被清零 → 依赖"残留数据"的喷法失效，`实测确认` |
| 5.15+ | `CONFIG_SLAB_FREELIST_HARDENED` 普及 | freelist 指针被混淆，`fd` 写入要算 key |
| 6.1+ | `kmalloc` 系列合并（`kmalloc-cg-*` 分开计） | 跨 cgroup 的堆喷可能落到不同 cache，`实测确认` |
| 6.4+ | `init_on_free` 在部分配置下默认开 | free 后内容被清 → 越界读拿到全 0 |

版本判断的**唯一**可靠办法：`strings vmlinux | grep 'Linux version'`，或看 `initramfs` 里 `/lib/modules/*`；
`uname -r` 只在能进 shell 时才可信（题目常改）。

## 6. 结构体速查（完整版见 references/checklist.md §2）

```bash
python3 scripts/helper.py struct --name msg_msg
python3 scripts/helper.py struct --name tty_struct
python3 scripts/helper.py struct --name pipe_buffer
python3 scripts/helper.py struct --name seq_operations
```

`msg_msg`（x86-64，5.x/6.x）：`m_list 0x0/0x8`、`m_type 0x10`、`m_ts 0x18`、`next 0x20`、`security 0x28`、`mtext 0x30`。
**`m_ts` 改大 + `MSG_COPY` 就是越界读**：`msgrcv(msqid, buf, size, 0, MSG_COPY|IPC_NOWAIT)` 按**索引**取消息，
不真出队，读一次泄一段，非常适合反复泄露。

## 7. 调试纪律（省时间的顺序）

```bash
# 1) 起题目（带 -s）
./run.sh
# 2) 抽符号：vmlinux 优先，只有 bzImage 就先解
extract-vmlinux ./bzImage > vmlinux          # 内核自带脚本，arch/x86/boot/extract-vmlinux
python3 scripts/helper.py kexploit --vmlinux ./vmlinux --hooks --route kpti --offset 0x40 --out artifacts/exp.c
# 3) attach
gdb -q ./vmlinux -ex 'target remote :1234' -ex 'b *commit_creds' -ex 'c'
```

`vmlinux-to-elf` 用于"只有 `vmlinux` 但没符号"的场景（从 `kallsyms` 里重建符号表）；
`pahole` 用于结构体偏移；`scripts/extract-ikconfig` 用于**没有 `.config` 时反推内核配置**——
`CONFIG_SLAB_FREELIST_HARDENED` / `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 这类开关直接决定喷法可不可用。

### 7.1 内核 gdb 的最少命令集

```
set pagination off
file ./vmlinux
target remote :1234
x/12i 0xffffffff81000000        # 内核入口区反汇编，确认 KASLR slide
b *commit_creds                 # 或 b *0xffffffff8106e390
c
p *(struct cred*)$rdi           # 命中后看 cred：uid/gid 全 0 才是真提权
x/8gx $rsp                      # ROP 栈现场
info registers rip cr3          # cr3 变了说明进过 trampoline 的页表切换
```

`add-symbol-file` 只在"有 `vmlinux` 但加载基址变了（KASLR）"时用：`add-symbol-file ./vmlinux <基址>`，
基址从 `cat /proc/kallsyms | grep _text` 或 `p/x $pc - <已知偏移>` 反推。

## 8. 上游衔接与画布

`handoff.json` 与本题型相关的字段：`file`/`sha256`（对齐 vmlinux 与 exp 版本）、`protections`（用户态视角的 NX/PIE，仅供参考）、
`seccomp`（**不适用**：内核态没有 seccomp）、`next_actions`（若提到 `qemu`/`initramfs`，直接进 §1）。
内核侧真正要交接的四件是：**内核版本 + 四项保护面 + 漏洞对象偏移 + 符号地址**，这四件不在 `handoff.json` 里，必须自己从 `run.sh` + `vmlinux` + 实测拿。

## 画布记录：利用链落点

```python
canvas_upsert_node(node_id="ev_boot_prot_0xkernel", title="证据：run.sh 保护面（KASLR/SMEP/SMAP/KPTI）",
    kind="evidence",
    summary="-append 第 15 行含 kaslr、第 16 行 -cpu kvm64,+smep,+smap → KASLR=on SMEP=on SMAP=on；"
            "pti 未出现 → KPTI=unknown（需 dmesg/vmlinux 复核）；gdb stub :1234（第 20 行 -s）。",
    parent_ids=["env_qemu_0xboot"], edge_label="leaks",
    original_name="run.sh", semantic_name="qemu_boot_params", address=None,
    extracted_data=[{"label": "kaslr", "value": "on", "note": "L15"},
                    {"label": "smep", "value": "on", "note": "L16 -cpu +smep"},
                    {"label": "smap", "value": "on", "note": "L16 -cpu +smap"},
                    {"label": "kpti", "value": "unknown", "note": "cmdline 未写，按 unknown 处理"},
                    {"label": "gdb", "value": ":1234", "note": "L20 -s"}],
    evidence_path="artifacts/run.sh")

canvas_upsert_node(node_id="cap_uaf_msg_msg_0x30", title="能力：msg_msg 越界读 → 泄 kernel_base",
    kind="capability",
    summary="msgsnd 的 size 来自输入且 free 后指针未置空；对象 0x1000，mtext@0x30，可控 0xfd0。"
            "改 m_ts 后用 MSG_COPY 读，可稳定泄 0x1000 字节内核内存。",
    parent_ids=["sink_free_0xvuln"], edge_label="escalates",
    original_name="vuln_free", semantic_name="msg_msg_uaf_oob_read", address=None,
    extracted_data=[{"label": "obj_size", "value": "0x1000"},
                    {"label": "ctl_off", "value": "0x30", "note": "mtext 起点"},
                    {"label": "leak", "value": "MSG_COPY 索引读，不出队"},
                    {"label": "next", "value": "seq_operations.show 或 modprobe_path"}],
    evidence_path="artifacts/handoff.json")

canvas_upsert_node(node_id="act_kpti_ret2creds_0xtramp", title="动作：commit_creds + KPTI trampoline 回用户态",
    kind="action",
    summary="pop rdi;ret / prepare_kernel_cred / mov rdi,rax / commit_creds / trampoline+22 / 五件套。"
            "gdb 断 commit_creds 命中即证明链子走到提权调用。",
    parent_ids=["cap_uaf_msg_msg_0x30"], edge_label="verifies",
    original_name="build_payload", semantic_name="kpti_commit_creds_chain", address=None,
    extracted_data=[{"label": "tramp", "value": "swapgs_restore_regs_and_return_to_usermode+22"},
                    {"label": "frame", "value": "rip/cs/rflags/rsp/ss"},
                    {"label": "gcc", "value": "gcc -static -pthread -O2 -o exp exp.c"}],
    evidence_path="artifacts/exp.c")

canvas_upsert_node(node_id="act_modprobe_path_0xtmp", title="备选：modprobe_path → /tmp/x → 未知格式触发",
    kind="action",
    summary="任意写把 modprobe_path 改成 /tmp/x，落 chmod 777 /flag 脚本，execve 未知格式文件触发。"
            "不需要 ROP，也不需要 KPTI trampoline；要求 CONFIG_MODULES=y。",
    parent_ids=["cap_uaf_msg_msg_0x30"], edge_label="pivots",
    original_name="modprobe_route", semantic_name="modprobe_path_overwrite", address=None,
    extracted_data=[{"label": "path_len", "value": "256", "note": "绝对路径，不带参数"},
                    {"label": "trigger", "value": "execve 未知格式文件（\\xff\\xff\\xff\\xff）"}],
    evidence_path="artifacts/exp.c")

canvas_group_nodes(group_id="grp_kernel_lpe_uaf", title="利用链：内核 UAF → creds",
    summary="boot 保护面 → msg_msg 越界读能力 → KPTI 链（主）/ modprobe_path（备），闭环。",
    member_ids=["ev_boot_prot_0xkernel", "cap_uaf_msg_msg_0x30",
                "act_kpti_ret2creds_0xtramp", "act_modprobe_path_0xtmp"],
    parent_ids=["env_qemu_0xboot"], collapsed_default=True)
```

## 9. 坑点自查（现象 → 根因 → 处置）

1. **exp 跑完直接 reboot/静默，没有任何回显** → `oops=panic` 生效，一次非法访问就 panic → 调试期先去掉 `oops=panic`，或先确认崩点而不是盲试。
2. **`open("/dev/vuln")` 返回 -ENOENT** → `/init` 里 `insmod` 顺序错或漏了 `mdev -s` → 解 initramfs 补（`helper.py cpio` 会给清单）。
3. **`cat /proc/kallsyms` 全是 0** → `kptr_restrict>=1` → 换泄露点（`seq_operations`/`pipe_buffer`），别对着 0 算 base。
4. **`commit_creds` 断点一次都没命中，进程直接消失** → 链子没走到提权调用（多半是 ROP 栈错位或 SMAP 踩了用户指针）→ 先断 `pop rdi` gadget 看栈。
5. **提到 root 了但 `cat /flag` 报 Permission denied** → flag 是 0400 且你在提权前就 fork 了 shell（子进程没继承新 cred）→ 在 `get_shell` 里再 `cat`，或确认 `uid` 真变了。
6. **`userfaultfd` 注册失败** → 5.11+ 默认 `unprivileged_userfaultfd=0` → 改 `FUSE`，或用 `msgsnd`/`pipe` 阻塞制造窗口。
7. **堆喷完对象没占到目标槽位** → `kmalloc-cg-*` 与 `kmalloc-*` 分开计（6.1+）或 `init_on_alloc` 清零 → `cat /proc/slabinfo` 看实际 cache 名。
8. **`iretq` 后 `general protection fault` 且寄存器全对** → 五件套顺序错（尤其 `rflags` 与 `rsp` 互换）或 trampoline 没用 `+22` → `x/12i trampoline` 复核。
9. **initramfs 重打包后 panic `No working init found`** → `/init` 少了 `+x` 或属主不是 root → `chown -R root:root` + `chmod 755 init`。

## 10. 验收清单（逐条可判定）

- [ ] `boot-parse` 输出的四项保护面，每项都有"来源行号或命令"，没有 `unknown` 未处置
- [ ] 能进题目的 shell（`-nographic` 下看到 `setsid cttyhack` 的提示符），且 `ls /dev` 里能找到目标节点
- [ ] `initramfs` 的 `/init` 改动能重打包并被内核接受（重启后行为变化可见）
- [ ] 内核版本与 `CONFIG_*` 有出处（`strings vmlinux | grep 'Linux version'` 或 `extract-ikconfig`）
- [ ] 内核符号地址来自 vmlinux 符号表，且 KASLR 开着时另有泄露证据；两份地址一致
- [ ] 原语三件套齐全：对象尺寸 / 可控字段偏移 / 相邻对象关系
- [ ] ROP 链的 `pop rdi` / `mov rdi,rax` / `trampoline` 三个地址都在目标 vmlinux 上实测搜到过
- [ ] `save_state()` 在提权前调用，五件套顺序与 `x/12i trampoline` 反汇编一致
- [ ] exp 用 `gcc -static -pthread -O2` 编译通过（静态是必须的：initramfs 里没有动态库）
- [ ] 提权判据是 `getuid()==0` **并且** 能读到 `/flag`，两条都出现
- [ ] `oops=panic` 打开时也能一次打通（不是靠反复重试撞上）
- [ ] 画布 `cap_*` 的 `canvas_meta` 含对象偏移公式、gdb 快照、当前卡点
