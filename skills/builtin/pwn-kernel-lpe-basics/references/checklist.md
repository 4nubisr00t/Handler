# pwn-kernel-lpe-basics · 检查清单

三块内容：**触发判据（谁该走这个 skill）** / **结构体偏移与版本差异矩阵（偏移从哪来）** / **排错表（现象 → 一条命令定位）**。

---

## 1. 触发判据

### 1.1 落到本 skill 的题

| 现象 | 判据（可判定） |
| --- | --- |
| 给了 `bzImage` + `initramfs.cpio.gz` + `run.sh` | 标准内核 LPE 题，本 skill 全流程适用 |
| `run.sh` 里有 `-s` / `-gdb tcp::` | 出题人希望你调试，gdb stub 现成 |
| `run.sh` 里有 `-cpu kvm64,+smep,+smap` | SMEP/SMAP 开着，ret2usr 报废 |
| initramfs 里有 `*.ko` | 漏洞在模块里，`insmod` 之后 `/dev` 下出现节点 |
| 题目描述提到 `msg_msg` / `tty` / `pipe_buffer` / `modprobe_path` | 原语方向已给，直接进 §2 查偏移 |
| `uname -r` 是 5.x/6.x 且 `dmesg` 能读到 | 版本矩阵要对表（§2.3） |

### 1.2 反向判据（该转哪个 skill）

| 手上的状态 | 不归本 skill，转 |
| --- | --- |
| 目标是用户态 ELF 的栈溢出/格式化字符串 | `pwn-stack-rop-ret2libc` / `pwn-fmtstr-exploitation` |
| 用户态堆题（tcache/unsorted/FSOP） | `pwn-heap-*` 系列 |
| 只有 `vmlinux` 要逆向模块逻辑、找漏洞点 | `re-to-pwn-handoff`（本 skill 只消费它的原语四件套） |
| 有 seccomp 限制的用户态题 | `pwn-shellcode-seccomp-orw` |
| 目标是 Windows 内核驱动 | 不归本 skill |
| 要写"绕过检测/持久化"的模块 | 归 `kali-mcp` 侧；本 skill 只做提权到 root 为止 |

### 1.3 进 skill 后的四个硬前置

1. `./run.sh` 能进 shell（`-nographic` 下看到提示符）。
2. `cat /proc/cmdline` 与 `run.sh` 的 `-append` 一致。
3. `ls /dev` 里能看到目标节点，或明确知道漏洞走 syscall（不需要设备）。
4. `vmlinux` 能抽出符号（`extract-vmlinux` 或自带符号），否则 KASLR 关着也拿不到地址。

---

## 2. 结构体偏移与版本差异矩阵

> 纪律：**能给出处的写出处，给不出的写"实测确认"，绝不编数。** 所有偏移都是 x86-64；
> 32 位内核下指针减半、对齐变 4，必须重新用 `pahole` 抽。

### 2.1 `msg_msg`（来源：`include/linux/msg.h`，5.x/6.x 一致）

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `m_list.next` | `0x00` | `list_head` 共 16 字节 |
| `m_list.prev` | `0x08` | 同属 `list_head` |
| `m_type` | `0x10` | `long`，`msgsnd` 的 `mtype` 直接可控 |
| `m_ts` | `0x18` | `size_t`，**越界读的关键**：改大后用 `MSG_COPY` 读 |
| `next` | `0x20` | `struct msg_msgseg *`，>0x1000 的消息才有 |
| `security` | `0x28` | 启 LSM 时非 0 |
| `mtext[]` | `0x30` | 用户数据起点 |

- 对象尺寸：`msgsnd(qid, buf, n, 0)` 实际 `kmalloc(n + 0x30)`，落哪个 cache 由 `n+0x30` 决定。
- `MSG_COPY` 用法：`msgrcv(qid, out, len, 0, MSG_COPY | IPC_NOWAIT)`，第 4 参数是**索引**不是类型；不真出队。

### 2.2 `tty_struct`（来源：`include/linux/tty.h`，4.19/5.x/6.x）

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `magic` | `0x00` | int，`TTY_MAGIC=0x5401` |
| `kref` | `0x04` | `atomic_t` 只有 4 字节，所以下一字段从 0x08 起 |
| `dev` | `0x08` | `struct device *` |
| `driver` | `0x10` | `struct tty_driver *` |
| `ops` | `0x18` | `const struct tty_operations *`，劫持点 |
| `ldisc` | `0x20` | **实测确认**（部分版本这里是别的指针） |
| `link` | `0x28` | **实测确认**（部分版本才存在） |

- 前置条件：`/dev/ptmx` 打开数足够（每个 ptmx 一个 `tty_struct`），且释放后的槽位能被新对象占住。
- 版本差异提醒：网上写 `ops=0x18` 与 `ops=0x20` 的都有，取决于内核版本与 `CONFIG_`。
  **判据只有一条**：`pahole -C tty_struct vmlinux`，或 gdb 里 `ptype /o struct tty_struct`。

### 2.3 `pipe_buffer`（来源：`include/linux/pipe_fs_i.h`，3.15+）

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `page` | `0x00` | `struct page *` |
| `offset` | `0x08` | `unsigned int` |
| `len` | `0x0c` | `unsigned int`，改大即越界读页内数据 |
| `ops` | `0x10` | 指向 `.rodata` 的 `anon_pipe_buf_ops` → 泄 `kernel_base` |
| `flags` | `0x18` | 3.15 起与 `private` 成对出现 |
| `private` | `0x20` | `unsigned long` |

- 3.15 之前只有前 4 个字段（`sizeof=0x18`），别名 `anon_pipe_buf_ops` 的偏移也要跟着变。

### 2.4 `seq_operations`（来源：`include/linux/seq_file.h`）

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `start` | `0x00` | `void *(*)(struct seq_file *, loff_t *)` |
| `stop` | `0x08` | `void (*)(struct seq_file *, void *)` |
| `next` | `0x10` | `void *(*)(struct seq_file *, void *, loff_t *)` |
| `show` | `0x18` | `int (*)(struct seq_file *, void *)`，控流点 |

- `open("/proc/self/stat")` → `single_open()` → `kmalloc(0x20)`。对象落在 `kmalloc-32`。
- 触发点：`read()` 时会调 `show`，所以劫持后**一次 read 就命中**。

### 2.5 `sk_buff`（来源：`include/linux/skbuff.h`，极不稳定）

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `next` / `prev` | `0x00` | 双向链表头（union 里还有 `rbnode`） |
| `sk` / `dev` | `0x18` | 随版本漂移，**实测确认** |
| `head` | 实测确认 | 指向 `kmalloc` 数据区 |
| `data` | 实测确认 | 真实包数据入口 |
| `skb_shared_info` | head 缓冲尾部 | 含 `destructor_arg` / `frags`，skb 利用重点 |

- 判据：**不要硬编码**。`pahole -C sk_buff vmlinux` 或 `gdb vmlinux -ex 'ptype /o struct sk_buff'`。

### 2.6 版本/配置差异矩阵（对不上就重抽偏移）

| 版本/配置 | 影响 | 处置 |
| --- | --- | --- |
| `CONFIG_SLAB_FREELIST_HARDENED=y` | freelist 指针被混淆，`fd` 写入要算 key | 先泄 heap 地址再构造 |
| `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` | 新分配对象清零，残留数据喷法失效 | 改用"写入后立即用"的时序 |
| `CONFIG_INIT_ON_FREE_DEFAULT_ON=y` | free 后清零，越界读拿全 0 | 换泄露源 |
| `CONFIG_SLAB_MERGE_DEFAULT=y` | 不同结构体落同一 cache | 反而有利于占位 |
| `CONFIG_RANDOM_KMALLOC_CACHES`（6.6+） | `kmalloc-*` 被按调用点拆分 | 喷不准 → `实测确认` 目标 cache 名 |
| `unprivileged_userfaultfd=0`（5.11+ 默认） | uffd 卡位失败 | 改 `FUSE` 或 `msgsnd`/`pipe` 阻塞 |
| `kptr_restrict=1/2` | `/proc/kallsyms` 全 0 | 换泄露点 |
| `dmesg_restrict=1` | `dmesg` 不可读 | 换泄露点 |
| `CONFIG_MODULES=n` | `modprobe_path` 路线报废 | 只能 ROP |
| `oops=panic` | 一次非法访问就 reboot | 调试期去掉；最终必须一把过 |

---

## 3. 排错表

| 现象 | 最可能原因 | 一条命令定位 | 处置 |
| --- | --- | --- | --- |
| 跑 exp 后机器直接重启/静默，无回显 | `oops=panic` 生效 | `cat /proc/cmdline \| grep oops` | 调试期删 `oops=panic`，或先断点确认崩点 |
| `open("/dev/vuln") = -1 ENOENT` | `/init` 缺 `insmod`/`mdev -s` | 解 initramfs 看 `/init` | 补 `insmod` 顺序与 `mdev -s` |
| `cat /proc/kallsyms` 全 0 | `kptr_restrict>=1` | `cat /proc/sys/kernel/kptr_restrict` | 换 `seq_operations`/`pipe_buffer` 泄露 |
| `commit_creds` 断点没命中，进程消失 | ROP 栈错位 / SMAP 踩用户指针 | `gdb -ex 'b *pop_rdi' -ex c` | 逐跳验证，先断第一跳 |
| 提权成功但 `cat /flag` 报 EACCES | flag 0400 且 shell 是提权前 fork 的 | `id; ls -l /flag` | 在 `get_shell` 里 `cat`，或 `chmod` 脚本 |
| `userfaultfd` 注册失败 `EPERM` | 5.11+ `unprivileged_userfaultfd=0` | `cat /proc/sys/vm/unprivileged_userfaultfd` | 改 `FUSE` / `msgsnd` 阻塞 |
| 堆喷占不到槽位 | 6.1+ `kmalloc-cg-*` 与 `kmalloc-*` 分离 | `cat /proc/slabinfo \| grep kmalloc` | 按实际 cache 名调对象大小 |
| `iretq` 后 GP fault 而寄存器全对 | 五件套顺序错 / 没用 `+22` | `x/12i trampoline` | 按 `rip/cs/rflags/rsp/ss` 重排 |
| 重打包 initramfs 后 `No working init found` | `/init` 属主非 root 或缺 `+x` | `cpio -idmv` 后 `ls -l init` | `chown -R root:root` + `chmod 755 init` |
| `msgsnd` 返回 `EINVAL` | `mtype <= 0` 或长度超限 | 检查 `struct msgbuf.mtype` | `mtype` 必须 > 0 |
| 引用 `__free_hook`/`__malloc_hook` 打内核题 | 那是用户态 libc 的 hook，与内核无关 | — | 内核侧走 cred / `modprobe_path` / `tty->ops` |
| qemu 起不来，`Could not access KVM kernel module` | 宿主无 KVM 或容器内 | `ls -l /dev/kvm` | 去掉 `-enable-kvm`，用 TCG（慢但能跑） |

---

## 4. 交付前自检

```bash
python3 scripts/helper.py boot-parse --run ./run.sh --json        # 四项保护面 + 行号
python3 scripts/helper.py cpio --img ./initramfs.cpio.gz          # 解包/重打包 + /init 清单
python3 scripts/helper.py kexploit --vmlinux ./vmlinux --hooks --route kpti --offset 0x40 --out artifacts/exp.c
python3 scripts/helper.py struct --name msg_msg                   # 偏移表（带来源）
python3 scripts/helper.py selftest --json                          # failed 必须为 0
```

`kexploit` 生成的 `exp.c` 必须能过 `gcc -static -pthread -O2 -o exp exp.c`：
initramfs 里没有动态库，动态链接的 exp 拷进去跑不起来（报 `No such file or directory`，指解释器缺）。
