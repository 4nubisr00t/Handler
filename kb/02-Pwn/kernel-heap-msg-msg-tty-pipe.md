---
id: kernel-heap-msg-msg-tty-pipe
title: "内核堆：msg_msg/tty_struct/pipe_buffer 的泄露与提权"
category: 02-Pwn
subcategory: kernel
summary: "比较 msg_msg、tty_struct、pipe_buffer 的缓存、字段与泄露提权路径。"
glibc_versions: ["any"]
arch: [amd64]
platform: [linux]
primitives: [slab-uaf, out-of-bounds-write, arbitrary-free]
provides: [kernel-heap-leak, kernel-rip-control, arbitrary-page-access]
mitigations_bypass: [smep, smap, kaslr, freelist-hardening]
reliability: medium
verified_on: []
tags: [msg_msg, msg_msgseg, tty_struct, tty-magic, pipe_buffer, anon_pipe_buf_ops, kmalloc-cg, heap-spray, uaf]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/kernel-mode/exploitation/introduction.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/kernel-mode/exploitation/heap/slub/spray.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/pwn/linux/kernel-mode/exploitation/heap/slub/uaf.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-pwn/kernel.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-pwn/kernel-techniques.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/binary-exploitation/linux-kernel-exploitation/ksmbd-streams_xattr-oob-write-cve-2025-37947.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

内核堆题以 SLUB 的 `kmalloc` 缓存为基础：先确认漏洞对象来自哪个缓存（`kmalloc-*` 还是启用 memcg 记账后的 `kmalloc-cg-*`），再按同样大小喷射可控制的“弹性对象”。`msg_msg` 适合可变长度与越界读，`tty_struct` 与 `pipe_buffer` 擅长泄露内核函数/数据指针及触发控制流。结构体大小和偏移随内核配置/版本变化，必须用目标内核的 BTF、`pahole` 或 GDB 实测。

| 对象 | 典型分配/释放触发 | 常见缓存（x86-64） | 可泄露/利用字段 | 备注 |
|---|---|---|---|---|
| `msg_msg` | `msgsnd()` 分配；消息被接收/队列销毁释放 | 主对象可变；`msgsz=0xfd0` 时主分配为 0x1000 | `m_list` 堆指针、`m_ts` 越界长度、`next` 段指针 | `GFP_KERNEL_ACCOUNT`；段结构 `msg_msgseg` 另有 0x8 头部 |
| `tty_struct` | `open("/dev/ptmx")`；关闭 fd 释放 | 常见 `kmalloc-1024`（实际大小按构建确认） | `ops`→`ptm_unix98_ops`（内核基址）；`ops` 被改后触发 ioctl | `magic=0x5401`；`dev/driver` 等多数字段需要保持有效 |
| `pipe_buffer[]` | `pipe()` 默认分配数组；`write()` 填 buffer；`F_SETPIPE_SZ` 可重分配 | 默认 16×0x28=0x280 → 常见 `kmalloc-cg-1k` | `ops`→`anon_pipe_buf_ops`（内核基址）；`page/offset/len/ops` | 数组可随 pipe 容量变化；`pipe_buf_operations` 函数表触发 release 等 |

关键字段（x86-64 常见布局，**需用目标内核 BTF 校验**）：

```c
/* include/linux/msg.h，6.x 常见形式；头大小 0x30 */
struct msg_msg {
    struct list_head m_list;   /* +0x00 next, +0x08 prev */
    long m_type;               /* +0x10 */
    size_t m_ts;               /* +0x18：mtext 长度，越界读的关键 */
    struct msg_msgseg *next;   /* +0x20：指向第一段；无段时为 NULL */
    void *security;            /* +0x28：LSM/security 可能使用 */
};                             /* +0x30 起为 mtext 数据 */
struct msg_msgseg { uint64_t next; /* +0x00 */ /* +0x08 起为段数据 */ };

struct tty_struct {           /* 字段间距随 CONFIG_* 变化，不可盲写整结构 */
    int magic;                 /* +0x00: 0x5401 (TTY_MAGIC) */
    struct kref kref;          /* +0x04 */
    struct device *dev;        /* +0x08 */
    struct tty_driver *driver; /* +0x10 */
    const struct tty_operations *ops; /* +0x18 */
    /* ... 其余字段按目标 vmlinux 的 BTF/pahole 查看 ... */
};

struct pipe_buffer {           /* 常见 0x28 字节 */
    struct page *page;         /* +0x00 */
    unsigned int offset;       /* +0x08 */
    unsigned int len;          /* +0x0c */
    const struct pipe_buf_operations *ops; /* +0x10 */
    unsigned int flags;        /* +0x18 */
    unsigned long private;     /* +0x20 */
};
struct pipe_buf_operations {   /* 4 个函数指针，顺序按目标 BTF 确认 */
    int  (*confirm)(struct pipe_inode_info *, struct pipe_buffer *); /* +0x00 */
    void (*release)(struct pipe_inode_info *, struct pipe_buffer *); /* +0x08 */
    int  (*try_steal)(struct pipe_inode_info *, struct pipe_buffer *); /* +0x10 */
    int  (*get)(struct pipe_inode_info *, struct pipe_buffer *); /* +0x18 */
};
```

`msg_msg` 的主分配：当 `PAGE_SIZE=0x1000` 时，内核 `DATALEN_MSG = 0x1000 - sizeof(struct msg_msg)=0xfd0`；消息文本前 0xfd0 字节放在主对象内，剩余部分拆到 `msg_msgseg`（每段数据容量 `DATALEN_SEG=0x1000-0x8=0xff8`）。因此 `msgsz=0xfd0` 产生一个 0x1000 的主分配，`msgsz=0x1000` 会额外产生约 0x38 的段分配。若启用 `CONFIG_MEMCG_KMEM`，这些 `GFP_KERNEL_ACCOUNT` 分配在较新内核上可能进入 `kmalloc-cg-*`，而不是 `kmalloc-*`；先看 `/proc/slabinfo` 与 GDB 中对象地址，再决定喷射对象。

`pipe_buffer` 默认 16 个槽，数组分配大小为 `16 * sizeof(struct pipe_buffer)`（典型 0x280），但 `pipe_bufs` 可通过 `F_SETPIPE_SZ`/容量变化重分配；`F_SETPIPE_SZ` 的字节数会按页取整并受 `/proc/sys/fs/pipe-max-size` 限制。`tty_struct` 的典型大小约 0x2b8–0x2e0，但打开 `CONFIG_TTY` 选项不同可能改变缓存；不要直接照抄“tty 永远 kmalloc-1024”，以 `pahole -C tty_struct vmlinux` 和 `sizeof` 为准。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

1. **缓存匹配是第一步**：漏洞对象的 `kmalloc(size, flags)` 实际请求大小决定缓存。`msg_msg` 大小 = 0x30 + `min(msgsz,0xfd0)`；`tty_struct`/`pipe_buffer` 为固定对象或其数组。若目标启用 memcg kmem，`GFP_KERNEL` 对象与 `GFP_KERNEL_ACCOUNT` 对象可能在不同缓存（`kmalloc-*` vs `kmalloc-cg-*`），泄漏对象与喷射对象不在同一缓存会“灌不进去”。`CONFIG_SLAB_FREELIST_RANDOM`、`CONFIG_SLAB_FREELIST_HARDENED` 和初始化加固会改变 freelist 布局，先确认目标 `.config`。
2. **`msg_msg` 的读/写原语**：正常 `msgrcv` 最多返回 `m_ts` 字节，不会越过消息文本长度。要越界读，需要先用 UAF/越界写把某个存活 `msg_msg` 的 `m_ts` 改大（或改 `next` 使其错误指向别的段），再 `msgrcv`/`MSG_COPY` 读取后续内核对象；`next` 字段损坏还能制造两个主对象共享同一段（secondary）的 double-free/UAF。`MSG_COPY` 从队列中按序号复制消息而不删除，序号从 0 开始，需要 `CONFIG_CHECKPOINT_RESTORE`；不存在时返回错误，不能假设所有内核都支持。读取时要避免 `msgrcv` 的 `E2BIG`：配合 `MSG_NOERROR` 或让 msgsz 大于/等于伪造后的 `m_ts`。
3. **`msg_msg` 的队列限制**：`msgsnd` 受 `MSGMAX`、队列 `msg_qbytes` 和全局 `msgmni` 限制；默认队列字节数常为 0x4000，大量 4K 消息会很快阻塞。喷射前用 `msgctl(IPC_SET)`（有权限时）或调整消息大小/数量，非阻塞发送可在满队列时返回 `EAGAIN`；不要让主线程卡在 `msgsnd`。
4. **`tty_struct` 泄露与劫持**：`open("/dev/ptmx")` 分配的 tty 对象中 `ops` 指向内核静态 `ptm_unix98_ops`（或对应 pty 驱动 ops），可反推 KASLR；对象还包含 `dev`/`driver` 内核堆指针。通过 UAF 覆盖对象时保留 `magic=0x5401`，否则 `tty_ioctl` 的 paranoia 检查直接返回错误；直接替换整个对象还可能导致 tty 释放路径访问非法 `dev`/`driver`。若只覆写 `ops`，把新 `ops` 指向**内核堆中**可控制的伪造 `tty_operations` 表（SMAP/SMEP 下不能指向用户空间伪表）；找到目标内核中 `tty_operations.ioctl` 的偏移（`pahole`/BTF 计算，不同 config 可能改变布局），触发 `ioctl(fd, cmd, arg)`。调用时的参数寄存器和栈布局取决于具体路径，需在 GDB 中确认后再选栈迁移/写 gadget，不要假设 `rdi`/`rdx` 必然如某些 writeup 所示。
5. **`pipe_buffer` 泄露与劫持**：向 pipe 写入数据后，对应 `pipe_buffer.ops` 通常为 `anon_pipe_buf_ops`（内核只读数据），这是稳定的 KASLR 泄露源；`page` 字段是 `struct page *`，可用于页级攻击。UAF 覆盖 `ops` 为可控内核堆上的伪 `pipe_buf_operations` 后，close/读完/释放 buffer 等路径会调用 `->release` 等函数指针；想可靠触发应选择确实会 walk 到该回调的操作，并用 GDB 断点验证。`offset/len/page` 被控制且能篡改页面缓存时，可构造 Dirty Pipe 类任意文件页写，但这要求页面缓存页和写权限等额外条件；仅改 `flags` 不等于自动任意写。`F_SETPIPE_SZ` 可重分配缓冲区数组以匹配目标缓存，但实际分配大小和权限要实测。
6. **堆喷与稳定性**：多创建消息队列/打开多个 `/dev/ptmx`/多个 pipe，使对象覆盖目标 slab；slab 的 per-CPU freelist 和随机化会让单个喷射不稳定，通常需要批量 + 重试。批量操作要考虑 fd 上限、内存与队列字节配额；用 `setrlimit`/`ulimit`、多个队列分摊 `msg_qbytes`。UAF 对象被不同大小对象覆盖时优先看 `msg_msg`/`tty_struct`/`pipe_buffer` 的真实缓存，而不是只看你请求的 `malloc` 参数。提交最终利用前绑定 CPU（`sched_setaffinity`）可减少 per-CPU slab 迁移，但内核版本可能改变行为，仅作为稳定性手段。
7. **伪造函数表的函数签名**：`pipe_buf_operations.release(struct pipe_inode_info *, struct pipe_buffer *)`、`tty_operations.ioctl(...)` 的参数不是任意可控寄存器；伪造表里放只执行 `ret` 或其他目标函数时，先确认调用约定/参数，并考虑 SMEP/SMAP/KPTI：一般伪造表放在内核堆（可控制的数据对象），通过 kROP 完成 `commit_creds(prepare_kernel_cred(0))`，不要假设可直接跳回用户代码。CFI/内核控制流完整性若开启，任意函数指针目标可能受约束，需读目标配置。
8. **泄露之后还要有出口**：拿到 KASLR 基址后要能构造伪造表并触发；仅泄露 `ops` 不会自动给 shell。UAF 写原语要能在对象重新分配后保持、且不被 LSM/初始化清零破坏；若对象在分配时被 `__GFP_ZERO` 清零，必须确认你可以重新写回伪造字段。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

**核对对象大小与缓存**：

```bash
pahole -C msg_msg ./vmlinux
pahole -C tty_struct ./vmlinux
pahole -C pipe_buffer ./vmlinux
pahole -C pipe_buf_operations ./vmlinux
bpftool btf dump file ./vmlinux format c | grep -A12 'struct pipe_buffer'
grep -E 'kmalloc(-cg)?-(32|64|128|256|512|1024|2048|4096)' /proc/slabinfo
```

**`msg_msg` 喷射与定位（C，服务端在 guest 内运行；队列数/大小按配额调整）**：

```c
#include <sys/msg.h>
#include <string.h>
#define MSG_COPY 040000
struct mbuf { long mtype; char mtext[0xfd0]; };   /* 主分配 0x1000 */
int main(void) {
    int q = msgget(IPC_PRIVATE, 0666 | IPC_CREAT); struct mbuf m; memset(&m, 'A', sizeof(m)); m.mtype = 1;
    for (int i = 0; i < 128; i++)
        if (msgsnd(q, &m, sizeof(m.mtext), IPC_NOWAIT) < 0) return 1;
    /* 非破坏性 MSG_COPY 需 CONFIG_CHECKPOINT_RESTORE；msgtyp 是序号而非 mtype */
    return 0;
}
```

若需要多队列分摊限制，用 `msgget` 创建多个队列，每队列少量消息；`msgctl(q, IPC_STAT, &ds)` 看 `msg_qbytes`，无权限修改时缩小单条消息或增加队列。越界读时把 `m_ts` 改大后，以足够大的并发接收缓冲读取活消息；`m_ts` 不能超过 `msgmax` 与实际读取缓冲，否则 `E2BIG` 或截断，配合 `MSG_NOERROR` 定位有效泄露长度。

**`tty_struct` 喷射（C）**：

```c
#include <fcntl.h>
#include <unistd.h>
void spray_tty(void) {
    int fds[256];
    for (int i = 0; i < 256; i++) {
        fds[i] = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (fds[i] < 0) break;
    }
}
```

**`pipe_buffer` 分配与容量调整（C）**：

```c
#include <unistd.h>
#include <fcntl.h>
void spray_pipe(void) {
    int p[2]; pipe(p);
    fcntl(p[0], F_SETPIPE_SZ, 0x1000);    /* 空 pipe 调整为 1 页 ring */
    write(p[1], "LEAK", 4);               /* 分配数据页并填充 pipe_buffer */
    int sz = fcntl(p[0], F_GETPIPE_SZ);   /* 数组槽数=sz/4096 */
}
```

**GDB 断点核对/泄露字段（启动 QEMU 时带 `-s`）**：

```gdb
target remote :1234
b __x64_sys_msgrcv
b do_msgsnd
b tty_ioctl
# 断下后：
# x/8gx $rdi 或 tty 指针；查看 m_ts/next/ops/page 等偏移
# x/gx (void *)(tty + 0x18)       -> ops（内核数据地址 -> KASLR）
# x/gx (void *)(pipe_buf + 0x10)  -> ops（anon_pipe_buf_ops）
```

**典型的利用编排（抽象步骤；各字段/地址按目标替换）**：

```text
1) 用 OOB/UAF 将 msg_msg.m_ts 改大 -> msgrcv/ MSG_COPY 泄露邻接对象（tty ops 或 pipe ops）
2) 由泄露的 ptm_unix98_ops / anon_pipe_buf_ops - 符号偏移 = 内核基址
3) 释放目标对象，喷射同缓存 msg_msg/tty_struct/pipe_buffer 占位
4) 用可写原语保留 tty.magic=0x5401、覆盖 tty.ops 为内核堆伪 tty_operations，
   或覆盖 pipe_buffer.ops 为内核堆伪 pipe_buf_operations
5) 触发 ioctl/close/读尽 pipe -> 函数指针 -> 内核 ROP
6) ROP: prepare_kernel_cred(0) -> commit_creds -> KPTI trampoline/返回用户态
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 根因 | 直接修法 |
|---|---|---|
| 喷了对象但 UAF 槽始终没被占据 | 漏洞对象和喷射对象缓存不一致（kmalloc vs kmalloc-cg；msg 主对象/段大小算错；tty 大小与假定不同） | 用 `pahole`/BTF 与 `/proc/slabinfo` 核对 `sizeof` 和实际 `GFP_*_ACCOUNT` 缓存；用 `msgsz=0xfd0` 得到 0x1000 主分配；GDB 查看被替换对象地址是否落在目标 slab |
| `msgsnd` 卡住或返回 EAGAIN/队列满 | `msg_qbytes`/`msgmni`/`MSGMAX` 默认限制；一次喷射太多 4K 消息 | 使用多队列、减小消息或调整 IPC 限额；`IPC_NOWAIT` 做失败检测；先做小规模喷射验证缓存命中 |
| 越界读返回 E2BIG 或只有原长度 | `m_ts` 未改成功、`msgrcv` 的 `msgsz` 不足、未加 `MSG_NOERROR`，或 `MSG_COPY` 不受支持 | GDB 验证 `m_ts` 修改后的值；增大接收缓冲区；加 `MSG_NOERROR`；检查 `CONFIG_CHECKPOINT_RESTORE`，不支持则用普通 `msgrcv` 的 UAF 读路径 |
| 改 `tty.ops` 后 ioctl 无反应/崩 | `magic` 被改成非 0x5401；`dev/driver` 损坏；伪 vtable 不在内核堆；`ioctl` 槽偏移错误 | 保留 `magic/dev/driver`；读取目标 `tty_operations` 布局并验证表项；用 GDB 断在 tty_ioctl 确认调用目标；SMEP/SMAP 下伪表放在受控内核堆 |
| 改 `pipe_buffer.ops` 后没触发或 panic | 释放/close 路径没走到 `ops->release`；`page/offset/len` 被破坏导致先崩；伪表函数签名/回调偏移错误 | 先在 GDB 断在 `pipe_buf_release` 看实际调用哪个回调；只改 `ops` 而保留 page/offset/len；用 `close`/读尽 buffer 触发 release；核对 `pipe_buf_operations` 的 `release` 偏移与参数 |
| KASLR 声明地址不对 | `ptm_unix98_ops`/`anon_pipe_buf_ops` 符号偏移取自错误内核；泄露值来自不同对象/偏移 | 从目标 `vmlinux` 的 `System.map`/BTF 取符号值；用 GDB 打印对象和 `ops` 指向再相减；校验基址按内核 KASLR 粒度对齐 |
