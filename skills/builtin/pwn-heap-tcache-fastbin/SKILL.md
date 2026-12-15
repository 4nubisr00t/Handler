---
name: pwn-heap-tcache-fastbin
title: "glibc 2.27–2.39 小堆：tcache poisoning / fastbin dup / Botcake"
category: binary-pwn
stages: [recon, exploitation, verification]
triggers: [tcache, fastbin, safe-linking, double-free, botcake, hooks, uaf, glibc]
summary: "小堆题的判据链条：chunk size→下标算死、key 字段在第几个 qword、2.32 起 fd 必须先 mangle、2.34 起没有 hooks 只能转 FSOP；每条都给版本分档、可复算的偏移和真实报错原文。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [wsl, linux, windows]
requires_bins: [python3, gdb, pwndbg, readelf, objdump, checksec]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "2.43 本地实测：chunk 0x70 的 tcache idx=5，`tcachebins 0x70 [7]: 0x4052b0 —▸ 0x405240 —▸ … —▸ 0x405010 ◂— 0`；UAF 写 fd 时因 safe-linking 必须算 (0xf43d010>>12)^0x404040=0x40b47d，写进去后两次 malloc 的第二次返回 0x404040，回显 PWNED_BY_TCACHE"
  - "2.31 路线：chunk 0x70 ×7 填满 tcache → free(victim) → UAF 清 key（chunk 第二 qword）→ 再 free 一次 → fd 写明文 __free_hook → malloc×2 → 写 system；忘清 key 的报错原文是 `free(): double free detected in tcache 2`"
  - "2.39/2.35 libc 实测 readelf：__free_hook 符号仍在（0x20a148 / 0x2214a8）但 free() 不再调用，改打 _IO_list_all=0x2044c0 / _IO_wfile_jumps=0x202228（2.39）与 0x21b680 / 0x2170c0（2.35）"
---

# glibc 2.27–2.39 小堆：tcache poisoning / fastbin dup / Botcake (`pwn-heap-tcache-fastbin`)

> 一句话：**小堆题只有四个数要算对——chunk 尺寸对应的 bin 下标、key 在第几个 qword、fd 要不要 mangle、这版 glibc 的 hook 还在不在；四个数错一个，报错原文就完全不同。**

## 0. 判据表：现在能不能打

| 手上的状态 | 能否往下走 | 缺的那一件 |
| --- | --- | --- |
| 只知道"free 之后没置空"（UAF），没量 chunk 尺寸 | ✗ | `heap` 视图里每块的 `Size:`（含 `0x11` 这类带标志位的值） |
| 有 chunk 尺寸 + UAF 写 8 字节 | ✓ tcache poisoning | 目标地址（`__free_hook` / `_IO_list_all` / 一个函数指针） |
| 目标 glibc ≥2.32，fd 直接写了明文地址 | ✗ | `(chunk_addr >> 12) ^ target`，漏了必报 `malloc(): unaligned tcache chunk detected` |
| 想 double free 但 glibc ≥2.29 | ✗ | 先清 key（chunk 第二个 qword），否则 `free(): double free detected in tcache 2` |
| glibc ≥2.34，还在找 `__free_hook` 偏移 | ✗ | 改路线：`_IO_list_all` / `_wide_data`（FSOP），符号还在但没人调用 |
| 只有一次 UAF（不能 double free）+ 能 malloc 任意次数 | ✓ tcache poisoning（单次 UAF 就够：改 fd 即可） | 同 size 的两次 malloc |
| 目标 chunk 尺寸 >0x410（x64） | ✗ 不在 tcache | 转 unsorted/largebin：`pwn-heap-unsorted-largebin` |
| 溢出写越界能改到下一个 chunk 的 `size` | ✓ overlapping / Botcake | 确认 `.bss` 或堆上有可控目标 |

判定口径：**尺寸定 bin、版本定 key/编码、hooks 定落点。三者任一没确认就别写 exp。**

## 1. tcache 的四个数

### 1.1 尺寸 → 下标（静态怎么认、数字怎么算）

```text
tcache idx = (chunk_size - 0x20) / 0x10        # x64：0x20→0 … 0x410→63
fastbin idx = chunk_size / 0x10 - 2            # x64：0x20→0 … 0x80→6
chunk_size = align_up(request + 8, 0x10)       # request 0x68 → chunk 0x70
```

`size` 字段低 4 位是标志（`PREV_INUSE=1`、`IS_MMAPPED=2`、`NON_MAIN_ARENA=4`），`0x71` 与 `0x70` 是同一块：**算下标前一律 `size & ~0xf`**。

```text
pwndbg> heap
Allocated chunk | PREV_INUSE
Addr: 0x405310
Size: 0x70 (with flag bits: 0x71)        ← 0x71 & ~0xf = 0x70 → tcache idx 5
```

夹具/本地实测对照（`helper.py index --size 0x71 --bits 64 --type tcache`）：`index = 5`，且 `fastbin` 同 size 也是 `5`，所以"同一个 chunk 既能进 tcache 也能进 fastbin"这件事必须靠版本行为区分（2.26+ 优先 tcache）。

### 1.2 counts 与 entries：结构体偏移（动态怎么证）

≤2.41 上 `tcache_perthread_struct` 是堆上的第一块 chunk，`userdata = heap_base + 0x10`；2.42+ 上它的位置与尺寸都要实测（见下表末行）：

| 版本 | counts | entries 结构内偏移 | 结构 chunk | 来源 |
| --- | --- | --- | --- | --- |
| 2.26–2.29 | `u8[64]`（结构内 +0x00） | +0x50 | 0x250 | SPEC §6 + 本 skill 口径 |
| 2.30–2.41 | `u16[64]`（支持 >255 计数） | +0x90 | 0x290 | 同上（2.31 落地用这一行） |
| 2.42+ | `u16[?]` + large bins | +0x98 | 0x300 | 本机 2.43 实测：`&entries[0]-tcache=0x98`、结构 chunk `Size: 0x300`，但**不再固定落在堆起始**（靶子里 `tcache-heap=0xf0`） |

因此：`entries[5] = heap_base + 0x10 + 0x90 + 5*8 = heap_base + 0xc8`（2.31）；`counts[5] = heap_base + 0x10 + 5*2 = heap_base + 0x1a`。写伪结构劫持时这两个绝对地址要能背出来。

测量命令（任何版本都适用）：

```text
pwndbg> p/x (char*)tcache                       # 结构体地址（2.43 起首次 malloc 前指向 __tcache_dummy）
pwndbg> p/x &tcache->entries[5]                 # 字段地址
pwndbg> x/8gx (char*)tcache                     # counts 区
```

### 1.3 key：2.29 起 chunk 的第二个 qword

`free` 进 tcache 时 glibc 会写 `e->key = tcache`（`tcache_entry` 的 `key` 字段，偏移 `+0x8`，即 chunk userdata 的第 2 个 qword）。它只用于"检测同一个 chunk 是否已在 tcache 里"，**不参与链**。

清 key 的三种手法（都实测可用，按样本给的原语选）：

1. **UAF 直接写 0**：`edit(victim + 8, p64(0))` —— 最常用，需要一次可控写。
2. **改 size 走别的 bin**：`free` 前把 `victim->size` 改成 0x91，让它进 `0x90` bin 而不是原来的 bin，原 bin 的 key 检测失效。
3. **两个不同指针指同一块**：`p1`、`p2` 都指向 victim，`free(p1)` 后 `free(p2)`——key 检查的是 `e->key != tcache`，双指针场景下需要配合 ①/② 才能稳定，单独用取决于版本（实测确认）。

### 1.4 safe-linking：2.32 起 fd 全是密文

```text
mangled = (pos >> 12) ^ ptr        # PROTECT_PTR(pos, ptr)，pos = 存放 fd 的字段地址
ptr     = (pos >> 12) ^ mangled    # 解码
```

- `pos` 是 **fd 字段自身地址**（tcache 里等于 chunk 的 userdata 地址，因为 fd 在 userdata 第一个 qword）。
- 编码只需要 `heap_base` 级别的信息：`pos >> 12` 是页号，页内偏移不参与。
- 只拿到 mangled 值时，`pos>>12` 未知 → 候选有 4096 量级；**必须用另一处堆泄露或 `--page-base` 锁页**，别只挑第一个候选。

本地 2.43 实测（这一组数字可以直接用来对表）：`pos=0xf43d010, ptr=0x404040 → mangled=0x40b47d`，写进去后两次 `malloc` 的第二次返回 `0x404040`。

## 2. Tcache Poisoning：三档写法

### 2.1 静态怎么认
找三样：`free(p)` 之后 `p` 仍可用（UAF 写）；同一指针两次 `free`（double free）；`malloc` 请求大小恒定（决定 bin）。反编译里 `free(v3); v3[0]=...` 连着出现就是标准入口。

### 2.2 动态怎么证
```text
pwndbg> bins
tcachebins
0x70 [  7]: 0x4052b0 —▸ 0x405240 —▸ 0x4051d0 —▸ 0x405160 —▸ 0x4050f0 —▸ 0x405080 —▸ 0x405010 ◂— 0
fastbins
empty
```
链头是最后 free 的那块（LIFO）；`[ 7]` 是 counts；`◂— 0` 表示链尾 fd=0。**链上每个地址都是 userdata（chunk+0x10）**，不是 chunk 头。

### 2.3 三档写法与数字

| glibc | fd 写什么 | 前置动作 | 目标 |
| --- | --- | --- | --- |
| 2.26–2.28 | 明文 `target` | 无（无 key） | `__free_hook`（`free` 触发） |
| 2.29–2.31 | 明文 `target` | 清 key（第二 qword） | `__free_hook = system` |
| 2.32–2.33 | `(victim >> 12) ^ target` | 清 key + mangle | `__free_hook = system` |
| ≥2.34 | 同上 | 清 key + mangle | 没有 hook：转 `_IO_list_all` / `__exit_funcs` / `_wide_data`（FSOP） |

### 2.4 单次 UAF 还是 double free：先看有没有"能写 freed chunk 的 edit"

| 原语 | 需要什么 | 代价 | 典型形态 |
| --- | --- | --- | --- |
| 单次 UAF（写） | `free` 后指针没清 + 一个可写接口 | 最低：改 fd 就够，不需要二次 free | `del(idx)` 后 `edit(idx, data)` 仍能写 |
| double free | 同一指针两次 `free` | 2.29+ 要清 key，多一次写 | `del(idx)` 两次 |
| 溢出改 size | 相邻 chunk 的 `prev_size`/`size` 可写 | 容易被 `malloc(): invalid size` 拦住 | `read` 长度超过本 chunk |

判据：**能写 freed chunk 就直接走单次 UAF**——`tcache` 的 fd 只要写一次，链就断到目标上，不需要 double free 的所有麻烦。

### 2.5 链上地址与"计数"的关系（判读速查）

```text
tcachebins
0x70 [  1]: 0x405010 ◂— 0            # counts[5]=1，链上 1 个节点，fd=0
0x70 [  7]: 0x4052b0 —▸ … —▸ 0x405010 ◂— 0   # counts[5]=7，链上 7 个节点，最后 fd=0
```

- `[N]` = `counts[idx]`，**不是下标的十进制值**；
- 链上每个值都是 userdata 地址（`chunk+0x10`）；
- 2.32+ 读出来的 `fd` 是密文，`0x405` 这种"半截值"是正常形态（`pos>>12` 的残留），解码后才是有意义的指针。

`__free_hook` 为什么好用：`free(p)` 第一件事就是 `if (__free_hook != NULL) __free_hook(p, caller)`——**参数就是 `p` 本身**，所以 `__free_hook = system` 之后 `free("/bin/sh")` 直接执行。

≥2.34 的转派（本机 libc 实测符号，Ubuntu 2.39/2.35）：

| 符号 | 2.39（Ubuntu） | 2.35（Ubuntu） | 用法 |
| --- | --- | --- | --- |
| `system` | `0x58750` | `0x50d70` | 落点 |
| `__free_hook` | `0x20a148`（符号在，**不被调用**） | `0x2214a8`（同） | 只能当"可写目标"，写了没用 |
| `__malloc_hook` | `0x20a140`（同） | `0x2214a0`（同） | 同上 |
| `_IO_list_all` | `0x2044c0` | `0x21b680` | FSOP 链头（House of Apple 2） |
| `_IO_wfile_jumps` | `0x202228` | `0x2170c0` | `_wide_vtable` 伪造目标 |

验证"符号在但没人调用"只要一条：

```text
pwndbg> disassemble __libc_free
   ... 没有对 __free_hook 的取指与间接调用 ...
```

## 3. Fastbin Dup：size 校验是分水岭

`fastbin` 的 fd 是**明文**（2.32 起才 mangle），所以老版本 double free 最省事。但 2.31+ 在 `_int_malloc` 里加了"chunk 大小必须与 fastbin 下标一致"的检查：

```text
pwndbg> bins
fastbins
0x70: 0x405010 ◂— 0x405010 ◂— ...      ← 自己指自己，已经 dup
```

| 现象 | 含义 | 处置 |
| --- | --- | --- |
| `double free or corruption (fasttop)` | fastbin 顶部就是这块，glibc 拒绝第二次 free | 中间先 free 一块别的，打乱 fasttop |
| `malloc(): memory corruption (fast)` | **chunk 的 size 字段与它所在的 fastbin 下标不一致**（2.31+ 的一致性检查） | 别改 `size` 去骗 bin；要改就用"改 size 后重新 free 到对应 bin"的完整路径 |
| `malloc(): unaligned tcache chunk detected` | 2.32+：解码出的 fd 没对齐（漏了 mangle，或 mangle 用了错误的 `pos`） | 用 `pos` = fd 字段地址重算 |
| `free(): double free detected in tcache 2` | 2.29+：key 还在，chunk 被认为已在 tcache | 先清 key（§1.3） |

两类 double free 报错的判读差异（背下来，别混）：

- `double free or corruption (fasttop)` → **fastbin** 路径，检查的是"`fastbin->fd == p`"，说明这块在 fastbin 顶部，且不涉及 key。
- `free(): double free detected in tcache 2` → **tcache** 路径，检查的是 `e->key == tcache`，说明 key 没清；`tcache 2` 里的 2 是 `tc_idx+... ` 无关，只表示 tcache 分支。

## 4. House of Botcake / stashing unlink：都要 unsorted 非空

### 4.1 前提
1. 目标 size 在 tcache 范围（x64 ≤0x410）；
2. tcache 对应 bin 已满 7 个（否则 free 直接进 tcache，进不了 unsorted）；
3. 有一对物理相邻的 chunk（A=prev、B=victim，同 size class）；
4. **unsorted bin 非空**——Botcake 的 unsorted 来源就是"tcache 满了以后 free(B)"。

### 4.2 步骤（`helper.py botcake --size 0x90 --count 7` 的真实输出）

```text
1) 连续 malloc(size+0x10 的请求) × 9：得到 c0..c8，c7=A(prev)、c8=B(victim)，两者物理相邻
2) free c0..c6 → tcache[0x90] 满 7 个（counts[7]=7）
3) free(B)   → tcache 已满，B 进 unsorted（B->fd/bk 指向 main_arena）
4) free(A)   → A 与 B 合并成 0x120 的 free chunk，仍挂 unsorted
5) malloc(size) 一次 → 从 tcache 取走一个，counts 变 6
6) malloc(size) 再一次 → 走 unsorted，切出 size 后把余块放回；B 被 stash 进 tcache
7) free(B)   → B 同时还在 unsorted 的 bk 链上 → 触发 double free in tcache（2.29+ 需先清 key）
8) 取两次 malloc 拿到 B，编辑 B->fd（2.32+ 要 mangle）→ 下一次 malloc 落到目标
```

### 4.3 数字自查
- `--count ≠ 7`：第 3 步 B 根本进不了 unsorted，链上只剩 tcache，后面全空。
- A/B 不相邻：合并失败，unsorted 里出现两块独立 chunk，第 6 步不会 stash B。
- `tcache stashing unlink` 是同一原理的另一个用法（`smallbin` 取块时把剩余块塞进 tcache），同样要求 unsorted/smallbin 非空。

### 4.4 Botcake 与 stashing unlink 怎么选

| 条件 | 选 Botcake | 选 stashing unlink |
| --- | --- | --- |
| 能连续 malloc 9 个同 size | ✓ | 也可以 |
| 只能控制 2~3 个 chunk | ✗（要 9 个） | ✓（smallbin 里 2 块就够） |
| 需要 `tcache` 里出现"重复块" | ✓（B 同时在 tcache+unsorted） | ✗（只是往 tcache 备份） |
| 目标是 `tcache_perthread_struct` 劫持 | ✓（拿到重叠后改 entries） | ✓（stash 时把 7 个填进 tcache） |

### 4.5 `tcache_perthread_struct` 劫持的两条路

1. **改 `entries[idx]`**：把它写成目标地址，下一次 `malloc(size)` 直接返回目标。前提是能写到结构体（需要堆起始泄露 + 一次任意写）。
2. **改 `counts[idx]`**：把计数抬到 >7，让后续 free 继续进 tcache（old 技巧，2.30+ 需要 u16 写入才能越过 255）。

两条路都要求 `heap_base`（结构体地址）；2.42+ 上还要先 `p/x (char*)tcache` 确认结构体到底在哪（见 §1.2）。

## 5. 版本矩阵（glibc 2.23–2.39）

| 版本 | tcache | key | safe-linking | hooks | 主力原语 |
| --- | --- | --- | --- | --- | --- |
| 2.23 | ✗ | — | ✗ | ✓ | fastbin dup、unsorted bin attack、vtable 直接改 |
| 2.26 | ✓ | ✗ | ✗ | ✓ | tcache poisoning 起步 |
| 2.27 | ✓ | ✗ | ✗ | ✓ | double free 直接可用 → `__free_hook = system` |
| 2.29 | ✓ | ✓ | ✗ | ✓ | 清 key 后 poisoning；unsorted attack 报废 |
| 2.31 | ✓ | ✓ | ✗ | ✓ | 清 key + 明文 fd → `__free_hook`（最短路径） |
| 2.32 | ✓ | ✓ | ✓ | ✓ | fd 必须 mangle；`__free_hook` 仍可用 |
| 2.34 | ✓ | ✓ | ✓ | ✗ | FSOP：`_IO_list_all` / House of Apple 2 / `setcontext` |
| 2.35 | ✓ | ✓ | ✓ | ✗ | `_IO_wfile_jumps` + `_wide_data`（House of Apple 2 / Kiwi） |
| 2.39 | ✓ | ✓ | ✓ | ✗ | Apple 2 前先在目标 libc 断点复核；`__exit_funcs` 需 `PTR_MANGLE` |
| 2.42+ | ✓（含 large bins） | ✓ | ✓ | ✗ | 结构变大（本机 2.43：entries@0x98、结构 chunk 0x300、位置不固定），实测确认后再打 |

## 6. 上游衔接

`artifacts/handoff.json` 只用这几项：

```json
{"protections": {"canary": false, "relro": "partial"},
 "imports": {"dangers": [{"symbol": "malloc", "category": "heap"},
                          {"symbol": "free", "category": "heap", "note": "free 后未置空 = UAF"}]},
 "libc_hint": {"needed": ["libc.so.6"], "note": "版本决定 hooks 与 safe-linking"}}
```

没交接包时三条命令补：`checksec --file=<bin>`、`strings -a libc.so.6 | grep 'GNU C Library'`、`python3 scripts/helper.py defense --glibc <版本> --size <chunk>`。**libc 版本必须来自目标环境**（`ldd`/题目附件），别用本机的——hooks 与 safe-linking 都随版本翻脸。

交接包里的 `capability` 节点通常长这样（`re-to-pwn-handoff` 落下来的）：

```python
{"node_id": "cap_uaf_edit", "kind": "capability",
 "summary": "del 后未置空，edit 仍可写 freed chunk 前 8 字节 → fd 可控",
 "extracted_data": [{"label": "chunk_size", "value": "0x70"},
                    {"label": "uaf_write_off", "value": "0x0"},
                    {"label": "next", "value": "tcache poisoning → __free_hook"}]}
```

本 skill 消费它时要补三件：`chunk_size`（定 bin）、`libc 版本`（定 key/编码/hook）、`目标地址`（定落点）。三件里缺 libc 版本，就先跑 `defense` 把版本差异列出来再问。
## 7. 画布记录：利用链落点

```python
canvas_upsert_node(node_id="ev_chunk_0x70_idx5", title="证据：chunk 0x70 → tcache idx 5",
    kind="evidence", summary="heap 视图 Size: 0x70 (with flag bits: 0x71)；bins 里 tcachebins 0x70 [7] 链长 7",
    parent_ids=["fn_free_uaf"], edge_label="verifies", address="0x405310",
    extracted_data=[{"label": "chunk_size", "value": "0x70"},
                    {"label": "idx", "value": "5", "note": "(0x70-0x20)/0x10"},
                    {"label": "counts", "value": "7"}],
    canvas_meta={"offset_formula": "entries[5] = heap+0x10+0x90+5*8 = heap+0xc8",
                 "gdb": "tcachebins 0x70 [  7]: 0x4052b0 —▸ … —▸ 0x405010 ◂— 0",
                 "blocker": "2.32+ 的 fd 必须 mangle"})

canvas_upsert_node(node_id="cap_poison_arb_write", title="能力：tcache poisoning → 任意地址写",
    kind="capability", summary="UAF 改 fd（2.32+ 用 (pos>>12)^target）→ 第二次 malloc 返回目标地址",
    parent_ids=["ev_chunk_0x70_idx5"], edge_label="escalates", address="0x405010",
    extracted_data=[{"label": "mangle", "value": "0x40b47d", "note": "(0xf43d010>>12)^0x404040"},
                    {"label": "target", "value": "0x404040"},
                    {"label": "proof", "value": "y=0x404040 后写入 → 回显 PWNED_BY_TCACHE"}],
    canvas_meta={"offset_formula": "mangled = (pos >> 12) ^ ptr",
                 "gdb": "[alloc] x=0xf43d010 y=0x404040",
                 "blocker": "没有 hook 的版本要换落点"})

canvas_upsert_node(node_id="act_free_hook_system", title="动作：__free_hook = system",
    kind="action", summary="2.31：UTF 两次 malloc 落到 __free_hook，写入 system，再 free('/bin/sh')",
    parent_ids=["cap_poison_arb_write"], edge_label="pivots", address="0x1eeb28",
    extracted_data=[{"label": "glibc", "value": "2.31"},
                    {"label": "hook", "value": "__free_hook", "note": "落地前 readelf 复核"},
                    {"label": "system", "value": "0x55410", "note": "libc-2.31.so 常见值，实测确认"},
                    {"label": "fallback", "value": "≥2.34 → _IO_list_all(2.39: 0x2044c0)"}])

canvas_group_nodes(group_id="grp_chain_tcache", title="利用链：tcache poisoning → hook",
    summary="chunk 0x70 → idx5 → 清 key/mangle → fd 改目标 → 两次 malloc → __free_hook=system",
    member_ids=["ev_chunk_0x70_idx5", "cap_poison_arb_write", "act_free_hook_system"],
    parent_ids=["bin_notes_401000"], collapsed_default=True)
```

## 8. 坑点自查

| 现象 | 根因 | 处置 |
| --- | --- | --- |
| `free(): double free detected in tcache 2` | 2.29+ 的 key 没清 | UAF 写 `victim+8 = 0`，或改 size 换 bin |
| `double free or corruption (fasttop)` | fastbin 顶部就是这块 | 中间 free 一块别的，再 free 目标 |
| `malloc(): memory corruption (fast)` | 2.31+ 的 fastbin size 一致性校验：`size` 与 bin 下标不匹配 | 别靠改 `size` 骗 bin |
| `malloc(): unaligned tcache chunk detected` | 2.32+ 忘 mangle，或 `pos` 用了 chunk 头而不是 fd 字段 | `(fd_addr >> 12) ^ target`，fd_addr = userdata |
| `malloc(): invalid size (unsorted)` | 伪造 chunk 的 `size` 没对齐 / 小于 MINSIZE | size 低 4 位当标志，主体对齐 0x10 |
| 写了 `__free_hook` 但 `free()` 毫无反应 | 目标 glibc ≥2.34（hook 已移除，符号还在） | `disassemble __libc_free` 确认；改 FSOP |
| poisoning 成功但写完目标程序就崩 | 目标是只读页（把 `__free_hook` 记成了 `system` 偏移） | `readelf -s libc.so.6 | grep -E 'free_hook| system'` 两行都要对 |
| `tcachebins` 链上出现 `0x405` 这种半截地址 | 这是 mangled 值（2.32+），不是坏链 | 用 `pos>>12` 解一次再判断 |
| tcache 满了 7 却还想进 unsorted | `counts[idx]` 已 7，free 会走 unsorted 分支——行为正确 | 这正时 Botcake 的前提，别当 bug |
| `p/x tcache->counts[5]` 报 "no member named counts" | 目标 libc 无调试符号 / 2.42+ 字段改名 | 用 `bins` 的 `[N]` 或 `x/16hx (char*)tcache` 读 |
| 结构体地址不是 heap+0x10 | 2.42+ 上它不一定落在堆起始（本机实测 heap+0xf0） | `p/x (char*)tcache` 实测，别套公式 |

## 9. 验收清单

- [ ] chunk 尺寸来自 `heap` 视图的 `Size:`（含标志位），下标由 `(size&~0xf - 0x20)/0x10` 算出并写进 exp 注释
- [ ] `counts[idx]` 与 `tcachebins` 头部 `[ N]` 数值一致
- [ ] glibc 版本来自目标环境（`ldd` / 题目附件 / `strings libc.so.6 | grep 'GNU C Library'`），不是本机
- [ ] 2.29+：清 key 的位置写明是 `victim + 8`（第二 qword），并说明用哪种手法
- [ ] 2.32+：fd 写入值是 `(pos >> 12) ^ target`，且 `pos` 取的是 fd 字段地址（可 `p/x &chunk->fd` 复核）
- [ ] 2.34+：落点不是 `__free_hook`；`disassemble __libc_free` 里确认无 hook 调用
- [ ] Botcake/Stashing：tcache 满 7 + 相邻 chunk + unsorted 非空三条都在 exp 里体现
- [ ] 同一 exp 连跑三次，`bins`/`heap` 快照一致（ASLR 只影响基址，不影响链形状）
- [ ] 报错原文被记录进 `artifacts/`（用于版本判定，而不是"跑不通就换脚本"）
- [ ] 画布 `capability` 用 `escalates`、`action` 用 `pivots`，地址与 §7 一致
