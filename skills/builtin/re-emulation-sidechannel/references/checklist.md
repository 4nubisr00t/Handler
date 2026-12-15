# 异架构仿真与指令计数侧信道 · 核查清单

## 0. 三条命令定性质

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 能不能跑起来 | `qemu-aarch64 ./fw.elf; echo $?` | 立刻崩 → 缺 loader/缺库；直接退出 → 静态样本，可上 Unicorn |
| 它碰了什么 | `qemu-aarch64 -strace ./fw.elf` | `open/read/write` 的参数：配置文件路径、`argv` 依赖、期望输入长度 |
| 调试器能不能接 | `python3 scripts/helper.py gen-qemu-gdb --arch arm64 --bin ./fw.elf --json` | `commands` 两条齐备；`gdb_arch`/`sysroot` 与样本匹配 |

`-strace` 里出现 `openat(AT_FDCWD, "/etc/xxx")` 就先备好那个文件，否则样本走失败分支，后面所有计数都停在开头的错误处理里。

## 1. qemu-user 三个开关的适用面

| 开关 | 用途 | 坑 |
| --- | --- | --- |
| 无开关 | 直接执行 | 动态样本缺库时只报 `Could not open`，看不出缺哪个 → 转 `-L` |
| `-strace` | 系统调用轨迹 | 只到 syscall 层，函数内部不可见；输出量按指令比例放大 |
| `-g PORT` | gdbstub，停在 `e_entry` | 不 `-S` 时会等 gdb 连接；端口被占报 `bind: Address already in use` |
| `-L DIR` | 交叉 sysroot | 静态链接给了也无害；动态链接不给一定挂 |
| `-d in_asm -D log.txt` | 指令级日志（可选） | 体积极大，只对几百条指令的片段用；不给 `-D` 会刷屏 |

`QEMU_LD_PREFIX` 与 `-L` 等价，环境变量形式对脚本更友好：

```bash
export QEMU_LD_PREFIX=/usr/aarch64-linux-gnu
qemu-aarch64 -g 1234 ./fw.elf
```

## 2. gdb-multiarch 连接（每架构一行）

| 架构 | 启动 | 连接 | 架构名 |
| --- | --- | --- | --- |
| arm64 | `qemu-aarch64 -g 1234 ./fw.elf` | `target remote :1234` | `aarch64` |
| arm32 | `qemu-arm -g 1234 ./fw.elf` | 同上 | `arm`（thumb 先 `set arm force-mode thumb`） |
| mips 大端 | `qemu-mips -g 1234 ./fw.elf` | 同上 | `mips` + `set endian big` |
| mipsel | `qemu-mipsel -g 1234 ./fw.elf` | 同上 | `mips` + `set endian little` |
| x86_64 | `qemu-x86_64 -g 1234 ./fw.elf` | 同上 | `i386:x86-64` |

连接后的第一件事固定三连：

```gdb
info registers pc sp x0 x1 x8     # pc 是否 == e_entry；x0/x1 是入参还是脏值
x/8i $pc                          # 解码方向对不对（ARM64 定长，ARM 可能 thumb）
x/4gx $sp                         # 栈顶三值：argc / argv / envp
```

`b *0x400078` 下断后如果程序跑飞、`pc` 落在数据段，八成是自校验代码把 gdbstub 写的软件断点（ARM64 `0xD4...`/x86 `0xCC`）当成数据解了 → 改硬件断点 `hbreak`，或退回 Unicorn 单步。

## 3. sysroot 缺失的诊断顺序

| 现象 | 判定 | 动作 |
| --- | --- | --- |
| `Could not open '/lib/ld-linux-aarch64.so.1'` | 动态链接，缺 loader | 找同版本 rootfs，`-L <rootfs>` |
| `Could not open 'libc.so.6'` | loader 有了，库缺 | 同上，`/usr/lib` 必须在 rootfs 内 |
| `readelf -l fw.elf \| grep interpreter` 有输出但 `-L` 后仍报错 | 版本不匹配 | 换 rootfs，别硬凑 |
| `interpreter` 为空 | 静态链接 | `-L` 可省，直接 Unicorn |

## 4. Unicorn 三层：map 什么、摆什么

| 层级 | map | 寄存器 | 何时用 |
| --- | --- | --- | --- |
| 裸片级 | 固件基址 + `0x400000` 起连续段 | `pc=e_entry` `sp=RAM 尾` | 无 OS、直接操作外设 |
| 函数级 | 只 map 代码段 + 假栈 | `pc=函数首`，入参寄存器摆好 | 只要校验函数 |
| 片段级 | 只 map 那几百字节 | 同上 + 把 `lr` 置 0 | 手工汇编的最小验证 |

寄存器/调用约定速查：

| 架构 | 入参 | 返回 | 栈指针 | 调用号 | syscall 指令 |
| --- | --- | --- | --- | --- | --- |
| arm64 | `x0..x7` | `x0` | `sp` | `x8` | `svc #0` |
| arm32 | `r0..r3` | `r0` | `sp` | `r7` | `svc 0` |
| mips o32 | `a0..a3` | `v0` | `sp` | `v0` | `syscall` |
| x86_64 | `rdi rsi rdx rcx r8 r9` | `rax` | `rsp` | `rax` | `syscall` |
| i386 | `ebx ecx edx esi edi ebp` | `eax` | `esp` | `eax` | `int 0x80` |

## 5. syscall 桩：哪些真触发 `UC_HOOK_INTR`

| 架构 | 指令 | 触发 `UC_HOOK_INTR` | 桩实现 |
| --- | --- | --- | --- |
| arm64 | `svc #0` | 是（实测 2.1.2） | INTR 里处理 + `pc += 4` |
| arm32 | `svc 0` | 是 | 同上，`pc += 4` |
| mips | `syscall` | 是 | 同上，`pc += 4` |
| x86_64 | `syscall` | **否** | `UC_HOOK_CODE` 匹配 `0F 05` + `pc += 2` |
| i386 | `int 0x80` / `sysenter` | **否** | 匹配 `CD 80` / `0F 34` + `pc += 2` |

号表（只列桩必须的三个）：

| 架构 | read | write | exit | exit_group |
| --- | --- | --- | --- | --- |
| arm64 | 63 | 64 | 93 | 94 |
| arm32 | 3 | 4 | 1 | 248 |
| mips o32 | 4003 | 4004 | 4001 | 4246 |
| x86_64 | 0 | 1 | 60 | 231 |
| i386 | 3 | 4 | 1 | 252 |

返回值一定写回返回寄存器（arm64 `x0`），否则调用方读到脏值走错分支，计数全废。

## 6. MMIO 兜底（裸片级必做）

| 项 | 要求 |
| --- | --- |
| hook | `UC_HOOK_MEM_UNMAPPED`（读/写/取指都算） |
| 打印 | `方向 地址 宽度 写入值 pc`，四要素缺一不可 |
| 处理 | map 零页后返 `True` 让流程继续；累计超过 64 页就停，防止跑飞 |
| 判读 | 出现的地址应能对上 SoC 手册的寄存器块；对不上说明 map 基址错了 |

## 7. Qiling 判定与降级

| 检查 | 通过 | 不通过 |
| --- | --- | --- |
| `import qiling` | 有 → 可用 | 无 → 直接 Unicorn，别装 |
| `Qiling([bin], rootfs=...)` | 起得来 | `No loader found` / 缺 libc → 降级 |
| 样本是否走 libc | 走 → 用它的文件语义 | 裸片 → 用 Unicorn |
| 需要 `open/write` 真文件 | 用 Qiling | 用 Unicorn + 桩 |

降级只损失「真实文件/动态库语义」，不损失「可计数」——侧信道只需要同一段代码的重复执行。

## 8. 指令计数侧信道：判据与噪声

| 判据 | 阈值 | 不满足的表现 |
| --- | --- | --- |
| 同输入 3 次一致 | `noise_free=true` | `counts` 三个值不同 → 有随机化，先修 |
| 命中 vs 次优 | `gap_ratio ≥ 0.05` | 全场同数 → charset 漏字符或比较被向量化 |
| 候选间隔 | 至少两个候选明显分开 | 三者挤在 1 条指令内 → 该位无信号 |
| 曲线单调 | `counts[i] < counts[i+1]` | 中间回退 → 上一位测错，回退重测 |
| 末位处理 | 增益 ≥1 或有返回值佐证 | 增益 0 或负数 → 加哨兵字节/看 `x0` |

噪声三件套：

1. **固定种子**：Unicorn 无随机，但未初始化寄存器会漂 → 把用到的寄存器全写一遍（含 `x30`/`lr`）。
2. **重复 3 次取中位数**：`--reps 3`；`counts` 应完全一致，不一致就是样本带随机（先查 canary/时间/`getpid`）。
3. **基线扣除**：基线 = 已确认前缀 + 该位放 `0x00`（不在 charset），`marginal = median - baseline`，只比边际成本。

`helper.py sidechannel` 输出字段对应关系：

| JSON 字段 | 含义 | 用法 |
| --- | --- | --- |
| `positions_curve[].candidates[]` | 候选→`median`/`marginal` | 画候选曲线，取最大 |
| `positions_curve[].gap_ratio` | `(best-second)/second` | < `--min-gap` 判不分离 |
| `positions_curve[].separated` | 是否达阈值 | 全 true 才 `ok=true` |
| `hard_metrics.noise_free` | 3 次计数一致 | 硬门槛 |
| `final.ret` | 退出码/返回值 | 末位与整体验真 |
| `monotonic` | 曲线单调 | 位置间一致性 |

## 9. 画布字段规范（本 skill）

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀 + 地址：`emu_state_400078`、`sc_curve_400050` |
| `kind` | 是 | 现场/段表用 `data`，曲线与判读用 `finding`，收敛用 `group`，样本用 `entity` |
| `original_name` | 函数必填 | IDA/objdump 原名 `sub_400078` |
| `semantic_name` | 函数必填 | `emu_entry_snapshot`、`bytecmp_oracle` |
| `address` | 是 | 绝对地址；PIE 标 RVA |
| `extracted_data` | 有事实就填 | 寄存器值、栈顶、`instructions=N`、gap、charset |
| `edge_label` | 有父节点时必填 | 只用 `extracts`/`verifies`/`leads_to`/`refutes`/`calls`/`decrypts` |
| `evidence_path` | 建议 | `artifacts/sidechannel.json`、`artifacts/qemu_regs.txt` |

`canvas_group_nodes` 的 `member_ids` 必须都是已存在节点；`collapsed_default=True` 让收敛后只留主链。

## 10. 误报与坑

- **计数顶到上限**：`svc`/`syscall` 后 PC 没前进 → 原地死循环，症状 `instructions=单步上限` 且 `pc` 恒定。
- **`UC_ERR_MODE`**：ARM64 写成 `UC_MODE_64`；正确是 `UC_MODE_ARM`。
- **x86 系统调用被当空指令**：Unicorn 只对 `svc`/`syscall(mips)` 触发 INTR，x86 必须字节匹配拦截。
- **计数与输入无关**：编译器把逐字节比较向量化成 `memcmp`/SIMD → 信号为 0，换更早的失败点或改用返回值。
- **全场同数但 gap=0**：charset 漏了正确字符（最典型：flag 里有 `!`、`}` 不在表里）。
- **末位塌陷**：成功出口比失败出口短，末位命中反而少跑一条 → 模板尾部加已知哨兵字节，或读返回值。
- **MIPS delay slot**：分支延迟槽里的指令会被计一次，逐字节比较块的计数斜率可能是 5 而不是 4；判据看单调性而非绝对值。
- **裸片计数含启动代码**：从 `e_entry` 起算会把初始化段算进去 → 从校验函数入口起算，或用基线扣除消掉。

## 11. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/qemu_regs.txt` | `qemu -g` + gdb 的寄存器/栈/首 8 条指令 |
| `artifacts/trace_strace.txt` | `-strace` 原始输出 |
| `artifacts/emu.py` | `gen-emu` 产物，复跑打印 `instructions=N` |
| `artifacts/sidechannel.json` | `positions_curve` + `hard_metrics` + `recovered` |
| 画布 | `入口现场(data/extracts) → 曲线(finding/verifies) → 收敛(group)` |
