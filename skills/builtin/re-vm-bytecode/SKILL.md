---
name: re-vm-bytecode
title: "自定义 VM 与虚拟化字节码逆向"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [vm, dispatcher, bytecode, opcode, handler, vmp, 虚拟机, 字节码, 分发器]
summary: "先用 dispatcher 三形态锁定分发点，再从跳表/指针数组批量反编译出 opcode→handler 表，用 trace 校正变长/别名/漏项后生成反汇编器；表错一格，后面全是幻觉。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 ./vm.bin 跑 helper.py stat --json 判出变长编码，从 jpt_4011C0 批量 decompile 出 48 条 opcode→handler，trace 采样 2048 行补齐 3 个漏项"
  - "x64dbg-mcp 在 0x1400011C0 下断 + ReadMemory([rbx],0x20) 抓 VPC，校正表后用 helper.py disasm 还原出 32 字节校验逻辑"
---

# 自定义 VM 与虚拟化字节码逆向 (`re-vm-bytecode`)

> 一句话：**opcode→handler 表钉不死，后面全是幻觉**。表要么来自跳表（可静态取证），要么来自 trace（可动态取证），不接受"看着像"。

## 0. 30 秒判型：这是不是一台 VM（先跑脚本）
```bash
python3 scripts/helper.py stat ./vm.bin --top 12 --json | tee artifacts/vm_stat.json
objdump -d --start-address=0x401000 --stop-address=0x401400 ./vm_runner | grep -nE 'jmp +r|jmp +QWORD'
```
| 静态特征 | IDA 里的样子 | 结论 |
| --- | --- | --- |
| 一个函数 ≥ 32 个 case，每个 case ≤ 12 条指令 | `switch ( *v_x )` + `jpt_4011C0` | thin VM：handler 内联在 dispatcher 里 |
| 巨型 `switch`，每个 case 只 `call sub_xxx` 就收尾 | case 里一条 call + `jmp` 回头部 | fat VM：handler 被拆成函数，逐个反编译 |
| `.data` 里连续 `N*8` 指针数组，元素都落在同一代码区 | `qword_404060[n]` 仅一处 xref | handler 地址表，dump 就是 opcode 序 |
| 一堆小函数尾部都是同一段 7~12 字节、且不返回 | IDA 报 `JUMPOUT`，无 `jpt_` | 链式/threaded handler，表在尾部那段里 |
| 字节码段熵 ≥ 7.6 且无明文 opcode | 节熵高、`strings` 空 | 运行时解密：`guess.layout=encrypted-or-compressed` |

`stat` 三字段定调：`guess.layout`（定长/变长/加密）、`low40_ratio`（<0x40 占比 ≈ 变长编码的 opcode 密集区）、`filler`/`body_length`（填充字节与真实体积）。`width_hints` 只在定长假设下有意义，变长会随宽度漂移，别当铁证。

## 1. 定位 dispatcher：四种形态，各自怎么认
| 形态 | 关键指令序列 | 表怎么取 |
| --- | --- | --- |
| `switch` 跳表 | `movzx eax,[rbx]` → `lea rcx,[rip+tbl]` → `movsxd rax,[rcx+rax*4]` → `add rax,rcx` → `jmp rax` | `jpt_4011C0` 是 **4 字节相对偏移**数组，项 = 目标 − 表基址 |
| 绝对指针表 | `jmp qword ptr [rdi+rax*8]` = `jmp ds:off_404060[rax*8]` | 表项就是 handler 绝对地址，`N*8` 字节直接读 |
| 链式 handler | 尾部重复 `movzx eax,[rbx]; inc rbx; jmp qword [tbl+rax*8]` | 无中心函数：抓尾部公共后缀，后缀里的表就是地址表 |
| threaded | 每个 handler 末尾 `jmp 0x4015C0`（常量目标） | 按尾部 jmp 目标建有向图，链上节点即 opcode 序 |

re-mcp（IDA 9.3）起手六件：

```python
get_metadata(); get_entry_points()               # imagebase / PIE：之后所有地址按 RVA 记账
decompile_function(entry_ea)                     # 入口找 argv 读取 → 字节码文件 / mmap
disassemble_function(cand_ea)                    # 搜 jmp rax / jmp qword [..+rax*8]
get_xrefs_to(0x404060); get_callers(0x4011C0)    # 表被谁引用；dispatcher 是否真在主流程里
get_callees(0x4011C0)                            # 间接调用处返回空是正常的，那正是要动态补的洞
```
ReVa v7.3.2 用**短横线**工具名（符号清单就叫 `get-symbols`），反编译/XREF/调用图各有对应短横线工具，逐个用 `tools/list` 对名，别照抄 IDA 的下划线名。

## 2. 虚拟上下文：五个字段的判据（按访问形态认，不按名字认）
```c
struct vm_ctx {            // 字段顺序样本各异，下面是最常见排布
    uint8_t  *vpc;         // +0x00 fetch 指针，单调自增，永不回写表外
    uint64_t *vsp_base;    // +0x08 VM 栈底
    uint64_t  vsp;         // +0x10 栈顶索引，push/pop 成对改它
    uint64_t *vregs;       // +0x18 定长数组，stride 4 或 8
    uint32_t  flags;       // +0x20 ZF/CF/OF，cmp 后 setcc 写入
    uint8_t  *key;         // +0x28 rolling-xor 键指针，有的样本没有
};
```
| 字段 | 伪代码形态 | 判据 |
| --- | --- | --- |
| VPC | `movzx eax,[rbx]; add rbx,1`（字节流）/ `mov eax,[rbx]; add rbx,4`（32 位流） | 只在 fetch 处被读、全函数只有 `add rbx,N` 写它 → 它就是 VPC；步长决定指令单元宽度 |
| VSP | `mov [r12+r13*8], rax; inc r13` / `dec r13` | 成对 inc/dec 且参与地址计算 → 栈索引，`r12` 是栈基 |
| VRegs | `[r14 + rax*4]`，rax 来自 `and eax,0x3f` 或操作数低位 | 定 stride + 操作数编码位宽 = 寄存器组 |
| flags | `cmp ecx,edx; setz al; movzx eax,al; mov [ctx+0x20+k], al` | setcc→存字节 的固定套路 = flag 组 |
| 加密 | fetch 后 `xor al,[rsi]; inc rsi`、`rol al,3`、`add al,[key_i]` | 喂 switch 前每字节必过一次运算 → rolling-xor/自加 |

判读捷径：**看谁在 fetch 前被读、在 fetch 后被加**。一旦确认 `add rbx,N` 是 rbx 的唯一写入，整个 VM 的 VPC 就有了，后面每条 handler 都能用「VPC 前移量」反推指令长度。

## 3. 静态批量提取 handler 表
1. 取表基址（`jpt_` 或 `off_`），按项宽读 N 项；相对偏移表要 `base + idx*4` 再相加。
2. 每项 `decompile_function(handler)`，失败退 `disassemble_function(handler)`，只留前 20 条。
3. 按起始地址排序，相邻差 = handler 长度**上界**；减去尾部公共尾巴（那个 `jmp [tbl+rax*8]`，通常 7~12 字节）= 有效长度。
4. 长度不齐 → **变长指令**（各 handler 读的操作数字节数不同）；长度齐且对齐 → 定长或 padding 到 4/8。
5. 两个 opcode 指向同一 handler → 别名（`mov/load` 同族，或只差一个操作数），记 `alias_of`。
6. 表里 NULL / 指向 dispatcher 自身 → 非法 opcode 陷阱，**校验逻辑最爱藏这里**。

```json
{"dispatcher": "0x4011C0", "table": "0x404060", "table_kind": "abs64", "count": 48,
 "decrypt": {"kind": "rolling-xor", "key_addr": "0x404020", "key_len": 8},
 "entries": [
   {"opcode": 0,  "handler": "0x4012E0", "size": 23, "operands": ["reg"],         "notes": "push"},
   {"opcode": 18, "handler": "0x4015C0", "size": 41, "operands": ["reg","imm32"], "notes": "mov"},
   {"opcode": 45, "handler": "0x4012E0", "size": 23, "operands": ["reg"],         "notes": "alias_of 0x00"}]}
```
这份 JSON 就是交付物本体：反汇编器的输入、画布 `data` 节点的内容、"静态知道多少"的度量。

## 4. 何时切动态：门限写死
满足任一条就切，否则继续静态：

- 表项反编译出 `JUMPOUT` / 函数边界与表项对不上（IDA 把 handler 尾当数据）
- 表项数 < switch 真实分支数，或 case 里有 `default: __builtin_unreachable`
- handler 内部还有第二级 `jmp rax`（嵌套 VM / 解密后再分派）
- 字节码段熵 ≥ 7.6，静态读不到低字节聚集（`stat` 报 encrypted）
- 需要真实输入才知道某 opcode 是否被走到

切之前写进画布：`断点地址` + `要采集的表达式` + `这条 trace 要回答什么问题`。答不出第三条就别下断。

## 5. Trace：四种采集，选一种够用
gdb（kali-mcp），断在 dispatcher 首地址（fetch 之后、jmp 之前），一行式最快：

```gdb
set pagination off
set confirm off
set disable-randomization on
set logging file artifacts/trace.txt
set logging on
dprintf *0x4011C0, "0x%lx op=0x%02x vpc=0x%lx\n", $pc, *(unsigned char*)$rbx, $rbx
run ./bytecode.bin
```
`dprintf` 不可用时退回 `break *0x4011C0` + `commands`/`silent`/`printf`/`continue`（每行一条，格式同上）。`$rdi`/`$rsi` 常是 ctx 与字节码基址，怀疑字段错位就一起打。

x64dbg-mcp（Windows）：

```
LoadBinary(path="C:\\work\\vm_runner.exe", args="C:\\work\\bytecode.bin", current_dir="C:\\work")
SetBreakpoint(address="0x1400011C0")
run(); WaitForPause(timeout_ms=5000)
GetAllRegisters()                        # rbx = VPC
ReadMemory(address="0x140004000", size=0x40)
TraceInto(count=200)                     # 只在 handler 体内「跑一段看效果」
```
扫描自身代码的样本会抓到软件断点的 `0xCC` → 换 `SetHardwareBreakpoint(type="execute")`；条件/日志断点用工具集里实际存在的那支（`tools/list` 对名）。

Frida（handler 内部行为未知时叠；Stalker 必须限事件，VM 里每秒百万级 basic block）：

```javascript
Interceptor.attach(Module.findBaseAddress('libvm.so').add(0x11c0), {
  onEnter() { send({ pc: this.context.pc.toString(), op: this.context.rbx.readU8() }); }
});
Stalker.follow(Process.getCurrentThreadId(), { events: { call: true, ret: false } });
```
Unicorn（不需要进程、绕开反调试，只跑一段 handler 链）：

```python
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x40000); uc.mem_write(0x400000, open("code.bin", "rb").read())
uc.mem_map(0x100000, 0x10000); uc.reg_write(UC_X86_REG_RBX, 0x100000)      # VPC
def hook(uc, addr, size, _):
    if addr in HANDLERS: print(hex(addr), hex(uc.mem_read(uc.reg_read(UC_X86_REG_RBX), 1)[0]))
uc.hook_add(UC_HOOK_CODE, hook, begin=0x400000, end=0x440000)
uc.emu_start(0x4011C0, 0, count=100000)
```
四种采集统一落盘成每行 `0x4011C0 op=0x12`，交 `helper.py trace-stat` 去重/热点排序/run-length；`count` 最高的 pc 通常是 dispatcher 本身（每条指令过境一次），第二梯队才是高频 handler。

## 6. 自动反汇编器：映射表驱动
```json
{"endian": "le",
 "opcodes": {
   "0x00": {"mnemonic": "push", "operands": ["reg"]},
   "0x12": {"mnemonic": "mov",  "operands": ["reg", "imm32"]},
   "0x1f": {"mnemonic": "jmp",  "operands": ["addr16"]},
   "0x30": {"mnemonic": "load", "operands": ["reg2nib"]},
   "0xff": {"mnemonic": "ret",  "operands": []}}}
```
```bash
python3 scripts/helper.py disasm ./vm.bin --map artifacts/opcodes.json --limit 40
python3 scripts/helper.py disasm ./vm.bin --map artifacts/opcodes.json --offset 0x120 --json
python3 scripts/helper.py disasm ./vm_enc.bin --map artifacts/opcodes.json --xor 5a --big-endian
```
- 宽度 = `1 + Σ operand_size`；表里给不出宽度时用相邻 handler 长度差反推上界。
- 立即数端序看 handler：`mov eax,[rbx]; mov [r15+..],eax` 是 4 字节小端；出现 `bswap`/`shl 24|16|8` 组合就是大端。
- 别名 opcode 合并成同一 mnemonic 但保留 `alias_of`，否则还原出的逻辑会缺指令。
- 未知 opcode 一律 `db 0xNN` 并计数：计数 > 0 = 表不全，先补表别往下还原。
- 解密后再解码：`--xor KEY` 与"运行时 dump 出的明文"双路交叉验证，只认一致的那一版。

## 7. 常量与校验逻辑求解
| 校验形态 | 手段 | 门限 |
| --- | --- | --- |
| 逐字节 `cmp al,imm`，顺序失败即退 | 直接读比较常量拼串 | 不需要求解器 |
| 256 字节表 + `xor`/`add`/`sub` | dump 表，Python 反算 | 表在 `.data` 里可静态读 |
| 每字节独立 | 穷举 256×N | 空间 ≤ 2^16 |
| 字节间有依赖（置换/累加/CRC 型） | 穷举 + 前缀剪枝，或 Z3 | ≤ 2^24 穷举更快，否则 Z3 |
| 循环 + 自修改 + 大量位运算 | Unicorn 块模拟当 oracle | 静态推不动、handler 段可 map |
| 用到浮点/S 盒 | 抽表做符号化表查询 | 表 ≤ 64KB 直接 dump |

```python
from z3 import BitVec, Solver, sat
xs = [BitVec("x%d" % i, 8) for i in range(32)]
s = Solver()
for i, x in enumerate(xs):
    s.add((x ^ KEYS[i]) + 0x13 == TARGET[i])   # handler 里的算式逐条搬过来，8 位自动回绕
print(s.check(), s.model() if s.check() == sat else "")
```
求解前先做一件事：还原出的伪代码跑一组已知输入，**与样本真实输出逐字节比对**。对不上就别上求解器，先修反汇编器——错表求出来的解是"自洽的错"。

## 8. 画布沉淀：分发器 → 表 → 还原逻辑
```python
canvas_upsert_node(node_id="vm_dispatch_4011C0", title="VM 分发器 vm_dispatch", kind="analysis",
    summary="fetch VPC 字节 → 表 0x404060 取 8 字节绝对地址 → jmp；48 项，无边界检查。",
    parent_ids=["bin_401000"], edge_label="leads_to",
    original_name="sub_4011C0", semantic_name="vm_dispatch", address="0x4011C0",
    raw_pseudocode="v5 = *(_BYTE *)(a1 + 8); v6 = qword_404060[v5]; __asm { jmp v6 }",
    cleaned_code="op = *vpc++; goto *handler_tbl[op];", raw_asm="0F B6 03   movzx eax, byte ptr [rbx]",
    extracted_data=[{"label": "opcode_count", "value": "48"},
                    {"label": "table", "value": "0x404060", "note": "abs64，无 NULL 项"}],
    evidence_path="artifacts/dispatcher_4011C0.txt")

canvas_upsert_node(node_id="vm_opmap_404060", title="Opcode 映射表（48 项）", kind="data",
    summary="opcode→handler 地址→操作数宽度；3 个别名，0 个空洞。",
    parent_ids=["vm_dispatch_4011C0"], edge_label="extracts",
    original_name="qword_404060", semantic_name="opcode_map", address="0x404060",
    raw_asm="E0 12 40 00 00 00 00 00", extracted_data=[{"label": "entry_0x12", "value": "0x4015C0"}],
    evidence_path="artifacts/opcodes.json")

canvas_group_nodes(group_id="grp_vm_core", title="VM 核心：分发器 + 表 + 还原逻辑",
    summary="dispatcher 取址 → 表解析；还原出的校验节点建好后并入同一 group。",
    member_ids=["vm_dispatch_4011C0", "vm_opmap_404060"],
    parent_ids=["bin_401000"], collapsed_default=True)
```
| 轨道 | 字段 | 给谁看 |
| --- | --- | --- |
| 原名 | `original_name` + `raw_pseudocode` | Agent 复查，防信息丢失 |
| 语义名 | `semantic_name` + `cleaned_code` | 人 review，一眼看懂意图 |
| 指令级 | `raw_asm` | 对地址、对字节、对 trace 的 pc |

`edge_label` 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes`：表用 `extracts`，还原出的业务用 `leads_to`，key 用 `decrypts`，校验成败用 `verifies`/`refutes`。48 条 handler 折叠进 `vm_opmap_404060`，画布只留主链。

## 9. 验收清单
- [ ] `helper.py disasm` 的 `unknown` 计数 = 0，且 `count` = 表项数（别名已说明）
- [ ] 至少 5 条指令流人工核对过：原始字节边界 ↔ 反汇编行 ↔ trace 的 `0x.. op=0x..` 三者对齐
- [ ] 变长结论有两条证据：相邻 handler 长度差 + trace 的 run 长度分布
- [ ] 每个 handler 有 `semantic_name`，未用到的显式标 `unused`
- [ ] VPC/VSP/VRegs 的字段地址写进 `extracted_data`，不写"大概在栈上"
- [ ] 校验常量/表是从二进制 dump 的十六进制，不是手敲字符串
- [ ] 还原伪代码跑一组输入，输出与样本实际输出逐字节一致
- [ ] 画布上 `dispatcher →(extracts) opcode 表 →(leads_to) 还原逻辑` 一条链可点开，证据路径可追
