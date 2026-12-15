# 自定义 VM 与虚拟化字节码逆向 · 核查清单

## 0. 三条命令定性质

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 判编码形态 | `python3 scripts/helper.py stat ./vm.bin --top 12 --json` | `guess.layout`、`low40_ratio`、`filler`、`body_length` |
| 找间接分发 | `objdump -d --start-address=0x401000 --stop-address=0x401400 ./vm_runner` → 搜 `jmp rax` / `jmp QWORD PTR [..+rax*8]` | 跳转目标的来源表地址 |
| 首次解码 | `python3 scripts/helper.py disasm ./vm.bin --map opcodes.json --limit 40` | `unknown` 计数是否 0、地址是否落在指令边界 |

`stat` 的 `guess` 三档含义：`variable-length`（变长，opcode 密集在 0..0x3f）、`fixed-width-or-packed`（定长或 4bit 打包）、`encrypted-or-compressed`（先解密再统计）。`width_hints` 的 `lead/rest` 熵差 ≥ 0.35 才算证据，变长时宽度切片会漂移，不作为铁证。

## 1. dispatcher 形态对照（都能落到一条可复现命令）

| 形态 | 静态证据 | 动作 | 判读 |
| --- | --- | --- | --- |
| `switch` 跳表 | `jpt_4011C0` + `switch ( *v_x )` | `get_xrefs_to(jpt)` → 读表项 | 表项是 4 字节相对偏移，项 = 目标 − 表基址 |
| 绝对指针表 | `jmp ds:off_404060[rax*8]` | `get_xrefs_to(0x404060)` | 表项就是 handler 绝对地址 |
| 链式 handler | 尾部同一段 `movzx/inc/jmp [tbl+rax*8]` | `disassemble_function` 看尾 16 字节 | 表在公共后缀里，没有中心函数 |
| threaded | handler 尾 `jmp 0x4015C0` 常量 | 逐个 handler 记目标，建有向图 | 图的节点序 = opcode 序 |

反查三连：`get_xrefs_to(表)`（谁读表）→ `get_callers(dispatcher)`（谁调分发器）→ `get_callees(dispatcher)`（返回空属正常，间接调用 IDA 看不见）。

## 2. 虚拟上下文字段判定（断点表达式直接可用）

| 字段 | gdb 表达式 | 期望现象 |
| --- | --- | --- |
| VPC | `p/x $rbx` + `x/8bx $rbx` | 每次 fetch 前移 1（字节流）/2/4；全流程不回退 |
| VSP | `p/x $r12 $r13` | `r12` 固定为栈基，`r13` 随 push/pop 加减 1 |
| VRegs | `p/x $r14` + `x/16gx $r14` | 定 stride；`[r14+idx*4]` 或 `*8` |
| flags | `p/x *(unsigned int*)($r15+0x20)` | cmp 后立即被 `setcc` 写入 |
| key | `x/16bx *(void**)($r15+0x28)` | 每字节消费一次 → rolling-xor |

## 3. re-mcp（IDA 9.3）VM 场景高频调用

| 目的 | 调用 | 备注 |
| --- | --- | --- |
| 元信息 | `get_metadata()` | imagebase / PIE，之后一律按 RVA 记账 |
| 反编译 | `decompile_function(handler)` | 失败退 `disassemble_function(handler)`，只取前 20 条 |
| 交叉引用 | `get_xrefs_to(0x404060)` | 表通常只有 dispatcher 一处引用 |
| 调用关系 | `get_callers(f)` / `get_callees(f)` | 两层够，别递归到底 |
| 注释回填 | `set_comment(handler, "op=0x12 mov reg,imm32")` | 表项语义写在 handler 头，重开 IDB 也在 |
| 建结构 | 对 `vm_ctx` 建结构体并 `set_function_prototype` | 伪代码里 `+0x00/+0x08` 会变成字段名，可读性翻倍 |
| 导表 | `get_bytes(0x404060, 48*8, 1)` | 取原始字节，自己按端序解，比读指针项稳 |

ReVa v7.3.2 是**短横线**命名（符号清单 `get-symbols`），反编译/XREF/调用图/重命名各有对应短横线工具，逐个用 `tools/list` 对名，不要按 IDA 的下划线硬凑。

## 4. 四种 trace 采集的环境差异

| 采集 | 前置 | 优点 | 坑 |
| --- | --- | --- | --- |
| gdb `dprintf` | kali-mcp / 本地 gdb | 一行落盘，最省事 | ASLR 未关时地址漂移 → `set disable-randomization on` |
| gdb `break`+`commands` | 同上 | 可加条件、可打多寄存器 | 每条断点都会暂停，样本量上万时慢 |
| x64dbg-mcp | Windows 样本 | `ReadMemory` 直接看 VPC 指向的字节 | 软件断点写 `0xCC`，扫自身代码的样本会抓；`WaitForPause` 超时先看 RIP |
| Frida + Stalker | 能注入 | 跨平台、可动态开关 | Stalker 必须限事件，VM 每秒百万级 block |
| Unicorn | 有代码段 dump | 不需要进程、绕开反调试 | 需要自己 map 段与栈，外部调用要打桩 |

## 5. opcode 映射表 schema（`helper.py disasm --map` 的输入）

| 键 | 类型 | 说明 |
| --- | --- | --- |
| `opcodes` | object | `{ "0x12": {mnemonic, operands} }`；键接受 `"0x12"` / `"18"` / `12` |
| `mnemonic` | string | 也允许整条值是字符串（等价无操作数） |
| `operands` | array | 元素是类型名或 `{type: ...}`；顺序即解码顺序 |
| `endian` | string | `le`（默认）/ `be`，可被 `--big-endian` 覆盖 |

操作数类型 → 宽度：`u8/u16/u32/u64`=1/2/4/8、`s8/s16/s32` 有符号、`disp8/16/32` 相对位移（`+N/-N`）、`addr8/16/32/64` 代码地址（渲染 `@0x..`）、`reg`=1 渲染 `vN`、`reg2nib`=1 字节拆两个 4bit 寄存器。

## 6. trace 行格式（`helper.py trace-stat` 的输入）

| 写法 | 是否支持 | 备注 |
| --- | --- | --- |
| `0x4011C0 op=0x12` | ✅ | 推荐格式，gdb `dprintf` 直接出 |
| `pc=0x4011C0 opcode=18` | ✅ | 标签式，十进制也吃 |
| `0x4011C0 0x12` | ✅ | 裸两列 |
| `[0x4011C0] op=0x12` | ✅ | 带括号 |
| `RIP=0x4011c0 OP=0x12` | ✅ | 大小写不敏感 |
| `# 注释` / 无数字行 | 跳过并计入 `skipped` | 不参与统计 |

输出字段里直接可用的四个：`hot_handlers`（按 pc 计数排序，第一名通常是 dispatcher 本身）、`runs.max`（最长连续同 opcode，用来发现断点漏采或循环体）、`duplicate_pairs`（同一 `(pc,op)` 重复次数）、`top_transitions`（相邻 opcode 对，用来反推指令长度分布）。

## 7. 画布字段规范（VM 场景）

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀 + 地址：`vm_dispatch_4011C0`、`vm_opmap_404060` |
| `kind` | 是 | dispatcher/handler 用 `analysis`，表与 key 用 `data`，样本用 `entity`，绕过能力用 `capability`，卡点用 `finding` |
| `original_name` | 函数必填 | IDA 原名 `sub_4011C0` |
| `semantic_name` | 函数必填 | `vm_dispatch` / `op_mov_imm` |
| `address` | 是 | 绝对地址；PIE 标 RVA |
| `raw_pseudocode` | 建议 | IDA 原样，保真 |
| `cleaned_code` | 建议 | 整理版（`op = *vpc++; goto *tbl[op];`） |
| `raw_asm` | 建议 | 关键 1~2 条指令字节，用于对地址 |
| `extracted_data` | 有事实就填 | `[{label, value, note?}]`：表项数、key、字段偏移 |
| `edge_label` | 有父节点时必填 | 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes` |
| `evidence_path` | 建议 | `artifacts/opcodes.json`、`artifacts/trace.txt` |

`canvas_group_nodes` 的 `member_ids` 里必须全是已存在的 `node_id`；`collapsed_default=True` 收敛后画布只留主链。

## 8. 误报与坑（VM 专属）

- **变长指令错位一格**：trace 里 opcode 序列与静态表整体偏移，通常是某个 handler 漏算一个操作数字节 → 用 `runs` 与相邻 handler 长度差交叉验证，别改输入猜。
- **别名 opcode 被当新指令**：两个 opcode 指向同一 handler，还原逻辑时会多出无意义分支 → 合并后保留 `alias_of`。
- **表里 NULL 项**：不是漏项，是非法 opcode 的陷阱分支，校验失败常走到这里 → 下断确认。
- **handler 长度含对齐 padding**：`int3`/`nop` 填充会让长度差偏大 → 取"最后一条真实指令末尾"再算。
- **rolling-xor 的 key 随指令推进**：单字节 `--xor 5a` 只能验证首位，多字节 key 要写 Python 循环逐字节试。
- **IDA 把表当数据**：jpt 未识别时反编译出现 `JUMPOUT` → 手工建结构或 `create_insn` 后再反编译。
- **trace 里 pc 突然落到堆/栈**：VM 栈溢出或 handler 里执行了自解密 shellcode，先看 `vmmap`/`ReadMemory` 确认段属性。
- **count 最高 pc 不是 dispatcher**：说明部分 handler 内联了下一级 fetch（threaded），热点排名第二的才是主分发器。

## 9. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/vm_stat.json` | `stat` 原始输出：熵、频率、gram、layout 猜测 |
| `artifacts/opcodes.json` | opcode→handler→操作数宽度→别名（交付物本体） |
| `artifacts/disasm.json` | `disasm --json`：指令数组 + `unknown` 统计 |
| `artifacts/trace.txt` | gdb/x64dbg/Frida 原始 trace，每行 `0x.. op=0x..` |
| `artifacts/trace_stat.json` | `trace-stat --json`：热点、run、转移对 |
| 画布 | `dispatcher →(extracts) opcode 表 →(leads_to) 还原逻辑`，key 走 `decrypts`，校验走 `verifies` |
