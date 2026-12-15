# 完整推演：魔改 UPX + 二次 SMC + 双时间源反调试

样本：`D:\ctf\packed.exe`（PE32+/x64，sha256 `9f2c4e...a71d`），目标是从壳里拿到 `real_main` 并说清它做了什么。
所有 `canvas_*` 调用都是可直接复制的参数形态；`node_id` 用语义前缀，别用随机串。

## Step 0 判型：先看数据再动工具

```text
$ python3 scripts/helper.py scan ./packed.exe --json
format=pe/x64  base=0x140000000  ep=0x2a1c0 (.upx1)  size_of_image=0x3a000
.upx0  va=0x1000   raw=0       ent=0.0    -X     <- 壳占位，磁盘上全是 0
.upx1  va=0x27000  raw=73728   ent=7.87   WX     <- 壳本体，可写可执行
.rdata va=0x39000  raw=14848   ent=4.12   --
packers   : UPX, UPX0, UPX1
imports   : 9  (LoadLibraryA, GetProcAddress, VirtualProtect, IsDebuggerPresent,
               NtQueryInformationProcess, QueryPerformanceCounter, GetTickCount64)
rdtsc=0F31 x4   int3(CC) x212
verdict   : probably-upx, packed-or-encrypted, wx-section, windows-antidbg, rdtsc-timing
```

```python
canvas_upsert_node(
    node_id="sample_packed_9f2c",
    title="样本根 packed.exe",
    summary="PE32+/x64，EP 在 WX 的 .upx1；.upx0 磁盘全 0，导入表 9 条全是壳桩；rdtsc 4 处。",
    kind="entity",
    original_name="packed.exe",
    address="0x140000000",
    extracted_data=[
        {"label": "sha256", "value": "9f2c4e...a71d"},
        {"label": "EP", "value": "0x14002A1C0", "note": "RVA 0x2A1C0，落在 .upx1"},
        {"label": "ImageBase", "value": "0x140000000"},
        {"label": "目标节", "value": ".upx0 @ RVA 0x1000, vsize 0x26000", "note": "dump 后要按 vsize 取"},
    ],
    evidence_path="artifacts/scan.json",
)
```

## Step 1 先试标准路：改回 UPX! 签名仍失败 → 说明还有第二层

```text
$ python3 scripts/helper.py patch --file ./packed.exe --offset 0x2a150 --hex 55505821 --json
$ upx -d --force -o packed.upx.exe ./packed.exe
Ultimate Packer for eXecutables
CantUnpackException: file is modified/hacked/protected; take care!!!
```

结论：签名只是幌子，`.upx1` 里还有一层自研 SMC。**别在 `upx -d` 上磨**，直接静态拆壳头。

```python
canvas_upsert_node(
    node_id="note_upx_sig_only",
    title="UPX! 签名是幌子",
    summary="patch 55505821 后 upx -d --force 仍报 file is modified/hacked/protected，"
            "说明压缩流不完整，明文由第二层 SMC 生成。",
    kind="finding",
    parent_ids=["sample_packed_9f2c"],
    edge_label="refutes",
    extracted_data=[{"label": "upx 错误", "value": "CantUnpackException: file is modified/hacked/protected"}],
    evidence_path="artifacts/upx_d_fail.log",
)
```

## Step 2 静态拆壳头（re-mcp），把四个锚点钉住

```python
get_metadata()                        # imagebase=0x140000000, arch=x86_64
get_entry_points()                    # 0x14002A1C0
decompile_function(0x14002A1C0)       # 壳头：call $+5 / pop rbx → delta → 解密循环
get_imports()                         # 9 条壳桩
get_xrefs_to(0x14002A340)             # 解密循环被壳头唯一引用
rename_function(0x14002A1C0, "packer_stub")
set_comment(0x14002A340, "SMC: movzx eax,[rsi+rcx]; xor al,0x5A; rol al,3; mov [rdi+rcx],al")
```

```python
canvas_upsert_node(
    node_id="stub_14002A1C0",
    title="壳头 packer_stub",
    summary="GetPC 取基址 → 算 delta → 对 .upx0 逐字节解密 → VirtualProtect(.upx0, RWX) → 跳 OEP。",
    kind="analysis",
    parent_ids=["sample_packed_9f2c"],
    edge_label="calls",
    original_name="sub_14002A1C0",
    semantic_name="packer_stub",
    address="0x14002A1C0",
    raw_pseudocode="v3 = sub_14002A1C0(); ... for ( i = 0; i < 0x26000; ++i ) *(_BYTE *)(delta + i) ^= 0x5A;",
    cleaned_code=(
        "base = getpc();\n"
        "text = base + 0x1000;                       // .upx0\n"
        "for (i = 0; i < 0x26000; ++i)\n"
        "    text[i] = ror8(text[i] ^ 0x5A, 3);       // 与 0x14002A340 的循环逐一对应\n"
        "VirtualProtect(text, 0x26000, PAGE_EXECUTE_READWRITE, &old);\n"
        "goto text + 0x2A0;                          // → OEP 0x1400012A0"
    ),
    raw_asm="48 8D 1D 00 00 00 00   lea rbx,[rip+0]\nE8 00 00 00 00            call $+5\n5F                        pop rdi",
    extracted_data=[
        {"label": "getpc", "value": "0x14002A1C6", "note": "call $+5; pop rdi"},
        {"label": "delta", "value": "0x1000 - 0x2A0", "note": "[rbx+imm] 的 imm 已按此校正"},
        {"label": "解密循环", "value": "0x14002A340", "note": "for i < 0x26000"},
        {"label": "protect 调用", "value": "0x14002A3A1", "note": "PAGE_EXECUTE_READWRITE=0x40"},
    ],
    evidence_path="artifacts/re-mcp/stub_decompile.json",
)
```

## Step 3 SMC 求解：让样本自己解，别手推 0x26000 次

```text
$ python3 unicorn_smc.py ./packed.exe 0x2a1c0 8000000
OEP: 0x1400012a0 | 映像: ./packed.exe.smc.bin
$ python3 scripts/helper.py patch --file ./packed.exe --offset 0x400 --hex <解出的前若干字节>
```

Unicorn 停止点就是 OEP：执行流第一次踏进"刚被写过的页"（`.upx0`）且不在壳头页内 → 说明解密完成并跳进去了。这一步的产物是**可静态分析的明文节**，也是 Step 4 动态结果的交叉验证基准。

```python
canvas_upsert_node(
    node_id="smc_plain_upx0",
    title=".upx0 明文（Unicorn 解出）",
    summary="解密后 .upx0 指令密度 0.31、首条指令与 DetectOEP 候选完全一致，确认 OEP=0x1400012A0。",
    kind="data",
    parent_ids=["stub_14002A1C0"],
    edge_label="decrypts",
    extracted_data=[
        {"label": "OEP", "value": "0x1400012A0"},
        {"label": "明文节 sha256", "value": "c1b9...7f02"},
        {"label": "解密式", "value": "pt[i] = ror8(ct[i] ^ 0x5A, 3)"},
    ],
    evidence_path="artifacts/packed.exe.smc.bin",
)
```

## Step 4 切动态：SMC 走通了才需要动调，动调只为 IAT

静态能解密 ≠ 能跑通，因为 `.upx0` 里 32 条 IAT 槽在磁盘上是 0（`helper scan` 的 `imports=9` 是壳桩）。IAT 只存在于"跑起来以后"的内存里，所以必须 dump。

```text
LoadBinary(path="C:\\work\\packed.exe", args="", current_dir="C:\\work")
GetAllRegisters()                       # RSP=0x12FFB0，记下来做堆栈平衡法
run() ; WaitForPause(timeout_ms=5000)   # 停在 EP 0x14002A1C0
DetectOEP()                             # ["0x1400012A0", "0x1400011F0"]
SetHardwareBreakpoint(address="0x140001000", type="write", size=1)
run() ; WaitForPause()                  # 反复命中 → 写入风暴在 0x14002A340 解密循环内
```

`0x1400011F0` 被证伪：反编译发现它是 CRT 的 `__scrt_common_main_seh` 前置桩，位于真实入口之前，且 `DetectOEP` 的启发式把它当成了"首个可执行块"。留痕，别删。

```python
canvas_upsert_node(
    node_id="refute_1400011F0",
    title="DetectOEP 第 2 候选被证伪",
    summary="0x1400011F0 是 CRT 前置桩，位于真实入口之前；拿它当 OEP 会导致 IAT 全空。",
    kind="finding",
    parent_ids=["sample_packed_9f2c"],
    edge_label="refutes",
    extracted_data=[{"label": "证据", "value": "decompile_function(0x1400011F0) 头部为 __scrt_common_main_seh thunk"}],
    evidence_path="artifacts/detectoep.json",
)
```

## Step 5 过反调试：不过这一关，`run` 后 5 秒内进程就没了

`run` 之前在 Frida 里挂好（`-f` 先挂再跑），否则壳在第一轮 `NtQueryInformationProcess(ProcessDebugPort)` 就 `ExitProcess`：

```text
$ frida -f C:\work\packed.exe -l win_antidbg.js        # IsDebuggerPresent / CheckRemote /
                                                        # NtQueryInformationProcess(7,1E,1F) / NtSetInformationThread
$ x64dbg-mcp: FindPattern("0F 31")                      # → 0x14002A9F1, 0x14002AA30, 0x14002AA7C, 0x14002AAC4
$ x64dbg-mcp: Assemble(address="0x14002A9F5", instruction="nop;nop")   # rdtsc 后的短跳 jcc 打掉
```

```python
canvas_upsert_node(
    node_id="cap_win_antidbg",
    title="Windows 反调试绕过（先挂再跑）",
    summary="IsDebuggerPresent/CheckRemoteDebuggerPresent 假返回；NQIP 的 7/0x1E 清零、0x1F 置 1；"
            "NtSetInformationThread 吞掉 ThreadHideFromDebugger；QPC 假化后 rdtsc 阈值的 4 处 jcc 打 90 90。",
    kind="capability",
    parent_ids=["sample_packed_9f2c"],
    edge_label="leads_to",
    extracted_data=[
        {"label": "rdtsc 阈值", "value": "0x3E8", "note": "delta > 1000 即判调试"},
        {"label": "jcc 补丁点", "value": "0x14002A9F5, 0x14002AA34, 0x14002AA80, 0x14002AAC8"},
        {"label": "Frida 脚本", "value": "win_antidbg.js"},
    ],
    evidence_path="artifacts/frida_antidbg.log",
)
```

## Step 6 dump + 回灌：把 32 条 IAT 槽修回来

```text
DumpModule(base="0x140000000", path="C:\\work\\packed.dump.exe")
GetCallStack()                          # 存档：确认停在 OEP 而不是壳循环里
ReadMemory(address="0x1400012A0", size=16)   # 已是真实指令，不是壳字节
```

```python
get_metadata()                          # dump 的 imagebase 与静态一致 → delta = 0
list_functions()                        # .upx0 现在出函数了
decompile_function(0x1400012A0) ; rename_function(0x1400012A0, "real_main")
get_xrefs_to(0x1400012A0)               # 3 条：入口、TLS callback、WinMain 包装
get_imports()                           # 32 条，全部落在 kernel32/user32/msvcrt 范围内
```

```python
canvas_upsert_node(
    node_id="oep_1400012A0",
    title="OEP → real_main",
    summary="dump 后 real_main 可读：先做单实例互斥，再读 .rdata 里的 48 字节密文，"
            "用 rdtsc 混入的时间戳做 key 校验，失败直接 ExitProcess。",
    kind="analysis",
    parent_ids=["cap_win_antidbg"],
    edge_label="leads_to",
    original_name="sub_1400012A0",
    semantic_name="real_main",
    address="0x1400012A0",
    raw_pseudocode="sub_1400012A0: if ( !CreateMutexA(0,0,\"OnlyOne\") ) return 0; ... sub_140002F10(v5, 0x30);",
    cleaned_code=(
        "BOOL real_main() {\n"
        "    if (!CreateMutexA(NULL, FALSE, \"OnlyOne\")) return FALSE;\n"
        "    blob = (uint8_t*)0x140039100;                 // .rdata 48 字节\n"
        "    key  = check_blob(blob, 48);                  // 内部混入 rdtsc 低位\n"
        "    return key != 0 ? run_ui() : ExitProcess(1);\n"
        "}"
    ),
    extracted_data=[
        {"label": "IAT 条目", "value": "32", "note": "dump 前 9 条壳桩"},
        {"label": "密文位置", "value": "0x140039100 / 48B"},
        {"label": "互斥体名", "value": "OnlyOne"},
    ],
    evidence_path="artifacts/re-mcp/real_main.json",
)
```

## Step 7 收敛：局部子图 → 一条「脱壳链」大节点

```python
canvas_group_nodes(
    group_id="grp_unpack_chain",
    title="脱壳链（判型 → 壳头 → SMC → OEP → IAT）",
    summary="四步可复现：helper.py scan 判型 → re-mcp 钉四个锚点 → Unicorn 解出 .upx0 明文 "
            "→ Frida 过反调试后 DetectOEP/DumpModule 拿已填 IAT → 回灌 re-mcp。",
    member_ids=["stub_14002A1C0", "smc_plain_upx0", "cap_win_antidbg", "oep_1400012A0"],
    parent_ids=["sample_packed_9f2c"],
    collapsed_default=True,
)
```

收敛后画布上只剩三层：`样本根` → `脱壳链`（折叠）→ `real_main`（展开，带 cleaned_code）。人要改 Hint 时直接对着 `real_main` 的 `extracted_data` 说话即可，比如"`check_blob` 里 rdtsc 只取低 8 位，直接爆破 256 次"。

## Step 8 留一个可交互的卡点节点

```python
canvas_upsert_node(
    node_id="blk_check_blob",
    title="卡点：check_blob 的 key 混合方式未定",
    summary="已确认 key 由 rdtsc 低 8 位 + 固定串混合，但 mix 顺序有三种可能，缺一次动调取样。",
    kind="finding",
    parent_ids=["oep_1400012A0"],
    edge_label="leads_to",
    extracted_data=[
        {"label": "候选 1", "value": "key = (t & 0xFF) ^ 0x5A"},
        {"label": "候选 2", "value": "key = rol8(t & 0xFF, 3) ^ 0x5A"},
        {"label": "验证手段", "value": "x64dbg 在 0x1400013C8 下断，ReadMemory 取 RDX 指向的 48B 明文"},
    ],
)
```

## 复盘：时间线与错路

| 阶段 | 耗时 | 结论 |
| --- | --- | --- |
| 判型 + 试 upx -d | 6 min | 签名是幌子，转静态拆壳头 |
| re-mcp 壳头 + 四锚点 | 11 min | 一次反编译就够，别逐条追汇编 |
| Unicorn 解 SMC | 9 min | 直接拿到明文节，省掉两小时手推 |
| Frida 反调试 + rdtsc 补丁 | 14 min | 必须先挂再跑，attach 必死 |
| DetectOEP/DumpModule + 回灌 | 12 min | delta=0，IAT 32 条一次对齐 |

错路记录（写进画布，别写进脑子）：`upx -d` 磨了 6 分钟；把 `0x1400011F0` 当 OEP 反编译了 10 分钟；先用 attach 模式跑 Frida 导致进程秒退 2 次。
