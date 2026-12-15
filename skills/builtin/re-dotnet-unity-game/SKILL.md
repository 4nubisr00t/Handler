---
name: re-dotnet-unity-game
title: ".NET/C#、Unity Mono/IL2CPP 与游戏客户端内存逆向"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [dotnet, il2cpp, unity, mono, assembly-csharp, il2cppdumper, game, 内存, pointer]
summary: "先用 DD[14]/GameAssembly/global-metadata magic 三分法把运行时钉死，再把 Il2CppDumper 的 script.json 按 imagebase delta 平移回灌成函数名，最后用动态指针链静态化 + 硬件写断点把金币写入点落成 module+RVA 并 patch；判型错一格，后面全是幻觉。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 IL2CPP 手游目录跑 helper.py detect --json 判出 unity-il2cpp/il2cpp_version=29，Il2CppDumper 回灌后 query-il2cpp --grep coin 命中 4 个方法，x64dbg 硬件写断点确认 RVA 0x2F1A4C0 的 AddCoin 就是金币写入点"
  - "Mono 端游：Managed/Assembly-CSharp.dll 里 PlayerPrefs.SetInt 存档，反算 xor+base64 得到金币，patch 掉 Assembly-CSharp 哈希自检后改档成功"
---

# .NET/C#、Unity Mono/IL2CPP 与游戏客户端内存逆向 (`re-dotnet-unity-game`)

> 一句话：**运行时类型钉不死，地址就没有意义**。.NET 有 IL、Mono 有 IL、IL2CPP 只有 AOT 代码，三条路的地址口径完全不同，先判型再动手。

## 0. 30 秒判型：先让脚本说话
```bash
python scripts/helper.py detect "<GameDir>" --json | tee artifacts/detect.json
python scripts/helper.py detect GameAssembly.dll --json
python scripts/helper.py detect app.apk --json          # Android 包直接读 lib/*/libil2cpp.so 与 metadata
```
| 形态 | 硬证据（缺一不算） | `detect` 输出 |
| --- | --- | --- |
| 标准 .NET | PE `DataDirectory[14]` rva/size 非 0、COR20 `cb≥0x48`、导入 `mscoree.dll` | `verdict=dotnet` `is_dotnet=true` |
| Unity Mono | `*_Data/Managed/Assembly-CSharp.dll` + `mscorlib.dll`、`mono-2.0-bdwgc.dll` / `libmonobdwgc-2.0.so` | `verdict=unity-mono` |
| Unity IL2CPP | `GameAssembly.dll` / `libil2cpp.so` + `*_Data/il2cpp_data/Metadata/global-metadata.dat`（magic `AF 1B B1 FA`，紧跟小端版本 24/27/29/31） | `verdict=unity-il2cpp` `il2cpp_version=29` |
| 原生 | 无 CLR 头、无 Unity 标记 | `verdict=native` |

`detect` 的 `next_actions` 是按判型分支生成的命令清单，直接照着跑，别自己发明顺序。

## 1. 判定顺序：五步写死，跳步必错
1. 见 `GameAssembly.dll` 或 `libil2cpp.so` → IL2CPP，**到此为止**，不再看别的。
2. 见 `global-metadata.dat` 且 magic 正确 → IL2CPP（APK 里 `lib/arm64-v8a/libil2cpp.so` 同判）。
3. 只有 `Managed/` + `Assembly-CSharp.dll` + `mscorlib.dll` → Mono。
4. 单文件 `DD[14]` 非 0 → 标准 .NET。
5. 全无 → native，转 `objdump`/`re-mcp` 走原生路线。

| 误判点 | 真实现象 | 正确读法 |
| --- | --- | --- |
| 有 `Assembly-CSharp.dll` 就判 Mono | IL2CPP 空心包常残留一个 0 字节/空壳 dll（stripped 后没删） | 以 `GameAssembly`/`libil2cpp` + `global-metadata.dat` 为准；`detect` 会在 `warnings` 里点名此冲突 |
| `global-metadata.dat` magic 不对 | 魔改包整体换头或 xor；也可能只是版本被改 | 先看 **实际前 4 字节**（`metadata.actual_first4`），再决定是解密还是换判 |
| 只见 `UnityPlayer.dll` / `libunity.so` | 那是引擎运行时，Mono 与 IL2CPP 都有 | 继续找 `GameAssembly`，找到即 IL2CPP |
| 混淆包 COR20 `cb<0x48` | 头被裁过，字段仍按固定偏移排 | 按偏移硬读 `flags`/`EntryPointToken`，不要信 `cb` |

## 2. 标准 .NET：从 COR20 走到 Main
```
cb u32 | major u16 | minor u16 | MetaData(dir 8) | Flags u32 | EntryPointToken u32 | Resources(8) | StrongName(8)
```
- `EntryPointToken = 0x0600xxxx` 是 **MethodDef token**（`0x06<<24 | row`）→ dnSpy 里定位 `Main`。
- `Flags & 0x00000010`（NATIVEENTRYPOINT）时该字段是 **RVA 不是 token**，直接按地址跳。
- `Flags & 0x00000001`（ILONLY）缺失 + 有 `mscoree.dll` 导入 → loader 桩壳，真托管头运行时才解开。
- 反编译入口：`dnSpy` → `Assembly Explorer` → 按 token 找行号，或直接搜 `static void Main`。

## 3. Unity Mono：程序集即源码
| 路径 | 内容 |
| --- | --- |
| `<Game>_Data/Managed/Assembly-CSharp.dll` | 游戏业务代码（首选目标） |
| `<Game>_Data/Managed/Assembly-CSharp-firstpass.dll` | `Plugins/` 下的第三方/热更代码 |
| `<Game>_Data/Managed/mscorlib.dll` | 基础库，用来看 Unity 版本对应的 BCL 差异 |
| `MonoBleedingEdge/`、`lib/arm64-v8a/libmonobdwgc-2.0.so` | Mono 运行时本体（找 GC/反射注册表时用） |
```bash
grep -a -o -E 'PlayerPrefs|SetInt|SetFloat|SetString|SaveData|LoadData' \
  "<Game>_Data/Managed/Assembly-CSharp.dll" | sort | uniq -c | sort -rn
```
dnSpy 里从 `MonoBehaviour` 子类往下点，比搜字符串快：字段布局直接可读，**Mono 下不要去猜偏移**。
`Managed/` 下 dll 全是几十字节的壳 → 实际是 IL2CPP，回第 1 步。

## 4. Unity IL2CPP：Il2CppDumper 回灌
```bash
Il2CppDumper.exe GameAssembly.dll "<Game>_Data/il2cpp_data/Metadata/global-metadata.dat" out/
# 产物三件套：out/dump.cs（结构速查）、out/script.json（地址表）、out/il2cpp.h（IDA 结构体）
```
`script.json` 的方法表就是回灌的唯一权威：
```json
{"ScriptMethod": [
   {"Address": 49489344, "Name": "AddCoin", "Signature": "void AddCoin(int)", "TypeName": "Game.CoinMgr"},
   {"Address": "0x2F34E20", "Name": "GetCoin", "Signature": "int GetCoin()", "TypeName": "Game.CoinMgr"}],
 "ScriptString": [], "ScriptMetadata": [], "ScriptMetadataMethod": []}
```
```bash
python scripts/helper.py query-il2cpp out/script.json --grep coin --json
python scripts/helper.py query-il2cpp out/script.json --type "CoinMgr" --limit 50
```
**delta 平移**（这一步错，全盘地址错）：`script.json` 的 `Address` 是 dump 时的 VA，运行时基址随 ASLR 变。
`delta = 运行时模块基址 - get_metadata() 报的 imagebase`，所有地址统一 `+delta`；`imagebase` 为 0 时 `delta` 就是当前模块基址。
校验 delta 只需一条：在 x64dbg 里看该地址的字节，与 `dump.cs` 对应方法的函数体特征（前 8 字节）一致。

```python
# re-mcp：批量回灌名字，重名带序号，避免 IDA 自动加后缀后对不回去
meta = get_metadata(); base = meta["imagebase"]; delta = runtime_mod_base - base
for m in methods:                                    # methods 来自 script.json
    ea = m["Address"] + delta
    if ea <= 0: continue                             # 0/越界 = 抽象方法或泛型占位，跳过
    rename_function(ea, "%s::%s" % (m["TypeName"], m["Name"]))
```
- `il2cpp.h` 走 `File → Script file`（或 Local Types 粘贴）载入，之后 `Il2CppObject`/`Il2CppString` 的字段名出现在伪代码里，`+0x18` 不再是魔法数。
- 只回灌 `Address` 落在 `.text` 的条目；`ScriptString` 给的是字符串字面量地址，用来反查 UI 文案 → 反推类名。
- 结构体恢复后，`re-mcp` 的 `decompile_function` 输出可读性翻倍；没恢复结构体就别急着读伪代码。

## 5. 客户端保护：四种存档与两类自检
| 形态 | 特征代码 | 破法 |
| --- | --- | --- |
| PlayerPrefs / 存档 xor+base64 | `Convert.ToBase64String` + 循环 `^ key[i%n]` | 拿到 key 后 Python 反算，或直接调 `GetInt` 的返回值 |
| 浮点常量异或 | `float f = BitConverter.ToSingle(x ^ 0x9E3779B9)` 一类 | CE 改搜 **int 位模式**，别搜 float |
| double 拆两段 | `DoubleToInt64Bits` → 高低 32 位分两个 int 存 | 两个 key 拼回 8 字节再 `struct.unpack('<d')` |
| Assembly-CSharp 哈希自检 | 启动时算自身 SHA256 与内置值 `memcmp` | 改 dll 前先 NOP 比较分支，或同步改内置值 |
| 反调试 | `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` / `NtQueryInformationProcess(ProcessDebugPort=7)` | ScyllaHide 插件，或 patch 返回值为 0 |

```python
import base64, struct
raw = base64.b64decode("6jiRB0seokM=")                  # 存档里 dump 出来的字段（coins=1200）
key = b"\x5A\x3C\x91\x07"
plain = bytes(c ^ key[i % len(key)] for i, c in enumerate(raw))
coins = struct.unpack("<i", plain[:4])[0]
```
存档口径三问，答不出就别改档：**key 从哪来**（常量/文件名/机器码）、**长度是否含校验位**、**写回后是否被下次启动重算**。

## 6. 内存逆向：CE 链 → `module+RVA`
CE 扫到金币值 → "找出是什么改写了这个地址" → 得到多级指针链 `[[0x1A2B3C4D+0x10]+0x28]`，静态化：
```bash
python scripts/helper.py ptr-chain --base 0x1A2B3C4D --offsets 0x10,0x28 --module-base 0x1A000000 --json
# L1 read=0x1a2b3c4d+0x10  value=[0x1a2b3c4d+0x10]  static=[module+0x2b3c5d]
# L2 value=[[0x1a2b3c4d+0x10]+0x28]                 static=[[module+0x2b3c5d]+0x28]
```
**ASLR 是第一前提**：链首必须在模块内，`module+0xRVA` 才能跨重启复用；链尾读的是堆指针，进程一换就失效，要重扫。
```
LoadBinary(path="D:\\Game\\Game.exe", current_dir="D:\\Game")
run(); WaitForPause(timeout_ms=8000)
Evaluate(expression="GameAssembly.dll")                    # 模块基址，ASLR 每次都不同
ReadMemory(address="0x1A2B3C4D", size=0x40)                # 验证链首第一跳
SetHardwareBreakpoint(address="0x7FF6A1C3F4C0", type="write", size=4)   # 金币是 int32 → size=4
WaitForPause(timeout_ms=8000); GetAllRegisters()           # rip=写入点；rcx/rdx=对象与新值
FindPattern(module="GameAssembly.dll", pattern="00 00 80 3F")           # 1.0f 常量，定位倍率/阈值
Assemble(address="0x7FF6A1C3F4C8", instruction="nop")      # patch 掉扣减指令
```
- 写断点优先于执行断点：IL2CPP 方法体没有稳定入口，硬件写断点只在真实写入时命中，命中率就是证据。
- `GetAllRegisters` 里 `rip` 必须落在 `GameAssembly` 的 `.text` 段；落到堆/栈说明撞的是托管堆写入。
- `FindPattern` 找浮点常量比找字符串稳：`00 00 80 3F`(1.0f)、`00 00 00 40`(2.0f) 在倍率表里成片出现。
- `Assemble` 改完必须写回磁盘（patch file），只在内存里 patch 的结论重启即作废。
- 工具名以 `tools/list` 为准：不同 x64dbg-mcp 版本对 `Evaluate`/`FindPattern` 的命名与参数顺序有差异。

## 7. 画布沉淀：程序集 → 方法 → 偏移 → 验证
```python
canvas_upsert_node(node_id="asm_gameassembly", title="GameAssembly.dll（IL2CPP 主模块）", kind="entity",
    summary="68MB，.text 约 63MB；Managed/ 下只有 0 字节残留 dll → 代码全在这里。",
    original_name="GameAssembly.dll", semantic_name="il2cpp_binary", address="0x7FF6A1B00000",
    extracted_data=[{"label": "il2cpp_version", "value": "29"},
                    {"label": "module_base", "value": "0x7FF6A1B00000", "note": "ASLR，每次不同"}],
    evidence_path="artifacts/detect.json")

canvas_upsert_node(node_id="cls_coinmgr", title="Game.CoinMgr（金币持有者）", kind="analysis",
    summary="coins@+0x18 int32；AddCoin/SpendCoin 各内联一条写入桩，GetCoin 只读。",
    parent_ids=["asm_gameassembly"], edge_label="extracts",
    original_name="Game.CoinMgr::AddCoin", semantic_name="coin_mutator", address="0x7FF6A4A1A4C0",
    raw_pseudocode="this->fields.coins += amount; Game_UI_WalletView__RefreshShownCoin(0LL, 0LL);",
    cleaned_code="coins += amount; ui.refresh();",
    extracted_data=[{"label": "coins_offset", "value": "0x18"},
                    {"label": "rva", "value": "0x2f1a4c0"}],
    evidence_path="out/dump.cs")

canvas_upsert_node(node_id="data_coins_ptr_3f2c4e0", title="金币字段指针链（2 级，静态化）", kind="data",
    summary="[[module+0x3f2c4e0]+0x28] → coins；链首在 .data，链尾为托管堆指针。",
    parent_ids=["cls_coinmgr"], edge_label="extracts",
    semantic_name="coins_ptr_chain", address="0x7FF6A5A2C4D0",
    extracted_data=[{"label": "chain", "value": "[[module+0x3f2c4e0]+0x28]"},
                    {"label": "entity_rva", "value": "0x3f2c508"}],
    evidence_path="artifacts/ptr_chain.json")

canvas_upsert_node(node_id="find_coin_write_7ff6a4a1a4fc", title="金币写入点（硬件写断点命中）", kind="finding",
    summary="AddCoin+0x3C 处 mov [rcx+0x18],edx；命中 17 次，edx 与 UI 显示值相等。",
    parent_ids=["cls_coinmgr"], edge_label="verifies",
    semantic_name="coin_write_site", address="0x7FF6A4A1A4FC",
    raw_asm="89 51 18   mov dword ptr [rcx+18h], edx",
    extracted_data=[{"label": "hits", "value": "17"},
                    {"label": "patch", "value": "0x7FF6A4A1A4FC → 90 90 90"}],
    evidence_path="artifacts/x64dbg_hwbp.txt")

canvas_group_nodes(group_id="grp_coin_chain", title="金币链：判型 → 回灌 → 指针 → 写入点",
    summary="一条链可点开；被推翻的 Mono 假设单独收进负例组，避免重走。",
    member_ids=["asm_gameassembly", "cls_coinmgr", "data_coins_ptr_3f2c4e0",
                "find_coin_write_7ff6a4a1a4fc"],
    parent_ids=["asm_gameassembly"], collapsed_default=True)
```
| 轨道 | 字段 | 用途 |
| --- | --- | --- |
| 结构 | `original_name` + `raw_pseudocode` | 复查时不丢原始信息 |
| 语义 | `semantic_name` + `cleaned_code` | 人看得懂意图 |
| 证据 | `address` + `raw_asm` + `evidence_path` | 对地址、对字节、对断点命中 |
`edge_label` 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes`：程序集→类用 `extracts`，类→指针用 `extracts`，动调确认用 `verifies`，存档解密用 `decrypts`。

## 8. 验收清单（硬指标，缺一条不算完成）
- [ ] `detect` 的 `verdict` 与实机一致：有 `GameAssembly.dll` 却报 `unity-mono` = 未验收
- [ ] `script.json` 抽 5 个方法回灌后，地址 + delta 与 x64dbg 里看到的函数体前 8 字节逐字节一致
- [ ] 金币写入点：硬件写断点命中 ≥1 次，且命中时寄存器值与界面显示值相等（不是"猜想相等"）
- [ ] 指针链静态化后重开进程再取一次，`[[module+0xRVA]+off]` 仍能读到同一字段（证明链首真在模块内）
- [ ] patch 后进程不崩、改值持久：退出重进数值仍在，且未触发哈希自检退出码
- [ ] 存档解密：xor+base64 反算结果与界面值一致，写回后重启不复原
- [ ] 画布上 `程序集 →(extracts) 类 →(extracts) 指针/偏移 →(verifies) 写入点` 一条链可点开，`evidence_path` 可追

## 9. 交付物
| 文件 | 内容 |
| --- | --- |
| `artifacts/detect.json` | `detect --json`：verdict、COR20 字段、markers、il2cpp_version |
| `out/script.json` / `out/dump.cs` / `out/il2cpp.h` | Il2CppDumper 三件套（回灌与结构体恢复的唯一来源） |
| `artifacts/methods.json` | `query-il2cpp --json`：命中方法的 type/name/address(hex)/signature |
| `artifacts/ptr_chain.json` | `ptr-chain --json`：每级读址表达式 + `module+0xRVA` |
| `artifacts/x64dbg_hwbp.txt` | 硬件写断点命中记录（rip、写入值、命中次数） |
| 画布 | `asm →(extracts) cls →(extracts) data/偏移 →(verifies) 写入点与 patch` |
