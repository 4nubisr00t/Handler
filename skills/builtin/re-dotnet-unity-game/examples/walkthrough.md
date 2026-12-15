# Walkthrough：IL2CPP 客户端 61,422 个方法，从判型到金币写入点

样本：`C:\Games\AstralRaid`（Windows x64 IL2CPP 构建）

| 件 | 值 |
| --- | --- |
| `GameAssembly.dll` | 71,303,168 字节（68MB），`.text` 约 63MB |
| `AstralRaid_Data\il2cpp_data\Metadata\global-metadata.dat` | 18,742,216 字节，magic `af1bb1fa`，version **29** |
| `AstralRaid_Data\Managed\Assembly-CSharp.dll` | **0 字节**（stripped 残留） |
| 目标 | 金币字段 `coins`，界面值 8642 |

## 1. `detect`：先判型，别碰 dump

```bash
python scripts/helper.py detect "C:\Games\AstralRaid" --json > artifacts\detect.json
```

```json
{"kind": "dir", "verdict": "unity-il2cpp", "confidence": "high", "is_dotnet": false,
 "il2cpp_version": 29,
 "counts": {"il2cpp": 1, "managed-dir": 1, "metadata": 1, "mono": 1},
 "warnings": ["同时存在 IL2CPP 标记与 Assembly-CSharp.dll：残留 dll 不代表不是 IL2CPP，"
              "以 GameAssembly/libil2cpp + global-metadata.dat 为准"]}
```

`counts.mono=1` 来自那个 0 字节残留 dll —— 这是本样本第一个陷阱：只看 `Managed/` 会判成 Mono，然后花两小时在 dnSpy 里打开一个空文件。判据是 `il2cpp:1` + `metadata version=29`，直接按 IL2CPP 走。

## 2. 回灌 `script.json`：名字和地址一次拿全

```bash
Il2CppDumper.exe GameAssembly.dll "AstralRaid_Data\il2cpp_data\Metadata\global-metadata.dat" out\
# → out\dump.cs   out\script.json   out\il2cpp.h
python scripts\helper.py query-il2cpp out\script.json --grep coin --json > artifacts\methods.json
```

```json
{"methods_total": 61422, "matched": 4, "returned": 4,
 "methods": [
   {"type": "Game.CoinMgr",  "name": "AddCoin",           "address": "0x182f1a4c0", "signature": "void AddCoin(int)"},
   {"type": "Game.CoinMgr",  "name": "GetCoin",           "address": "0x182f1a5e0", "signature": "int GetCoin()"},
   {"type": "Game.CoinMgr",  "name": "SpendCoin",         "address": "0x182f1a640", "signature": "bool SpendCoin(int)"},
   {"type": "Game.UI.WalletView", "name": "RefreshShownCoin", "address": "0x180334e20", "signature": "void RefreshShownCoin()"}]}
```

`Address` 是 **dump 时的 VA**（十进制与 `0x` 混排已被 helper 统一成 hex）。delta 一步算清：

```
get_metadata().imagebase = 0x180000000
运行时模块基址（x64dbg: Evaluate("GameAssembly.dll")） = 0x7FF6A1B00000
delta = 0x7FF6A1B00000 - 0x180000000 = 0x7FF521B00000
AddCoin 运行时 = 0x182F1A4C0 + delta = 0x7FF6A4A1A4C0   （= 模块基址 + RVA 0x2F1A4C0，两条路必须同一结果）
```

校验只花一条命令：`ReadMemory(0x7FF6A4A1A4C0, 0x10)` 前 8 字节与 `dump.cs` 里 `AddCoin` 的 `RVA: 0x2F1A4C0` 处字节一致 → delta 成立。

## 3. 结构体恢复：`+0x18` 变成 `->fields.coins`

`il2cpp.h` 走 IDA `File → Script file`（或 Local Types 粘贴），再 `decompile_function(0x7FF6A4A1A4C0)`：

```c
// dump.cs: class Game.CoinMgr : MonoBehaviour { public int coins; // 0x18
void __fastcall CoinMgr_AddCoin(Game_CoinMgr_o *this, int32_t amount, MethodInfo *method)
{
  if ( amount <= 0 ) return;
  this->fields.coins += amount;                       // +0x18，int32
  Game_UI_WalletView__RefreshShownCoin(0LL, 0LL);     // 刷新 UI
}
```

反汇编确认写入点（`AddCoin` + 0x3C）：

```
0x7FF6A4A1A4FC  89 51 18      mov dword ptr [rcx+18h], edx     ; coins = 新值
```

`edx` 是写入的新值，`rcx` 是 `CoinMgr` 实例 —— 这条指令就是后面写断点的落点。

## 4. CE 找链，helper 静态化

CE 搜 8642（4 字节）→ 改动一次再搜 9655 → 剩 1 个地址 → "找出是什么改写了" 得到链 `[[0x7FF6A5A2C4D0+0x10]+0x28]`：

```bash
python scripts\helper.py ptr-chain --base 0x7FF6A5A2C4D0 --offsets 0x10,0x28 --module-base 0x7FF6A1B00000
```

```
base        : 0x7ff6a5a2c4d0  (140697317590224)
module_base : 0x7ff6a1b00000  base_rva=0x3f2c4d0
depth       : 2  offsets=0x10, 0x28
  L1  off=0x10     read=0x7ff6a5a2c4d0+0x10            value=[0x7ff6a5a2c4d0+0x10]              static=[module+0x3f2c4e0]
  L2  off=0x28     read=[0x7ff6a5a2c4d0+0x10]+0x28     value=[[0x7ff6a5a2c4d0+0x10]+0x28]       static=[[module+0x3f2c4e0]+0x28]
静态式      : [[module+0x3f2c4e0]+0x28]
CE 填法     : 基址 module+0x3f2c4d0 + 偏移 10,28   （entity_rva=0x3f2c508 仅当链全程在模块内）
```

链首 RVA `0x3F2C4D0` 落在 `.data`（`.text` 到 0x3C00000 结束），所以静态记账成立；链尾 `+0x28` 读的是托管堆指针，**重启即失效，必须重扫**。这就是"ASLR 下先拿模块基址"的全部意义：不是记死地址，是记死 RVA。

## 5. x64dbg 硬件写断点：让写入自己撞上来

```
LoadBinary(path="C:\\Games\\AstralRaid\\AstralRaid.exe", current_dir="C:\\Games\\AstralRaid")
run(); WaitForPause(timeout_ms=8000)
Evaluate(expression="GameAssembly.dll")                    # 0x7FF6A1B00000（每次启动都变）
ReadMemory(address="0x7FF6A5A2C4D0", size=0x40)            # 链首前 8 字节是堆指针 → 链有效
SetHardwareBreakpoint(address="0x7FF6A4A1A4FC", type="write", size=4)   # 89 51 18 这条写
WaitForPause(timeout_ms=15000); GetAllRegisters()          # rip=0x7FF6A4A1A4FC, rcx=CoinMgr, edx=9655
ReadMemory(address="[[0x7FF6A5A2C4D0+0x10]+0x28]", size=4) # 0x25B7 = 9655 → 与界面同步
```

| 证据 | 值 | 判读 |
| --- | --- | --- |
| 命中次数 | 17 次 / 3 分钟（买卖+任务奖励） | 只在这条指令上命中 → 它是金币唯一入口 |
| `rip` | `0x7FF6A4A1A4FC` | 落在 `GameAssembly` 的 `.text`，不是托管堆 |
| `edx` 命中瞬间 | `9655` | 与 UI 显示一致，不是"看着像" |
| `SpendCoin` 命中 | 同一条 `89 51 18`（`AddCoin` 与 `SpendCoin` 内联共用写入桩） | 扣减也要一起 patch，否则改完就被扣回 |

结论：金币**只有** `AddCoin`/`SpendCoin` 两处写同一字段，`GetCoin` 只是读。写断点把"疑似"变成"唯一"。

## 6. Patch 与重启验证

```
Assemble(address="0x7FF6A4A1A4FC", instruction="nop nop nop")   # 3 字节 89 51 18 → 90 90 90
# 扣减侧同样处理 0x7FF6A4A1A640+0x3C
patch file → 写回 GameAssembly.dll，进程重启
```

- `patch` 后进游戏买一件道具：金币不减，值仍为 9655 → 扣减侧确实命中。
- 退出重进：数值 9655 仍在（存档写的是同一个字段）→ 不存在"UI 缓存假象"。
- 未触发哈希自检：本样本没有 `Assembly-CSharp` 自检，改 `GameAssembly.dll` 不在校验范围内 —— 换成 Mono 包就必须先过自检这一关（见 checklist §5）。

存档侧同步验证（旁支，30 秒）：`PlayerPrefs` 里 `coins` 字段 base64 后按 `5A 3C 91 07` 滚动 xor：

```python
import base64, struct
raw = base64.b64decode("7RmRB0seokM=")
plain = bytes(c ^ b"\x5A\x3C\x91\x07"[i % 4] for i, c in enumerate(raw))
print(struct.unpack("<i", plain[:4])[0])      # 9655，与内存读到的完全一致 → 存档口径闭合
```

## 7. 画布收敛（真参数）

```python
canvas_upsert_node(node_id="entity_astralraid_il2cpp", title="AstralRaid（IL2CPP x64 客户端）", kind="entity",
    summary="GameAssembly 68MB + global-metadata v29；Managed/ 下只有 0 字节残留 dll。",
    original_name="AstralRaid.exe", semantic_name="game_client", address="0x140000000",
    extracted_data=[{"label": "il2cpp_version", "value": "29"},
                    {"label": "gameassembly_size", "value": "71303168"},
                    {"label": "residue", "value": "Managed/Assembly-CSharp.dll = 0B"}],
    evidence_path="artifacts/detect.json")

canvas_upsert_node(node_id="asm_gameassembly", title="GameAssembly.dll（AOT 代码 + 静态区）", kind="entity",
    summary=".text ~63MB；.data 从 0x3C00000 起，金币字段的静态根在 0x3F2C4D0。",
    parent_ids=["entity_astralraid_il2cpp"], edge_label="extracts",
    original_name="GameAssembly.dll", semantic_name="il2cpp_binary", address="0x7FF6A1B00000",
    extracted_data=[{"label": "module_base_sample", "value": "0x7FF6A1B00000", "note": "ASLR，每次不同"},
                    {"label": "text_end_rva", "value": "0x3C00000"}],
    evidence_path="artifacts/detect.json")

canvas_upsert_node(node_id="cls_coinmgr_2f1a4c0", title="Game.CoinMgr（金币持有者）", kind="analysis",
    summary="coins@+0x18 int32；AddCoin 与 SpendCoin 各内联一条 89 51 18 写入桩；GetCoin 只读。",
    parent_ids=["asm_gameassembly"], edge_label="extracts",
    original_name="Game.CoinMgr::AddCoin", semantic_name="coin_mutator", address="0x7FF6A4A1A4C0",
    raw_pseudocode="this->fields.coins += amount; Game_UI_WalletView__RefreshShownCoin(0, 0);",
    cleaned_code="coins += amount; ui.refresh();", raw_asm="89 51 18   mov dword ptr [rcx+18h], edx",
    extracted_data=[{"label": "coins_offset", "value": "0x18"},
                    {"label": "dump_va", "value": "0x182F1A4C0"},
                    {"label": "rva", "value": "0x2F1A4C0"}],
    evidence_path="out/dump.cs")

canvas_upsert_node(node_id="data_coins_ptr_3f2c4e0", title="金币字段指针链（2 级，静态化）", kind="data",
    summary="[[module+0x3f2c4e0]+0x28] → coins；链首在 .data，链尾为托管堆指针。",
    parent_ids=["cls_coinmgr_2f1a4c0"], edge_label="extracts",
    original_name="unk_3F2C4D0", semantic_name="coins_ptr_chain", address="0x7FF6A5A2C4D0",
    extracted_data=[{"label": "chain", "value": "[[module+0x3f2c4e0]+0x28]"},
                    {"label": "entity_rva", "value": "0x3f2c508"},
                    {"label": "aslr", "value": "true", "note": "链首按 RVA 记账，链尾每次重扫"}],
    evidence_path="artifacts/ptr_chain.json")

canvas_upsert_node(node_id="find_write_7ff6a4a1a4fc", title="金币写入点（硬件写断点 17 次命中）", kind="finding",
    summary="AddCoin+0x3C 的 mov [rcx+18h],edx 是唯一写入桩；命中时 edx 与 UI 值相等。",
    parent_ids=["cls_coinmgr_2f1a4c0"], edge_label="verifies",
    original_name="sub_7FF6A4A1A4FC", semantic_name="coin_write_site", address="0x7FF6A4A1A4FC",
    raw_asm="89 51 18", 
    extracted_data=[{"label": "hits", "value": "17"},
                    {"label": "written_value", "value": "9655"},
                    {"label": "patch", "value": "0x7FF6A4A1A4FC -> 90 90 90"},
                    {"label": "patch_peer", "value": "SpendCoin+0x3C 同款写入桩"}],
    evidence_path="artifacts/x64dbg_hwbp.txt")

canvas_upsert_node(node_id="find_mono_residue_refuted", title="Managed/Assembly-CSharp.dll 是空壳（Mono 假设被推翻）", kind="finding",
    summary="0 字节残留 dll 会把人带进 dnSpy；实际代码全在 GameAssembly，判型以 metadata 为准。",
    parent_ids=["entity_astralraid_il2cpp"], edge_label="refutes",
    original_name="Assembly-CSharp.dll", semantic_name="mono_residue", address="0x0",
    extracted_data=[{"label": "size", "value": "0"}, {"label": "detect_counts", "value": "mono=1"}],
    evidence_path="artifacts/detect.json")

canvas_upsert_node(node_id="data_save_xor_key", title="存档 xor 键（4 字节滚动）", kind="data",
    summary="PlayerPrefs 里 coins 走 base64 + 滚动 xor，键 5A 3C 91 07；解出 9655 与内存一致。",
    parent_ids=["cls_coinmgr_2f1a4c0"], edge_label="decrypts",
    original_name="byte_7FF6A5B0E4A0", semantic_name="save_xor_key", address="0x7FF6A5B0E4A0",
    extracted_data=[{"label": "key", "value": "5a3c9107"}, {"label": "encoding", "value": "base64+xor"}],
    evidence_path="artifacts/save_decode.txt")

canvas_group_nodes(group_id="grp_astralraid_coin", title="金币链：判型 → 回灌 → 指针 → 写入点 → patch",
    summary="一条链走完：IL2CPP 判型、script.json 回灌、CE 链静态化、写断点确认、nop patch、存档互证。",
    member_ids=["entity_astralraid_il2cpp", "asm_gameassembly", "cls_coinmgr_2f1a4c0",
                "data_coins_ptr_3f2c4e0", "find_write_7ff6a4a1a4fc"],
    parent_ids=["entity_astralraid_il2cpp"], collapsed_default=True)

canvas_group_nodes(group_id="grp_astralraid_negatives", title="被推翻的假设（留档防重走）",
    summary="Mono 残留 dll 的假判型；只改内存不写文件的无效 patch。",
    member_ids=["find_mono_residue_refuted", "data_save_xor_key"],
    parent_ids=["entity_astralraid_il2cpp"], collapsed_default=True)
```

## 8. 复盘

| 阶段 | 耗时 | 最值钱的一步 | 下次怎么更快 |
| --- | --- | --- | --- |
| detect 判型 | 2 min | `counts.mono=1` 与 `il2cpp_version=29` 同时出现 → 立刻识破残留 dll | 见 `Assembly-CSharp.dll` 先看它字节数，0 字节直接跳过 |
| dump + 回灌 | 18 min | `query-il2cpp --grep coin` 一次拿到 4 个候选 | 关键词按业务名而不是按类名搜（`coin` 比 `CoinMgr` 命中广） |
| delta 对齐 | 5 min | `模块基址 + RVA` 与 `VA + delta` 双路算出同一地址 | 一开始就把 RVA 记进 `extracted_data`，别只记运行时地址 |
| CE 找链 | 12 min | 静态化到 `module+0x3f2c4e0` 后重启仍可复用 | 搜值时先确认类型宽度（int32 ≠ int64），宽度错会白扫 |
| 写断点 | 8 min | 17 次命中把"唯一写入桩"钉死 | 直接对写入指令下断，不要对函数入口下断（IL2CPP 入口不稳） |
| patch 验证 | 6 min | 买道具 + 重启双验证，排除 UI 假象 | patch 完立刻跑一遍"花钱/重进"两动作，别只看界面 |

三个教训：

1. **判型的顺序比判型的工具重要**：`Managed/` 里有 `Assembly-CSharp.dll` 就认为 Mono，是这条路上最贵的误判 —— 3 个文件名的优先级必须写死。
2. **delta 必须双路校验**：`VA + delta` 与 `module + RVA` 算出不同值，说明 dump 与运行版本不一致，此时任何断点都不会命中，别急着怀疑断点宽度。
3. **扣减与增加往往是两个写入桩**：只 patch `AddCoin` 会在下一次消费时被打回原值，`SpendCoin` 的 `89 51 18` 必须一起处理 —— 写断点命中列表里那条"看起来重复"的记录就是答案。
