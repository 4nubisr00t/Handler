# .NET / Unity Mono / IL2CPP 与内存逆向 · 核查清单

## 0. 三条命令定性质

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 判运行时 | `python scripts/helper.py detect "<GameDir>" --json` | `verdict`、`il2cpp_version`、`counts`、`warnings` |
| 判单文件 | `python scripts/helper.py detect GameAssembly.dll --json` | `pe.dd14_clr`、`pe.cor20`、`is_dotnet` |
| 抽方法地址 | `python scripts/helper.py query-il2cpp out/script.json --grep <kw> --json` | `methods[].address` 是否 hex、`type` 是否对得上 |

判型永远按此序，命中即停：`GameAssembly|libil2cpp` → `global-metadata.dat(magic ok)` → `Managed/+Assembly-CSharp` → `DD[14]≠0` → native。

## 1. 三分法证据对照

| 形态 | PE 侧 | 文件侧 | 内存侧补充 |
| --- | --- | --- | --- |
| 标准 .NET | `DD[14].rva/size≠0`；COR20 `cb≥0x48`；`imports` 含 `mscoree.dll` | 单个 `.exe/.dll` | `clr.dll`/`coreclr.dll` 装载；JIT 后才能看到方法体 |
| Unity Mono | 游戏 exe 非托管；`mono-2.0-bdwgc.dll` | `*_Data/Managed/Assembly-CSharp.dll`、`mscorlib.dll`、`Managed/Metadata/` | `mono-2.0-bdwgc.dll` + `Assembly-CSharp.dll` 同时映射 |
| Unity IL2CPP | `GameAssembly.dll` 导出 `il2cpp_*`；`UnityPlayer.dll` | `*_Data/il2cpp_data/Metadata/global-metadata.dat`（magic `AF 1B B1 FA` + LE 版本 24/27/29/31）、`lib/arm64-v8a/libil2cpp.so` | `GameAssembly.dll` + `global-metadata.dat` 已读入；无 `clr.dll` |
| 原生 | 无 CLR 头 | 无 Unity 标记 | 只有 `UnityPlayer.dll` 时仍可能 IL2CPP，继续找 `GameAssembly` |

`global-metadata.dat` 头 8 字节：`AF 1B B1 FA` + `uint32 LE` 版本。magic 不符时 `detect` 会打印 `metadata.actual_first4`，别把"换头魔改"当成"不是 Unity"。

## 2. COR20 头字段（`pe.cor20` 一一对应）

| 偏移 | 字段 | 判读 |
| --- | --- | --- |
| +0x00 | `cb` | `0x48` 为标准；`<0x48` 说明头被裁，字段仍按固定偏移读 |
| +0x04/+0x06 | `Major/MinorRuntimeVersion` | 常见 `2.5`；只用于确认这不是资源段误指 |
| +0x08/+0x0C | `MetaData` (VA, Size) | 元数据 RVA，取 token 名用 |
| +0x10 | `Flags` | `0x1`ILONLY `0x2`32BITREQUIRED `0x4`ILLIBRARY `0x8`STRONGNAMESIGNED `0x10`NATIVEENTRYPOINT |
| +0x14 | `EntryPointToken` | `0x0600xxxx` = MethodDef token；`Flags&0x10` 时是 **RVA** |

`EntryPointToken` 换算：`row = token & 0xFFFFFF`，MethodDef 表第 `row` 行就是入口方法 → dnSpy 里对 `Main`。

## 3. Il2CppDumper 三件套用法

| 产物 | 用法 | 注意 |
| --- | --- | --- |
| `dump.cs` | 结构速查：字段偏移、方法签名、RVA 注释 | 偏移以 `// 0x18` 形式写在字段上方，直接用 |
| `script.json` | 地址表：`ScriptMethod[{Address,Name,Signature,TypeName}]` | `Address` 可能是十进制也可能是 `0x` 串，`query-il2cpp` 两种都吃 |
| `il2cpp.h` | IDA `File → Script file` 载入，恢复 `Il2CppObject/Il2CppString` 结构 | 载入后反编译里出现字段名，`+0x18` 变成 `->fields.coins` |

```bash
Il2CppDumper.exe GameAssembly.dll "Game_Data/il2cpp_data/Metadata/global-metadata.dat" out/
python scripts/helper.py query-il2cpp out/script.json --type "CoinMgr" --json
python scripts/helper.py query-il2cpp out/script.json --grep "^(set|add|get)Coin" --limit 20
```

`ScriptMethod` 之外还有 `ScriptString`（字符串字面量 → 反查 UI 文案与类名）、`ScriptMetadata`（反射元数据）、`ScriptMetadataMethod`。只回灌 `Address` 落 `.text` 的条目；`Address=0` 或越界的是抽象方法/泛型占位。

## 4. delta 平移核查（地址对不上时的唯一解法）

| 现象 | 原因 | 动作 |
| --- | --- | --- |
| script.json 地址在 x64dbg 里是空白/乱码 | dump 时的 VA 与运行时基址不同（ASLR） | `delta = 运行时模块基址 - imagebase`，全体 `+delta` |
| `get_metadata()` 报 `imagebase=0` | PIE/重定位镜像 | `delta` 直接等于当前模块基址 |
| 平移后仍对不上 | dump 与运行的游戏版本不同 | 重新 dump，别硬凑；版本差异会让方法顺序整体偏移 |
| 方法体前 8 字节一致但函数中途分叉 | 同名重载 / 泛型实例化 | 用 `Signature` 里的参数类型区分，别只看 `Name` |

校验 delta 的最小闭环：`ReadMemory(addr+delta, 0x10)` 与 `dump.cs` 里该方法的 RVA 注释处的字节逐字节比对。

## 5. 客户端保护核查

| 形态 | 静态特征 | 动态验证 |
| --- | --- | --- |
| PlayerPrefs / 存档 xor+base64 | `Convert.ToBase64String`、`Convert.FromBase64String`、循环 `^` | 改一个值存盘，dump 文件看是否整体位移（异或特征） |
| 浮点常量异或 | `BitConverter.ToSingle` / `ToInt32` 成对出现 | CE 搜 float 无果 → 搜 int 位模式（`1.0f=0x3F800000`） |
| double 拆两段 | `DoubleToInt64Bits` + 两次 `SetInt` | 两个相邻 key 拼 8 字节 `struct.unpack('<d')` |
| Assembly-CSharp 哈希自检 | 启动阶段 `SHA256`/`MD5` + `memcmp`，失败直接 `Application.Quit` | 改 dll 后进程秒退 = 自检命中；NOP 比较或同步改内置值 |
| 反调试 | `IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess(7)` | 附加即退出/花屏 → ScyllaHide 或 patch 返回 0 |

存档口径三问（答不出别改档）：key 来源（常量/文件名/机器码）、长度是否含校验位、写回后是否被下次启动重算。

## 6. 指针链与内存验证调用

| 目的 | 调用 | 期望 |
| --- | --- | --- |
| 取模块基址 | `Evaluate(expression="GameAssembly.dll")`（无此工具则 `GetModules()`/`mod.main()`） | 每次启动都不同 → ASLR 已开，必须按 RVA 记账 |
| 静态化 | `helper.py ptr-chain --base … --offsets … --module-base … --json` | `static_final_expr` 形如 `[[module+0x2b3c5d]+0x28]` |
| 验证链首 | `ReadMemory(address="<base+off1>", size=0x40)` | 前 8 字节是可解引用指针（落在堆区） |
| 抓改写 | `SetHardwareBreakpoint(address=…, type="write", size=4)` | 命中时 `rip` 在 `.text`，寄存器值 = 界面显示值 |
| 找常量 | `FindPattern(module="GameAssembly.dll", pattern="00 00 80 3F")` | 命中倍率/阈值表，附近常有字段偏移 |
| 落地 patch | `Assemble(address=…, instruction="nop")` + 写回文件 | 重启后仍生效，进程不崩 |

`size` 必须与类型宽度一致：金币 `int` = 4，`long`/时间戳 = 8，`float` = 4。写断点宽度错会漏命中或直接不触发。

## 7. 画布字段规范

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀+地址：`cls_coinmgr`、`data_coins_ptr_2b3c5d`、`find_coin_write_2f1a4c0` |
| `kind` | 是 | 程序集/类用 `entity`/`analysis`，指针与偏移用 `data`，动调结论用 `finding`，绕过能力用 `capability`，分组用 `group` |
| `original_name` / `semantic_name` | 函数必填 | 原名来自 dump.cs（`Game.CoinMgr::AddCoin`），语义名 `coin_write` |
| `address` | 是 | 绝对 VA；PIE/ASLR 场景同时给 RVA（放 `extracted_data`） |
| `raw_asm` | 建议 | 关键 1~2 条指令字节，用于对写断点命中处 |
| `extracted_data` | 有事实就填 | 字段偏移、链表达式、断点命中次数、patch 前的原始字节 |
| `edge_label` | 有父节点必填 | 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes` |
| `evidence_path` | 建议 | `artifacts/detect.json`、`out/dump.cs`、`artifacts/x64dbg_hwbp.txt` |

`canvas_group_nodes` 的 `member_ids` 必须全是已存在的 `node_id`；`collapsed_default=True` 让画布收敛成主链。

## 8. 误报与坑

- **`Assembly-CSharp.dll` 残留**：IL2CPP 空心包里常见空壳，看到它就判 Mono 会把整条路带偏。
- **imagebase 与 Address 混用**：`script.json` 的地址是 dump 时 VA，直接当运行时地址下断必然落空。
- **metadata magic 被换**：魔改包会整体 xor 或换头，`actual_first4` 就是唯一线索，先解密再判型。
- **写断点宽度错**：`int` 字段用 `size=8` 可能永远不命中，且不会报错。
- **只在内存 patch**：不写回文件的话重启即失效，结论会被误判成"patch 无效"。
- **Mono 下猜偏移**：Mono 有完整类定义，猜偏移等于丢掉最可靠的信息源。
- **RVA 当基址传**：`ptr-chain` 在 `base < module-base` 时会警告，看到警告先检查参数口径。
- **`Assemble` 破坏指令长度**：`nop` 覆盖必须与原指令等长，多字节指令要整段替换而不是只改首字节。

## 9. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/detect.json` | 判型证据：verdict、COR20、markers、il2cpp_version、warnings |
| `out/{script.json,dump.cs,il2cpp.h}` | Il2CppDumper 三件套 |
| `artifacts/methods.json` | `query-il2cpp --json` 命中列表（address 已转 hex） |
| `artifacts/ptr_chain.json` | 每级读址表达式 + `module+0xRVA` + `entity_rva` |
| `artifacts/x64dbg_hwbp.txt` | 写断点命中记录：rip、写入值、命中次数 |
| 画布 | `程序集 →(extracts) 类 →(extracts) 偏移 →(verifies) 写入点`，patch 走 `leads_to` |
