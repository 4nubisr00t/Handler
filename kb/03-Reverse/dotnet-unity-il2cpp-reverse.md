---
id: dotnet-unity-il2cpp-reverse
title: ".NET、Unity Mono 与 IL2CPP 逆向：dnSpy/ILSpy 与 Il2CppDumper"
category: 03-Reverse
subcategory: language
summary: "判明 .NET/Mono/IL2CPP 后，用 dnSpy/ILSpy 或 Il2CppDumper 还原符号。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux, android, any]
primitives: [pe, elf, clr, il2cpp]
provides: [decompilation, symbol-recovery, metadata-recovery]
mitigations_bypass: [obfuscation, metadata-encryption]
reliability: medium
verified_on: []
tags: [dotnet, dnSpy, ILSpy, unity, IL2CPP, il2cpp, global-metadata.dat, Il2CppDumper, mono, GameAssembly, metadata, symbol-recovery]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/languages.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/platforms.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/reversing-tools-basic-methods/README.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 运行时 | 硬证据（缺一不算） | 主工具 | 备注 |
| --- | --- | --- | --- |
| 标准 .NET | PE `DataDirectory[14]` 的 rva/size 非 0；COR20 `cb≥0x48`；导入 `mscoree.dll` | dnSpyEx / ILSpy / `ilspycmd` | 有 IL；`EntryPointToken` 指向 Main |
| Unity Mono | `*_Data/Managed/Assembly-CSharp.dll` + `mscorlib.dll`；`mono-2.0-bdwgc.dll` 或 `libmonobdwgc-2.0.so` | dnSpyEx / ILSpy | 程序集可直接反编译；`Assembly-CSharp-firstpass.dll` 也别漏 |
| Unity IL2CPP | `GameAssembly.dll` 或 `libil2cpp.so` + `global-metadata.dat`（magic `AF 1B B1 FA` + 小端 u32 版本 24/27/29/31） | Il2CppDumper + IDA/Ghidra | 原生 AOT，**没有 IL**；`Assembly-CSharp.dll` 常只是 0 字节壳 |
| 原生 | 无 CLR 头、无 Unity 标记 | 通用逆向 | 只剩 `UnityPlayer.dll`/`libunity.so` 仍可能是 IL2CPP，继续找 `GameAssembly` |

- `global-metadata.dat` 前 8B：`AF 1B B1 FA`（LE u32 = `0xFAB11BAF`）+ metadata version（u32 LE）。路径随平台/版本：Windows 常见 `<Game>_Data/il2cpp_data/Metadata/global-metadata.dat`，Android APK 常见 `assets/bin/Data/Managed/Metadata/global-metadata.dat`，APK 对应 native 为 `lib/<abi>/libil2cpp.so`。用 `find`/文件清单定位，别只认一个路径。
- **Unity 版本 ≠ metadata 版本**：用文件头 +4 的实际值选 Il2CppDumper 结构；编辑器版本从 `UnityPlayer.dll` 版本资源/`strings` 的 `20xx.x` 读取。metadata 版本与编辑器版本的对应关系会随补丁变化，不能凭 Unity 版本猜 metadata 版本。
- **Il2CppDumper 版本**：该工具按 metadata version 选择结构；不同 release 支持的版本不同，运行失败时先记录其版本与报错中的 metadata version，再换匹配版本/构建。不要从单一 Unity 版本推断“必然支持”。
- COR20（PE CLR 头）偏移：`+0x00 cb`、`+0x04 Major/Minor`（u16×2）、`+0x08 MetaData(VA,Size)`、`+0x10 Flags`、`+0x14 EntryPointToken`。`Flags`：`0x1` ILONLY、`0x2` 32BITREQUIRED、`0x4` ILLIBRARY、`0x8` STRONGNAMESIGNED、`0x10` NATIVEENTRYPOINT。
- `EntryPointToken = 0x0600xxxx` 为 MethodDef token（`row = token & 0xFFFFFF`）；若 `Flags & 0x10` 则该字段是 RVA，不是 token。混淆包 `cb < 0x48` 时字段仍按固定偏移排，可按偏移硬读。
- Il2CppDumper 产物：`dump.cs`（字段偏移/方法签名）、`script.json`（`ScriptMethod` → `{Address, Name, Signature, TypeName}`；另有 `ScriptString`/`ScriptMetadata`/`ScriptMetadataMethod`）、`il2cpp.h`（IDA 结构体）。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 判型顺序命中即停：`GameAssembly`/`libil2cpp` → `global-metadata.dat` magic 正确 → `Managed/` + `Assembly-CSharp.dll` + `mscorlib.dll` → `DD[14]` 非 0 → native。IL2CPP 空心包会残留空壳 dll，看到它不能判 Mono。
- `.NET` 与 Mono 有 IL，dnSpyEx/ILSpy 可以直接反编译；IL2CPP 只有原生代码，**dnSpy 打不开 IL2CPP 的 GameAssembly 不等于样本坏了**，应走 Il2CppDumper → dump.cs/script.json/il2cpp.h → IDA/Ghidra。
- `script.json` 的 `Address` 是 dump 时的 VA（PE 用首选 ImageBase + RVA；ELF 通常是 p_vaddr/装载时基址），运行时随 ASLR 变。统一换算 `runtime_va = dump_va - dump_imagebase + runtime_module_base`，再验证该地址处前 8 字节与 dump.cs/反汇编一致。`Address=0` 或越界多为抽象方法/泛型占位，跳过。
- `il2cpp.h` 通过 IDA `File → Script file`（或 Local Types）载入后，`Il2CppObject`/`Il2CppString` 等字段名才出现；字段偏移 `+0x18` 应变成 `fields.xxx`。没有恢复结构前不要急着解读伪代码。
- `global-metadata.dat` magic 不对时，先打印实际前 4 字节，再看 `libil2cpp.so`/`GameAssembly.dll` 里 metadata 加载/解密路径（字符串与 xref）。可能是整文件 XOR/换头/自定义加密；直接把“magic 不对”当成“不是 Unity”是最常见的误判。
- 方法表可恢复名字与地址，但内联方法没有独立入口；运行时定位字段写入优先硬件写断点，不要只对方法入口下断。ASLR 下所有地址按 `module+RVA` 记账。
- Unity Mono 的 `MonoBehaviour` 类字段可直接从 dnSpy 读，不要猜偏移；存档常见 `PlayerPrefs.SetInt/SetString`、XOR+Base64、浮点按 int 位模式存储。改 DLL 前先检查启动时自身哈希/SHA256 自检，必要时同时 patch 比较分支或常量。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
# Windows IL2CPP
Il2CppDumper.exe GameAssembly.dll "Game_Data\il2cpp_data\Metadata\global-metadata.dat" out\
# Linux/Android（先 unzip APK 取出 lib 与 metadata）
Il2CppDumper libil2cpp.so global-metadata.dat out/
# Mono/.NET 批量看伪 C#（ilspycmd 需 dotnet tool）
ilspycmd Assembly-CSharp.dll -o decompiled/
# 在 dnSpyEx 中：Assembly Explorer → 搜索 Main/Update/PlayerPrefs/Convert.FromBase64String → Edit Method → Save Module
```

```python
# classify.py FILE：读 PE 的 CLR DataDirectory[14]、COR20，以及可能存在的 metadata 头
import struct, sys, pathlib
d = pathlib.Path(sys.argv[1]).read_bytes()
if d[:4] == b"\xaf\x1b\xb1\xfa":
    magic, ver = struct.unpack_from("<II", d, 0)
    print("[metadata] magic=%#x version=%d ok=%s" % (magic, ver, magic == 0xFAB11BAF))
if d[:2] == b"MZ":
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[pe:pe+4] == b"PE\0\0"
    machine, nsec, _, _, _, optsz, _ = struct.unpack_from("<HHIIIHH", d, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112) + 14 * 8
    rva, size = struct.unpack_from("<II", d, dd)
    print("[pe] machine=%#x sections=%d dd14.rva=%#x dd14.size=%#x" % (machine, nsec, rva, size))
    if rva:
        sec = opt + optsz
        for i in range(nsec):
            vs, va, rs, raw = struct.unpack_from("<IIII", d, sec + i * 40 + 8)
            if va <= rva < va + max(vs, rs):
                fo = raw + rva - va
                cb, flags, ep = struct.unpack_from("<I", d, fo)[0], struct.unpack_from("<I", d, fo + 16)[0], struct.unpack_from("<I", d, fo + 20)[0]
                print("[cor20] cb=%#x flags=%#x entry=%#x" % (cb, flags, ep))
                break
```

```python
# ida_il2cpp_rename.py：先载入 il2cpp.h，再按 script.json 回灌；DELTA 按运行时基址与 dump 基址修改
import json, idc
JSON = r"G:/work/out/script.json"
DELTA = 0                                  # runtime_module_base - dump_imagebase
for m in json.load(open(JSON, "r", encoding="utf-8")).get("ScriptMethod", []):
    a = m["Address"]
    ea = (int(a, 0) if isinstance(a, str) else int(a)) + DELTA
    if ea <= 0:
        continue
    name = "".join(c if c.isalnum() or c in "._$" else "_" for c in m["TypeName"] + "::" + m["Name"])[:200]
    idc.set_name(ea, name, 0)
    idc.set_cmt(ea, m.get("Signature", ""), 0)
```

- 地址翻译也可用脚本列出：`DELTA` 由 `dump.cs` 的某方法 RVA/VA 与 IDA 中同一位置之差求；拿 `ReadMemory`/`x/16bx` 与 `dump.cs` 对照前 8 字节，确认不是版本不一致。
- Mono/标准 .NET：`dnSpyEx` 打开 `Assembly-CSharp.dll`，搜索 `PlayerPrefs`、`Convert.FromBase64String`、`SHA256`、`Main`；改完 `File → Save Module`。`ilspycmd -t 命名空间.类` 可只反编译目标类型（不同版本参数略有差异）。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| 看到 `Assembly-CSharp.dll` 就判 Mono，结果大量空方法/0 字节 | IL2CPP 空心包的残留 dll | 查 `GameAssembly.dll`/`libil2cpp.so` + `global-metadata.dat`；按 IL2CPP 路线 |
| Il2CppDumper 报 metadata magic/版本不支持 | 文件被加密/换头，或 Dumper 版本不支持该 metadata version | 打印实际前 4B；在 native 里跟 metadata 加载/解密；换匹配 Dumper release |
| 回灌的地址在调试器里是空白/乱码 | dump 时 VA 与运行时基址不同（ASLR） | `runtime_va = dump_va - dump_imagebase + runtime_base`；用前 8 字节验证 |
| dnSpy 打开 `GameAssembly.dll` 看不到 C# 逻辑 | IL2CPP 没有 IL，dnSpy 只处理 .NET 程序集 | 用 Il2CppDumper 恢复名字/偏移，再在 IDA/Ghidra 看原生函数 |
| 改了 Mono DLL 后启动秒退/无效果 | 自身哈希自检或强签名/完整性校验；或改错程序集 | 查启动期 SHA256/MD5+memcmp，NOP 比较或同步改期望值；确认 `Assembly-CSharp-firstpass.dll` 是否也在用 |
| COR20 解析异常、`cb` 很小 | 头被混淆/裁剪，或 PE 结构误判 | 按固定偏移读 `Flags`/`EntryPointToken`；`Flags&0x10` 时按 RVA 处理 |
