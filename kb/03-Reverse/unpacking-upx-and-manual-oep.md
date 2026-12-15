---
id: unpacking-upx-and-manual-oep
title: "UPX 特征修复与手动脱壳：OEP、Dump 与 IAT 重建"
category: 03-Reverse
subcategory: unpacking
summary: "修复 UPX 魔数/节名特征，用 ESP 定律等方法定位 OEP，Dump 并重建 IAT。"
glibc_versions: ["any"]
arch: [amd64, x86]
platform: [windows, linux]
primitives: [packer-header, oep-localization, iat-rebuild]
provides: [upx-header-repair, oep-location, memory-dump, iat-reconstruction]
mitigations_bypass: [upx-feature-obfuscation, packed-pe]
reliability: medium
verified_on: []
tags: ["UPX", "UPX!", "OEP", "IAT", "ESP-law", "pushad", "hardware-breakpoint", "Scylla", "ImportREC", "dump", "unpacking", "packheader"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/unpack/packer-introduction.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/unpack/esp.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/unpack/fix-iat.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/unpack/direct-oep.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/unpack/last-exception.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

**UPX packheader（本机 UPX 5.3.0 打包 win64/pe 样例核对；`--fileinfo` 输出 `UPX 13, method 2, level 8, filter 0x49/0x02`）**

| 相对 magic 偏移 | 字段 | 样例值 | 识别/含义 |
|---|---|---|---|
| `+0x00` | `l_magic` | `55 50 58 21`（`UPX!`） | 4 字节魔数 |
| `+0x04` | version | `0x0d` | 样例 UPX 13；版本相关字段，以 `upx --fileinfo` 为准 |
| `+0x05` | format | `0x24` | 样例 win64/pe 的格式编号，随目标格式变化 |
| `+0x06` | method | `0x02` | 压缩方法编号（样例 method 2） |
| `+0x07` | level | `0x08` | 压缩级别 |
| `+0x08` | u_adler | 4 B | 原始数据 Adler 校验 |
| `+0x0C` | c_adler | 4 B | 压缩数据 Adler 校验 |
| `+0x10` | u_len | 4 B | 解压后数据长度 |
| `+0x14` | c_len | 4 B | 压缩数据长度 |
| `+0x18` | u_file_size | 4 B | 原始文件大小（样例 `0x2800`=10240） |
| `+0x1C` | filter | 1 B | 过滤器，样例 `0x49` |
| `+0x1D` | filter_cto | 1 B | 样例 `0x02` |
| `+0x1E` | n_mru | 1 B | 样例 `0x00` |
| `+0x1F` | header_checksum | 1 B | 头部校验（改字段后可能失配） |

**UPX 样例节布局（win64/pe，随 UPX 版本与 `--compress-*`/选项变化）**

| 节名 | VA | VirtualSize | RawPtr / RawSize | 角色 |
|---|---|---|---|---|
| `UPX0` | `0x1000` | `0x6000` | `0x200` / `0` | 解压后的原始代码/数据区（虚拟占用，磁盘 RawSize 0） |
| `UPX1` | `0x7000` | `0x2000` | `0x200` / `0x1400` | 压缩数据与壳 stub；入口点在壳内 |
| `UPX2` | `0x9000` | `0x1000` | `0x1600` / `0x400` | 重定位/导入辅助数据（样例） |

**其他识别特征**：`file`/PE 工具显示异常节名；导入表极小（壳 stub 常只依赖 `LoadLibrary/GetProcAddress/VirtualProtect`）；UPX1 熵高；`upx -l` 能列出解压后大小；ELF 上可直接 `upx -t`。**不同版本/魔改样本可能改掉 `UPX!`、节名或头部字段**；不能仅凭一个 `UPX` 字符串断言“原版 UPX”。

**OEP 定位方法对照**

| 方法 | 适用 | 触发/判据 | 限制 |
|---|---|---|---|
| ESP 定律 | 常见 x86 壳（`pushad`/`pushfd` → `popad`） | 入口执行完 `pushad` 后，对新的 ESP 指向的 DWORD 下硬件访问断点，解压结束 `popad` 时命中 | x64 没有 `pushad`；壳改用自定义保存序列时不适用 |
| 直接搜索 `popad` | 少数压缩壳 | 搜索 `popad`，其后常紧跟大跳转/OEP 附近 | 误报多；命中后仍要确认恢复后的代码区 |
| 一次性/最后异常法 | 用异常驱动控制流的壳 | OllyDbg 取消忽略异常、统计 `Shift+F9` 次数，重载后在最后 SE handler 下断 | 依赖调试器异常设置与壳行为，不是通用 OEP 定位 |
| API/保护断点 | 用 `VirtualProtect`/`mprotect` 改权限或写回原代码区的壳（x64 常用） | 在 `VirtualProtect`/`mprotect` 返回后看被改为 RX 的区域，再找跳入点 | 需判断有效调用，绕过壳的诱饵调用 |
| 单步/硬件执行断点 | 无重保护壳、局部验证 | 从 stub 末尾单步到 `jmp reg/ret` 后再确认 | 慢；只适合小样本且易触发反调试 |

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **UPX 壳流程**：壳先保存寄存器/状态，解压 UPX1 的数据到 UPX0（或重建原节），恢复导入/重定位与寄存器，最后跳回 OEP。`upx -d` 对原版可直接处理；手动脱壳只针对改过特征、反调试/自定义 stub 或工具失败的样本。
- **特征修复的边界**：UPX 5.3.0 会对“文件可能被修改/加壳保护”直接报 `CantUnpackException`。仅恢复 `UPX!` 魔数而不恢复被改的节名，本机样例仍会拒绝；把前 3 个 PE 节名恢复为 `UPX0/UPX1/UPX2` 后可被 `upx -t` 通过并解包。若 section 头、checksum、压缩流等字段被改，`upx -d` 仍可能失败，转动态脱壳。
- **ESP 定律成立条件**：壳必须用 `pushad`/`pushfd` 保存现场并在解压结束后成对 `pop`；断点要对“执行 `pushad` 后的 ESP 值所指栈内容”下硬件读/写访问断点（不是对 ESP 寄存器值下普通执行断点）。命中在 `popad` 后，通常还需单步到真正的尾部跳转，才能得到 OEP。
- **x64 变体**：64 位壳无 `pushad`，不能照搬 ESP 定律；优先用 API 断点（`VirtualProtect`/`NtProtectVirtualMemory`）、原代码区写入/执行断点、或从 stub 末尾跟踪到解压后跳转。手动 dump 前确认控制流已进入恢复后的代码区，而不是壳自己的二次跳板。
- **OEP 验证**：解压后的代码一般位于原代码区（UPX PE 常表现为 UPX0 虚拟区），不应仍在 UPX1 压缩 stub 内；检查典型函数序言、对原始字符串/导入的引用、节归属与边界。OEP 错误会导致 dump 程序运行崩溃，或“看起来能反编译”但 IAT/入口偏移错误。
- **Dump 关键约束**：要从进程基址转储整个映像（PE 头 + 全部节，长度至少 `SizeOfImage`），保留文件头并修正 `AddressOfEntryPoint = OEP - ImageBase`、节 `VirtualSize/RawSize/SizeOfRawData` 与对齐、`SizeOfImage`；只 dump 代码节会丢头/资源/导入。内存映像按 `SectionAlignment` 排布，dump 后通常要让 raw offset 与 RVA 对齐。
- **IAT 重建**：壳运行时会填好真实 IAT，但转储后的文件缺少可被加载器解析的导入目录；必须重建 Import Directory/OriginalFirstThunk 等。优先用 x64dbg 的 Scylla（IAT Autosearch/Get Imports/Dump/Fix Dump）或 ImportREC（OEP 框填 **RVA**，不是 VA；源码示例 VA `0x49C25C`、基址 `0x400000` 时填 `0x9C25C`）。
- **顺序**：先用 `upx -t/-d` 尝试原版工具 → 失败再修特征 → 修不好动态定位 OEP → 在 OEP 处 dump → 重建 IAT → 用 `pefile`/运行测试逐项验证。任何一步基于“看起来像”的判断都要备份。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# 1) 扫描 UPX 布局候选（即使 magic 被改也能定位）+ 修复标准 UPX PE 特征
import struct, sys
from pathlib import Path

def find_upx_headers(buf: bytes):
    hits = []
    for i in range(0, len(buf) - 32):
        ver, fmt, method, level = buf[i + 4:i + 8]
        if not (8 <= ver <= 20 and fmt != 0 and 1 <= method <= 32 and 1 <= level <= 10):
            continue
        u_len, c_len, u_file = struct.unpack_from("<III", buf, i + 16)
        if 0 < c_len < u_len <= 0x10000000 and 0 < u_file <= 0x20000000:
            hits.append((i, ver, fmt, method, level, u_len, c_len, u_file))
    return hits

def repair_upx(path: str, out_path: str):
    buf = bytearray(Path(path).read_bytes())
    hits = find_upx_headers(buf)
    if not hits:
        raise SystemExit("没有找到 UPX 风格 packheader；请改用动态脱壳")
    print("候选:", [(hex(h[0]), h[1:]) for h in hits])
    off = hits[0][0]                    # 多个候选时人工确认，选与入口 stub 对应的那个
    buf[off:off + 4] = b"UPX!"
    if buf[:2] == b"MZ":               # 标准 PE：恢复前 3 个节名 UPX0/UPX1/UPX2
        e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
        nsec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
        opt = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
        sec = e_lfanew + 24 + opt
        for j in range(min(nsec, 3)):
            buf[sec + 40 * j: sec + 40 * j + 8] = f"UPX{j}".encode().ljust(8, b"\0")
    Path(out_path).write_bytes(buf)
    print("repaired ->", out_path)

if __name__ == "__main__":
    repair_upx(sys.argv[1], sys.argv[2])
```

```bash
# 2) 先备份副本，再判定/测试/解包（改 TARGET 为样本）
cp TARGET packed.exe
upx --fileinfo packed.exe     # 看压缩版本/方法/级别/过滤
upx -t packed.exe             # 测试完整性
upx -d -o unpacked.exe packed.exe
# 修改过魔数/节名时：
python repair_upx.py packed.exe fixed.exe
upx -t fixed.exe && upx -d -o unpacked.exe fixed.exe
```

```text
# 3) x86 ESP 定律 + 转储/IAT（x64dbg 与 OllyDbg 思路相同；地址按样本）
# OllyDbg: 入口执行到 pushad 后，看寄存器窗口的新 ESP（如 0019FF64）
# 选中 ESP 指向的内存值 -> 硬件访问断点(Dword) -> F9
# 命中 popad 后单步到 jmp/ret；进入解压后的代码区即为 OEP 候选
# x64dbg: 在 OEP 候选处确认后，使用 Scylla 插件：
#   1) IAT Autosearch / 选 OEP（填 RVA）
#   2) Get Imports，检查排列中的 API 是否有效
#   3) Dump 进程内存 -> 保存转储文件
#   4) Fix Dump，选择刚保存的转储文件生成可运行 PE
# ImportREC 旧流程：选择被调试进程，OEP 填 OEP_VA - ImageBase（RVA），
#   AutoSearch -> Get Imports -> Fix Dump；修复后运行验证
```

```python
# 4) pefile 检查 dump/修复后的 PE：入口、节、导入是否基本合理
import pefile
TARGET = "dump_fixed.exe"
pe = pefile.PE(TARGET)
oh = pe.OPTIONAL_HEADER
print("ImageBase", hex(oh.ImageBase), "EP", hex(oh.AddressOfEntryPoint),
      "SizeOfImage", hex(oh.SizeOfImage))
for s in pe.sections:
    print(s.Name.rstrip(b"\0"), hex(s.VirtualAddress), hex(s.Misc_VirtualSize),
          hex(s.PointerToRawData), hex(s.SizeOfRawData))
for ent in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    print("DLL", ent.dll.decode(errors="replace"), "imports", len(ent.imports))
    for imp in ent.imports[:5]:
        print("  ", hex(imp.address), imp.name)
```

**验证顺序**：`upx -t` 通过后再谈 OEP；找到 OEP 后先用字节级断点/仿真验证进入的是解压代码而非 stub；Dump 后 `pefile` 能解析节和 `AddressOfEntryPoint`；修复 IAT 后单独运行并能走原本的 `main`/校验逻辑；若程序仍崩，优先检查 OEP RVA、节对齐和导入地址，而不是反复换 OEP。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 只恢复魔数、不恢复节名/头部 | `upx -t` 仍报 `file is possibly modified/hacked/protected` / `CantUnpackException` | 按样例恢复 `UPX0/UPX1/UPX2`；用 `upx --fileinfo` 核对版本/方法；改用动态定位 OEP |
| x64 样本套用 ESP 定律 | 断点永不命中或停在错误位置 | 64 位无 `pushad`；改用 `VirtualProtect`/写原代码区/执行断点、stub 末尾跟踪；能 `upx -d` 时直接工具解包 |
| OEP 判断错误 | dump 后运行崩溃，OEP 仍在压缩 stub/跳板 | 确认入口落在恢复后的代码区、有正常函数序言和原始字符串引用；单步穿过尾部跳转并在真正的入口停 |
| Dump 缺头/对齐错 | PE 解析失败或运行即崩 | 从基址 dump 完整 `SizeOfImage`；用 Scylla 的 dump 功能；修正 `AddressOfEntryPoint`、`SizeOfImage`、节的 Raw/Virtual 大小与对齐 |
| IAT 未修或 OEP 填成 VA | 导入表为空，程序在加载/首次调用 API 时崩 | 使用 Scylla 重建导入并 Fix Dump；ImportREC 的 OEP 填 RVA；检查 `DIRECTORY_ENTRY_IMPORT` 与首个 API 地址有效性 |

**未核对/范围说明**：UPX 5.3.0 的 packheader 字段/节布局与“恢复魔数+节名即可解包”仅在本机打包的 win64/pe 样例上核对；本次未在真实题目上完整走通手动 OEP+Scylla 流程，OEP/ESP/ImportREC 细节来自列出的本地资料。
