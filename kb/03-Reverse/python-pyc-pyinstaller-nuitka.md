---
id: python-pyc-pyinstaller-nuitka
title: "Python pyc 与 PyInstaller/PyArmor/Cython/Nuitka 解包还原"
category: 03-Reverse
subcategory: language
summary: "按容器判型逐层解出 pyc/marshal，修头后以 dis 与 pycdc 交叉还原校验逻辑。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux, android, any]
primitives: [pyc, marshal, pe, elf]
provides: [unpacking, source-recovery, bytecode-decoding]
mitigations_bypass: [obfuscation, opcode-remapping]
reliability: medium
verified_on: []
tags: [pyc, PyInstaller, pycdc, PyArmor, Nuitka, Cython, marshal, dis, pyc-magic, opcode-remap, unpack]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/languages.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/languages-compiled.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/field-notes.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 形态 | 硬指纹 | 判读 | 下一步 |
| --- | --- | --- | --- |
| PyInstaller | 尾部 `MEI\x0c\x0b\x0a\x0b\x0e`、`_MEIPASS`、`pyimod*` | CArchive 容器，内含 pyc/marshal | 先解 CArchive，再解 PYZ |
| Nuitka | `__nuitka`、`NUITKA_ONEFILE`、onefile 自解压 | 编译成原生，**没有 pyc** | 抓解包临时目录或按 native 逆向 |
| Cython | 导出 `PyInit_<mod>`、`__pyx_` 串 | CPython 扩展 `.pyd/.so` | 从 `PyMethodDef[]` 找方法入口 |
| PyArmor 8/9 | 载荷 `PY`+6 位数字、配套 `pyarmor_runtime` | 运行时解密字节码 | 先解外层，再用 1shot 静态解 |
| 裸 pyc | 前 4 字节为 magic，末两字节 `0d 0a` | 已含头部 | 去头后 `marshal.loads` |
| 裸 marshal | 首字节 `0xe3`（TYPE_CODE） | PyInstaller ≥6 的 `m/s` 条目 | 补 16B 头或直接 `marshal.loads` |
| zipapp | `PK\x03\x04` + `__main__.pyc` | 压缩包 | `unzip -l` 看条目名 |

**pyc 头三档与 Python 版本**（`importlib.util.MAGIC_NUMBER` 随版本变，不能把单版本数字当通用常量）：

| Python | 头长 | 布局 | 核对方法 |
| --- | --- | --- | --- |
| 2.7 / 3.0~3.2 | 8 | `magic4 + timestamp4` | 资料：ctf-skills field-notes |
| 3.3~3.6 | 12 | `magic4 + timestamp4 + source_size4` | 资料：同上 |
| 3.7+ | 16 | `magic4 + flags4 + (timestamp4+source_size4 \| hash8)` | PEP 552；`flags & 1` 为 hash-based，`& 2` 为 checked |
| 3.11.9 | 16 | 本机 `importlib.util.MAGIC_NUMBER = a70d0d0a` | 本机 `python -c` + `py_compile` 产物前 16B 核对 |
| 3.13.11 | 16 | 本机 `f30d0d0a` | 同上；换解释器即换值 |

**PyInstaller cookie / TOC（按版本二选一，先跑通再信任）**：

| 字段 | ≤5.x（24B, `!8sIIII`） | ≥6（88B, `!8sIIII64s`） |
| --- | --- | --- |
| `magic[8]` | +0x00 | +0x00 |
| `lengthofPackage` | +0x08 | +0x08 |
| `toc`（相对包起点） | +0x0c | +0x0c |
| `tocLen` | +0x10 | +0x10 |
| `pyver` | +0x14 | +0x14（`major*100+minor`，3.11→`0x137`） |
| `pylib_name[64]` | 无 | +0x18（如 `python311.dll`，非空） |

- TOC 条目：≥6 为 18B 头 `!IIIIBc`（`entry_length, offset, length, uncompressed_length, compression_flag(u8), typecode`），名字从 +0x12 起；≤5.x 为 21B 头 `!IIIIIc`，名字从 +0x15 起。逐条 `off += entry_length` 必须恰好到 `toc_abs + tocLen`。
- PYZ：`PYZ\0`（4B）+ **样本真实 pyc magic**（+0x04，4B）+ `toc_offset`（+0x08，i32 大端）+ 5 字节保留；`_HEADER_LENGTH = 17`。TOC 是 marshal 序列，条目数据 zlib 解压后是裸 code object。
- 版本差异：≤5.x 的 `m/s` 条目是完整 pyc；≥6 是裸 marshal（首字节 `0xe3`），必须先补头或直接按 marshal 读。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 还原顺序固定为 `EXE → CArchive → PYZ → pyc 头 → marshal code object → 指令流`；每一层都用“结构体 + 偏移 + 一次自校验”证明，不要跳到反编译器猜。
- **cookie 长度选错会把 `pkg_start` 整体偏 64 字节**，TOC 立刻变乱码。定位用 `rfind`，并同时满足 `cookie_pos + cookie_len == filesize` 与 TOC 恰好走完。
- **magic 只决定解释器版本，不修复 marshal 格式**。样本版本与本机不一致时，用随包 `python3xx.dll`/`libpython3.x.so` 的同版本解释器，或 `pycdc`；把 magic 改成本机值仍会在 `marshal.loads` 失败。magic 最权威来源是样本 PYZ 头 +0x04。
- 3.7+ 头部的 `flags & 1` 表示后 8 字节是源码哈希而非 timestamp+size；按 timestamp 解读必然得到垃圾。如果只取代码对象，直接跳过 16 字节即可（或对裸 marshal 从 0 开始）。
- PyInstaller 的 TOC 第二层 PYZ 的 TOC 是 **marshal 数据**，读取它的解释器版本必须与样本一致；否则先换解释器，不要硬解。
- `uncompyle6`/`decompyle3` 对 ≤3.8 较稳；3.9+ 用 `pycdc`。两者不一致时以 `dis`/`marshal` 为准；反编译器会“合理化”控制流。
- PyArmor 8/9 用静态 1shot；**反汇编是事实，实验性反编译只作参考**。PyArmor 7 及更早（`PYARMOR` 头）不在 1shot 的支持范围，需另寻路径。PyInstaller 包要先解包再交给 1shot。
- Nuitka onefile 运行时会自解压到 `%TEMP%/onefile_<pid>_*`（Linux `/tmp/onefile_*`）；Nuitka 的 `__constants.bin`/`__bytecode.bin` 是常量与字节码线索。Cython 没有 pyc，`PyInit_<mod>` → `PyModuleDef` → `PyMethodDef[]` 才是函数地址表。
- 若 magic 正常、`marshal.loads` 成功但 `dis` 满屏未知 opcode：怀疑 opcode 重排。找包内 `opcode.pyc` 或直接用**随包/DLL 的 opcode 表**；也可在挑战自带解释器里装 decompiler 后反编译。重映射时保留 `EXTENDED_ARG` 链。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
python -c "import importlib.util; print(importlib.util.MAGIC_NUMBER.hex())"
python -m PyInstaller --onefile app.py            # 复现实验时打包
python pyinstxtractor.py app.exe                   # 产物进 app.exe_extracted/
pycdc core.pyc > core.py                            # 跨版本反编译
python -m uncompyle6 core.pyc > core.py             # 仅旧版本（≤3.8 较稳）
python /path/to/oneshot/shot.py /path/to/scripts -r /path/to/pyarmor_runtime.so -o out/
```

```python
# 手工解 CArchive：COOKIE_LEN 与 COOKIE_FMT 必须成对改
import struct, zlib, pathlib
SRC, OUT = "app.exe", pathlib.Path("artifacts/pyi")
COOKIE_LEN, COOKIE_FMT = 88, "!8sIIII64s"          # ≤5.x: 24, "!8sIIII"
buf = pathlib.Path(SRC).read_bytes()
pos = buf.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")
magic, alen, toc, tlen, pyver = struct.unpack_from(COOKIE_FMT, buf, pos)[:5]
pkg = pos + COOKIE_LEN - alen
off, end = pkg + toc, pkg + toc + tlen
OUT.mkdir(parents=True, exist_ok=True)
while off < end:
    if COOKIE_LEN == 88:
        elen, doff, clen, ulen, cflag, tc = struct.unpack_from("!IIIIBc", buf, off); hdr = 18
    else:
        elen, doff, clen, ulen, cflag, tc = struct.unpack_from("!IIIIIc", buf, off); hdr = 21
    name = buf[off + hdr:off + elen].rstrip(b"\0").decode("utf-8", "replace")
    blob = buf[pkg + doff:pkg + doff + clen]
    (OUT / name.replace("/", "_")).write_bytes(zlib.decompress(blob) if cflag else blob)
    off += elen
assert off == end, (hex(off), hex(end))            # 不相等 = cookie/TOC 布局选错
```

```python
# 去头/补头 + 递归列出 code object（必要时改 MAGIC 与 skip）
import marshal, dis, types, pathlib
MAGIC = bytes.fromhex("a70d0d0a")                  # 以样本 PYZ[4:8] 为准，或本机 importlib.util.MAGIC_NUMBER
raw = pathlib.Path("core.pyc").read_bytes()
body = raw if raw[:1] == b"\xe3" else raw[16:]     # ≥6 裸 marshal / 3.7+ 完整 pyc
pathlib.Path("core.fixed.pyc").write_bytes(MAGIC + b"\0" * 12 + body)
code = marshal.loads(body)
def walk(c, d=0, maxd=8):
    print("  " * d + "%s @%d" % (c.co_name, c.co_firstlineno))
    for ins in dis.get_instructions(c):
        print("  " * d, ins.offset, ins.opname, ins.argrepr)
    if d < maxd:
        for k in c.co_consts:
            if isinstance(k, types.CodeType):
                walk(k, d + 1, maxd)
walk(code)
```

- Nuitka onefile：在 x64dbg 对 `CreateDirectoryW`/`GetTempPathW` 下断，或直接观察 `%TEMP%\onefile_*`；取到后对 `.pyd`/`__constants.bin` 按 native 分析。若走运行时桩路线，可在目标 cwd 放同名 `base64.py` 等桩模块记录 `__getattr__` 调用（sys.path 优先当前目录）。
- 魔改 opcode：用挑战自带解释器的 `dis.opmap`，或从随包 `python3xx.dll` 的 `_PyOpcode_OpName` 指针数组恢复真表，再按名字重映射 `co_code`；保留 `EXTENDED_ARG`，用 `types.CodeType.replace(co_code=...)` 生成新对象验证。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| TOC 解析出乱码 / 条数爆炸 | 把 88B cookie 当 24B，`pkg_start` 偏 64B；或 TOC 头长选错 | 两种布局都试，必须满足 `off == end` 与 `cookie_pos+cookie_len == filesize` |
| `marshal.loads` 报 bad marshal data / 版本错 | 用错解释器，或 magic 被改成非样本值 | 取样本 PYZ[4:8]；换同版本解释器或 `pycdc`；不要只改头 |
| `dis` 全是不认识的 opcode / 满屏 `CACHE` | opcode 表被重排 | 从随包解释器或 `_PyOpcode_OpName` 恢复真表；保留 `EXTENDED_ARG` 链 |
| PyInstaller ≥6 解出的 `m/s` 直接 `dis` 失败 | 它是裸 marshal，不是完整 pyc | 首字节为 `0xe3` 时从 offset 0 读，或补 16B 头 |
| PyArmor 1shot 报不支持 / 解出空壳 | 版本是 7.x 的 `PYARMOR` 格式，或外层 PyInstaller 没解 | 先解外层；确认 `PY`+6 位数字头；不匹配就回退 native/运行时分析 |
| Nuitka/Cython 找不到 pyc | 它们生成原生代码，不生成 pyc | 转 native：抓临时目录、找 `PyInit_*`/`PyMethodDef`/`__constants.bin` |
