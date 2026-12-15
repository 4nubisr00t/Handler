---
name: re-python-pyc-packer
title: "Python pyc 与 PyInstaller/Nuitka/Cython 逆向"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [pyc, pyinstaller, nuitka, cython, marshal, dis, opcode, 打包, 反编译]
summary: "先按 cookie/TOC/符号判出打包层，再逐层解到 pyc 或裸 marshal：头按 16/12/8 三档修，magic 以样本自带（PYZ 头 offset 4）为准，opcode 表以随包 python3x.dll 的 _PyOpcode_OpName 为准，最后 marshal+dis 递归还原校验逻辑并落画布。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3]
required_mcp_tools: [jadx-mcp, re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 dist/app.exe 跑 helper.py detect --json：cookie@0x6a1b18 是 88B 布局 → 包起点 0x54600 → TOC 0x6a0cd8 逐条走 65 项，'z' 项是 PYZ.pyz，再解一层拿 100 个模块"
  - "PYZ 里 'core' 是裸 marshal（首字节 0xE3）→ 补 16B 头 a70d0d0a → helper.py disasm-pyc 导出 3 个 code object，verify 的 62 条指令里定位 COMPARE_OP/== 与 SEED 常量表"
---

# Python pyc 与 PyInstaller/Nuitka/Cython 逆向 (`re-python-pyc-packer`)

> 一层壳一个真相：`EXE → CArchive → PYZ → pyc 头 → marshal code object → 指令流`。每一层都能用"结构体 + 偏移 + 一条命令"证伪，别跳到反编译器瞎猜。

## 0. 判型：30 分钟还是 30 秒，取决于这一步

```bash
python -V                                                   # 决定能 dis 哪个版本的 pyc
python helper.py detect ./app.exe --json                    # 特征 → verdict + next_actions
```

| 形态 | 硬指纹 | 一句话结论 | 下一步 |
| --- | --- | --- | --- |
| PyInstaller | `MEI\x0c\x0b\x0a\x0b\x0e`（文件尾部）；`_MEIPASS`；`pyimod0x_*`；`python3xx.dll` | CArchive 容器，里面是 pyc/marshal | §1 解两层 |
| Nuitka | `__nuitka`、`NUITKA_ONEFILE`、`-onefile` 自解压 | C 编译产物，**没有 pyc** | §2 转 native |
| Cython | `PyInit_<mod>`、`__pyx_`、`cython_` | CPython 扩展 `.pyd`/`.so` | §2 转 native |
| 裸 pyc | 前 4 字节 = magic，末两字节 `0d 0a` | 直接修头 + dis | §3 → §4 |
| 裸 marshal | 首字节 `0xE3`（TYPE_CODE） | ≥6 的 `m`/`s` 条目就这样 | §3.2 补头 |
| zipapp / PyOxidizer | `PK\x03\x04` + `__main__.pyc` | `unzip -l` 看条目名 | 解 zip 后回 §3 |

`re-mcp` 侧确认：`get_strings()` 拉全量串后按上表正则过滤，比 `strings` 快；PE 看 `get_imports()` 里有没有 `Py_*`（Nuitka/Cython 有，纯 PyInstaller 引导器只有 Win32 API）。

## 1. PyInstaller：cookie → TOC → PYZ 三层

### 1.1 cookie：两代布局，别背错

cookie 在文件尾部，`rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")` 定位；头的总长取决于版本，**这是最容易出错的一步**：

| 字段 | 偏移(≤5.x, 24B `!8sIIII`) | 偏移(≥6, 88B `!8sIIII64s`) |
| --- | --- | --- |
| `magic[8]` | 0x00 | 0x00 |
| `lengthofPackage` | 0x08 | 0x08 |
| `toc`（相对包起点） | 0x0C | 0x0C |
| `tocLen` | 0x10 | 0x10 |
| `pyver` | 0x14 | 0x14（`major*100+minor`，3.11 → `311`） |
| `pylib_name[64]` | — | 0x18（ASCII，`python311.dll`；≥6 要求非空） |

包起点与 TOC：`pkg_start = cookie_pos + cookie_len - lengthofPackage`，`toc_abs = pkg_start + toc`。判 cookie 长度：读 `cookie_pos+0x18` 起 64 字节，末尾全 `\0`、内容是可打印 ASCII → 88B，否则 24B。

本机实测（PyInstaller 6.20 / CPython 3.11.9 onefile）：`cookie@0x6a1b18 alen=6608240 toc=6604504 tocLen=3648 pyver=311 pylib=python311.dll` → `pkg_start=0x54600`、`toc_abs=0x6a0cd8`、`cookie_pos+88 == filesize`。

### 1.2 TOC 条目：18B 头还是 21B 头，靠"能否正好走完"验证

| 版本 | 结构 | 头长 | 名字处理 |
| --- | --- | --- | --- |
| ≥6 | `!IIIIBc` → `entry_length, offset, length(压缩后), uncompressed_length, compression_flag(u8), typecode` | 18 | `entry_length` 含名字，整体补零到 16 的整数倍 |
| ≤5.x | `!IIIIIc` → 同名字段但 `flag` 是 u32 | 21 | `entry_length = 22 + len(name)`（含结尾 `\0`） |

自检：从 `toc_abs` 逐条 `off += entry_length`，必须**恰好**停在 `toc_abs + tocLen`；走不完就是布局选错了，换另一种再试。

`typecode` 语义（落地目录由它决定）：`s`/`s1`/`s2` 启动脚本与源码、`m`/`M` 模块、`z` PYZ 归档、`b` 二进制依赖（`.pyd`/`.dll`/`.so`）、`x` 数据文件、`o` 运行时选项（≥6 才有 `pyi-contents-directory _internal`）、`l` 拆分归档、`d` 依赖清单、`n` 符号链接。

**版本分水岭（实测）**：≥6 的 `m`/`s` 条目是**裸 marshal**，首字节 `0xE3`，没有 16 字节 pyc 头；≤5.x 的条目是完整 `.pyc`（头在）。所以"解包出来直接 `dis`"只对老版本成立，新版本必须先补头（§3.2）。

### 1.3 PYZ：第二层，头 12 字节 + marshalled TOC

```text
+0x00  50 59 5a 00        "PYZ\0"
+0x04  <pyc magic 4B>     构建时的 importlib.util.MAGIC_NUMBER（★样本自带真 magic）
+0x08  <toc_offset i32 大端>
+0x0C  <5 字节零>         writer 预留 _HEADER_LENGTH = 12 + 5
```

TOC = `marshal.loads(data[toc_offset:])` → `[(name, (typecode, offset, length)), ...]`，条目数据在 `offset` 处、`length` 字节、**zlib 压缩**；解压后就是裸 marshal code object。typecode：`0` 模块、`1` 包、`2` 数据、`3` 命名空间包（PEP 420，`length=0` 也合法）。PYZ 名随版本变：≤5.x 叫 `PYZ-00.pyz`，≥6 叫 `PYZ.pyz`。

### 1.4 落地规范

```bash
cp app.exe artifacts/app.exe.orig                  # 先备份，任何解包都从副本做
python pyinstxtractor.py artifacts/app.exe.orig    # 产物一律进 artifacts/pyi/
python helper.py detect artifacts/pyi/PYZ.pyz --json
```

- 目录：`artifacts/pyi/` 只存**原样解包结果**；补过头/改过名的进 `artifacts/pyi/fixed/`；导出 JSON 进 `artifacts/json/`。原始与派生物永不混放。
- 文件名：`<typecode>_<原条目名>.<ext>`，如 `m_core.pyc`、`z_PYZ.pyz`；模块名 `a.b` 按路径建目录（`a/b.pyc`）；每次解包记一行 `条目名/typecode/offset/length/落地路径` 到 `artifacts/pyi/toc.tsv`，后面所有结论都指回这一行。

### 1.5 手工解包最小代码（不依赖 pyinstxtractor）

```python
import struct, zlib, marshal, pathlib
buf = pathlib.Path("app.exe").read_bytes()
pos = buf.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")
magic, alen, toc, tlen, pyver, lib = struct.unpack_from("!8sIIII64s", buf, pos)   # ≤5.x 用 !8sIIII
start, off, end = pos + 88 - alen, pos + 88 - alen + toc, pos + 88 - alen + toc + tlen
while off < end:                                     # 65 项、118 项都靠这条循环
    elen, doff, clen, ulen, cflag, tc = struct.unpack_from("!IIIIBc", buf, off)
    name = buf[off + 18:off + elen].rstrip(b"\0").decode()
    blob = buf[start + doff:start + doff + clen]
    pathlib.Path("artifacts/pyi", name).write_bytes(zlib.decompress(blob) if cflag else blob)
    off += elen
assert off == end                                    # 不相等 = TOC 布局选错
```

## 2. Nuitka / Cython：这两类不产生 pyc，别在 pyc 链路上耗

- **Nuitka onefile**：引导器把内容解到 `%TEMP%\onefile_<pid>_*`（Linux `/tmp/onefile_*`），里面是 `<模块名>\*.pyd` + `__constants.bin` + `__bytecode.bin`。抓法：`x64dbg-mcp` 在 `CreateDirectoryW`/`GetTempPathW` 下断，或 `strings` 拿到目录模板后直接去看；standalone 形态没有自解压，逻辑全在 `dist/<exe名>/` 的 `.pyd`。
- **Nuitka 常量**：`re-mcp search_strings("__constants")` → `get_xrefs_to` 找加载点，常量池就在那里。
- **Cython**：`PyInit_<mod>` 指向 `PyModuleDef` 初始化，方法表 `PyMethodDef[]` 的 `{name, func}` 直接给出每个 `def` 的机器码入口；`__pyx_pf_`/`__pyx_pw_` 是实现体与包装器的命名惯例，`__pyx_` 前缀串是函数名与异常消息。
- 判定：有 `PyInit_*` 导出而无 `MEI` cookie → Cython 扩展；有 `_PyRuntime`/大量 `Py_*` 且体积几十 MB → 内嵌解释器。这两类的产出节点一律落 `analysis`（native 函数），**不要**伪造 pyc 节点。

## 3. pyc 头：三档布局 + 四个真 magic 来源

### 3.1 三档

| 版本 | 头长 | 布局 |
| --- | --- | --- |
| 2.7 / 3.0~3.2 | 8 | `magic4 + timestamp4` |
| 3.3~3.6 | 12 | `magic4 + timestamp4 + source_size4` |
| 3.7+ | 16 | `magic4 + flags4 + (timestamp4 + source_size4)` 或 `(source_hash8)` |

PEP 552：`flags & 1` = hash-based → 后 8 字节是**源码哈希**，不是 timestamp+size；`flags & 2` = checked（导入时校验源）。按 timestamp 去解释 hash-based 头一定读出一坨垃圾。

### 3.2 真 magic 的四个来源（按可信度排序）

1. **本机解释器**（样本版本与本机一致时最快）：`python -c "import importlib.util;print(importlib.util.MAGIC_NUMBER.hex())"` → 本机 3.11.9 实测 `a70d0d0a`。
2. **样本自带**（最权威，跨版本也成立）：PYZ 头 `offset 4..8`。本机 onefile 实测 `50 59 5a 00 | a7 0d 0d 0a | ...`，与解释器完全一致 → 说明这就是构建时的 magic，直接拿来补头。
3. **随包解释器**：`python311.dll` / `libpython3.11.so`。`get_exports()` 找 `Py_GetVersion`（返回 `3.11.9 (tags/v3.11.9:de54cf5, ...)`）→ 版本号 → 查表得 magic；版本串是最不容易被魔改的一处。
4. **推算**：magic 低两字节是小端数值（`a7 0d` → `0x0da7` = 3495），末两字节恒为 `0d 0a`。数值随版本单调增，拿相邻已知版本插值，再与"能否 `marshal.loads` 成功"互相验证——`dis` 能出指令才算真对上。

`python helper.py pyc-header core.pyc --json` 一次给齐：`magic_hex / magic_lo_hex / version_guess / header_size / flags / hash_based / timestamp / source_size / body_offset`；`--fix --magic <hex>` 原地重写 16B 头（先落 `.bak`，元数据保留或 `--zero-meta` 置零）。

### 3.3 魔改样本：magic 对不上时先别改文件

`pyc-header` 报 `magic_tail_ok: false`（末两字节不是 `0d 0a`）→ 头是手工拼过的，先按 §3.2 第 2/3 条拿到真值；报 `magic_ok: false` 但尾字节正常 → 只是版本不同源，**改头救不了 marshal**（marshal 格式跟解释器走）。这种情况只有两条路：拿随包 DLL 的同版本解释器跑，或转 `pycdc`（它自带多版本 unmarshal）。

## 4. marshal + dis：把 code object 拆到指令

### 4.1 要读的字段

| 字段 | 用途 |
| --- | --- |
| `co_consts` | 常量池：字符串/数字/**嵌套 code object**（函数、lambda、推导式全在这） |
| `co_names` / `co_varnames` | 全局名与局部名，直接给出函数参数名与调用目标 |
| `co_code` | 指令字节流（3.11+ 含 `CACHE` 占位，定宽 2 字节/条） |
| `co_firstlineno` / `co_flags` | 反推源码行号；`0x80` 是 coroutine、`0x04` 是 `*args`，识别装饰/异步包装 |

### 4.2 递归展开

```python
import marshal, dis, types
code = marshal.loads(open("core.pyc","rb").read()[16:])     # 16 是三档里 3.7+ 的头长
def walk(c, d=0, maxd=8):
    print("  "*d + "<%s> @%d" % (c.co_name, c.co_firstlineno))
    for ins in dis.get_instructions(c): print("  "*d, ins.offset, ins.opname, ins.argrepr)
    if d < maxd:
        for k in c.co_consts:
            if isinstance(k, types.CodeType):
                walk(k, d+1, maxd)
walk(code)
```

`helper.py disasm-pyc --json` 就是这个递归的落地版（深度 8，导出 `instructions[].{offset,opname,arg,argval,is_jump_target}`）。

### 4.3 `dis` 判读表（还原 if/for 全靠这张）

| 看到 | 含义 | 还原成 |
| --- | --- | --- |
| `LOAD_CONST`+`COMPARE_OP !=`+`POP_JUMP_FORWARD_IF_FALSE` | 早退式前置检查 | `if len(x) != 8: return False` |
| `FOR_ITER` + `STORE_FAST`×n | 循环 + 解包 | `for i, ch in enumerate(body):` |
| `BINARY_SUBSCR`+`BUILD_SLICE` | 切片取值 | `s[:6]` / `s[2:]` |
| `BINARY_OP`(3.11+) / `BINARY_XOR`(≤3.10)+`LOAD_CONST 0xFF` | 逐字节混淆 | `acc ^= ord(c) * tbl[i % n] & 0xFF`（读 `argrepr` 的 `^`/`&`/`*`，别读 `arg`） |
| `JUMP_BACKWARD` / `POP_JUMP_BACKWARD` | 循环回边 | `while` 或 `for` 的尾 |
| `<listcomp>`/`<genexpr>`/`<lambda>` 出现在 `co_consts` | 推导式/闭包 | 单独展开成子节点，别当常量数字 |
| `LOAD_GLOBAL NULL + name` / `RETURN_CONST`(3.12+) | 调全局函数 / 直接返回常量 | `name(...)`；3.12 起返回值路径改道 |

外部工具：`pycdc`（C++ 写的，跨版本 unmarshal，`pycdc core.pyc` 直接出伪源码）、`uncompyle6`/`decompyle3`（≤3.8 稳，3.9+ 常炸）。策略：**先 `dis` 定位关键函数，再拿 pycdc 出伪代码做交叉**；两者不一致时以 `dis` 为准，反编译器的控制流还原会骗人。工具不在 PATH 时不要卡住——`dis` 判读表足够还原 90% 的校验函数。

## 5. 魔改 opcode 表：以随包 DLL 为准

判定：magic 对得上、`marshal.loads` 成功，但 `dis` 出来的东西"能跑不通顺"——满屏 `CACHE`/未知名字、跳转目标落在半条指令上、或者算出来的常量表根本不参与运算。这三条任一出现，先怀疑 opcode 数值被重排（打包者改过 `opcode.py` 或打了补丁），别怀疑反编译器。

定位真表（`python3xx.dll` 未 strip 时最快）：

1. `re-mcp get_strings()` 搜 `RESUME`、`RETURN_VALUE`、`POP_TOP`，拿到字符串 VA。
2. 在 `.rdata` 里搜"指向该字符串的 8 字节对齐指针"，且以 8 字节步长连续出现 ≥200 次 → 这个指针数组就是 `const char *const _PyOpcode_OpName[256]`，数组基址 = 第一个命中地址 - `index*8`。
3. 自检：数组第 `i` 项解出的名字，与官方 `opcode.opname[i]` 比，重合率 ≥80% 才算找对；对不上的那几项就是被改的 opcode（未用槽位不是合法标识符，形如 `<123>`）。

重映射（把样本字节流翻译成能被本机 `dis` 吃的形态）：

```python
real = {i: name_from_dll(i) for i in range(256)}          # DLL 真表：真 opcode → 名字
local = {name: op for op, name in enumerate(dis.opname)}  # 本机表：名字 → 本机 opcode
out = bytearray(code.co_code)
for i in range(0, len(out), 2):                            # 3.6+ 定宽 2 字节
    name = real.get(out[i])
    if name in local:
        out[i] = local[name]                              # 只换操作码字节，arg 原样
```

硬指标：重映射前后 `len(out) == len(co_code)` 且 `len(out) // 2` 与指令数一致；`EXTENDED_ARG` 链（以 `dis.opmap["EXTENDED_ARG"]` 为准，3.11 是 `0x90`）必须原样保留，否则参数宽度会错位。改完用 `types.CodeType.replace(co_code=bytes(out))` 造一个新 code object 再 `dis`，别去改磁盘上的样本。

## 6. 画布沉淀：三层收敛

```python
canvas_upsert_node(node_id="pyi_app_exe", title="打包样本 app.exe", kind="entity", parent_ids=[],
    summary="PyInstaller 6.20 onefile，88B cookie@0x6a1b18，包起点 0x54600，65 个 TOC 条目。",
    original_name="app.exe", semantic_name="pyinstaller_onefile_311", address="file offset 0x0",
    extracted_data=[{"label": "pyver", "value": "0x137", "note": "3.11 / pylib python311.dll"}],
    evidence_path="artifacts/json/detect_app.json")
canvas_upsert_node(node_id="pyi_toc", title="CArchive TOC", kind="data", parent_ids=["pyi_app_exe"],
    edge_label="extracts", summary="!IIIIBc 18B 头，65 项，z 项 PYZ.pyz → +1316775 处 marshal list 100 条。",
    original_name="toc@0x6a0cd8", semantic_name="carchive_toc", address="file offset 0x6a0cd8",
    extracted_data=[{"label": "typecode_hist", "value": "b:55 m:5 s:3 o:1 z:1"}],
    evidence_path="artifacts/pyi/toc.tsv")
canvas_group_nodes(group_id="grp_packer", title="打包层", member_ids=["pyi_app_exe", "pyi_toc"],
    collapsed_default=True)
```

- 节点粒度：打包容器 `entity` → TOC/PYZ 头/opcode 表/常量表 `data`（边 `extracts`）→ 还原出的校验函数 `analysis`（边 `calls`/`verifies`）→ 无法解释的现象 `finding` → 可复用手法 `capability`。解包层统一塞进 `grp_packer` 折叠，画布只留"容器 → 关键模块 → 校验函数"主链。
- `address` 用"能回去的坐标"：native 用 VA，pyc 用 `marshal offset 0x..`，TOC/PYZ 用 `file offset 0x..`，函数用 `co_firstlineno=12`。
- `original_name` 写工具原名（`<module>.co_consts[3]`、`sub_1400012A0`），`semantic_name` 写你起的（`verify_serial`）；两侧都留，人才对得上，Agent 也能复查。

## 7. 验收清单

- [ ] `artifacts/json/detect_*.json` 里 `verdict` 非 `unknown`，且 `pyinstaller_cookie.toc_abs` 能对上真实 TOC（逐条走完等于 `toc_abs+tocLen`）
- [ ] 解包出的每个 pyc 能跑 `pyc-header --json`：`magic_ok` 或 `magic_tail_ok` 至少一个为真，`header_size` 与 `version_guess` 自洽
- [ ] 每个 pyc 能被本机 `dis` 反汇编，`instruction_total > 0`，`empty_code_objects` 为空（有空的说明解包截断，回去查 `length`/`ulen`）
- [ ] 魔改表重映射后：`len(co_code)` 不变、`len(co_code)//2 == 指令数`、`EXTENDED_ARG` 链未断
- [ ] 核心校验函数的判定条件写成一条可复现的等式（如 `acc ^ sum(vals) == 0x1234`），并且用它算出至少 1 个通过样例
- [ ] 画布上有 `entity(packer) → data(TOC/PYZ) → analysis(verify) → finding` 链，每个节点都有 `evidence_path`；所有解包/修复动作都有 `.orig`/`.bak` 备份，原始目录与派生物目录分立
