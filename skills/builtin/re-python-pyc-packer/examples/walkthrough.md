# PyInstaller onefile 全流程推演（实测，非示意）

> 样本自建、每步都跑过。环境：Windows 10 + CPython 3.11.9 + PyInstaller 6.20.0。
> 下文所有偏移/长度/指令数都是本次运行的真实值，可以照着复现。

## 0. 样本：两文件，含一个注册码校验

```python
# core.py
SEED = [0x13, 0x37, 0x5A, 0xC0, 0x7E, 0x22]
def keygen(name):                     # acc 初值 0x5F3759DF，逐字符混入
    acc = 0x5F3759DF
    for ch in name: acc = ((acc << 5) ^ (acc >> 3) ^ ord(ch)) & 0xFFFFFFFF
    return "%08X" % acc
def verify(serial):                   # 8 位：前 6 位主体 + 2 位 XOR 校验
    if len(serial) != 8: return False
    body = serial[:6]; chk = 0
    for i, ch in enumerate(body): chk ^= (ord(ch) * SEED[i % len(SEED)]) & 0xFF
    tail = "%02X" % chk
    return serial.upper() == (body.upper() + tail)
# app.py：读 argv[1] → verify → 打印 OK/FAIL，失败时打印 keygen(USERNAME) 提示
```

```powershell
python -m PyInstaller --onefile --console --clean --distpath dist --workpath build app.py
# → dist\app.exe  6,953,840 B
#   sha256 bceb3ba8bf4763c116544b325b7db395c61fcf78912d40e21479313de4d35961
```

## 1. detect：30 秒定型

```powershell
python helper.py detect dist\app.exe
```

```text
verdict : pyinstaller   PyInstaller 打包（CArchive 层） + onefile（cookie 落在文件尾部 4KB 内）
cookie  : @0x6a1b18  6.x+ (88B !8sIIII64s)  lengthofPackage=6608240  pkg_start=0x54600  toc_abs=0x6a0cd8  tocLen=3648
          pyver=0x137 → 3.11  pylib=python311.dll  TOC 条目: !IIIIBc 18B 头 + name 补零到 16 对齐（≥6）
hits    : 27   # PYI_ x9、pyi- x6、_MEIPASS x2、pyimod x4、PYZ.pyz x1、python311.dll x2
```

结论三句话：①88B cookie → PyInstaller ≥6，TOC 条目是 18B 头；②`pyver=0x137`=311 → 3.11，`pylib=python311.dll` 与 `python -V`(3.11.9) 一致，本机可以直接 `dis`；③`cookie_pos+88 = 0x6a1b70 = filesize`，TOC 位置可信。

## 2. 解包 CArchive：65 项，逐条落地

```python
import struct, zlib, pathlib
buf = pathlib.Path("dist/app.exe").read_bytes()
pos = buf.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")
magic, alen, toc, tlen, pyver, lib = struct.unpack_from("!8sIIII64s", buf, pos)
start, off, end = pos + 88 - alen, pos + 88 - alen + toc, pos + 88 - alen + toc + tlen
rows = []
while off < end:
    elen, doff, clen, ulen, cflag, tc = struct.unpack_from("!IIIIBc", buf, off)
    name = buf[off + 18:off + elen].rstrip(b"\0").decode()
    blob = buf[start + doff:start + doff + clen]
    rows.append((tc.decode(), name, doff, clen, ulen, cflag, elen))
    p = pathlib.Path("artifacts/pyi") / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if tc != b"o":                                   # 'o' 是选项条目，没有数据
        p.write_bytes(zlib.decompress(blob) if cflag else blob)
    off += elen
assert off == end, (hex(off), hex(end))
```

真实 TOC 片段（`off == end` 成立，65 项）：

```text
tc=m name=struct               offset=0        clen=248      ulen=344      cflag=1 entrylen=32
tc=m name=pyimod01_archive     offset=248      clen=2926     ulen=5421     cflag=1 entrylen=48
tc=s name=pyiboot01_bootstrap  offset=21085    clen=1057     ulen=1819     cflag=1 entrylen=48
tc=s name=app                  offset=23688    clen=853      ulen=1341     cflag=1 entrylen=32
tc=z name=PYZ.pyz              offset=5284389  clen=1320115  ulen=1320115  cflag=0 entrylen=32
```

typecode 直方图 `b:55 m:5 s:3 o:1 z:1` → 55 个二进制依赖不用看，`m`+`z` 才是代码。注意 `entrylen` 全是 16 的倍数（32/48），这就是 ≥6 的补零对齐。

**关键陷阱**：`m`/`s` 条目落盘后首字节是 `0xE3`，不是 `a7 0d 0d 0a`——≥6 不再往 CArchive 里塞 pyc 头，落盘得到的是**裸 marshal**：

```powershell
python helper.py detect artifacts\pyi\struct.pyc
# verdict : marshal-raw   裸 marshal code object（首字节 0xE3=TYPE_CODE，无 pyc 头）
```

## 3. PYZ 第二层：100 个模块

```python
import marshal
pb = open("artifacts/pyi/PYZ.pyz", "rb").read()
print(pb[:17].hex())                       # 50595a00 a70d0d0a 001417a7 0000000000
tp = struct.unpack("!i", pb[8:12])[0]      # 1316775
toc = marshal.loads(pb[tp:])               # 100 条
print(toc[0])                              # ('_compat_pickle', (0, 17, 3932))
```

- `+0x04` 的 `a7 0d 0d 0a` 就是构建时的真 magic，**比查表更可靠**：后面补头直接用它。
- `+0x08` 的 `00 14 17 a7` 是大端 1316775，`1,320,115` 字节里 TOC 就压在这之后。
- 条目的 `offset=17` 说明数据紧跟 `12+5` 的头；`typecode=0` 是普通模块（`1` 包、`2` 数据、`3` 命名空间）。

取 `core`：`(typecode, offset, length) = (0, 240147, 774)` → `zlib.decompress(pb[240147:240921])` → 1214 字节裸 marshal。

## 4. 补 16B 头 + 头体检

```powershell
# 写法：magic 用 PYZ 头里的真值（a70d0d0a），后面 12 字节置零，再接 1214 字节 marshal
python -c "import pathlib;p=pathlib.Path('artifacts/pyi');m=(p/'pyz_core.marshal').read_bytes();(p/'pyz_core.pyc').write_bytes(bytes.fromhex('a70d0d0a')+b'\0'*12+m);print(len(m))"
python helper.py pyc-header artifacts\pyi\pyz_core.pyc
```

```text
magic   : a70d0d0a  (0x0da7 → 3.11)  header=16B
match   : 与解释器 3.11.9 一致
flags   : 0x0 (0b0)  hash_based=False check_source=False
stamp   : unix=0  src_size=0                   # 手工补的头，元数据全零是正常的
body    : @0x10（marshal 数据起点）
```

手工补的头 `flags=0` 表示 timestamp-based 且不校验源，`unix=0` 不会导致导入被拒（只有 `checked` 型才校验），所以这里不需要造假时间戳。

## 5. `disasm-pyc`：3 个 code object / 112 条指令

```powershell
python helper.py disasm-pyc artifacts\pyi\pyz_core.pyc --json --out artifacts\json\core.json
```

`artifacts/json/core.json` 的 `code_objects` 摘要（`instruction_total=112`）：

```text
<module>  depth 0  ins 23  firstlineno 1  names ['SEED','str','keygen','bool','verify']
keygen    depth 1  ins 27  firstlineno 3  varnames ['name','acc','ch']
verify    depth 1  ins 62  firstlineno 9  varnames ['serial','body','chk','i','ch','tail']
```

文本模式的同一份数据长这样（`--limit 3` 截断）：

```text
file    : ...\pyz_core.pyc  magic=a70d0d0a (3.11)  code_objects=3  instructions=112
<<module>>  @1  depth=0  args=0  locals=0  ins=23  names=['SEED', 'str', 'keygen', 'bool', 'verify']
  0     RESUME                 0
  2     BUILD_LIST             0
  4     LOAD_CONST             0      (19, 55, 90, 192, 126, 34)
  … 余 20 条（--json 全量）
```

三层一次拿全：模块体的 `co_names` 直接点出 `keygen`/`verify` 两个函数名，常量池里的 `0x5F3759DF` 是 `keygen` 的初值（Quake 快速平方根倒数魔数，一眼可疑），`verify` 的 varnames 里有 `body`/`chk`/`tail`，语义几乎是自解释的。

## 6. 读 `verify`：62 条指令还原成一行等式

（指令摘录，按判读顺序整理过，原始全文在 `artifacts/json/core.json`）

```text
    2 LOAD_GLOBAL  NULL + len        14 LOAD_FAST  serial      30 LOAD_CONST 8
   32 COMPARE_OP   !=                38 POP_JUMP_FORWARD_IF_FALSE  → 44
   40 LOAD_CONST   False             42 RETURN_VALUE            # 早退：if len(serial) != 8: return False
   44..62  serial[:6] → STORE_FAST body                        # BUILD_SLICE 2 + BINARY_SUBSCR
   98 FOR_ITER 61 → 222              104 UNPACK_SEQUENCE 2       # for i, ch in enumerate(body)
  204 BINARY_OP *  208 LOAD_CONST 255  210 BINARY_OP &  214 BINARY_OP ^=  218 STORE_FAST chk
  220 JUMP_BACKWARD 62 → 98                                     # 循环回边
  222 LOAD_CONST '%02X' 224 LOAD_FAST chk 226 BINARY_OP %  230 STORE_FAST tail
  310 BINARY_OP +  314 COMPARE_OP ==  320 RETURN_VALUE          # serial.upper() == body.upper()+tail
```

判读三步（SKILL §4.3 那张表的实际用法）：
1. `COMPARE_OP != → POP_JUMP_FORWARD_IF_FALSE → RETURN False` = 参数长度前置检查，边界 `8`。
2. `FOR_ITER`/`JUMP_BACKWARD` 圈出的 98~220 是循环体，体里只有 `*`、`& 0xFF`、`^=` —— 逐字节异或混淆；`co_names = ['len','enumerate','ord','SEED','upper']`，所以循环体里紧跟 `ord` 的那个 `LOAD_GLOBAL` 就是 `SEED` 常量表。
3. 尾部 `%02X` + 字符串拼接 + `==` —— 校验和以大写十六进制两位附加在末尾。

合并成一行等式（这就是画布 `analysis` 节点该写的东西）：

```text
ok ⟺ len(s)==8 ∧ s.upper() == s[:6].upper() + '%02X' % XOR_i( (ord(s[i]) * SEED[i%6]) & 0xFF )
```

## 7. magic 不匹配的修复（真踩坑：头长也会被带错）

模拟"打包者把 magic 打乱/被别的工具抹过"：把前 4 字节改成 `0c 0d 0a 0d`。

```powershell
python helper.py disasm-pyc artifacts\fixed\core.pyc --json
# rc=2
# {"ok": false, "error": "magic 不匹配：文件 0c0d0a0d，本机 python 3.11.9 需要 a70d0d0a。
#   先跑 pyc-header --fix --magic a70d0d0a（确知真实版本时用那个值），或用同版本解释器 / pycdc 处理"}
```

先体检，别急着改：

```text
magic   : 0c0d0a0d  (0x0d0c → 未知)  header=12B
warn    : magic 末两字节不是 0d 0a → 头部被魔改/手工拼接过
warn    : 按 magic 推是 12B 头，但 marshal 只在 16B 处能解 → 真实头长是 16B，--fix 会自动改判
```

**这里是最容易翻车的地方**：`0x0d0c` 落在 12B 档，如果直接照"magic 推出来的头长"切 12 字节当 body，`--fix` 会把 4 字节真头当数据保留下来，之后 `marshal` 必然报 `bad marshal data (unknown type code)`——第一次就是这么炸的。工具改成先试 `16/12/8` 哪一档能 marshal 出 code object，`--fix` 自动改判：

```powershell
python helper.py pyc-header artifacts\fixed\core.pyc --fix --magic a70d0d0a
# 已修复 : ...\core.pyc → magic=a70d0d0a (3.11), 头 16B(marshal 探测（magic 不可信，按能解出的起点）) → 16B,
#          body 起点 0x10, 数据 1214B, 元数据：保留原 flags/timestamp/size
# 备份   : ...\core.pyc.bak
python helper.py disasm-pyc artifacts\fixed\core.pyc --json --out artifacts\json\core.json
# 文本头部：magic=a70d0d0a (3.11)  code_objects=3  instructions=112     ← 与修复前一致
```

判据：修复后 `instruction_total` 必须与"没被破坏时"的 112 一致；`body_offset_probe` 若给出与 magic 推的不同档位，说明头部结构本身被改过，此时**不要**相信 `timestamp/source_size`，用 `--zero-meta`。

## 8. 回验：拿推导出的 serial 跑原 exe

```powershell
@'
b = "ABCDEF"; S = [19, 55, 90, 192, 126, 34]; c = 0
for i, x in enumerate(b): c ^= (ord(x) * S[i % 6]) & 0xFF
print(b + "%02X" % c)                 # → ABCDEFC9
'@ | Set-Content chk.py
python chk.py
dist\app.exe ABCDEFC9         # → serial=ABCDEFC9 -> OK   (exit 0)
dist\app.exe ZZZZZZZZ         # → serial=ZZZZZZZZ -> FAIL (exit 1，并打印 keygen 提示)
```

静态结论被二进制自己确认了，这一条比任何反编译器的输出都硬。

## 9. 画布收敛

```python
canvas_upsert_node(node_id="pyi_app_exe", title="打包样本 app.exe", kind="entity", parent_ids=[],
    summary="PyInstaller 6.20 onefile，6953840B，88B cookie@0x6a1b18，包起点 0x54600，65 个 TOC 条目，pyver 3.11。",
    original_name="app.exe", semantic_name="pyinstaller6_onefile_cpython311",
    address="file offset 0x0",
    extracted_data=[{"label": "sha256", "value": "bceb3ba8bf4763c116544b325b7db395c61fcf78912d40e21479313de4d35961"},
                    {"label": "pylib", "value": "python311.dll", "note": "与本机 3.11.9 同源，可直接 dis"}],
    evidence_path="artifacts/json/detect_app.json")

canvas_upsert_node(node_id="pyi_toc", title="CArchive TOC（65 项）", kind="data",
    parent_ids=["pyi_app_exe"], edge_label="extracts",
    summary="!IIIIBc 18B 头 + 16 对齐；typecode 直方图 b:55 m:5 s:3 o:1 z:1；逐条走完恰好等于 toc_abs+tocLen。",
    original_name="toc@0x6a0cd8", semantic_name="carchive_toc", address="file offset 0x6a0cd8",
    extracted_data=[{"label": "z 条目", "value": "PYZ.pyz", "note": "offset 5284389 clen 1320115 cflag 0"},
                    {"label": "m 条目", "value": "5 个", "note": "均为裸 marshal，首字节 0xE3"}],
    evidence_path="artifacts/pyi/toc.tsv")

canvas_upsert_node(node_id="pyz_archive", title="PYZ.pyz（100 模块）", kind="data",
    parent_ids=["pyi_toc"], edge_label="extracts",
    summary="头 17B：PYZ\\0 + magic a70d0d0a + toc_offset 1316775；TOC 是 marshal list，条目 (name,(tc,off,len))。",
    original_name="PYZ.pyz", semantic_name="pyz_archive", address="file offset 0x55e825",
    extracted_data=[{"label": "true_magic", "value": "a70d0d0a", "note": "取自 PYZ 头 offset 4，补头时以此为准"},
                    {"label": "entry_count", "value": "100"},
                    {"label": "toc_offset", "value": "1316775", "note": "PYZ 内偏移，marshal list 起点"}],
    evidence_path="artifacts/pyi/PYZ.pyz")

canvas_upsert_node(node_id="co_verify", title="注册码校验 verify", kind="analysis",
    parent_ids=["pyz_archive"], edge_label="extracts",
    summary="core 模块 co_consts[5]（co_consts[3] 是 keygen）；62 条指令：len!=8 早退 → body[:6] 逐字节 XOR → 追加 %02X 校验位后全串比较。",
    original_name="core.co_consts[5] -> <code verify>", semantic_name="verify_serial",
    address="marshal offset 0x10 / co_firstlineno=9",
    extracted_data=[{"label": "等式", "value": "s.upper()==s[:6].upper()+'%02X'%XOR((ord(s[i])*SEED[i%6])&0xFF)"},
                    {"label": "SEED", "value": "(19,55,90,192,126,34)", "note": "co_consts[0] 的 tuple"},
                    {"label": "边界", "value": "len==8，取前 6 位"}],
    evidence_path="artifacts/json/core.json")

canvas_upsert_node(node_id="find_serial", title="通过样例 ABCDEFC9", kind="finding",
    parent_ids=["co_verify"], edge_label="verifies",
    summary="由等式反算 chk=0xC9；跑原 exe 输出 OK（exit 0），ZZZZZZZZ 输出 FAIL（exit 1）。",
    original_name="ABCDEFC9", semantic_name="valid_serial_sample", address="n/a",
    extracted_data=[{"label": "exit_code", "value": "0", "note": "app.exe ABCDEFC9"}],
    evidence_path="artifacts/logs/app_run.txt")

canvas_group_nodes(group_id="grp_packer", title="PyInstaller 打包层",
    member_ids=["pyi_app_exe", "pyi_toc", "pyz_archive"], collapsed_default=True)
```

主链：`pyi_app_exe --extracts--> pyi_toc --extracts--> pyz_archive --extracts--> co_verify --verifies--> find_serial`；打包三层折叠进 `grp_packer`，画布上只留"容器 → 模块 → 校验 → 样例"。

## 10. 复盘表

| 阶段 | 实际动作 | 耗时占比 | 踩到的坑 | 下次直接怎么做 |
| --- | --- | --- | --- | --- |
| 判型 | `detect` 一次 | 5% | 一开始按 24B cookie 算，`pkg_start` 差 64B，TOC 全是乱码 | 先看 `cookie_version` 字段，≥6 用 88B |
| 解包 | 12 行 struct 循环 | 20% | `m`/`s` 落盘没有 pyc 头，直接 `dis` 报错 | 首字节 `0xE3` 就是裸 marshal，先补头 |
| PYZ | marshal TOC + zlib | 10% | 以为 TOC 是二进制定长条目，实际是 `marshal.dumps(list)` | 读 `+0x08` 的 toc_offset 后直接 `marshal.loads` |
| 反汇编 | `disasm-pyc` 出 112 条 | 10% | 手数 `co_code` 把 `CACHE` 当指令，条数对不上 | 用 `dis.get_instructions`，别自己切字节 |
| 读逻辑 | 判读表 3 步定边界/循环/比较 | 25% | 一开始盯着 `BINARY_OP 25` 猜运算符 | `BINARY_OP` 的 `argrepr` 直接写着 `^=`/`*`/`&`，读 repr 别读 arg |
| 修头 | `--fix` + probe 改判 | 15% | 12B/16B 判错，`marshal` 报 unknown type code | `body_offset_probe` 不信 magic；不行就 `--zero-meta` |
| 回验 | 反算 serial 跑 exe | 5% | — | 每条静态结论都找一条运行时证据 |
| 画布 | 5 节点 + 1 group | 10% | summary 里只写"已解包"，人看不出价值 | summary 必带偏移/条目数/指令数三个数字 |
