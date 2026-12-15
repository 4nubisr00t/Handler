# pyc / PyInstaller / Nuitka / Cython · 核查清单

> 本文件是"逐项打勾"版；判读依据和结构图在 `SKILL.md`，实测样本全过程在 `examples/walkthrough.md`。
> 基准环境：Windows + CPython 3.11.9（`importlib.util.MAGIC_NUMBER = a70d0d0a`）+ PyInstaller 6.20.0。

## 0. 三条命令定范围

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 判型 | `python helper.py detect ./app.exe --json` | `verdict`、`pyinstaller_cookie.toc_abs`、`pyver_candidates`、`pylib_name` |
| 头体检 | `python helper.py pyc-header core.pyc --json` | `magic_hex`、`version_guess`、`header_size`、`hash_based`、`body_offset_probe` |
| 出指令 | `python helper.py disasm-pyc core.pyc --json --out artifacts/json/core.json` | `instruction_total`、`empty_code_objects` |

`detect` 的 `next_actions` 已经把"下一步该跑什么"写成可复制命令，先照它跑一遍再决定要不要上 IDA。

## 1. PyInstaller 结构字段速查

### 1.1 cookie（文件尾部，`MEI\x0c\x0b\x0a\x0b\x0e` 定位）

| 字段 | ≤5.x（24B, `!8sIIII`） | ≥6（88B, `!8sIIII64s`） | 用法 |
| --- | --- | --- | --- |
| `magic[8]` | +0x00 | +0x00 | `rfind` 定位 |
| `lengthofPackage` | +0x08 | +0x08 | 包总长 |
| `toc` | +0x0C | +0x0C | 相对包起点 |
| `tocLen` | +0x10 | +0x10 | TOC 字节数（不是条目数） |
| `pyver` | +0x14 | +0x14 | ≥6 是 `major*100+minor`（3.11→`0x137`） |
| `pylib_name[64]` | 无 | +0x18 | ASCII，如 `python311.dll`；为空说明不是 ≥6 |
| 派生 | — | — | `pkg_start = cookie_pos + len - lengthofPackage`；`toc_abs = pkg_start + toc` |

自检：`cookie_pos + cookie_len == filesize`（≥6 onefile 恒成立，本机实测 `0x6a1b18 + 88 = 0x6a1b70`）。

### 1.2 TOC 条目

| 字段 | ≥6（18B 头 `!IIIIBc`） | ≤5.x（21B 头 `!IIIIIc`） |
| --- | --- | --- |
| `entry_length` | +0x00，含名字与补零，整体 16 对齐 | +0x00，`= 22 + len(name)` |
| `offset` | +0x04（相对包起点） | +0x04 |
| `length` | +0x08（压缩后） | +0x08 |
| `uncompressed_length` | +0x0C | +0x0C |
| 压缩标志 | +0x10 `u8` | +0x10 `u32` |
| `typecode` | +0x11 | +0x14 |
| `name` | +0x12 起，`\0` 填充 | +0x15 起 |
| 数据 | `buf[pkg_start+offset : +length]`，标志为 1 则 zlib | 同 |

自检：逐条 `off += entry_length` 必须**恰好**落在 `toc_abs + tocLen`；否则换另一种布局重跑（这是唯一可靠的判别方式）。

`typecode` 落地表：`s/s1/s2` 脚本、`m/M` 模块、`z` PYZ、`b` 二进制、`x` 数据、`o` 选项、`l` 拆分归档、`d` 依赖清单、`n` 软链。

### 1.3 PYZ（第二层）

| 偏移 | 内容 | 说明 |
| --- | --- | --- |
| +0x00 | `50 59 5a 00` | `PYZ\0` |
| +0x04 | pyc magic（4B） | ★构建时的真 magic，跨版本也成立 |
| +0x08 | `toc_offset`（i32 大端） | 相对 PYZ 文件头 |
| +0x0C | 5 字节零 | writer 预留 `12+5` |

- TOC = `marshal.loads(data[toc_offset:])` → `[(name, (typecode, offset, length)), ...]`；typecode `0` 模块 / `1` 包 / `2` 数据 / `3` 命名空间包。
- 条目数据 zlib 解压后是**裸 marshal code object**（无 pyc 头）。
- 文件名：≤5.x `PYZ-00.pyz`，≥6 `PYZ.pyz`。

## 2. pyc 头三档

| 版本 | 头长 | 布局 | 备注 |
| --- | --- | --- | --- |
| 2.7 / 3.0~3.2 | 8 | `magic4 + timestamp4` | 无 size |
| 3.3~3.6 | 12 | `magic4 + timestamp4 + size4` | |
| 3.7+ | 16 | `magic4 + flags4 + (ts4+size4 \| hash8)` | PEP 552 |

`flags` 位：`&1` hash-based（后 8B 是源码哈希）、`&2` checked（导入时校验源）。hash-based 时 `timestamp/source_size` 必须报 `null`，硬解就是垃圾。

## 3. magic 定位矩阵

| 来源 | 命令 / 位置 | 可信度 | 备注 |
| --- | --- | --- | --- |
| 本机解释器 | `python -c "import importlib.util;print(importlib.util.MAGIC_NUMBER.hex())"` | 中（要求同版本） | 本机 3.11.9 = `a70d0d0a` |
| 样本 PYZ 头 | `offset 4..8` 的 4 字节 | 高 | 实测 `a7 0d 0d 0a` |
| 随包解释器 | `Py_GetVersion` 导出 → 版本串 → 查表 | 高 | 版本串不易被改 |
| 数值推算 | 低两字节小端 → 表/插值，末两字节恒 `0d 0a` | 中 | 必须与 `marshal.loads` 成功互相验证 |

魔改判据：`magic_tail_ok=false`（末两字节不是 `0d 0a`）→ 头是拼的；`magic_ok=false` 但尾字节正常 → 版本不同源，改头救不了 marshal。

## 4. helper.py 参数表

| 子命令 | 关键参数 | 语义 / 坑 |
| --- | --- | --- |
| `detect FILE` | `--json` `--out PATH` | 判型；`--out` 缺省只打印 |
| `pyc-header FILE` | `--json` `--hdr-size {8,12,16}` | 纯解析；`body_offset_probe` 会揭发"magic 推错头长" |
| `pyc-header FILE --fix` | `--magic HEX` `--out PATH` `--zero-meta` `--force` | 先写 `.bak`；magic 不可信时自动按 marshal 探测改判 |
| `disasm-pyc FILE` | `--json` `--out PATH` `--max-depth` `--limit` `--ignore-magic` | 深度默认 8；不写文件除非给 `--out` |

退出码：`0` 成功、`2` 任何失败（中文短句，不出 Traceback）。

## 5. 解包后逐项核查

- [ ] 原件已备份为 `artifacts/<name>.orig`，解包只对副本做
- [ ] `artifacts/pyi/toc.tsv` 有 `条目名/typecode/offset/length/落地路径` 全量记录
- [ ] 逐条走 TOC 的偏移断言通过（`off == end`）
- [ ] `.pyc` 数量与 TOC 里 `m`/`M` + PYZ 条目数对得上，没有凭空少文件
- [ ] 每个 pyc 的 `header_size` 与 `version_guess` 自洽，`hash_based` 为真时不解释 timestamp
- [ ] `disasm-pyc` 的 `empty_code_objects` 为空
- [ ] 裸 marshal（首字节 `0xE3`）已补 16B 头，补头用的 magic 有出处（PYZ 头 / 版本串）
- [ ] 反编译结果与 `dis` 一致；不一致时以 `dis` 为准并在画布 `extracted_data` 记冲突

## 6. `dis` 判读 checklist

- [ ] 返回值被谁用？（`COMPARE_OP` 后的 `POP_JUMP_*` 就是判定分支）
- [ ] 循环上界是常量还是参数？（常量→算法，参数→解析器）
- [ ] `co_consts` 里有没有嵌套 `code object`？（`<lambda>`/`<listcomp>` 是闭包，要单独展开）
- [ ] 常量池里有没有可疑表？（长度 6/16/56 的 list/tuple 多为 SEED/S 盒/置换表）
- [ ] 有没有 `LOAD_GLOBAL` 到 `hashlib`/`base64`/`hmac`？（校验多半在哈希/编码后面）
- [ ] `EXTENDED_ARG` 是否成链？（重映射时必须原样保留，否则参数宽度错位）
- [ ] 3.11 的 `CACHE` 是否被当成了真指令？（`dis.get_instructions` 默认隐藏，别手数 `co_code`）

## 7. 画布字段规范

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | 语义前缀+坐标，如 `pyi_toc`、`co_verify`，别用随机串 |
| `title` / `summary` | 是 | 人类可读；summary 里带可核对的数字（偏移、条目数、指令数） |
| `kind` | 是 | 容器 `entity`、结构/常量表 `data`、还原逻辑 `analysis`、现象 `finding`、手法 `capability`、收敛 `group` |
| `parent_ids` / `edge_label` | 有父节点时 | 边只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes` |
| `original_name` / `semantic_name` | 建议 | 工具原名 vs 你起的名字，两侧都留 |
| `address` | 建议 | native VA / `file offset 0x..` / `marshal offset 0x..` / `co_firstlineno=N` |
| `extracted_data` | 有事实就填 | `[{label, value, note?}]`；opcode 重映射、头修复结论写这里 |
| `evidence_path` | 建议 | `artifacts/json/*.json`、`artifacts/pyi/toc.tsv`，人点开就能核对 |

## 8. 误报与坑

- `MEI` 魔数在任意二进制里都可能偶然出现：必须同时满足"cookie 在尾部 + `cookie_pos+len == filesize` + TOC 走完"三条才算数。
- cookie 长度选错会把 `pkg_start` 整体偏移 64 字节，TOC 立刻变成乱码——别急着怀疑加密，先换布局。
- magic 被改后按数值推头长会错档（`0x0d0c` 会被推成 12B），以 `body_offset_probe` 为准，或用 `--hdr-size` 钉死。
- `marshal.loads` 成功但 `dis` 出满屏 `CACHE`/未知 opname：opcode 表被重排，回 SKILL §5 用随包 DLL 的表重映射。
- `uncompyle6`/`decompyle3` 在 3.9+ 上常出错误代码而不报错：先 `python -m py_compile` 回编一次验证语法，再读逻辑。
- 一个 `.pyc` 反编译出来"没有主逻辑"：多半主逻辑在 PYZ 里的另一个模块，或入口是 TOC 的 `s` 条目（启动脚本）。
- Flask/Django 类样本的密钥常被放进 `x` 型数据文件而不是代码里：按 typecode 过滤一遍 `x`，别只盯 `.pyc`。

## 9. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/json/detect_*.json` | 判型快照 + `next_actions` |
| `artifacts/pyi/toc.tsv` | 全量 TOC：名 / typecode / offset / length / 落地路径 |
| `artifacts/json/*.json` | 每个 pyc 的 `disasm-pyc` 全量指令表 |
| `artifacts/pyi/fixed/` | 补头/改名的派生物（与原始解包目录分立） |
| 画布 | `entity(容器) → data(TOC/PYZ/常量表) → analysis(校验函数) → finding` |
