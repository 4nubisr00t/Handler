#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""re-python-pyc-packer 辅助脚本 —— Python 打包产物判型 / pyc 头修复 / code object 反汇编。

纯标准库（struct / marshal / dis / importlib.util / json），无第三方依赖。

子命令:
  detect       在 PE/ELF/裸文件里找 PyInstaller / Nuitka / Cython / zip 特征 → 命中项 + 结论 + 下一步
  pyc-header   解析 pyc 头（16/12/8 三档布局），识别 PEP 552 hash-based；--fix 重写头（先 .bak）
  disasm-pyc   marshal.loads 后递归展开 code object（深度 8）→ 指令表 JSON / 文本

示例:
  python helper.py detect .\\dist\\app.exe --json
  python helper.py pyc-header .\\artifacts\\pyi\\core.pyc --json
  python helper.py pyc-header .\\artifacts\\pyi\\core.pyc --fix --magic a70d0d0a
  python helper.py disasm-pyc .\\artifacts\\pyi\\core.pyc --json --out artifacts/core.json

退出码: 0 = 成功；2 = 任何失败（中文报错，不出 Traceback）。
"""
from __future__ import annotations

import argparse
import dis
import hashlib
import json
import marshal
import os
import platform
import re
import struct
import sys
import types

# ---------------------------------------------------------------- 常量 / 表

PYI_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYI_COOKIE_LEN = 24                      # !8sIIII = magic + lengthofPackage + toc + tocLen + pyver

# magic(int, 小端低两字节) → (版本号, pyc 头长度)。表只是加速器：
# 权威值永远来自 importlib.util.MAGIC_NUMBER 或目标 python3x.dll 里的字面量。
MAGIC_TABLE = {
    62211: ("2.7", 8),                   # 03 f3 0d 0a
    3131:  ("3.0", 8),
    3151:  ("3.1", 8),
    3180:  ("3.2", 8),
    3230:  ("3.3", 12),
    3310:  ("3.4", 12),
    3350:  ("3.5", 12),
    3379:  ("3.6", 12),
    3394:  ("3.7", 16),                  # 3.7 起固定 16 字节（PEP 552）
    3413:  ("3.8", 16),
    3425:  ("3.9", 16),
    3439:  ("3.10", 16),
    3495:  ("3.11", 16),
    3531:  ("3.12", 16),
    3571:  ("3.13", 16),
    3627:  ("3.14", 16),
}

# 头长度分档的经验边界（magic 单调递增，未知 magic 用它粗判头长）
HDR_BOUNDS = ((3394, 16), (3230, 12), (0, 8))

PYI_TYPECODE = {
    "s": "脚本(源码/PYZ 之前的启动脚本)",
    "m": "模块(pyc)",
    "M": "模块(pyc，包内路径形态)",
    "z": "PYZ 归档(PYZ-00.pyz)",
    "Z": "PYZ 归档变体",
    "b": "二进制依赖",
    "x": "数据文件",
    "o": "运行时选项",
    "l": "拆分归档(lib 目录)",
    "d": "依赖清单",
}

SIG_PLAIN = [
    ("pyinstaller", PYI_COOKIE, "CArchive cookie 魔数：≥6 为 88B(!8sIIII64s)，≤5.x 为 24B(!8sIIII)"),
    ("pyinstaller", b"PYZ-00.pyz", "PYZ 归档名（PyInstaller ≤5.x）→ 解包后第二层要再解一次"),
    ("pyinstaller", b"PYZ.pyz", "PYZ 归档名（PyInstaller ≥6）→ 解包后第二层要再解一次"),
    ("pyinstaller", b"pyi-contents-directory", "≥6 的 'o' 类型 TOC 选项条目（内容目录名）"),
    ("pyinstaller", b"_MEIPASS", "运行时解包目录变量 → PyInstaller 强指纹"),
    ("pyinstaller", b"pyi-", "PyInstaller 运行时 rth 钩子/临时文件前缀"),
    ("pyinstaller", b"_pyi_", "PyInstaller 引导器 C 符号前缀"),
    ("pyinstaller", b"pyimod", "PyInstaller 引导模块名 pyimod0x_*（随包 Python 代码）"),
    ("pyinstaller", b"PYI_", "PyInstaller 引导器导出符号"),
    ("nuitka", b"__nuitka", "Nuitka 编译产物标记（模块名/类型串）"),
    ("nuitka", b"NUITKA_ONEFILE", "Nuitka onefile 自解压标记"),
    ("nuitka", b"Nuitka", "Nuitka 版本串/注释残留"),
    ("nuitka", b"nuitka", "Nuitka 路径/模块串"),
    ("nuitka", b"-onefile", "onefile 命令行痕迹（弱特征，需与其它命中合看）"),
    ("cython", b"PyInit_", "扩展模块初始化符号 → .pyd/.so 是 CPython 扩展"),
    ("cython", b"__pyx_", "Cython 生成代码前缀（函数/字符串表/模块状态）"),
    ("cython", b"cython_", "Cython 运行时符号"),
    ("cython", b"CYTHON_", "Cython 宏/版本串"),
    ("cython", b"__pyx_py", "Cython 运行时 API 名前缀"),
    ("zip", b"PK\x03\x04", "zip 本地文件头 → zipapp / PyOxidizer / PYZ 内嵌"),
]

SIG_REGEX = [
    ("pyinstaller", re.compile(rb"python3\d{1,2}\.dll"), "随包携带的解释器 DLL（版本可从此推 magic）"),
    ("pyinstaller", re.compile(rb"libpython3\.\d+"), "随包携带的 libpython（Linux/macOS 形态）"),
    ("zip", re.compile(rb"PK\x05\x06"), "zip 中央目录结尾 → 包尾，TOC 常在其前"),
]

LOCAL_MAGIC = None
try:                                     # 本机真实 magic，永远是第一权威
    from importlib.util import MAGIC_NUMBER as LOCAL_MAGIC  # noqa: F401
except Exception:                        # pragma: no cover
    LOCAL_MAGIC = None

LOCAL_PY = platform.python_version()


# ---------------------------------------------------------------- 基础设施

class HelperError(Exception):
    """所有可预期的失败都走这里 → 中文短句 + rc=2。"""


def _fail(ns, msg):
    if getattr(ns, "json", False):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False, indent=2))
    print("[错误] %s" % msg, file=sys.stderr)
    return 2


def _read(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise HelperError("读文件失败：%s（%s）" % (path, exc.strerror or exc))


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _find_all(buf, needle, cap=8):
    """返回 (前 cap 个偏移, 总命中数)。"""
    offs, start, total = [], 0, 0
    while True:
        i = buf.find(needle, start)
        if i < 0:
            return offs, total
        total += 1
        if len(offs) < cap:
            offs.append(i)
        start = i + 1


def _printable(needle):
    if needle == PYI_COOKIE:
        return "MEI\\x0c\\x0b\\x0a\\x0b\\x0e"
    try:
        return needle.decode("ascii")
    except UnicodeDecodeError:
        return repr(needle)


def _fmt_kind(buf):
    if len(buf) >= 4 and buf[:4] == b"\x7fELF":
        return "elf"
    if len(buf) >= 0x40 and buf[:2] == b"MZ":
        lfa = struct.unpack_from("<I", buf, 0x3C)[0] if len(buf) > 0x40 else 0
        if lfa and lfa + 4 <= len(buf) and buf[lfa:lfa + 4] == b"PE\0\0":
            return "pe"
        return "mz"
    return "raw"


# ---------------------------------------------------------------- detect

def _pyi_cookie_detail(buf, pos):
    if pos < 0 or pos + 24 > len(buf):
        return None
    magic, lengthofpackage, toc, toclen, pyver = struct.unpack_from("!8sIIII", buf, pos)
    # ≥6 的 cookie 是 !8sIIII64s（88B），尾巴 64B 是 pylib_name（如 python311.dll）
    pylib, cookie_len = "", 24
    if pos + 88 <= len(buf):
        tail = buf[pos + 24:pos + 88].split(b"\x00")[0]
        if 3 <= len(tail) <= 60 and all(32 <= c < 127 for c in tail):
            pylib, cookie_len = tail.decode("ascii", "replace"), 88
    pkg_start = pos + cookie_len - lengthofpackage
    toc_abs = (pkg_start + toc) if pkg_start >= 0 else None
    cands = []
    if (pyver >> 8) in (2, 3):
        cands.append("%d.%d" % (pyver >> 8, pyver & 0xFF))
    if pyver // 100 in (2, 3):
        cands.append("%d.%d" % (pyver // 100, pyver % 100))
    return {
        "cookie_offset": pos,
        "cookie_offset_hex": hex(pos),
        "cookie_length": cookie_len,
        "cookie_version": "6.x+ (88B !8sIIII64s)" if cookie_len == 88 else "<=5.x (24B !8sIIII)",
        "magic": _printable(magic[:8]),
        "lengthofPackage": lengthofpackage,
        "package_start": pkg_start if pkg_start >= 0 else None,
        "package_start_hex": hex(pkg_start) if pkg_start >= 0 else None,
        "toc": toc,
        "toc_abs": toc_abs,
        "toc_abs_hex": hex(toc_abs) if toc_abs is not None else None,
        "tocLen": toclen,
        "pyver_raw": pyver,
        "pyver_raw_hex": hex(pyver),
        "pyver_candidates": cands,
        "pylib_name": pylib,
        "toc_entry_layout": ("!IIIIBc 18B 头 + name 补零到 16 对齐（≥6）" if cookie_len == 88
                             else "!IIIIIc 21B 头 + name 补零（≤5.x）"),
        "note": "包起点 = cookie 起点 + cookie 长度 - lengthofPackage；toc 相对包起点；"
                "TOC 条目长度可变，必须逐条走，不能除常数",
    }


def detect(path):
    buf = _read(path)
    hits, totals = [], {}
    for group, needle, note in SIG_PLAIN:
        offs, total = _find_all(buf, needle)
        if not total:
            continue
        totals.setdefault(group, {})[_printable(needle)] = total
        for off in offs:
            hits.append({"group": group, "signature": _printable(needle),
                         "offset": off, "offset_hex": hex(off), "note": note,
                         "occurrences": total})
    for group, rx, note in SIG_REGEX:
        found, total = [], 0
        for m in rx.finditer(buf):
            total += 1
            if len(found) < 8:
                found.append(m)
        if not total:
            continue
        sig = found[0].group().decode("ascii", "replace")
        totals.setdefault(group, {})[sig + ("*" if total > 1 else "")] = total
        for m in found:
            hits.append({"group": group, "signature": m.group().decode("ascii", "replace"),
                         "offset": m.start(), "offset_hex": hex(m.start()), "note": note,
                         "occurrences": total})

    hits.sort(key=lambda h: h["offset"])
    groups = {h["group"] for h in hits}
    cookies = [h for h in hits if h["signature"] == _printable(PYI_COOKIE)]
    cookie_detail = _pyi_cookie_detail(buf, cookies[-1]["offset"]) if cookies else None
    bare_pyc = None
    if len(buf) >= 16 and buf[2:4] == b"\r\n":
        mi = struct.unpack("<H", buf[:2])[0]
        if mi in MAGIC_TABLE:
            bare_pyc = {"magic_hex": buf[:4].hex(), "magic_int": mi,
                        "version": MAGIC_TABLE[mi][0], "header_size": MAGIC_TABLE[mi][1]}
    # PyInstaller ≥6 的 'm'/'s' 条目是裸 marshal：首字节 0xE3 = TYPE_CODE，没有 16B pyc 头
    marshal_raw = bool(len(buf) > 16 and buf[0] == 0xE3 and buf[1] == 0x00
                       and struct.unpack_from("<I", buf, 1)[0] < 0x10000)

    if cookie_detail or ("pyinstaller" in groups and len(totals.get("pyinstaller", {})) >= 2):
        verdict, note = "pyinstaller", "PyInstaller 打包（CArchive 层）"
        if cookie_detail and cookie_detail["cookie_offset"] > len(buf) - 4096:
            note += " + onefile（cookie 落在文件尾部 4KB 内）"
    elif "nuitka" in groups:
        verdict, note = "nuitka", "Nuitka 编译产物（C 扩展/自解压 onefile）"
    elif "cython" in groups:
        verdict, note = "cython", "Cython 编译的 CPython 扩展（.pyd/.so，非 pyc）"
    elif bare_pyc and not groups:
        verdict = "pyc"
        note = "裸 pyc（magic %s → %s，头 %dB）" % (bare_pyc["magic_hex"],
                                                    bare_pyc["version"], bare_pyc["header_size"])
    elif marshal_raw and not groups:
        verdict = "marshal-raw"
        note = "裸 marshal code object（首字节 0xE3=TYPE_CODE，无 pyc 头）"
    elif "zip" in groups:
        verdict, note = "zip-container", "zip 容器：zipapp / PyOxidizer / shiv / PYZ 残留"
    else:
        verdict, note = "unknown", "未命中任何 Python 打包特征"

    return {
        "ok": True, "file": path, "size": len(buf), "sha256": _sha256(buf),
        "format": _fmt_kind(buf), "local_python": LOCAL_PY,
        "local_magic": LOCAL_MAGIC.hex() if LOCAL_MAGIC else None,
        "verdict": verdict, "verdict_note": note,
        "bare_pyc": bare_pyc, "marshal_raw": marshal_raw,
        "pyinstaller_cookie": cookie_detail,
        "signatures": totals,
        "hits": hits[:60],
        "hit_total": len(hits),
        "next_actions": _next_actions_detect(verdict, cookie_detail, totals, len(buf)),
    }


def _next_actions_detect(verdict, cookie, totals, size):
    act = []
    if verdict == "pyinstaller":
        act.append("备份原件后按 SKILL §1 解包：cookie 在 %s（%s），包起点 %s，TOC 绝对偏移 %s"
                   % (cookie["cookie_offset_hex"] if cookie else "?",
                      cookie["cookie_version"] if cookie else "?",
                      cookie["package_start_hex"] if cookie else "?",
                      cookie["toc_abs_hex"] if cookie else "?"))
        if cookie:
            act.append("TOC 条目布局：%s；pylib=%s（据此定 16B 头的 magic 也是这个版本的 Python）"
                       % (cookie["toc_entry_layout"], cookie["pylib_name"] or "未记录"))
        act.append("pyinstxtractor: python pyinstxtractor.py <file> → 全部落 artifacts/pyi/，"
                   "再按 typecode 看 s/m/z/b 的分布")
        if any("PYZ" in k for k in totals.get("pyinstaller", {})):
            act.append("有 PYZ 归档（≥6 叫 PYZ.pyz，≤5.x 叫 PYZ-00.pyz）→ 对 extract 目录再解一层，"
                       "PYZ 条目是 zlib 压缩的裸 marshal")
        act.append("≥6 的 'm'/'s' 条目没有 pyc 头（首字节 0xE3）→ 先补 16B 头再 disasm；"
                   "magic 对不上用 pyc-header --fix")
    elif verdict == "nuitka":
        act.append("Nuitka 不是 pyc 容器：onefile 先抓 %TEMP%\\onefile_* 解压目录，"
                   "standalone 直接看 dist/ 下的 <模块>\\*.pyd 与 __constants.bin")
        act.append("re-mcp get_strings 搜 __nuitka / NUITKA_ONEFILE，确认 dist 结构与入口模块名")
    elif verdict == "cython":
        act.append("Cython 产物按 native 扩展处理：re-mcp 看 PyInit_<mod> → 模块方法表 → "
                   "__pyx_ 前缀字符串")
        act.append("不要去找 pyc；逻辑已在机器码里，转入 re-triage-static-dynamic 的入口→主逻辑流程")
    elif verdict == "zip-container":
        act.append("按 zip 处理：unzip -l 看条目名，含 .pyc 则逐个跑 pyc-header，"
                   "含 .py 则直接读源码")
    elif verdict == "pyc":
        act.append("裸 pyc：直接 python helper.py pyc-header <file> --json，"
                   "再 disasm-pyc 导指令表；magic 与本机不符时用 --fix")
    elif verdict == "marshal-raw":
        act.append("裸 marshal：手拼 16B 头再喂给本工具——"
                   "printf 头：pymagic(4B，来自 PYZ 头 offset 4~8 或 python3x.dll) + 12 个 0x00，"
                   "后面接原 marshal 数据；或直接 pyc-header 造头")
        act.append("PYZ 条目顺序：读 PYZ 头 @8 的 !i toc_offset → marshal.loads → "
                   "[(name, (typecode, offset, length))] → zlib.decompress 每条")
    else:
        act.append("未命中：确认是否 pyc 裸文件（前 4 字节是 magic）或已加壳，"
                   "先跑 re-unpack-antidebug 的 helper scan 判型")
    if size > 200 * 1024 * 1024:
        act.append("样本 >200MB：本次为全量扫描，若只要判型可改切尾部 16KB + pyi- 前缀快扫")
    return act


def cmd_detect(ns):
    r = detect(ns.file)
    if ns.json:
        _emit(json.dumps(r, ensure_ascii=False, indent=2), ns.out)
        return 0
    lines = ["file    : %s" % r["file"],
             "size    : %d   sha256: %s" % (r["size"], r["sha256"][:32] + "…"),
             "format  : %s   local python: %s (magic %s)"
             % (r["format"], r["local_python"], r["local_magic"]),
             "verdict : %s   %s" % (r["verdict"], r["verdict_note"])]
    if r["bare_pyc"]:
        b = r["bare_pyc"]
        lines.append("pyc     : magic=%s → %s, 头 %dB（裸 pyc 判定）"
                     % (b["magic_hex"], b["version"], b["header_size"]))
    if r["pyinstaller_cookie"]:
        c = r["pyinstaller_cookie"]
        lines.append("cookie  : @%s  %s  lengthofPackage=%d  pkg_start=%s  toc_abs=%s  tocLen=%d"
                     % (c["cookie_offset_hex"], c["cookie_version"], c["lengthofPackage"],
                        c["package_start_hex"], c["toc_abs_hex"], c["tocLen"]))
        lines.append("          pyver=%s%s  pylib=%s  TOC 条目: %s"
                     % (c["pyver_raw_hex"],
                        (" → " + "/".join(c["pyver_candidates"])) if c["pyver_candidates"] else "",
                        c["pylib_name"] or "-", c["toc_entry_layout"]))
    lines.append("hits    : %d" % r["hit_total"])
    for h in r["hits"][:16]:
        lines.append("  [%-11s] %-14s %-10s x%-4d %s"
                     % (h["group"], h["signature"], h["offset_hex"], h["occurrences"], h["note"]))
    lines.append("next    :")
    for a in r["next_actions"]:
        lines.append("  -> " + a)
    _emit("\n".join(lines), ns.out)
    return 0


# ---------------------------------------------------------------- pyc-header

def _hdr_size_for(magic_int):
    for bound, size in HDR_BOUNDS:
        if magic_int >= bound:
            return size
    return 8


def _probe_body_offset(buf):
    """在 16/12/8 三档里找能让 marshal 解出 code object 的起点。

    magic 被魔改时按数值推出来的头长会错（例：0x0d0c 落在 12B 档，真实是 16B），
    这时唯一靠得住的是"哪一档能吃下去"。
    """
    for off in (16, 12, 8):
        if len(buf) <= off:
            continue
        try:
            obj = marshal.loads(buf[off:])
        except Exception:
            continue
        if isinstance(obj, types.CodeType):
            return off
    return None


def parse_pyc_header(buf, hdr_override=None):
    if len(buf) < 4:
        raise HelperError("文件不足 4 字节，不可能是 pyc")
    magic = buf[:4]
    magic_int = struct.unpack("<H", magic[:2])[0]
    ver, hdr = MAGIC_TABLE.get(magic_int, (None, _hdr_size_for(magic_int)))
    if hdr_override in (8, 12, 16):
        hdr = hdr_override
    if len(buf) < hdr:
        raise HelperError("文件长度 %d < 头长度 %d，头部被截断" % (len(buf), hdr))
    tail_ok = magic[2:4] == b"\r\n"
    out = {
        "magic": magic, "magic_hex": magic.hex(), "magic_int": magic_int,
        "magic_lo_hex": "0x%04x" % magic_int,
        "version_guess": ver, "version_source": "表" if ver else "未知（按数值插值判头长）",
        "header_size": hdr, "magic_tail_ok": tail_ok,
        "expected_magic_hex": LOCAL_MAGIC.hex() if LOCAL_MAGIC else None,
        "magic_ok": bool(LOCAL_MAGIC and magic == LOCAL_MAGIC),
        "flags": None, "hash_based": None, "check_source": None,
        "timestamp": None, "source_size": None, "source_hash": None,
        "body_offset": hdr, "body_offset_hex": hex(hdr),
    }
    if hdr >= 16:
        flags = struct.unpack_from("<I", buf, 4)[0]
        out["flags"] = flags
        out["flags_bin"] = bin(flags)
        out["hash_based"] = bool(flags & 0b01)
        out["check_source"] = bool(flags & 0b10)
        if out["hash_based"]:
            out["source_hash"] = buf[8:16].hex()
        else:
            out["timestamp"] = struct.unpack_from("<I", buf, 8)[0]
            out["source_size"] = struct.unpack_from("<I", buf, 12)[0]
    elif hdr == 12:
        out["timestamp"] = struct.unpack_from("<I", buf, 4)[0]
        out["source_size"] = struct.unpack_from("<I", buf, 8)[0]
    else:
        out["timestamp"] = struct.unpack_from("<I", buf, 4)[0]
    # magic 不可信时，用"哪一档 marshal 能吃下去"反推真实头长
    out["body_offset_probe"] = _probe_body_offset(buf)
    if out["body_offset_probe"] not in (None, hdr) and (not tail_ok or ver is None):
        out["header_warning"] = ("按 magic 推是 %dB 头，但 marshal 只在 %dB 处能解 → "
                                 "真实头长是 %dB，--fix 会自动改判（也可 --hdr-size %d 钉死）"
                                 % (hdr, out["body_offset_probe"], out["body_offset_probe"],
                                    out["body_offset_probe"]))
    return out


def _render_header(r):
    lines = ["file    : %s" % r["file"],
             "magic   : %s  (%s → %s)  header=%dB"
             % (r["magic_hex"], r["magic_lo_hex"],
                r["version_guess"] or "未知", r["header_size"]),
             "match   : %s" % ("与解释器 %s 一致" % r["local_python"] if r["magic_ok"]
                               else "与解释器 %s 不一致（本机 magic=%s）"
                                    % (r["local_python"], r["expected_magic_hex"])),
             ]
    if not r["magic_tail_ok"]:
        lines.append("warn    : magic 末两字节不是 0d 0a → 头部被魔改/手工拼接过")
    if r.get("header_warning"):
        lines.append("warn    : " + r["header_warning"])
    if r["flags"] is not None:
        lines.append("flags   : 0x%x (%s)  hash_based=%s check_source=%s"
                     % (r["flags"], r["flags_bin"], r["hash_based"], r["check_source"]))
        if r["hash_based"]:
            lines.append("src_hash: %s  （PEP 552：后 8 字节是源码哈希，不是 timestamp+size）"
                         % r["source_hash"])
    if r["timestamp"] is not None:
        lines.append("stamp   : unix=%d  src_size=%d" % (r["timestamp"], r["source_size"] or 0))
    lines.append("body    : @%s（marshal 数据起点）" % r["body_offset_hex"])
    return "\n".join(lines)


def _parse_magic_arg(text):
    if text is None or not str(text).strip():
        raise HelperError("--fix 需要 --magic <目标 magic>，例如 --magic %s（本机解释器值）"
                          % (LOCAL_MAGIC.hex() if LOCAL_MAGIC else "a70d0d0a"))
    s = str(text).strip().lower().replace("0x", "").replace(" ", "").replace("\\x", "")
    if len(s) == 8:
        try:
            return bytes.fromhex(s)
        except ValueError:
            raise HelperError("--magic 十六进制非法：%s" % text)
    if len(s) == 4:                      # 只给 magic 数值（低两字节）
        try:
            return struct.pack("<H", int(s, 16)) + b"\r\n"
        except ValueError:
            raise HelperError("--magic 数值非法：%s" % text)
    raise HelperError("--magic 需要 4 字节(8 位 hex，如 a70d0d0a) 或 2 字节数值(如 a70d)，收到：%s" % text)


def _backup(path):
    cand, i = path + ".bak", 0
    while os.path.exists(cand):
        i += 1
        cand = "%s.bak%d" % (path, i)
    try:
        with open(path, "rb") as src, open(cand, "wb") as dst:
            dst.write(src.read())
    except OSError as exc:
        raise HelperError("备份失败，已中止（未改动原文件）：%s" % exc)
    return cand


def fix_pyc(ns):
    buf = _read(ns.file)
    cur = parse_pyc_header(buf, ns.hdr_size)
    new_magic = _parse_magic_arg(ns.magic)
    if new_magic == cur["magic"] and not ns.force:
        msg = ("magic 已匹配（%s / %s），未改动；要强制重写加 --force"
               % (cur["magic_hex"], cur["version_guess"] or "未知"))
        if ns.json:
            print(json.dumps({"ok": True, "noop": True, "file": ns.file,
                              "magic": cur["magic_hex"],
                              "version_guess": cur["version_guess"],
                              "hint": "加 --force 可强制重写"}, ensure_ascii=False, indent=2))
        else:
            print(msg)
        return 0
    src_hdr, rule = cur["header_size"], "按 magic 推"
    probe = cur.get("body_offset_probe")
    if ns.hdr_size:
        src_hdr, rule = ns.hdr_size, "--hdr-size 指定"
    elif probe is not None and (not cur["magic_tail_ok"] or cur["version_guess"] is None) \
            and probe != src_hdr:
        src_hdr, rule = probe, "marshal 探测（magic 不可信，按能解出的起点）"
    if src_hdr >= 16:
        meta = b"\0" * 12 if ns.zero_meta else buf[4:16]
        meta_src = "置零" if ns.zero_meta else "保留原 flags/timestamp/size"
    else:
        meta, meta_src = b"\0" * 12, "源头仅 %dB，元数据置零（各档布局不同，硬搬会写坏 flags）" % src_hdr
    body = buf[src_hdr:]
    new = new_magic + meta + body
    target = ns.out or ns.file
    backup = _backup(ns.file)
    try:
        with open(target, "wb") as fh:
            fh.write(new)
    except OSError as exc:
        raise HelperError("写文件失败：%s（备份在 %s）" % (exc, backup))
    after = parse_pyc_header(new)
    result = {"ok": True, "file": ns.file, "target": target,
              "magic": after["magic_hex"], "version_guess": after["version_guess"],
              "src_header_size": src_hdr, "header_rule": rule,
              "body_offset": after["body_offset_hex"], "body_len": len(body),
              "meta": meta_src, "backup": backup,
              "magic_ok_local": after["magic_ok"], "local_magic": after["expected_magic_hex"]}
    if ns.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    print("已修复 : %s → magic=%s (%s), 头 %dB(%s) → 16B, body 起点 %s, 数据 %dB, 元数据：%s"
          % (target, after["magic_hex"], after["version_guess"] or "未知",
             src_hdr, rule, after["body_offset_hex"], len(body), meta_src))
    print("备份   : %s" % backup)
    if not after["magic_ok"]:
        print("[提示] 修好的 magic 与本机解释器 %s 的 %s 仍不一致："
              "marshal 仍可能解析不了，需同版本 python3x.dll / pycdc 处理"
              % (LOCAL_PY, after["expected_magic_hex"]))
    else:
        print("下一步 : python helper.py disasm-pyc \"%s\" --json" % target)
    return 0


def cmd_pyc_header(ns):
    if ns.fix:
        return fix_pyc(ns)
    if not ns.file:
        raise HelperError("pyc-header 需要文件路径")
    buf = _read(ns.file)
    r = parse_pyc_header(buf, ns.hdr_size)
    payload = {"ok": True, "file": ns.file, "size": len(buf), "sha256": _sha256(buf),
               "local_python": LOCAL_PY,
               **{k: v for k, v in r.items() if k != "magic"}}
    if ns.json:
        _emit(json.dumps(payload, ensure_ascii=False, indent=2), ns.out)
        return 0
    _emit(_render_header(payload), ns.out)
    if not r["magic_ok"]:
        print("下一步 : python helper.py pyc-header \"%s\" --fix --magic %s"
              % (ns.file, LOCAL_MAGIC.hex() if LOCAL_MAGIC else "<正确magic>"))
    return 0


# ---------------------------------------------------------------- disasm-pyc

def _jsonable(v, depth=0):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, bytes):
        return {"__type__": "bytes", "len": len(v), "hex": v[:64].hex() + ("…" if len(v) > 64 else "")}
    if isinstance(v, types.CodeType):
        return {"__type__": "code", "name": v.co_name,
                "firstlineno": v.co_firstlineno, "argcount": v.co_argcount}
    if isinstance(v, (tuple, list, frozenset, set)):
        seq = list(v)
        if depth >= 2:
            return {"__type__": "seq", "len": len(seq)}
        return [_jsonable(x, depth + 1) for x in seq]
    return {"__type__": type(v).__name__, "repr": repr(v)[:120]}


def _walk(code, out, depth, max_depth, parent):
    idx = len(out)
    item = {
        "index": idx, "parent": parent, "depth": depth,
        "name": code.co_name, "filename": code.co_filename,
        "firstlineno": code.co_firstlineno,
        "argcount": code.co_argcount, "posonlyargcount": getattr(code, "co_posonlyargcount", 0),
        "kwonlyargcount": code.co_kwonlyargcount,
        "nlocals": code.co_nlocals, "stacksize": code.co_stacksize,
        "flags": code.co_flags, "names": list(code.co_names),
        "varnames": list(code.co_varnames), "freevars": list(code.co_freevars),
        "cellvars": list(code.co_cellvars),
        "consts": [_jsonable(c) for c in code.co_consts],
        "code_hex": code.co_code[:2048].hex(),
        "code_len": len(code.co_code),
        "code_hex_truncated": len(code.co_code) > 2048,
        "instructions": [], "n_instructions": 0,
    }
    try:
        for ins in dis.get_instructions(code):
            item["instructions"].append({
                "offset": ins.offset, "opname": ins.opname,
                "arg": ins.arg, "argval": _jsonable(ins.argval),
                "argrepr": ins.argrepr, "is_jump_target": ins.is_jump_target,
            })
        item["n_instructions"] = len(item["instructions"])
    except Exception as exc:                     # 版本错配的 code object 常在半路炸
        item["error"] = "反汇编失败：%s" % exc
    out.append(item)
    if depth >= max_depth:
        return
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            _walk(const, out, depth + 1, max_depth, idx)


def disasm(path, max_depth=8, ignore_magic=False):
    buf = _read(path)
    hdr = parse_pyc_header(buf)
    if LOCAL_MAGIC is not None and hdr["magic"] != LOCAL_MAGIC and not ignore_magic:
        raise HelperError(
            "magic 不匹配：文件 %s，本机 python %s 需要 %s。"
            "先跑 pyc-header --fix --magic %s（确知真实版本时用那个值），"
            "或用同版本解释器 / pycdc 处理"
            % (hdr["magic_hex"], LOCAL_PY, LOCAL_MAGIC.hex(), LOCAL_MAGIC.hex()))
    body = buf[hdr["header_size"]:]
    try:
        code = marshal.loads(body)
    except (ValueError, EOFError) as exc:
        raise HelperError(
            "marshal 解析失败：%s。多半是 pyc 与解释器版本不同源（脚本头 magic 可改，"
            "marshal 格式改不了）——用打包进来的 python3x.dll 同版本解释器，或 pycdc" % exc)
    if not isinstance(code, types.CodeType):
        raise HelperError("marshal 结果不是 code object（%s），这不是 pyc 主体" % type(code).__name__)
    out = []
    _walk(code, out, 0, max_depth, None)
    total_ins = sum(x["n_instructions"] for x in out)
    empty = [x["index"] for x in out if not x["code_len"]]
    return {
        "ok": True, "file": path, "size": len(buf), "sha256": _sha256(buf),
        "local_python": LOCAL_PY, "magic_hex": hdr["magic_hex"],
        "version_guess": hdr["version_guess"], "header_size": hdr["header_size"],
        "marshal_offset": hdr["body_offset"],
        "max_depth": max_depth,
        "code_objects": out,
        "code_object_count": len(out),
        "instruction_total": total_ins,
        "empty_code_objects": empty,
        "warnings": (["有 %d 个 code object 的 co_code 为空（.py 只有 docstring/常量时不正常，"
                      "多半解包截断）" % len(empty)] if empty else []),
    }


def cmd_disasm(ns):
    r = disasm(ns.file, ns.max_depth, ns.ignore_magic)
    if ns.json:
        _emit(json.dumps(r, ensure_ascii=False, indent=2), ns.out)
        return 0
    lines = ["file    : %s  magic=%s (%s)  code_objects=%d  instructions=%d"
             % (r["file"], r["magic_hex"], r["version_guess"] or "未知",
                r["code_object_count"], r["instruction_total"]),
             "marshal : @%s" % hex(r["marshal_offset"])]
    for w in r["warnings"]:
        lines.append("warn    : " + w)
    for co in r["code_objects"]:
        lines.append("%s<%s>  @%s  depth=%d  args=%d  locals=%d  ins=%d  names=%s"
                     % ("  " * co["depth"], co["name"], co["firstlineno"], co["depth"],
                        co["argcount"], co["nlocals"], co["n_instructions"], co["names"][:6]))
        if co.get("error"):
            lines.append("  " * (co["depth"] + 1) + "! " + co["error"])
        for ins in co["instructions"][: ns.limit]:
            lines.append("  " * (co["depth"] + 1) + "%-5d %-22s %-6s %s%s"
                         % (ins["offset"], ins["opname"],
                            "-" if ins["arg"] is None else ins["arg"],
                            ins["argrepr"],
                            "  <<jump_target" if ins["is_jump_target"] else ""))
        if co["n_instructions"] > ns.limit:
            lines.append("  " * (co["depth"] + 1) + "… 余 %d 条（--json 全量）"
                         % (co["n_instructions"] - ns.limit))
    _emit("\n".join(lines), ns.out)
    return 0


# ---------------------------------------------------------------- 输出 / main

def _emit(text, out):
    if out:
        try:
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text + "\n")
            print("[已写出] %s" % out, file=sys.stderr)
        except OSError as exc:
            raise HelperError("写 --out 失败：%s（%s）" % (out, exc.strerror or exc))
    else:
        print(text)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-python-pyc-packer：Python 打包产物判型 / pyc 头修复 / code object 反汇编",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py detect .\\dist\\app.exe --json\n"
               "  helper.py pyc-header .\\artifacts\\pyi\\core.pyc --json\n"
               "  helper.py pyc-header .\\artifacts\\pyi\\core.pyc --fix --magic a70d0d0a\n"
               "  helper.py disasm-pyc .\\artifacts\\pyi\\core.pyc --json --out artifacts/core.json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("detect", help="打包器判型（PyInstaller/Nuitka/Cython/zip）")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", help="把结果写到文件（缺省只打印）")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("pyc-header", help="解析/修复 pyc 头（16/12/8 字节）")
    p.add_argument("file", nargs="?", help="--fix 时也用它当被修文件")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", help="--fix 时的输出路径（缺省原地改，先写 .bak）")
    p.add_argument("--fix", action="store_true", help="按 --magic 重写 16 字节头")
    p.add_argument("--magic", help="目标 magic：8 位 hex（a70d0d0a）或 4 位数值（a70d）")
    p.add_argument("--zero-meta", action="store_true", help="--fix 时把 flags/timestamp/size 置零")
    p.add_argument("--hdr-size", type=int, choices=(8, 12, 16), help="强制按某档头长解析")
    p.add_argument("--force", action="store_true", help="magic 已匹配时也重写")
    p.set_defaults(func=cmd_pyc_header)

    p = sub.add_parser("disasm-pyc", help="marshal + 递归 dis 展开 code object")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", help="把结果写到文件（缺省只打印，绝不隐式落盘）")
    p.add_argument("--max-depth", type=int, default=8, help="嵌套 code object 展开深度，默认 8")
    p.add_argument("--limit", type=int, default=200, help="文本模式每个 code object 打印条数")
    p.add_argument("--ignore-magic", action="store_true", help="magic 不匹配也硬着头皮解析")
    p.set_defaults(func=cmd_disasm)

    ns = ap.parse_args(argv)
    if ns.cmd == "pyc-header" and ns.fix and not ns.file:
        return _fail(ns, "--fix 需要文件路径")
    if ns.cmd == "pyc-header" and not ns.fix and not ns.file:
        return _fail(ns, "需要一个 pyc 文件路径")
    try:
        return ns.func(ns)
    except HelperError as exc:
        return _fail(ns, str(exc))
    except (struct.error, MemoryError) as exc:
        return _fail(ns, "二进制解析失败：%s" % exc)
    except OSError as exc:
        return _fail(ns, "系统调用失败：%s" % exc)
    except KeyboardInterrupt:
        return _fail(ns, "已中断")
    except Exception as exc:                  # 兜底：绝不出 Traceback
        return _fail(ns, "未预期错误 %s：%s" % (type(exc).__name__, exc))


if __name__ == "__main__":
    sys.exit(main())
