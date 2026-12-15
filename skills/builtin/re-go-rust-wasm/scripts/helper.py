#!/usr/bin/env python3
"""re-go-rust-wasm 辅助脚本 —— Go/Rust 剥离符号画像 + WebAssembly 段结构解析（零第三方依赖）。

子命令：
  inspect       类型判定(PE/ELF/WASM/raw) → Go 指纹(buildid/buildinfo/`\\.gopclntab` header)
                → Rust 指纹(panic 串统计+样本) → WASM 段表/import/export/custom/函数体数
  wasm-exports  只出导出表(name/kind/index) + 可直接跑的 Node 调用脚手架

示例：
  python helper.py inspect ./chall --json
  python helper.py inspect ./module.wasm
  python helper.py wasm-exports ./module.wasm --json

退出码：0 正常；2 输入损坏/截断/路径不可读（中文报错，不抛 Traceback）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys

MAGIC_BUILDINFO = b"\xff Go buildinf:"
MARK_BUILDID = b"Go build ID:"
MARK_GO_MAIN = (b"runtime.main", b"runtime.rt0_go", b"main.main", b"main.main.func1", b"runtime.gopanic")
PCLN_MAGICS = {
    0xFFFFFFF1: "go1.16+（1.18/1.20/1.21 同族：magic+00 00+minLC+ptrSize）",
    0xFFFFFFF0: "go1.2~go1.15（同族 header，functab 布局不同）",
    0xFFFFFFFA: "legacy ver12（go1.2~1.11 早期构建，少见于新样本）",
    0xFFFFFFFB: "legacy ver11（go1.2 前段）",
}
SEC_NAMES = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory",
             6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data",
             12: "datacount", 13: "tag"}
KINDS = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
RUST_PATTERNS = {
    "panicked_at": re.compile(rb"panicked at "),
    "core_panicking": re.compile(rb"core::panicking|rust_begin_unwind|rust_panic"),
    "rust_path": re.compile(rb"(?:library/[\w/.-]*std|src/[\w/.-]+)\.rs\b"),
    "lang_start": re.compile(rb"lang_start"),
    "option_unwrap": re.compile(rb"called `Option::unwrap\(\)` on a `None` value|called `Result::unwrap\(\)` on an `Err`"),
    "index_oob": re.compile(rb"index out of bounds[: ]"),
    "rust_mangle": re.compile(rb"__rust_|_ZN[0-9]+std|::{{closure}}"),
}


class HelperError(Exception):
    """输入不可用（损坏/截断/读不动）——统一走 return 2，不抛 Traceback。"""


def _display(path) -> str:
    """永不 basename(None)；路径异常时退化为字符串本身。"""
    if not path:
        return "<未指定>"
    try:
        text = str(path)
        base = os.path.basename(text.rstrip("\\/"))
        return base or text
    except (TypeError, ValueError, AttributeError):
        return str(path)


def _need(buf: bytes, off: int, n: int, what: str) -> None:
    if off < 0 or off + n > len(buf):
        raise HelperError("%s 越界：需要 [0x%x, 0x%x)，文件只有 0x%x 字节（截断？）"
                          % (what, off, off + n, len(buf)))


def leb_u(buf: bytes, off: int, end: int | None = None, what: str = "LEB128") -> tuple[int, int]:
    """无符号 LEB128（含多字节）；超长/越界一律抛 HelperError。"""
    end = len(buf) if end is None else end
    start, result, shift = off, 0, 0
    while True:
        if off >= end:
            raise HelperError("%s 截断：偏移 0x%x 处已到边界，变长整数没有终止字节" % (what, start))
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
        if shift > 63:
            raise HelperError("%s 非法：偏移 0x%x 起连续 10 字节高位仍为 1" % (what, start))


def leb_s(buf: bytes, off: int, end: int | None = None) -> tuple[int, int]:
    value, off = leb_u(buf, off, end)
    return value, off


def read_name(buf: bytes, off: int, end: int, what: str = "name") -> tuple[str, int]:
    n, off = leb_u(buf, off, end, what + " 长度")
    if off + n > end:
        raise HelperError("%s 截断：声明 %d 字节，剩余 %d 字节" % (what, n, end - off))
    return buf[off:off + n].decode("utf-8", "replace"), off + n


# ------------------------------------------------------------------ 容器/节表

def _pe_header(buf: bytes) -> dict:
    _need(buf, 0, 0x40, "PE DOS 头")
    lfa = struct.unpack_from("<I", buf, 0x3C)[0]
    _need(buf, lfa, 24, "PE 签名/COFF 头")
    if buf[lfa:lfa + 4] != b"PE\0\0":
        raise HelperError("PE 签名错误：e_lfanew=0x%x 处不是 'PE\\0\\0'" % lfa)
    machine, nsec = struct.unpack_from("<HH", buf, lfa + 4)
    optsz = struct.unpack_from("<H", buf, lfa + 20)[0]
    opt = lfa + 24
    _need(buf, opt, 2, "PE 可选头")
    magic = struct.unpack_from("<H", buf, opt)[0]
    is64 = magic == 0x20B
    entry = struct.unpack_from("<I", buf, opt + 16)[0]
    base = struct.unpack_from("<Q", buf, opt + 24)[0] if is64 else struct.unpack_from("<I", buf, opt + 28)[0]
    sections = []
    sh = opt + optsz
    for i in range(min(nsec, 96)):
        o = sh + i * 40
        if o + 40 > len(buf):
            break
        name = buf[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", buf, o + 8)
        sections.append({"name": name, "va": va, "off": rptr, "size": rsz})
    return {"format": "pe", "bits": 64 if is64 else 32, "arch": "x64" if is64 else "x86",
            "machine": hex(machine), "image_base": base, "entry": entry, "sections": sections}


def _elf_header(buf: bytes) -> dict:
    _need(buf, 0, 0x40, "ELF 头")
    is64, little = buf[4] == 2, buf[5] == 1
    e = "<" if little else ">"
    if is64:
        e_type = struct.unpack_from(e + "H", buf, 0x10)[0]
        entry = struct.unpack_from(e + "Q", buf, 0x18)[0]
        shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x3A)
    else:
        e_type = struct.unpack_from(e + "H", buf, 0x10)[0]
        entry = struct.unpack_from(e + "I", buf, 0x18)[0]
        shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x2E)
    shdrs = []
    if shoff and shnum:
        for i in range(min(shnum, 512)):
            o = shoff + i * shentsize
            if shentsize < 24 or o + shentsize > len(buf):
                break
            if is64:
                nm, tp, _fl, ad, of, sz = struct.unpack_from(e + "IIQQQQ", buf, o)
            else:
                nm, tp, _fl, ad, of, sz = struct.unpack_from(e + "IIIIII", buf, o)
            shdrs.append({"name_off": nm, "type": tp, "va": ad, "off": of, "size": sz})
    str_off = shdrs[shstrndx]["off"] if shstrndx < len(shdrs) else 0
    for s in shdrs:
        n = str_off + s["name_off"]
        if 0 <= n < len(buf):
            end = buf.find(b"\0", n)
            s["name"] = buf[n:end if end > 0 else n + 32].decode("latin-1", "replace")
        else:
            s["name"] = ""
    return {"format": "elf", "bits": 64 if is64 else 32, "arch": "x64" if is64 else "x86",
            "machine": "ET_DYN" if e_type == 3 else "ET_EXEC" if e_type == 2 else hex(e_type),
            "image_base": 0, "entry": entry,
            "sections": [{"name": s["name"], "va": s["va"], "off": s["off"], "size": s["size"]}
                         for s in shdrs]}


def map_va(sections: list, file_off: int):
    """文件偏移 → 虚拟地址（找不到所属节返回 None）。"""
    for s in sections:
        if s["size"] and s["off"] <= file_off < s["off"] + s["size"]:
            return s["va"] + (file_off - s["off"])
    return None


# ------------------------------------------------------------------ Go

def find_buildinfo(buf: bytes) -> dict:
    """解析 `\\xff Go buildinf:`：go1.18+ 为 offset 32 起两条 varint 长度串，老版为两个指针。"""
    out = {"found": False, "offset": None, "go_version": None, "modinfo": None, "layout": None}
    i = buf.find(MAGIC_BUILDINFO)
    if i < 0:
        return out
    out.update(found=True, offset=i, header=hex(i))
    try:
        ptr_size, flags = buf[i + 14], buf[i + 15]
        out["ptr_size"], out["flags"] = ptr_size, flags
        if flags & 2:                              # go1.18+：inline 长度前缀字符串
            out["layout"] = "inline(flags&2)"
            p = i + 32
            n, p = leb_u(buf, p)
            if 0 < n < 512 and p + n <= len(buf):
                out["go_version"] = buf[p:p + n].decode("utf-8", "replace")
                p += n
                if p < len(buf):
                    m, p2 = leb_u(buf, p)
                    if 0 < m < 1 << 20 and p2 + m <= len(buf):
                        out["modinfo"] = buf[p2:p2 + m].decode("utf-8", "replace")[:800]
        else:                                      # 老版：两个 uintptr 指向字符串
            out["layout"] = "pointer(flags&2==0)"
            step = 8 if ptr_size == 8 else 4
            fmt = "<Q" if step == 8 else "<I"
            for key, at in (("go_version", i + 16), ("modinfo", i + 16 + step)):
                if at + step > len(buf):
                    continue
                ptr = struct.unpack_from(fmt, buf, at)[0]
                if 0 < ptr < len(buf):
                    end = buf.find(b"\0", ptr)
                    text = buf[ptr:end if end > 0 else ptr + 256].decode("utf-8", "replace")
                    if key == "go_version" and re.match(r"^go1\.\d+", text):
                        out[key] = text
                    elif key == "modinfo":
                        out[key] = text[:800]
    except (HelperError, struct.error):
        out["layout"] = out["layout"] or "unparsed"
    if not out.get("go_version"):
        m = re.search(rb"\bgo1\.\d+(?:\.\d+)?\b", buf[max(0, i - 64):i + 512] if out["found"] else buf[:0])
        if m:
            out["go_version"] = m.group().decode("ascii")
            out["go_version_source"] = "附近版本串正则"
    return out


def find_pclntab(buf: bytes) -> dict:
    """扫 F1/F0/FA/FB 魔数并校验 header（off+6=minLC∈{1,2,4}, off+7=ptrSize∈{4,8}）。"""
    best = None
    hits = 0
    for magic, layout in PCLN_MAGICS.items():
        needle = struct.pack("<I", magic)
        start = 0
        while True:
            i = buf.find(needle, start)
            if i < 0:
                break
            start = i + 1
            hits += 1
            if i + 32 > len(buf):
                continue
            min_lc, ptr_size = buf[i + 6], buf[i + 7]
            ok = min_lc in (1, 2, 4) and ptr_size in (4, 8) and buf[i + 4:i + 6] == b"\0\0"
            cand = {"found": True, "offset": i, "magic": hex(magic), "layout": layout,
                    "minlc": min_lc, "ptr_size": ptr_size, "header_ok": ok,
                    "nfunc": None, "nfiles": None}
            if ok:
                step = ptr_size
                fmt = "<Q" if step == 8 else "<I"
                nfunc = struct.unpack_from(fmt, buf, i + 8)[0]
                nfiles = struct.unpack_from(fmt, buf, i + 8 + step)[0]
                if 0 < nfunc < 2_000_000:
                    cand["nfunc"] = nfunc
                if 0 < nfiles < 2_000_000:
                    cand["nfiles"] = nfiles
            if best is None or (cand["header_ok"] and not best["header_ok"]):
                best = cand
                if cand["header_ok"]:
                    break
        if best and best["header_ok"]:
            break
    if best is None:
        return {"found": False, "offset": None, "magic_hits": hits}
    best["magic_hits"] = hits
    return best


def go_report(buf: bytes, sections: list) -> dict:
    buildid = None
    i = buf.find(MARK_BUILDID)
    if i >= 0:
        tail = buf[i + len(MARK_BUILDID):i + len(MARK_BUILDID) + 128]
        txt = tail.lstrip(b" :\t").split(b"\x00")[0].split(b"\n")[0]
        buildid = txt.decode("latin-1", "replace").strip().strip('"')[:120] or None
    info = find_buildinfo(buf)
    pcln = find_pclntab(buf)
    marks = [m.decode() for m in MARK_GO_MAIN if m in buf]
    score = 0.0
    if pcln.get("found"):
        score += 0.45 if pcln.get("header_ok") else 0.05   # 魔数撞车不算证据，header 校验过才算
    if buildid:
        score += 0.25
    if info["found"] and info.get("go_version"):
        score += 0.2
    if marks:
        score += 0.1
    if b".gopclntab" in buf:
        score += 0.05
    conf = round(min(score, 1.0), 2)
    va = map_va(sections, pcln["offset"]) if pcln.get("offset") is not None else None
    return {
        "is_go": conf >= 0.5,
        "go_version": info.get("go_version"),
        "buildid": buildid,
        "pclntab_offset": hex(pcln["offset"]) if pcln.get("offset") is not None else None,
        "pclntab_va": hex(va) if va is not None else None,
        "pclntab_magic": pcln.get("magic"),
        "pclntab_layout": pcln.get("layout"),
        "pclntab_header_ok": pcln.get("header_ok", False),
        "pclntab_nfunc": pcln.get("nfunc"),
        "pclntab_nfiles": pcln.get("nfiles"),
        "buildinfo": {"found": info["found"], "offset": hex(info["offset"]) if info["offset"] is not None else None,
                      "layout": info.get("layout"), "modinfo": (info.get("modinfo") or "")[:400] or None},
        "runtime_markers": marks,
        "confidence": conf,
    }


# ------------------------------------------------------------------ Rust

def rust_report(buf: bytes) -> dict:
    counts, samples = {}, []
    for name, rx in RUST_PATTERNS.items():
        hits = list(rx.finditer(buf))
        counts[name] = len(hits)
        for h in hits[:3]:
            lo = max(0, h.start() - 24)
            hi = min(len(buf), h.end() + 48)
            text = buf[lo:hi].replace(b"\x00", b" ").decode("latin-1", "replace")
            text = re.sub(r"[\x00-\x1f]+", " ", text).strip()
            if text and all(text != s["text"] for s in samples):
                samples.append({"offset": hex(h.start()), "kind": name, "text": text[:110]})
    score = 0.0
    score += 0.4 if counts["panicked_at"] else 0.0
    score += 0.15 if counts["core_panicking"] else 0.0
    score += 0.15 if counts["rust_path"] else 0.0
    score += 0.2 if counts["lang_start"] else 0.0
    score += 0.1 if (counts["option_unwrap"] or counts["index_oob"]) else 0.0
    score += 0.1 if counts["rust_mangle"] else 0.0
    conf = round(min(score, 1.0), 2)
    return {"is_rust": conf >= 0.5, "counts": counts, "panic_samples": samples[:3],
            "confidence": conf}


# ------------------------------------------------------------------ WebAssembly

class _Cur:
    """段内游标：读越界统一抛中文 HelperError。"""

    def __init__(self, buf: bytes, off: int, end: int, label: str):
        self.buf, self.off, self.end, self.label = buf, off, end, label

    def need(self, n: int):
        if self.off + n > self.end:
            raise HelperError("%s 段截断：偏移 0x%x 处要读 %d 字节，段内只剩 %d 字节"
                              % (self.label, self.off, n, self.end - self.off))

    def u8(self) -> int:
        self.need(1)
        v = self.buf[self.off]
        self.off += 1
        return v

    def u32(self) -> int:
        v, self.off = leb_u(self.buf, self.off, self.end, self.label)
        return v

    def name(self) -> str:
        n = self.u32()
        self.need(n)
        s = self.buf[self.off:self.off + n].decode("utf-8", "replace")
        self.off += n
        return s

    def limits(self) -> dict:
        flags = self.u8()
        minimum = self.u32()
        payload = {"flags": flags, "min": minimum}
        if flags & 1:
            payload["max"] = self.u32()
        return payload


def parse_wasm(buf: bytes) -> dict:
    if len(buf) < 8:
        raise HelperError("WebAssembly 头部截断：需要 8 字节（magic+version），实际 %d 字节" % len(buf))
    if buf[:4] != b"\x00asm":
        raise HelperError("不是 WebAssembly 模块：前 4 字节是 %r，应为 b'\\x00asm'" % buf[:4])
    version = struct.unpack_from("<I", buf, 4)[0]
    if version != 1:
        raise HelperError("WebAssembly 版本号异常：%d（预期 1）" % version)
    out = {"version": version, "sections": [], "imports": [], "exports": [],
           "custom_sections": [], "functions": 0, "function_bodies": 0,
           "tables": 0, "memories": 0, "globals": 0, "data_segments": 0,
           "element_segments": 0, "start": None, "types": [], "has_name_section": False}
    off, guard = 8, 0
    while off < len(buf):
        guard += 1
        if guard > 4096:
            raise HelperError("段数量异常（>4096），疑似损坏文件")
        sid = buf[off]
        off += 1
        size, off = leb_u(buf, off, len(buf), "段 size")
        body = off
        if body + size > len(buf):
            raise HelperError("段 #%d(%s) 截断：声明 size=%d，文件只剩 %d 字节（这就是「砍一半」的典型现象）"
                              % (len(out["sections"]), SEC_NAMES.get(sid, "id%d" % sid), size, len(buf) - body))
        label = SEC_NAMES.get(sid, "id%d" % sid)
        out["sections"].append({"id": sid, "name": label, "size": size, "offset": hex(body)})
        c = _Cur(buf, body, body + size, label)
        try:
            if sid == 0:
                nm = c.name()
                out["custom_sections"].append({"name": nm, "size": size, "offset": hex(body)})
                if nm == "name":
                    out["has_name_section"] = True
            elif sid == 1:
                for _ in range(c.u32()):
                    c.u8()                                   # 0x60 func
                    out["types"].append({"params": [c.u8() for _ in range(c.u32())],
                                         "results": [c.u8() for _ in range(c.u32())]})
            elif sid == 2:
                for _ in range(c.u32()):
                    mod, field, kind = c.name(), c.name(), c.u8()
                    item = {"module": mod, "name": field, "kind": KINDS.get(kind, "kind%d" % kind)}
                    if kind == 0:
                        item["type"] = c.u32()
                    elif kind == 1:
                        c.u8(); item["limits"] = c.limits()
                    elif kind == 2:
                        item["limits"] = c.limits()
                    elif kind == 3:
                        c.u8(); c.u8()
                    elif kind == 4:
                        c.u8(); c.u32()
                    out["imports"].append(item)
            elif sid == 3:
                n = c.u32()
                out["functions"] = n
                for _ in range(n):
                    c.u32()
            elif sid == 4:
                n = c.u32()
                out["tables"] = n
                for _ in range(n):
                    c.u8(); c.limits()
            elif sid == 5:
                n = c.u32()
                out["memories"] = n
                for _ in range(n):
                    c.limits()
            elif sid == 6:
                n = c.u32()
                out["globals"] = n
                for _ in range(n):
                    c.u8(); c.u8()
            elif sid == 7:
                for _ in range(c.u32()):
                    nm, kind, idx = c.name(), c.u8(), c.u32()
                    out["exports"].append({"name": nm, "kind": KINDS.get(kind, "kind%d" % kind),
                                           "kind_id": kind, "index": idx})
            elif sid == 8:
                out["start"] = c.u32()
            elif sid == 9:
                out["element_segments"] = c.u32()
            elif sid == 10:
                n = c.u32()
                out["function_bodies"] = n
                for _ in range(n):
                    bsize = c.u32()
                    c.need(bsize)
                    c.off += bsize
            elif sid == 11:
                out["data_segments"] = c.u32()
            elif sid == 12:
                c.u32()
        except HelperError:
            raise
        off = body + size
    declared = [e for e in out["exports"] if e["kind"] == "func"]
    out["export_count"] = len(out["exports"])
    out["exported_func_count"] = len(declared)
    return out


# ------------------------------------------------------------------ inspect

def inspect(path: str) -> dict:
    try:
        with open(path, "rb") as fh:
            buf = fh.read()
    except OSError as exc:
        raise HelperError("读不到样本 %s：%s" % (_display(path), exc.strerror or exc)) from None
    if not buf:
        raise HelperError("样本 %s 是空文件（0 字节）" % _display(path))
    head = buf[:4]
    containers = {}
    fmt = "raw"
    if head[:2] == b"MZ":
        fmt, containers = "pe", _pe_header(buf)
    elif head == b"\x7fELF":
        fmt, containers = "elf", _elf_header(buf)
    elif head == b"\x00asm":
        fmt = "wasm"
    sections = containers.get("sections", [])
    go = go_report(buf, sections)
    rust = rust_report(buf)
    wasm = parse_wasm(buf) if fmt == "wasm" else None
    out = {
        "file": path, "name": _display(path), "size": len(buf), "sha256": hashlib.sha256(buf).hexdigest(),
        "format": fmt,
        "format_detail": ({k: containers[k] for k in ("arch", "bits", "machine", "entry", "image_base")}
                          if containers else None),
        "section_count": len(sections),
        "is_go": go["is_go"], "go_version": go["go_version"], "buildid": go["buildid"],
        "pclntab_offset": go["pclntab_offset"],
        "is_rust": rust["is_rust"], "is_wasm": fmt == "wasm",
        "signature_confidence": {"go": go["confidence"], "rust": rust["confidence"],
                                 "wasm": 1.0 if wasm else 0.0},
        "go": go, "rust": rust, "wasm": wasm,
    }
    target = "wasm" if fmt == "wasm" else "go" if go["is_go"] else "rust" if rust["is_rust"] and fmt in ("elf", "pe", "raw") else "unknown"
    out["target"] = target
    out["confidence"] = (1.0 if target == "wasm" else go["confidence"] if target == "go"
                         else rust["confidence"] if target == "rust"
                         else round(max(go["confidence"], rust["confidence"]), 2))
    out["next_actions"] = _next_actions(out)
    return out


def _next_actions(r: dict) -> list:
    act = []
    if r["format"] == "wasm":
        w = r["wasm"]
        act.append("wasm2wat %s -o m.wat 读结构；大模块用 wasm-decompile 出类 C 便于对照" % _display(r["file"]))
        if w["exports"]:
            names = ",".join(e["name"] for e in w["exports"] if e["kind"] == "func")[:80]
            act.append("导出函数：%s → 用 `helper.py wasm-exports --json` 直接生成 Node 调用骨架" % (names or "无 func"))
        if w["imports"]:
            act.append("有 import（%d 条，如 %s.%s）→ Node 侧必须提供 hosts 桩，否则 instantiate 直接失败"
                       % (len(w["imports"]), w["imports"][0]["module"], w["imports"][0]["name"]))
        if w["has_name_section"]:
            act.append("存在 custom `name` 段 → 先读 name 段恢复符号，再决定要不要真读 code 段")
        else:
            act.append("无 custom `name` 段：函数只有索引 → 从 export/start 反向 BFS 调用图")
        return act
    if r["is_go"]:
        act.append("go version -m %s 交叉验证（本地无 Go 时用 helper 解析出的 buildinfo.modinfo）" % _display(r["file"]))
        if r["go"]["pclntab_offset"]:
            act.append("pclntab@%s（%s）→ IDA 里按 funcnametab 批量 rename_function，先核 nfunc=%s"
                       % (r["go"]["pclntab_offset"], r["go"].get("pclntab_layout", "?"), r["go"].get("pclntab_nfunc")))
        act.append("Go string 是 (ptr,len) 无 \\0：伪代码里读到 rax/rbx 成对时用 get_bytes(ptr,len)，别当 C 串")
        act.append("先跳过 runtime./internal/ 前缀，只留 main. 前缀（剥符号后通常是唯一可读线索）")
    if r["is_rust"]:
        act.append("panic 串 xref → 业务函数：search_strings(\"panicked at\") / \"index out of bounds\"")
        act.append("入口链 main → std::rt::lang_start → lang_start_internal → main::{{closure}}，闭包指针里藏用户 main")
        act.append("Option/Result 判别式：movzx eax, byte [ptr] 后 test → 1/0 分支就是 tag")
    if r["format"] in ("pe", "elf") and not r["is_go"] and not r["is_rust"]:
        act.append("Go/Rust 指纹都不够 → 回到 re-triage-static-dynamic 的通用入口链打法")
    return act


def cmd_inspect(ns) -> int:
    r = inspect(ns.file)
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file   : %s  size=%d  format=%s" % (r["file"], r["size"], r["format"]))
    if r["format_detail"]:
        d = r["format_detail"]
        print("detail : %s/%dbit %s entry=%s base=%s sections=%d"
              % (d["arch"], d["bits"], d["machine"], hex(d["entry"]), hex(d["image_base"]), r["section_count"]))
    g, u = r["go"], r["rust"]
    print("go     : is_go=%s conf=%s version=%s buildid=%s" % (g["is_go"], g["confidence"], g["go_version"], g["buildid"]))
    print("         pclntab=%s magic=%s ok=%s nfunc=%s va=%s"
          % (g["pclntab_offset"], g["pclntab_magic"], g["pclntab_header_ok"], g["pclntab_nfunc"], g["pclntab_va"]))
    if g["runtime_markers"]:
        print("         markers: %s" % ", ".join(g["runtime_markers"]))
    print("rust   : is_rust=%s conf=%s" % (u["is_rust"], u["confidence"]))
    if u["panic_samples"]:
        for s in u["panic_samples"]:
            print("         [%s] %s %s" % (s["kind"], s["offset"], s["text"]))
    if r["wasm"]:
        w = r["wasm"]
        print("wasm   : version=%d sections=%d funcs=%d bodies=%d exports=%d imports=%d"
              % (w["version"], len(w["sections"]), w["functions"], w["function_bodies"],
                 w["export_count"], len(w["imports"])))
        for s in w["sections"]:
            print("         #%-2d %-10s size=%-6d off=%s" % (s["id"], s["name"], s["size"], s["offset"]))
        for e in w["exports"]:
            print("         export %-24s kind=%-7s idx=%d" % (e["name"], e["kind"], e["index"]))
        for i in w["imports"]:
            print("         import %s.%s (%s)" % (i["module"], i["name"], i["kind"]))
        if w["custom_sections"]:
            print("         custom: %s" % ", ".join(c["name"] for c in w["custom_sections"]))
    print("verdict: %s  conf=%s" % (r["target"], r["confidence"]))
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


NODE_TMPL = r'''// 由 helper.py wasm-exports 生成；用法：node probe.js MODULE.wasm
const fs = require("fs");
const buf = fs.readFileSync(process.argv[2]);
const log = (...a) => console.log(...a);
const stub = new Proxy({}, { get: (_t, k) => (...args) => { log("[stub]", "env." + String(k), JSON.stringify(args)); return 0; } });
const imports = { env: stub };                       // 有别的 import module 就照样加一行
WebAssembly.instantiate(buf, imports).then(({ instance }) => {
  const ex = instance.exports;
  log("exports:", Object.keys(ex).map((k) => k + ":" + typeof ex[k]).join(", "));
  const sweep = (name, fn) => {
    const seen = [];
    for (let i = 0; i <= 8; i++) {
      try { seen.push(i + "->" + JSON.stringify(fn(i))); } catch (e) { seen.push(i + "->ERR:" + e.message); }
    }
    log("sweep", name, seen.join("  "));
  };
  for (const name of __FUNCS__) {
    const fn = ex[name];
    if (typeof fn !== "function") { log("skip", name, "(不是函数)"); continue; }
    try { log("call", name, "->", JSON.stringify(fn(7))); } catch (e) { log("call", name, "throws:", e.message); }
    sweep(name, (v) => fn(v));
  }
  if (ex.memory) {
    const text = Buffer.from(new Uint8Array(ex.memory.buffer)).toString("latin1");
    log("memory:", ex.memory.buffer.byteLength, "bytes; strings:", (text.match(/[ -~]{6,}/g) || []).slice(0, 8).join(" | "));
  }
}).catch((e) => { console.error("instantiate 失败:", e.message); process.exit(3); });
'''


def cmd_wasm_exports(ns) -> int:
    try:
        with open(ns.file, "rb") as fh:
            buf = fh.read()
    except OSError as exc:
        raise HelperError("读不到样本 %s：%s" % (_display(ns.file), exc.strerror or exc)) from None
    w = parse_wasm(buf)
    funcs = [e["name"] for e in w["exports"] if e["kind"] == "func"]
    script = NODE_TMPL.replace("__FUNCS__", json.dumps(funcs, ensure_ascii=False))
    out = {"file": ns.file, "format": "wasm", "count": len(w["exports"]), "exports": w["exports"],
           "exported_funcs": funcs, "imports": w["imports"], "has_name_section": w["has_name_section"],
           "run": "python helper.py wasm-exports %s --json | jq -r .node_script > probe.js; node probe.js %s"
                  % (_display(ns.file), _display(ns.file)),
           "node_script": script}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("file   : %s  exports=%d" % (ns.file, out["count"]))
    for e in w["exports"]:
        print("  %-28s kind=%-7s idx=%d" % (e["name"], e["kind"], e["index"]))
    print("node   : %s" % out["run"])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-go-rust-wasm：Go/Rust 剥符号画像 + WASM 段结构/导出表解析（纯标准库）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py inspect ./chall --json\n  helper.py inspect ./m.wasm\n"
               "  helper.py wasm-exports ./m.wasm --json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("inspect", help="格式/Go/Rust/WASM 全量画像")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_inspect)
    p = sub.add_parser("wasm-exports", help="只出导出表 + Node 调用骨架")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_wasm_exports)
    ns = ap.parse_args(argv)
    try:
        return ns.func(ns)
    except HelperError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2
    except (struct.error, ValueError, IndexError, UnicodeDecodeError) as exc:
        print("错误：解析失败（%s: %s）—— 输入可能被截断或不是预期格式" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
