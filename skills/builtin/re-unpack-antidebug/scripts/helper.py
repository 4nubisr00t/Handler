#!/usr/bin/env python3
"""re-unpack-antidebug 辅助脚本 —— 壳指纹扫描 / SMC 滚动 key 反解 / 带备份字节补丁。

三个子命令，全部支持 --json 结构化输出，便于 Agent 直接消费：

  scan       静态判型：PE/ELF 节熵、W+X 节、导入表、壳家族签名、反调试标记，
             并给出 verdict 与 next_actions（含具体 MCP 调用建议）
  smc-solve  已知明文反解滚动 XOR key（LCG 或等差模型），命中后整段解密落盘
  patch      按文件偏移写入补丁字节，自动备份 + 前后 sha256

示例：
  python3 helper.py scan ./chall --json
  python3 helper.py smc-solve --file ./chall --offset 0x400 --known 4d5a900003000000 \
      --model lcg --mul 0x21 --add 7 --length 0x2000 --out chall.text.bin --json
  python3 helper.py patch --file ./chall --offset 0x1f2 --hex 55505821 --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import struct
import sys
from collections import Counter

# ---------------------------------------------------------------- 指纹库

PACKER_SIGS = [
    ("UPX", b"UPX!"), ("UPX0", b"UPX0"), ("UPX1", b"UPX1"),
    ("MPRESS", b"MPRESS"), ("ASPack", b".aspack"), ("ASPack2", b".adata"),
    ("VMProtect", b".vmp"), ("VMProtect2", b"VMProtect"), ("Themida", b".themida"),
    ("Themida2", b"Themida"), ("Enigma", b"Enigma"), ("NSpack", b".nsp"),
    ("PECompact", b"PEC2"), ("PEtite", b"petite"), ("ALZ", b"ALZ"),
]

ANTIDBG_APIS = [
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "NtSetInformationThread", "NtQueryObject", "NtClose", "OutputDebugStringA",
    "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "CreateToolhelp32Snapshot",
    "Process32First", "FindWindowA", "FindWindowW", "BlockInput", "SetUnhandledExceptionFilter",
    "AddVectoredExceptionHandler", "GetThreadContext", "NtQuerySystemInformation",
    "DebugActiveProcess", "NtCreateThreadEx", "RtlAddVectoredExceptionHandler",
]

MARKERS = [
    b"ptrace", b"/proc/self/status", b"/proc/self/task", b"TracerPid", b"tgkill",
    b"LD_PRELOAD", b"gdb", b"strace", b"ptrace(PTRACE", b"UPX!",
    b"IsDebuggerPresent", b"NtQueryInformationProcess", b"NtSetInformationThread",
    b"CheckRemoteDebuggerPresent", b"QueryPerformanceCounter", b"rdtsc",
]


# ---------------------------------------------------------------- 小工具

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_cstr(buf: bytes, off):
    if off is None or off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\0", off)
    return buf[off:end if end > 0 else off + 64].decode("latin-1", "replace")


# ---------------------------------------------------------------- 解析器

def _rva_to_off(sections, rva):
    for s in sections:
        span = max(s["vsize"], s["rawsize"])
        if s["va"] <= rva < s["va"] + span:
            delta = rva - s["va"]
            if delta < s["rawsize"]:
                return s["rawptr"] + delta
    return None


def _parse_pe(buf: bytes):
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return None
    lfa = struct.unpack_from("<I", buf, 0x3C)[0]
    if lfa + 24 > len(buf) or buf[lfa:lfa + 4] != b"PE\0\0":
        return None
    coff = lfa + 4
    machine, nsec = struct.unpack_from("<HH", buf, coff)
    optsz = struct.unpack_from("<H", buf, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", buf, opt)[0]
    is64 = magic == 0x20B
    if is64:
        image_base = struct.unpack_from("<Q", buf, opt + 24)[0]
        dd = opt + 112
    else:
        image_base = struct.unpack_from("<I", buf, opt + 28)[0]
        dd = opt + 96
    entry = struct.unpack_from("<I", buf, opt + 16)[0]
    size_of_image = struct.unpack_from("<I", buf, opt + 56)[0]
    sections = []
    shoff = opt + optsz
    for i in range(nsec):
        o = shoff + i * 40
        if o + 40 > len(buf):
            break
        name = buf[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", buf, o + 8)
        chars = struct.unpack_from("<I", buf, o + 36)[0]
        raw = buf[rptr:rptr + rsz] if rsz else b""
        sections.append({
            "name": name, "va": va, "vsize": vsz, "rawsize": rsz, "rawptr": rptr,
            "wc": bool(chars & 0x80000000), "we": bool(chars & 0x20000000),
            "entropy": round(entropy(raw), 3),
        })
    imports = {}
    imp_rva = struct.unpack_from("<I", buf, dd + 8)[0] if dd + 12 <= len(buf) else 0
    if imp_rva:
        off = _rva_to_off(sections, imp_rva)
        guard = 0
        while off is not None and guard < 512:
            desc = buf[off:off + 20]
            if len(desc) < 20 or desc == b"\0" * 20:
                break
            oft, _, _, name_rva, ft = struct.unpack("<IIIII", desc)
            dll = _read_cstr(buf, _rva_to_off(sections, name_rva)) or "<noname>"
            thunk = _rva_to_off(sections, oft or ft)
            step, fmt, hi = (8, "<Q", 63) if is64 else (4, "<I", 31)
            names = []
            while thunk is not None and thunk + step <= len(buf) and len(names) < 4096:
                val = struct.unpack_from(fmt, buf, thunk)[0]
                if val == 0:
                    break
                if val >> hi:
                    names.append("ord#%d" % (val & 0xFFFF))
                else:
                    # IMAGE_IMPORT_BY_NAME = { WORD Hint; CHAR Name[]; } → 名字从 RVA+2 开始
                    names.append(_read_cstr(buf, _rva_to_off(sections, (val & 0x7FFFFFFF) + 2)) or "?")
                thunk += step
            imports[dll] = names
            off += 20
            guard += 1
    return {"format": "pe", "arch": "x64" if is64 else "x86", "machine": hex(machine),
            "image_base": image_base, "entry_rva": entry, "size_of_image": size_of_image,
            "sections": sections, "imports": imports}


def _parse_elf(buf: bytes):
    if len(buf) < 0x40 or buf[:4] != b"\x7fELF":
        return None
    is64 = buf[4] == 2
    e = "<" if buf[5] == 1 else ">"
    if is64:
        entry = struct.unpack_from(e + "Q", buf, 0x18)[0]
        shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x3A)
    else:
        entry = struct.unpack_from(e + "I", buf, 0x18)[0]
        shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x2E)
    shdrs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if o + shentsize > len(buf):
            break
        if is64:
            nm, _, fl, ad, of, sz = struct.unpack_from(e + "IIQQQQ", buf, o)
        else:
            nm, _, fl, ad, of, sz = struct.unpack_from(e + "IIIIII", buf, o)
        shdrs.append({"name_off": nm, "flags": fl, "addr": ad, "offset": of, "size": sz})
    strtab = shdrs[shstrndx]["offset"] if shstrndx < len(shdrs) else 0
    sections = []
    for s in shdrs:
        n_off = strtab + s["name_off"]
        end = buf.find(b"\0", n_off) if n_off < len(buf) else -1
        name = buf[n_off:end].decode("latin-1", "replace") if end > 0 else ""
        raw = buf[s["offset"]:s["offset"] + s["size"]] if s["size"] and s["offset"] else b""
        sections.append({
            "name": name, "va": s["addr"], "vsize": s["size"], "rawsize": s["size"],
            "rawptr": s["offset"], "wc": bool(s["flags"] & 1), "we": bool(s["flags"] & 4),
            "entropy": round(entropy(raw), 3),
        })
    return {"format": "elf", "arch": "x64" if is64 else "x86", "machine": "elf",
            "image_base": 0, "entry_rva": entry, "size_of_image": 0,
            "sections": sections, "imports": {}}


# ---------------------------------------------------------------- 判型

def _verdict(r):
    verdict, actions = [], []
    # 判型只看"有壳上下文"的信号：普通程序里 IsDebuggerPresent / rdtsc 属 CRT 常规引用
    packed = bool(r["packer_hits"]) or bool(r["high_entropy_sections"]) or bool(r["wx_sections"])
    if any(h["sig"].startswith("UPX") for h in r["packer_hits"]):
        verdict.append("probably-upx")
        actions.append("cp %s %s.orig && upx -d -o %s.upx %s ；若 upx -l 报 not packed，"
                       "先 patch --offset <UPX! 偏移> --hex 55505821 还原签名再 upx -d --force"
                       % (r["file"], r["file"], r["file"], r["file"]))
    if r["high_entropy_sections"]:
        verdict.append("packed-or-encrypted")
        actions.append("re-mcp: get_entry_points() → decompile_function(entry) 找 GetPC 壳头；"
                       "静态卡住转 x64dbg-mcp: LoadBinary → run → DetectOEP → DumpModule")
    if r["wx_sections"]:
        verdict.append("wx-section")
        actions.append("该段是解密目标区（VirtualProtect/mprotect 改 RWX），"
                       "对它下 SetHardwareBreakpoint(type=\"write\") 抓解密完成点")
    if r["rdtsc_count"] >= 3 and packed:
        verdict.append("rdtsc-timing")
        actions.append("FindPattern(\"0F 31\") 列出全部 rdtsc，对紧随的 jcc 补 90 90"
                       "（短跳 2 字节 / 近跳 6 字节），见 references/checklist.md §2")
    if r["anti_debug_apis"]:
        verdict.append("windows-antidbg" if packed else "antidbg-apis-crt-noise")
        actions.append(("frida -f TARGET -l win_antidbg.js 先挂再跑；否则 run 之后 WaitForPause 会直接超时"
                        if packed else
                        "%d 个反调试 API 命中但无壳上下文，先按 references/checklist.md §6 误报排除再决定是否注入"
                        % len(r["anti_debug_apis"])))
    if set(r["markers"]) & {"ptrace", "TracerPid", "/proc/self/status", "tgkill"}:
        verdict.append("linux-antidbg")
        actions.append("gdb: break ptrace + return (long)0（静态链接把 0F 05 补成 31 C0）；"
                       "内存改 /proc/self/status 字符串；"
                       "或 frida -f ./chall -l linux_antidbg.js")
    if r["format"] == "pe" and r["import_count"] <= 12:
        verdict.append("iat-needs-rebuild")
        actions.append("IAT 只能在 OEP 处从内存取：DumpModule(base=IMAGEBASE) 后回灌 re-mcp，"
                       "get_imports 逐条对齐 rename_global_variable")
    if not verdict:
        verdict.append("no-packer-signature")
        actions.append("按普通 RE 走；若 EP 反编译异常，比对两次载入的 .text 字节差（SMC 最小特征）")
    return verdict, actions, {"packing_evidence": packed}


def cmd_scan(ns):
    with open(ns.file, "rb") as fh:
        buf = fh.read()
    info = _parse_pe(buf) or _parse_elf(buf) or {
        "format": "raw", "arch": "unknown", "machine": "-", "image_base": 0,
        "entry_rva": 0, "size_of_image": 0, "sections": [], "imports": {},
    }
    flat = [x for v in info["imports"].values() for x in v]
    ep_sec = None
    for s in info["sections"]:
        if s["va"] <= info["entry_rva"] < s["va"] + max(s["vsize"], 1):
            ep_sec = s["name"]
    out = {
        "file": os.path.abspath(ns.file),
        "size": len(buf),
        "sha256": sha256(buf),
        "format": info["format"],
        "arch": info["arch"],
        "machine": info["machine"],
        "image_base": hex(info["image_base"]),
        "entry_rva": hex(info["entry_rva"]),
        "entry_section": ep_sec,
        "size_of_image": hex(info["size_of_image"]),
        "sections": info["sections"],
        "wx_sections": [s["name"] for s in info["sections"] if s["wc"] and s["we"]],
        "high_entropy_sections": [s["name"] for s in info["sections"]
                                  if s["entropy"] >= 7.2 and s["rawsize"] > 0x400],
        "packer_hits": [{"sig": n, "offset": hex(buf.find(sig))}
                        for n, sig in PACKER_SIGS if buf.find(sig) >= 0],
        "anti_debug_apis": sorted({a for a in ANTIDBG_APIS if a in flat or a.encode() in buf}),
        "markers": sorted({m.decode("latin-1") for m in MARKERS if m in buf}),
        "import_count": len(flat),
        "imports": info["imports"],
        "rdtsc_count": buf.count(b"\x0f\x31"),
        "int3_count": buf.count(b"\xcc"),
    }
    out["verdict"], out["next_actions"], out["context"] = _verdict(out)
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("file      :", out["file"])
    print("sha256    :", out["sha256"])
    print("format    : %s/%s  base=%s  ep=%s (%s)  size_of_image=%s"
          % (out["format"], out["arch"], out["image_base"], out["entry_rva"],
             out["entry_section"], out["size_of_image"]))
    for s in out["sections"]:
        print("  %-10s va=%-10s raw=%-8d ent=%-5s %s%s"
              % (s["name"], hex(s["va"]), s["rawsize"], s["entropy"],
                 "W" if s["wc"] else "-", "X" if s["we"] else "-"))
    print("packers   :", ", ".join(h["sig"] for h in out["packer_hits"]) or "-")
    print("antidbg   :", ", ".join(out["anti_debug_apis"]) or "-")
    print("markers   :", ", ".join(out["markers"]) or "-")
    print("imports   : %d   rdtsc=0F31 x%d   int3(CC) x%d"
          % (out["import_count"], out["rdtsc_count"], out["int3_count"]))
    print("verdict   :", ", ".join(out["verdict"]))
    for a in out["next_actions"]:
        print("  ->", a)
    return 0


# ---------------------------------------------------------------- SMC key 反解

def _keystream(model, seed, mul, add, n):
    if model == "lcg":
        ks, k = [], seed & 0xFF
        for _ in range(n):
            ks.append(k)
            k = (k * mul + add) & 0xFF
        return ks
    return [(seed + i * add) & 0xFF for i in range(n)]


def cmd_smc_solve(ns):
    with open(ns.file, "rb") as fh:
        buf = fh.read()
    off, length = ns.offset, ns.length or (len(buf) - ns.offset)
    ct = buf[off:off + length]
    known = bytes.fromhex(ns.known.replace("0x", "").replace(" ", "").replace("_", ""))
    if len(ct) < len(known):
        print("error: --length 比 --known 短", file=sys.stderr)
        return 2
    seed_hit = None
    for seed in range(ns.seed_max):
        ks = _keystream(ns.model, seed, ns.mul, ns.add, len(known))
        if all((c ^ k) == p for c, k, p in zip(ct, ks, known)):
            seed_hit = seed
            break
    out = {"file": os.path.abspath(ns.file), "offset": hex(off), "length": length,
           "model": ns.model, "mul": ns.mul, "add": ns.add, "seed_max": ns.seed_max,
           "known_len": len(known), "seed": seed_hit, "matched": seed_hit is not None}
    if seed_hit is not None:
        ks = _keystream(ns.model, seed_hit, ns.mul, ns.add, len(ct))
        pt = bytes(c ^ k for c, k in zip(ct, ks))
        out["plaintext_head"] = pt[:48].hex()
        out["plaintext_printable_ratio"] = round(
            sum(32 <= b < 127 for b in pt) / max(len(pt), 1), 3)
        out["mz_after_decrypt"] = pt[:2] == b"MZ"
        if ns.out:
            with open(ns.out, "wb") as fh:
                fh.write(pt)
            out["out"] = os.path.abspath(ns.out)
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if seed_hit is not None else 1
    if seed_hit is None:
        print("未命中：seed 0..%d 都不匹配。换 --model add / 调整 --mul --add / "
              "或直接用 SKILL.md §3 的 Unicorn 让样本自己解。" % (ns.seed_max - 1))
        return 1
    print("seed =", seed_hit, " model =", ns.model, " mul =", ns.mul, " add =", ns.add)
    print("plaintext head :", out["plaintext_head"])
    print("printable ratio:", out["plaintext_printable_ratio"], " MZ:", out["mz_after_decrypt"])
    if ns.out:
        print("written        :", out["out"])
    return 0


# ---------------------------------------------------------------- 字节补丁

def cmd_patch(ns):
    with open(ns.file, "rb") as fh:
        data = bytearray(fh.read())
    patch = bytes.fromhex(ns.hex.replace("0x", "").replace(" ", "").replace("_", ""))
    if ns.offset + len(patch) > len(data):
        print("error: 补丁越界（文件 %d 字节）" % len(data), file=sys.stderr)
        return 2
    before = sha256(bytes(data))
    old = bytes(data[ns.offset:ns.offset + len(patch)])
    backup = None
    if not ns.no_backup:
        backup = ns.file + ".bak"
        shutil.copy2(ns.file, backup)
    data[ns.offset:ns.offset + len(patch)] = patch
    with open(ns.file, "wb") as fh:
        fh.write(bytes(data))
    out = {"file": os.path.abspath(ns.file), "offset": hex(ns.offset),
           "old": old.hex(), "new": patch.hex(), "backup": backup,
           "sha256_before": before, "sha256_after": sha256(bytes(data))}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("%s @ %s: %s -> %s" % (out["file"], out["offset"], out["old"] or "(empty)", out["new"]))
    print("backup :", backup or "(disabled)")
    print("sha256 :", out["sha256_before"], "->", out["sha256_after"])
    return 0


# ---------------------------------------------------------------- CLI

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-unpack-antidebug 辅助脚本：壳指纹扫描 / SMC 滚动 key 反解 / 带备份字节补丁",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("示例:\n"
                "  helper.py scan ./chall --json\n"
                "  helper.py smc-solve --file ./chall --offset 0x400 --known 4d5a9000 "
                "--model lcg --mul 0x21 --add 7 --length 0x2000 --out dec.bin --json\n"
                "  helper.py patch --file ./chall --offset 0x1f2 --hex 55505821 --json"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="静态判型：节熵 / 导入表 / 壳签名 / 反调试标记")
    p.add_argument("file")
    p.add_argument("--json", action="store_true", help="输出 JSON")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("smc-solve", help="已知明文反解滚动 XOR key 并整段解密")
    p.add_argument("--file", required=True)
    p.add_argument("--offset", required=True, type=lambda v: int(v, 0))
    p.add_argument("--known", required=True, help="已知明文前缀（hex，如 4d5a9000）")
    p.add_argument("--model", choices=["lcg", "add"], default="lcg")
    p.add_argument("--mul", type=lambda v: int(v, 0), default=0x21)
    p.add_argument("--add", type=lambda v: int(v, 0), default=7)
    p.add_argument("--seed-max", type=lambda v: int(v, 0), default=0x10000)
    p.add_argument("--length", type=lambda v: int(v, 0), default=0)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_smc_solve)

    p = sub.add_parser("patch", help="按偏移写补丁字节（自动备份）")
    p.add_argument("--file", required=True)
    p.add_argument("--offset", required=True, type=lambda v: int(v, 0))
    p.add_argument("--hex", required=True)
    p.add_argument("--no-backup", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_patch)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
