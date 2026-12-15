#!/usr/bin/env python3
"""re-triage-static-dynamic 辅助脚本 —— PE/ELF 30 秒画像（零第三方依赖）。

子命令：
  triage   格式/架构/入口/节表/导入表/加固基线/可疑字符串/入口字节 → verdict + next_actions
  strings  过滤字符串：ASCII + UTF-16LE，按正则筛（默认只留含 flag/密码/路径/协议特征的行）
  syms     把导入表按「高危能力」分类（system/exec/网络/文件/加密/格式化），供下一步 XREF

示例：
  python3 helper.py triage ./chall --json
  python3 helper.py strings ./chall --grep 'flag|correct|wrong' --json
  python3 helper.py syms ./chall --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import defaultdict

CAPABILITY = {
    "exec": ("system", "popen", "execv", "execve", "execvp", "execl", "posix_spawn",
             "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW"),
    "file": ("open", "fopen", "fopen64", "read", "write", "fwrite", "ReadFile", "WriteFile",
             "CreateFileA", "CreateFileW", "GetFileSize", "mmap"),
    "net": ("socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv",
            "recvfrom", "WSAStartup", "InternetOpenA", "InternetReadFile"),
    "crypto": ("CryptAcquireContextA", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt",
               "EVP_EncryptInit_ex", "AES_set_encrypt_key", "RC4", "SHA256", "MD5"),
    "fmt": ("printf", "fprintf", "sprintf", "snprintf", "wsprintfA", "wsprintfW", "atoi", "strtol"),
    "mem": ("malloc", "calloc", "realloc", "free", "memcpy", "memset", "memcmp", "strcmp", "strncmp"),
    "anti": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
             "ptrace", "GetTickCount", "QueryPerformanceCounter"),
}

SUSPICIOUS_RES = [
    ("flag", re.compile(r"(flag|ctf|key)\s*[{:_-]|\bcorrect\b|\bwrong\b|\bsuccess\b|\bfailed\b|try again", re.I)),
    ("path", re.compile(r"(/proc/|/etc/|/tmp/|/home/|/usr/|/bin/|\.\./\.\.[/\\]"
                        r"|[A-Za-z]:\\[A-Za-z0-9_]|\\\\[A-Za-z0-9_]+\\"
                        r"|/(?=[\w.-]*[A-Za-z])[\w.-]+/(?=[\w.-]*[A-Za-z])[\w.-]+)", re.I)),
    ("proto", re.compile(r"^(https?|ftp|ws|file)://|^[A-Za-z0-9_.-]+\.[a-z]{2,6}(:|/)", re.I)),
    ("fmt", re.compile(r"%(?:[-+ #0]*\d*(?:\.\d+)?(?:l{1,2}|h{1,2}|z|j|t)?[diouxXeEfgGaAcspn])")),
    ("crypto", re.compile(r"\b(?:base64|Base64|AES|SM4|RSA|SHA-?(?:1|256|512)|MD5|RC4|TEA|XTEA|XXTEA|OpenSSL)\b"
                          r"|\b(?:encrypt|decrypt|cipher|secret|password|salt)\b", re.I)),
    ("env", re.compile(r"LD_PRELOAD|LD_LIBRARY_PATH|GetEnvironmentVariable|PROCESSOR_IDENTIFIER")),
]

PE_DLLCHAR = [
    (0x0040, "DYNAMIC_BASE(ASLR)"), (0x0100, "NX_COMPAT"), (0x0400, "NO_SEH"),
    (0x4000, "GUARD_CF"), (0x0080, "FORCE_INTEGRITY"),
]


# ------------------------------------------------------------------ 基础

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter
    import math
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _cstr(buf: bytes, off):
    if off is None or off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\0", off)
    return buf[off:end if end > 0 else off + 64].decode("latin-1", "replace")


def _rva_to_off(sections, rva):
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            d = rva - s["va"]
            if d < s["rawsize"]:
                return s["rawptr"] + d
    return None


# ------------------------------------------------------------------ PE

def parse_pe(buf: bytes):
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
    image_base = struct.unpack_from("<Q", buf, opt + 24)[0] if is64 else struct.unpack_from("<I", buf, opt + 28)[0]
    dd = opt + (112 if is64 else 96)
    entry = struct.unpack_from("<I", buf, opt + 16)[0]
    sizeof_image = struct.unpack_from("<I", buf, opt + 56)[0]
    dllchar = struct.unpack_from("<H", buf, opt + 70)[0] if opt + 72 <= len(buf) else 0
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
        sections.append({"name": name, "va": va, "vsize": vsz, "rawsize": rsz, "rawptr": rptr,
                         "wc": bool(chars & 0x80000000), "we": bool(chars & 0x20000000),
                         "entropy": round(entropy(raw), 3)})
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
            dll = _cstr(buf, _rva_to_off(sections, name_rva)) or "<noname>"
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
                    # IMAGE_IMPORT_BY_NAME = { WORD Hint; CHAR Name[]; } → 名字在 RVA+2
                    names.append(_cstr(buf, _rva_to_off(sections, (val & 0x7FFFFFFF) + 2)) or "?")
                thunk += step
            imports[dll] = names
            off += 20
            guard += 1
    return {
        "format": "pe", "arch": "x64" if is64 else "x86", "bits": 64 if is64 else 32,
        "machine": hex(machine), "image_base": image_base, "entry": entry,
        "size_of_image": sizeof_image, "sections": sections, "imports": imports,
        "mitigations": {
            "aslr": bool(dllchar & 0x0040), "nx": bool(dllchar & 0x0100),
            "cfg": bool(dllchar & 0x4000),
            "dll_characteristics": hex(dllchar),
            "flags": [n for v, n in PE_DLLCHAR if dllchar & v],
        },
    }


# ------------------------------------------------------------------ ELF

def parse_elf(buf: bytes):
    if len(buf) < 0x40 or buf[:4] != b"\x7fELF":
        return None
    is64 = buf[4] == 2
    e = "<" if buf[5] == 1 else ">"
    if is64:
        e_type = struct.unpack_from(e + "H", buf, 0x10)[0]
        entry = struct.unpack_from(e + "Q", buf, 0x18)[0]
        phoff = struct.unpack_from(e + "Q", buf, 0x20)[0]
        shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", buf, 0x36)
    else:
        e_type = struct.unpack_from(e + "H", buf, 0x10)[0]
        entry = struct.unpack_from(e + "I", buf, 0x18)[0]
        phoff = struct.unpack_from(e + "I", buf, 0x1C)[0]
        shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(e + "HHHHH", buf, 0x2A)

    phdrs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(buf):
            break
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(e + "IIQQQQQQ", buf, o)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(e + "IIIIIIII", buf, o)
        phdrs.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                      "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz})

    segments = [(p["vaddr"], p["offset"], p["filesz"]) for p in phdrs if p["type"] == 1]

    def vaddr_to_off(va):
        for pv, po, pz in segments:
            if pv <= va < pv + pz:
                return po + (va - pv)
        return None

    # dynamic
    dyn = {}
    for p in phdrs:
        if p["type"] != 2:
            continue
        esz = 16 if is64 else 8
        for i in range(p["filesz"] // esz):
            o = p["offset"] + i * esz
            if o + esz > len(buf):
                break
            tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"), buf, o)
            dyn.setdefault(tag, []).append(val)

    needed = []
    strtab_va = (dyn.get(5) or [None])[0]
    strtab_off = vaddr_to_off(strtab_va) if strtab_va else None
    if strtab_off is not None:
        for n_off in dyn.get(1, []):
            needed.append(_cstr(buf, strtab_off + n_off))
    flags = (dyn.get(30) or [0])[0]
    flags1 = (dyn.get(0x6FFFFFFB) or [0])[0]

    # sections
    sections = []
    shdrs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if o + shentsize > len(buf):
            break
        if is64:
            nm, tp, fl, ad, of, sz, link, info = struct.unpack_from(e + "IIQQQQII", buf, o)[:8]
        else:
            nm, tp, fl, ad, of, sz, link, info = struct.unpack_from(e + "IIIIIIII", buf, o)
        shdrs.append({"name_off": nm, "type": tp, "flags": fl, "addr": ad, "offset": of,
                      "size": sz, "link": link, "info": info})
    strtab = shdrs[shstrndx]["offset"] if shstrndx < len(shdrs) else 0
    for s in shdrs:
        n_off = strtab + s["name_off"]
        end = buf.find(b"\0", n_off) if n_off < len(buf) else -1
        name = buf[n_off:end].decode("latin-1", "replace") if end > 0 else ""
        raw = buf[s["offset"]:s["offset"] + s["size"]] if s["size"] and s["offset"] else b""
        sections.append({"name": name, "va": s["addr"], "vsize": s["size"], "rawsize": s["size"],
                         "rawptr": s["offset"], "wc": bool(s["flags"] & 1),
                         "we": bool(s["flags"] & 4), "type": s["type"],
                         "entropy": round(entropy(raw), 3)})

    # dynsym imports
    imports = {}
    for s in shdrs:
        if s["type"] != 11:          # SHT_DYNSYM
            continue
        dstr = shdrs[s["link"]]["offset"] if s["link"] < len(shdrs) else None
        ent = 24 if is64 else 16
        for i in range(s["size"] // ent):
            o = s["offset"] + i * ent
            if o + ent > len(buf):
                break
            if is64:
                st_name, st_info, _, st_shndx, _, _ = struct.unpack_from(e + "IBBHQQ", buf, o)
            else:
                st_name, _, _, st_info, _, st_shndx = struct.unpack_from(e + "IIIBBH", buf, o)
            if st_shndx != 0 or not dstr:
                continue
            nm = _cstr(buf, dstr + st_name)
            if nm:
                imports.setdefault("(dynsym)", []).append(nm)
    nx = any(p["type"] == 0x6474E551 and not (p["flags"] & 1) for p in phdrs)
    relro = any(p["type"] == 0x6474E552 for p in phdrs)
    bind_now = bool(flags & 0x8) or bool(dyn.get(24)) or bool(flags1 & 0x1)
    return {
        "format": "elf", "arch": "x64" if is64 else "x86", "bits": 64 if is64 else 32,
        "machine": "elf", "image_base": 0, "entry": entry, "size_of_image": 0,
        "sections": sections, "imports": imports, "needed": needed,
        "mitigations": {
            "type": "ET_DYN(PIE)" if e_type == 3 else "ET_EXEC" if e_type == 2 else hex(e_type),
            "pie": e_type == 3, "nx": nx,
            "relro": "full" if (relro and bind_now) else "partial" if relro else "none",
            "canary": any("__stack_chk_fail" in n for v in imports.values() for n in v)
                      or b"__stack_chk_fail" in buf,
        },
    }


# ------------------------------------------------------------------ 分析

def load(path):
    with open(path, "rb") as fh:
        buf = fh.read()
    info = parse_pe(buf) or parse_elf(buf)
    if info is None:
        info = {"format": "raw", "arch": "unknown", "bits": 0, "machine": "-", "image_base": 0,
                "entry": 0, "size_of_image": 0, "sections": [], "imports": {},
                "mitigations": {}}
    return buf, info


def classify(flat):
    out = {}
    for cap, names in CAPABILITY.items():
        hit = sorted({n for n in flat if n in names or any(n.endswith(x) for x in names)})
        if hit:
            out[cap] = hit
    return out


def extract_strings(buf, min_len=6):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, buf):
        out.append((m.start(), m.group().decode("ascii", "replace")))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, buf):
        out.append((m.start(), m.group().decode("utf-16le", "replace")))
    return out


def _plausible(s: str) -> bool:
    """挡掉反汇编/压缩数据里撞出来的伪字符串：可打印占比 + 字符类型分布。"""
    if len(s) < 6:
        return False
    good = sum(ch.isalnum() or ch in " .,:;!?_/-=+@#$%&*()[]{}<>'\"" for ch in s)
    return good / len(s) >= 0.9 and sum(ch.isalnum() for ch in s) / len(s) >= 0.45


def _section_spans(info):
    """(文件偏移起, 结束, 节名, 熵)，用来按节熵过滤伪字符串。"""
    return [(s["rawptr"], s["rawptr"] + max(s["rawsize"], 1), s["name"], s["entropy"])
            for s in info["sections"] if s["rawsize"]]


def _in_high_entropy(spans, off):
    for start, end, _name, ent in spans:
        if start <= off < end:
            return ent >= 7.3
    return False


def triage(path, top=25):
    buf, info = load(path)
    flat = [x for v in info["imports"].values() for x in v]
    caps = classify(flat)
    spans = _section_spans(info)
    interesting = []
    for off, s in extract_strings(buf):
        if not _plausible(s) or _in_high_entropy(spans, off):
            continue
        for cat, rx in SUSPICIOUS_RES:
            if not rx.search(s):
                continue
            if cat == "fmt" and s.count("%") < 2 and len(s) < 10:
                continue          # 单 % 的短串多半是数据碰撞
            interesting.append({"offset": hex(off), "category": cat, "text": s[:120]})
            break
    # 去重保序，限制量
    seen, dedup = set(), []
    for it in interesting:
        if it["text"] in seen:
            continue
        seen.add(it["text"])
        dedup.append(it)
        if len(dedup) >= top * 4:
            break
    # PE 的 entry 本身就是 RVA；ELF 的 entry 是 VA（image_base 记 0）
    ep_rva = info["entry"]
    ep_va = ep_rva + info["image_base"]
    ep_file = _rva_to_off(info["sections"], ep_rva) if info["format"] == "pe" else ep_rva
    entry_bytes = buf[ep_file:ep_file + 16].hex() if ep_file and ep_file < len(buf) else ""
    out = {
        "file": path, "size": len(buf), "sha256": sha256(buf),
        **{k: info[k] for k in ("format", "arch", "bits", "image_base", "entry")},
        "entry_va": ep_va,
        "entry_rva": ep_rva,
        "entry_file_offset": hex(ep_file) if ep_file is not None else None,
        "entry_bytes": entry_bytes,
        "sections": info["sections"],
        "import_count": len(flat),
        "imports": info["imports"],
        "capabilities": caps,
        "mitigations": info.get("mitigations", {}),
        "strings_found": len(dedup),
        "strings": dedup[:top * 2],
    }
    if "needed" in info:
        out["needed"] = info["needed"]
    out["next_actions"] = _next_actions(out)
    return out


def _next_actions(r):
    act = []
    if r["format"] == "pe":
        act.append("re-mcp: get_entry_points() → decompile_function(entry)；MSVC 入口链 "
                   "__security_init_cookie → __scrt_common_main_seh → invoke_main → main")
    elif r["format"] == "elf":
        act.append("kali-mcp: gdb -q ./chall && break __libc_start_main；rdi(x64)=main 地址，"
                   "或 starti 后看 _start 传入的 main")
    if r["capabilities"].get("exec"):
        act.append("对 %s 逐个 get_xrefs_to 反查调用者 → 定位输入解析与校验点"
                   % ",".join(r["capabilities"]["exec"][:4]))
    if r["capabilities"].get("fmt"):
        act.append("format 串（%%s/%%d）与 printf 类调用同一函数 → 往往是进程输出点，"
                   "优先 decompile 该函数拿主流程")
    flaghits = [s for s in r["strings"] if s["category"] == "flag"]
    if flaghits:
        act.append("flag/correct 类串定位：search_strings(\"%s\") → get_xrefs_to(串地址)"
                   % flaghits[0]["text"][:32])
    if r["capabilities"].get("crypto"):
        act.append("加密引用：%s → 先查常量表（re-crypto-algo-recovery 的 helper scan）"
                   % ",".join(r["capabilities"]["crypto"][:4]))
    if r["import_count"] and r["import_count"] <= 12:
        act.append("导入表极瘦 → 可能带壳/静态链接：先跑 re-unpack-antidebug 的 helper scan 判型")
    if r["mitigations"] and not r["mitigations"].get("nx", r["mitigations"].get("pie", True)):
        act.append("无 NX → 注意栈上可执行数据；静态分析仍需按真实分支走，别只猜")
    act.append("静态到此为止：遇到间接调用/自解密/运行时 key 再切动态，"
               "按 SKILL §3 的门限决定用 gdb 还是 x64dbg-mcp")
    return act


def cmd_triage(ns):
    r = triage(ns.file, top=ns.top)
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file   :", r["file"])
    print("sha256 :", r["sha256"], " size:", r["size"])
    print("format : %s/%s bits=%s base=%s entry_rva=%s entry_va=%s file_off=%s"
          % (r["format"], r["arch"], r["bits"], hex(r["image_base"]),
             hex(r["entry_rva"]), hex(r["entry_va"]), r["entry_file_offset"]))
    print("entry  :", r["entry_bytes"])
    for s in r["sections"]:
        print("  %-12s va=%-10s raw=%-8d ent=%-5s %s%s"
              % (s["name"], hex(s["va"]), s["rawsize"], s["entropy"],
                 "W" if s["wc"] else "-", "X" if s["we"] else "-"))
    print("mitig  :", json.dumps(r["mitigations"], ensure_ascii=False))
    print("imports: %d  dlls=%d" % (r["import_count"], len(r["imports"])))
    for cap, names in r["capabilities"].items():
        print("  %-6s %s" % (cap, ", ".join(names[:6])))
    print("strings: %d 命中（前 %d 条）" % (r["strings_found"], len(r["strings"])))
    for s in r["strings"][:12]:
        print("  [%s] %s %s" % (s["category"], s["offset"], s["text"]))
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


def cmd_strings(ns):
    buf, _ = load(ns.file)
    rx = re.compile(ns.grep, re.I) if ns.grep else None
    rows = [{"offset": hex(o), "text": s} for o, s in extract_strings(buf, ns.min)
            if rx is None or rx.search(s)]
    rows = rows[: ns.limit]
    if ns.json:
        print(json.dumps({"file": ns.file, "count": len(rows), "strings": rows}, ensure_ascii=False, indent=2))
        return 0
    for r in rows:
        print("%-10s %s" % (r["offset"], r["text"]))
    return 0


def cmd_syms(ns):
    buf, info = load(ns.file)
    flat = [x for v in info["imports"].values() for x in v]
    caps = classify(flat)
    out = {"file": ns.file, "import_count": len(flat), "capabilities": caps,
           "uncategorized": sorted(set(flat) - {x for v in caps.values() for x in v})[:40]}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    for cap, names in caps.items():
        print("[%s] %s" % (cap, ", ".join(names)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-triage-static-dynamic：PE/ELF 快速画像 + 可疑字符串 + 导入能力分类",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py triage ./chall --json\n"
               "  helper.py strings ./chall --grep 'flag|correct' --json\n"
               "  helper.py syms ./chall --json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("triage", help="完整画像 + next_actions")
    p.add_argument("file")
    p.add_argument("--top", type=int, default=25)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_triage)
    p = sub.add_parser("strings", help="过滤字符串")
    p.add_argument("file")
    p.add_argument("--min", type=int, default=4)
    p.add_argument("--grep")
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_strings)
    p = sub.add_parser("syms", help="导入能力分类")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_syms)
    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
