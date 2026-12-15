#!/usr/bin/env python3
"""re-dotnet-unity-game 辅助脚本 —— .NET/Unity 判型 · IL2CPP script.json 查询 · 指针链静态化（纯标准库）。

子命令：
  detect        三分法判型：标准 .NET / Unity Mono / Unity IL2CPP / native
                （PE DataDirectory[14] + COR20 头 + Unity 目录标记 + global-metadata.dat magic）
  query-il2cpp  Il2CppDumper 的 script.json 查询：按正则/类型过滤，Address 十进制或 0x 混排统一转 hex
  ptr-chain     多级指针链静态化：[[base+off1]+off2] → module+0xRVA（CE 链落成文件偏移）

硬约定：
  * 所有子命令支持 --json；--out 只写文件，绝不对 None 取基名
  * 任何失败都是中文提示 + rc=2，不吐 Traceback
  * JSON 一律 ensure_ascii=False

示例：
  python helper.py detect "D:\\Games\\MyGame" --json
  python helper.py detect C:\\Windows\\System32\\notepad.exe --json
  python helper.py query-il2cpp out\\script.json --grep coin --json
  python helper.py ptr-chain --base 0x1A2B3C4D --offsets 0x10,0x28 --module-base 0x140000000 --json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import zipfile

# ------------------------------------------------------------------ 常量

METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"          # global-metadata.dat 魔数（大端书写，实际按字节序比对）
CLR_DIR_INDEX = 14                            # PE DataDirectory[14] = CLR Runtime Header

MACHINE = {
    0x014C: "i386", 0x8664: "amd64", 0xAA64: "arm64", 0x01C0: "arm",
    0x01C4: "armnt", 0x0200: "ia64", 0x5032: "riscv32", 0x5064: "riscv64",
}
ELF_MACHINE = {0x03: "i386", 0x3E: "amd64", 0x28: "arm", 0xB7: "aarch64", 0xF3: "riscv"}

COR20_FLAGS = [
    (0x00000001, "ILONLY"), (0x00000002, "32BITREQUIRED"), (0x00000004, "ILLIBRARY"),
    (0x00000008, "STRONGNAMESIGNED"), (0x00000010, "NATIVEENTRYPOINT"),
    (0x00010000, "TRACKDEBUGDATA"),
]

SKIP_DIRS = {".git", ".svn", "node_modules", "__pycache__", ".vs", "obj"}
ARCHIVE_EXT = (".apk", ".zip", ".xapk", ".aab", ".ipa", ".jar")


# ------------------------------------------------------------------ 基础工具

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(b, off):
    if off is None or off < 0 or off + 2 > len(b):
        return None
    return int.from_bytes(b[off:off + 2], "little")


def _u32(b, off):
    if off is None or off < 0 or off + 4 > len(b):
        return None
    return int.from_bytes(b[off:off + 4], "little")


def _u64(b, off):
    if off is None or off < 0 or off + 8 > len(b):
        return None
    return int.from_bytes(b[off:off + 8], "little")


def hx(v):
    """None 安全的小写 hex。"""
    if v is None:
        return None
    return "0x%x" % v if v >= 0 else "-0x%x" % (-v)


def _cstr(b, off, limit=512):
    if off is None or off < 0 or off >= len(b):
        return None
    end = b.find(b"\x00", off)
    if end < 0 or end - off > limit:
        end = min(off + limit, len(b))
    return b[off:end].decode("utf-8", "replace")


def int0(text):
    """十进制 / 0xHex / 纯 hex 都能吃；失败交给 argparse 报 rc=2。"""
    s = str(text).strip().replace("_", "")
    try:
        return int(s, 0)
    except ValueError:
        pass
    try:
        return int(s, 16)
    except ValueError:
        raise argparse.ArgumentTypeError("需要十进制或十六进制（0x1A2B / 439155275）: %r" % (text,))


def parse_addr(value):
    """script.json 的 Address 兼容 int / 十进制串 / 0x 串；解析不出来返回 None。"""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value == value else None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            pass
        try:
            return int(s, 16)
        except ValueError:
            return None
    return None


def read_file(path, limit=None):
    """读文件（可选只读前 limit 字节）。返回 (bytes, err)；err 非空即已打印中文错误。"""
    try:
        with open(path, "rb") as fh:
            return (fh.read() if limit is None else fh.read(limit)), None
    except FileNotFoundError:
        print("[错误] 文件不存在: %s" % path, file=sys.stderr)
        return b"", "missing"
    except IsADirectoryError:
        print("[错误] 这是目录不是文件: %s" % path, file=sys.stderr)
        return b"", "isdir"
    except PermissionError as exc:
        print("[错误] 无权限读取: %s (%s)" % (path, exc), file=sys.stderr)
        return b"", "perm"
    except OSError as exc:
        print("[错误] 读取失败: %s (%s)" % (path, exc), file=sys.stderr)
        return b"", "oserror"


def dump_json(payload, out_path):
    """把 JSON 写进 --out。out_path 为空直接返回 None——绝不对 None 取 dirname/basename。"""
    if not out_path:
        return None
    try:
        abs_out = os.path.abspath(os.path.expanduser(str(out_path)))
    except (OSError, ValueError) as exc:
        print("[错误] --out 路径不可用: %r (%s)" % (out_path, exc), file=sys.stderr)
        return "badout"
    parent = os.path.dirname(abs_out)
    try:
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(abs_out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2))
            fh.write("\n")
    except OSError as exc:
        print("[错误] 写出 JSON 失败: %s (%s)" % (abs_out, exc), file=sys.stderr)
        return "oserror"
    print("[提示] JSON 已写入 %s" % abs_out, file=sys.stderr)
    return None


# ------------------------------------------------------------------ PE / CLR

def parse_metadata_header(buf):
    """global-metadata.dat 头：4 字节 magic + 小端 uint32 版本（24/27/29/31）。"""
    out = {"magic": buf[:4].hex() if len(buf) >= 4 else None,
           "magic_ok": bool(buf[:4] == METADATA_MAGIC),
           "version": None, "version_le": None, "size": len(buf)}
    if len(buf) >= 8:
        raw = int.from_bytes(buf[4:8], "little")
        out["version_le"] = raw
        out["version"] = raw if 0 < raw <= 0x1000 else None
        out["version_hex"] = "0x%08x" % raw
    if not out["magic_ok"]:
        out["actual_first4"] = (buf[:4].hex(" ") if buf else "")
        out["note"] = ("magic 不符：期望 af 1b b1 fa，实际 %s —— 包被魔改/加密过，"
                       "或这不是 global-metadata.dat" % (out["actual_first4"] or "空"))
    return out


def rva_to_off(rva, sections, size_of_headers):
    if rva is None:
        return None
    if size_of_headers and rva < size_of_headers:
        return rva
    for s in sections:
        va = s.get("va") or 0
        span = max(s.get("vsize") or 0, s.get("raw_size") or 0)
        if va <= rva < va + span:
            return (s.get("raw_ptr") or 0) + (rva - va)
    return None


def parse_imports(buf, dir_off, sections, size_of_headers, limit=64):
    """只取导入 DLL 名（判定 mscoree.dll 用），不解析函数名。"""
    names = []
    if dir_off is None:
        return names
    for i in range(limit):
        ent = dir_off + i * 20
        if ent + 20 > len(buf):
            break
        desc = buf[ent:ent + 20]
        if desc == b"\x00" * 20:
            break
        name_rva = _u32(desc, 12)
        off = rva_to_off(name_rva, sections, size_of_headers)
        name = _cstr(buf, off) if off is not None else None
        if name:
            names.append(name)
    return names


def parse_pe(buf):
    """返回 (pe_info, err)。err 非空表示不是 PE 或头部残缺。"""
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return None, "缺 MZ 头"
    e_lfanew = _u32(buf, 0x3C)
    if e_lfanew is None or e_lfanew + 0x18 > len(buf):
        return None, "e_lfanew 越界"
    if buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None, "e_lfanew 处无 PE 签名"
    coff = e_lfanew + 4
    machine = _u16(buf, coff)
    nsec = _u16(buf, coff + 2)
    size_opt = _u16(buf, coff + 16)
    characteristics = _u16(buf, coff + 18)
    opt = coff + 20
    magic = _u16(buf, opt)
    if magic not in (0x10B, 0x20B):
        return None, "OptionalHeader magic 不是 0x10b/0x20b（实际 %s）" % hx(magic)
    is64 = magic == 0x20B
    ndirs_off = opt + (108 if is64 else 92)
    dirs_off = opt + (112 if is64 else 96)
    n_dirs = _u32(buf, ndirs_off) or 0
    image_base = _u64(buf, opt + 24) if is64 else (_u32(buf, opt + 28) or 0)
    size_of_headers = _u32(buf, opt + 60)
    sub_system = _u16(buf, opt + 68)
    sec_off = opt + (size_opt or 0)
    sections = []
    for i in range(min(nsec or 0, 96)):
        s = sec_off + i * 40
        if s + 40 > len(buf):
            break
        sections.append({
            "name": buf[s:s + 8].rstrip(b"\x00").decode("latin-1"),
            "vsize": _u32(buf, s + 8), "va": _u32(buf, s + 12),
            "raw_size": _u32(buf, s + 16), "raw_ptr": _u32(buf, s + 20),
            "flags": _u32(buf, s + 36),
        })
    dirs = []
    for i in range(min(n_dirs, 16)):
        base = dirs_off + i * 8
        if base + 8 > len(buf):
            break
        dirs.append({"index": i, "rva": _u32(buf, base), "size": _u32(buf, base + 4)})
    clr = next((d for d in dirs if d["index"] == CLR_DIR_INDEX), None)
    info = {
        "format": "pe", "pe32plus": is64, "machine": hx(machine),
        "machine_name": MACHINE.get(machine, "unknown"),
        "characteristics": hx(characteristics),
        "subsystem": sub_system, "image_base": hx(image_base),
        "size_of_headers": hx(size_of_headers),
        "sections": [s["name"] for s in sections],
        "data_directories": len(dirs),
        "dd14_clr": {"rva": hx(clr["rva"]), "size": clr["size"]} if clr else None,
        "cor20": None, "imports": [], "is_dotnet": False,
        "pe_ok": True,
    }
    imp = next((d for d in dirs if d["index"] == 1), None)
    imp_off = rva_to_off(imp["rva"], sections, size_of_headers) if imp and imp["rva"] else None
    info["imports"] = parse_imports(buf, imp_off, sections, size_of_headers)
    info["imports_mscoree"] = any(x.lower().startswith("mscoree") for x in info["imports"])
    if clr and (clr["rva"] or 0) > 0 and (clr["size"] or 0) > 0:
        cor_off = rva_to_off(clr["rva"], sections, size_of_headers)
        if cor_off is None:
            info["cor20_error"] = "DD[14] RVA %s 落不进任何节" % hx(clr["rva"])
        elif cor_off + 0x48 > len(buf):
            info["cor20_error"] = "COR20 头越过文件尾（offset %s）" % hx(cor_off)
        else:
            cb = _u32(buf, cor_off)
            flags = _u32(buf, cor_off + 16)
            entry = _u32(buf, cor_off + 20)
            decoded = [name for bit, name in COR20_FLAGS if flags is not None and flags & bit]
            info["cor20"] = {
                "cb": hx(cb),
                "major": _u16(buf, cor_off + 4), "minor": _u16(buf, cor_off + 6),
                "flags": hx(flags), "flags_decoded": decoded,
                "entry_point_token": hx(entry),
                "entry_point_kind": "rva(native)" if "NATIVEENTRYPOINT" in decoded else "token(methoddef)",
                "metadata_rva": hx(_u32(buf, cor_off + 8)),
                "metadata_size": _u32(buf, cor_off + 12),
                "file_offset": hx(cor_off),
            }
            info["is_dotnet"] = True
            if cb is not None and cb < 0x48:
                info["cor20"]["warn"] = "cb=%s < 0x48，头被裁过（壳/混淆常见），字段按偏移硬读" % hx(cb)
    elif clr:
        info["cor20_error"] = "DD[14] 存在但 rva/size 为 0 → 无托管头"
    if info["imports_mscoree"] and not info["is_dotnet"]:
        info["note"] = "导入 mscoree.dll 但 DD[14] 为空：loader 桩壳，真托管头可能在运行时才解开"
    return info, None


def parse_elf(buf):
    if len(buf) < 0x34 or buf[:4] != b"\x7fELF":
        return None, "缺 ELF 魔数"
    cls = buf[4]
    data = buf[5]
    machine = _u16(buf, 0x12)
    return {
        "format": "elf", "class": {1: "elf32", 2: "elf64"}.get(cls, "cls%d" % cls),
        "endian": {1: "le", 2: "be"}.get(data, "?"), "machine": hx(machine),
        "machine_name": ELF_MACHINE.get(machine, "unknown"),
        "is_dotnet": False,
    }, None


# ------------------------------------------------------------------ 标记文件

def marker_role(name):
    """按文件名给角色：il2cpp / metadata / mono / mono-runtime / unity-player。"""
    n = str(name).replace("\\", "/").lower()
    base = n.rsplit("/", 1)[-1]
    if base == "gameassembly.dll" or base == "libil2cpp.so":
        return "il2cpp"
    if base == "global-metadata.dat":
        return "metadata"
    if base in ("assembly-csharp.dll", "assembly-csharp-firstpass.dll", "mscorlib.dll"):
        return "mono"
    if base in ("mono-2.0-bdwgc.dll", "libmonobdwgc-2.0.so", "libmono.so",
                "libmonosgen-2.0.so", "mono.dll"):
        return "mono-runtime"
    if base == "unityplayer.dll" or base.startswith("libunity"):
        return "unity-player"
    return None


def under_managed(rel):
    parts = [p for p in str(rel).replace("\\", "/").lower().split("/") if p]
    return "managed" in parts


def scan_archive(path, buf):
    """APK/ZIP 里直接看 marker；能拿到 global-metadata.dat 就解析 magic。"""
    hits, meta = [], []
    try:
        zf = zipfile.ZipFile(io.BytesIO(buf))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return hits, meta, "压缩包打不开: %s" % exc
    try:
        names = zf.namelist()
    except (zipfile.BadZipFile, OSError) as exc:
        return hits, meta, "条目列表读取失败: %s" % exc
    for n in names[:200000]:
        role = marker_role(n)
        if role:
            hits.append({"rel": n, "role": role, "in_archive": os.path.basename(path),
                         "size": (zf.getinfo(n).file_size if role != "metadata" else None)})
        if role == "metadata" and len(meta) < 3:
            try:
                with zf.open(n) as fh:
                    head = fh.read(8)
                meta.append(dict(parse_metadata_header(head), rel=n, in_archive=True))
            except (KeyError, OSError, RuntimeError):
                meta.append({"rel": n, "magic_ok": False, "note": "条目解压失败"})
    return hits, meta, None


# ------------------------------------------------------------------ detect

def verdict_of_file(path, buf, info, fmt):
    """单文件判型，返回 (verdict, confidence, is_dotnet)。"""
    base = os.path.basename(path).lower()
    if base == "global-metadata.dat" or (fmt == "metadata" and info.get("magic_ok")):
        return "unity-il2cpp", "high", False
    if fmt == "pe":
        if info.get("is_dotnet"):
            return ("unity-mono", "high", True) if base in ("assembly-csharp.dll", "mscorlib.dll") \
                else ("dotnet", "high", True)
        if base == "gameassembly.dll":
            return "unity-il2cpp", "high", False
        return "native", "high", False
    if fmt == "elf":
        tmp = re.search(r"\b(il2cpp|_mmap|MetadataRegistration)", info.get("strings_hint", ""))
        if base == "libil2cpp.so" or (tmp and "il2cpp" in (info.get("strings_hint") or "")):
            return "unity-il2cpp", "high", False
        return "native", "high", False
    if fmt == "archive":
        roles = {m["role"] for m in info.get("markers", [])}
        if "il2cpp" in roles or "metadata" in roles:
            return "unity-il2cpp", "high", False
        if "mono" in roles or "mono-runtime" in roles:
            return "unity-mono", "medium", True
        return "native", "low", False
    return "unknown", "low", False


def actions_for(verdict, is_dotnet, ctx=None):
    ctx = ctx or {}
    if verdict == "unity-il2cpp":
        return [
            "Il2CppDumper GameAssembly.dll global-metadata.dat out/  →  out/dump.cs + script.json + il2cpp.h",
            "python scripts/helper.py query-il2cpp out/script.json --grep <关键字> --json  定位方法地址",
            "re-mcp: get_metadata() 取 imagebase，与 script.json 的 Address 对齐（差值为 delta 就整体平移）",
            "IDA 里 File→Script file 载入 il2cpp.h 恢复结构体，再批量 rename_function",
            "x64dbg 附加进程后先 Module 列表拿 GameAssembly.dll 基址（ASLR，地址不固定），再下硬件断点",
        ]
    if verdict == "unity-mono":
        return [
            "dnSpy/ILSpy 打开 <Game>_Data/Managed/Assembly-CSharp.dll，从 MonoBehaviour 子类入手",
            "grep -a -o -E 'PlayerPrefs|SetInt|SetFloat' Assembly-CSharp.dll | sort -u  先摸存档接口",
            "字段偏移用 CE 搜特征值 → 找访问该值的函数 → 回 dnSpy 读方法体确认语义",
            "若 Managed 下只剩空壳 dll：游戏其实是 IL2CPP（残留 dll 不代表不是 IL2CPP），转 detect 复查 GameAssembly",
        ]
    if verdict == "dotnet":
        return [
            "dnSpy 打开后按 EntryPointToken 找 Main（COR20.entry_point_token = 0x0600xxxx）",
            "反编译先看 Program/主窗体的 InitializeComponent 之外的自定义方法",
            "内存侧用 CE 搜值 + x64dbg 硬件写断点，函数字节能对上 dnSpy 的 IL 才算命中",
        ]
    if verdict == "native":
        return [
            "无 CLR 头 → 走原生逆向：re-mcp(IDA/Ghidra) 载入，先看导入表与字符串",
            "若是 Unity 却只见原生：检查同目录是否有 GameAssembly.dll / libil2cpp.so / global-metadata.dat",
        ]
    return [
        "判型无结论：确认路径指向游戏安装目录或具体样本文件",
        "目标是安装包就先解包：unzip app.apk -d app_out，再对 app_out 跑 detect",
    ]


def detect_file(path, ns):
    buf, err = read_file(path)
    if err:
        return None, err
    base = os.path.basename(path).lower()
    ext = os.path.splitext(base)[1]
    res = {
        "target": os.path.abspath(path), "kind": "file", "size": len(buf),
        "sha256": sha256(buf[:32 * 1024 * 1024]),
        "file_format": "unknown", "verdict": "unknown", "confidence": "low",
        "is_dotnet": False, "markers": [], "metadata": None, "warnings": [],
    }
    head = buf[:4]
    info = {}
    if head[:2] == b"MZ":
        pe, perr = parse_pe(buf)
        if perr:
            res["warnings"].append("PE 解析失败：%s（可能被裁头/加壳）" % perr)
            res["file_format"] = "pe-broken"
        else:
            res["file_format"] = "pe"
            info = pe
            res["pe"] = pe
    elif head == b"\x7fELF":
        elf, eerr = parse_elf(buf)
        if eerr:
            res["warnings"].append("ELF 解析失败：%s" % eerr)
        else:
            res["file_format"] = "elf"
            info = elf
            res["elf"] = elf
            probe = buf[:min(len(buf), 4 * 1024 * 1024)]
            hits = [s.decode("latin-1") for s in re.findall(rb"[ -~]{6,64}", probe)
                    if b"il2cpp" in s or b"il2Cpp" in s]
            info["strings_hint"] = " ".join(hits[:8])
            if hits:
                res.setdefault("elf", {})["il2cpp_strings"] = len(hits)
    elif head == METADATA_MAGIC or base == "global-metadata.dat":
        res["file_format"] = "metadata"
        meta = parse_metadata_header(buf)
        res["metadata"] = meta
        res["il2cpp_version"] = meta.get("version")
    elif ext in ARCHIVE_EXT:
        res["file_format"] = "archive"
        hits, meta, aerr = scan_archive(path, buf)
        res["markers"] = hits
        info = {"markers": hits}          # 判型要用包裹里的 marker，别让它落到空 dict
        if meta:
            res["metadata"] = meta
            res["il2cpp_version"] = next((m.get("version") for m in meta if m.get("version")), None)
        if aerr:
            res["warnings"].append(aerr)
    role = marker_role(base)
    if role:
        res["markers"].append({"rel": base, "role": role, "size": len(buf)})
    verdict, conf, is_dotnet = verdict_of_file(path, buf, info, res["file_format"])
    res["verdict"], res["confidence"], res["is_dotnet"] = verdict, conf, bool(is_dotnet)
    meta_obj = res["metadata"] if isinstance(res["metadata"], dict) else None
    if meta_obj and meta_obj.get("magic_ok") is False:
        res["warnings"].append(meta_obj.get("note", "metadata magic 不符"))
        if verdict == "unity-il2cpp":
            res["confidence"] = "medium"
    if res["file_format"] == "elf" and verdict == "unity-il2cpp" and base != "libil2cpp.so":
        res["warnings"].append("ELF 命中 il2cpp 字符串但文件名不是 libil2cpp.so：确认是否改名/合并包")
    res["next_actions"] = actions_for(verdict, is_dotnet)
    return res, None


def detect_dir(path, ns):
    res = {
        "target": os.path.abspath(path), "kind": "dir", "verdict": "unknown",
        "confidence": "low", "is_dotnet": False, "markers": [], "metadata": [],
        "counts": {}, "warnings": [], "truncated": False,
    }
    seen = 0
    cand_pe = []
    for root, dirs, files in os.walk(path):
        rel_root = os.path.relpath(root, path)
        depth = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        if depth >= ns.depth:
            dirs[:] = []
        for d in dirs:
            if d.lower() == "managed":
                rel_d = d if rel_root == "." else os.path.join(rel_root, d)
                res["markers"].append({"rel": rel_d.replace("\\", "/"),
                                       "role": "managed-dir"})
        for fn in files:
            seen += 1
            if seen > ns.max_files:
                res["truncated"] = True
                break
            rel = (fn if rel_root == "." else os.path.join(rel_root, fn)).replace("\\", "/")
            role = marker_role(fn)
            if role:
                full = os.path.join(root, fn)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    size = None
                item = {"rel": rel, "role": role, "size": size}
                if under_managed(rel) and role == "mono":
                    item["note"] = "Managed/ 下 → Mono 程序集"
                if role == "metadata" and len(res["metadata"]) < 4:
                    head, herr = read_file(full, limit=8)
                    if not herr:
                        m = dict(parse_metadata_header(head), rel=rel, size=size, head_bytes=len(head))
                        res["metadata"].append(m)
                res["markers"].append(item)
            low = fn.lower()
            if low.endswith((".exe", ".dll")) and len(cand_pe) < 24:
                try:
                    sz = os.path.getsize(os.path.join(root, fn))
                except OSError:
                    sz = 0
                if 0 < sz <= 16 * 1024 * 1024:
                    cand_pe.append(os.path.join(root, fn))
        if res["truncated"]:
            break
    roles = [m["role"] for m in res["markers"]]
    has_il2cpp = roles.count("il2cpp") > 0
    has_meta = roles.count("metadata") > 0
    has_mono = roles.count("mono") > 0 or roles.count("managed-dir") > 0
    has_mono_rt = roles.count("mono-runtime") > 0
    res["counts"] = {r: roles.count(r) for r in sorted(set(roles))}
    meta_ok = [m for m in res["metadata"] if m.get("magic_ok")]
    if meta_ok:
        res["il2cpp_version"] = meta_ok[0].get("version")
    elif res["metadata"]:
        res["il2cpp_version"] = None
        res["warnings"].append(res["metadata"][0].get("note", "global-metadata.dat magic 不符"))
    if has_il2cpp or has_meta:
        res["verdict"], res["confidence"] = "unity-il2cpp", "high"
        if not meta_ok:
            res["confidence"] = "medium"
    elif has_mono or has_mono_rt:
        res["verdict"], res["confidence"] = "unity-mono", "high"
    else:
        parsed = 0
        for cand in cand_pe:
            if parsed >= 8:
                break
            cbuf, cerr = read_file(cand)
            if cerr:
                continue
            parsed += 1
            pinfo, perr = parse_pe(cbuf)
            if perr or not pinfo:
                continue
            if pinfo.get("is_dotnet"):
                res["verdict"], res["confidence"] = "dotnet", "high"
                res["evidence_dotnet"] = {"rel": os.path.relpath(cand, path).replace("\\", "/"),
                                          "entry_point_token":
                                              pinfo["cor20"]["entry_point_token"] if pinfo["cor20"] else None}
                break
            if res["verdict"] == "unknown":
                res["verdict"], res["confidence"] = "native", "medium"
    if (has_il2cpp or has_meta) and has_mono:
        res["warnings"].append(
            "同时存在 IL2CPP 标记与 Assembly-CSharp.dll：残留 dll 不代表不是 IL2CPP，"
            "以 GameAssembly/libil2cpp + global-metadata.dat 为准")
    res["is_dotnet"] = bool(has_mono and not has_il2cpp) or res["verdict"] == "dotnet"
    res["next_actions"] = actions_for(res["verdict"], res["is_dotnet"])
    return res, None


def cmd_detect(ns):
    if not os.path.exists(ns.path):
        print("[错误] 路径不存在: %s" % ns.path, file=sys.stderr)
        return 2
    r, err = (detect_dir if os.path.isdir(ns.path) else detect_file)(ns.path, ns)
    if err:
        return 2
    out_err = dump_json(r, ns.out)
    if out_err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("target  : %s  (%s)" % (r["target"], r["kind"]))
    print("verdict : %s (%s)  is_dotnet=%s" % (r["verdict"], r["confidence"], r["is_dotnet"]))
    if r.get("file_format"):
        print("format  : %s  size=%d  sha256=%s" % (r["file_format"], r["size"], r["sha256"][:16]))
    pe = r.get("pe")
    if pe:
        print("pe      : %s-%s  image_base=%s  sections=%d  dirs=%d"
              % (pe["machine_name"], "pe32+" if pe["pe32plus"] else "pe32",
                 pe["image_base"], len(pe["sections"]), pe["data_directories"]))
        print("dd[14]  : %s" % (pe["dd14_clr"] or "空 → 无 CLR 头"))
        if pe.get("cor20"):
            c = pe["cor20"]
            print("cor20   : v%d.%d flags=%s(%s) entry=%s %s"
                  % (c["major"], c["minor"], c["flags"],
                     "/".join(c["flags_decoded"]) or "none", c["entry_point_token"], c["entry_point_kind"]))
        if pe.get("cor20_error"):
            print("cor20   : %s" % pe["cor20_error"])
        if pe.get("imports"):
            print("imports : %s" % ", ".join(pe["imports"][:10]))
    if r.get("elf"):
        print("elf     : %s-%s %s  il2cpp_strings=%s"
              % (r["elf"]["machine_name"], r["elf"]["class"], r["elf"]["endian"],
                 r["elf"].get("il2cpp_strings", 0)))
    metas = r["metadata"] if isinstance(r["metadata"], list) else ([r["metadata"]] if r["metadata"] else [])
    for m in metas:
        print("metadata: %s magic=%s(%s) version=%s le=%s"
              % (m.get("rel") or r["target"], m.get("magic"), "ok" if m.get("magic_ok") else "BAD",
                 m.get("version"), m.get("version_le")))
    if r.get("markers"):
        print("markers :")
        for m in r["markers"][:20]:
            print("  %-10s %-60s %s" % (m["role"], m.get("rel"), m.get("size") or ""))
        if len(r["markers"]) > 20:
            print("  ... 共 %d 项" % len(r["markers"]))
    for w in r.get("warnings", []):
        print("warn    : %s" % w)
    for a in r["next_actions"]:
        print("  -> %s" % a)
    return 0


# ------------------------------------------------------------------ query-il2cpp

def load_script_json(path):
    """读 script.json，返回 (data, err)。损坏/缺失都是中文 + rc=2。"""
    buf, err = read_file(path)
    if err:
        return None, err
    if not buf:
        print("[错误] 文件为空: %s" % path, file=sys.stderr)
        return None, "empty"
    try:
        text = buf.decode("utf-8-sig")
    except UnicodeDecodeError:
        print("[错误] script.json 不是 UTF-8 文本（指到了 --out 目录下的二进制？）: %s" % path,
              file=sys.stderr)
        return None, "badjson"
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        print("[错误] script.json 不是合法 JSON: %s (第 %d 行第 %d 列: %s)"
              % (path, exc.lineno, exc.colno, exc.msg), file=sys.stderr)
        return None, "badjson"
    if not isinstance(data, dict):
        print("[错误] script.json 顶层不是对象（Il2CppDumper 输出应为 {ScriptMethod:[...]}）: %s" % path,
              file=sys.stderr)
        return None, "badshape"
    return data, None


FIELD_ALIASES = {
    "address": ("Address", "address", "Addr", "addr", "addressRva", "AddressRva"),
    "name": ("Name", "name"),
    "signature": ("Signature", "signature", "Sig", "sig"),
    "typename": ("TypeName", "typeName", "typename", "Type", "type"),
}


def pick(row, key):
    for alias in FIELD_ALIASES[key]:
        if alias in row:
            return row[alias]
    return None


def norm_rows(data, table):
    """从 script.json 里取方法表，容忍大小写差异与单层包装。"""
    if table:
        keys = [k for k in data if k.lower() == table.lower()]
        if not keys:
            print("[错误] script.json 里没有表 %r，可用表: %s"
                  % (table, ", ".join(list(data.keys())[:12])), file=sys.stderr)
            return None, "notable"
        raw = data[keys[0]]
    else:
        keys = [k for k in data if k.lower() == "scriptmethod"]
        raw = data[keys[0]] if keys else next(
            (v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)), None)
    if not isinstance(raw, list):
        print("[错误] 方法表不是数组（实际 %s）" % type(raw).__name__, file=sys.stderr)
        return None, "badshape"
    rows = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        rows.append({
            "type": pick(item, "typename") or "",
            "name": pick(item, "name") or "",
            "addr_raw": pick(item, "address"),
            "addr": parse_addr(pick(item, "address")),
            "signature": pick(item, "signature") or "",
        })
    return rows, None


def query_il2cpp(path, grep, typename, table, limit):
    data, err = load_script_json(path)
    if err:
        return None, err
    rows, err = norm_rows(data, table)
    if err:
        return None, err
    pat = None
    if grep:
        try:
            pat = re.compile(grep, re.IGNORECASE)
        except re.error as exc:
            print("[错误] --grep 正则不合法: %r (%s)" % (grep, exc), file=sys.stderr)
            return None, "badregex"
    tpat = None
    if typename:
        try:
            tpat = re.compile(typename, re.IGNORECASE)
        except re.error:
            tpat = None
    matched = []
    for r in rows:
        if tpat and not tpat.search(r["type"] or ""):
            continue
        if pat:
            blob = "%s::%s %s" % (r["type"], r["name"], r["signature"])
            if not pat.search(blob):
                continue
        matched.append(r)
    matched.sort(key=lambda r: (r["addr"] is None, r["addr"] if r["addr"] is not None else 0))
    total = len(matched)
    if limit and limit > 0:
        matched = matched[:limit]
    out = {
        "file": os.path.abspath(path), "table": table or "ScriptMethod",
        "methods_total": len(rows), "matched": total, "returned": len(matched),
        "grep": grep, "type": typename, "limit": limit,
        "methods": [{"type": r["type"], "name": r["name"],
                     "address": hx(r["addr"]),
                     "address_dec": r["addr"],
                     "signature": r["signature"],
                     "address_raw": r["addr_raw"]} for r in matched],
    }
    if total and not matched and limit and limit <= 0:
        out["note"] = "--limit<=0 表示不截断"
    return out, None


def cmd_query(ns):
    r, err = query_il2cpp(ns.file, ns.grep, ns.type, ns.table, ns.limit)
    if err:
        return 2
    if dump_json(r, ns.out):
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file    : %s  methods=%d  matched=%d  returned=%d"
          % (r["file"], r["methods_total"], r["matched"], r["returned"]))
    for m in r["methods"]:
        print("  %-12s %s::%s  %s" % (m["address"] or "?", m["type"], m["name"], m["signature"]))
    if r["matched"] > r["returned"]:
        print("  ... 还有 %d 条未显示，加 --limit 或收窄 --grep" % (r["matched"] - r["returned"]))
    print("  -> 地址取自 script.json 的 Address；与 get_metadata() 的 imagebase 不一致时按 delta 整体平移")
    return 0


# ------------------------------------------------------------------ ptr-chain

def ptr_chain(base, offsets, module_base):
    """把 [[base+off1]+off2] 这条 CE 链静态化成 module+0xRVA 记账。"""
    def walk(seed, label_base):
        """同一套递归：addr = 上一层取值 + 偏移；value = [addr]。"""
        levels, value_expr, addr_expr = [], seed, None
        cum = base
        for i, off in enumerate(offsets, 1):
            addr_expr = "%s+%s" % (value_expr, hx(off))
            value_expr = "[%s]" % addr_expr
            cum += off
            levels.append({
                "level": i, "offset": hx(off),
                "read_expr": addr_expr, "value_expr": value_expr,
                "cum_rva": (hx(cum - module_base) if module_base is not None else None),
                "note": ("第一跳落模块内 → 可静态记账" if i == 1 and module_base is not None
                         else ("第一跳：需先取模块基址" if i == 1 else
                               "第 %d 跳读的是堆指针，地址随进程变化" % (i - 1))),
                "_base_label": label_base,
            })
        return levels, value_expr, addr_expr

    levels, value_expr, addr_expr = walk(hx(base), hx(base))
    static_value = None
    if module_base is not None:
        # 静态支路：第一跳把偏移折进 RVA，写成 [module+0xRVA]，之后每级照样 deref 再加偏移
        first_rva = base + offsets[0] - module_base
        v_expr = "[module+%s]" % hx(first_rva)
        static_levels = [{"level": 1, "offset": hx(offsets[0]),
                          "read_expr": "module+%s" % hx(first_rva),
                          "value_expr": v_expr, "cum_rva": hx(first_rva)}]
        for i, off in enumerate(offsets[1:], 2):
            a_expr = "%s+%s" % (v_expr, hx(off))
            v_expr = "[%s]" % a_expr
            static_levels.append({"level": i, "offset": hx(off), "read_expr": a_expr,
                                  "value_expr": v_expr,
                                  "cum_rva": hx(base + sum(offsets[:i]) - module_base)})
        static_value = v_expr
        for lv, sv in zip(levels, static_levels):
            lv["static_read_expr"] = sv["read_expr"]
            lv["static_value_expr"] = sv["value_expr"]
    entity_rva = (base + sum(offsets)) - module_base if module_base is not None else None
    out = {
        "base": hx(base), "base_dec": base,
        "module_base": hx(module_base),
        "base_rva": hx(base - module_base) if module_base is not None else None,
        "depth": len(offsets),
        "offsets": [hx(o) for o in offsets],
        "levels": [{k: v for k, v in lv.items() if not k.startswith("_")} for lv in levels],
        "final_addr_expr": addr_expr,
        "final_expr": value_expr,
        "static_final_expr": static_value,
        "ce_offsets": ",".join("%X" % o for o in offsets),
        "ce_static_base": "module+%s" % hx(base - module_base) if module_base is not None else None,
        "entity_rva": hx(entity_rva) if entity_rva is not None else None,
        "notes": [
            "final_expr 本身就是取值式：最外层 [] 才是读内存，中间每级都要先 deref 再加下一个偏移",
            "静态记账只对第一跳成立（module+RVA）；后续跳读堆指针，重启/换机后必须重扫",
            "ASLR 下先取模块基址再算：x64dbg 用 Module 列表/GetModuleBase，CE 用 EnumerateModules",
        ],
    }
    return out, None


def cmd_ptr(ns):
    if ns.module_base is not None and ns.base < ns.module_base:
        print("[警告] --base 0x%x 低于 --module-base 0x%x，RVA 为负，检查是否把 RVA 当基址传了"
              % (ns.base, ns.module_base), file=sys.stderr)
    r, err = ptr_chain(ns.base, ns.offsets, ns.module_base)
    if err:
        return 2
    if dump_json(r, ns.out):
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("base        : %s  (%d)" % (r["base"], r["base_dec"]))
    if r["module_base"]:
        print("module_base : %s  base_rva=%s" % (r["module_base"], r["base_rva"]))
    print("depth       : %d  offsets=%s" % (r["depth"], ", ".join(r["offsets"])))
    for lv in r["levels"]:
        print("  L%-2d off=%-8s read=%-30s value=%-34s static=%s"
              % (lv["level"], lv["offset"], lv["read_expr"], lv["value_expr"],
                 lv.get("static_value_expr") or "-"))
    print("final_expr  : %s   （这就是取值式）" % r["final_expr"])
    if r["static_final_expr"]:
        print("静态式      : %s" % r["static_final_expr"])
        print("CE 填法     : 基址 %s + 偏移 %s   （entity_rva=%s 仅当链全程在模块内）"
              % (r["ce_static_base"], r["ce_offsets"], r["entity_rva"]))
    for n in r["notes"]:
        print("  ! %s" % n)
    return 0


# ------------------------------------------------------------------ CLI

def parse_offsets(text):
    vals = []
    for part in str(text).split(","):
        p = part.strip()
        if not p:
            continue
        try:
            vals.append(int(p, 0))
        except ValueError:
            raise argparse.ArgumentTypeError("非法偏移 %r（用 0x10 或 16，逗号分隔）" % (p,))
    if not vals:
        raise argparse.ArgumentTypeError("--offsets 不能为空")
    return vals


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-dotnet-unity-game：.NET/Unity 判型 + IL2CPP script.json 查询 + 指针链静态化",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py detect \"D:\\Games\\MyGame\" --json\n"
               "  helper.py detect C:\\Windows\\System32\\notepad.exe --json\n"
               "  helper.py query-il2cpp out\\script.json --grep coin --json\n"
               "  helper.py ptr-chain --base 0x1A2B3C4D --offsets 0x10,0x28 --module-base 0x140000000 --json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("detect", help="三分法判型：dotnet / unity-mono / unity-il2cpp / native")
    p.add_argument("path", metavar="file|dir", help="安装目录、DLL、EXE、.so、global-metadata.dat 或 APK")
    p.add_argument("--depth", type=int, default=8, help="目录扫描最大深度（默认 8）")
    p.add_argument("--max-files", type=int, default=200000, help="目录扫描文件上限（默认 200000）")
    p.add_argument("--out", default=None, help="把 JSON 报告写到文件")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("query-il2cpp", help="查 Il2CppDumper 的 script.json：地址统一转 hex")
    p.add_argument("file", help="script.json 路径")
    p.add_argument("--grep", default=None, help="对 TypeName::Name + Signature 做不区分大小写的正则")
    p.add_argument("--type", default=None, help="只保留 TypeName 匹配该正则的方法")
    p.add_argument("--table", default=None, help="表名，默认 ScriptMethod（大小写不敏感）")
    p.add_argument("--limit", type=int, default=200, help="最多输出条数，<=0 表示不截断（默认 200）")
    p.add_argument("--out", default=None, help="把 JSON 报告写到文件")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("ptr-chain", help="多级指针链静态化：[[base+off1]+off2] → module+0xRVA")
    p.add_argument("--base", type=lambda s: int0(s), required=True, help="最内层基址（绝对地址或模块内地址）")
    p.add_argument("--offsets", type=parse_offsets, required=True, help="逗号分隔的各级偏移，如 0x10,0x28")
    p.add_argument("--module-base", type=lambda s: int0(s), default=None,
                   help="模块基址（ASLR 下每轮都要重取），给了才能算 module+RVA")
    p.add_argument("--out", default=None, help="把 JSON 报告写到文件")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ptr)

    ns = ap.parse_args(argv)
    try:
        return ns.func(ns)
    except KeyboardInterrupt:
        print("[错误] 已中断", file=sys.stderr)
        return 2
    except SystemExit:
        raise
    except Exception as exc:            # 兜底：绝不把 Traceback 甩给使用者
        print("[错误] 未预期异常: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
