#!/usr/bin/env python3
"""re-patch-hook-bypass 辅助脚本 —— 文件 Patch/还原 + Frida / LD_PRELOAD / ctypes 模板生成。

子命令：
  patch    按文件偏移或 RVA 写入补丁字节（自动备份 + 前后 sha256）
  restore  从 .bak 还原并被 patch 过的文件
  gen      生成可直接跑的模板：frida-hook / frida-call / preload / ctypes
  verify   校验 patch 结果（偏移处字节 + sha256 + .bak 是否存在）

设计原则：所有改写都留 .bak 与双 sha256；模板只填参数，不复述方法论。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import sys

CTYPES = {
    "int": "c_int", "uint": "c_uint", "long": "c_long", "ulong": "c_ulong",
    "short": "c_short", "char": "c_char", "char*": "c_char_p", "wchar*": "c_wchar_p",
    "void*": "c_void_p", "float": "c_float", "double": "c_double", "size_t": "c_size_t",
    "int64": "c_int64", "uint64": "c_uint64", "void": "None",
}
CTYPES_C = {
    "int": "int", "uint": "unsigned int", "long": "long", "ulong": "unsigned long",
    "short": "short", "char": "char", "char*": "const char *", "wchar*": "const wchar_t *",
    "void*": "void *", "float": "float", "double": "double", "size_t": "size_t",
    "int64": "long long", "uint64": "unsigned long long", "void": "void",
}

# Frida NativeFunction 的类型名（"char*" 之类必须翻成 pointer）
FRIDA_TYPES = {
    "int": "int", "uint": "uint", "long": "long", "ulong": "ulong",
    "short": "int16", "char": "char", "char*": "pointer", "wchar*": "pointer",
    "void*": "pointer", "float": "float", "double": "double", "size_t": "size_t",
    "int64": "int64", "uint64": "uint64", "void": "void",
}


# ------------------------------------------------------------------ 工具

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rva_to_off(buf: bytes, rva: int):
    """PE 用节表映射；ELF 用 PT_LOAD 映射。"""
    if buf[:2] == b"MZ":
        lfa = struct.unpack_from("<I", buf, 0x3C)[0]
        nsec = struct.unpack_from("<H", buf, lfa + 6)[0]
        optsz = struct.unpack_from("<H", buf, lfa + 20)[0]
        base = lfa + 24 + optsz
        for i in range(nsec):
            o = base + i * 40
            if o + 40 > len(buf):
                break
            vsz, va, rsz, rptr = struct.unpack_from("<IIII", buf, o + 8)
            if va <= rva < va + max(vsz, rsz):
                d = rva - va
                if d < rsz:
                    return rptr + d
        return None
    if buf[:4] == b"\x7fELF":
        is64 = buf[4] == 2
        e = "<" if buf[5] == 1 else ">"
        if is64:
            phoff = struct.unpack_from(e + "Q", buf, 0x20)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", buf, 0x36)
        else:
            phoff = struct.unpack_from(e + "I", buf, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", buf, 0x2A)
        for i in range(phnum):
            o = phoff + i * phentsize
            if o + phentsize > len(buf):
                break
            if is64:
                p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(e + "IIQQQQQQ", buf, o)
            else:
                p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = struct.unpack_from(e + "IIIIIIII", buf, o)
            if p_type == 1 and p_vaddr <= rva < p_vaddr + p_filesz:
                return p_offset + (rva - p_vaddr)
    return None


def _nargs(args: str):
    if not args.strip():
        return []
    return [a.strip() for a in args.split(",") if a.strip()]


# ------------------------------------------------------------------ patch / restore

def cmd_patch(ns):
    with open(ns.file, "rb") as fh:
        data = bytearray(fh.read())
    try:
        patch = bytes.fromhex(ns.hex.replace("0x", "").replace(" ", "").replace("_", ""))
    except ValueError:
        print("error: --hex 不是合法十六进制", file=sys.stderr)
        return 2
    if ns.rva is not None:
        off = _rva_to_off(bytes(data), ns.rva)
        if off is None:
            print("error: RVA 0x%x 无法映射到文件偏移（检查节表/是否已加壳）" % ns.rva, file=sys.stderr)
            return 2
    else:
        off = ns.offset
    if off < 0 or off + len(patch) > len(data):
        print("error: 越界（文件 %d 字节，偏移 0x%x）" % (len(data), off), file=sys.stderr)
        return 2
    before = sha256(bytes(data))
    old = bytes(data[off:off + len(patch)])
    bak = ns.file + ".bak"
    if not ns.no_backup:
        shutil.copy2(ns.file, bak)
    data[off:off + len(patch)] = patch
    with open(ns.file, "wb") as fh:
        fh.write(bytes(data))
    out = {"file": os.path.abspath(ns.file), "offset": hex(off), "len": len(patch),
           "old": old.hex(), "new": patch.hex(), "backup": None if ns.no_backup else bak,
           "sha256_before": before, "sha256_after": sha256(bytes(data))}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("%s @ 0x%x: %s -> %s" % (ns.file, off, old.hex(), patch.hex()))
    print("backup :", out["backup"] or "(disabled)")
    print("sha256 :", before[:16], "->", out["sha256_after"][:16])
    return 0


def cmd_restore(ns):
    bak = ns.file + ".bak"
    if not os.path.exists(bak):
        print("error: 找不到备份 %s" % bak, file=sys.stderr)
        return 2
    cur = sha256(open(ns.file, "rb").read()) if os.path.exists(ns.file) else "-"
    shutil.copy2(bak, ns.file)
    new = sha256(open(ns.file, "rb").read())
    out = {"file": os.path.abspath(ns.file), "backup": bak,
           "sha256_patched": cur, "sha256_restored": new}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("restored :", ns.file)
    print("sha256   :", cur[:16], "->", new[:16])
    return 0


def cmd_verify(ns):
    with open(ns.file, "rb") as fh:
        data = fh.read()
    off = ns.offset if ns.offset is not None else 0
    out = {"file": os.path.abspath(ns.file), "size": len(data),
           "sha256": sha256(data), "backup_exists": os.path.exists(ns.file + ".bak"),
           "head": data[off:off + ns.size].hex()}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("file    :", out["file"], "size", out["size"])
    print("sha256  :", out["sha256"])
    print("backup  :", out["backup_exists"])
    print("bytes   :", out["head"])
    return 0


# ------------------------------------------------------------------ gen

FRIDA_HOOK = r"""// frida -f <TARGET> -l {out_name}      （反附加型目标必须 -f）
// 目标：{desc}
const MODULE = {module_js};          // null = 按全局导出查找
const EXPORT = {export_js};
const ADDR = {addr_js};              // 非 null 时优先用绝对地址
const NARGS = {nargs};

function resolveTarget() {{
  if (ADDR) return ptr(ADDR);
  return MODULE ? Process.getModuleByName(MODULE).getExportByName(EXPORT)
                : Module.getExportByName(null, EXPORT);
}}

Interceptor.attach(resolveTarget(), {{
  onEnter(args) {{
    this.a = [];
    for (let i = 0; i < NARGS; i++) this.a.push(args[i]);
    console.log("[hook] enter " + this.a.map(function (p) {{ return p.toString(); }}).join(" | "));
    // 结构体/字符串参数：console.log(this.a[0].readUtf8String(64));
  }},
  onLeave(retval) {{
    console.log("[hook] leave ret=" + retval);
    // 改返回值（分支反转的最小干预）：
    // retval.replace(ptr(1));   // 或 retval.replace(0);
  }}
}});
"""

FRIDA_CALL = r"""// frida -f <TARGET> -l {out_name}
// 把目标函数当预言机：{sweep_desc}
const MODULE = {module_js};
const EXPORT = {export_js};
const ADDR = {addr_js};
const RET = "{ret}";
const ARG_TYPES = [{arg_types_js}];
const SWEEP = [{sweep_lo}, {sweep_hi}];
const FIXED = [{fixed_js}];

function resolveTarget() {{
  if (ADDR) return ptr(ADDR);
  return MODULE ? Process.getModuleByName(MODULE).getExportByName(EXPORT)
                : Module.getExportByName(null, EXPORT);
}}

const fn = new NativeFunction(resolveTarget(), RET, ARG_TYPES);
for (let v = SWEEP[0]; v <= SWEEP[1]; v++) {{
  let args = [v].concat(FIXED);
  try {{
    console.log(v + " -> " + fn.apply(null, args));
  }} catch (e) {{
    console.log(v + " -> threw " + e);
  }}
}}
"""

PRELOAD = r"""/* gcc -shared -fPIC -O2 -o {so_name} {out_name} -ldl
 * 用法：LD_PRELOAD=./{so_name} ./<TARGET>
 * 目标：{desc}                                                            */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

typedef {ret_c} (*{sym}_t)({params_c});

{ret_c} {sym}({params_def_c}) {{
    static {sym}_t real = NULL;
    if (!real) real = ({sym}_t)dlsym(RTLD_NEXT, "{sym}");
    fprintf(stderr, "[preload] {sym}(...)\n");
{forward_c}
}}
"""

CTYPES_TPL = r'''#!/usr/bin/env python3
"""把 {lib} 当库直接调用：{sym}（ctypes 直调，进程内验证）
用法：python3 {out_name}
"""
import ctypes

lib = ctypes.CDLL(r"{lib}")
fn = lib.{sym}
fn.argtypes = [{argtypes}]
fn.restype = {restype}

if __name__ == "__main__":
    ret = fn({call_args})
    print("{sym} ->", ret)
'''


def _c_forward(ret, sym, params):
    names = ["a%d" % i for i in range(len(params))]
    call = ", ".join(names)
    if ret == "void":
        return '    real(%s);' % call
    return '    return real(%s);' % call


def _c_params(params):
    return ", ".join("%s a%d" % (CTYPES_C.get(p, p), i) for i, p in enumerate(params))


def _c_params_decl(params):
    if not params:
        return "void"
    return ", ".join("%s" % CTYPES_C.get(p, p) for p in params)


def cmd_gen(ns):
    args = _nargs(ns.args)
    bad = [a for a in args if a not in CTYPES]
    if bad:
        print("error: 未知类型 %s，可选：%s" % (bad, ",".join(sorted(CTYPES))), file=sys.stderr)
        return 2
    if ns.ret not in CTYPES:
        print("error: 未知返回类型 %s" % ns.ret, file=sys.stderr)
        return 2
    default_name = {"frida-hook": "hook.js", "frida-call": "call.js",
                    "preload": "hook.c", "ctypes": "call.py"}[ns.kind]
    out_name = os.path.basename(ns.out) if ns.out else default_name
    module_js = "null" if not ns.module else json.dumps(ns.module)
    export_js = json.dumps(ns.export or "")
    addr_js = "null" if not ns.address else json.dumps(ns.address)
    desc = ns.desc or ("%s!%s" % (ns.module or "global", ns.export or ns.address))
    if ns.kind == "frida-hook":
        body = FRIDA_HOOK.format(out_name=out_name, desc=desc, module_js=module_js,
                                 export_js=export_js, addr_js=addr_js, nargs=ns.nargs)
    elif ns.kind == "frida-call":
        lo, _, hi = (ns.sweep or "0:255").partition(":")
        rest = args[1:]
        if ns.fixed:
            fixed = ns.fixed
        else:
            fixed = ", ".join("ptr(0)" if FRIDA_TYPES.get(a) == "pointer" else "0" for a in rest)
        body = FRIDA_CALL.format(out_name=out_name, module_js=module_js, export_js=export_js,
                                 addr_js=addr_js, ret=ns.ret,
                                 arg_types_js=", ".join(json.dumps(FRIDA_TYPES.get(a, a)) for a in args),
                                 sweep_lo=lo or "0", sweep_hi=hi or lo or "255",
                                 fixed_js=fixed,
                                 sweep_desc="第一个参数扫描 %s..%s" % (lo or "0", hi or lo or "255"))
    elif ns.kind == "preload":
        if not ns.export:
            print("error: preload 需要 --export 指定被拦截的符号", file=sys.stderr)
            return 2
        sym = ns.export
        so_name = (ns.so or os.path.splitext(out_name)[0] + ".so")
        body = PRELOAD.format(so_name=so_name, out_name=out_name, desc=desc,
                              ret_c=CTYPES_C[ns.ret], sym=sym,
                              params_c=_c_params_decl(args),
                              params_def_c=_c_params(args),
                              forward_c=_c_forward(ns.ret, sym, args))
    elif ns.kind == "ctypes":
        if not ns.lib or not ns.export:
            print("error: ctypes 需要 --lib 与 --export", file=sys.stderr)
            return 2
        py_arg = {
            "char*": "None", "wchar*": "None", "void*": "None",
            "float": "ctypes.c_float(0)", "double": "ctypes.c_double(0)",
        }
        call_args = ", ".join(py_arg.get(a, "ctypes.%s(0)" % CTYPES.get(a, "c_int")) for a in args) or ""
        body = CTYPES_TPL.format(lib=ns.lib, sym=ns.export, out_name=out_name,
                                 argtypes=", ".join("ctypes." + CTYPES.get(a, "c_void_p") for a in args),
                                 restype="ctypes." + CTYPES.get(ns.ret, "c_int") if ns.ret != "void" else "None",
                                 call_args=call_args)
    else:
        print("error: 未知 kind", file=sys.stderr)
        return 2

    if ns.out:
        with open(ns.out, "w", encoding="utf-8") as fh:
            fh.write(body)
    print_meta = {"kind": ns.kind, "out": os.path.abspath(ns.out) if ns.out else "(stdout)",
                  "bytes": len(body), "args": args, "ret": ns.ret}
    hint = {
        "frida-hook": "frida -f <TARGET> -l %s" % out_name,
        "frida-call": "frida -f <TARGET> -l %s" % out_name,
        "preload": "gcc -shared -fPIC -O2 -o %s %s -ldl && LD_PRELOAD=./%s <TARGET>"
                   % (ns.so or os.path.splitext(out_name)[0] + ".so", out_name,
                      ns.so or os.path.splitext(out_name)[0] + ".so"),
        "ctypes": "python3 %s" % out_name,
    }[ns.kind]
    print_meta["next"] = hint
    if ns.json:
        print(json.dumps(print_meta, ensure_ascii=False, indent=2))
    else:
        print("generated:", print_meta["out"], "(%d bytes)" % len(body))
        print("next     :", hint)
    if not ns.out:
        print("---")
        print(body)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-patch-hook-bypass：Patch/还原 + Frida/LD_PRELOAD/ctypes 模板生成",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py patch --file ./chall --offset 0x1234 --hex 90e9 --json\n"
               "  helper.py patch --file ./chall --rva 0x1234 --hex 9090 --json\n"
               "  helper.py gen --kind frida-hook --module libc.so.6 --export strcmp --nargs 2 --out hook.js\n"
               "  helper.py gen --kind ctypes --lib ./libx.so --export check --ret int --args 'int,char*' --out call.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("patch", help="写补丁字节（偏移或 RVA）")
    p.add_argument("--file", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--offset", type=lambda v: int(v, 0))
    g.add_argument("--rva", type=lambda v: int(v, 0))
    p.add_argument("--hex", required=True)
    p.add_argument("--no-backup", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("restore", help="从 .bak 还原")
    p.add_argument("--file", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("verify", help="校验文件与备份状态")
    p.add_argument("--file", required=True)
    p.add_argument("--offset", type=lambda v: int(v, 0), default=0)
    p.add_argument("--size", type=lambda v: int(v, 0), default=16)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("gen", help="生成 hook/preload/ctypes 模板")
    p.add_argument("--kind", required=True, choices=["frida-hook", "frida-call", "preload", "ctypes"])
    p.add_argument("--out")
    p.add_argument("--module")
    p.add_argument("--export")
    p.add_argument("--address")
    p.add_argument("--nargs", type=int, default=2)
    p.add_argument("--ret", default="int")
    p.add_argument("--args", default="")
    p.add_argument("--fixed", default="", help="frida-call：除扫描参数外的固定实参，逗号分隔")
    p.add_argument("--sweep", default="0:255", help="frida-call：第一个参数的扫描区间 lo:hi")
    p.add_argument("--lib", help="ctypes：库路径")
    p.add_argument("--so", help="preload：输出 .so 名")
    p.add_argument("--desc", default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gen)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
