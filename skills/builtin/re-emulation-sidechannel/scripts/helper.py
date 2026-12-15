#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""re-emulation-sidechannel 辅助脚本 —— 异架构仿真骨架生成 / qemu+gdb 起手命令 / 指令计数侧信道爆破。

零第三方依赖（纯标准库）。unicorn 与 capstone 一律 lazy import：缺失时给中文降级提示，不让
`--help` 或生成动作因为缺库而崩。

子命令：
  gen-emu        生成可直接跑的 Unicorn 仿真脚本（段映射 / 栈 / 指令计数 / syscall 桩 / 单步上限）
  gen-qemu-gdb   生成 qemu-user 启动命令 + gdb-multiarch 连接脚本（两条命令直接可执行）
  sidechannel    指令计数侧信道：按模板逐字节/逐位爆破，取「执行指令数最大」的候选
                 （--demo 用内置 ARM64 逐字节比较片段自证单调性，无需任何样本）

代码片段内建约定（gen-emu 与 sidechannel 一致）：
  输入指针放在 --input-reg（arm64 默认 x0），可选长度放 --len-reg；
  输入缓冲位于 --input-addr（默认 0x200000），栈顶 --stack-top（默认 0x7FFF0000）。

示例：
  python helper.py gen-emu --arch arm64 --bin ./fw.elf --json
  python helper.py gen-emu --arch arm64 --out emu.py && python emu.py --bin ./fw.elf
  python helper.py gen-qemu-gdb --arch arm64 --bin ./fw.elf --port 1234 --json
  python helper.py sidechannel --arch arm64 --bin ./check_gadget.bin --base 0x400000 \
      --entry 0x400000 --template "flag{XXXXXXXX}" --json
  python helper.py sidechannel --demo --json
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import struct
import sys
import warnings

# ------------------------------------------------------------------ 架构表

ARCH = {
    "arm64": {
        # ARM64 的 mode 是 UC_MODE_ARM(=0)；写 UC_MODE_64 会直接 UC_ERR_MODE
        "const_mod": "arm64", "uc_arch": "UC_ARCH_ARM64", "uc_mode": "UC_MODE_ARM",
        "pc": "PC", "sp": "SP", "nr_reg": "X8", "ret": "X0",
        "arg_regs": ["X0", "X1", "X2", "X3", "X4", "X5"],
        "int_len": 4, "svc": "svc #0", "bits": 64, "endian": "le",
        "syscall_sigs": [],                                  # ARM64 svc 真触发 UC_HOOK_INTR
        "nr": {"read": 63, "write": 64, "exit": 93, "exit_group": 94, "openat": 56},
        "qemu": "qemu-aarch64", "sysroot": "/usr/aarch64-linux-gnu", "gdb_arch": "aarch64",
    },
    "arm": {
        "const_mod": "arm", "uc_arch": "UC_ARCH_ARM", "uc_mode": "UC_MODE_ARM",
        "pc": "PC", "sp": "SP", "nr_reg": "R7", "ret": "R0",
        "arg_regs": ["R0", "R1", "R2", "R3", "R4", "R5"],
        "int_len": 4, "svc": "svc 0", "bits": 32, "endian": "le",
        "syscall_sigs": [],
        "nr": {"read": 3, "write": 4, "exit": 1, "exit_group": 248, "open": 5},
        "qemu": "qemu-arm", "sysroot": "/usr/arm-linux-gnueabihf", "gdb_arch": "arm",
    },
    "x64": {
        "const_mod": "x86", "uc_arch": "UC_ARCH_X86", "uc_mode": "UC_MODE_64",
        "pc": "RIP", "sp": "RSP", "nr_reg": "RAX", "ret": "RAX",
        "arg_regs": ["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
        "int_len": 2, "svc": "syscall", "bits": 64, "endian": "le",
        "syscall_sigs": ["0f05"],                            # x86 系不触发 INTR，只能按字节截
        "nr": {"read": 0, "write": 1, "exit": 60, "exit_group": 231, "open": 2},
        "qemu": "qemu-x86_64", "sysroot": "/usr/x86_64-linux-gnu", "gdb_arch": "i386:x86-64",
    },
    "x86": {
        "const_mod": "x86", "uc_arch": "UC_ARCH_X86", "uc_mode": "UC_MODE_32",
        "pc": "EIP", "sp": "ESP", "nr_reg": "EAX", "ret": "EAX",
        "arg_regs": ["EBX", "ECX", "EDX", "ESI", "EDI", "EBP"],
        "int_len": 2, "svc": "int 0x80", "bits": 32, "endian": "le",
        "syscall_sigs": ["cd80", "0f34"],
        "nr": {"read": 3, "write": 4, "exit": 1, "exit_group": 252, "open": 5},
        "qemu": "qemu-i386", "sysroot": "/usr/i386-linux-gnu", "gdb_arch": "i386",
    },
    "mips": {
        "const_mod": "mips", "uc_arch": "UC_ARCH_MIPS", "uc_mode": "UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN",
        "pc": "PC", "sp": "SP", "nr_reg": "V0", "ret": "V0",
        "arg_regs": ["A0", "A1", "A2", "A3", "A4", "A5"],
        "int_len": 4, "svc": "syscall", "bits": 32, "endian": "be",
        "syscall_sigs": [],
        "nr": {"read": 4003, "write": 4004, "exit": 4001, "exit_group": 4246, "open": 4005},
        "qemu": "qemu-mips", "sysroot": "/usr/mips-linux-gnu", "gdb_arch": "mips",
    },
}

# gen-qemu-gdb 额外支持的别名（小端 MIPS）
QEMU_ALIAS = {
    "mipsel": {"qemu": "qemu-mipsel", "sysroot": "/usr/mipsel-linux-gnu",
               "gdb_arch": "mips", "endian": "little", "const_mod": "mips"},
    "mips64": {"qemu": "qemu-mips64", "sysroot": "/usr/mips64-linux-gnuabi64",
               "gdb_arch": "mips:isa64", "endian": "big", "const_mod": "mips"},
    "aarch64": {"qemu": "qemu-aarch64", "sysroot": "/usr/aarch64-linux-gnu",
                "gdb_arch": "aarch64", "endian": "little", "const_mod": "arm64"},
}

DEFAULT_STACK_SIZE = 0x20000
DEFAULT_STEP_LIMIT = 200000
DEFAULT_INPUT_ADDR = 0x200000
DEFAULT_STACK_TOP = 0x7FFF0000
DEFAULT_CHARSET = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                   "_{}-!@#$%^&*")


# ------------------------------------------------------------------ 通用

def die(msg: str, rc: int = 2):
    print("[错误] %s" % msg, file=sys.stderr)
    return rc


def warn(msg: str):
    print("[提示] %s" % msg, file=sys.stderr)


def read_file(path: str):
    """读文件。返回 (bytes, err)。err 非空时已打印中文错误。"""
    try:
        with open(path, "rb") as fh:
            return fh.read(), None
    except FileNotFoundError:
        print("[错误] 文件不存在: %s" % path, file=sys.stderr)
        return b"", "missing"
    except IsADirectoryError:
        print("[错误] 这是目录不是文件: %s" % path, file=sys.stderr)
        return b"", "isdir"
    except OSError as exc:
        print("[错误] 读取失败: %s (%s)" % (path, exc), file=sys.stderr)
        return b"", "oserror"


def parse_int(text):
    if isinstance(text, int):
        return text
    return int(str(text), 0)


def align_down(value: int, page: int = 0x1000) -> int:
    return value & ~(page - 1)


def align_up(value: int, page: int = 0x1000) -> int:
    return (value + page - 1) & ~(page - 1)


def default_out(arch: str, kind: str, base=None) -> str:
    """--out 省略时的默认文件名。绝不 basename(None)。"""
    if kind == "emu":
        return "emu_%s_%s.py" % (arch, ("0x%x" % base) if base is not None else "base")
    return "attach_%s.gdb" % arch


# ------------------------------------------------------------------ ELF 解析

PT_LOAD = 1
PH_FLAGS = {0: "---", 1: "r--", 2: "-w-", 3: "rw-", 4: "--x", 5: "r-x", 6: "-wx", 7: "rwx"}


def parse_elf(blob: bytes):
    """解析 ELF 的 PT_LOAD 段与入口。返回 dict 或 None（不是 ELF）。"""
    if len(blob) < 0x34 or blob[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = blob[4], blob[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    end = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:                                   # ELF64
            e_machine, = struct.unpack_from(end + "H", blob, 0x12)
            e_entry, = struct.unpack_from(end + "Q", blob, 0x18)
            e_phoff, = struct.unpack_from(end + "Q", blob, 0x20)
            e_phentsize, e_phnum = struct.unpack_from(end + "HH", blob, 0x36)
        else:                                               # ELF32
            e_machine, = struct.unpack_from(end + "H", blob, 0x12)
            e_entry, = struct.unpack_from(end + "I", blob, 0x18)
            e_phoff, = struct.unpack_from(end + "I", blob, 0x1C)
            e_phentsize, e_phnum = struct.unpack_from(end + "HH", blob, 0x2A)
    except struct.error:
        return None
    segs = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        try:
            if ei_class == 2:
                p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _al = \
                    struct.unpack_from(end + "IIQQQQQQ", blob, off)
            else:
                p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_flags, _al = \
                    struct.unpack_from(end + "IIIIIIII", blob, off)
        except struct.error:
            return None
        if p_type != PT_LOAD or p_memsz == 0:
            continue
        segs.append({
            "addr": p_vaddr, "off": p_offset, "filesz": p_filesz, "memsz": p_memsz,
            "perm": PH_FLAGS.get(p_flags & 7, "rwx"),
        })
    if not segs:
        return None
    return {
        "class": 64 if ei_class == 2 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "machine": e_machine, "entry": e_entry, "segments": segs,
    }


def collect_segments(blob: bytes, base, entry, embed_limit=0x10000):
    """把 --bin 归一成段表。ELF 用 PT_LOAD，裸片整体放到 --base。"""
    elf = parse_elf(blob)
    if elf:
        total = sum(min(s["filesz"], s["memsz"]) for s in elf["segments"])
        embed = total <= embed_limit
        segs = []
        for s in elf["segments"]:
            data = blob[s["off"]:s["off"] + s["filesz"]]
            segs.append({"addr": s["addr"], "size": s["memsz"], "perm": s["perm"],
                         "data": data.hex() if embed else None,
                         "off": s["off"], "filesz": s["filesz"]})
        return {"kind": "elf", "segments": segs, "entry": entry if entry is not None else elf["entry"],
                "base": base if base is not None else min(s["addr"] for s in segs),
                "embedded": embed, "machine": elf["machine"],
                "elf_class": elf["class"], "endian": elf["endian"]}
    if base is None:
        base = 0x0
    if entry is None:
        entry = base
    return {"kind": "raw", "segments": [{"addr": base, "size": len(blob), "perm": "rwx",
                                        "data": blob.hex() if len(blob) <= embed_limit else None,
                                        "off": 0, "filesz": len(blob)}],
            "entry": entry, "base": base, "embedded": len(blob) <= embed_limit,
            "machine": None, "elf_class": None, "endian": None}


# ------------------------------------------------------------------ unicorn 懒加载

def unicorn_mods(arch: str):
    """懒 import unicorn + 该架构 const 模块。返回 (U, C) 或 (None, None)。"""
    spec = ARCH[arch]
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore")
            U = importlib.import_module("unicorn")
            C = importlib.import_module("unicorn.%s_const" % spec["const_mod"])
        return U, C
    except ImportError as exc:
        print("[降级] 未安装 unicorn（%s）。安装：python -m pip install unicorn "
              "（本项目自测版本 2.1.2）；未装时只有 gen-emu / gen-qemu-gdb 可用，"
              "仿真与侧信道跑不了。" % exc, file=sys.stderr)
        return None, None


def uc_new(arch: str):
    U, C = unicorn_mods(arch)
    if U is None:
        return None, None, None
    spec = ARCH[arch]
    mode = 0
    for part in spec["uc_mode"].split("|"):
        part = part.strip()
        val = getattr(U, part, None)
        if val is None:
            raise SystemExit("[错误] unicorn 版本不认识模式常量 %s" % part)
        mode |= val
    ua = getattr(U, spec["uc_arch"], None)
    if ua is None:
        raise SystemExit("[错误] unicorn 版本不认识架构常量 %s" % spec["uc_arch"])
    return U, C, U.Uc(ua, mode)


def reg_id(C, mod: str, name: str):
    rid = getattr(C, "UC_%s_REG_%s" % (mod.upper(), name), None)
    if rid is None:
        raise SystemExit("[错误] unicorn 常量缺失: UC_%s_REG_%s（换一个寄存器名？）" % (mod.upper(), name))
    return rid


# ------------------------------------------------------------------ gen-emu

EMU_TMPL = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""<<<HEADER>>>"""
from __future__ import annotations

import argparse
import importlib
import os
import struct
import sys
import warnings

CFG = <<<CFG>>>


# ---------------------------------------------------------------- 段装载
def _segments_from_file(path):
    """raw 裸片 → 单段；ELF → PT_LOAD 段表。"""
    with open(path, "rb") as fh:
        blob = fh.read()
    if blob[:4] == b"\x7fELF" and len(blob) >= 0x34:
        cls, dat = blob[4], blob[5]
        end = "<" if dat == 1 else ">"
        if cls == 2:
            entry, phoff = struct.unpack_from(end + "Q", blob, 0x18)[0], \
                struct.unpack_from(end + "Q", blob, 0x20)[0]
            phentsize, phnum = struct.unpack_from(end + "HH", blob, 0x36)
        else:
            entry, phoff = struct.unpack_from(end + "I", blob, 0x18)[0], \
                struct.unpack_from(end + "I", blob, 0x1C)[0]
            phentsize, phnum = struct.unpack_from(end + "HH", blob, 0x2A)
        segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if cls == 2:
                p_type, p_flags, p_off, p_va, _pa, p_fsz, p_msz, _al = \
                    struct.unpack_from(end + "IIQQQQQQ", blob, o)
            else:
                p_type, p_off, p_va, _pa, p_fsz, p_msz, p_flags, _al = \
                    struct.unpack_from(end + "IIIIIIII", blob, o)
            if p_type != 1 or p_msz == 0:
                continue
            segs.append({"addr": p_va, "size": p_msz,
                         "data": blob[p_off:p_off + p_fsz].hex(), "perm": "rwx"})
        return segs, entry
    return [{"addr": CFG["base"] if CFG["base"] is not None else 0,
             "size": len(blob), "data": blob.hex(), "perm": "rwx"}], None


def _mode(U, expr):
    val = 0
    for part in expr.split("|"):
        part = part.strip()
        v = getattr(U, part, None)
        if v is None:
            raise SystemExit("[错误] unicorn 不认识模式常量 %s" % part)
        val |= v
    return val


def _load():
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore")
            U = importlib.import_module("unicorn")
            C = importlib.import_module("unicorn.%s_const" % CFG["const_mod"])
    except ImportError as exc:
        print("[降级] 未安装 unicorn（%s）。安装：python -m pip install unicorn" % exc,
              file=sys.stderr)
        raise SystemExit(2)
    return U, C


def main(argv=None):
    ap = argparse.ArgumentParser(description="Unicorn 仿真骨架（gen-emu 生成）")
    ap.add_argument("--bin", default=None, help="样本：ELF 或裸片；省略则用生成时烘焙的段")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--entry", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--input", default=None, help="预置到输入缓冲的十六进制字节")
    ap.add_argument("--stdin", default=None, help="read 系统调用的返回字节（hex）")
    ap.add_argument("--limit", type=lambda s: int(s, 0), default=CFG["step_limit"],
                    help="单步上限（指令条数）")
    ap.add_argument("--trace", type=lambda s: int(s, 0), default=CFG["trace_first"],
                    help="打印前 N 条指令的 pc，0 关闭")
    ap.add_argument("--no-count", action="store_true", help="不挂指令计数 hook（对照用）")
    ns = ap.parse_args(argv)

    base = ns.base if ns.base is not None else CFG["base"]
    entry = ns.entry if ns.entry is not None else CFG["entry"]
    segs = CFG["segments"]
    if ns.bin:
        segs, elf_entry = _segments_from_file(ns.bin)
        if entry is None:
            entry = elf_entry
    if not segs or entry is None:
        print("[用法] 这个脚本没有绑定样本（生成时未给 --bin）。三种用法：", file=sys.stderr)
        print("  1) python %s --bin ./fw.elf                # 直接仿真 ELF" % os.path.basename(__file__),
              file=sys.stderr)
        print("  2) python %s --bin ./blob.bin --base 0x400000 --entry 0x400000"
              % os.path.basename(__file__), file=sys.stderr)
        print("  3) python scripts/helper.py gen-emu --arch %s --bin ./fw.elf --out emu.py"
              % CFG["arch"], file=sys.stderr)
        print("instructions=0", flush=True)
        return 0

    U, C = _load()
    uc = U.Uc(getattr(U, CFG["uc_arch"]), _mode(U, CFG["uc_mode"]))
    R = lambda n: getattr(C, "UC_%s_REG_%s" % (CFG["const_mod"].upper(), n))

    # ---- 段映射（页对齐，按 segment 的 memsz 补齐）
    seen = set()
    for s in segs:
        if s.get("data") is None:
            print("[错误] 段 0x%x 没有内嵌数据（生成时样本 >64KB）；"
                  "用 --bin ./fw.bin 在运行时读文件" % s["addr"], file=sys.stderr)
            return 2
        start = s["addr"] & ~0xFFF
        end = (s["addr"] + max(s["size"], 0x1000) + 0xFFF) & ~0xFFF
        if (start, end) in seen:
            continue
        seen.add((start, end))
        uc.mem_map(start, end - start, U.UC_PROT_ALL)
        uc.mem_write(s["addr"], bytes.fromhex(s["data"]))
        print("[mem] 0x%x..0x%x (%dB) %s" % (s["addr"], s["addr"] + len(s["data"]) // 2,
                                             len(s["data"]) // 2, s.get("perm", "")))

    # ---- 栈
    stack_top = CFG["stack_top"]
    stack_base = stack_top - CFG["stack_size"]
    try:
        uc.mem_map(stack_base, CFG["stack_size"], U.UC_PROT_ALL)
    except U.UcError:
        pass
    # ---- 输入缓冲（syscall read / 校验函数的参数）
    in_addr = CFG["input_addr"]
    try:
        uc.mem_map(in_addr & ~0xFFF, 0x4000, U.UC_PROT_ALL)
    except U.UcError:
        pass
    data = ns.input if ns.input else CFG["input"]
    if data:
        raw = bytes.fromhex(data)
        uc.mem_write(in_addr, raw)
        print("[in] 0x%x <- %r" % (in_addr, raw))
    if CFG["len_reg"]:
        uc.reg_write(R(CFG["len_reg"]), len(bytes.fromhex(data)) if data else 0)
    if CFG["input_reg"]:
        uc.reg_write(R(CFG["input_reg"]), in_addr)

    uc.reg_write(R(CFG["pc"]), entry)
    uc.reg_write(R(CFG["sp"]), stack_top)
    if CFG.get("lr"):
        try:
            uc.reg_write(R(CFG["lr"]), 0)
        except Exception:
            pass

    # ---- 指令计数：UC_HOOK_CODE 每条指令过境一次
    state = {"count": 0, "traced": 0, "exit": None, "unknown": [], "mmio": 0}

    # x86 系在 Unicorn 里 int 0x80 / syscall / sysenter 都不触发 UC_HOOK_INTR，
    # 只能按字节特征在 UC_HOOK_CODE 里截停并手动跳过；arm/arm64/mips 走真正的 INTR。
    SIGS = [bytes.fromhex(s) for s in CFG["syscall_sigs"]]

    def do_syscall(uc):
        """处理一次系统调用，返回 True 表示已停机（exit）。"""
        pc = uc.reg_read(R(CFG["pc"]))
        nr = uc.reg_read(R(CFG["nr_reg"])) & 0xFFFFFFFF
        args = [uc.reg_read(R(a)) for a in CFG["arg_regs"][:3]]
        nrmap = CFG["nr"]
        if nr in (nrmap.get("exit"), nrmap.get("exit_group")):
            state["exit"] = args[0] & 0xFF
            uc.emu_stop()
            return True
        ret = 0
        if nr == nrmap.get("write") and len(args) >= 3:
            try:
                buf = bytes(uc.mem_read(args[1], args[2]))
                sys.stdout.write("[syscall] #%d write(fd=%d, 0x%x, %d) = %r\n"
                                 % (nr, args[0], args[1], args[2], buf))
                sys.stdout.flush()
                ret = len(buf)
            except U.UcError:
                ret = -14
        elif nr == nrmap.get("read") and len(args) >= 3:
            fill = bytes.fromhex(ns.stdin) if ns.stdin else b"\x00" * args[2]
            fill = (fill + b"\x00" * args[2])[:args[2]]
            uc.mem_write(args[1], fill)
            print("[syscall] #%d read(fd=%d, 0x%x, %d) = %d"
                  % (nr, args[0], args[1], args[2], len(fill)))
            ret = len(fill)
        else:
            state["unknown"].append(nr)
            print("[syscall] #%d 未打桩 → 返回 0（pc=0x%x）" % (nr, pc))
        uc.reg_write(R(CFG["ret"]), ret & ((1 << CFG["bits"]) - 1))
        return False

    def on_code(uc, address, size, _ud):
        if not ns.no_count:
            state["count"] += 1
            if ns.trace and state["traced"] < ns.trace:
                state["traced"] += 1
                print("[trace] #%-5d 0x%x" % (state["count"], address))
        if SIGS:
            try:
                head = bytes(uc.mem_read(address, max(len(s) for s in SIGS)))
            except U.UcError:
                return
            for sig in SIGS:
                if head[:len(sig)] == sig:
                    if do_syscall(uc):
                        return
                    uc.reg_write(R(CFG["pc"]), address + len(sig))
                    return

    # ---- MMIO 兜底：裸片固件对外设的读写落在未映射区
    def on_unmapped(uc, access, address, size, value, _ud):
        page = address & ~0xFFF
        if state["mmio"] < 64:
            state["mmio"] += 1
            print("[mmio] %s 0x%x size=%d val=0x%x pc=0x%x → 映射零页"
                  % ("r" if access in (U.UC_MEM_READ_UNMAPPED, U.UC_MEM_FETCH_UNMAPPED) else "w",
                     address, size, value or 0, uc.reg_read(R(CFG["pc"]))))
            try:
                uc.mem_map(page, 0x1000, U.UC_PROT_ALL)
            except U.UcError:
                return False
        return True

    # ---- syscall 桩：svc/syscall 由 INTR 或字节特征截停，共用 do_syscall
    def on_intr(uc, intno, _ud):
        if do_syscall(uc):
            return
        uc.reg_write(R(CFG["pc"]), uc.reg_read(R(CFG["pc"])) + CFG["int_len"])

    uc.hook_add(U.UC_HOOK_CODE, on_code)
    uc.hook_add(U.UC_HOOK_MEM_UNMAPPED, on_unmapped)
    uc.hook_add(U.UC_HOOK_INTR, on_intr)

    print("[emu] arch=%s base=%s entry=0x%x stack=0x%x..0x%x limit=%d"
          % (CFG["arch"], ("0x%x" % base) if base is not None else "seg",
             entry, stack_base, stack_top, ns.limit))
    err = None
    try:
        uc.emu_start(entry, 0, count=ns.limit)
    except U.UcError as exc:
        err = str(exc)
    pc = uc.reg_read(R(CFG["pc"]))
    print("[stop] pc=0x%x exit=%s err=%s mmio=%d%s"
          % (pc, state["exit"], err, state["mmio"],
             (" unknown_syscalls=%s" % state["unknown"][:6]) if state["unknown"] else ""))
    print("instructions=%d" % state["count"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def gen_emu(ns):
    spec = ARCH[ns.arch]
    blob, err = (b"", None)
    segs, entry, base, embedded = [], None, ns.base, False
    if ns.bin:
        blob, err = read_file(ns.bin)
        if err:
            return 2
        info = collect_segments(blob, ns.base, ns.entry)
        segs, entry, base, embedded = info["segments"], info["entry"], info["base"], info["embedded"]
        if not embedded:
            warn("样本 %d 字节 > 64KB，生成脚本运行时读文件 %s（不内嵌），换机器要带上样本"
                 % (len(blob), ns.bin))
    else:
        warn("未给 --bin：生成骨架但无段数据，脚本跑起来会打印用法并退出 0")

    if ns.entry is not None:
        entry = ns.entry
    if entry is None and base is not None:
        entry = base

    cfg = {
        "arch": ns.arch, "const_mod": spec["const_mod"],
        "bits": spec["bits"],
        "uc_arch": spec["uc_arch"], "uc_mode": spec["uc_mode"],
        "pc": spec["pc"], "sp": spec["sp"], "lr": None,
        "nr_reg": spec["nr_reg"], "ret": spec["ret"],
        "arg_regs": spec["arg_regs"], "int_len": spec["int_len"],
        "syscall_sigs": spec["syscall_sigs"],
        "nr": spec["nr"],
        "base": base, "entry": entry, "segments": segs,
        "stack_top": ns.stack_top, "stack_size": ns.stack_size,
        "input_addr": ns.input_addr, "input_reg": ns.input_reg,
        "len_reg": ns.len_reg, "input": ns.input,
        "step_limit": ns.limit, "trace_first": ns.trace,
    }
    header = ("Unicorn 仿真骨架（helper.py gen-emu 生成）。arch=%s base=%s entry=%s。\n"
              "用法：python this.py --bin ./fw.elf [--base 0x..] [--entry 0x..] [--trace 16]\n"
              "结束打印 instructions=N。改 syscall 桩看 on_intr()。"
              % (ns.arch, ("0x%x" % base) if base is not None else "seg",
                 ("0x%x" % entry) if entry is not None else "?"))
    body = EMU_TMPL.replace("<<<HEADER>>>", header).replace("<<<CFG>>>", _pp(cfg))

    out = ns.out or default_out(ns.arch, "emu", base)
    printed = False
    if ns.out:
        try:
            with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(body)
        except OSError as exc:
            print("[错误] 写文件失败: %s (%s)" % (ns.out, exc), file=sys.stderr)
            return 2
        where = ns.out
    elif ns.json:
        # --json 时 stdout 必须保持纯 JSON：脚本正文塞进 "script" 字段
        where = None
    else:
        sys.stdout.write(body)
        sys.stdout.flush()
        printed = True
        where = None
        print("[提示] 脚本已输出到 stdout；默认文件名 %s（用 --out 落盘）" % out, file=sys.stderr)

    meta = {
        "cmd": "gen-emu", "arch": ns.arch, "kind": "elf" if segs and len(segs) > 1 else "raw",
        "out": where, "default_name": out, "emitted": bool(where), "printed_to_stdout": printed,
        "base": ("0x%x" % base) if base is not None else None,
        "entry": ("0x%x" % entry) if entry is not None else None,
        "segments": [{"addr": "0x%x" % s["addr"], "size": s["size"], "perm": s.get("perm"),
                      "embedded": s["data"] is not None} for s in segs],
        "embedded": embedded, "step_limit": ns.limit,
        "input_addr": "0x%x" % ns.input_addr, "input_reg": ns.input_reg,
        "lines": body.count("\n"),
        "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    if not where and not printed:
        meta["script"] = body
        meta["note"] = "未给 --out，脚本正文在 script 字段；落盘：--out %s" % out
    if ns.json:
        print(json.dumps(meta, ensure_ascii=False, indent=2))
    else:
        print("[gen-emu] arch=%s base=%s entry=%s segs=%d embedded=%s limit=%d"
              % (ns.arch, meta["base"], meta["entry"], len(segs), embedded, ns.limit),
              file=sys.stderr)
        print("[gen-emu] 落到: %s   行数=%d" % (where or "(stdout)", meta["lines"]), file=sys.stderr)
    return 0


def _pp(obj, indent=0):
    """把 dict 打成可读的 Python 字面量（hex 保持 hex），imitation of pprint 但可控。"""
    pad = "    " * (indent + 1)
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        items = []
        for k, v in obj.items():
            items.append("%s%r: %s" % (pad, k, _pp(v, indent + 1)))
        return "{\n" + ",\n".join(items) + ",\n" + "    " * indent + "}"
    if isinstance(obj, (list, tuple)):
        if not obj:
            return "[]"
        flat = all(not isinstance(x, (dict, list, tuple)) for x in obj)
        if flat:
            return "[" + ", ".join(_pp(x, indent + 1) for x in obj) + "]"
        return "[\n" + ",\n".join(pad + _pp(x, indent + 1) for x in obj) + ",\n" + "    " * indent + "]"
    if isinstance(obj, str):
        return repr(obj)
    if isinstance(obj, bool) or obj is None:
        return repr(obj)
    if isinstance(obj, int):
        return hex(obj) if obj > 9 or obj < 0 else str(obj)
    return repr(obj)


# ------------------------------------------------------------------ gen-qemu-gdb

def gen_qemu_gdb(ns):
    arch = ns.arch
    if arch in ARCH:
        info = ARCH[arch]
        qemu, sysroot, gdb_arch = info["qemu"], info["sysroot"], info["gdb_arch"]
        endian = info["endian"]
    elif arch in QEMU_ALIAS:
        a = QEMU_ALIAS[arch]
        qemu, sysroot, gdb_arch, endian = a["qemu"], a["sysroot"], a["gdb_arch"], a["endian"]
    else:
        return die("未知 --arch=%s；可选 %s" % (arch, ", ".join(sorted(set(list(ARCH) + list(QEMU_ALIAS))))))

    binary = ns.bin or "SAMPLE"
    if not ns.bin:
        warn("未给 --bin，命令里用占位符 SAMPLE（把路径换掉即可）")
    elif re.match(r"^[A-Za-z]:[\\/]", ns.bin):
        warn("--bin 是 Windows 盘符路径，qemu/gdb 要在 WSL/Linux 里跑 → 换成 "
             "/mnt/%s/... 形式" % ns.bin[0].lower())
    sbinary = binary.replace("\\", "/")
    qemu_cmd = "%s -g %d -L %s %s" % (qemu, ns.port, ns.sysroot or sysroot, sbinary)
    if ns.strace:
        qemu_cmd += " -strace"

    gdb_lines = [
        "# 由 helper.py gen-qemu-gdb 生成：gdb-multiarch -q -nx -x %s" % (ns.out or "attach.gdb"),
        "set pagination off",
        "set confirm off",
        "set architecture %s" % gdb_arch,
    ]
    if endian == "be":
        gdb_lines.append("set endian big")
    elif endian == "le":
        gdb_lines.append("set endian little")
    gdb_lines += [
        "file %s" % sbinary,
        "target remote :%d" % ns.port,
        "# 1) 连接即停：qemu -g 在入口等 gdb，这里就能看现场（先快照，别急着 c）",
        "info registers pc sp x0 x1 x8",
        "x/8i $pc",
        "x/4gx $sp",
        "# 2) 断到具体函数再取消注释（--entry 只给个起点）：0x%x" % ns.entry,
        "# b *0x%x" % ns.entry,
        "# c",
        "# 3) 手步 / 跑完（程序退出后再 info registers 会报 no registers，正常）",
        "# stepi 8",
        "# c",
        "",
    ]
    gdb_script = "\n".join(gdb_lines)
    out_gdb = ns.out or ("attach_%s_%d.gdb" % (arch, ns.port))
    if ns.out:
        try:
            with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(gdb_script)
        except OSError as exc:
            print("[错误] 写 .gdb 失败: %s (%s)" % (ns.out, exc), file=sys.stderr)
            return 2
    gdb_cmd = "gdb-multiarch -q -nx -x %s" % out_gdb
    commands = [qemu_cmd, gdb_cmd]
    meta = {
        "cmd": "gen-qemu-gdb", "arch": arch, "port": ns.port,
        "bin": binary if ns.bin else None, "placeholder": None if ns.bin else "SAMPLE",
        "sysroot": ns.sysroot or sysroot, "gdb_arch": gdb_arch, "endian": endian,
        "qemu": qemu, "commands": commands,
        "gdb_script": ns.out or out_gdb, "gdb_script_written": bool(ns.out),
        "gdb_script_lines": len(gdb_lines),
        "notes": [
            "先起 qemu（它监听 gdbstub 并停在入口），再起 gdb-multiarch 连 :%d" % ns.port,
            "交叉库缺失时用 -L %s，或 export QEMU_LD_PREFIX=%s" % (ns.sysroot or sysroot,
                                                                  ns.sysroot or sysroot),
            "符号：在 gdb 里 file %s 载入 ELF；stripped 样本靠 -strace 找 syscall 边界" % sbinary,
        ],
    }
    if ns.json:
        print(json.dumps(meta, ensure_ascii=False, indent=2))
    else:
        print("# 终端 A（先起）")
        print(commands[0])
        print("# 终端 B（后起）")
        print(commands[1])
        print("# 或手动: gdb-multiarch -q -ex 'set architecture %s' -ex 'file %s' -ex 'target remote :%d'"
              % (gdb_arch, sbinary, ns.port))
        if ns.out:
            print("# .gdb 已写到 %s（%d 行）" % (ns.out, len(gdb_lines)))
        else:
            print("# .gdb 未落盘，默认文件名 %s（用 --out 落盘）" % out_gdb)
    return 0


# ------------------------------------------------------------------ 内置演示片段（ARM64 逐字节比较）

def _arm64_words(words):
    return struct.pack("<%dI" % len(words), *words)


def build_arm64_bytecmp(expected: bytes, sentinel: bool = True):
    """生成「逐字节比较、命中即继续」的最小 ARM64 片段（手工编码，capstone 可对拍）。

    约定：x0 = 输入指针。每条比较块 4 条指令 16 字节：
        ldrb w2,[x0,#i] / movz w3,#expect[i] / cmp w2,w3 / b.ne FAIL
    sentinel=True 时末尾再补一块「第 N 字节 == 0」的比较：模板最后一位因此也有后继
    比较块，命中增益恒为 +4 条指令（否则末位命中的增益可能只有 +1，甚至反向）。
    布局：块 0..N 各 16B → SUCCESS(movz w0,#1) → EXIT(movz x8,#93; svc #0) → FAIL(movz w0,#0; b EXIT)。
    """
    n = len(expected)
    blocks = [(i, expected[i]) for i in range(n)]
    if sentinel:
        blocks.append((n, 0))                                # 第 N 字节（NUL 结尾）哨兵块
    total = len(blocks)
    words = []
    for idx, (_off, val) in enumerate(blocks):
        words.append(0x39400002 | (_off << 10))              # ldrb w2, [x0, #off]
        words.append(0x52800000 | (val << 5) | 3)            # movz w3, #val
        words.append(0x6B03005F)                             # cmp w2, w3
        imm19 = 4 * (total - idx)                            # b.ne FAIL（FAIL = 16*total+12）
        words.append(0x54000000 | (imm19 << 5) | 1)
    words.append(0x52800020)                                 # movz w0, #1   (SUCCESS)
    words.append(0xD2800BA8)                                 # movz x8, #93  (EXIT)
    words.append(0xD4000001)                                 # svc #0
    words.append(0x52800000)                                 # movz w0, #0   (FAIL)
    words.append(0x17FFFFFD)                                 # b EXIT  (16N+32 → 16N+20)
    return _arm64_words(words)


def capstone_check(blob: bytes, base: int):
    """用 capstone 反汇编对拍（可选能力，缺库返回 None）。"""
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore")
            import capstone
    except ImportError:
        print("[降级] 未安装 capstone，跳过反汇编对拍（pip install capstone）", file=sys.stderr)
        return None
    arch = getattr(capstone, "CS_ARCH_AARCH64", None) or getattr(capstone, "CS_ARCH_ARM64", None)
    md = capstone.Cs(arch, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    return ["0x%x  %-8s %s" % (i.address, i.mnemonic, i.op_str) for i in md.disasm(blob, base)]


# ------------------------------------------------------------------ 单次仿真（侧信道内核）

def sc_run_once(arch: str, base: int, entry: int, blob: bytes, data: bytes,
                input_addr: int, input_reg, len_reg, limit: int,
                stack_top: int = DEFAULT_STACK_TOP, stack_size: int = DEFAULT_STACK_SIZE):
    """跑一次，返回 (count, ret, why)。count = 执行的指令条数（UC_HOOK_CODE 计数）。"""
    U, C, uc = uc_new(arch)
    if uc is None:
        return None, None, "no-unicorn"
    spec = ARCH[arch]
    R = lambda n: reg_id(C, spec["const_mod"], n)

    # 代码区与输入缓冲分开 map：合成一大段会在 1584 次爆破里白 map 上 GB
    uc.mem_map(align_down(base), align_up(len(blob), 0x1000) + 0x1000, U.UC_PROT_ALL)
    uc.mem_write(base, blob)
    uc.mem_map(align_down(input_addr), 0x4000, U.UC_PROT_ALL)
    uc.mem_write(input_addr, data)
    try:
        uc.mem_map(stack_top - stack_size, stack_size, U.UC_PROT_ALL)
    except U.UcError:
        pass

    st = {"n": 0, "why": "limit", "ret": None}

    def on_code(_uc, _address, _size, _ud):
        st["n"] += 1

    def on_intr(_uc, _intno, _ud):
        nr = uc.reg_read(R(spec["nr_reg"])) & 0xFFFFFFFF
        if nr in (spec["nr"].get("exit"), spec["nr"].get("exit_group")):
            st["why"] = "exit"
            st["ret"] = uc.reg_read(R(spec["ret"])) & 0xFF
            uc.emu_stop()
            return
        uc.reg_write(R(spec["pc"]), uc.reg_read(R(spec["pc"])) + spec["int_len"])

    uc.hook_add(U.UC_HOOK_CODE, on_code)
    uc.hook_add(U.UC_HOOK_INTR, on_intr)
    uc.reg_write(R(spec["pc"]), entry)
    uc.reg_write(R(spec["sp"]), stack_top)
    if input_reg:
        uc.reg_write(R(input_reg), input_addr)
    if len_reg:
        uc.reg_write(R(len_reg), len(data))
    try:
        uc.emu_start(entry, 0, count=limit)
    except U.UcError as exc:
        # ret 到未映射地址 = 函数返回，正常收尾；记录原因便于判读
        st["why"] = "fault:%s" % str(exc).split(":")[-1].strip()
    return st["n"], st["ret"], st["why"]


def _median(values):
    vs = sorted(values)
    n = len(vs)
    return vs[n // 2] if n % 2 else (vs[n // 2 - 1] + vs[n // 2]) // 2


def _measure(ctx, data: bytes, reps: int):
    counts, whys, ret = [], [], None
    for _ in range(max(1, reps)):
        n, r, why = sc_run_once(ctx["arch"], ctx["base"], ctx["entry"], ctx["blob"], data,
                                ctx["input_addr"], ctx["input_reg"], ctx["len_reg"],
                                ctx["limit"])
        if n is None:
            return None
        counts.append(n)
        whys.append(why)
        ret = r if r is not None else ret
    return {"counts": counts, "median": _median(counts), "stable": len(set(counts)) == 1,
            "why": sorted(set(whys)), "ret": ret}


def sidechannel(ns):
    template = ns.template
    positions = [i for i, ch in enumerate(template) if ch in "X?"]
    if not positions and not ns.demo:
        return die("--template 里没有未知位（用 X 或 ? 占位），例如 \"flag{XXXXXXXX}\"")

    if ns.demo:
        # 14 字节明文 ↔ 模板 "flag{XXXXXXXX}"（5 固定 + 8 未知 + 1 固定），一位不差
        expected = b"flag{demo_ok!}"
        blob = build_arm64_bytecmp(expected, sentinel=True)
        base = ns.base if ns.base is not None else 0x400000
        entry = base
        template = "flag{XXXXXXXX}"
        positions = [i for i, ch in enumerate(template) if ch in "X?"]
        warn("--demo：内置 ARM64 逐字节比较片段 %d 字节，期望明文 %r，入口 0x%x"
             % (len(blob), expected, entry))
    else:
        if not ns.bin:
            return die("缺 --bin（或用 --demo 跑内置片段）")
        blob, err = read_file(ns.bin)
        if err:
            return 2
        info = collect_segments(blob, ns.base, ns.entry)
        segs = info["segments"]
        if len(segs) > 1:
            warn("--bin 是 ELF（%d 段）；sidechannel 只 map 第一段 0x%x，"
                 "真样本请先用 gen-emu 的段表改动 sc_run_once 的映射" % (len(segs), segs[0]["addr"]))
        blob = bytes.fromhex(segs[0]["data"]) if segs[0]["data"] else blob
        base = segs[0]["addr"] if ns.base is None else ns.base
        entry = info["entry"] if ns.entry is None else ns.entry

    if len(template) > 64:
        warn("模板 %d 字节，逐字节爆破会跑很久（候选数 × 位置 × reps）" % len(template))
    buf = bytearray(template.replace("?", "X").encode("latin-1").replace(b"X", b"\x00"))
    charset = ns.charset.encode("latin-1") if isinstance(ns.charset, str) else ns.charset
    charset = bytes(sorted(set(charset)))
    if 0x00 in charset:
        charset = charset.replace(b"\x00", b"")
        warn("charset 里的 0x00 已剔除（0x00 用作基线哨兵）")

    ctx = {"arch": ns.arch, "base": base, "entry": entry, "blob": blob,
           "input_addr": ns.input_addr, "input_reg": ns.input_reg, "len_reg": ns.len_reg,
           "limit": ns.limit}

    if ns.arch not in ARCH:
        return die("未知 --arch=%s；可选 %s" % (ns.arch, ", ".join(sorted(ARCH))))

    if not ns.json:
        print("# 侧信道：arch=%s base=0x%x entry=0x%x 模板=%r 位置=%s reps=%d limit=%d"
              % (ns.arch, base, entry, template, positions, ns.reps, ns.limit))
        if ns.demo:
            for line in (capstone_check(blob, base) or [])[:6]:
                print("#   %s" % line)

    curve_log, recovered = [], bytearray(buf)
    for pos in positions:
        # 基线：已确认前缀 + 该位放一个必定错的字节（0x00，已从 charset 剔除）
        baseline_data = bytearray(recovered)
        baseline_data[pos] = 0x00
        base_run = _measure(ctx, bytes(baseline_data), ns.reps)
        if base_run is None:
            return die("unicorn 不可用，侧信道需要 unicorn（pip install unicorn）")
        if not base_run["stable"]:
            warn("位置 %d 基线 %d 次计数不一致（%s）→ 说明样本带随机/时间因素，"
                 "侧信道不适用或需关 ASLR/固定种子" % (pos, ns.reps, base_run["counts"]))

        if ns.mode == "bit":
            chosen, bits = 0, []
            for bit in range(7, -1, -1):
                pair = {}
                for val in (0, 1):
                    probe = bytearray(recovered)
                    probe[pos] = chosen | (val << bit)
                    r = _measure(ctx, bytes(probe), ns.reps)
                    if r is None:
                        return die("unicorn 不可用")
                    pair[val] = r
                pick = 1 if pair[1]["median"] > pair[0]["median"] else 0
                chosen |= pick << bit
                bits.append({"bit": bit, "count0": pair[0]["median"], "count1": pair[1]["median"],
                             "pick": pick, "stable": pair[0]["stable"] and pair[1]["stable"]})
            bit_signal = any(b["count0"] != b["count1"] for b in bits)
            if not bit_signal:
                warn("位置 %d：8 个位的 count0/count1 全相同 → 样本是整字节比较（cmp w2,w3 一次比 8 位），"
                     "没有逐位分支；bit 模式对它无效，回 --mode byte" % pos)
            byte = chosen
            # 位模式没有全字节候选表：best 取选中字节的计数，second 取最高位翻转后的计数
            r_best = _measure(ctx, bytes(recovered), ns.reps)
            alt = bytearray(recovered)
            alt[pos] = byte ^ 0x80
            r_alt = _measure(ctx, bytes(alt), ns.reps)
            cand_table = []
            best = r_best["median"] if r_best else 0
            second = r_alt["median"] if r_alt else 0
        else:
            cand_table, best, second, bestch = [], -1, -1, None
            for ch in charset:
                probe = bytearray(recovered)
                probe[pos] = ch
                r = _measure(ctx, bytes(probe), ns.reps)
                if r is None:
                    return die("unicorn 不可用")
                rec = {"ch": chr(ch), "byte": "0x%02x" % ch, "counts": r["counts"],
                       "median": r["median"], "stable": r["stable"],
                       "marginal": r["median"] - base_run["median"]}
                cand_table.append(rec)
                if r["median"] > best:
                    best, second, bestch = r["median"], best, ch
                elif r["median"] > second:
                    second = r["median"]
            if bestch is None:
                return die("位置 %d 没有可用候选" % pos)
            byte = bestch
        byte = byte & 0xFF
        recovered[pos] = byte

        gap = (best - second) / abs(second) if second > 0 else float("inf")
        separation = (best - second) > 0 and gap >= ns.min_gap
        entry_rec = {"index": pos, "byte": "0x%02x" % byte, "ch": chr(byte) if 32 <= byte < 127 else ".",
                     "baseline": base_run["median"], "baseline_stable": base_run["stable"],
                     "best": best, "second": second,
                     "gap_ratio": round(gap, 4), "separated": bool(separation),
                     "candidates": sorted(cand_table, key=lambda c: -c["median"])[:ns.top]}
        if ns.mode == "bit":
            entry_rec["bits"] = bits
            entry_rec["bit_signal"] = bit_signal
        curve_log.append(entry_rec)

        if not ns.json:
            print("[i=%d] 基线=%d（已确认前缀的指令数；该位一律错）" % (pos, base_run["median"]))
            for c in entry_rec["candidates"][:ns.top]:
                mark = " <<< 命中" if c["byte"] == entry_rec["byte"] else ""
                print("   %-6r median=%-5d marginal=%+d%s"
                      % (c["ch"], c["median"], c["marginal"], mark))
            print("   → 选 0x%02x %r  best=%d second=%d gap=%.1f%% 分离=%s"
                  % (byte, entry_rec["ch"], best, second, gap * 100, separation))
            if not separation:
                warn("位置 %d 分离度不足（gap=%.2f%% < %.2f%%）：多取几组 reps、"
                     "确认没有随机化、或改用 --mode bit" % (pos, gap * 100, ns.min_gap * 100))

    # 收敛验证：最终候选跑一次，与逐位累加应一致
    final_run = _measure(ctx, bytes(recovered), ns.reps)
    mono = [c["best"] for c in curve_log]
    monotonic = all(mono[i] < mono[i + 1] for i in range(len(mono) - 1)) if len(mono) > 1 else None
    out = {
        "cmd": "sidechannel", "arch": ns.arch, "bin": ns.bin, "demo": bool(ns.demo),
        "base": "0x%x" % base if base is not None else None,
        "entry": "0x%x" % entry if entry is not None else None,
        "template": template, "mode": ns.mode, "reps": ns.reps, "limit": ns.limit,
        "input_addr": "0x%x" % ns.input_addr, "input_reg": ns.input_reg, "len_reg": ns.len_reg,
        "charset": charset.decode("latin-1"), "positions": positions,
        "recovered": bytes(recovered).decode("latin-1"),
        "positions_curve": curve_log,
        "monotonic": monotonic,
        "final": {"counts": final_run["counts"] if final_run else None,
                  "median": final_run["median"] if final_run else None,
                  "stable": final_run["stable"] if final_run else None,
                  "ret": final_run["ret"] if final_run else None},
        "ok": bool(all(c["separated"] for c in curve_log)),
        "hard_metrics": {
            "noise_free": bool(final_run and final_run["stable"]),
            "all_positions_separated": bool(all(c["separated"] for c in curve_log)),
            "min_gap_ratio": ns.min_gap,
            "count_monotonic": monotonic,
        },
    }
    if ns.demo:
        out["demo_expected"] = expected.decode("latin-1")
        out["demo_pass"] = out["recovered"] == out["demo_expected"]
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print("recovered = %r" % out["recovered"])
        print("final     = counts=%s median=%s stable=%s ret=%s"
              % (out["final"]["counts"], out["final"]["median"],
                 out["final"]["stable"], out["final"]["ret"]))
        print("counts    = %s  monotonic=%s" % (mono, monotonic))
        print("[结论] ok=%s noise_free=%s separated=%s"
              % (out["ok"], out["hard_metrics"]["noise_free"],
                 out["hard_metrics"]["all_positions_separated"]))
        if ns.demo:
            print("[demo] 期望 %r 得到 %r → %s"
                  % (out["demo_expected"], out["recovered"],
                     "PASS" if out["demo_pass"] else "FAIL"))
    return 0


# ------------------------------------------------------------------ CLI

def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-emulation-sidechannel：异架构仿真骨架 + qemu/gdb 起手命令 + 指令计数侧信道",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py gen-emu --arch arm64 --bin ./fw.elf --json\n"
               "  helper.py gen-qemu-gdb --arch arm64 --bin ./fw.elf --port 1234 --json\n"
               "  helper.py sidechannel --demo --json\n"
               "  helper.py sidechannel --arch arm64 --bin ./chk.bin --base 0x400000 "
               "--entry 0x400000 --template 'flag{XXXXXXXX}'")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("gen-emu", help="生成可直接跑的 Unicorn 仿真脚本")
    p.add_argument("--arch", required=True, choices=sorted(ARCH))
    p.add_argument("--bin", default=None, help="ELF 或裸片")
    p.add_argument("--base", type=lambda s: int(s, 0), default=None)
    p.add_argument("--entry", type=lambda s: int(s, 0), default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--input", default=None, help="预置输入（hex，如 666c61677b）")
    p.add_argument("--input-addr", type=lambda s: int(s, 0), default=DEFAULT_INPUT_ADDR)
    p.add_argument("--input-reg", default=None, help="输入指针寄存器（默认 arch arg0）")
    p.add_argument("--len-reg", default=None, help="长度寄存器（可选）")
    p.add_argument("--stack-top", type=lambda s: int(s, 0), default=DEFAULT_STACK_TOP)
    p.add_argument("--stack-size", type=lambda s: int(s, 0), default=DEFAULT_STACK_SIZE)
    p.add_argument("--limit", type=lambda s: int(s, 0), default=DEFAULT_STEP_LIMIT)
    p.add_argument("--trace", type=int, default=8)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=gen_emu)

    p = sub.add_parser("gen-qemu-gdb", help="生成 qemu-user 启动命令 + gdb-multiarch .gdb")
    p.add_argument("--arch", required=True, choices=sorted(set(list(ARCH) + list(QEMU_ALIAS))))
    p.add_argument("--bin", default=None)
    p.add_argument("--port", type=int, default=1234)
    p.add_argument("--entry", type=lambda s: int(s, 0), default=0x400000)
    p.add_argument("--sysroot", default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--strace", action="store_true", help="-strace 一起给进 qemu 命令")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=gen_qemu_gdb)

    p = sub.add_parser("sidechannel", help="指令计数侧信道：逐字节/逐位爆破")
    p.add_argument("--arch", default="arm64", choices=sorted(ARCH))
    p.add_argument("--bin", default=None)
    p.add_argument("--base", type=lambda s: int(s, 0), default=None)
    p.add_argument("--entry", type=lambda s: int(s, 0), default=None)
    p.add_argument("--template", default="flag{XXXXXXXX}", help="用 X/? 标未知位")
    p.add_argument("--mode", choices=("byte", "bit"), default="byte")
    p.add_argument("--charset", default=DEFAULT_CHARSET)
    p.add_argument("--input-addr", type=lambda s: int(s, 0), default=DEFAULT_INPUT_ADDR)
    p.add_argument("--input-reg", default=None, help="输入指针寄存器（默认 arch arg0）")
    p.add_argument("--len-reg", default=None)
    p.add_argument("--reps", type=int, default=3, help="重复次数，取中位数（默认 3）")
    p.add_argument("--min-gap", type=float, default=0.05, help="命中与次优的最小相对间隔")
    p.add_argument("--limit", type=lambda s: int(s, 0), default=20000)
    p.add_argument("--top", type=int, default=6, help="打印前 N 个候选")
    p.add_argument("--demo", action="store_true", help="用内置 ARM64 逐字节比较片段自证")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=sidechannel)

    ns = ap.parse_args(argv)
    if getattr(ns, "input_reg", None) is None:
        ns.input_reg = ARCH[ns.arch]["arg_regs"][0]
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
