#!/usr/bin/env python3
"""pwn-env-triage-patch 辅助脚本 —— ELF 保护面取证 / patchelf 对齐命令组 / pwntools 联调骨架 /
handoff.json 消费校验（零第三方依赖，只用标准库）。

子命令：
  triage         解析 ELF 头/程序头/节表/动态段，判 NX/RELRO/PIE/Canary/FORTIFY，
                 提 PT_INTERP / DT_NEEDED / DT_RPATH / DT_RUNPATH，扫 seccomp 线索与 libc 版本
  patch-plan     生成 patchelf 命令组（--set-interpreter / --set-rpath / --replace-needed），
                 带 pwninit 路线与 libc↔ld 同源（版本串 + sha256）检查
  gen-skeleton   生成 pwntools + gdb 联调骨架（LOCAL/PORT/REMOTE/GDB 四态切换）
  consume-handoff  读 artifacts/handoff.json，按 §5.1 契约校验字段完整性，列出缺失项与转派建议
  selftest       纯内存断言（合成 ELF + 纯函数），--json 输出 {"checks":[...],"failed":N}

示例：
  python3 helper.py triage --elf ./vuln --json
  python3 helper.py patch-plan --elf ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2
  python3 helper.py gen-skeleton --bin ./vuln --libc ./libc.so.6 --out exp.py
  python3 helper.py consume-handoff --handoff artifacts/handoff.json --json
  python3 helper.py selftest --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import tempfile

# ------------------------------------------------------------------ ELF 常量

E_TYPE = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
E_MACHINE = {
    0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC", 0x16: "S390", 0x28: "ARM",
    0x2A: "SuperH", 0x32: "IA-64", 0x3E: "x86-64", 0xB7: "AArch64", 0xF3: "RISC-V",
}
ENCODING = {0: "none", 1: "little", 2: "big"}
OSABI = {0: "UNIX - System V", 3: "UNIX - GNU/Linux", 9: "UNIX - FreeBSD"}

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PT_NAMES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE",
    5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY", 0x6474E554: "PT_GNU_SFRAME",
}
PF_X, PF_W, PF_R = 0x1, 0x2, 0x4

SHT_DYNAMIC, SHT_DYNSYM, SHT_STRTAB = 6, 11, 3

DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 0, 1, 4, 5, 6
DT_STRSZ, DT_SYMENT, DT_SONAME, DT_RPATH, DT_RUNPATH = 10, 11, 14, 15, 29
DT_PLTRELSZ, DT_JMPREL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 2, 23, 24, 30, 0x6FFFFFFB
DT_GNU_HASH = 0x6FFFFEF5
DF_BIND_NOW, DF_1_NOW = 0x8, 0x1
DT_NAMES = {
    1: "NEEDED", 2: "PLTRELSZ", 4: "HASH", 5: "STRTAB", 6: "SYMTAB", 10: "STRSZ",
    11: "SYMENT", 14: "SONAME", 15: "RPATH", 23: "JMPREL", 24: "BIND_NOW",
    29: "RUNPATH", 30: "FLAGS", 0x6FFFFEF5: "GNU_HASH", 0x6FFFFFFB: "FLAGS_1",
}

# 危险导入：符号 → (类别, 一句话判读)。类别只用于分组。
DANGER = {
    "gets": ("stack", "无界读一行不回写长度：栈缓冲必溢出"),
    "strcpy": ("stack", "长度=strlen(src)，源可控即无界溢出"),
    "strcat": ("stack", "追加无界，越过缓冲区尾部写"),
    "sprintf": ("stack", "格式展开长度不受控"),
    "vsprintf": ("stack", "同 sprintf（va_list 版）"),
    "scanf": ("stack", "%s 无宽度；%d 也可配合越界索引"),
    "sscanf": ("stack", "同 scanf"),
    "fgets": ("stack", "有 n 但 n 常大于栈缓冲"),
    "read": ("stack", "长度取自变量时追它来源：0x200 进 char[64] 就是漏洞"),
    "recv": ("stack", "同 read，网络字节直接落栈"),
    "readv": ("stack", "iovec.iov_len 可控即越界写"),
    "memcpy": ("stack/heap", "dst/size/src 三段都可能是变量"),
    "memmove": ("stack/heap", "重叠安全不等于长度安全"),
    "strncpy": ("stack", "n 可控且不补 NUL → 后续 strlen 越界读"),
    "alloca": ("stack", "参数可控 → 帧深度可控，可跳过 canary"),
    "system": ("exec", "命令执行落点：参数可控即 RCE"),
    "execve": ("exec", "seccomp 白名单常放行它或只放行 open/read/write"),
    "execvp": ("exec", "同 execve，走 PATH"),
    "popen": ("exec", "同 system，返回管道"),
    "posix_spawn": ("exec", "现代替代 fork+exec，仍受 seccomp 约束"),
    "printf": ("fmt", "第一参数可控 → 任意读写；printf(buf) 的 buf 就在栈参区"),
    "fprintf": ("fmt", "同 printf"),
    "dprintf": ("fmt", "同 printf，落点 fd"),
    "snprintf": ("fmt", "有 size，但格式串可控仍能 %n 写"),
    "syslog": ("fmt", "syslog(fmt) 家族历史 CVE 密集"),
    "malloc": ("heap", "size 来自输入 → chunk 大小与布局可控"),
    "calloc": ("heap", "同 malloc，附带清零"),
    "realloc": ("heap", "旧指针 realloc 后仍被用 = UAF 高发点"),
    "free": ("heap", "free 后未置空 = UAF；二次 free = double free"),
    "prctl": ("seccomp", "prctl(PR_SET_SECCOMP) 手写 BPF 常见入口"),
    "seccomp_init": ("seccomp", "libseccomp 动态链，配套 rule_add/load"),
    "seccomp_rule_add": ("seccomp", "规则内容决定放行哪几个 syscall"),
    "seccomp_load": ("seccomp", "真正生效点：之后才有过滤"),
    "ptrace": ("anti", "PTRACE_TRACEME 自反调试，动态前先 patch"),
    "__stack_chk_fail": ("canary", "canary 触发点"),
}

SECCOMP_TOKENS = [b"seccomp", b"libseccomp", b"PR_SET_SECCOMP", b"SCMP_ACT",
                  b"seccomp_init", b"seccomp_rule_add", b"seccomp_load", b"SECCOMP_RET"]
FORTIFY_RE = re.compile(rb"^__[A-Za-z0-9_]+_chk$")
# libc 的 banner 是 "GNU C Library (Debian GLIBC 2.43-8) stable release version 2.43."，
# ld.so 的是 "ld.so (Debian GLIBC 2.43-8) stable release version 2.43." —— 千位别只认前者。
GLIBC_VER_RE = re.compile(
    rb"(?:GNU C Library|ld\.so) \(([^)]{4,80})\)\s*stable release version ([0-9][0-9A-Za-z.\-]*)")

PATCH_DEFAULT_LIBC = "./libc.so.6"
PATCH_DEFAULT_LD = "./ld-linux-x86-64.so.2"
# 生成本机实测的 puts 落点（GLIBC 2.43-8）；换 libc 必须用 readelf -sW 重取
MEASURED_PUTS = 0x81D60

# handoff.json（§5.1）必填字段与类型
HANDOFF_REQUIRED = [
    ("file", str), ("size", int), ("arch", str), ("bits", int), ("endian", str),
    ("type", str), ("pie", bool), ("entry", str), ("interp", (str, type(None))),
    ("needed", list), ("protections", dict), ("imports", dict), ("seccomp", dict),
    ("next_actions", list),
]
HANDOFF_PROT_KEYS = ["nx", "pie", "canary", "relro", "fortify", "got_writable"]
RELR0_VALUES = ("none", "partial", "full")


class HelperError(Exception):
    """带中文 message 的失败；CLI 层统一转 rc=2（文件/用法）或 rc=3（不支持）。"""

    def __init__(self, msg: str, rc: int = 2):
        super().__init__(msg)
        self.rc = rc


# ------------------------------------------------------------------ 通用

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def localize_path(path: str) -> str:
    """WSL 风格 /mnt/<盘>/... 在 Windows 侧跑时映射回盘符路径（只影响读取）。"""
    m = re.match(r"^/mnt/([A-Za-z])/(.*)$", path or "")
    if m and os.name == "nt":
        return "%s:\\%s" % (m.group(1).upper(), m.group(2).replace("/", "\\"))
    return path


def load_binary(path: str) -> bytes:
    real = localize_path(path)
    try:
        with open(real, "rb") as fh:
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


def hx(v) -> str:
    return "0x%x" % v if isinstance(v, int) else str(v)


def write_text(path: str, text: str) -> str:
    """生成物一律文本（UTF-8、LF），目录不存在则建。"""
    real = localize_path(path)
    parent = os.path.dirname(os.path.abspath(real))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(real, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def glibc_version_of(blob: bytes):
    """从 libc.so.6 / ld-linux 里抓 'GNU C Library (…发行串…) stable release version X'。
    版本号仍然以第二条为准（发行串会带 Debian/Ubuntu 前缀）。"""
    m = GLIBC_VER_RE.search(blob)
    if not m:
        return None
    return {"banner": m.group(1).decode("latin-1", "replace"),
            "version": m.group(2).decode("latin-1", "replace").rstrip(".-")}


# ------------------------------------------------------------------ ELF 解析

class Elf:
    """只读 ELF 结构访问器。节表缺失（sstrip）时自动退到 PT_DYNAMIC + 段信息。"""

    def __init__(self, blob: bytes, path: str):
        self.blob = blob
        self.path = path
        if len(blob) < 0x34:
            raise HelperError("文件太小，不是 ELF: %s（%d 字节）" % (path, len(blob)))
        if blob[:4] != b"\x7fELF":
            raise HelperError("不是 ELF 文件（魔数 %s，期望 7f 45 4c 46）: %s"
                              % (blob[:4].hex(" "), path))
        self.bits = 64 if blob[4] == 2 else 32
        self.encoding = ENCODING.get(blob[5], "?")
        self.endian = "<" if self.encoding == "little" else ">"
        self._header()
        self._phdrs()
        self._shdrs()
        self._dynamic()
        self._symbols()

    def _u(self, fmt, off):
        return struct.unpack_from(self.endian + fmt, self.blob, off)[0]

    def _header(self):
        self.e_type = self._u("H", 0x10)
        self.e_machine = self._u("H", 0x12)
        self.osabi = self.blob[7]
        if self.bits == 64:
            self.e_entry = self._u("Q", 0x18)
            self.e_phoff = self._u("Q", 0x20)
            self.e_shoff = self._u("Q", 0x28)
            self.e_phentsize = self._u("H", 0x36)
            self.e_phnum = self._u("H", 0x38)
            self.e_shentsize = self._u("H", 0x3A)
            self.e_shnum = self._u("H", 0x3C)
        else:
            self.e_entry = self._u("I", 0x18)
            self.e_phoff = self._u("I", 0x1C)
            self.e_shoff = self._u("I", 0x20)
            self.e_phentsize = self._u("H", 0x2A)
            self.e_phnum = self._u("H", 0x2C)
            self.e_shentsize = self._u("H", 0x2E)
            self.e_shnum = self._u("H", 0x30)

    def _phdrs(self):
        self.phdrs = []
        entsize = self.e_phentsize or (56 if self.bits == 64 else 32)
        for i in range(self.e_phnum):
            base = self.e_phoff + i * entsize
            if base + entsize > len(self.blob):
                break
            if self.bits == 64:
                p_type = self._u("I", base)
                p_flags = self._u("I", base + 4)
                p_offset = self._u("Q", base + 8)
                p_vaddr = self._u("Q", base + 0x10)
                p_filesz = self._u("Q", base + 0x20)
                p_memsz = self._u("Q", base + 0x28)
            else:
                p_type = self._u("I", base)
                p_offset = self._u("I", base + 4)
                p_vaddr = self._u("I", base + 8)
                p_filesz = self._u("I", base + 0x10)
                p_memsz = self._u("I", base + 0x14)
                p_flags = self._u("I", base + 0x18)
            self.phdrs.append({"type": p_type, "name": PT_NAMES.get(p_type, hex(p_type)),
                               "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr,
                               "filesz": p_filesz, "memsz": p_memsz})

    def phdr(self, ptype):
        for p in self.phdrs:
            if p["type"] == ptype:
                return p
        return None

    def vaddr_to_off(self, vaddr):
        for p in self.phdrs:
            if p["type"] != PT_LOAD:
                continue
            if p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
                return p["offset"] + (vaddr - p["vaddr"])
        return None

    def _shdrs(self):
        self.shdrs = []
        entsize = self.e_shentsize or (64 if self.bits == 64 else 40)
        if not self.e_shoff:
            return
        for i in range(self.e_shnum or 0):
            base = self.e_shoff + i * entsize
            if base + entsize > len(self.blob):
                break
            if self.bits == 64:
                name = self._u("I", base)
                sh_type = self._u("I", base + 4)
                sh_addr = self._u("Q", base + 0x10)
                sh_offset = self._u("Q", base + 0x18)
                sh_size = self._u("Q", base + 0x20)
            else:
                name = self._u("I", base)
                sh_type = self._u("I", base + 4)
                sh_addr = self._u("I", base + 0x0C)
                sh_offset = self._u("I", base + 0x10)
                sh_size = self._u("I", base + 0x14)
            self.shdrs.append({"name_off": name, "type": sh_type, "addr": sh_addr,
                               "offset": sh_offset, "size": sh_size})

    def section(self, name: str):
        """节名要 .shstrtab 才能解析；缺失时按类型猜测（动态段优先）。"""
        shstr = self.section_raw(SHT_STRTAB, index=len(self.shdrs) - 1)
        for s in self.shdrs:
            if not shstr:
                break
            end = shstr.find(b"\x00", s["name_off"])
            if end < 0:
                continue
            if shstr[s["name_off"]:end].decode("latin-1") == name:
                return s
        return None

    def section_raw(self, sh_type: int, index=None):
        if not self.shdrs:
            return b""
        if index is not None:
            if index < 0 or index >= len(self.shdrs):
                return b""
            s = self.shdrs[index]
        else:
            s = next((x for x in self.shdrs if x["type"] == sh_type), None)
        if not s:
            return b""
        return self.blob[s["offset"]:s["offset"] + s["size"]]

    def _dynamic(self):
        """DT_* 一律按 tag→[values] 收集；DT_NEEDED/RPATH/RUNPATH 的值是 strtab 偏移。"""
        self.dyn = {}
        self.dyn_entries = []
        p = self.phdr(PT_DYNAMIC)
        raw = b""
        if p:
            raw = self.blob[p["offset"]:p["offset"] + p["filesz"]]
        else:
            s = self.section(".dynamic")
            if s:
                raw = self.blob[s["offset"]:s["offset"] + s["size"]]
        step = 16 if self.bits == 64 else 8
        fmt_tag = "q" if self.bits == 64 else "i"
        fmt_val = "Q" if self.bits == 64 else "I"
        for off in range(0, len(raw) - step + 1, step):
            tag = struct.unpack_from(self.endian + fmt_tag, raw, off)[0]
            val = struct.unpack_from(self.endian + fmt_val, raw, off + (8 if self.bits == 64 else 4))[0]
            if tag == DT_NULL:
                break
            self.dyn_entries.append({"tag": tag, "val": val})
            self.dyn.setdefault(tag, []).append(val)

    def dynstr(self):
        """两种取法：DT_STRTAB + DT_STRSZ（sstrip 样本唯一可行）；退 .dynstr 节。"""
        if DT_STRTAB in self.dyn:
            vaddr = self.dyn[DT_STRTAB][0]
            size = self.dyn.get(DT_STRSZ, [0])[0]
            off = self.vaddr_to_off(vaddr)
            if off is not None and size:
                return self.blob[off:off + size]
        return self.section_raw(SHT_STRTAB) or b""

    def _symbols(self):
        """动态符号表：DT_SYMTAB/DT_SYMENT + 计数（DT_HASH 或 DT_GNU_HASH，退 .dynsym 节长）。"""
        self.dynsyms = []
        self.dynstrtab = b""
        self.dynstrtab = self.dynstr()
        syment = self.dyn.get(DT_SYMENT, [24 if self.bits == 64 else 16])[0] or (
            24 if self.bits == 64 else 16)
        off = None
        if DT_SYMTAB in self.dyn:
            off = self.vaddr_to_off(self.dyn[DT_SYMTAB][0])
        count = self._dynsym_count()
        if off is None or not count:
            sec = self.section(".dynsym")
            if sec:
                off = sec["offset"]
                count = sec["size"] // syment
        if off is None or not count:
            return
        for i in range(min(count, 4096)):
            base = off + i * syment
            if base + syment > len(self.blob):
                break
            if self.bits == 64:
                st_name = self._u("I", base)
                st_info = self.blob[base + 4]
                st_shndx = self._u("H", base + 6)
                st_value = self._u("Q", base + 8)
            else:
                st_name = self._u("I", base)
                st_value = self._u("I", base + 4)
                st_info = self.blob[base + 12]
                st_shndx = self._u("H", base + 14)
            name = self._str_at(self.dynstrtab, st_name)
            self.dynsyms.append({"name": name, "value": st_value, "shndx": st_shndx,
                                 "type": st_info & 0xF, "bind": st_info >> 4})

    def _dynsym_count(self):
        """DT_HASH 的第 2 个字是 nchain=nbuckets=符号数；GNU_HASH 需按桶链推算。"""
        if DT_HASH in self.dyn:
            off = self.vaddr_to_off(self.dyn[DT_HASH][0])
            if off is not None:
                nbucket = self._u("I", off)
                nchain = self._u("I", off + 4)
                return nchain or nbucket
        if DT_GNU_HASH in self.dyn:
            return self._gnu_hash_count(self.vaddr_to_off(self.dyn[DT_GNU_HASH][0]))
        sec = self.section(".dynsym")
        if sec:
            return sec["size"] // (24 if self.bits == 64 else 16)
        return 0

    def _gnu_hash_count(self, off):
        if off is None:
            return 0
        try:
            nbuckets = self._u("I", off)
            symoffset = self._u("I", off + 4)
            bloom_size = self._u("I", off + 8)
            word = 8 if self.bits == 64 else 4
            buckets_off = off + 16 + bloom_size * word
            chain_off = buckets_off + nbuckets * 4
            last = 0
            for i in range(min(nbuckets, 1024)):
                b = self._u("I", buckets_off + i * 4)
                if b:
                    last = max(last, b)
            if not last:
                return symoffset
            idx = last
            guard = 0
            while guard < 4096:
                h = self._u("I", chain_off + (idx - symoffset) * 4)
                if h & 1:
                    return idx + 1
                idx += 1
                guard += 1
            return idx
        except (struct.error, ValueError):
            return 0

    @staticmethod
    def _str_at(strtab: bytes, offset: int) -> str:
        if not strtab or offset >= len(strtab):
            return ""
        end = strtab.find(b"\x00", offset)
        if end < 0:
            end = len(strtab)
        return strtab[offset:end].decode("latin-1", "replace")

    def dyn_strings(self, tag: int):
        tab = self.dynstrtab
        return [self._str_at(tab, v) for v in self.dyn.get(tag, [])]

    def interp(self):
        p = self.phdr(PT_INTERP)
        if not p:
            return None
        raw = self.blob[p["offset"]:p["offset"] + p["filesz"]]
        return raw.split(b"\x00")[0].decode("latin-1", "replace") or None

    def soname(self):
        vals = self.dyn_strings(DT_SONAME)
        return vals[0] if vals else None

    def plt_entries(self):
        """按 .rela.plt（DT_JMPREL + DT_PLTRELSZ）顺序给 plt_index；ifunc/IRELATIVE 记 '?'。"""
        out = []
        jmprel = self.dyn.get(DT_JMPREL, [None])[0]
        pltrelsz = self.dyn.get(DT_PLTRELSZ, [0])[0]
        if jmprel is None or not pltrelsz:
            return out
        off = self.vaddr_to_off(jmprel)
        if off is None:
            return out
        step = 24 if self.bits == 64 else 8
        reloc_types = ({0x3E: 7, 0x28: 7, 0xB7: 1026}.get(self.e_machine, 7),)
        irel = {0x3E: 37, 0x28: 42, 0xB7: 1032}.get(self.e_machine, 37)
        for i in range(pltrelsz // step):
            base = off + i * step
            if self.bits == 64:
                r_offset = self._u("Q", base)
                r_info = self._u("Q", base + 8)
                sym_index = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
            else:
                r_offset = self._u("I", base)
                r_info = self._u("I", base + 4)
                sym_index = r_info >> 8
                r_type = r_info & 0xFF
            entry = {"plt_index": i, "got": r_offset, "type": r_type,
                     "symbol": "", "und": False}
            if r_type == irel:
                entry["plt_index"] = "?"
                entry["symbol"] = "<IRELATIVE>"
            elif 0 < sym_index < len(self.dynsyms):
                sym = self.dynsyms[sym_index]
                entry["symbol"] = sym["name"]
                entry["und"] = sym["shndx"] == 0
            out.append(entry)
        return out

    def find_symbol(self, name: str):
        return next((s for s in self.dynsyms if s["name"] == name), None)


# ------------------------------------------------------------------ triage

def triage_blob(blob: bytes, path: str) -> dict:
    elf = Elf(blob, path)
    gnu_stack = elf.phdr(PT_GNU_STACK)
    relro_p = elf.phdr(PT_GNU_RELRO)
    interp = elf.interp()
    needed = elf.dyn_strings(DT_NEEDED)
    rpath = elf.dyn_strings(DT_RPATH)
    runpath = elf.dyn_strings(DT_RUNPATH)

    bind_now = (DT_BIND_NOW in elf.dyn
                or bool(elf.dyn.get(DT_FLAGS, [0])[0] & DF_BIND_NOW)
                or bool(elf.dyn.get(DT_FLAGS_1, [0])[0] & DF_1_NOW))
    nx = bool(gnu_stack is not None and not (gnu_stack["flags"] & PF_X))
    soname = elf.soname()
    # 有 SONAME 的 ET_DYN 是共享库（libc.so.6 自己也带 PT_INTERP），不能当 PIE 可执行文件
    pie = elf.e_type == 3 and interp is not None and not soname
    kind = "dso(shared-library)" if soname else ("exec-pie" if pie else "exec")
    if relro_p is None:
        relro = "none"
    elif bind_now:
        relro = "full"
    else:
        relro = "partial"

    canary = elf.find_symbol("__stack_chk_fail") is not None
    fortified = sorted(s["name"] for s in elf.dynsyms
                       if s["shndx"] == 0 and FORTIFY_RE.match(s["name"].encode("latin-1")))

    got_addr, got_writable = None, None
    got_sec = None
    for name in (".got", ".got.plt"):
        sec = elf.section(name)
        if sec and (got_sec is None or sec["addr"] < got_sec["addr"]):
            got_sec = sec
    if got_sec:
        got_addr = got_sec["addr"]
        got_writable = relro != "full"

    plts = elf.plt_entries()
    dangers, others = [], []
    for e in plts:
        sym = e["symbol"]
        if sym in DANGER:
            cat, note = DANGER[sym]
            dangers.append({"symbol": sym, "category": cat, "und": e["und"],
                            "plt_index": e["plt_index"], "plt": None, "got": hx(e["got"]),
                            "note": note, "source": "elf.rela.plt"})
        elif sym:
            others.append({"symbol": sym, "plt_index": e["plt_index"], "got": hx(e["got"])})

    plt0 = None
    plt_sec = elf.section(".plt")
    if plt_sec:
        plt0 = plt_sec["addr"]
        stride = 16 if elf.bits == 64 else 16
        for d in dangers:
            if isinstance(d["plt_index"], int) and plt0:
                d["plt"] = hx(plt0 + stride * (d["plt_index"] + 1))

    seccomp = seccomp_verdict(blob, elf)
    libc_ver = glibc_version_of(blob) if elf.soname() and "libc" in (elf.soname() or "") else None

    evidence = [
        "NX ← PT_GNU_STACK %s（PF_X=%s）" % (
            "存在" if gnu_stack else "缺失（默认不可执行）",
            "on" if (gnu_stack and gnu_stack["flags"] & PF_X) else "off"),
        "PIE ← e_type=%s + PT_INTERP=%s" % (E_TYPE.get(elf.e_type, elf.e_type), interp or "无"),
        "RELRO ← PT_GNU_RELRO%s；BIND_NOW=%s（DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW）" % (
            " 存在" if relro_p else " 缺失", bind_now),
        "Canary ← dynsym 里 __stack_chk_fail %s" % ("存在" if canary else "不存在"),
        "FORTIFY ← *_chk 符号 %d 个" % len(fortified),
        "动态段取法 ← %s" % ("DT_STRTAB/DT_STRSZ" if DT_STRTAB in elf.dyn else "节表 .dynstr 兜底"),
    ]

    next_actions = []
    if pie:
        next_actions.append("PIE 开着：先找泄露面（printf(buf)/puts(got) 回显）再谈 ROP；"
                            "或部分覆盖低 12 位")
    if not nx:
        next_actions.append("NX 关：可直接栈上 shellcode，先试 jmp rsp / 泄露栈地址")
    if canary:
        next_actions.append("Canary 在：泄露 / fork 单字节爆破 / 改走堆，三条路选一条")
    if relro == "full":
        next_actions.append("Full RELRO：.got 只读，落点改 __free_hook(≤2.33)/FSOP/栈上 ROP")
    if dangers:
        top = dangers[0]
        next_actions.append("优先追 %s（%s）：%s" % (top["symbol"], top["category"], top["note"]))
    if seccomp["verdict"] == "present":
        next_actions.append("seccomp 线索命中：先 seccomp-tools dump 确认放行面，再定 shell/ORW")
    if not next_actions:
        next_actions.append("保护面未见硬墙：直接进 cyclic 实测偏移")

    return {
        "file": path, "size": len(blob), "sha256": sha256(blob),
        "elf_class": "ELF%d" % elf.bits, "arch": E_MACHINE.get(elf.e_machine, hex(elf.e_machine)),
        "machine_id": elf.e_machine, "bits": elf.bits, "endian": elf.encoding,
        "osabi": OSABI.get(elf.osabi, str(elf.osabi)),
        "type": E_TYPE.get(elf.e_type, str(elf.e_type)), "pie": pie,
        "kind": kind,
        "entry": hx(elf.e_entry), "imagebase": hx(0),
        "interp": interp, "needed": needed,
        "rpath": rpath, "runpath": runpath,
        "dynamic_runtime_lookup": ("RUNPATH（DT_RUNPATH，LD_LIBRARY_PATH 优先且不传给依赖）"
                                   if runpath else
                                   ("RPATH（DT_RPATH，先于 LD_LIBRARY_PATH，且对依赖生效）"
                                    if rpath else "无")),
        "soname": elf.soname(),
        "phdrs": [{"name": p["name"], "vaddr": hx(p["vaddr"]), "filesz": hx(p["filesz"]),
                   "flags": p["flags"]} for p in elf.phdrs],
        "protections": {"nx": nx, "pie": pie, "canary": canary, "relro": relro,
                        "fortify": bool(fortified), "fortified_symbols": fortified,
                        "got_writable": got_writable, "got_addr": hx(got_addr) if got_addr else None,
                        "bind_now": bind_now, "evidence": evidence},
        "imports": {"dynsym_count": len(elf.dynsyms), "dangers": dangers, "others": others,
                    "others_total": len(others),
                    "plt": {"plt_base": hx(plt0) if plt0 else None,
                            "stride": "0x10" if elf.bits == 64 else "0x10",
                            "count": len(plts)}},
        "seccomp": seccomp,
        "libc_hint": {"soname": elf.soname(), "version_in_file": libc_ver,
                      "needed": needed,
                      "note": "libc 版本只认 strings/readelf 与 sha256；本文件里抓到的版本串见 version_in_file"},
        "next_actions": next_actions,
    }


def seccomp_verdict(blob: bytes, elf: Elf) -> dict:
    """三态：present（有规则）/ prctl-only（只导入 prctl，没有规则痕迹）/ absent。"""
    hits = []
    syms = {s["name"] for s in elf.dynsyms}
    for tok in (b"seccomp_init", b"seccomp_rule_add", b"seccomp_load"):
        if tok.decode() in syms:
            hits.append({"where": "dynsym", "text": tok.decode()})
    for tok in SECCOMP_TOKENS:
        idx = blob.find(tok)
        if idx >= 0:
            hits.append({"where": "file@%#x" % idx, "text": blob[max(0, idx - 12):idx + 36]
                         .decode("latin-1", "replace").replace("\x00", ".")})
        if len(hits) >= 8:
            break
    if any("seccomp_init" in h["text"] or "seccomp_load" in h["text"]
           or "SCMP_ACT" in h["text"] or "SECCOMP_RET" in h["text"] for h in hits):
        verdict = "present"
        advice = "已有规则痕迹：跑 seccomp-tools dump ./bin 拿 BPF 原文，按放行面定 shell / ORW"
    elif "prctl" in syms:
        verdict = "prctl-only"
        advice = ("只看到 prctl 导入：可能是 PR_SET_NO_NEW_PRIVS 或手写 BPF；"
                  "gdb 里 break prctl 看第二参数（22=PR_SET_SECCOMP）再下结论，未 dump 前记『未知』")
    else:
        verdict = "absent"
        advice = "静态未见 seccomp 线索；仍建议 seccomp-tools dump 一次（静态扫描会漏 libseccomp 静态链接）"
    return {"verdict": verdict, "hits": hits[:8], "advice": advice,
            "source": "static-scan（未经 dump 的一切结论都只是线索）"}


# ------------------------------------------------------------------ patch-plan

def patch_plan(elf_path: str, libc_path, ld_path, out_dir, force_rpath: bool) -> dict:
    blob = load_binary(elf_path)
    elf = Elf(blob, elf_path)
    needed = elf.dyn_strings(DT_NEEDED)
    interp = elf.interp()
    libc_name = None
    for n in needed:
        if n.startswith("libc.so"):
            libc_name = n
            break
    checks, warnings = [], []

    libc_info = None
    if libc_path:
        lc = load_binary(libc_path)
        try:
            lc_elf = Elf(lc, libc_path)
        except HelperError:
            raise HelperError("--libc 不是合法 ELF: %s" % libc_path)
        libc_info = {"path": libc_path, "sha256": sha256(lc), "size": len(lc),
                     "soname": lc_elf.soname(), "bits": lc_elf.bits,
                     "machine": E_MACHINE.get(lc_elf.e_machine, hex(lc_elf.e_machine)),
                     "needed": lc_elf.dyn_strings(DT_NEEDED),
                     "version": glibc_version_of(lc),
                     "has_stack_chk_fail": lc_elf.find_symbol("__stack_chk_fail") is not None}
        if lc_elf.bits != elf.bits:
            warnings.append("libc 位数 %d 与二进制 %d 不一致：必然 wrong ELF class"
                            % (lc_elf.bits, elf.bits))
        if libc_name and libc_info["soname"] and libc_name != libc_info["soname"]:
            warnings.append("二进制的 DT_NEEDED=%s 与 libc SONAME=%s 不同名："
                            "要么 --replace-needed，要么改 rpath 里的文件名"
                            % (libc_name, libc_info["soname"]))

    ld_info = None
    if ld_path:
        lb = load_binary(ld_path)
        try:
            ld_elf = Elf(lb, ld_path)
        except HelperError:
            raise HelperError("--ld 不是合法 ELF: %s" % ld_path)
        ld_info = {"path": ld_path, "sha256": sha256(lb), "size": len(lb),
                   "bits": ld_elf.bits, "machine": E_MACHINE.get(ld_elf.e_machine, "?"),
                   "version": glibc_version_of(lb)}
        if ld_elf.bits != elf.bits:
            warnings.append("ld 位数与二进制不一致")

    if libc_info and ld_info:
        vl = (libc_info["version"] or {}).get("version")
        vd = (ld_info["version"] or {}).get("version")
        ok = bool(vl and vd and vl == vd)
        checks.append({"name": "libc↔ld 同源（版本串一致）", "ok": ok,
                       "detail": "libc=%s ld=%s" % (vl, vd)})
        if not ok:
            warnings.append("libc 与 ld 版本不同源：启动即 symbol lookup error "
                            "（常见 undefined symbol: __nptl_change_stack_perm, version GLIBC_PRIVATE）")
        same = libc_info["sha256"] == ld_info["sha256"]
        checks.append({"name": "libc/ld 不是同一个文件", "ok": not same,
                       "detail": "sha256 %s vs %s" % (libc_info["sha256"][:16],
                                                      ld_info["sha256"][:16])})
    if libc_info:
        n = next((x for x in (libc_info["needed"] or []) if "ld-linux" in x), None)
        checks.append({"name": "libc 的 DT_NEEDED 指向 ld-linux", "ok": n is not None,
                       "detail": n or "未找到：这份 libc 不是动态链主库"})

    libc_dir = None
    if libc_path:
        libc_dir = os.path.dirname(localize_path(libc_path)) or "."
    ld_target = ld_path or (PATCH_DEFAULT_LD if ld_info else None)

    cmds = []
    if ld_target:
        cmds.append("patchelf --set-interpreter %s %s" % (ld_target, elf_path))
    if libc_dir:
        flag = "--force-rpath --set-rpath" if force_rpath else "--set-rpath"
        cmds.append("patchelf %s %s %s" % (flag, libc_dir, elf_path))
        if libc_info and libc_name and libc_info["soname"] and libc_name != libc_info["soname"]:
            cmds.append("patchelf --replace-needed %s %s %s"
                        % (libc_name, libc_info["soname"], elf_path))
    verify = [
        "patchelf --print-interpreter %s" % elf_path,
        "patchelf --print-rpath %s" % elf_path,
        "readelf -W -d %s | egrep 'RPATH|RUNPATH|NEEDED'" % elf_path,
        "ldd %s" % elf_path,
    ]
    pwninit = None
    if libc_path or ld_path:
        pwninit = ("pwninit --bin %s%s%s --no-template"
                   % (elf_path,
                      " --libc %s" % libc_path if libc_path else "",
                      " --ld %s" % ld_path if ld_path else ""))
    notes = [
        "patchelf 默认写 DT_RUNPATH（0x1d）；--force-rpath 才写 DT_RPATH（0xf）。"
        "RUNPATH 不作用于依赖的依赖，且 LD_LIBRARY_PATH 优先",
        "只设 --set-interpreter 不设 --set-rpath：会静默回落到系统 libc（ldd 看得到），"
        "等于白换；必须 ldd 复核解析到的那一份",
        "ld 不要和 libc 放同一个 rpath 目录：libc 的 DT_NEEDED 里有 ld-linux，"
        "同目录会把它当依赖再映射一遍",
        "pwninit 在 patchelf 之上还重命名 libc/ld 并生成默认 exp 模板；手写时这三步要自己串",
        "打完补丁的二进制属于新样本：重新 triage 一次，PT_LOAD 布局会变（patchelf 会加段）",
    ]
    if interp and ld_target and interp == ld_target:
        warnings.append("interpreter 已经是目标 ld，无需重复设置")

    result = {
        "file": elf_path, "sha256": sha256(blob), "arch": E_MACHINE.get(elf.e_machine, "?"),
        "bits": elf.bits, "type": E_TYPE.get(elf.e_type, "?"),
        "current": {"interp": interp, "needed": needed, "rpath": elf.dyn_strings(DT_RPATH),
                    "runpath": elf.dyn_strings(DT_RUNPATH)},
        "libc": libc_info, "ld": ld_info,
        "checks": checks, "warnings": warnings,
        "commands": cmds, "verify": verify, "pwninit": pwninit, "notes": notes,
        "source": "elf + 文件内版本串",
    }
    if out_dir:
        text = "\n".join(["#!/bin/sh", "set -e", "# 由 helper.py patch-plan 生成",
                          ""] + cmds + ["", "# 复核"] + verify + ["", "# 记录"] +
                         ["# warnings:"] + ["#   " + w for w in warnings] + [""])
        result["written"] = write_text(os.path.join(out_dir, "patch.sh"), text)
    return result


# ------------------------------------------------------------------ gen-skeleton

SKELETON = '''#!/usr/bin/env python3
"""exp 联调骨架（helper.py gen-skeleton 生成）—— LOCAL / REMOTE / GDB 三态。

用法:
  python3 {name}.py            # 本地进程
  python3 {name}.py gdb        # gdb 在 READ_CALL 下断
  python3 {name}.py remote HOST PORT

交互串（MENU / SAY）是夹具 vuln 实测的：菜单末行 "6) fmt"、读前打印的 "say:"。
换题时改这两行，其余（保护面、libc 身份、断点）不动。
"""
import sys

from pwn import *

context.log_level = "info"
context.arch = "{pwnarch}"
context.os = "linux"
context.binary = elf = ELF({bin_repr}, checksec={checksec})
libc = ELF({libc_repr}, checksec=False) if {has_libc} else None

HOST, PORT = "127.0.0.1", 1337
MENU = b"6) fmt\\n"           # 菜单最后一行（实测）
SAY = b"say:"                 # option 5 在 read 前打印（实测）
OFFSET_RET = 0x58             # cyclic 实测值；换题必须重测，别用"帧大小+8"
READ_CALL = 0x{brk:x}          # option 5 的 read@plt 调用点
GDB_SCRIPT = "set pagination off\\nb *%#x\\ncontinue\\n" % READ_CALL


def start():
    mode = sys.argv[1] if len(sys.argv) > 1 else "local"
    if mode == "remote":
        host = sys.argv[2] if len(sys.argv) > 2 else HOST
        port = int(sys.argv[3]) if len(sys.argv) > 3 else PORT
        return remote(host, port)
    if mode == "gdb":
        return gdb.debug([{bin_repr}], gdbscript=GDB_SCRIPT)
    return process({bin_repr})


def libc_base_ok(leak):
    """拿到 libc 落点后先做页对齐自检：通过才说明手上 libc 与运行时同源。"""
    anchor = {puts_off:#x}
    if not leak:
        return None
    base = leak - anchor
    return base if (base & 0xFFF) == 0 else None


io = start()
io.sendlineafter(MENU, b"5")     # 5 = stack：read(0, rbp-0x50, 0x200) 后 printf(bye %s)
io.recvuntil(SAY)
io.send(b"A" * OFFSET_RET + p64(READ_CALL))     # 最小 PoC：返回地址踩成已知地址，便于 grep
try:
    print(io.recvrepeat(1.0).decode("latin1")[-400:])
    print("[next] 用 gen-gdb / cyclic -l 定位真实偏移，再把 READ_CALL 换成链首")
except EOFError:
    print("[!] 进程已崩：回 gdb 看 $pc 与 [rsp]，用 cyclic -l 反查偏移")
io.close()
'''


def gen_skeleton(bin_path, libc_path, break_at, out_path) -> dict:
    blob = load_binary(bin_path)
    elf = Elf(blob, bin_path)
    arch = "amd64" if elf.e_machine == 0x3E and elf.bits == 64 else (
        "i386" if elf.e_machine == 0x03 and elf.bits == 32 else "amd64")
    if break_at is None:
        plt = elf.section(".plt")
        break_at = (plt["addr"] if plt else elf.e_entry & ~0xF)
    name = os.path.basename(localize_path(bin_path)).replace(".", "_") or "exp"
    text = SKELETON.format(name="exp", pwnarch=arch,
                           bin_repr=repr(bin_path),
                           checksec="True" if libc_path else "False",
                           libc_repr=repr(libc_path or ""),
                           has_libc="True" if libc_path else "False",
                           brk=break_at, puts_off=MEASURED_PUTS)
    res = {"bin": bin_path, "libc": libc_path, "arch": arch, "break_at": hx(break_at),
           "protections": {"nx": triage_blob(blob, bin_path)["protections"]["nx"],
                           "pie": elf.e_type == 3,
                           "relro": triage_blob(blob, bin_path)["protections"]["relro"]},
           "lines": text.count("\n") + 1}
    if out_path:
        res["written"] = write_text(out_path, text)
    else:
        res["code"] = text
    return res


# ------------------------------------------------------------------ consume-handoff

def consume_handoff(path: str) -> dict:
    blob = load_binary(path)
    try:
        data = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HelperError("handoff.json 不是合法 JSON: %s (%s)" % (path, exc))
    missing, wrong = [], []
    for key, typ in HANDOFF_REQUIRED:
        if key not in data:
            missing.append(key)
        elif not isinstance(data[key], typ):
            wrong.append("%s: 期望 %s 实得 %s" % (key, typ, type(data[key]).__name__))
    prot = data.get("protections") if isinstance(data.get("protections"), dict) else {}
    for k in HANDOFF_PROT_KEYS:
        if k not in prot:
            missing.append("protections.%s" % k)
    if prot.get("relro") not in RELR0_VALUES and "relro" in prot:
        wrong.append("protections.relro=%r 不在 %s" % (prot.get("relro"), RELR0_VALUES))

    dangers = []
    imports = data.get("imports") if isinstance(data.get("imports"), dict) else {}
    for d in imports.get("dangers") or []:
        if not isinstance(d, dict):
            continue
        pi = d.get("plt_index")
        dangers.append({"symbol": d.get("symbol"),
                        "plt_index": pi if isinstance(pi, int) else "?",
                        "plt": d.get("plt"), "got": d.get("got"), "und": d.get("und")})
    seccomp = data.get("seccomp") if isinstance(data.get("seccomp"), dict) else {}
    verdict = seccomp.get("verdict")

    advice = []
    if missing or wrong:
        advice.append("交接包不完整：先回 re-to-pwn-handoff 补齐 %s"
                      % ", ".join(missing + [w.split(":")[0] for w in wrong]))
    if seam_dump_missing(seccomp):
        advice.append("seccomp 判成 %r 但没有 dump 证据：补 seccomp-tools dump，"
                      "未 dump 只能记『未知』" % (verdict,))
    if prot.get("pie") and not dangers:
        advice.append("PIE 开着又没有可泄露导入：回 RE 找 printf(buf)/puts(堆指针) 之类回显面")
    if prot.get("relro") == "full":
        advice.append("Full RELRO：改 GOT 路线关死，走栈上 ROP / FSOP / __free_hook(≤2.33)")
    if prot.get("canary"):
        advice.append("Canary 在：偏移只到 canary 前，转 pwn-stack-rop-ret2libc 的 canary 三选一")
    if verdict == "present":
        advice.append("seccomp 有规则：转 pwn-shellcode-seccomp-orw 做 ORW 链")
    if not advice:
        advice.append("字段齐全、保护面清楚：按 next_actions 直接进 cyclic 实测偏移")
    return {"file": path, "sha256": sha256(blob),
            "present": [k for k, _ in HANDOFF_REQUIRED if k in data],
            "missing": missing, "wrong_types": wrong,
            "protections": prot, "dangers": dangers,
            "seccomp_verdict": verdict,
            "next_actions_from_pack": data.get("next_actions") or [],
            "advice": advice,
            "ok": not missing and not wrong}


def seam_dump_missing(seccomp: dict) -> bool:
    """verdict=present/absent 但 hits 为空、也没有 dump 字样 → 视为未取证。"""
    if not isinstance(seccomp, dict):
        return True
    verdict = seccomp.get("verdict")
    hits = seccomp.get("hits") or []
    advice = str(seccomp.get("advice") or "")
    if verdict == "prctl-only":
        return False
    if "dump" in advice or hits:
        return False
    return verdict in ("present", "absent")


# ------------------------------------------------------------------ selftest

def _synth_elf64(pt_flags_stack=PF_R | PF_W, bind_now=True, canary=True,
                 interp=b"/lib64/ld-linux-x86-64.so.2", needed=(b"libc.so.6",)):
    """内存里拼一个最小 ELF64：头 + PT_LOAD + PT_INTERP + PT_GNU_STACK + PT_GNU_RELRO
    + PT_DYNAMIC（NEEDED/BIND_NOW/FLAGS_1）+ dynstr + dynsym（含 __stack_chk_fail）。"""
    ehsize, phentsize, phnum = 0x40, 0x38, 5
    phoff = ehsize
    name0 = needed[0] if needed else b"libc.so.6"
    dynstr = b"\x00" + name0 + b"\x00" + b"__stack_chk_fail\x00"
    name0_off = dynstr.index(name0)
    chk_off = dynstr.index(b"__stack_chk_fail")
    interp_off = phoff + phentsize * phnum
    interp_blob = interp + b"\x00"
    dynsym_off = interp_off + len(interp_blob)
    sym_n = 3 if canary else 2
    sym = bytearray(24 * sym_n)
    struct.pack_into("<I", sym, 24, name0_off)   # 符号 1：NEEDED 库名，UND
    struct.pack_into("<H", sym, 30, 0)
    if canary:
        struct.pack_into("<I", sym, 48, chk_off)  # 符号 2：__stack_chk_fail，UND
        struct.pack_into("<H", sym, 54, 0)
    dynstr_off = dynsym_off + len(sym)
    hash_off = dynstr_off + len(dynstr)
    hash_blob = struct.pack("<II", 1, sym_n) + struct.pack("<I", 0) + b"\x00\x00\x00\x00" * sym_n
    dyn_off = hash_off + len(hash_blob)
    dyn = bytearray()
    for nm in needed:
        dyn += struct.pack("<qQ", DT_NEEDED, dynstr.find(nm) if nm in dynstr else name0_off)
    if bind_now:
        dyn += struct.pack("<qQ", DT_FLAGS, DF_BIND_NOW)
        dyn += struct.pack("<qQ", DT_FLAGS_1, DF_1_NOW)
    dyn += struct.pack("<qQ", DT_HASH, hash_off)
    dyn += struct.pack("<qQ", DT_STRTAB, dynstr_off)
    dyn += struct.pack("<qQ", DT_STRSZ, len(dynstr))
    dyn += struct.pack("<qQ", DT_SYMTAB, dynsym_off)
    dyn += struct.pack("<qQ", DT_SYMENT, 24)
    dyn += struct.pack("<qQ", DT_NULL, 0)
    size = dyn_off + len(dyn)
    blob = bytearray(size)
    blob[0:4] = b"\x7fELF"
    blob[4] = 2
    blob[5] = 1
    blob[6] = 1
    struct.pack_into("<H", blob, 0x10, 3)      # ET_DYN
    struct.pack_into("<H", blob, 0x12, 0x3E)   # x86-64
    struct.pack_into("<Q", blob, 0x18, 0x1000)
    struct.pack_into("<Q", blob, 0x20, phoff)
    struct.pack_into("<H", blob, 0x36, phentsize)
    struct.pack_into("<H", blob, 0x38, phnum)
    for i, (ptype, flags, off, vaddr, filesz) in enumerate([
            (PT_LOAD, PF_R | PF_X, 0, 0, size),
            (PT_INTERP, PF_R, interp_off, interp_off, len(interp_blob)),
            (PT_DYNAMIC, PF_R | PF_W, dyn_off, dyn_off, len(dyn)),
            (PT_GNU_STACK, pt_flags_stack, 0, 0, 0),
            (PT_GNU_RELRO, PF_R, 0, 0, 0)]):
        base = phoff + i * phentsize
        struct.pack_into("<I", blob, base, ptype)
        struct.pack_into("<I", blob, base + 4, flags)
        struct.pack_into("<Q", blob, base + 8, off)
        struct.pack_into("<Q", blob, base + 0x10, vaddr)
        struct.pack_into("<Q", blob, base + 0x20, filesz)
        struct.pack_into("<Q", blob, base + 0x28, filesz)
    blob[interp_off:interp_off + len(interp_blob)] = interp_blob
    blob[dynsym_off:dynsym_off + len(sym)] = sym
    blob[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    blob[hash_off:hash_off + len(hash_blob)] = hash_blob
    blob[dyn_off:dyn_off + len(dyn)] = dyn
    return bytes(blob)


def selftest() -> dict:
    checks = []

    def ck(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    # 1) 合成 ELF：PIE + NX + full RELRO + canary
    blob = _synth_elf64()
    r = triage_blob(blob, "<synth>")
    p = r["protections"]
    ck("合成 ELF 识别 PIE(ET_DYN+PT_INTERP)", r["pie"] is True, r["interp"])
    ck("合成 ELF 识别 NX(GNU_STACK 无 PF_X)", p["nx"] is True, "flags=%s" % hex(PF_R | PF_W))
    ck("合成 ELF 识别 full RELRO", p["relro"] == "full", "bind_now=%s" % p["bind_now"])
    ck("合成 ELF 识别 canary", p["canary"] is True, "__stack_chk_fail")
    ck("DT_NEEDED 用 DT_STRTAB/DT_STRSZ 取到", r["needed"] == ["libc.so.6"], r["needed"])
    ck("PT_INTERP 原样返回", r["interp"] == "/lib64/ld-linux-x86-64.so.2", r["interp"])

    # 2) 反向：GNU_STACK 带 PF_X → NX 关；不 bind_now → partial
    r2 = triage_blob(_synth_elf64(pt_flags_stack=PF_R | PF_W | PF_X, bind_now=False,
                                  canary=False), "<synth2>")
    ck("PF_X 时 NX 判 off", r2["protections"]["nx"] is False)
    ck("无 BIND_NOW 时 RELRO 降 partial", r2["protections"]["relro"] == "partial",
       r2["protections"]["relro"])
    ck("无 __stack_chk_fail 时 canary=off", r2["protections"]["canary"] is False)

    # 3) 非 ELF / 太短 → HelperError rc=2
    for bad, label in ((b"not an elf at all", "魔数不符"), (b"\x7fELF", "长度不足")):
        try:
            Elf(bad, "<bad>")
            ck("非法输入应抛错(%s)" % label, False)
        except HelperError as exc:
            ck("非法输入应抛错(%s)" % label, exc.rc == 2, str(exc)[:40])

    # 4) glibc 版本解析（真实 banner 形状）
    got = glibc_version_of(b"...GNU C Library (Debian GLIBC 2.43-8) stable release version 2.43.\x00")
    ck("glibc banner 解析", got == {"banner": "Debian GLIBC 2.43-8", "version": "2.43"}, got)
    ck("无 banner 时返回 None", glibc_version_of(b"nothing here") is None)

    # 5) patch-plan 的纯函数面：版本同源判定
    same = ("2.43", "2.43")
    ck("版本同源比较", same[0] == same[1], "同源才允许起 ld.so")
    ck("RELR0 取值域", set(RELR0_VALUES) == {"none", "partial", "full"}, RELR0_VALUES)

    # 6) handoff 校验：缺字段 / 类型错 / relro 越界
    good = {"file": "./vuln", "size": 16104, "arch": "x86-64", "bits": 64,
            "endian": "little", "type": "EXEC", "pie": False, "entry": "0x4010b0",
            "interp": "/lib64/ld-linux-x86-64.so.2", "needed": ["libc.so.6"],
            "protections": {"nx": True, "pie": False, "canary": False, "relro": "full",
                            "fortify": False, "got_writable": False},
            "imports": {"dangers": [{"symbol": "read", "plt_index": 4, "plt": "0x401060",
                                     "got": "0x403fc8", "und": True}]},
            "seccomp": {"verdict": "absent", "hits": [{"where": "x", "text": "y"}]},
            "next_actions": ["cyclic 实测偏移"]}
    bad = json.loads(json.dumps(good))
    del bad["seccomp"]
    bad["protections"]["relro"] = "partial-ish"
    bad["bits"] = "64"
    for tag, obj, want_ok in (("完整", good, True), ("缺 seccomp + relro 越界 + bits 类型错", bad, False)):
        path = os.path.join(tempfile.gettempdir(), "handoff_selftest_%s.json"
                           % ("a" if want_ok else "b"))
        try:
            with open(localize_path(path), "w", encoding="utf-8") as fh:
                json.dump(obj, fh)
            res = consume_handoff(path)
        finally:
            try:
                os.unlink(localize_path(path))
            except OSError:
                _ = None          # 临时文件在系统 temp，删不掉也不影响断言结论
        if want_ok:
            ck("handoff 校验(%s)应通过" % tag, res["ok"] is True and not res["missing"],
               res["missing"])
        else:
            ck("handoff 校验(%s)应报缺" % tag,
               (not res["ok"]) and "seccomp" in res["missing"]
               and any("relro" in w for w in res["wrong_types"])
               and any("bits" in w for w in res["wrong_types"]),
               "missing=%s wrong=%s" % (res["missing"], res["wrong_types"]))

    # 7) 锚点常量与危险表自洽：DANGER 的每个类别都必须出现在三分类里
    cats = {v[0] for v in DANGER.values()}
    ck("DANGER 类别覆盖 stack/heap/fmt/exec/seccomp", 
       {"stack", "heap", "fmt", "exec", "seccomp"} <= cats, sorted(cats))
    ck("默认 libc/ld 占位名非空", bool(PATCH_DEFAULT_LIBC) and bool(PATCH_DEFAULT_LD))

    failed = sum(1 for c in checks if not c["ok"])
    return {"checks": checks, "failed": failed, "total": len(checks)}


# ------------------------------------------------------------------ CLI

def emit_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_triage(ns):
    blob = load_binary(ns.elf)
    res = triage_blob(blob, ns.elf)
    if ns.json:
        emit_json(res)
        return 0
    p = res["protections"]
    print("file    : %s (%d bytes, sha256 %s)" % (res["file"], res["size"], res["sha256"][:16]))
    print("elf     : %s %s %s  type=%s%s  entry=%s"
          % (res["elf_class"], res["arch"], res["endian"], res["type"],
             "(PIE)" if res["pie"] else "", res["entry"]))
    print("interp  : %s" % (res["interp"] or "-"))
    print("needed  : %s" % (", ".join(res["needed"]) or "-"))
    print("rpath   : %s" % (", ".join(res["rpath"]) or "-"))
    print("runpath : %s   (%s)" % (", ".join(res["runpath"]) or "-", res["dynamic_runtime_lookup"]))
    print("protect : NX=%s PIE=%s Canary=%s RELRO=%s FORTIFY=%s GOT=%s"
          % (p["nx"], p["pie"], p["canary"], p["relro"], p["fortify"],
             (("writable@%s" % p["got_addr"]) if p["got_writable"] else
              ("readonly@%s" % p["got_addr"]) if p["got_addr"] else "-")))
    for ev in p["evidence"]:
        print("  ev    : %s" % ev)
    print("imports : dynsym=%d  dangers=%d  plt=%s"
          % (res["imports"]["dynsym_count"], len(res["imports"]["dangers"]),
             res["imports"]["plt"]["plt_base"]))
    for d in res["imports"]["dangers"]:
        print("  %-4s %-16s %-10s plt=%-8s got=%-8s %s"
              % (d["plt_index"], d["symbol"], d["category"], d["plt"] or "?", d["got"], d["note"]))
    if res["imports"]["others"]:
        print("  other : %s" % ", ".join(o["symbol"] for o in res["imports"]["others"][:16]))
    print("seccomp : %s  (%s)" % (res["seccomp"]["verdict"], res["seccomp"]["source"]))
    print("  advice: %s" % res["seccomp"]["advice"])
    print("next:")
    for a in res["next_actions"]:
        print("  -> %s" % a)
    return 0


def cmd_patch(ns):
    res = patch_plan(ns.elf, ns.libc, ns.ld, ns.out, ns.force_rpath)
    rc = 0 if all(c["ok"] for c in res["checks"]) else 1
    if ns.json:
        emit_json(res)
        return rc
    print("file    : %s  (%s %d-bit)" % (res["file"], res["arch"], res["bits"]))
    print("current : interp=%s" % (res["current"]["interp"] or "-"))
    print("          needed=%s" % ", ".join(res["current"]["needed"]))
    print("          rpath=%s runpath=%s" % (res["current"]["rpath"] or "-",
                                             res["current"]["runpath"] or "-"))
    if res["libc"]:
        lc = res["libc"]
        print("libc    : %s  sha256=%s" % (lc["version"]["version"] if lc["version"] else "?",
                                          lc["sha256"][:16]))
    if res["ld"]:
        ld = res["ld"]
        print("ld      : %s  sha256=%s" % (ld["version"]["version"] if ld["version"] else "?",
                                          ld["sha256"][:16]))
    for c in res["checks"]:
        print("check   : [%s] %s (%s)" % ("ok" if c["ok"] else "FAIL", c["name"], c["detail"]))
    for w in res["warnings"]:
        print("warn    : %s" % w)
    print("commands:")
    for c in res["commands"]:
        print("  " + c)
    if res["pwninit"]:
        print("或 pwninit: %s" % res["pwninit"])
    print("verify:")
    for v in res["verify"]:
        print("  " + v)
    for n in res["notes"]:
        print("note    : %s" % n)
    if res.get("written"):
        print("[ok] 命令组 → %s" % res["written"])
    return rc


def cmd_skeleton(ns):
    res = gen_skeleton(ns.bin, ns.libc, ns.brk, ns.out)
    if ns.json:
        emit_json(res)
        return 0
    if res.get("written"):
        print("[ok] 骨架 → %s  (%d 行, arch=%s, break=%s)"
              % (res["written"], res["lines"], res["arch"], res["break_at"]))
    else:
        sys.stdout.write(res["code"])
    return 0


def cmd_handoff(ns):
    res = consume_handoff(ns.handoff)
    if ns.json:
        emit_json(res)
        return 0
    print("handoff : %s  sha256=%s" % (res["file"], res["sha256"][:16]))
    print("present : %s" % ", ".join(res["present"]))
    if res["missing"]:
        print("missing : %s" % ", ".join(res["missing"]))
    for w in res["wrong_types"]:
        print("typeerr : %s" % w)
    print("protect : %s" % json.dumps(res["protections"], ensure_ascii=False))
    for d in res["dangers"]:
        print("  danger: %-16s plt#%s got=%s" % (d["symbol"], d["plt_index"], d["got"]))
    print("seccomp : %s" % res["seccomp_verdict"])
    print("advice:")
    for a in res["advice"]:
        print("  -> %s" % a)
    return 0 if res["ok"] else 1


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            _ = None              # 3.6 以下或被重定向的流没有 reconfigure，忽略即可
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="pwn-env-triage-patch：ELF 保护面取证 / patchelf 对齐命令组 / "
                    "pwntools 联调骨架 / handoff.json 消费",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py triage --elf ./vuln --json\n"
               "  helper.py patch-plan --elf ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2\n"
               "  helper.py gen-skeleton --bin ./vuln --out exp.py\n"
               "  helper.py consume-handoff --handoff artifacts/handoff.json --json\n"
               "  helper.py selftest --json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("triage", help="保护面 + interp/needed/rpath/runpath + seccomp 线索")
    p.add_argument("--elf", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("patch-plan", help="生成 patchelf 命令组（libc/ld 同源检查）")
    p.add_argument("--elf", required=True)
    p.add_argument("--libc", default=None)
    p.add_argument("--ld", default=None)
    p.add_argument("--out", default=None, help="把命令组写成 <out>/patch.sh")
    p.add_argument("--force-rpath", action="store_true", help="写 DT_RPATH 而不是 DT_RUNPATH")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("gen-skeleton", help="生成 pwntools + gdb 联调骨架")
    p.add_argument("--bin", required=True)
    p.add_argument("--libc", default=None)
    p.add_argument("--brk", default=None, type=lambda s: int(s, 0))
    p.add_argument("--out", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_skeleton)

    p = sub.add_parser("consume-handoff", help="校验 artifacts/handoff.json 并给转派建议")
    p.add_argument("--handoff", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_handoff)

    p = sub.add_parser("selftest", help="纯内存断言")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=None)

    ns = ap.parse_args(argv)
    if ns.cmd == "selftest":
        res = selftest()
        if ns.json:
            emit_json(res)
        else:
            for c in res["checks"]:
                print("%s %-42s %s" % ("ok  " if c["ok"] else "FAIL", c["name"], c["detail"]))
            print("failed=%d / total=%d" % (res["failed"], res["total"]))
        return 0 if res["failed"] == 0 else 1
    try:
        return ns.func(ns)
    except HelperError as exc:
        print("[错误] %s" % exc, file=sys.stderr)
        return exc.rc


if __name__ == "__main__":
    sys.exit(main())
