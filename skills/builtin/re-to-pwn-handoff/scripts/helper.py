#!/usr/bin/env python3
"""re-to-pwn-handoff 辅助脚本 —— ELF 保护面取证 / 最小崩溃 PoC 生成 / gdb 偏移实测脚本（零第三方依赖）。

子命令：
  handoff-prep  解析 ELF 头/程序头/节表 → arch/bits/endian/type/entry，判 NX/PIE/Canary/RELRO/FORTIFY，
                列危险导入（符号名 + 是否 UND + .rela.plt 的 PLT 序号 + .plt 入口地址），扫 seccomp 线索，
                给 next_actions
  gen-crash     生成 pwntools 最小崩溃 PoC：cyclic(offset) 或填充 + 0xdeadbeef 返回地址标记；
                --raw 直接出裸字节（喂 `run < poc.bin` 用）
  gen-gdb       生成 .gdb 脚本：`cyclic -l $pc` / `info registers` / `x/20gx $rsp` / `bt`，
                全部用 python 块守卫，pwndbg 缺失时只打提示不中断脚本

示例：
  python3 helper.py handoff-prep ./vuln --json
  python3 helper.py handoff-prep ./vuln
  python3 helper.py gen-crash --arch x86_64 --offset 72 --out poc.py
  python3 helper.py gen-crash --arch x86_64 --offset 72 --raw --out poc.bin
  python3 helper.py gen-gdb --bin ./vuln --offset 72 --out t.gdb
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys

# ------------------------------------------------------------------ ELF 常量

E_TYPE = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
E_MACHINE = {
    0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC", 0x16: "S390", 0x28: "ARM",
    0x2A: "SuperH", 0x32: "IA-64", 0x3E: "x86-64", 0xB7: "AArch64", 0xF3: "RISC-V",
}
ENCODING = {0: "none", 1: "little", 2: "big"}

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PT_NAMES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE",
    5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY", 0x6474E554: "PT_GNU_SFRAME",
}
PF_X, PF_W, PF_R = 0x1, 0x2, 0x4

SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_HASH, SHT_DYNAMIC = 2, 3, 4, 5, 6
SHT_REL, SHT_DYNSYM, SHT_NOBITS, SHT_PROGBITS = 9, 11, 8, 1
SHT_GNU_HASH = 0x6FFFFFF6
SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE = 0x2, 0x4, 0x1

DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 0, 1, 4, 5, 6
DT_STRSZ, DT_SYMENT, DT_PLTREL, DT_JMPREL, DT_PLTRELSZ = 10, 11, 20, 23, 2
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 24, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW = 0x8, 0x1

R_JUMP_SLOT = {0x03: 7, 0x3E: 7, 0xB7: 1026, 0x28: 22}
R_IRELATIVE = {0x03: 42, 0x3E: 37, 0xB7: 1032}
RELOC_NAMES = {
    0x3E: {1: "R_X86_64_64", 6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT", 37: "R_X86_64_IRELATIVE"},
    0x03: {1: "R_386_32", 6: "R_386_GLOB_DAT", 7: "R_386_JUMP_SLOT", 42: "R_386_IRELATIVE"},
    0xB7: {257: "R_AARCH64_ABS64", 1025: "R_AARCH64_GLOB_DAT", 1026: "R_AARCH64_JUMP_SLOT",
           1032: "R_AARCH64_IRELATIVE"},
}

# 危险导入表：符号 → (类别, 判读要点)。类别只用于分组展示，判读要点才是交接内容。
DANGER = {
    "gets": ("stack", "无界读一行且不回写长度：栈缓冲必溢出，偏移一次 cyclic 就到位"),
    "strcpy": ("stack", "拷贝长度 = strlen(src)：源可控即无界溢出，且会补 NUL"),
    "strcat": ("stack", "追加无界：可越过缓冲区尾部写，长度取决于已有内容"),
    "stpcpy": ("stack", "同 strcpy，返回尾指针常被后续复用"),
    "sprintf": ("stack", "格式展开长度不受控（%s/%d 宽度），精度符缺失即溢出"),
    "vsprintf": ("stack", "同 sprintf，va_list 版本，别漏"),
    "scanf": ("stack", "%s 无宽度限制；%d 也可能配合越界索引"),
    "sscanf": ("stack", "同 scanf，来源是字符串但宽度仍可缺"),
    "fscanf": ("stack", "同 scanf"),
    "read": ("stack", "长度参数若是变量 → 追它的来源：常量 512 vs buf[64] 就是漏洞"),
    "recv": ("stack", "同 read；网络字节直接落栈，无需本地输入"),
    "recvfrom": ("stack", "同 recv，附带对端地址"),
    "readv": ("stack", "iovec.iov_len 可控即越界写，常被忽略"),
    "fgets": ("stack", "有 n，但 n 若大于栈缓冲仍溢出；n 习惯写 sizeof(ptr) 的样本很多"),
    "memcpy": ("stack/heap", "dst/size/src 三段都可能是变量：先定 size 来源"),
    "memmove": ("stack/heap", "同 memcpy，重叠安全不等于长度安全"),
    "bcopy": ("stack", "老接口，长度参数同样无校验"),
    "strncpy": ("stack", "n 可控时不补 NUL → 后续 strlen 越界读（信息泄露 + 溢出前置）"),
    "alloca": ("stack", "参数可控 → 栈帧被推到不可预测深度，可跳过 canary 直接压到返回地址"),
    "system": ("exec", "命令执行落点：参数可控即 RCE，ROP 里常作为最后一跳"),
    "popen": ("exec", "同 system，返回管道"),
    "execve": ("exec", "seccomp 白名单常放行 execve 或只放 open/read/write → 决定拿 shell 还是 ORW"),
    "execvp": ("exec", "同 execve，走 PATH"),
    "execl": ("exec", "同 execve"),
    "execlp": ("exec", "同 execve"),
    "posix_spawn": ("exec", "现代替代 fork+exec，仍受 seccomp 约束"),
    "printf": ("fmt", "第一参数可控 → 格式化字符串任意读写；注意 printf(buf) 的 buf 就是栈上参数区入口"),
    "fprintf": ("fmt", "同 printf，落点改 stdout"),
    "vprintf": ("fmt", "同 printf"),
    "dprintf": ("fmt", "同 printf，落点 fd"),
    "snprintf": ("fmt", "有 size，但格式化字符串本身可控仍能 %n 写"),
    "syslog": ("fmt", "syslog(fmt) 家族历史上大量 CVE"),
    "malloc": ("heap", "size 来自输入 → 堆布局与 chunk 大小可控，是堆题入口"),
    "calloc": ("heap", "同 malloc，附带清零"),
    "realloc": ("heap", "旧指针在 realloc 后仍被用 → UAF 常见来源"),
    "free": ("heap", "free 后未置空 = UAF；同一指针二次 free = double free"),
    "__stack_chk_fail": ("canary", "canary 触发点：看到它且没看到 __stack_chk_guard 时，说明是 TLS 里的 guard"),
    "prctl": ("seccomp", "prctl(PR_SET_SECCOMP,...) 手写 BPF 的常见入口"),
    "seccomp_init": ("seccomp", "libseccomp 动态链：配套 seccomp_rule_add/seccomp_load 一起看"),
    "seccomp_rule_add": ("seccomp", "规则内容决定放行哪几个 syscall"),
    "seccomp_load": ("seccomp", "真正生效点：在此之后才有过滤"),
    "ptrace": ("anti", "PTRACE_TRACEME 自反调试，动态前先 patch 掉"),
}

SECCOMP_TOKENS = ["seccomp", "libseccomp", "prctl", "PR_SET_SECCOMP", "SECCOMP_SET_MODE",
                  "SCMP_ACT", "SCMP_CMP", "seccomp_init", "seccomp_rule_add", "seccomp_load",
                  "seccomp-tools", "SECCOMP_RET"]

FORCE_TOKENS = ["fortify", "__sprintf_chk"]

# ------------------------------------------------------------------ 通用

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class HelperError(Exception):
    """带中文 message 的失败；CLI 层统一转 rc=2。"""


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


def localize_path(path: str) -> str:
    """WSL 风格 /mnt/<盘符>/... 在 Windows 侧跑脚本时映射回盘符路径。
    二进制常放在 WSL，而 helper.py 多从 Windows 端调用；映射只影响读取，输出仍用调用者的原路径。"""
    m = re.match(r"^/mnt/([A-Za-z])/(.*)$", path or "")
    if m and os.name == "nt":
        return "%s:\\%s" % (m.group(1).upper(), m.group(2).replace("/", "\\"))
    return path


def hx(v) -> str:
    return "0x%x" % v if isinstance(v, int) else str(v)


# ------------------------------------------------------------------ ELF 解析

class Elf:
    """只读 ELF 结构访问器。节表缺失（sstrip）时自动退到 PT_DYNAMIC。"""

    def __init__(self, blob: bytes, path: str):
        self.blob = blob
        self.path = path
        if len(blob) < 0x34:
            raise HelperError("文件太小，不是 ELF: %s（%d 字节）" % (path, len(blob)))
        if blob[:4] != b"\x7fELF":
            head = blob[:8].hex(" ")
            raise HelperError("不是 ELF 文件（魔数 %s，期望 7f 45 4c 46）: %s" % (head, path))
        self.bits = 64 if blob[4] == 2 else 32
        self.encoding = ENCODING.get(blob[5], "?")
        self.endian = "<" if self.encoding == "little" else ">"
        self.word = 8 if self.bits == 64 else 4
        self._header()
        self._phdrs()
        self._shdrs()
        self._dynamic()
        self._symbols()
        self.dynstr = self._dynstr()

    # -- 头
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
            self.e_shstrndx = self._u("H", 0x3E)
        else:
            self.e_entry = self._u("I", 0x18)
            self.e_phoff = self._u("I", 0x1C)
            self.e_shoff = self._u("I", 0x20)
            self.e_phentsize = self._u("H", 0x2A)
            self.e_phnum = self._u("H", 0x2C)
            self.e_shentsize = self._u("H", 0x2E)
            self.e_shnum = self._u("H", 0x30)
            self.e_shstrndx = self._u("H", 0x32)

    # -- 程序头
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
        self.phdr_names = [p["name"] for p in self.phdrs]

    def vaddr_to_off(self, vaddr):
        for p in self.phdrs:
            if p["type"] != PT_LOAD:
                continue
            if p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
                return p["offset"] + (vaddr - p["vaddr"])
        return None

    def off_to_vaddr(self, off):
        for p in self.phdrs:
            if p["type"] != PT_LOAD:
                continue
            if p["offset"] <= off < p["offset"] + p["filesz"]:
                return p["vaddr"] + (off - p["offset"])
        return None

    # -- 节
    def _shdrs(self):
        self.shdrs = []
        entsize = self.e_shentsize or (64 if self.bits == 64 else 40)
        shnum = self.e_shnum
        if shnum == 0 and self.e_shoff:
            # 扩展编号：真实数量藏在 0 号节头的 sh_size
            shnum = self._u("Q" if self.bits == 64 else "I", self.e_shoff + (0x20 if self.bits == 64 else 0x14))
        for i in range(shnum):
            base = self.e_shoff + i * entsize
            if base + entsize > len(self.blob):
                break
            if self.bits == 64:
                s = {"name_off": self._u("I", base), "type": self._u("I", base + 4),
                     "flags": self._u("Q", base + 8), "addr": self._u("Q", base + 0x10),
                     "offset": self._u("Q", base + 0x18), "size": self._u("Q", base + 0x20),
                     "link": self._u("I", base + 0x28), "info": self._u("I", base + 0x2C),
                     "align": self._u("Q", base + 0x30), "entsize": self._u("Q", base + 0x38)}
            else:
                s = {"name_off": self._u("I", base), "type": self._u("I", base + 4),
                     "flags": self._u("I", base + 8), "addr": self._u("I", base + 0xC),
                     "offset": self._u("I", base + 0x10), "size": self._u("I", base + 0x14),
                     "link": self._u("I", base + 0x18), "info": self._u("I", base + 0x1C),
                     "align": self._u("I", base + 0x20), "entsize": self._u("I", base + 0x24)}
            s["index"] = i
            self.shdrs.append(s)
        strtab_off = None
        if self.e_shstrndx < len(self.shdrs):
            strtab_off = self.shdrs[self.e_shstrndx]["offset"]
        for s in self.shdrs:
            s["name"] = self._cstr(strtab_off + s["name_off"]) if strtab_off is not None else ""
        self.shdr_map = {s["name"]: s for s in self.shdrs if s["name"]}

    def _cstr(self, off, limit=256):
        if off is None or off < 0 or off >= len(self.blob):
            return ""
        end = self.blob.find(b"\x00", off, min(off + limit, len(self.blob)))
        if end < 0:
            end = min(off + limit, len(self.blob))
        return self.blob[off:end].decode("latin-1", "replace")

    def section(self, name):
        return self.shdr_map.get(name)

    def section_by_index(self, idx):
        return self.shdrs[idx] if 0 <= idx < len(self.shdrs) else None

    def sections_of_type(self, *types):
        return [s for s in self.shdrs if s["type"] in types]

    # -- 动态段
    def _dynamic(self):
        self.dyn_list, self.dyn = [], {}
        off, size = None, None
        for p in self.phdrs:
            if p["type"] == PT_DYNAMIC:
                off, size = p["offset"], p["filesz"]
                break
        if off is None:
            s = self.section(".dynamic")
            if s:
                off, size = s["offset"], s["size"]
        if off is None or size is None:
            return
        ent = 2 * self.word
        fmt = self.endian + ("qQ" if self.bits == 64 else "iI")
        for i in range(size // ent):
            pos = off + i * ent
            if pos + ent > len(self.blob):
                break
            try:
                tag, val = struct.unpack_from(fmt, self.blob, pos)
            except struct.error:
                break
            self.dyn_list.append((tag, val))
            self.dyn.setdefault(tag, val)
            if tag == DT_NULL:
                break

    def needed(self):
        out, strtab = [], self.dyn.get(DT_STRTAB)
        if strtab is None:
            return out
        strtag = self.vaddr_to_off(strtab)
        if strtag is None:
            return out
        for tag, val in self.dyn_list:
            if tag != DT_NEEDED:
                continue
            out.append(self._cstr(strtag + val, 128))
        return out

    def interp(self):
        for p in self.phdrs:
            if p["type"] == PT_INTERP:
                return self._cstr(p["offset"], 256)
        return None

    # -- 符号
    def _read_syms(self, off, count, entsize, str_off):
        syms = []
        for i in range(count):
            base = off + i * entsize
            if base + entsize > len(self.blob):
                break
            if self.bits == 64:
                name, info, other, shndx = struct.unpack_from(self.endian + "IBBH", self.blob, base)
                value = self._u("Q", base + 8)
                size = self._u("Q", base + 0x10)
            else:
                name, value, size, info, other, shndx = struct.unpack_from(
                    self.endian + "IIIBBH", self.blob, base)
            syms.append({"name": self._cstr(str_off + name, 128) if str_off is not None else "",
                         "value": value, "size": size, "info": info, "shndx": shndx,
                         "und": shndx == 0, "index": i})
        return syms

    def _strtab_by_link(self, sh):
        target = self.section_by_index(sh["link"])
        return target["offset"] if target else None

    def _symbols(self):
        self.dynsyms, self.dynsym_source = [], None
        sh = self.section(".dynsym") or next(iter(self.sections_of_type(SHT_DYNSYM)), None)
        if sh and sh["entsize"]:
            n = sh["size"] // sh["entsize"]
            self.dynsyms = self._read_syms(sh["offset"], n, sh["entsize"], self._strtab_by_link(sh))
            self.dynsym_source = "section .dynsym"
        else:
            symtab, strtab, syment = self.dyn.get(DT_SYMTAB), self.dyn.get(DT_STRTAB), self.dyn.get(DT_SYMENT)
            if symtab and strtab and syment:
                sym_off, str_off = self.vaddr_to_off(symtab), self.vaddr_to_off(strtab)
                count = None
                if self.dyn.get(DT_HASH) is not None:
                    hoff = self.vaddr_to_off(self.dyn[DT_HASH])
                    if hoff is not None and hoff + 8 <= len(self.blob):
                        count = self._u("I", hoff + 4)   # nchain == 符号数
                if count is None and strtab > symtab:
                    count = (strtab - symtab) // syment      # .dynsym 紧邻 .dynstr 的常规布局
                if count is None:
                    count = 2048                             # 兜底：按 2048 项硬读，越界自然截断
                if sym_off is not None:
                    self.dynsyms = self._read_syms(sym_off, count, syment, str_off)
                    self.dynsym_source = "PT_DYNAMIC（无节表，count=%s）" % ("推定" if count == 2048 else "精确")
        self.syms = []
        sh = self.section(".symtab") or next(iter(self.sections_of_type(SHT_SYMTAB)), None)
        if sh and sh["entsize"]:
            self.syms = self._read_syms(sh["offset"], sh["size"] // sh["entsize"],
                                        sh["entsize"], self._strtab_by_link(sh))

    def _dynstr(self):
        sh = self.section(".dynstr")
        if sh:
            return sh["offset"]
        strtab = self.dyn.get(DT_STRTAB)
        return self.vaddr_to_off(strtab) if strtab is not None else None

    # -- PLT 重定位
    def plt_relocs(self):
        """按 DT_JMPREL（回退 .rela.plt/.rel.plt 节）读 PLT 重定位，返回带 PLT 序号的列表。"""
        pairs = []   # (r_offset, sym_index, rtype, ent_size)
        jmprel, pltrelsz, pltrel = self.dyn.get(DT_JMPREL), self.dyn.get(DT_PLTRELSZ), self.dyn.get(DT_PLTREL)
        base, size, is_rela = None, None, True
        if jmprel is not None and pltrelsz:
            base = self.vaddr_to_off(jmprel)
            size = pltrelsz
            is_rela = (pltrel != 17)      # DT_REL=17，其余按 RELA
        else:
            sh = self.section(".rela.plt") or self.section(".rel.plt")
            if sh:
                base, size, is_rela = sh["offset"], sh["size"], sh["type"] == SHT_RELA
        if base is None or not size:
            return None
        if is_rela:
            ent = 24 if self.bits == 64 else 12
        else:
            ent = 16 if self.bits == 64 else 8
        for i in range(size // ent):
            pos = base + i * ent
            if pos + ent > len(self.blob):
                break
            if self.bits == 64:
                r_offset, r_info = struct.unpack_from(self.endian + "QQ", self.blob, pos)
                sym_idx, rtype = r_info >> 32, r_info & 0xFFFFFFFF
            else:
                r_offset, r_info = struct.unpack_from(self.endian + "II", self.blob, pos)
                sym_idx, rtype = r_info >> 8, r_info & 0xFF
            pairs.append((r_offset, sym_idx, rtype))
        # .plt 入口：x86/x86-64/AArch64 均为 16 字节一项，第 i 项 = plt_base + (i+1)*16
        plt_sh = self.section(".plt")
        plt_base = plt_sh["addr"] if plt_sh else None
        stride = (plt_sh["entsize"] if plt_sh and plt_sh["entsize"] else 16)
        pltsec = self.section(".plt.sec")
        out = []
        for i, (r_offset, sym_idx, rtype) in enumerate(pairs):
            jump_slot = R_JUMP_SLOT.get(self.e_machine)
            irel = R_IRELATIVE.get(self.e_machine)
            name = ""
            if 0 <= sym_idx < len(self.dynsyms):
                name = self.dynsyms[sym_idx]["name"]
            classic = (rtype == jump_slot) and bool(name)
            out.append({
                "plt_index": i if classic else None,
                "got": hx(r_offset),
                "plt": hx(plt_base + (i + 1) * stride) if (plt_base and classic) else "?",
                "plt_sec": hx(pltsec["addr"] + (i + 1) * stride) if (pltsec and classic) else None,
                "symbol": name or "<sym_idx %d>" % sym_idx,
                "reloc": RELOC_NAMES.get(self.e_machine, {}).get(rtype, "type_%d" % rtype),
                "kind": "irelative" if rtype == irel else ("jump_slot" if classic else "other"),
            })
        return {"source": "DT_JMPREL" if jmprel is not None else "节表 .rela/.rel.plt",
                "count": len(out), "slots": out, "note": self._plt_note(out, plt_base)}

    @staticmethod
    def _plt_note(slots, plt_base):
        if not slots:
            return "未找到 PLT 重定位"
        odd = [s for s in slots if s["kind"] != "jump_slot"]
        if odd:
            return ("%d 项不是经典 JUMP_SLOT（IRELATIVE/RELATIVE）→ 该表不是纯 PLT 表，那些序号记 ?；"
                    "常见于 -z now + ifunc 或静态链的 .rela.iplt" % len(odd))
        if plt_base is None:
            return "无 .plt 节：序号只能按 rela 顺序编号，入口地址记 ?"
        return "序号=rela.plt 下标，入口 = .plt + (i+1)*16（GNU ld 布局）；-fcf-protection 时实际跳 .plt.sec"


# ------------------------------------------------------------------ 保护面

def analyze_protections(e: Elf):
    ev, prot = [], {}
    stack_p = next((p for p in e.phdrs if p["type"] == PT_GNU_STACK), None)
    if stack_p is None:
        prot["nx"] = None
        ev.append("无 PT_GNU_STACK：老链接器，NX 状态不可静态判定（按内核默认 RW 不可执行处理，实测为准）")
    else:
        prot["nx"] = not (stack_p["flags"] & PF_X)
        ev.append("PT_GNU_STACK flags=%s%s%s → %s" % (
            "R" if stack_p["flags"] & PF_R else "-", "W" if stack_p["flags"] & PF_W else "-",
            "X" if stack_p["flags"] & PF_X else "-",
            "栈不可执行（NX 生效）" if prot["nx"] else "栈可执行（NX 关闭，可 shellcode）"))

    relro_p = next((p for p in e.phdrs if p["type"] == PT_GNU_RELRO), None)
    flags = e.dyn.get(DT_FLAGS, 0)
    flags1 = e.dyn.get(DT_FLAGS_1, 0)
    bind_now = (DT_BIND_NOW in e.dyn) or bool(flags & DF_BIND_NOW) or bool(flags1 & DF_1_NOW)
    if relro_p is None:
        prot["relro"] = "none"
        ev.append("无 PT_GNU_RELRO → RELRO 关闭，.got 可写（改 GOT 拿执行流）")
    elif bind_now:
        prot["relro"] = "full"
        ev.append("PT_GNU_RELRO + DT_BIND_NOW/DF_BIND_NOW/%s → full RELRO（.got.plt 只读）"
                  % ("DF_1_NOW" if flags1 & DF_1_NOW else "-"))
    else:
        prot["relro"] = "partial"
        ev.append("PT_GNU_RELRO 无 BIND_NOW → partial RELRO（.got.plt 仍可写）")

    prot["pie"] = e.e_type == 3
    prot["type"] = E_TYPE.get(e.e_type, hex(e.e_type))
    if e.e_type == 3:
        ev.append("e_type=ET_DYN%s → PIE（基址随机；所有地址按 RVA 记账）"
                  % (" + PT_INTERP 可执行" if e.interp() else "，无 PT_INTERP 更像共享库"))
    else:
        ev.append("e_type=%s → 地址固定" % E_TYPE.get(e.e_type, hex(e.e_type)))

    names = [s["name"] for s in e.dynsyms if s["name"]] + [s["name"] for s in e.syms if s["name"]]
    canary_syms = [n for n in names if n in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local")]
    prot["canary"] = bool(canary_syms)
    if canary_syms:
        ev.append("符号含 %s → 栈保护开启（溢出要在 canary 之前处理：泄露 / 单字节爆破 / 走堆）"
                  % ",".join(sorted(set(canary_syms))))
    else:
        ev.append("无 __stack_chk_fail/__stack_chk_guard 符号 → 未开栈保护（溢出直接到返回地址）")

    chk = sorted({n for n in names if n.endswith("_chk") or n.startswith("__") and n.endswith("_chk")})
    prot["fortify"] = bool(chk)
    if chk:
        ev.append("含 *_chk 符号 %s → FORTIFY_SOURCE（无界函数被换成带 size 的版本，"
                  "但仍受 size 参数是否可信约束）" % ",".join(chk[:6]))

    got = e.section(".got.plt") or e.section(".got")
    prot["got_writable"] = prot["relro"] != "full"
    if got:
        ev.append(".got%s 位于 %s（size=%s，%s）" % (
            ".plt" if e.section(".got.plt") else "", hx(got["addr"]), hx(got["size"]),
            "可写" if prot["got_writable"] else "只读"))
    prot["evidence"] = ev
    return prot


# ------------------------------------------------------------------ 导入 / seccomp

def analyze_imports(e: Elf):
    plt = e.plt_relocs()
    slots = plt["slots"] if plt else []
    by_sym = {}
    for s in slots:
        by_sym.setdefault(s["symbol"], s)
    und = {s["name"]: s["und"] for s in e.dynsyms if s["name"]}
    dangers, others = [], []
    for sym in sorted({s["name"] for s in e.dynsyms if s["name"]}):
        meta = DANGER.get(sym)
        if meta is None:
            continue
        slot = by_sym.get(sym)
        dangers.append({
            "symbol": sym, "category": meta[0], "note": meta[1],
            "und": und.get(sym, True),
            "plt_index": slot["plt_index"] if slot and slot["plt_index"] is not None else "?",
            "plt": slot["plt"] if slot else "?",
            "got": slot["got"] if slot else "?",
            "nplt_reason": None if slot else "未在 .rela.plt 出现：可能被内联/静态链接，或只经 GOT 取址",
        })
    for sym in sorted({s["name"] for s in e.dynsyms if s["name"]}):
        if sym in DANGER:
            continue
        slot = by_sym.get(sym)
        others.append({"symbol": sym,
                       "plt_index": slot["plt_index"] if slot and slot["plt_index"] is not None else "?",
                       "plt": slot["plt"] if slot else "?"})
    dangers.sort(key=lambda d: (d["category"], d["plt_index"] if isinstance(d["plt_index"], int) else 1 << 30, d["symbol"]))
    # 全字符串符号里搜危险名（静态链接时 dynsym 为空）
    if not dangers:
        pat = {s["name"] for s in e.syms if s["name"]}
        hit = sorted(pat & set(DANGER))
        for sym in hit:
            dangers.append({"symbol": sym, "category": DANGER[sym][0], "note": DANGER[sym][1],
                            "und": False, "plt_index": "?", "plt": "?", "got": "?",
                            "nplt_reason": "静态符号（.symtab 命中），无 PLT 项"})
    return {"plt": plt, "dangers": dangers, "others": others,
            "dynsym_count": len([s for s in e.dynsyms if s["name"]]),
            "symtab_count": len([s for s in e.syms if s["name"]])}


def scan_strings(e: Elf, tokens, minlen=5, cap=4 * 1024 * 1024):
    """在已分配的非执行 PROGBITS 节里抽可打印串，再按 token 匹配。"""
    regions = []
    for s in e.shdrs:
        if s["type"] != SHT_PROGBITS or not (s["flags"] & SHF_ALLOC):
            continue
        if s["flags"] & SHF_EXECINSTR:
            continue
        if s["size"] == 0:
            continue
        regions.append((s["name"] or "?", s["offset"], min(s["size"], cap)))
    if not regions:
        regions = [("<whole-file>", 0, min(len(e.blob), cap))]
    hits, bag = [], []
    low_tokens = [(t, t.lower()) for t in tokens]
    for name, off, size in regions:
        data = e.blob[off:off + size]
        cur, start = bytearray(), 0
        for i, b in enumerate(data + b"\x00"):
            if 32 <= b < 127:
                if not cur:
                    start = i
                cur.append(b)
                continue
            if len(cur) >= minlen:
                text = cur.decode("latin-1")
                bag.append((name, text))
            cur = bytearray()
        del start
    for name, text in bag:
        low = text.lower()
        for tok, lowtok in low_tokens:
            if lowtok in low:
                hits.append({"token": tok, "where": "string", "section": name, "text": text[:96]})
                break
    return hits


def analyze_seccomp(e: Elf, imports):
    hits = []
    names = {s["name"] for s in e.dynsyms if s["name"]} | {s["name"] for s in e.syms if s["name"]}
    for sym in sorted(names):
        if any(t.lower() in sym.lower() for t in ("seccomp", "prctl")):
            hits.append({"token": sym, "where": "symbol", "text": "导入/定义符号 %s" % sym})
    for lib in e.needed():
        if "seccomp" in lib.lower():
            hits.append({"token": "libseccomp", "where": "needed", "text": lib})
    for h in scan_strings(e, SECCOMP_TOKENS, minlen=6):
        if any(k in h["text"].lower() for k in ("seccomp", "scmp_act", "secComp".lower(), "pr_set_seccomp")):
            hits.append(h)
    seen, uniq = set(), []
    for h in hits:
        key = (h["token"], h["text"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(h)
    has_prctl_only = bool(uniq) and all(h["where"] == "symbol" and "prctl" in h["text"].lower() for h in uniq)
    if any(h["where"] in ("needed", "string") for h in uniq) or any("seccomp" in h["token"].lower() for h in uniq):
        verdict = "present"
        advice = ("确认过滤器内容：`seccomp-tools dump ./bin`（或 gdb 里 break seccomp_load 后 dump BPF）；"
                  "只放行 open/read/write → 走 ORW，放行 execve → 可直接拿 shell")
    elif has_prctl_only:
        verdict = "prctl-only"
        advice = ("只看到 prctl 符号：prctl 有 40+ 用途，不能就此认定有 seccomp；"
                  "在反编译里找 PR_SET_SECCOMP(22) / PR_SET_NO_NEW_PRIVS(38) 的常量调用再定")
    else:
        verdict = "absent"
        advice = "无 seccomp 痕迹 → 优先直接 system('/bin/sh') 或 execve，省掉 ORW 链"
    return {"verdict": verdict, "hits": uniq[:16], "advice": advice}


# ------------------------------------------------------------------ 动作建议

def next_actions(e: Elf, prot, imports, seccomp):
    act = []
    path = e.path
    act.append("checksec --file='%s'（与本文判定交叉验证；sh 里没有就 `pip install pwntools` 后用 "
               "`pwn checksec`）" % path)
    act.append("readelf -W -l -S -d '%s' | head -80  # 手工复核 PT_GNU_STACK / RELRO / BIND_NOW" % path)
    dl = [d for d in imports["dangers"] if d["category"] in ("stack", "fmt")]
    if dl:
        first = dl[0]["symbol"]
        act.append("反编译里搜 '%s' 的调用点：get_xrefs_to(符号EA) → decompile_function(调用者)，"
                   "把「输入源→长度→拷贝点→覆盖目标」四段都写成地址表达式" % first)
    if prot["canary"]:
        act.append("canary 在：先找泄露源（printf/puts 打印栈、read 多读一字节）或 fork 型服务"
                   "做单字节爆破（每轮 256 次，撞 \\x00 收尾）")
    if prot["pie"]:
        act.append("PIE：先要一个基址泄露（未初始化栈变量 / 格式化字符串 / 部分覆盖低 12 位），"
                   "拿到 libc 基址后再算 one_gadget")
    if prot["relro"] == "partial":
        act.append("partial RELRO：.got.plt 可写 → 优先考虑「任意写」转「改 GOT 为 system/one_gadget」")
    if seccomp["verdict"] != "absent":
        act.append("seccomp 线索存在：`seccomp-tools dump ./%s` 或 gdb `break seccomp_load` 后 dump BPF，"
                   "再决定 ORW 还是 shell" % os.path.basename(path))
    act.append("cyclic 200 | ./%s   # 等价：python3 -c \"from pwn import *;import sys;"
               "sys.stdout.buffer.write(cyclic(200))\" | ./%s" % (os.path.basename(path), os.path.basename(path)))
    act.append("python3 scripts/helper.py gen-crash --arch %s --offset OFFSET --out poc.py  "
               "# OFFSET 由 cyclic -l $pc 实测，不许估算" % ("x86_64" if e.bits == 64 else "i386"))
    act.append("python3 scripts/helper.py gen-gdb --bin '%s' --offset OFFSET --out t.gdb → "
               "gdb -q -x t.gdb --args '%s'" % (path, path))
    act.append("机器信息补齐：uname -a + lsb_release -a + 目标 libc 的 `strings -a libc.so.6 | grep 'GNU C Library'`"
               "（本地 libc ≠ 远端 libc 时 one_gadget 全废）")
    act.append("setarch -R ./%s  # 关 ASLR 复现（等价 echo 0 > /proc/sys/kernel/randomize_va_space，需 root）"
               % os.path.basename(path))
    return act


# ------------------------------------------------------------------ handoff-prep

def handoff_prep(path: str):
    blob = load_binary(path)
    e = Elf(blob, path)
    prot = analyze_protections(e)
    imports = analyze_imports(e)
    seccomp = analyze_seccomp(e, imports)
    got = e.section(".got.plt") or e.section(".got")
    return {
        "file": path,
        "size": len(blob),
        "sha256": sha256(blob),
        "arch": E_MACHINE.get(e.e_machine, "machine_%d" % e.e_machine),
        "machine_id": e.e_machine,
        "bits": e.bits,
        "endian": e.encoding,
        "elf_class": "ELF64" if e.bits == 64 else "ELF32",
        "osabi": e.osabi,
        "type": prot["type"],
        "pie": prot["pie"],
        "entry": hx(e.e_entry),
        "imagebase": hx(min([p["vaddr"] for p in e.phdrs if p["type"] == PT_LOAD] or [0])),
        "interp": e.interp(),
        "needed": e.needed(),
        "phdrs": [{"name": p["name"], "vaddr": hx(p["vaddr"]), "filesz": hx(p["filesz"]),
                   "flags": p["flags"]} for p in e.phdrs],
        "sections": [{"name": s["name"], "addr": hx(s["addr"]), "size": hx(s["size"]),
                      "type": s["type"]} for s in e.shdrs if s["name"]][:40],
        "protections": {
            "nx": prot["nx"], "pie": prot["pie"], "canary": prot["canary"],
            "relro": prot["relro"], "fortify": prot["fortify"],
            "got_writable": prot["got_writable"],
            "got_addr": hx(got["addr"]) if got else None,
            "evidence": prot["evidence"],
        },
        "imports": {
            "dynsym_count": imports["dynsym_count"], "symtab_count": imports["symtab_count"],
            "dangers": imports["dangers"],
            "others": imports["others"][:60],
            "others_total": len(imports["others"]),
            "plt": {k: v for k, v in (imports["plt"] or {}).items() if k != "slots"},
        },
        "seccomp": seccomp,
        "libc_hint": {"needed": [n for n in e.needed() if "libc" in n or "ld-" in n],
                      "note": "本地 libc 版本用 `ldd ./bin` + `strings libc.so.6 | grep -m1 'GNU C Library'`；"
                              "远端 libc 必须单独取"},
        "next_actions": next_actions(e, prot, imports, seccomp),
    }


# ------------------------------------------------------------------ de Bruijn（与 pwntools cyclic 同序）

def cyclic_pattern(n: int, alphabet: str = "abcdefghijklmnopqrstuvwxyz") -> bytes:
    """standard de Bruijn B(k=26, n=4) 前 n 字节；与 pwntools `cyclic` / pwndbg `cyclic` 一致。"""
    if n <= 0:
        return b""
    k, order = len(alphabet), 4
    a = [0] * (k * order)
    seq = []

    def db(t, p):
        if t > order:
            if order % p == 0:
                seq.extend(a[1:p + 1])
            return
        a[t] = a[t - p]
        db(t + 1, p)
        for j in range(a[t - p] + 1, k):
            a[t] = j
            db(t + 1, t)

    db(1, 1)
    text = "".join(alphabet[i] for i in seq)
    reps = n // len(text) + 1
    return (text * reps)[:n].encode()


def build_payload(arch: str, offset: int, fill, target: str):
    """标记统一用 0xdeadbeef：x86-64 下零扩展成 8 字节 = 规范(unmapped)地址，
    ret 过去触发 #PF 且 $pc 恰好等于 0xdeadbeef，grep 就能判定。
    用 0xdeadbeefdeadbeef 这种非规范值会触发 #GP，$pc 停在 ret 指令上，只能看 [rsp]。"""
    bits = 64 if arch == "x86_64" else 32
    mark = 0xDEADBEEF
    if fill is None:
        head, mode = cyclic_pattern(offset), "cyclic"
    else:
        head, mode = bytes([fill & 0xFF]) * offset, "fill"
    tail = mark.to_bytes(bits // 8, "little")
    return mode, mark, head + tail


POC_TMPL = '''#!/usr/bin/env python3
"""gen-crash: 最小崩溃 PoC —— arch=@ARCH@ offset=@OFFSET@ mode=@MODE@ target=@TARGET@

构造: 前 @OFFSET@ 字节填 @MODE@，紧跟 @WORD@ 字节返回地址标记 @MARK@。
判读: 进程 SIGSEGV，$pc == @MARK@ → 偏移 @OFFSET@ 精确命中 return address。
      标记是「零扩展的规范地址」：x86-64 下写成 8 字节 0x00000000deadbeef，ret 过去触发 #PF，
      $pc 就是 0xdeadbeef；若换成 0xdeadbeefdeadbeef 这种非规范值，ret 触发 #GP、$pc 停在 ret 上，
      只能靠 x/gx $rsp 看 [rsp] 是否等于标记。
      $pc 是别的东西但 stack 里出现标记 → 命中的是栈指针槽，改 --target rsp 复核。
"""
import sys

try:
    from pwn import ELF, context, cyclic, log, p32, p64, process
except ImportError:
    sys.exit("[gen-crash] 需要 pwntools: python -m pip install pwntools")

ARCH = "@ARCH@"
OFFSET = @OFFSET@
MARK = @MARK@
FILL = @FILL@          # None → cyclic；整数 → 该字节重复
TARGET = "@TARGET@"
BIN = "@BIN@"


def build(offset=OFFSET, fill=FILL):
    head = cyclic(offset) if fill is None else bytes([fill & 0xFF]) * offset
    return head + (p64(MARK) if ARCH == "x86_64" else p32(MARK))


def main():
    context.arch = "amd64" if ARCH == "x86_64" else "i386"
    context.log_level = "info"
    payload = build()
    log.info("payload=%d offset=%d mark=%#x target=%s", len(payload), OFFSET, MARK, TARGET)
    io = process(BIN)
    io.send(payload)
    try:
        io.shutdown("send")
    except Exception:
        pass
    out = io.recvall(timeout=2) or b""
    if out:
        sys.stdout.write(out.decode("latin-1", "replace"))
    log.info("exit=%s  拿到 core 后: gdb -q %s core -ex 'info registers rip rsp' -ex 'cyclic -l $pc'",
             io.poll(), BIN)


if __name__ == "__main__":
    main()
'''


GDB_TMPL = '''# gen-gdb: @BIN@  expected offset=@OFFSET@  （由 helper.py gen-gdb 生成）
set pagination off
set confirm off
set disable-randomization on
set width 0

python
import gdb
for _c in ("set logging overwrite on", "set logging file @LOG@", "set logging enabled on"):
    try:
        gdb.execute(_c)
    except gdb.error as _e:
        print("[gen-gdb] %s -> %s" % (_c, _e))
end

file @BIN@

# ---- 1. 灌最小 PoC（poc.bin 由 gen-crash --raw 生成；不存在则跳过，不中断脚本） ----
python
import os
import gdb
_poc = "@POC@"
if os.path.exists(_poc):
    try:
        gdb.execute("run < %s" % _poc)
    except gdb.error as _e:
        print("[gen-gdb] run 失败: %s" % _e)
else:
    print("[gen-gdb] 缺 %s -> 先跑: python3 scripts/helper.py gen-crash --arch @ARCH@ --offset @OFFSET@ --raw --out %s"
          % (_poc, _poc))
end

# ---- 2. 崩溃现场：RIP 是否等于标记、栈顶 20 行是否含标记 ----
python
import gdb
if gdb.selected_inferior().pid == 0:
    print("[gen-gdb] 没有运行中的进程（PoC 未灌入或程序正常退出），跳过现场 dump")
else:
    for _c in ("info registers rip rsp rbp", "x/20gx $rsp", "bt", "x/8i $pc"):
        try:
            gdb.execute(_c)
        except gdb.error as _e:
            print("[gen-gdb] %s -> %s" % (_c, _e))
end

# ---- 3. 偏移实测：期望反查 == @OFFSET@（pwndbg/gef 提供 cyclic；缺失只提示） ----
python
import gdb
for _c in ("cyclic -l $pc", "cyclic -l $rsp"):
    try:
        gdb.execute(_c)
    except gdb.error as _e:
        print("[gen-gdb] %s 不可用（pwndbg/gef 未加载）: %s" % (_c, _e))
end

# ---- 4. 手工退路：把 $pc 的低 4 字节在 pattern 里定位 ----
python
import gdb
try:
    _v = int(gdb.parse_and_eval("$pc")) & 0xFFFFFFFF
    print("[gen-gdb] $pc 低32位 = 0x%08x -> python: pattern.index(p32(0x%08x))" % (_v, _v))
except gdb.error as _e:
    print("[gen-gdb] 读 $pc 失败: %s" % _e)
end
'''


def gen_crash(arch, offset, fill, target, out, raw, bin_path):
    if arch not in ("x86_64", "i386"):
        raise HelperError("--arch 只支持 x86_64 / i386，收到: %s" % arch)
    if offset < 1:
        raise HelperError("--offset 必须 ≥ 1，收到: %d" % offset)
    if target not in ("rip", "rsp"):
        raise HelperError("--target 只支持 rip / rsp，收到: %s" % target)
    mode, mark, payload = build_payload(arch, offset, fill, target)
    word = 8 if arch == "x86_64" else 4
    res = {"arch": arch, "offset": offset, "target": target, "mode": mode,
           "fill": None if fill is None else "0x%02x" % (fill & 0xFF),
           "word": word, "mark": "0x%x" % mark, "payload_size": len(payload),
           "raw": bool(raw), "written": None}
    if raw:
        default_name = "poc.bin"
        res["default_out"] = default_name
        if out:
            with open(out, "wb") as fh:
                fh.write(payload)
            res["written"] = out
        else:
            res["hex"] = payload.hex()
            res["note"] = "未给 --out：hex 在 JSON 的 hex 字段；二进制落地请写 --out %s" % default_name
        return res
    default_name = "poc_crash.py"
    code = (POC_TMPL
            .replace("@ARCH@", arch).replace("@OFFSET@", str(offset))
            .replace("@MODE@", mode).replace("@TARGET@", target)
            .replace("@WORD@", str(word)).replace("@MARK@", "0x%x" % mark)
            .replace("@FILL@", "None" if fill is None else "0x%02x" % (fill & 0xFF))
            .replace("@BIN@", bin_path or "./vuln"))
    res["default_out"] = default_name
    res["code"] = code
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(code)
        res["written"] = out
    return res


def gen_gdb(bin_path, offset, out, poc, arch, log):
    if not os.path.exists(localize_path(bin_path)):
        raise HelperError("文件不存在: %s" % bin_path)
    text = (GDB_TMPL
            .replace("@BIN@", bin_path).replace("@OFFSET@", str(offset))
            .replace("@POC@", poc).replace("@ARCH@", arch)
            .replace("@LOG@", log))
    res = {"bin": bin_path, "offset": offset, "poc": poc, "arch": arch,
           "default_out": "t.gdb", "code": text, "written": None}
    if not bin_path.lower().endswith((".exe", ".dll")):
        try:
            Elf(load_binary(bin_path), bin_path)
        except HelperError as exc:
            res["warn"] = "目标不是 ELF（%s），gdb 仍能跑但 checksec/保护面判定无效" % exc
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        res["written"] = out
    return res


# ------------------------------------------------------------------ CLI

def emit_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_prep(ns):
    r = handoff_prep(ns.elf)
    if ns.json:
        emit_json(r)
        return 0
    p = r["protections"]
    print("file    : %s  (%d bytes, sha256 %s)" % (r["file"], r["size"], r["sha256"][:16]))
    print("elf     : %s %s %s  type=%s%s  entry=%s  base=%s"
          % (r["elf_class"], r["arch"], r["endian"], r["type"],
             "(PIE)" if r["pie"] else "", r["entry"], r["imagebase"]))
    if r["interp"]:
        print("interp  : %s" % r["interp"])
    if r["needed"]:
        print("needed  : %s" % ", ".join(r["needed"]))
    print("protect : NX=%s  PIE=%s  Canary=%s  RELRO=%s  FORTIFY=%s  GOT=%s"
          % ({True: "on", False: "off", None: "?"}[p["nx"]], "on" if p["pie"] else "off",
             "on" if p["canary"] else "off", p["relro"],
             "on" if p["fortify"] else "off",
             ("可写 @%s" % p["got_addr"]) if p["got_writable"] else "只读"))
    for ev in p["evidence"]:
        print("  ev    : %s" % ev)
    dl = r["imports"]["dangers"]
    print("imports : %d 个危险导入 / dynsym %d 个符号 / plt 重定位 %s 项"
          % (len(dl), r["imports"]["dynsym_count"], r["imports"]["plt"].get("count", "?")))
    for d in dl:
        print("  plt#%-4s %-16s %-9s %-10s %s"
              % (d["plt_index"], d["symbol"], d["category"], d["plt"], d["note"]))
    if r["imports"]["others"]:
        print("  other  : %s%s" % (", ".join(o["symbol"] for o in r["imports"]["others"][:18]),
                                   " ..." if r["imports"]["others_total"] > 18 else ""))
    sc = r["seccomp"]
    print("seccomp : %s" % sc["verdict"])
    for h in sc["hits"][:6]:
        print("  hit    : [%s] %s" % (h["where"], h["text"][:88]))
    print("  advice : %s" % sc["advice"])
    print("next actions:")
    for a in r["next_actions"]:
        print("  -> %s" % a)
    return 0


def cmd_crash(ns):
    r = gen_crash(ns.arch, ns.offset, ns.fill, ns.target, ns.out, ns.raw, ns.bin)
    if ns.json:
        emit_json(r)
        return 0
    if ns.raw:
        if r["written"]:
            print("[ok] 裸字节 %d bytes → %s" % (r["payload_size"], r["written"]))
        else:
            print(r["hex"])
            print("# 默认文件名（--out 省略）: %s" % r["default_out"])
        return 0
    if r["written"]:
        print("[ok] PoC → %s  (%d bytes, offset=%d, %s, target=%s)"
              % (r["written"], r["payload_size"], r["offset"], r["mode"], r["target"]))
    else:
        sys.stdout.write(r["code"])
        print("# 默认文件名（--out 省略）: %s" % r["default_out"])
    return 0


def cmd_gdb(ns):
    r = gen_gdb(ns.bin, ns.offset, ns.out, ns.poc, ns.arch, ns.log)
    if ns.json:
        emit_json(r)
        return 0
    if r["written"]:
        print("[ok] gdb 脚本 → %s  (expected offset=%d, poc=%s)" % (r["written"], r["offset"], r["poc"]))
        print("     用法: gdb -q -x %s --args %s" % (r["written"], r["bin"]))
    else:
        sys.stdout.write(r["code"])
        print("# 默认文件名（--out 省略）: %s" % r["default_out"])
    if r.get("warn"):
        print("[warn] %s" % r["warn"], file=sys.stderr)
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-to-pwn-handoff：ELF 保护面取证 + 最小崩溃 PoC + gdb 偏移实测脚本",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py handoff-prep ./vuln --json\n"
               "  helper.py gen-crash --arch x86_64 --offset 72 --out poc.py\n"
               "  helper.py gen-gdb --bin ./vuln --offset 72 --out t.gdb")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("handoff-prep", help="ELF 头/保护面/危险导入/seccomp 取证")
    p.add_argument("elf")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_prep)

    p = sub.add_parser("gen-crash", help="生成 pwntools 最小崩溃 PoC（--raw 出裸字节）")
    p.add_argument("--arch", default="x86_64", choices=["x86_64", "i386"])
    p.add_argument("--offset", type=lambda s: int(s, 0), required=True, help="实测偏移（cyclic -l 得出）")
    p.add_argument("--fill", type=lambda s: int(s, 0), default=None, help="填充字节，如 0x41；省略=cyclic")
    p.add_argument("--target", default="rip", choices=["rip", "rsp"])
    p.add_argument("--bin", default="./vuln", help="写进 PoC 的目标路径")
    p.add_argument("--out", default=None)
    p.add_argument("--raw", action="store_true", help="输出裸字节而不是 Python 脚本")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_crash)

    p = sub.add_parser("gen-gdb", help="生成 .gdb 脚本（cyclic -l $pc / info registers / x/20gx $rsp / bt）")
    p.add_argument("--bin", required=True)
    p.add_argument("--offset", type=lambda s: int(s, 0), default=0, help="实测偏移，写进注释作为期望值")
    p.add_argument("--poc", default="poc.bin", help="被灌入的裸 PoC 文件（gen-crash --raw 产出）")
    p.add_argument("--arch", default="x86_64", choices=["x86_64", "i386"])
    p.add_argument("--log", default="t.gdb.log")
    p.add_argument("--out", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gdb)

    ns = ap.parse_args(argv)
    try:
        return ns.func(ns)
    except HelperError as exc:
        print("[错误] %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
