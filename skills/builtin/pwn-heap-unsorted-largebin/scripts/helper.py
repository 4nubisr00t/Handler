#!/usr/bin/env python3
"""pwn-heap-unsorted-largebin 辅助脚本 —— largebin 分档精确复算 / unlink 约束判定 / off-by-null 布局可行性 / overlapping chunk 交叠计算 / pwndbg 堆验证脚本生成（零第三方依赖）。

子命令：
  largebin-index  严格照 glibc malloc.c 的 largebin_index_{64,32,32_big} 复算 bin 号，
                  输出 bin 名 + 该 bin 覆盖的 size 区间（对齐到 MALLOC_ALIGNMENT）+ 区间步长
  unlink          给 P/fd/bk（+ 可选 gdb 观测值）判定 2.23 经典 unlink 与 2.29+ unlink_chunk 的约束，
                  逐条给 pass/fail/unknown 与"缺哪一条"，并给出两条写操作的实际落点
  offbyone        off-by-one / off-by-NULL：size 低字节清 0 后能否与 prev_size 拼上
                  （overlapping chunk 与 House of Einherjar 两种布局的地址/偏移一次算清）
  overlap         两个 chunk 的重叠区间、"能否把一个 chunk 塞进另一个的 user data"、可塞几个
  gdb-script      生成 pwndbg 验证脚本：bins / heap / vis_heap_chunks / x-20gx + fd/bk/prev_size/size 断言
  selftest        内置断言（不读外部文件、输出可 diff）

示例：
  python3 helper.py largebin-index --size 0x420 --bits 64 --json
  python3 helper.py unlink --p 0x5555555592a0 --fd 0x7ffff7fc4be0 --bk 0x7ffff7fc4be0 --bin-addr 0x7ffff7fc4be0 --json
  python3 helper.py offbyone --size 0x121 --prev-size 0x100 --req-size 0x118 --target 0x5555555592a0 --json
  python3 helper.py overlap --a-size 0x110 --b-size 0x200 --a-off 0x0 --json
  python3 helper.py gdb-script --chunk 0x5555555592a0 --chunk 0x5555555593d0 --bin 0x7ffff7fc4be0 --out artifacts/heap_audit.gdb
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

# ------------------------------------------------------------------ 常量

# MALLOC_ALIGNMENT = max(2 * SIZE_SZ, __alignof__(long double))。
# 64 位恒为 0x10；i386 实测 2*4 == 8 → 走 largebin_index_32_big；只有 ABI 把 long double 对齐到 16 的
# 32 位构建才走 largebin_index_32。口径写死成三个 profile，避免"32 位就用 largebin_index_32"的常见错判。
PROFILE = {
    "64":    {"align": 0x10, "minsize": 0x20, "word": 8, "fn": "largebin_index_64"},
    "32":    {"align": 0x10, "minsize": 0x10, "word": 4, "fn": "largebin_index_32"},
    "32big": {"align": 0x08, "minsize": 0x10, "word": 4, "fn": "largebin_index_32_big"},
}

NBINS = 128
NSMALLBINS = 64
BIN_UNSORTED = 1
BIN_LAST = 126

# chunk 头偏移：64 位 size 8 字节、fd/bk 各 8；32 位 size 4 字节、fd/bk 各 4。
CHUNK_OFF = {
    8: {"prev_size": 0x0, "size": 0x8, "fd": 0x10, "bk": 0x18},
    4: {"prev_size": 0x0, "size": 0x4, "fd": 0x8, "bk": 0xC},
}

SIZE_BITS = 0x7  # PREV_INUSE|IS_MMAPPED|NON_MAIN_ARENA 三个低位标志

GLIBC_LABEL = {
    "2.23": "无 tcache；unsorted bin attack 可用；unlink 只有两条双链表检查",
    "2.26": "引入 tcache；unsorted bin attack 仍可用",
    "2.27": "tcache 无 key；unsorted bin attack 仍可用",
    "2.29": "unsorted bin attack 报废（bck->fd != victim 校验）；unlink_chunk 增加 size vs prev_size 校验",
    "2.31": "hooks 仍在，shortcut 路径最短",
    "2.32": "Safe-Linking 上线：fd/bk 写入要先 PROTECT_PTR",
    "2.34": "移除 hook 语义；largebin attack 仍可打 bk_nextsize/fd_nextsize 链",
    "2.35": "largebin attack 的 bk->fd 写法已被 2.30 的补丁封死，只能走 nextsize 链",
    "2.39": "largebin 插入路径的断言更密，落点前先用 bins/heap 复核",
    "2.42": "同上；malloc(): invalid size (unsorted) 与 invalid next size 两类 abort 判定沿用",
}


def profile_of(bits: str):
    key = (bits or "64").strip().lower()
    if key not in PROFILE:
        raise HelperError("--bits 只支持 64 / 32 / 32big，收到 %r" % bits)
    return PROFILE[key], key


class HelperError(Exception):
    """带中文 message 的失败；CLI 层统一转成退出码 2，不打 traceback。"""


# ------------------------------------------------------------------ 通用

def hx(v) -> str:
    if isinstance(v, int):
        return "-0x%x" % (-v) if v < 0 else "0x%x" % v
    return str(v)


def parse_int(text, field="值"):
    """接受 0x.. / 十进制 / 带下划线；None 与空串一律报错，避免 int(None) 直接炸。"""
    if text is None:
        raise HelperError("%s 缺失（先判空再解析）" % field)
    if isinstance(text, int):
        return text
    s = str(text).strip().replace("_", "")
    if not s:
        raise HelperError("%s 是空串" % field)
    try:
        return int(s, 0)
    except ValueError:
        raise HelperError("%s 不是合法整数: %r（支持 0x 前缀）" % (field, text))


def parse_glibc(text) -> tuple:
    """'2.35' / '2.31-0ubuntu9' / '2.42-13' → (major, minor)。"""
    if not text:
        return (2, 35)
    s = str(text).strip().lstrip("glibc-").lstrip("GLIBC-")
    m = re.match(r"^(\d+)(?:\.(\d+))?", s)
    if not m:
        raise HelperError("--glibc 版本串解析失败: %r（要写成 2.31 / 2.35 / 2.42）" % text)
    return (int(m.group(1)), int(m.group(2)) if m.group(2) else 0)


def glibc_at_least(ver: tuple, major: int, minor: int) -> bool:
    return ver >= (major, minor)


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


class ElfHead:
    """只取 gdb-script 需要的那几项：位数/端序/类型/机器。"""

    E_TYPE = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
    E_MACHINE = {0x03: "i386", 0x08: "MIPS", 0x28: "ARM", 0x3E: "x86-64",
                 0xB7: "AArch64", 0xF3: "RISC-V"}

    def __init__(self, blob: bytes, path: str):
        if len(blob) < 0x40 or blob[:4] != b"\x7fELF":
            raise HelperError("不是 ELF（魔数不对）: %s" % path)
        self.path = path
        self.bits = 64 if blob[4] == 2 else 32
        self.endian = "<" if blob[5] != 2 else ">"
        self.type = self.E_TYPE.get(struct.unpack_from(self.endian + "H", blob, 0x10)[0], "?")
        self.machine = self.E_MACHINE.get(struct.unpack_from(self.endian + "H", blob, 0x12)[0],
                                          "machine#%d" % struct.unpack_from(self.endian + "H", blob, 0x12)[0])
        self.pie = self.type == "DYN"


# ------------------------------------------------------------------ largebin 分档（glibc malloc.c 原式）

def largebin_index_64(sz: int) -> int:
    """glibc malloc.c: (((sz >> 6) <= 48) ? 48 + (sz >> 6) : ... )。48 是首档偏移，
    因为 64 位下 0x400 起点对应 sz>>6 == 16，48+16 == 64 正好接在 smallbin 之后。"""
    sz = int(sz)
    if sz >> 6 <= 48:
        return 48 + (sz >> 6)
    if sz >> 9 <= 20:
        return 91 + (sz >> 9)
    if sz >> 12 <= 10:
        return 110 + (sz >> 12)
    if sz >> 15 <= 4:
        return 119 + (sz >> 15)
    if sz >> 18 <= 2:
        return 124 + (sz >> 18)
    return BIN_LAST


def largebin_index_32(sz: int) -> int:
    """32 位、MALLOC_ALIGNMENT == 0x10 的构建：首档 0x200 对应 sz>>6 == 8 → 56+8 == 64。"""
    sz = int(sz)
    if sz >> 6 <= 38:
        return 56 + (sz >> 6)
    if sz >> 9 <= 20:
        return 91 + (sz >> 9)
    if sz >> 12 <= 10:
        return 110 + (sz >> 12)
    if sz >> 15 <= 4:
        return 119 + (sz >> 15)
    if sz >> 18 <= 2:
        return 124 + (sz >> 18)
    return BIN_LAST


def largebin_index_32_big(sz: int) -> int:
    """32 位、MALLOC_ALIGNMENT == 0x8（i386 实测走这条）：首档 0x200 → sz>>6 == 8 → 49+8 == 57？
    不是：49 + (0x200 >> 6) == 49 + 8 == 57 会落在 smallbin 区，所以首档实际是 sz>>6 == 15（0x3C0）
    才进 64。glibc 就是这个形状，照抄别"修正"。"""
    sz = int(sz)
    if sz >> 6 <= 45:
        return 49 + (sz >> 6)
    if sz >> 9 <= 20:
        return 91 + (sz >> 9)
    if sz >> 12 <= 10:
        return 110 + (sz >> 12)
    if sz >> 15 <= 4:
        return 119 + (sz >> 15)
    if sz >> 18 <= 2:
        return 124 + (sz >> 18)
    return BIN_LAST


LARGEBIN_FN = {
    "largebin_index_64": largebin_index_64,
    "largebin_index_32": largebin_index_32,
    "largebin_index_32_big": largebin_index_32_big,
}


def bin_index(sz: int, prof: dict) -> int:
    """完整分档：< 0x10 归 MINSIZE；smallbin 区按 sz>>4（或 >>3）取；其余走 largebin 宏。"""
    sz = int(sz)
    if sz < prof["minsize"]:
        return 0
    small_limit = NSMALLBINS * prof["align"]
    if sz < small_limit:
        return max(2, sz >> (4 if prof["align"] == 0x10 else 3))
    return LARGEBIN_FN[prof["fn"]](sz)


def bin_name(index: int, prof: dict, min_size=None) -> str:
    if index <= 0:
        return "unused(< MINSIZE)"
    if index == BIN_UNSORTED:
        return "unsorted bin"
    if index < NSMALLBINS:
        return "smallbin[%s]" % hx(index * prof["align"])
    if index == NBINS - 1:
        return "unused(last)"
    return "largebin[%s]" % hx(min_size if min_size is not None else 0)


def bin_range(index: int, prof: dict) -> dict:
    """f(sz) 单调非减 → 二分求该 bin 的对齐区间，比枚举快且不会漏边界。
    返回的是对齐值（glibc 里 chunk size 恒为 MALLOC_ALIGNMENT 的倍数），
    upper_exclusive 给未对齐区间的上界，方便和 pwndbg `bins` 的 0x43f 型标注对齐。"""
    align = prof["align"]

    a, b = 0, 1 << 44
    while b - a > align:
        mid = (a + b) // 2
        mid -= mid % align
        if bin_index(mid, prof) >= index:
            b = mid
        else:
            a = mid
    min_size = b - (b % align)
    a, b = 0, 1 << 44
    while b - a > align:
        mid = (a + b) // 2
        mid -= mid % align
        if bin_index(mid, prof) > index:
            b = mid
        else:
            a = mid
    upper = b - (b % align)
    max_size = upper - align
    return {"min_size": min_size, "max_size": max_size, "upper_exclusive": upper,
            "span": max_size - min_size, "step": max_size - min_size,
            "count": (max_size - min_size) // align + 1 if max_size >= min_size else 0}


def smallbin_check(sz: int, prof: dict) -> dict:
    align = prof["align"]
    idx = sz >> (4 if align == 0x10 else 3)
    return {"index": idx, "name": "smallbin[%s]" % hx(idx * align),
            "fits_smallbin": 2 <= idx < NSMALLBINS}


# ------------------------------------------------------------------ unlink 约束

def unlink_verdict(p, fd, bk, glibc="2.35", bits="64", size=None, next_prev_size=None,
                   at_fd_bk=None, at_bk_fd=None, bin_addr=None, system_mem=None,
                   target=None) -> dict:
    prof, key = profile_of(bits)
    off = CHUNK_OFF[prof["word"]]
    ver = parse_glibc(glibc)
    p = parse_int(p, "--p")
    fd = parse_int(fd, "--fd")
    bk = parse_int(bk, "--bk")
    if size is not None:
        size = parse_int(size, "--size")
    if next_prev_size is not None:
        next_prev_size = parse_int(next_prev_size, "--next-prev-size")
    if at_fd_bk is not None:
        at_fd_bk = parse_int(at_fd_bk, "--at-fd-bk")
    if at_bk_fd is not None:
        at_bk_fd = parse_int(at_bk_fd, "--at-bk-fd")
    if bin_addr is not None:
        bin_addr = parse_int(bin_addr, "--bin-addr")
    if target is not None:
        target = parse_int(target, "--target")
    if system_mem is None:
        system_mem = 0x21000
    else:
        system_mem = parse_int(system_mem, "--system-mem")

    checks = []

    def add(name, expr, expected, observed, state, source, note=""):
        checks.append({"check": name, "expr": expr, "expected": expected,
                       "observed": observed, "state": state, "source": source, "note": note})

    # ---- 经典两条（2.23 就有，2.29+ 一字未改）
    bin_single = (bin_addr is not None and fd == bin_addr and bk == bin_addr)
    if at_fd_bk is not None:
        add("FD->bk == P", "*(%s + %s)" % (hx(fd), hx(off["bk"])), hx(p), hx(at_fd_bk),
            "pass" if at_fd_bk == p else "fail", "gdb: x/gx %s" % hx(fd + off["bk"]))
    elif bin_single:
        add("FD->bk == P", "*(%s + %s)" % (hx(fd), hx(off["bk"])), hx(p),
            "bin header（单元素时 header->bk == P）", "pass",
            "bin 链推得", "P 必须是该 bin 的唯一元素：gdb 复核 x/2gx %s 应得 P P"
            % hx(bin_addr + off["fd"]))
    else:
        add("FD->bk == P", "*(%s + %s)" % (hx(fd), hx(off["bk"])), hx(p), None, "unknown",
            "缺观测值", "需要 gdb: x/gx %s" % hx(fd + off["bk"]))

    if at_bk_fd is not None:
        add("BK->fd == P", "*(%s + %s)" % (hx(bk), hx(off["fd"])), hx(p), hx(at_bk_fd),
            "pass" if at_bk_fd == p else "fail", "gdb: x/gx %s" % hx(bk + off["fd"]))
    elif bin_single:
        add("BK->fd == P", "*(%s + %s)" % (hx(bk), hx(off["fd"])), hx(p),
            "bin header（单元素时 header->fd == P）", "pass", "bin 链推得", "")
    else:
        add("BK->fd == P", "*(%s + %s)" % (hx(bk), hx(off["fd"])), hx(p), None, "unknown",
            "缺观测值", "需要 gdb: x/gx %s" % hx(bk + off["fd"]))

    # ---- 2.29+ unlink_chunk 的前置 size 校验
    if glibc_at_least(ver, 2, 29):
        if size is not None and next_prev_size is not None:
            add("chunksize(P) == prev_size(next)", "chunksize(P) vs prev_size(P + chunksize)",
                hx(size & ~SIZE_BITS), hx(next_prev_size),
                "pass" if (size & ~SIZE_BITS) == (next_prev_size & ~SIZE_BITS) else "fail",
                "glibc>=2.29 unlink_chunk", "不等即 malloc_printerr(\"corrupted size vs. prev_size\")")
        else:
            add("chunksize(P) == prev_size(next)", "chunksize(P) vs prev_size(next_chunk(P))",
                "chunksize(P)", None, "skip", "glibc>=2.29 unlink_chunk",
                "缺 --size / --next-prev-size，本条未参与判定；House of Einherjar 必须让伪造 chunk 的 size == 该 prev_size")
    else:
        add("chunksize(P) == prev_size(next)", "—", "该版本无此校验", None, "pass",
            "glibc<=2.27", "2.23/2.26/2.27 不校验，size 只要自洽即可")

    # ---- size 合规性（_int_free 的路径检查）
    if size is not None:
        stripped = size & ~SIZE_BITS
        ok_min = stripped >= prof["minsize"]
        ok_align = stripped % prof["align"] == 0
        ok_mem = stripped <= system_mem
        add("size 合规（MINSIZE/对齐/system_mem）",
            "size & ~0x7 in [MINSIZE, system_mem] 且对齐",
            ">= %s, %% %s == 0, <= %s" % (hx(prof["minsize"]), hx(prof["align"]), hx(system_mem)),
            hx(stripped), "pass" if (ok_min and ok_align and ok_mem) else "fail",
            "_int_free", "" if ok_align else "size 未对齐 → malloc(): unaligned chunk / 直接 abort")

    # ---- 两条写操作的实际落点
    effects = [
        {"where": hx(fd + off["bk"]), "value": hx(bk),
         "expr": "FD->bk = BK  →  *(%s) = %s" % (hx(fd + off["bk"]), hx(bk))},
        {"where": hx(bk + off["fd"]), "value": hx(fd),
         "expr": "BK->fd = FD  →  *(%s) = %s" % (hx(bk + off["fd"]), hx(fd))},
    ]
    arb = None
    if target is not None:
        arb = {"target": hx(target), "need_fd": hx(target - off["bk"]),
               "then_write": hx(bk),
               "expr": "令 fd = target - %s，unlink 后 *(target) = bk；同时 bk 必须满足 bk->fd == P"
                       % hx(off["bk"])}

    fails = [c for c in checks if c["state"] == "fail"]
    unknowns = [c for c in checks if c["state"] == "unknown"]
    skips = [c for c in checks if c["state"] == "skip"]
    if fails:
        verdict, rc = "不能过", 1
    elif unknowns:
        verdict, rc = "缺观测值（判不了）", 1
    elif skips:
        verdict, rc = "能过（size 校验未参与）", 0
    else:
        verdict, rc = "能过", 0
    return {
        "glibc": "%d.%d" % ver, "glibc_note": GLIBC_LABEL.get("%d.%d" % ver, "未收录，按键位推断"),
        "bits": key, "chunk_off": {k: hx(v) for k, v in off.items()},
        "P": hx(p), "fd": hx(fd), "bk": hx(bk),
        "bin_single_element": bin_single,
        "checks": checks, "verdict": verdict, "rc": rc,
        "missing": [c["check"] for c in unknowns],
        "skipped": [c["check"] for c in skips],
        "failed": [c["check"] for c in fails],
        "write_effects": effects, "arbitrary_write": arb,
        "next": ("能过就落 P->fd/P->bk 两个槽位；2.29+ 还要保证 P 的 size 与 next 的 prev_size 一致"
                 if not fails else "先补上 failed 里那几条，再谈布局"),
    }


# ------------------------------------------------------------------ off-by-one / off-by-NULL

def offbyone_plan(size, prev_size, req_size=None, write_len=None, target=None,
                  bits="64", glibc="2.35", mode="both", prev_chunk_size=None) -> dict:
    prof, key = profile_of(bits)
    ver = parse_glibc(glibc)
    align = prof["align"]
    size = parse_int(size, "--size")
    prev_size = parse_int(prev_size, "--prev-size")
    if target is not None:
        target = parse_int(target, "--target")
    if req_size is not None:
        req_size = parse_int(req_size, "--req-size")
    if write_len is not None:
        write_len = parse_int(write_len, "--write-len")
    if prev_chunk_size is not None:
        prev_chunk_size = parse_int(prev_chunk_size, "--prev-chunk-size")

    clipped = size & ~0xFF
    drop = size - clipped
    used = size & ~SIZE_BITS

    checks = []

    def add(name, ok, detail, source="malloc 布局", state=None):
        checks.append({"check": name, "state": state if state else ("pass" if ok else "fail"),
                       "detail": detail, "source": source})

    add("size 的低字节可清", (size & 0xFF) != 0,
        "size & 0xff = %s；为 0 时 off-by-NULL 不改变任何东西" % hx(size & 0xFF))
    add("清 0 后仍是合法 chunk size", clipped >= prof["minsize"] and clipped % align == 0,
        "%s & ~0xff = %s（MINSIZE %s，对齐 %s）"
        % (hx(size), hx(clipped), hx(prof["minsize"]), hx(align)))
    add("清 0 真的缩小了", used - clipped >= 2 * align,
        "有效 size %s → %s，丢 %s；丢不够两个 chunk 头的空间就没有可用的重叠区"
        % (hx(used), hx(clipped), hx(used - clipped)))
    add("prev_size 自身合法", prev_size >= prof["minsize"] and prev_size % align == 0,
        "prev_size = %s（MINSIZE %s，对齐 %s）"
        % (hx(prev_size), hx(prof["minsize"]), hx(align)))

    # 清掉低字节必然把 PREV_INUSE 一起清掉：glibc 从此相信 victim 的前一块是空闲的，
    # 于是 victim 的 prev_size 会被当成"前块大小"参与 backward consolidation。
    # 所以 prev_size 必须说清是哪种身份：伪造 chunk 的 size，还是真实前块的 size。
    if mode in ("einherjar", "both"):
        if prev_chunk_size is not None:
            add("prev_size == 前块真实 size", (prev_chunk_size & ~SIZE_BITS) == (prev_size & ~SIZE_BITS),
                "前块（将被 free 进 unsorted 的那块）size = %s，victim 的 prev_size = %s；"
                "2.29+ 的 `chunksize(p) != prevsize → corrupted size vs. prev_size while consolidating` "
                "就是比这两个数" % (hx(prev_chunk_size & ~SIZE_BITS), hx(prev_size)), "glibc>=2.29 _int_free")
        else:
            add("prev_size == 前块真实 size", True,
                "未给 --prev-chunk-size：请保证 victim 的 prev_size 等于前块（伪造成真）的 size；"
                "差一字节就会 abort", "glibc>=2.29 _int_free", state="skip")
    if mode in ("overlap", "both"):
        add("伪造 next 的 prev_size == 截断值", (prev_size & ~SIZE_BITS) == clipped,
            "shrink 路线：victim 之后的 chunk 头被搬到 victim+%s，它读到的 prev_size 必须等于 %s；"
            "这里给的是 %s" % (hx(clipped), hx(clipped), hx(prev_size)),
            "shrink 布局", state=("pass" if (prev_size & ~SIZE_BITS) == clipped else
                                  ("fail" if mode == "overlap" else "unknown")))
    if target is not None:
        bad = (prev_size > target)
        add("prev_size 能回退到真实可写区", not bad,
            "伪造 chunk 落在 %s；越过堆起点会在 unlink 前就崩" % hx(target - prev_size))
        add("伪造 chunk 16 对齐", (target - prev_size) % align == 0,
            "%s %% %s = %s" % (hx(target - prev_size), hx(align), hx((target - prev_size) % align)))
    else:
        add("prev_size 能回退到真实可写区", True, "未给 --target：用 P - prev_size 自行核算",
            "布局", state="unknown")

    add("0x100 对齐（承接伪造 chunk 的前提）", clipped % 0x100 == 0,
        "clipped = %s，%% 0x100 = %s；go/rust 风格题型靠这一步把相邻 chunk 的 size 低字节清 0 后再对齐 0x100"
        % (hx(clipped), hx(clipped % 0x100)), "题型经验")

    write_offset = None
    if req_size is not None:
        need = req_size + 1
        write_offset = req_size
        add("写入长度够到 size 字段低字节", write_len is None or write_len >= need,
            "源 chunk 申请 %s → user %s 字节，NUL 落在 user+%s；需要写 %s 字节（含 NUL），实给 %s"
            % (hx(req_size), hx(req_size), hx(req_size), hx(need),
               "未指定（按需写）" if write_len is None else hx(write_len)), "布局",
            state=None if write_len is not None else "unknown")
    else:
        add("写入长度够到 size 字段低字节", True, "未给 --req-size：需要的写入量 = 源 chunk 的 user 长度 + 1",
            "布局", state="unknown")

    # 两种布局的地址算术：overlap 走"之后"，Einherjar 走"之前"
    overlap_next = None
    if target is not None and mode in ("overlap", "both"):
        overlap_next = {
            "fake_next_chunk": hx(target + clipped),
            "note": "清 0 后 glibc 认为 victim 只有 %s，紧随其后的 chunk 头被搬到 %s → 与 victim 尾部重叠 %s 字节"
                    % (hx(clipped), hx(target + clipped), hx(used - clipped)),
        }
    einherjar = None
    if target is not None and mode in ("einherjar", "both"):
        einherjar = {
            "fake_chunk": hx(target - prev_size),
            "fake_size_slot": hx(target - prev_size + prof["word"]),
            "consolidate_to": hx(target - prev_size),
            "note": "victim 的 prev_size 填 %s（= 前块真实 size 或伪造 chunk 的 size），清掉 PREV_INUSE → "
                    "free(victim) 时向后合并到 %s" % (hx(prev_size), hx(target - prev_size)),
        }
    fails = [c for c in checks if c["state"] == "fail"]
    unknowns = [c for c in checks if c["state"] == "unknown"]
    skips = [c for c in checks if c["state"] == "skip"]
    feasible = not fails
    rc = 0 if feasible and not unknowns else 1
    verdict = "可行" if feasible and not unknowns else ("有硬约束不满足" if fails else "可行但缺参数")
    if mode == "einherjar":
        layout = [
            "1) 溢出源 chunk 紧贴 victim 之前，申请 %s 字节并多写 1 个 \\x00（写满 user 长度 + 1）"
            % (hx(req_size) if req_size is not None else "req-size"),
            "2) victim 的 size 写成 %s：低字节 %s 被清 → %s，PREV_INUSE 一起没了"
            % (hx(size), hx(size & 0xFF), hx(clipped)),
            "3) victim 的 prev_size 槽写成 %s —— 必须等于将被 free 的前块真实 size（或伪造 chunk 的 size）"
            % hx(prev_size),
            "4) 先 free 前块，让它落进 unsorted 且为单元素（fd == bk == unsorted header），"
            "unlink 的两条双链表校验才自动成立",
            "5) 再 free(victim)：`!prev_inuse` → prevsize 与 chunksize(前块) 相等 → unlink_chunk 通过 → 向前合并",
            "6) malloc 把合并后的块重新拿回来，就得到一块跨越 victim 的 chunk（与仍在用的指针重叠）",
        ]
    else:
        layout = [
            "1) 溢出源 chunk 紧贴 victim 之前，申请 %s 字节并多写 1 个 \\x00"
            % (hx(req_size) if req_size is not None else "req-size"),
            "2) victim 的 size 写成 %s（低字节 %s，清 0 后 %s）"
            % (hx(size), hx(size & 0xFF), hx(clipped)),
            "3) victim 之后那一块（%s 起）的 prev_size 槽写成 %s，并让它看起来可合并"
            % (hx(target + clipped) if target is not None else "P + clipped", hx(clipped)),
            "4) 伪造 chunk 的 size 必须等于 %s（2.29+ consolidating 校验），fd/bk 先按 unlink 约束摆好"
            % hx(prev_size),
            "5) free(victim) → 合并/重排后，下一次 malloc 就会把重叠区当新 chunk 返回",
        ]
    return {
        "glibc": "%d.%d" % ver, "bits": key, "align": hx(align),
        "mode": mode, "size_raw": hx(size), "clipped": hx(clipped),
        "dropped": hx(drop), "prev_size": hx(prev_size),
        "write_offset": hx(write_offset) if write_offset is not None else None,
        "checks": checks, "verdict": verdict, "feasible": feasible, "rc": rc,
        "missing": [c["check"] for c in unknowns], "failed": [c["check"] for c in fails],
        "skipped": [c["check"] for c in skips],
        "overlap_next": overlap_next, "einherjar": einherjar, "layout": layout,
    }


# ------------------------------------------------------------------ overlapping chunk

def overlap_calc(a_size, b_size, a_off=0, b_off=None, bits="64") -> dict:
    prof, key = profile_of(bits)
    align = prof["align"]
    a_size = parse_int(a_size, "--a-size")
    b_size = parse_int(b_size, "--b-size")
    a_off = parse_int(a_off, "--a-off") if a_off is not None else 0
    if b_off is None:
        b_off = a_off + a_size
    else:
        b_off = parse_int(b_off, "--b-off")

    def user(off, size):
        return (off + align, off + size)

    a_u = user(a_off, a_size)
    b_u = user(b_off, b_size)
    lo = max(a_u[0], b_u[0])
    hi = min(a_u[1], b_u[1])
    overlap_len = max(0, hi - lo)

    # 能否把一个 a_size 的 chunk 完整塞进 B 的 user data：需要 1 个 0x10 头 + a_size - 0x10 的 user
    b_user_len = b_size - align
    need = a_size
    fit = need <= b_user_len
    placements = []
    if fit:
        # 伪造 chunk 头必须 16 对齐；heap 基址 16 对齐 → 相对偏移按 align 取整
        base = b_u[0]
        pad = 0
        while pad + need <= b_user_len:
            placements.append({"fake_chunk_off": hx(b_off + align + pad),
                               "delta_from_b": hx(align + pad),
                               "user_off": hx(b_off + align + pad + align),
                               "slack_after": hx(b_user_len - pad - need)})
            pad += align
            if len(placements) >= 8:
                break
    per_b = b_user_len // a_size if a_size else 0
    covers_fd = overlap_len > 0 and lo <= b_off + CHUNK_OFF[prof["word"]]["fd"] < hi
    covers_bk = overlap_len > 0 and lo <= b_off + CHUNK_OFF[prof["word"]]["bk"] < hi
    notes = []
    if overlap_len == 0:
        notes.append("两 chunk 的 user 区间不相交（%s 与 %s）：要重叠必须靠 off-by-NULL / consolidation "
                     "让后一个 chunk 的头前移" % (hx(a_u[0]) + ".." + hx(a_u[1]),
                                             hx(b_u[0]) + ".." + hx(b_u[1])))
    if covers_fd or covers_bk:
        notes.append("重叠区已覆盖 B 的 %s → 可直接改写 B 的链表指针（不安全 unlink / 任意写前置）"
                     % ("fd" if covers_fd else "bk"))
    if fit:
        notes.append("B 的 user data（%s 字节）能装下 %d 个 %s 的 chunk；首个可用位置在 B+%s"
                     % (hx(b_user_len), per_b, hx(a_size), placements[0]["delta_from_b"] if placements else "?"))
    return {
        "bits": key, "align": hx(align),
        "a": {"chunk": hx(a_off), "size": hx(a_size), "user": [hx(a_u[0]), hx(a_u[1])],
              "user_len": hx(a_size - align)},
        "b": {"chunk": hx(b_off), "size": hx(b_size), "user": [hx(b_u[0]), hx(b_u[1])],
              "user_len": hx(b_user_len)},
        "overlap": {"start": hx(lo) if overlap_len else None, "end": hx(hi) if overlap_len else None,
                    "len": hx(overlap_len), "covers_b_fd": covers_fd, "covers_b_bk": covers_bk},
        "fit_a_in_b": fit, "placements": placements, "chunks_per_b": per_b,
        "notes": notes,
        "verdict": "可重叠" if overlap_len else "需先制造重叠",
        "rc": 0,
    }


# ------------------------------------------------------------------ gdb 脚本生成

GDB_TMPL = """# pwndbg 堆验证脚本（helper.py gdb-script 生成；改参数请重跑生成，别手改）
# 用法: gdb -q ./pwn -x heap_audit.gdb     （或 pwndbg> source heap_audit.gdb）
set pagination off
set confirm off
set height 0
set width 0
set print elements 0
set disassembly-flavor intel
@ELFNOTE@
# ---- 目标事实（生成时写死，用于断言而不是"看一眼"）
set $WORD = @WORD@
set $ALIGN = @ALIGN@
set $BIN = @BIN@
set $ARENA = @ARENA@
set $CHUNKS = {@CHUNKLIST@}

python
import gdb

WORD = int(gdb.parse_and_eval("$WORD"))
ALIGN = int(gdb.parse_and_eval("$ALIGN"))
BIN = int(gdb.parse_and_eval("$BIN"))
ARENA = int(gdb.parse_and_eval("$ARENA"))
CHUNKS = [int(x) for x in str(gdb.parse_and_eval("$CHUNKS")).strip("{}").split(",") if x.strip()]
FAIL = []


def rd(addr, size=None):
    size = size or WORD
    try:
        mem = gdb.selected_inferior().read_memory(int(addr), int(size))
    except gdb.error as exc:
        print("  [!] 读不了 %#x: %s" % (int(addr), exc))
        return None
    return int.from_bytes(mem.tobytes(), "little")


def chunk_view(addr):
    prev = rd(addr, WORD)
    raw = rd(addr + WORD, WORD)
    if raw is None:
        return None
    size = raw & ~0xf
    fd = rd(addr + 2 * WORD, WORD)
    bk = rd(addr + 3 * WORD, WORD)
    return {"addr": addr, "prev_size": prev, "raw_size": raw, "size": size,
             "fd": fd, "bk": bk,
             "prev_inuse": bool(raw & 1), "mmapped": bool(raw & 2), "non_main": bool(raw & 4)}


def chk(tag, cond, detail):
    if cond:
        print("  [PASS] %s  %s" % (tag, detail))
    else:
        print("  [FAIL] %s  %s" % (tag, detail))
        FAIL.append(tag)


def audit():
    print("=== chunk 视图（prev_size / size / fd / bk） ===")
    views = []
    for a in CHUNKS:
        v = chunk_view(a)
        if v is None:
            FAIL.append("read %#x" % a)
            continue
        views.append(v)
        print("  %#x  prev_size=%#018x  raw_size=%#x  size=%#x  P=%d  fd=%#x  bk=%#x"
              % (v["addr"], v["prev_size"] or 0, v["raw_size"], v["size"],
                 v["prev_inuse"], v["fd"] or 0, v["bk"] or 0))
        chk("size_align", v["size"] % ALIGN == 0, "size %#x %% %#x = %#x" % (v["size"], ALIGN, v["size"] % ALIGN))
        chk("size_min", v["size"] >= 2 * WORD, "size %#x >= MINSIZE %#x" % (v["size"], 2 * WORD))
        if v["fd"] and v["bk"]:
            chk("fd_bk_same_bin", v["fd"] == v["bk"],
                "fd=%#x bk=%#x（单元素时两者相等；unsorted 里两指针指向同一个 bin header）"
                % (v["fd"], v["bk"]))
    print("=== 相邻 chunk 的 prev_size 一致性（2.29+ consolidating 校验） ===")
    for i in range(1, len(views)):
        cur, prev = views[i], views[i - 1]
        chk("prev_size_chain", cur["prev_size"] == prev["size"],
            "%#x->prev_size=%#x 应等于 %#x 的 size %#x"
            % (cur["addr"], cur["prev_size"] or 0, prev["addr"], prev["size"]))
    if BIN:
        print("=== unsorted bin header @ %#x ===" % BIN)
        fd = rd(BIN + 2 * WORD, WORD)
        bk = rd(BIN + 3 * WORD, WORD)
        print("  header.fd=%#x  header.bk=%#x" % (fd or 0, bk or 0))
        for v in views:
            chk("in_unsorted", v["fd"] == BIN and v["bk"] == BIN,
                "%#x 的 fd/bk 指向 bin header（唯一元素）" % v["addr"])
        if views and fd is not None:
            chk("bin_fd_points_chunk", any(v["addr"] == fd for v in views),
                "header.fd=%#x 命中已知 chunk 之一" % fd)
    if ARENA:
        print("=== main_arena 线索 ===")
        print("  main_arena 假定 @ %#x；unsorted header = main_arena + 0x60 = %#x"
              % (ARENA, ARENA + 0x60))
        chk("bin_eq_arena60", BIN == ARENA + 0x60, "BIN(%#x) == ARENA+0x60" % BIN)
    print("=== 汇总: %d 条断言失败 ===" % len(FAIL))
    if FAIL:
        print("  " + ", ".join(FAIL))


class HeapAudit(gdb.Command):
    "hea_audit —— 快照校验 fd/bk/prev_size/size，失败条目一次性列出"

    def __init__(self):
        super().__init__("hea_audit", gdb.COMMAND_USER)

    def invoke(self, arg, tty):
        audit()


HeapAudit()
end

# ---- 原生 pwndbg 视图：先看 bins 再看 heap，最后用 x/ 手工复核关键 qword
bins
heap
vis_heap_chunks 16
x/@GXFMT@ $BIN+0x10
x/@GXFMT@ $BIN+0x18
hea_audit
"""


def gdb_script(out=None, chunks=None, bin_addr=None, arena=None, elf=None,
               bits="64", view=None) -> dict:
    prof, key = profile_of(bits)
    addr_list = []
    for c in (chunks or []):
        addr_list.append(parse_int(c, "--chunk"))
    if bin_addr is not None:
        bin_addr = parse_int(bin_addr, "--bin")
    if arena is not None:
        arena = parse_int(arena, "--arena")
    elfnote = ""
    if elf:
        blob = load_binary(elf)
        head = ElfHead(blob, elf)
        elfnote = ("# 目标: %s  %s %d-bit %s   (PIE=%s)\n"
                   % (head.path, head.machine, head.bits, head.type, "yes" if head.pie else "no"))
    gxfmt = "20gx" if prof["word"] == 8 else "20wx"
    if view:
        gxfmt = view
    text = (GDB_TMPL
            .replace("@ELFNOTE@", elfnote.rstrip("\n"))
            .replace("@WORD@", hex(prof["word"]))
            .replace("@ALIGN@", hex(prof["align"]))
            .replace("@BIN@", hex(bin_addr or 0))
            .replace("@ARENA@", hex(arena or 0))
            .replace("@CHUNKLIST@", ",".join(hex(a) for a in addr_list))
            .replace("@GXFMT@", gxfmt))
    res = {"bits": key, "word": hex(prof["word"]), "align": hex(prof["align"]),
           "chunks": [hex(a) for a in addr_list], "bin": hex(bin_addr or 0),
           "arena": hex(arena or 0), "out": None, "default_out": "heap_audit.gdb",
           "code": text}
    if out:
        parent = os.path.dirname(os.path.abspath(out))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        res["out"] = out
    return res


# ------------------------------------------------------------------ 渲染

def emit_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def render_largebin(r):
    print("size    : %s   profile=%s  (MALLOC_ALIGNMENT=%s)" % (r["size"], r["bits"], r["align"]))
    if r["aligned_ok"] is False:
        print("  warn  : size 未对齐到 %s → glibc 真跑时不会出现这个值" % r["align"])
    print("bin     : [%d] %s" % (r["bin_index"], r["bin_name"]))
    print("kind    : %s" % r["kind"])
    if r["range"]:
        rg = r["range"]
        print("range   : %s .. %s   (span %s, step %s, %d 个 size)"
              % (hx(rg["min_size"]), hx(rg["max_size"]), hx(rg["span"]),
                 hx(rg["step"]), rg["count"]))
    print("macro   : %s" % r["macro"])
    print("source  : %s" % r["source"])
    for n in r["notes"]:
        print("  note  : %s" % n)


def render_unlink(r):
    print("glibc   : %s  (%s)" % (r["glibc"], r["glibc_note"]))
    print("P=%s  fd=%s  bk=%s  (chunk fd@%s bk@%s)"
          % (r["P"], r["fd"], r["bk"], r["chunk_off"]["fd"], r["chunk_off"]["bk"]))
    print("checks  :")
    for c in r["checks"]:
        print("  [%-7s] %-38s %s" % (c["state"].upper(), c["check"], c["detail"] if "detail" in c else c["expr"]))
        if c["observed"] is not None:
            print("            期望 %s / 观测 %s" % (c["expected"], c["observed"]))
        if c["note"]:
            print("            %s" % c["note"])
    print("writes  :")
    for w in r["write_effects"]:
        print("  %s" % w["expr"])
    if r["arbitrary_write"]:
        a = r["arbitrary_write"]
        print("arb-write: %s" % a["expr"])
    print("verdict : %s" % r["verdict"])
    if r["missing"]:
        print("missing : %s" % ", ".join(r["missing"]))
    if r["failed"]:
        print("failed  : %s" % ", ".join(r["failed"]))
    print("next    : %s" % r["next"])


def render_offbyone(r):
    print("glibc   : %s   bits=%s align=%s" % (r["glibc"], r["bits"], r["align"]))
    print("size    : %s → %s（丢 %s）  prev_size=%s"
          % (r["size_raw"], r["clipped"], r["dropped"], r["prev_size"]))
    if r["write_offset"]:
        print("write   : NUL 落在 user+%s（源 chunk 申请 %s 时）" % (r["write_offset"], r["write_offset"]))
    print("checks  :")
    for c in r["checks"]:
        print("  [%-7s] %-34s %s" % (c["state"].upper(), c["check"], c["detail"]))
    if r["overlap_next"]:
        print("overlap : fake next chunk @ %s" % r["overlap_next"]["fake_next_chunk"])
        print("          %s" % r["overlap_next"]["note"])
    if r["einherjar"]:
        print("einherj : fake chunk @ %s（size 槽 %s）"
              % (r["einherjar"]["fake_chunk"], r["einherjar"]["fake_size_slot"]))
        print("          %s" % r["einherjar"]["note"])
    print("layout  :")
    for line in r["layout"]:
        print("  %s" % line)
    print("verdict : %s" % r["verdict"])
    if r["failed"]:
        print("failed  : %s" % ", ".join(r["failed"]))
    if r["missing"]:
        print("missing : %s" % ", ".join(r["missing"]))


def render_overlap(r):
    print("A chunk=%s size=%s user=%s..%s (%s)"
          % (r["a"]["chunk"], r["a"]["size"], r["a"]["user"][0], r["a"]["user"][1], r["a"]["user_len"]))
    print("B chunk=%s size=%s user=%s..%s (%s)"
          % (r["b"]["chunk"], r["b"]["size"], r["b"]["user"][0], r["b"]["user"][1], r["b"]["user_len"]))
    ov = r["overlap"]
    if ov["len"] != "0x0":
        print("overlap : %s .. %s   len=%s  covers_b_fd=%s covers_b_bk=%s"
              % (ov["start"], ov["end"], ov["len"], ov["covers_b_fd"], ov["covers_b_bk"]))
    else:
        print("overlap : 无")
    print("fit     : A 塞进 B 的 user data = %s（B 能装 %d 个 A）" % (r["fit_a_in_b"], r["chunks_per_b"]))
    for p in r["placements"]:
        print("  place : fake_chunk=%s (B+%s)  user=%s  剩余 %s"
              % (p["fake_chunk_off"], p["delta_from_b"], p["user_off"], p["slack_after"]))
    for n in r["notes"]:
        print("  note  : %s" % n)
    print("verdict : %s" % r["verdict"])


def render_gdbscript(r):
    if r["out"]:
        print("[ok] pwndbg 脚本 → %s  (%d chunk, bin=%s)"
              % (r["out"], len(r["chunks"]), r["bin"]))
        print("     用法: gdb -q ./pwn -x %s" % r["out"])
    else:
        sys.stdout.write(r["code"])
        print("# 默认文件名（--out 省略）: %s" % r["default_out"])


# ------------------------------------------------------------------ selftest

def selftest() -> dict:
    checks = []

    def eq(name, got, want):
        checks.append({"check": name, "got": got, "want": want, "ok": got == want})

    # 1) largebin_index_64 与 glibc malloc.c 的档位对齐
    eq("lb64(0x400)", largebin_index_64(0x400), 64)
    eq("lb64(0x43f)", largebin_index_64(0x43F), 64)
    eq("lb64(0x440)", largebin_index_64(0x440), 65)
    eq("lb64(0x800)", largebin_index_64(0x800), 80)
    eq("lb64(0xc00)", largebin_index_64(0xC00), 96)
    eq("lb64(0xc40)", largebin_index_64(0xC40), 97)
    eq("lb64(0x1000)", largebin_index_64(0x1000), 99)
    eq("lb64(0x3ff)", bin_index(0x3F0, PROFILE["64"]), 63)
    eq("lb64(huge)", largebin_index_64(1 << 30), 126)
    eq("lb64(0x2000000)", largebin_index_64(0x2000000), 126)
    # 2) 32 位两个 profile 的首档
    eq("lb32(0x200)", largebin_index_32(0x200), 64)
    eq("lb32(0x9c0)", largebin_index_32(0x9C0), 95)
    eq("lb32big(0x3c0)", largebin_index_32_big(0x3C0), 64)
    eq("lb32big(0x3b8)", bin_index(0x3B8, PROFILE["32big"]), 63)
    # 3) 区间反算（对齐值；bin 64 未对齐上界是 0x43f）
    r64 = bin_range(64, PROFILE["64"])
    eq("range64[64].min", r64["min_size"], 0x400)
    eq("range64[64].max", r64["max_size"], 0x430)
    eq("range64[64].upper", r64["upper_exclusive"], 0x440)
    eq("range64[64].span", r64["span"], 0x30)
    r99 = bin_range(99, PROFILE["64"])
    eq("range64[99].contains_0x1000", r99["min_size"] <= 0x1000 <= r99["max_size"], True)
    eq("range32big[64].min", bin_range(64, PROFILE["32big"])["min_size"], 0x3C0)
    # 4) bin 名
    eq("name(1)", bin_name(1, PROFILE["64"]), "unsorted bin")
    eq("name(33)", bin_name(33, PROFILE["64"]), "smallbin[0x210]")
    eq("name(64)", bin_name(64, PROFILE["64"], 0x400), "largebin[0x400]")

    # 5) unlink：bin 单元素 → 两条自动过（size 校验缺输入 → skip，不挡 rc）
    u_ok = unlink_verdict("0x5555555592a0", "0x7ffff7fc4be0", "0x7ffff7fc4be0",
                          glibc="2.35", bin_addr="0x7ffff7fc4be0")
    eq("unlink_bin_single.rc", u_ok["rc"], 0)
    eq("unlink_bin_single.verdict", u_ok["verdict"], "能过（size 校验未参与）")
    eq("unlink_bin_single.skip", u_ok["skipped"], ["chunksize(P) == prev_size(next)"])
    # 6) unlink：观测值与 P 不符 → 指定条目 fail
    u_bad = unlink_verdict("0x5555555592a0", "0x5555555592b0", "0x5555555592c0",
                           glibc="2.35", at_fd_bk="0x4141414141414141",
                           at_bk_fd="0x5555555592a0", size="0x111", next_prev_size="0x110")
    eq("unlink_bad.rc", u_bad["rc"], 1)
    eq("unlink_bad.failed_FD", "FD->bk == P" in u_bad["failed"], True)
    eq("unlink_bad.size_check_pass", [c["state"] for c in u_bad["checks"]
                                      if c["check"].startswith("chunksize")][0], "pass")
    # 7) 2.23：size 不参与，两条观测值对上就该过
    u_old = unlink_verdict("0x1000", "0x2000", "0x3000", glibc="2.23",
                           at_fd_bk="0x1000", at_bk_fd="0x1000")
    eq("unlink_223.rc", u_old["rc"], 0)
    u_old2 = unlink_verdict("0x1000", "0x2000", "0x3000", glibc="2.23", bits="32",
                            at_fd_bk="0x999", at_bk_fd="0x888")
    eq("unlink_223.fd_fail", "FD->bk == P" in u_old2["failed"], True)
    # 8) 32 位 chunk 偏移
    eq("unlink32.fd_off", u_old2["chunk_off"]["fd"], "0x8")
    eq("unlink32.bk_off", u_old2["chunk_off"]["bk"], "0xc")

    # 9) off-by-NULL 可行性（两条路线分开验）
    o_ok = offbyone_plan("0x121", "0x100", req_size="0x118", write_len="0x120",
                         target="0x5555555592a0", mode="overlap")
    eq("offbyone_ok.feasible", o_ok["feasible"], True)
    eq("offbyone_ok.rc", o_ok["rc"], 0)
    eq("offbyone_ok.write_offset", o_ok["write_offset"], "0x118")
    eq("offbyone_ok.fake_next", o_ok["overlap_next"]["fake_next_chunk"], "0x5555555593a0")
    eq("offbyone_ok.no_einherjar", o_ok["einherjar"], None)
    o_ein = offbyone_plan("0x121", "0x430", req_size="0x428", write_len="0x429",
                          target="0x5555555596c0", mode="einherjar",
                          prev_chunk_size="0x430")
    eq("offbyone_ein.feasible", o_ein["feasible"], True)
    eq("offbyone_ein.rc", o_ein["rc"], 0)
    eq("offbyone_ein.fake_chunk", o_ein["einherjar"]["fake_chunk"], "0x555555559290")
    eq("offbyone_ein.no_overlap_next", o_ein["overlap_next"], None)
    o_bad = offbyone_plan("0x121", "0x120", req_size="0x110", write_len="0x110",
                          target="0x5555555592a0", mode="overlap")
    eq("offbyone_bad.feasible", o_bad["feasible"], False)
    eq("offbyone_bad.prev_size_check", "伪造 next 的 prev_size == 截断值" in o_bad["failed"], True)
    eq("offbyone_bad.write_check", "写入长度够到 size 字段低字节" in o_bad["failed"], True)
    o_zero = offbyone_plan("0x100", "0x100", req_size="0xf8", mode="overlap")
    eq("offbyone_zero.feasible", o_zero["feasible"], False)

    # 10) overlap
    ov = overlap_calc("0x110", "0x200", a_off="0x0")
    eq("overlap_adjacent.len", ov["overlap"]["len"], "0x0")
    eq("overlap_adjacent.fit", ov["fit_a_in_b"], True)
    eq("overlap_adjacent.chunks_per_b", ov["chunks_per_b"], 1)
    ov2 = overlap_calc("0x110", "0x200", a_off="0x0", b_off="0xf0")
    eq("overlap_shifted.len", ov2["overlap"]["len"], "0x10")
    ov3 = overlap_calc("0x110", "0x100", a_off="0x0", b_off="0x80")
    eq("overlap_over_covers_bk", ov3["overlap"]["covers_b_bk"], True)
    eq("overlap_fit_too_big", ov3["fit_a_in_b"], False)

    # 11) gdb-script 生成（不落盘）
    g = gdb_script(None, ["0x5555555592a0"], "0x7ffff7fc4be0", "0x7ffff7fc4b80")
    eq("gdb.has_bins", "bins" in g["code"], True)
    eq("gdb.has_vis", "vis_heap_chunks" in g["code"], True)
    eq("gdb.has_cmd", "hea_audit" in g["code"], True)
    eq("gdb.chunk_baked", "0x5555555592a0" in g["code"], True)
    eq("gdb.gx_fmt_64", "20gx" in g["code"], True)
    eq("gdb.gx_fmt_32", "20wx" in gdb_script(None, ["0x804a000"], bits="32")["code"], True)

    # 12) 解析与错误路径
    eq("parse_int.hex", parse_int("0x1f", "x"), 31)
    eq("parse_glibc.2.31", parse_glibc("2.31-0ubuntu9"), (2, 31))
    for bad, tag in ((lambda: parse_int(None, "--size"), "None"), (lambda: parse_glibc("abc"), "ver")):
        try:
            bad()
            checks.append({"check": "raise_on_%s" % tag, "got": "no-raise", "want": "HelperError",
                           "ok": False})
        except HelperError:
            checks.append({"check": "raise_on_%s" % tag, "got": "HelperError", "want": "HelperError",
                           "ok": True})

    failed = [c for c in checks if not c["ok"]]
    return {"checks": checks, "total": len(checks), "failed": len(failed),
            "ok": not failed, "failed_list": [c["check"] for c in failed]}


# ------------------------------------------------------------------ CLI

def cmd_largebin(ns):
    prof, key = profile_of(ns.bits)
    size = parse_int(ns.size, "--size")
    align = prof["align"]
    if size < prof["minsize"]:
        r = {"size": hx(size), "bits": key, "align": hx(align), "bin_index": 0,
             "bin_name": "unused(< MINSIZE)", "kind": "too-small", "range": None,
             "macro": prof["fn"], "aligned_ok": size % align == 0,
             "notes": ["size 小于 MINSIZE(%s)，进不了任何 bin" % hx(prof["minsize"])],
             "source": "glibc malloc.c bins 定义", "rc": 1}
        if ns.json:
            emit_json(r)
        else:
            render_largebin(r)
        return 1
    idx = bin_index(size, prof)
    if idx < NSMALLBINS:
        sc = smallbin_check(size, prof)
        r = {"size": hx(size), "bits": key, "align": hx(align), "bin_index": idx,
             "bin_name": sc["name"], "kind": "smallbin", "range": {"min_size": idx * align,
                                                                   "max_size": idx * align,
                                                                   "span": 0, "step": 0, "count": 1},
             "macro": "smallbin_index(sz) = sz >> %d" % (4 if align == 0x10 else 3),
             "aligned_ok": size % align == 0,
             "notes": ["小 chunk 走 tcache/fastbin 更快，largebin 只在 size >= %s 时才出现"
                       % hx(NSMALLBINS * align)],
             "source": "glibc malloc.c smallbin_index", "rc": 0}
        if ns.json:
            emit_json(r)
        else:
            render_largebin(r)
        return 0
    rg = bin_range(idx, prof)
    notes = []
    if rg["step"] == 0x3F:
        notes.append("该档 0x40 步长（sz>>6），是大型 bin 的第一段")
    if idx == BIN_LAST:
        notes.append("126 是最后一个 largebin：从 0x80000 往上全靠 nextsize 链，攻击面就是 nextsize 指针")
    if size % align:
        notes.append("输入 size 未对齐 %s：glibc 内部总是对齐值，实际归到 %s"
                     % (hx(align), hx(size - size % align)))
    r = {"size": hx(size), "bits": key, "align": hx(align), "bin_index": idx,
         "bin_name": bin_name(idx, prof, rg["min_size"]), "kind": "largebin",
         "range": rg, "macro": prof["fn"], "aligned_ok": size % align == 0,
         "notes": notes, "source": "glibc malloc.c %s" % prof["fn"], "rc": 0}
    if ns.json:
        emit_json(r)
    else:
        render_largebin(r)
    return 0


def cmd_unlink(ns):
    r = unlink_verdict(ns.p, ns.fd, ns.bk, glibc=ns.glibc, bits=ns.bits, size=ns.size,
                       next_prev_size=ns.next_prev_size, at_fd_bk=ns.at_fd_bk,
                       at_bk_fd=ns.at_bk_fd, bin_addr=ns.bin_addr,
                       system_mem=ns.system_mem, target=ns.target)
    if ns.json:
        emit_json(r)
    else:
        render_unlink(r)
    return r["rc"]


def cmd_offbyone(ns):
    r = offbyone_plan(ns.size, ns.prev_size, req_size=ns.req_size, write_len=ns.write_len,
                      target=ns.target, bits=ns.bits, glibc=ns.glibc, mode=ns.mode,
                      prev_chunk_size=ns.prev_chunk_size)
    if ns.json:
        emit_json(r)
    else:
        render_offbyone(r)
    return r["rc"]


def cmd_overlap(ns):
    r = overlap_calc(ns.a_size, ns.b_size, a_off=ns.a_off, b_off=ns.b_off, bits=ns.bits)
    if ns.json:
        emit_json(r)
    else:
        render_overlap(r)
    return r["rc"]


def cmd_gdb(ns):
    r = gdb_script(ns.out, ns.chunk, ns.bin, ns.arena, ns.elf, ns.bits, ns.view)
    if ns.json:
        emit_json(r)
    else:
        render_gdbscript(r)
    return 0


def cmd_selftest(ns):
    r = selftest()
    if ns.json:
        emit_json(r)
    else:
        for c in r["checks"]:
            print("  [%s] %-34s got=%r want=%r"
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
        description="pwn-heap-unsorted-largebin：largebin 分档 / unlink 约束 / off-by-NULL 布局 / overlap / pwndbg 脚本",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py largebin-index --size 0x420 --bits 64 --json\n"
               "  helper.py unlink --p 0x5555555592a0 --fd 0x7ffff7fc4be0 --bk 0x7ffff7fc4be0 --bin-addr 0x7ffff7fc4be0 --glibc 2.35\n"
               "  helper.py offbyone --size 0x121 --prev-size 0x100 --req-size 0x118 --target 0x5555555592a0 --json\n"
               "  helper.py gdb-script --chunk 0x5555555592a0 --bin 0x7ffff7fc4be0 --out artifacts/heap_audit.gdb")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--bits", default="64", choices=["64", "32", "32big"],
                       help="64=x86-64/16 对齐；32=32 位 16 对齐构建；32big=i386 实测（8 对齐）")
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("largebin-index", help="复算 largebin_index 并给出该 bin 的 size 区间")
    p.add_argument("--size", required=True, help="chunk size（含标志位，如 0x421）")
    common(p)
    p.set_defaults(func=cmd_largebin)

    p = sub.add_parser("unlink", help="unlink 约束判定（2.23 两条 vs 2.29+ 加 size 校验）")
    p.add_argument("--p", required=True, help="P chunk 地址")
    p.add_argument("--fd", required=True)
    p.add_argument("--bk", required=True)
    p.add_argument("--glibc", default="2.35")
    p.add_argument("--size", default=None, help="P 的 size 字段原值（含标志位）")
    p.add_argument("--next-prev-size", default=None, help="next_chunk(P) 的 prev_size 观测值")
    p.add_argument("--at-fd-bk", default=None, help="gdb 观测：*（fd+bk_off），即 FD->bk")
    p.add_argument("--at-bk-fd", default=None, help="gdb 观测：*（bk+fd_off），即 BK->fd")
    p.add_argument("--bin-addr", default=None, help="bin header 地址：fd==bk==该值即单元素模式，两条自动过")
    p.add_argument("--system-mem", default=None, help="arena system_mem，默认 0x21000")
    p.add_argument("--target", default=None, help="想写到的目标地址，给出 fd 应设成什么")
    common(p)
    p.set_defaults(func=cmd_unlink)

    p = sub.add_parser("offbyone", help="off-by-one/NULL 可行性：size 清低字节 + prev_size 拼装")
    p.add_argument("--size", required=True, help="被命中的 chunk 的 size 原值（如 0x121）")
    p.add_argument("--prev-size", required=True, help="期望写进 prev_size 的值（=伪造 chunk 的 size）")
    p.add_argument("--req-size", default=None, help="溢出源 chunk 的 malloc 申请大小")
    p.add_argument("--write-len", default=None, help="实际能写入的总字节数（含 NUL）")
    p.add_argument("--target", default=None, help="victim chunk 基址，给出两种布局的真实地址")
    p.add_argument("--glibc", default="2.35")
    p.add_argument("--mode", default="both", choices=["both", "overlap", "einherjar"])
    p.add_argument("--prev-chunk-size", default=None,
                   help="Einherjar 用：victim 前一块的真实 size（必须 == --prev-size）")
    common(p)
    p.set_defaults(func=cmd_offbyone)

    p = sub.add_parser("overlap", help="两 chunk 重叠区间与能否互相嵌套")
    p.add_argument("--a-size", required=True)
    p.add_argument("--b-size", required=True)
    p.add_argument("--a-off", default="0")
    p.add_argument("--b-off", default=None, help="省略则视为紧跟 A（无重叠）")
    common(p)
    p.set_defaults(func=cmd_overlap)

    p = sub.add_parser("gdb-script", help="生成 pwndbg 验证脚本（bins/heap/vis_heap_chunks + 断言）")
    p.add_argument("--chunk", action="append", default=None, help="可重复：要审计的 chunk 地址")
    p.add_argument("--bin", default=None, help="unsorted bin header 地址（main_arena+0x60）")
    p.add_argument("--arena", default=None, help="main_arena 地址")
    p.add_argument("--elf", default=None, help="目标 ELF，用于在脚本头写明 arch/PIE")
    p.add_argument("--view", default=None, help="覆盖 x/ 的格式，如 24gx")
    p.add_argument("--out", default=None)
    common(p)
    p.set_defaults(func=cmd_gdb)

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
