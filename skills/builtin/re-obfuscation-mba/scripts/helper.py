#!/usr/bin/env python3
"""re-obfuscation-mba 辅助脚本 —— 花指令扫描 / MBA 等价判定 / 小位宽真值表（纯标准库，z3 可选）。

子命令：
  junk-scan    扫花指令字节模式（call $+5 / EB 00 / 互补跳 / 多字节 nop / CC 填充 / E9 $+0），
               每处给 offset/pattern/len/suggestion，并汇总成可落地的 nop_plan
  mba-check    判两个 C 风格整数表达式在 --bits 位宽下是否等价：
               变量数×位宽 ≤ 20 → 全枚举；否则边界扫描 + 10 万次随机采样；
               `import z3` 成功时再补一次位向量证明（unsat = 等价）
  truth-table  打小位宽真值表（总行数 ≤ 4096）

表达式语法（mba-check / truth-table）：
  字面量 0x1F / 31，变量任意标识符（惯用 x y z w），运算 + - * & | ^ ~ << >>
  以及 == != < <= > >=（返回 1/0）。优先级按 C：一元 > * > + > << >> > 比较 > & > ^ > |。
  所有中间结果按 --bits 截断；>> 默认逻辑右移（shr），--sar 切算术右移（sar，对上有符号移位必须切）。
  判不透明谓词恒真：--a "(x*(x+1))" --b "0" --bits 32（谓词按 == 0 判定时写成 (x*(x+1)) % 2 不必要，
  直接用 mba-check 判 (x*(x+1))&1 与 0 是否等价）。

示例：
  python3 helper.py junk-scan ./vuln.bin --json
  python3 helper.py mba-check --a "(x^y)+2*(x&y)" --b "x+y" --bits 8 --json
  python3 helper.py mba-check --a "x-y" --b "x+~y+1" --bits 64 --json
  python3 helper.py truth-table --expr "(x&y)|(x^y)" --bits 4 --vars 2
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import random
import re
import struct
import sys

ENUM_LIMIT = 1 << 20          # 变量数 × 位宽 ≤ 20 → 全枚举（2^20 组）
SAMPLE_N = 100000             # 超出上界后的随机采样次数
TRUTH_LIMIT = 1 << 12         # 真值表最多 4096 行
INT_BITS = (8, 16, 32, 64)

# 多字节 nop / 伪 nop：长模式在前，避免 66 0F 1F 44 00 00 被短模式抢走
NOP_PATTERNS = [
    ("多字节 nop 66 0F 1F 44 00 00", b"\x66\x0f\x1f\x44\x00\x00"),
    ("多字节 nop 0F 1F 80 00000000", b"\x0f\x1f\x80\x00\x00\x00\x00"),
    ("多字节 nop 0F 1F 44 00 00", b"\x0f\x1f\x44\x00\x00"),
    ("多字节 nop 0F 1F 40 00", b"\x0f\x1f\x40\x00"),
    ("多字节 nop 0F 1F 00", b"\x0f\x1f\x00"),
    ("xchg ax,ax 66 90", b"\x66\x90"),
]

SUSPECT_BYTES = set(b"\xc3\xc9\xcb\xcc\x90\xc2")   # 常见指令结尾，用于给命中打上下文


class ExprError(Exception):
    """表达式 / 参数错误：统一中文提示 + rc=2，不抛 Traceback。"""


# ------------------------------------------------------------------ 小型工具

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _s8(v: int) -> int:
    return v - 0x100 if v > 0x7F else v


def _s32(v: int) -> int:
    return v - 0x100000000 if v > 0x7FFFFFFF else v


def _hexb(data: bytes) -> str:
    return " ".join("%02X" % b for b in data)


# ------------------------------------------------------------------ 节表（只为给命中打 offset→VA 上下文）

def section_map(buf: bytes):
    """返回 {format, image_base, spans:[(off_start, off_end, name, va)]}；解析失败一律给空表。"""
    meta = {"format": "raw", "image_base": 0, "spans": []}
    try:
        if buf[:2] == b"MZ" and len(buf) > 0x40:
            lfa = struct.unpack_from("<I", buf, 0x3C)[0]
            if buf[lfa:lfa + 4] != b"PE\0\0":
                return meta
            coff = lfa + 4
            nsec = struct.unpack_from("<H", buf, coff + 2)[0]
            optsz = struct.unpack_from("<H", buf, coff + 16)[0]
            opt = coff + 20
            magic = struct.unpack_from("<H", buf, opt)[0]
            is64 = magic == 0x20B
            base = struct.unpack_from("<Q", buf, opt + 24)[0] if is64 else struct.unpack_from("<I", buf, opt + 28)[0]
            meta.update(format="pe/%s" % ("x64" if is64 else "x86"), image_base=base)
            shoff = opt + optsz
            for i in range(nsec):
                o = shoff + i * 40
                if o + 40 > len(buf):
                    break
                name = buf[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
                _vsz, va, rsz, rptr = struct.unpack_from("<IIII", buf, o + 8)
                if rsz and rptr < len(buf):
                    meta["spans"].append((rptr, rptr + rsz, name, base + va))
        elif buf[:4] == b"\x7fELF" and len(buf) > 0x40:
            is64 = buf[4] == 2
            e = "<" if buf[5] == 1 else ">"
            if is64:
                shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
                shent, shnum, shstr = struct.unpack_from(e + "HHH", buf, 0x3A)
            else:
                shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
                shent, shnum, shstr = struct.unpack_from(e + "HHH", buf, 0x2E)
            meta.update(format="elf/%s" % ("x64" if is64 else "x86"))
            shdrs = []
            for i in range(shnum):
                o = shoff + i * shent
                if o + shent > len(buf):
                    break
                if is64:
                    nm, _tp, _fl, ad, of, sz = struct.unpack_from(e + "IIQQQQ", buf, o)
                else:
                    nm, _tp, _fl, ad, of, sz = struct.unpack_from(e + "IIIIII", buf, o)
                shdrs.append((nm, ad, of, sz))
            strtab_off = shdrs[shstr][2] if shstr < len(shdrs) else 0
            for nm, ad, of, sz in shdrs:
                if not sz or of >= len(buf):
                    continue
                p = strtab_off + nm
                end = buf.find(b"\0", p) if p < len(buf) else -1
                name = buf[p:end].decode("latin-1", "replace") if end > 0 else "?"
                meta["spans"].append((of, of + sz, name, ad))
    except (struct.error, IndexError, ValueError):
        return {"format": meta["format"], "image_base": meta["image_base"], "spans": []}
    return meta


def locate(spans, off):
    for start, end, name, va in spans:
        if start <= off < end:
            return name, va + (off - start)
    return None, None


# ------------------------------------------------------------------ junk-scan

def _hit(off, pattern, length, raw, suggestion, confidence="high", nop_safe=True, patch=None, extra=None):
    h = {
        "offset": off,
        "pattern": pattern,
        "len": length,
        "hex": _hexb(raw),
        "kind": "junk",
        "confidence": confidence,
        "nop_safe": nop_safe,
        # 不可直接覆盖为 90 的命中（getpc / 异目标互补跳）给 null，避免误导成"清零就行"
        "patch_hex": patch if patch is not None else (("90 " * length).strip() if nop_safe else None),
        "suggestion": suggestion,
    }
    if extra:
        h.update(extra)
    return h


def _dedupe(hits):
    """同起点留最长；后续命中若落在已收命中区间内即视为同一处噪声的碎片。"""
    hits.sort(key=lambda h: (h["offset"], -h["len"]))
    out, end = [], -1
    for h in hits:
        if h["offset"] < end:
            continue
        out.append(h)
        end = h["offset"] + h["len"]
    return out


def scan_junk(buf: bytes, min_cc_run=2, include_noise=False):
    hits = []
    n = len(buf)

    # 1) getpc 与同目标短跳
    for i in range(n - 4):
        if buf[i] == 0xE8 and buf[i + 1:i + 5] == b"\x00\x00\x00\x00":
            hits.append(_hit(
                i, "call $+5 (getpc)", 5, b"\xE8\0\0\0\0",
                "getpc 惯用法：返回值必被消费（常见紧跟 58..5F pop reg）。单独把这 5 字节 NOP "
                "会让 pop 取到真实返回地址 → 整组改 lea reg,[rip+0]（7 字节，需空位）或 mov reg,imm；"
                "不想改码就按 [reg+disp] 手工重标定，别 NOP。",
                confidence="high", nop_safe=False))
        elif buf[i] == 0xE9 and buf[i + 1:i + 5] == b"\x00\x00\x00\x00":
            hits.append(_hit(
                i, "jmp $+0 (E9 00000000)", 5, b"\xE9\0\0\0\0",
                "跳到紧邻下一条 = 无条件噪声跳。整段 90*5；保长度而不是删字节，避免挪动后续 jmp 目标。",
                confidence="high", nop_safe=True))
        elif buf[i] == 0xEB and buf[i + 1] == 0x00:
            hits.append(_hit(
                i, "jmp $+2 (EB 00)", 2, b"\xEB\0",
                "EB 00 跳到下一条，纯噪声（OLLVM/花指令最爱用的 2 字节占位）。90 90。",
                confidence="high", nop_safe=True))

    # 2) 多字节 nop / 伪 nop
    for name, pat in NOP_PATTERNS:
        start, L = 0, len(pat)
        while True:
            j = buf.find(pat, start)
            if j < 0:
                break
            hits.append(_hit(
                j, name, L, pat,
                "对齐填充或伪 nop：指令语义为空。整段 90（保长度）；成片出现说明是混淆器按固定 "
                "stride 插桩，可直接按 stride 删。",
                confidence="high", nop_safe=True, extra={"kind": "padding"}))
            start = j + 1

    # 3) 互补跳（short：74/75，near：0F 84/0F 85）
    for i in range(n - 3):
        a, b = buf[i], buf[i + 2]
        if a in (0x74, 0x75) and b in (0x74, 0x75) and a != b:
            r1, r2 = _s8(buf[i + 1]), _s8(buf[i + 3])
            t1, t2 = i + 2 + r1, i + 4 + r2
            same = t1 == t2
            hits.append(_hit(
                i, "互补跳 jz/jnz%s" % ("（同目标）" if same else "（异目标）"), 4,
                bytes(buf[i:i + 4]),
                ("两跳目标同为 %#x：z 与 !z 必有一条成立 → 整体等价于 jmp %#x；把 4 字节改成 "
                 "EB %02X 90 90（保长度）。" % (t1, t1, r1 & 0xFF)) if same else
                ("两跳各指 %#x / %#x：z 与 !z 覆盖全部分支 → fall-through（%#x）不可达，是花指令死块。"
                 "先按谓词判真后继，再折成单跳并整段 90 死块。" % (t1, t2, i + 4)),
                confidence="high" if same else "medium",
                nop_safe=False,
                patch=("EB %02X 90 90" % (r1 & 0xFF)) if same else None,
                extra={"targets": ["%#x" % t1] if same else ["%#x" % t1, "%#x" % t2]}))
    for i in range(n - 11):
        if (buf[i] == 0x0F and buf[i + 1] in (0x84, 0x85)
                and buf[i + 6] == 0x0F and buf[i + 7] in (0x84, 0x85)
                and buf[i + 1] != buf[i + 7]):
            r1 = _s32(struct.unpack("<I", buf[i + 2:i + 6])[0])
            r2 = _s32(struct.unpack("<I", buf[i + 8:i + 12])[0])
            t1, t2 = i + 6 + r1, i + 12 + r2
            same = t1 == t2
            hits.append(_hit(
                i, "互补跳 near 0F84/0F85%s" % ("（同目标）" if same else "（异目标）"), 12,
                bytes(buf[i:i + 12]),
                ("两跳目标同为 %#x：等价于 jmp %#x → 改 E9 rel32（保 12 字节，剩余补 90）。"
                 % (t1, t1)) if same else
                ("两跳各指 %#x / %#x：fall-through（%#x）不可达，属花指令死块；判真后继后折成单跳。"
                 % (t1, t2, i + 12)),
                confidence="high" if same else "medium",
                nop_safe=False,
                extra={"targets": ["%#x" % t1, "%#x" % t2]}))

    # 4) 连续 CC 填充
    i = 0
    while i < n:
        if buf[i] != 0xCC:
            i += 1
            continue
        j = i
        while j < n and buf[j] == 0xCC:
            j += 1
        run = j - i
        if run >= min_cc_run:
            hits.append(_hit(
                i, "连续 CC 填充 x%d" % run, run, buf[i:i + min(run, 8)],
                "int3 填充：编译器把死块填 CC，混淆器也会拿 CC 覆写真代码。执行到即断 → 死块可保长度改 90；"
                "若是被覆盖的真代码，得从别处恢复后再按边界重读（raw_asm）。注意 0xCC 同时也是软件断点字节，"
                "先排除调试残留。",
                confidence="low", nop_safe=True, extra={"kind": "padding"}))
        i = j

    # 5) push/pop 同寄存器噪声（默认不报，--include-noise 才出）
    if include_noise:
        for i in range(n - 1):
            a, b = buf[i], buf[i + 1]
            if 0x50 <= a <= 0x57 and 0x58 <= b <= 0x5F and (a - 0x50) == (b - 0x58):
                hits.append(_hit(
                    i, "push/pop 同寄存器", 2, bytes(buf[i:i + 2]),
                    "push reg;pop reg 对寄存器和标志位都是 no-op（含 push rsp/pop rsp 的栈平衡），多为噪声；"
                    "编译器也会用它做对齐。整段 90 前确认后面没有按 rsp 相对寻址。",
                    confidence="low", nop_safe=True))

    return _dedupe(hits)


def _nop_plan(hits):
    """把 nop_safe 命中合并成区间：这就是要喂给 patch 脚本的清理计划。"""
    spans, cur = [], None
    for h in hits:
        if not h["nop_safe"] or h["kind"] != "junk":
            continue
        s, e = h["offset"], h["offset"] + h["len"]
        if cur and s <= cur[1]:
            cur = (cur[0], max(cur[1], e))
        else:
            if cur:
                spans.append(cur)
            cur = (s, e)
    if cur:
        spans.append(cur)
    return [{"start": s, "len": e - s, "bytes": ("90 " * (e - s)).strip()} for s, e in spans]


def junk_scan(path, min_cc_run=2, include_noise=False, limit=400):
    with open(path, "rb") as fh:
        buf = fh.read()
    meta = section_map(buf)
    hits = scan_junk(buf, min_cc_run=min_cc_run, include_noise=include_noise)
    for h in hits:
        sec, va = locate(meta["spans"], h["offset"])
        h["section"] = sec
        h["va"] = hex(va) if va is not None else None
    by_pattern, junk_bytes, padding_bytes = {}, 0, 0
    for h in hits:
        key = h["pattern"]
        by_pattern[key] = by_pattern.get(key, 0) + 1
        if h["kind"] == "padding":
            padding_bytes += h["len"]     # CC 填充在正常 PE 里到处都是，不计入花指令密度
        else:
            junk_bytes += h["len"]
    plan = _nop_plan(hits)
    density = round(junk_bytes / len(buf), 4) if buf else 0.0
    hard = [h for h in hits if not h["nop_safe"]]
    out = {
        "file": path,
        "size": len(buf),
        "sha256": sha256(buf),
        "format": meta["format"],
        "image_base": hex(meta["image_base"]),
        "hit_count": len(hits),
        "junk_bytes": junk_bytes,
        "padding_bytes": padding_bytes,
        "density": density,
        "by_pattern": by_pattern,
        "verdict": ("junk-heavy" if density >= 0.02 else "junk-present" if junk_bytes else "clean"),
        "hits": hits[:limit],
        "nop_plan": plan,
        "hard_cases": len(hard),
    }
    act = []
    if any("getpc" in h["pattern"] for h in hits):
        act.append("getpc 组不可直接 NOP：先 get_xrefs_to(pop 之后的寄存器用法) 或按 [reg+disp] 手工重算，"
                   "再决定 lea/mov 改写")
    if any("互补跳" in h["pattern"] for h in hits):
        act.append("互补跳先折叠成单跳，再 decompile_function 复跑；伪代码里 JUMPOUT 数量应下降")
    if hard:
        act.append("%d 处命中 nop_safe=false（getpc / 异目标互补跳）：这些是语义的一部分，"
                   "按 hits[].suggestion 逐条改写而不是清零" % len(hard))
    if density >= 0.02:
        act.append("花指令密度 %.2f%% 偏高：先按 SKILL §4 判反编译是否已不可信，必要时 raw_asm + Unicorn 块模拟"
                   % (density * 100))
    act.append("清理后回到 re-mcp：disassemble_function 检查 JUMPOUT/db 区，跳正确边界 C/U 重定义，"
               "仍需手读的块用 raw_asm 取原始字节")
    out["next_actions"] = act
    # 输出层统一换成十六进制偏移：和 IDA / x64dbg / objdump 里的地址写法对得上
    for h in out["hits"]:
        h["offset"] = hex(h["offset"])
    out["nop_plan"] = [{"start": hex(p["start"]), "len": p["len"], "bytes": p["bytes"]} for p in plan]
    return out


def cmd_junk_scan(ns):
    r = junk_scan(ns.file, min_cc_run=ns.min_run, include_noise=ns.include_noise, limit=ns.limit)
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file   :", r["file"], " size:", r["size"], " sha256:", r["sha256"][:16])
    print("format : %s  base=%s  verdict=%s  density=%.2f%%"
          % (r["format"], r["image_base"], r["verdict"], r["density"] * 100))
    print("hits   : %d  (junk_bytes=%d, hard_cases=%d)" % (r["hit_count"], r["junk_bytes"], r["hard_cases"]))
    for name, cnt in sorted(r["by_pattern"].items(), key=lambda kv: -kv[1]):
        print("  %-28s x%d" % (name, cnt))
    for h in r["hits"][:20]:
        print("  %-8s %-24s len=%-3d %-12s %-6s %s"
              % (h["offset"], h["pattern"], h["len"], h["section"] or "-",
                 h["confidence"], h["hex"][:29]))
    print("nop_plan:", len(r["nop_plan"]), "段")
    for p in r["nop_plan"][:10]:
        print("  %-8s len=%-4d -> %s" % (p["start"], p["len"], p["bytes"][:47]))
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


# ------------------------------------------------------------------ 表达式引擎

_TOKEN = re.compile(
    r"\s*(0[xX][0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z_0-9]*"
    r"|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^~!()<>])")
_BIN_OPS = {"|", "^", "&", "==", "!=", "<", "<=", ">", ">=", "<<", ">>", "+", "-", "*"}


def tokenize(text: str):
    toks, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            if not text[pos:].strip():
                break
            raise ExprError("表达式里出现无法识别的字符 %r（位置 %d）：%s" % (text[pos], pos, text.strip()))
        pos = m.end()
        toks.append(m.group(1))
    if not toks:
        raise ExprError("表达式为空（--a / --b / --expr 至少给一个操作数）")
    return toks


class Parser:
    """递归下降，优先级照 C：一元 > * > + - > << >> > 比较 > & > ^ > |。"""

    def __init__(self, toks, text):
        self.t, self.i, self.text, self.vars = toks, 0, text, set()

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        v = self.peek()
        if v is None:
            raise ExprError("表达式意外结束（缺右操作数或右括号）：%s" % self.text)
        self.i += 1
        return v

    def parse(self):
        node = self.p_or()
        if self.peek() is not None:
            raise ExprError("多余的内容 %r（第 %d 个 token）：%s" % (self.peek(), self.i, self.text))
        return node

    def p_or(self):
        node = self.p_xor()
        while self.peek() == "|":
            self.take()
            node = ("bin", "|", node, self.p_xor())
        return node

    def p_xor(self):
        node = self.p_and()
        while self.peek() == "^":
            self.take()
            node = ("bin", "^", node, self.p_and())
        return node

    def p_and(self):
        node = self.p_eq()
        while self.peek() == "&":
            self.take()
            node = ("bin", "&", node, self.p_eq())
        return node

    def p_eq(self):
        node = self.p_rel()
        while self.peek() in ("==", "!="):
            op = self.take()
            node = ("bin", op, node, self.p_rel())
        return node

    def p_rel(self):
        node = self.p_shift()
        while self.peek() in ("<", "<=", ">", ">="):
            op = self.take()
            node = ("bin", op, node, self.p_shift())
        return node

    def p_shift(self):
        node = self.p_add()
        while self.peek() in ("<<", ">>"):
            op = self.take()
            node = ("bin", op, node, self.p_add())
        return node

    def p_add(self):
        node = self.p_mul()
        while self.peek() in ("+", "-"):
            op = self.take()
            node = ("bin", op, node, self.p_mul())
        return node

    def p_mul(self):
        node = self.p_unary()
        while self.peek() in ("*", "/", "%"):
            op = self.take()
            if op != "*":
                raise ExprError("不支持运算符 %r：本工具只处理 + - * & | ^ ~ << >> 与比较"
                                "（商/余数不是位运算，混淆器也极少用它们做 MBA）" % op)
            node = ("bin", "*", node, self.p_unary())
        return node

    def p_unary(self):
        tok = self.peek()
        if tok in ("-", "+", "~", "!"):
            self.take()
            return ("un", tok, self.p_unary())
        return self.p_primary()

    def p_primary(self):
        tok = self.take()
        if tok == "(":
            node = self.p_or()
            if self.peek() != ")":
                raise ExprError("括号不配对（缺 ')'）：%s" % self.text)
            self.take()
            return node
        if tok[0].isdigit():
            base = 16 if tok[:2].lower() == "0x" else 10
            return ("const", int(tok, base))
        if tok[0].isalpha() or tok[0] == "_":
            self.vars.add(tok)
            return ("var", tok)
        raise ExprError("这里需要一个操作数，实际是 %r：%s" % (tok, self.text))


def parse_expr(text: str):
    p = Parser(tokenize(text), text)
    return p.parse(), sorted(p.vars)


def ev(node, env, mask, bits, sar):
    t = node[0]
    if t == "const":
        return node[1] & mask
    if t == "var":
        return env.get(node[1], 0) & mask
    if t == "un":
        v = ev(node[2], env, mask, bits, sar)
        op = node[1]
        if op == "-":
            return (-v) & mask
        if op == "~":
            return (~v) & mask
        if op == "!":
            return 0 if v else 1
        return v
    op = node[1]
    a = ev(node[2], env, mask, bits, sar)
    b = ev(node[3], env, mask, bits, sar)
    if op == "+":
        return (a + b) & mask
    if op == "-":
        return (a - b) & mask
    if op == "*":
        return (a * b) & mask
    if op == "&":
        return a & b
    if op == "|":
        return a | b
    if op == "^":
        return a ^ b
    if op == "<<":
        return (a << b) & mask
    if op == ">>":
        if sar:
            s = a - (mask + 1) if a > (mask >> 1) else a
            return (s >> b) & mask
        return a >> b
    if op == "==":
        return 1 if a == b else 0
    if op == "!=":
        return 1 if a != b else 0
    if op == "<":
        return 1 if a < b else 0
    if op == "<=":
        return 1 if a <= b else 0
    if op == ">":
        return 1 if a > b else 0
    if op == ">=":
        return 1 if a >= b else 0
    raise ExprError("内部错误：未知运算符 %r" % op)


def _edge_values(bits):
    mask = (1 << bits) - 1
    hi = 1 << (bits - 1)
    pat = int("55" * (bits // 8), 16)
    return [0, 1, 2, 3, 4, 7, mask, mask - 1, hi, hi - 1, hi + 1, pat, (~pat) & mask, 0x0F, 0xF0]


def _cex(vars_, env, va, vb, bits, pfx=""):
    cex = {("%s%s" % (pfx, v)): {"hex": hex(env[v]), "signed": env[v] - (1 << bits) if env[v] >> (bits - 1) else env[v]}
           for v in vars_}
    cex["_a"] = hex(va)
    cex["_b"] = hex(vb)
    return cex


def mba_check(a_src, b_src, bits, sar=False, sample_n=SAMPLE_N, seed=0xC0FFEE, max_enum=ENUM_LIMIT):
    if bits not in INT_BITS:
        raise ExprError("--bits 只接受 8/16/32/64，实际 %r" % bits)
    na, va_vars = parse_expr(a_src)
    nb, vb_vars = parse_expr(b_src)
    vars_ = sorted(set(va_vars) | set(vb_vars))
    mask = (1 << bits) - 1
    notes = []
    if len(vars_) > 6:
        notes.append("变量 %d 个：枚举必然超门限，结论来自采样%s"
                     % (len(vars_), "+z3" if _z3_available() else "（无 z3，仅采样）"))

    method, checked, cex = [], 0, None
    budget = len(vars_) * bits
    enum_combos = (1 << bits) ** len(vars_)

    if enum_combos <= max_enum:
        method.append("enumeration")
        for combo in itertools.product(range(1 << bits), repeat=len(vars_)):
            env = dict(zip(vars_, combo))
            va, vb = ev(na, env, mask, bits, sar), ev(nb, env, mask, bits, sar)
            checked += 1
            if va != vb:
                cex = _cex(vars_, env, va, vb, bits)
                break
    else:
        method.append("sampling")
        rng = random.Random(seed)
        pool = [v & mask for v in _edge_values(bits)]
        seen_env = set()
        if len(vars_) <= 4:
            for combo in itertools.product(pool, repeat=len(vars_)):
                env = dict(zip(vars_, combo))
                key = tuple(combo)
                if key in seen_env:
                    continue
                seen_env.add(key)
                va, vb = ev(na, env, mask, bits, sar), ev(nb, env, mask, bits, sar)
                checked += 1
                if va != vb:
                    cex = _cex(vars_, env, va, vb, bits)
                    break
        # 单变量横扫 + 全零基准
        if cex is None:
            for v in vars_:
                for pv in pool:
                    env = {k: 0 for k in vars_}
                    env[v] = pv
                    va, vb = ev(na, env, mask, bits, sar), ev(nb, env, mask, bits, sar)
                    checked += 1
                    if va != vb:
                        cex = _cex(vars_, env, va, vb, bits)
                        break
                if cex:
                    break
        # 随机采样：固定 sample_n 次（不与前面的边界扫描次数混淆）
        base, rnd_left = checked, max(0, sample_n)
        while cex is None and checked - base < rnd_left and len(vars_) > 0:
            env = {v: rng.getrandbits(bits) for v in vars_}
            va, vb = ev(na, env, mask, bits, sar), ev(nb, env, mask, bits, sar)
            checked += 1
            if va != vb:
                cex = _cex(vars_, env, va, vb, bits)
        if not vars_ and cex is None:
            checked = max(checked, 1)

    z3_info = {"available": False, "status": "skipped", "detail": "未 import z3"}
    if cex is not None:
        z3_info = {"available": _z3_available(), "status": "skipped", "detail": "已有反例，无需证明"}
    else:
        z3_info = _z3_prove(na, nb, vars_, bits, sar)
        if z3_info["status"] == "unsat":
            method.append("z3")
        elif z3_info["status"] == "sat":
            cex = {**{v: {"hex": z3_info["model"].get(v, "?")} for v in vars_},
                   "_a": z3_info["model"].get("_a", "?"), "_b": z3_info["model"].get("_b", "?")}
            notes.append("采样未命中但 z3 找到反例 → 以 z3 为准")
        elif z3_info["status"] == "unknown":
            notes.append("z3 返回 unknown（表达式含乘法，位宽大时常见）→ 等价结论仍属采样级，按未证明处理")

    equivalent = cex is None
    if equivalent and z3_info["status"] != "unsat":
        notes.append("采样/枚举等价 ≠ 证明等价：位宽×变量超门限且无 z3 结论时，结论标 proved=false")
    if not _z3_available():
        notes.append("z3 不可用（pip install z3-solver 可启用位向量证明）；本次仅有枚举/采样结论")
    return {
        "expr_a": a_src,
        "expr_b": b_src,
        "bits": bits,
        "sar": sar,
        "vars": vars_,
        "equivalent": equivalent,
        "proved": z3_info["status"] == "unsat",
        "checked_samples": checked,
        "method": "+".join(method) if method else "none",
        "threshold": {"budget_bits": budget, "enum_limit_bits": 20,
                      "path": "enumeration" if enum_combos <= max_enum else "sampling"},
        "counterexample": cex,
        "z3": z3_info,
        "notes": notes,
    }


def _z3_available():
    try:
        import z3  # noqa: F401
        return True
    except Exception:
        return False


def _z3_build(node, env, bits, sar):
    from z3 import BitVecVal, LShR, If, ULT, ULE, UGT, UGE
    mask = (1 << bits) - 1
    t = node[0]
    if t == "const":
        return BitVecVal(node[1] & mask, bits)
    if t == "var":
        return env[node[1]]
    if t == "un":
        v = _z3_build(node[2], env, bits, sar)
        if node[1] == "-":
            return -v
        if node[1] == "~":
            return ~v
        return v
    op = node[1]
    a = _z3_build(node[2], env, bits, sar)
    b = _z3_build(node[3], env, bits, sar)
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "*":
        return a * b
    if op == "&":
        return a & b
    if op == "|":
        return a | b
    if op == "^":
        return a ^ b
    if op == "<<":
        return a << b
    if op == ">>":
        return (a >> b) if sar else LShR(a, b)
    cond = {"==": a == b, "!=": a != b, "<": ULT(a, b), "<=": ULE(a, b),
            ">": UGT(a, b), ">=": UGE(a, b)}[op]
    return If(cond, BitVecVal(1, bits), BitVecVal(0, bits))


def _z3_prove(na, nb, vars_, bits, sar):
    try:
        from z3 import BitVec, Solver, sat, unsat
    except Exception as exc:
        return {"available": False, "status": "skipped",
                "detail": "import z3 失败（%s）→ 跳过证明，仅保留枚举/采样结论" % type(exc).__name__}
    try:
        env = {v: BitVec(v, bits) for v in vars_}
        a = _z3_build(na, env, bits, sar)
        b = _z3_build(nb, env, bits, sar)
        s = Solver()
        s.set("timeout", 20000)
        s.add(a != b)
        r = s.check()
        if r == unsat:
            return {"available": True, "status": "unsat", "detail": "a != b 不可满足 → 两式位向量等价"}
        if r == sat:
            m = s.model()
            model = {}
            for v in vars_:
                val = m.eval(env[v], model_completion=True)
                try:
                    model[v] = hex(val.as_long())
                except Exception:
                    model[v] = str(val)
            try:
                model["_a"] = hex(m.eval(a, model_completion=True).as_long())
                model["_b"] = hex(m.eval(b, model_completion=True).as_long())
            except Exception:
                pass
            return {"available": True, "status": "sat", "detail": "找到反例 → 两式不等价", "model": model}
        return {"available": True, "status": "unknown",
                "detail": "20s 内未判定（乘法+大位宽常见）；等价性仍属采样级"}
    except Exception as exc:
        return {"available": True, "status": "error",
                "detail": "z3 求解异常 %s: %s → 退回枚举/采样结论" % (type(exc).__name__, exc)}


def cmd_mba_check(ns):
    r = mba_check(ns.a, ns.b, ns.bits, sar=ns.sar, sample_n=ns.sample_n, seed=ns.seed, max_enum=ns.max_enum)
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("A      :", r["expr_a"])
    print("B      :", r["expr_b"])
    print("bits   : %d  sar=%s  vars=%s" % (r["bits"], r["sar"], ",".join(r["vars"]) or "-"))
    print("method : %s  checked=%d  path=%s"
          % (r["method"], r["checked_samples"], r["threshold"]["path"]))
    print("verdict: equivalent=%s  proved=%s" % (r["equivalent"], r["proved"]))
    if r["counterexample"]:
        print("反例   :", json.dumps(r["counterexample"], ensure_ascii=False))
    print("z3     :", r["z3"]["status"], "-", r["z3"]["detail"])
    for n in r["notes"]:
        print("  !", n)
    return 0


# ------------------------------------------------------------------ truth-table

def truth_table(expr, bits, declared_vars=None, sar=False):
    node, vars_ = parse_expr(expr)
    if not 1 <= bits <= 16:
        raise ExprError("truth-table 的 --bits 取 1..16（真值表是给小位宽用的），实际 %d；"
                        "大位宽等价性判断请用 mba-check" % bits)
    if declared_vars is not None and declared_vars != len(vars_):
        raise ExprError("--vars %d 与表达式实际变量数 %d（%s）不符；删掉 --vars 让工具自己数"
                        % (declared_vars, len(vars_), ",".join(vars_) or "无"))
    rows = (1 << bits) ** len(vars_)
    if rows > TRUTH_LIMIT:
        raise ExprError("真值表 %d 行超过上限 %d（bits=%d, vars=%d）：缩小 --bits 或 --vars，"
                        "大位宽请改用 mba-check" % (rows, TRUTH_LIMIT, bits, len(vars_)))
    mask = (1 << bits) - 1
    width = max(1, bits // 4)
    data = []
    for combo in itertools.product(range(1 << bits), repeat=len(vars_)):
        env = dict(zip(vars_, combo))
        data.append({
            **{v: "0x%0*X" % (width, env[v]) for v in vars_},
            "value": "0x%0*X" % (width, ev(node, env, mask, bits, sar)),
        })
    return {"expr": expr, "bits": bits, "vars": vars_, "row_count": len(data),
            "sar": sar, "rows": data}


def cmd_truth_table(ns):
    r = truth_table(ns.expr, ns.bits, ns.vars, sar=ns.sar)
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    head = " ".join("%-3s" % v for v in r["vars"])
    print("expr=%s  bits=%d  vars=%s  rows=%d"
          % (r["expr"], r["bits"], ",".join(r["vars"]) or "-", r["row_count"]))
    if head:
        print(head, "| value")
        print("-" * (len(head) + 9))
    for row in r["rows"]:
        cells = " ".join("%-3s" % row[v] for v in r["vars"])
        print(("%s | %s" % (cells, row["value"])).strip())
    return 0


# ------------------------------------------------------------------ CLI

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-obfuscation-mba：花指令字节扫描 / MBA 等价判定（枚举+采样+z3）/ 小位宽真值表",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  helper.py junk-scan ./vuln.bin --json\n"
               "  helper.py mba-check --a \"(x^y)+2*(x&y)\" --b \"x+y\" --bits 8 --json\n"
               "  helper.py mba-check --a \"x-y\" --b \"x+~y+1\" --bits 32 --json\n"
               "  helper.py truth-table --expr \"(x&y)|(x^y)\" --bits 4 --vars 2")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("junk-scan", help="扫花指令字节模式并给 NOP 清理建议")
    p.add_argument("file", help="待扫二进制（PE/ELF/裸块都行，节表解析失败照样扫字节）")
    p.add_argument("--min-run", type=int, default=2, help="连续 CC 的最小长度（默认 2）")
    p.add_argument("--include-noise", action="store_true", help="额外报 push/pop 同寄存器对（低置信）")
    p.add_argument("--limit", type=int, default=400, help="JSON 里最多输出多少条命中（默认 400）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_junk_scan)

    p = sub.add_parser("mba-check", help="判两个 C 风格整数表达式在 --bits 下是否等价")
    p.add_argument("--a", required=True, help='混淆式，如 "(x^y)+2*(x&y)"')
    p.add_argument("--b", required=True, help='化简式，如 "x+y"；判谓词恒真时给常量如 "1"')
    p.add_argument("--bits", type=int, default=32, help="位宽 8/16/32/64（默认 32，非法值走中文报错）")
    p.add_argument("--sar", action="store_true", help=">> 按算术右移解释（默认逻辑右移 shr）")
    p.add_argument("--sample-n", type=int, default=SAMPLE_N, help="采样上限（默认 100000）")
    p.add_argument("--seed", type=lambda s: int(s, 0), default=0xC0FFEE, help="采样种子（默认 0xC0FFEE，可复现）")
    p.add_argument("--max-enum", type=lambda s: int(s, 0), default=ENUM_LIMIT,
                   help="全枚举上限组数（默认 2^20；调小可强制走采样）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_mba_check)

    p = sub.add_parser("truth-table", help="打小位宽真值表（总行数 ≤ 4096）")
    p.add_argument("--expr", required=True, help='表达式，如 "(x&y)|(x^y)"')
    p.add_argument("--bits", type=int, default=4, help="变量位宽 1..16（默认 4）")
    p.add_argument("--vars", type=int, default=None, help="显式声明变量数；与实际不符会报错")
    p.add_argument("--sar", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_truth_table)

    ns = ap.parse_args(argv)
    try:
        return ns.func(ns)
    except ExprError as exc:
        print("错误: %s" % exc, file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print("错误: 找不到文件 %s" % (exc.filename or "?"), file=sys.stderr)
        return 2
    except PermissionError as exc:
        print("错误: 无权限读取 %s（%s）" % (exc.filename or "?", exc.strerror or "PermissionError"), file=sys.stderr)
        return 2
    except OSError as exc:
        print("错误: 文件操作失败 %s: %s" % (getattr(exc, "filename", None) or "?", exc.strerror or exc),
              file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception as exc:                      # 兜底：任何异常都给中文 + rc=2，不喷 Traceback
        print("内部错误: %s: %s（用 --help 看用法；本工具不抛 Traceback）"
              % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
