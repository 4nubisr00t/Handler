#!/usr/bin/env python3
"""re-vm-bytecode 辅助脚本 —— VM 字节码流统计 / 按 opcode 表反汇编 / 动态 trace 归并（零第三方依赖）。

子命令：
  stat       字节码流统计：字节频率 top-N、2/3-gram top-N、熵、定长 vs 变长猜测
  disasm     按 opcode 映射表反汇编（变长指令 / 立即数端序 / rolling-xor 解密后解码）
  trace-stat 解析动态 trace：去重、热点 handler 排序、连续相同 opcode 的 run-length

映射表格式（--map）：
  {"opcodes": {"0x01": {"mnemonic": "push", "operands": ["reg"]},
               "0x03": {"mnemonic": "mov",  "operands": ["reg", "imm32"]}},
   "endian": "le"}
  操作数类型：u8/u16/u32/u64  s8/s16/s32  disp8/disp16/disp32  addr8/16/32/64  reg  reg2nib
  值也可以直接写成字符串（等价 mnemonic，无操作数）；键接受 "0x12" / "18" / 12。

示例：
  python3 helper.py stat ./vm.bin --top 12 --json
  python3 helper.py disasm ./vm.bin --map opcodes.json --limit 64
  python3 helper.py trace-stat ./trace.txt --top 8 --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter

# ------------------------------------------------------------------ 常量

# 操作数类型 → 字节宽度。改这里就能支持新 VM，别在解码循环里加分支。
TYPE_SIZE = {
    "u8": 1, "u16": 2, "u32": 4, "u64": 8,
    "s8": 1, "s16": 2, "s32": 4, "s64": 8,
    "imm8": 1, "imm16": 2, "imm32": 4, "imm64": 8,
    "disp8": 1, "disp16": 2, "disp32": 4,
    "addr8": 1, "addr16": 2, "addr32": 4, "addr64": 8,
    "reg": 1, "reg8": 1, "vreg": 1, "reg2nib": 1, "reg16": 2,
}

RE_OP_LABEL = re.compile(r"(?:opcode|op|OPCODE|OP)\s*[=:\s]\s*(0x[0-9a-fA-F]+|\d+)")
RE_PC_LABEL = re.compile(r"(?:vpc|pc|rip|eip|addr|address|ea)\s*[=:\s]\s*(0x[0-9a-fA-F]+|\d+)", re.I)
RE_HEX = re.compile(r"0x[0-9a-fA-F]+")
RE_TOK = re.compile(r"0x[0-9a-fA-F]+|\b\d+\b")


# ------------------------------------------------------------------ 基础

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def read_slice(path: str, offset: int, length):
    """读文件并按 [offset, offset+length) 切片。返回 (blob, err)；err 非空即已打印中文错误。"""
    try:
        with open(path, "rb") as fh:
            buf = fh.read()
    except FileNotFoundError:
        print("[错误] 文件不存在: %s" % path, file=sys.stderr)
        return b"", "missing"
    except IsADirectoryError:
        print("[错误] 这是目录不是文件: %s" % path, file=sys.stderr)
        return b"", "isdir"
    except OSError as exc:
        print("[错误] 读取失败: %s (%s)" % (path, exc), file=sys.stderr)
        return b"", "oserror"
    if offset < 0 or (length is not None and length < 0):
        print("[错误] offset/length 不能为负: offset=%d length=%s" % (offset, length), file=sys.stderr)
        return b"", "badarg"
    if offset > len(buf):
        print("[错误] offset 0x%x 超出文件长度 0x%x: %s" % (offset, len(buf), path), file=sys.stderr)
        return b"", "badarg"
    blob = buf[offset:] if length is None else buf[offset:offset + length]
    if not blob:
        print("[错误] 指定区间为空（文件 0x%x 字节，offset=0x%x）: %s" % (len(buf), offset, path),
              file=sys.stderr)
        return b"", "empty"
    return blob, None


def apply_xor(data: bytes, keyhex: str) -> bytes:
    """rolling-xor：key 循环异或。VM 的字节码解密 90% 是这种形态。"""
    key = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", keyhex))
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


# ------------------------------------------------------------------ stat

def byte_hist(data: bytes, top: int):
    n = len(data)
    return [{"byte": "0x%02x" % b, "count": c, "share": round(c / n, 4)}
            for b, c in Counter(data).most_common(top)]


def gram_hist(data: bytes, n: int, top: int):
    total = max(len(data) - n + 1, 0)
    if total <= 0:
        return []
    return [{"gram": k.hex(), "count": c, "share": round(c / total, 4)}
            for k, c in Counter(data[i:i + n] for i in range(total)).most_common(top)]


def width_hints(data: bytes, max_w: int = 6):
    """按候选指令宽度 w 切片：取每 w 字节的「首字节流」和「其余字节流」算熵。

    真变长编码的特征：首字节熵低（opcode 密集）而其余字节熵高（立即数/地址）。
    定长 w 字节编码的特征：w 个位置熵都低且彼此接近。
    """
    out = []
    for w in range(1, max_w + 1):
        lead = data[0::w]
        rest = b"".join(data[i::w] for i in range(1, w))
        lead_low = sum(1 for b in lead if b < 0x40) / len(lead) if lead else 0.0
        out.append({
            "width": w,
            "units": len(lead),
            "lead_entropy": round(entropy(lead), 3),
            "rest_entropy": round(entropy(rest), 3) if rest else None,
            "lead_low_ratio": round(lead_low, 3),
        })
    return out


def guess_layout(data: bytes, filler_note=None):
    """定长 vs 变长 vs 加密，三选一 + 证据。判据写死在代码里，别靠感觉。"""
    n = len(data)
    distinct = len(set(data))
    ent = entropy(data)
    low = sum(1 for b in data if b < 0x40) / n
    high = sum(1 for b in data if b >= 0x80) / n
    hints = [h for h in width_hints(data) if h["rest_entropy"] is not None]
    best, gap = None, 0.0
    for h in hints:
        d = h["rest_entropy"] - h["lead_entropy"]
        if d > gap:
            best, gap = h, d
    ev = ["entropy=%.3f distinct=%d low(<0x40)=%.2f high(>=0x80)=%.2f" % (ent, distinct, low, high)]
    if filler_note:
        ev.insert(0, filler_note)
    if best is not None:
        ev.append("首字节流熵 - 其余流熵 最大在 width=%d：lead=%.3f rest=%.3f gap=%.3f"
                  % (best["width"], best["lead_entropy"], best["rest_entropy"], gap))
    if ent >= 7.6 and low < 0.35:
        return {"layout": "encrypted-or-compressed", "confidence": "high", "evidence": ev,
                "reason": "熵逼近 8 且低位字节占比低 → 统计之前先解密，别直接解码"}
    # 先判"小词汇表"：16 个符号且熵≈4 的均匀流最可能是 4bit 打包，不是变长 opcode 流。
    if distinct <= 0x14 and ent <= 4.3:
        return {"layout": "fixed-width-or-packed", "confidence": "medium", "evidence": ev,
                "reason": "字节集极小且熵低 → 定长编码或 4bit 打包（拆高半字节再看）"}
    if low >= 0.55 and distinct >= 0x10:
        conf = "high" if (distinct >= 0x40 and gap >= 0.35) else "medium"
        return {"layout": "variable-length", "confidence": conf, "evidence": ev,
                "reason": "opcode 密集落在 0..0x3f，高位字节像立即数 → 变长（1 opcode + N 操作数）；"
                          "置信度低时先验证是否 4bit 打包"}
    return {"layout": "inconclusive", "confidence": "low", "evidence": ev,
            "reason": "统计看不出结构 → 直接静态定位 dispatcher 拿首版 opcode 表"}


def stat(path: str, offset: int, length, top: int):
    blob, err = read_slice(path, offset, length)
    if err:
        return None, err
    n = len(blob)
    dom_byte, dom_count = Counter(blob).most_common(1)[0]
    filler = None
    # 只把 0x00/0xFF 且占比 ≥40% 当填充：imm32 的高位零字节占比常见 20%~30%，
    # 按 25% 阈值会误剔真指令字节，判定反而更差。
    if dom_count / n >= 0.40 and dom_byte in (0x00, 0xFF) and n - dom_count >= 8:
        filler = {"byte": "0x%02x" % dom_byte, "count": dom_count,
                  "share": round(dom_count / n, 4)}
    # 填充字节（对齐 0x00 / 0xFF）会把熵和 distinct 一起压低，判定前先剔除，
    # 否则「17 个符号」会被误读成定长紧凑编码。
    body = bytes(b for b in blob if b != dom_byte) if filler else blob
    note = None
    if filler:
        note = ("剔除填充字节 %s（占 %.1f%%）后按 %d 字节重算"
                % (filler["byte"], filler["share"] * 100, len(body)))
    guess = guess_layout(body, filler_note=note)
    low = sum(1 for b in blob if b < 0x40) / n
    out = {
        "file": path, "offset": hex(offset), "length": n, "sha256": sha256(blob),
        "entropy": round(entropy(blob), 4),
        "distinct": len(set(blob)),
        "low40_ratio": round(low, 4),
        "high_bit_ratio": round(sum(1 for b in blob if b >= 0x80) / n, 4),
        "filler": filler,
        "body_length": len(body),
        "byte_top": byte_hist(blob, top),
        "gram2_top": gram_hist(blob, 2, top),
        "gram3_top": gram_hist(blob, 3, top),
        "width_hints": width_hints(blob),
        "guess": guess,
    }
    out["next_actions"] = _stat_actions(out)
    return out, None


def _stat_actions(r):
    act = []
    g = r["guess"]["layout"]
    if g == "encrypted-or-compressed":
        act.append("先去解密：dispatcher 里找 fetch 前的 xor/rol 循环，用 "
                   "helper.py disasm --xor KEY 验证（KEY 取自 .data 里的 key 数组）")
        act.append("静态读不出明文时直接切动态：在 fetch 后下断，dump VPC 指向的字节")
    elif g == "variable-length":
        act.append("从 dispatcher 的 jpt_/跳表抓 8~16 个 case 建首版表，再 decompile 每个 handler "
                   "数它读几个操作数（有上界 → 表里写 operands 长度）")
        act.append("用 helper.py trace-stat 的 run-length 校验：run 长度分布应与指令长度同量级")
    elif g == "fixed-width-or-packed":
        act.append("先按 width=1/2 切成指令单元，把每单元首字节当 opcode 统计，"
                   "再检查是否 4bit 打包（高半字节 opcode + 低半字节 register）")
    else:
        act.append("统计无结论：直接 re-mcp get_entry_points → decompile 找 switch/jmp rax")
    act.append("拿到表后跑 helper.py disasm --map opcodes.json --limit 64，"
               "人工核对前 5 条指令的地址是否落在字节码边界上")
    return act


# ------------------------------------------------------------------ disasm

def load_map(path: str):
    """读 opcode 映射表，容忍 {"opcodes":{...}} 包一层与字符串简写。"""
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except FileNotFoundError:
        print("[错误] 映射表不存在: %s" % path, file=sys.stderr)
        return None, None, "missing"
    except IsADirectoryError:
        print("[错误] 这是目录不是映射表: %s" % path, file=sys.stderr)
        return None, None, "isdir"
    except OSError as exc:
        print("[错误] 映射表读取失败: %s (%s)" % (path, exc), file=sys.stderr)
        return None, None, "oserror"
    try:
        text = blob.decode("utf-8-sig")
    except UnicodeDecodeError:
        print("[错误] 映射表不是 UTF-8 文本（--map 指到了二进制？）: %s" % path, file=sys.stderr)
        return None, None, "badjson"
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        print("[错误] 映射表不是合法 JSON: %s (%s)" % (path, exc), file=sys.stderr)
        return None, None, "badjson"
    meta, table = {}, raw
    if isinstance(raw, dict) and isinstance(raw.get("opcodes"), dict):
        table = raw["opcodes"]
        meta = {k: v for k, v in raw.items() if k != "opcodes"}
    if not isinstance(table, dict) or not table:
        print("[错误] 映射表为空或结构不对，需要 {opcode: {mnemonic, operands}}: %s" % path,
              file=sys.stderr)
        return None, None, "badmap"
    norm = {}
    for k, v in table.items():
        try:
            op = int(str(k), 0)
        except ValueError:
            print("[错误] 非法 opcode 键: %r（用 0x12 / 18 / 12）" % (k,), file=sys.stderr)
            return None, None, "badkey"
        if isinstance(v, str):
            norm[op] = {"mnemonic": v, "operands": []}
        elif isinstance(v, dict):
            ops = []
            for spec in (v.get("operands") or []):
                ops.append(spec.get("type", "u8") if isinstance(spec, dict) else str(spec))
            norm[op] = {"mnemonic": str(v.get("mnemonic") or "op"), "operands": ops}
        else:
            print("[错误] opcode 0x%02x 的值既不是字符串也不是对象" % op, file=sys.stderr)
            return None, None, "badval"
    return norm, meta, None


def render_operand(otype: str, chunk: bytes, endian: str) -> str:
    t = otype.lower()
    if t in ("reg", "reg8", "vreg"):
        return "v%d" % chunk[0]
    if t in ("reg2nib",):
        return "v%d, v%d" % (chunk[0] >> 4, chunk[0] & 0xF)
    val = int.from_bytes(chunk, "little" if endian == "le" else "big")
    bits = 8 * len(chunk)
    if t.startswith("disp"):
        if val >= 1 << (bits - 1):
            val -= 1 << bits
        return "%+d" % val
    if t.startswith("s"):
        if val >= 1 << (bits - 1):
            val -= 1 << bits
        return "%d" % val
    if t.startswith("addr"):
        return "@0x%x" % val
    if t.startswith("u") or t.startswith("imm"):
        return "0x%x" % val
    return "?0x%02x" % chunk[0]


def disasm(path: str, mappath: str, offset: int, length, limit, endian: str,
           xor_key, base, unknown_width: int):
    table, meta, err = load_map(mappath)
    if err:
        return None, err
    blob, err = read_slice(path, offset, length)
    if err:
        return None, err
    if xor_key:
        blob = apply_xor(blob, xor_key)
    if base is None:
        base = offset
    pos, insns, unknown, truncated = 0, [], 0, False
    while pos < len(blob) and (limit is None or len(insns) < limit):
        op = blob[pos]
        ent = table.get(op)
        start = base + pos
        if ent is None:
            insns.append({"addr": "0x%04x" % start, "offset": pos, "opcode": "0x%02x" % op,
                          "mnemonic": "db", "operands": ["0x%02x" % op],
                          "text": "0x%04x  db       0x%02x" % (start, op),
                          "raw": "%02x" % op, "known": False})
            unknown += 1
            pos += max(unknown_width, 1)
            continue
        cur, ops, ok = pos + 1, [], True
        for spec in ent["operands"]:
            size = TYPE_SIZE.get(spec.lower())
            if size is None:
                print("[提示] opcode 0x%02x 用了未知操作数类型 %r，按 1 字节处理" % (op, spec),
                      file=sys.stderr)
                size = 1
            if cur + size > len(blob):
                ok = False
                break
            ops.append(render_operand(spec, blob[cur:cur + size], endian))
            cur += size
        if not ok:
            truncated = True
            unknown += 1          # 语义同「解不出来」：凡是 db 行都计数，统计口径才自洽
            insns.append({"addr": "0x%04x" % start, "offset": pos, "opcode": "0x%02x" % op,
                          "mnemonic": "db", "operands": ["0x%02x" % op],
                          "text": "0x%04x  db       0x%02x  ; 尾部截断，操作数不完整" % (start, op),
                          "raw": "%02x" % op, "known": False, "truncated": True})
            break
        raw = blob[pos:cur].hex(" ")
        insns.append({"addr": "0x%04x" % start, "offset": pos, "opcode": "0x%02x" % op,
                      "mnemonic": ent["mnemonic"], "operands": ops,
                      "text": "0x%04x  %-8s %s" % (start, ent["mnemonic"], ", ".join(ops)),
                      "raw": raw, "size": cur - pos, "known": True})
        pos = cur
    unknown_set = {}
    for it in insns:
        if not it["known"]:
            unknown_set.setdefault(it["opcode"], []).append(it["addr"])
    return {
        "file": path, "map": mappath, "offset": hex(offset), "base": hex(base),
        "length": len(blob), "endian": endian, "xor": xor_key or None,
        "count": len(insns), "unknown": unknown, "truncated": truncated,
        "bytes_consumed": pos, "tail_bytes": len(blob) - pos,
        "instructions": insns,
        "unknown_opcodes": [{"opcode": k, "count": len(v), "at": v[:8]}
                            for k, v in sorted(unknown_set.items())],
    }, None


# ------------------------------------------------------------------ trace-stat

def parse_trace_line(line: str):
    """解析一行 trace。返回 (pc, op) / None。

    容错格式：`0x401000 op=0x12` / `0x401000 0x12` / `pc=0x401000 opcode=18` /
    `[0x401000] 0x12` / `RIP=0x401000 OP=0x12` / `0x401000: op 0x12`。
    """
    s = line.strip()
    if not s or s[0] in "#;":
        return None
    op = None
    mo = RE_OP_LABEL.search(s)
    if mo:
        try:
            op = int(mo.group(1), 0)
        except ValueError:
            op = None
        s = s[:mo.start()] + " " + s[mo.end():]
    pc = None
    mp = RE_PC_LABEL.search(s)
    if mp:
        try:
            pc = int(mp.group(1), 0)
        except ValueError:
            pc = None
    if pc is None:
        hexes = RE_HEX.findall(s)
        if hexes:
            pc = int(hexes[0], 0)
    if op is None:
        toks = RE_TOK.findall(s)
        if len(toks) >= 2:
            try:
                pc, op = int(toks[0], 0), int(toks[1], 0)
            except ValueError:
                pass
        elif len(toks) == 1 and pc is None:
            try:
                pc = int(toks[0], 0)
            except ValueError:
                pass
    if op is None and pc is None:
        return None
    return pc, op


def run_length(seq):
    """连续相同 opcode 的 run：返回 [(op, count, start_index)]。"""
    runs = []
    for op in seq:
        if runs and runs[-1][0] == op:
            runs[-1][1] += 1
        else:
            runs.append([op, 1, len(runs)])
    return [(a, b, c) for a, b, c in runs]


def trace_stat(path: str, top: int):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        print("[错误] trace 文件不存在: %s" % path, file=sys.stderr)
        return None, "missing"
    except IsADirectoryError:
        print("[错误] 这是目录不是 trace 文件: %s" % path, file=sys.stderr)
        return None, "isdir"
    except OSError as exc:
        print("[错误] trace 读取失败: %s (%s)" % (path, exc), file=sys.stderr)
        return None, "oserror"
    parsed, skipped = [], 0
    for ln in lines:
        r = parse_trace_line(ln)
        if r is None:
            if ln.strip():
                skipped += 1
            continue
        parsed.append((r[0], r[1], ln.strip()))
    if not parsed:
        print("[错误] 没有解析出任何 trace 行（期望形如 `0x401000 op=0x12`）: %s" % path, file=sys.stderr)
        return None, "empty"
    op_seq = [p[1] for p in parsed if p[1] is not None]
    pc_seq = [p[0] for p in parsed if p[0] is not None]
    pairs = {(p[0], p[1]) for p in parsed}
    handler_cnt = Counter(pc_seq)
    handler_ops = {}
    for pc, op, _raw in parsed:
        if pc is None or op is None:
            # 只有 pc 没有 opcode（或反之）的行仍计入 parsed，但不参与 handler 聚合，
            # 否则 "0x%02x" % None 会直接抛 TypeError。
            continue
        handler_ops.setdefault(pc, Counter())[op] += 1
    runs = run_length(op_seq)
    runs_sorted = sorted(runs, key=lambda r: (-r[1], r[2]))
    trans = Counter((op_seq[i], op_seq[i + 1]) for i in range(len(op_seq) - 1))
    out = {
        "file": path, "lines": len(lines), "parsed": len(parsed), "skipped": skipped,
        "unique_pcs": len(handler_cnt), "unique_opcodes": len(set(op_seq)),
        "unique_pairs": len(pairs), "duplicate_pairs": len(parsed) - len(pairs),
        "opcode_hist": [{"opcode": "0x%02x" % op, "count": c,
                         "share": round(c / max(len(op_seq), 1), 4)}
                        for op, c in Counter(op_seq).most_common(top)],
        "hot_handlers": [{"pc": "0x%x" % pc, "count": c,
                          "top_opcodes": [{"opcode": "0x%02x" % o, "count": n}
                                          for o, n in handler_ops[pc].most_common(4)]}
                         for pc, c in handler_cnt.most_common(top)],
        "runs": {
            "count": len(runs),
            "max": max((r[1] for r in runs), default=0),
            "mean": round(sum(r[1] for r in runs) / len(runs), 2) if runs else 0.0,
            "longest": [{"opcode": "0x%02x" % op, "count": c, "start_index": i}
                        for op, c, i in runs_sorted[:top]],
        },
        "top_transitions": [{"from": "0x%02x" % a, "to": "0x%02x" % b, "count": c}
                            for (a, b), c in trans.most_common(top)],
    }
    out["next_actions"] = _trace_actions(out)
    return out, None


def _trace_actions(r):
    act = []
    if r["hot_handlers"]:
        act.append("count 最高的 pc 通常是 dispatcher 本身（每条指令过境一次）：%s；"
                   "第二梯队才是高频 handler，逐个 decompile 对表"
                   % r["hot_handlers"][0]["pc"])
    if r["runs"]["max"] >= 4:
        act.append("最长 run=%d（opcode %s）→ 该 opcode 被连续执行，检查是否循环体首指令"
                   "或 trace 漏采：断点条件写成 `if ($rbx != last)` 再采一次"
                   % (r["runs"]["max"], r["runs"]["longest"][0]["opcode"]))
    if r["unique_pcs"] <= 3 and r["parsed"] > 50:
        act.append("只有 %d 个不同 pc → 采的是单点分发器，handler 内部未展开；"
                   "改在 handler 入口批量下断或改用 Unicorn hook" % r["unique_pcs"])
    if r["unique_opcodes"] < 8:
        act.append("只覆盖 %d 个 opcode → 加输入长度/分支覆盖，喂多组输入再采" % r["unique_opcodes"])
    if r["opcode_hist"]:
        act.append("最高频 opcode %s 占 %.1f%%：先还原它，通常是 mov/load 一类的基础指令"
                   % (r["opcode_hist"][0]["opcode"], r["opcode_hist"][0]["share"] * 100))
    act.append("把 (pc, opcode) 对回填到 opcode 表 JSON；表里缺的 opcode 就是静态漏掉的 case")
    return act


# ------------------------------------------------------------------ CLI

def cmd_stat(ns):
    r, err = stat(ns.file, ns.offset, ns.length, ns.top)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file    : %s  offset=%s length=%d" % (r["file"], r["offset"], r["length"]))
    print("sha256  : %s" % r["sha256"])
    print("entropy : %s  distinct=%d  low40=%.2f  high=%.2f"
          % (r["entropy"], r["distinct"], r["low40_ratio"], r["high_bit_ratio"]))
    if r.get("filler"):
        print("filler  : %s 占 %.1f%%  → 判定已按 body_length=%d 重算"
              % (r["filler"]["byte"], r["filler"]["share"] * 100, r["body_length"]))
    print("guess   : %s (%s) —— %s"
          % (r["guess"]["layout"], r["guess"]["confidence"], r["guess"]["reason"]))
    for ev in r["guess"]["evidence"]:
        print("  ev    :", ev)
    print("byte top:")
    for it in r["byte_top"][:12]:
        print("  %s  %5d  %.3f" % (it["byte"], it["count"], it["share"]))
    print("2-gram top:")
    for it in r["gram2_top"][:8]:
        print("  %s  %5d" % (it["gram"], it["count"]))
    print("3-gram top:")
    for it in r["gram3_top"][:8]:
        print("  %s  %5d" % (it["gram"], it["count"]))
    print("width hints:")
    for h in r["width_hints"]:
        print("  w=%d units=%-5d lead_ent=%-6s rest_ent=%-6s lead_low=%.2f"
              % (h["width"], h["units"], h["lead_entropy"], h["rest_entropy"], h["lead_low_ratio"]))
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


def cmd_disasm(ns):
    r, err = disasm(ns.file, ns.map, ns.offset, ns.length, ns.limit,
                    "be" if ns.big_endian else "le", ns.xor, ns.base, ns.unknown_width)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    for it in r["instructions"]:
        print(it["text"])
    print("; %d insns, %d unknown(db), consumed %d/%d bytes%s"
          % (r["count"], r["unknown"], r["bytes_consumed"], r["length"],
             ", truncated" if r["truncated"] else ""))
    if r["unknown_opcodes"]:
        print("; unknown opcodes: %s"
              % ", ".join("%s x%d" % (u["opcode"], u["count"]) for u in r["unknown_opcodes"]))
    return 0


def cmd_trace(ns):
    r, err = trace_stat(ns.file, ns.top)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file    : %s  lines=%d parsed=%d skipped=%d"
          % (r["file"], r["lines"], r["parsed"], r["skipped"]))
    print("dedupe  : unique_pcs=%d unique_opcodes=%d unique_pairs=%d duplicate_pairs=%d"
          % (r["unique_pcs"], r["unique_opcodes"], r["unique_pairs"], r["duplicate_pairs"]))
    print("opcode hist:")
    for it in r["opcode_hist"]:
        print("  %s  %5d  %.3f" % (it["opcode"], it["count"], it["share"]))
    print("hot handlers:")
    for it in r["hot_handlers"]:
        print("  %-10s %5d  ops=%s" % (it["pc"], it["count"],
                                       ", ".join("%s:%d" % (o["opcode"], o["count"])
                                                 for o in it["top_opcodes"])))
    print("runs    : count=%d max=%d mean=%s"
          % (r["runs"]["count"], r["runs"]["max"], r["runs"]["mean"]))
    for it in r["runs"]["longest"]:
        print("  run %s x%d @#%d" % (it["opcode"], it["count"], it["start_index"]))
    print("transitions:")
    for it in r["top_transitions"]:
        print("  %s -> %s  %d" % (it["from"], it["to"], it["count"]))
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-vm-bytecode：VM 字节码流统计 + 按 opcode 表反汇编 + 动态 trace 归并",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py stat ./vm.bin --top 12 --json\n"
               "  helper.py disasm ./vm.bin --map opcodes.json --limit 64 --json\n"
               "  helper.py trace-stat ./trace.txt --top 8 --json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("stat", help="字节码流统计：频率/gram/熵/定长变长猜测")
    p.add_argument("file")
    p.add_argument("--offset", type=lambda s: int(s, 0), default=0)
    p.add_argument("--length", type=lambda s: int(s, 0), default=None)
    p.add_argument("--top", type=int, default=10)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stat)

    p = sub.add_parser("disasm", help="按 opcode 映射表反汇编字节码")
    p.add_argument("file")
    p.add_argument("--map", required=True, help="opcode 映射表 JSON")
    p.add_argument("--offset", type=lambda s: int(s, 0), default=0)
    p.add_argument("--length", type=lambda s: int(s, 0), default=None)
    p.add_argument("--limit", type=int, default=None, help="最多输出多少条指令")
    p.add_argument("--base", type=lambda s: int(s, 0), default=None,
                   help="addr 基址（默认 = --offset）")
    p.add_argument("--big-endian", action="store_true", help="立即数按大端读（默认小端）")
    p.add_argument("--xor", default=None, help="rolling-xor 解密键，如 5a 或 5aa5")
    p.add_argument("--unknown-width", type=lambda s: int(s, 0), default=1,
                   help="未知 opcode 占用宽度（默认 1）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_disasm)

    p = sub.add_parser("trace-stat", help="解析动态 trace：去重/热点/run-length")
    p.add_argument("file")
    p.add_argument("--top", type=int, default=10)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_trace)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
