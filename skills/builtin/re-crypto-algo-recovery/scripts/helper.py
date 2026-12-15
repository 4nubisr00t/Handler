#!/usr/bin/env python3
"""re-crypto-algo-recovery 辅助脚本 —— 魔改加密常量扫描 + 可定制参数加解密验算。

子命令：
  scan     在 PE/ELF 里定位 AES S-Box / TEA(XTEA/XXTEA) delta / SM4 FK / CRC32 表 /
           MD5-SHA 常量 / Blowfish P 数组 / ChaCha sigma / 自定义 Base64 码表
  cipher   用指定参数跑 TEA / XTEA / XXTEA / RC4 / Base64（含自定义码表），enc 与 dec 双向
  用法上 scan 先给出「这是哪一族、魔改点在哪」，cipher 用来做确定性验真。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys

M32 = 0xFFFFFFFF


# ------------------------------------------------------------------ 常量生成

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_inv(a):
    if a == 0:
        return 0
    for x in range(1, 256):
        if _gf_mul(a, x) == 1:
            return x
    return 0


def aes_sbox() -> bytes:
    out = bytearray()
    for x in range(256):
        b = _gf_inv(x)
        s = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        out.append(s ^ 0x63)
    return bytes(out)


def aes_inv_sbox() -> bytes:
    sb = aes_sbox()
    inv = bytearray(256)
    for i, v in enumerate(sb):
        inv[v] = i
    return bytes(inv)


def _le32(*vals):
    return b"".join(struct.pack("<I", v & M32) for v in vals)


SIGS = []


def _init_sigs():
    sb = aes_sbox()
    # AES Te0 头 4 项：S[i]*2, S[i], S[i], S[i]*3
    te0 = b""
    for i in range(4):
        s = sb[i]
        te0 += struct.pack(">I", (_gf_mul(s, 2) << 24) | (s << 16) | (s << 8) | _gf_mul(s, 3))
    SIGS.extend([
        ("aes_sbox", sb, "AES S-Box（若首字节非 0x63 即被换表）"),
        ("aes_inv_sbox", aes_inv_sbox(), "AES 逆 S-Box"),
        ("aes_te0_head", te0, "AES T 表（查表实现的特征）"),
        ("aes_rcon", bytes([0x01, 0, 0, 0, 0x02, 0, 0, 0, 0x04, 0, 0, 0]), "AES Rcon（小端 4 字节步进）"),
        ("sm4_fk", _le32(0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC), "SM4 系统参数 FK"),
        ("sm4_ck_head", _le32(0x00070E15, 0x1C232A31, 0x383F464D), "SM4 固定参数 CK（前 3 个）"),
        ("tea_delta_le", struct.pack("<I", 0x9E3779B9), "TEA/XTEA delta（小端）"),
        ("tea_delta_be", struct.pack(">I", 0x9E3779B9), "TEA/XTEA delta（大端）"),
        ("tea_nega_le", struct.pack("<I", 0x61C88647), "TEA 变体 delta = -0x9E3779B9"),
        ("xxtea_delta_le", struct.pack("<I", 0x9E3779B9), "XXTEA delta（小端）"),
        ("crc32_poly_tbl", _le32(0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419), "CRC32 查表（poly 0xEDB88320）"),
        ("crc32_rev_poly", struct.pack("<I", 0xEDB88320), "CRC32 反射多项式"),
        ("crc32c_poly_tbl", _le32(0xF26B8303, 0xE13B70F7, 0x1350F3F4, 0xC79A971F), "CRC32C 查表（poly 0x82F63B78）"),
        ("md5_iv", _le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), "MD5 初始向量"),
        ("sha1_iv", _le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0), "SHA-1 初始向量"),
        ("sha256_iv", _le32(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A), "SHA-256 初始向量"),
        ("sha256_k_head", _le32(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5), "SHA-256 轮常量 K"),
        ("sha512_iv", struct.pack(">Q", 0x6A09E667F3BCC908) + struct.pack(">Q", 0xBB67AE8584CAA73B), "SHA-512 初始向量（大端）"),
        ("blowfish_p_head", struct.pack(">I", 0x243F6A88) + struct.pack(">I", 0x85A308D3), "Blowfish P 数组（pi 小数）"),
        ("chacha_sigma", b"expand 32-byte k", "ChaCha/Salsa20 sigma"),
        ("rc4_identical_table", bytes(range(256)), "RC4 恒等置换表（KSA 前的初始化，启发式）"),
        ("des_ip_head", bytes.fromhex("3a322a222a7a7275"), "DES 初始置换相关表尾（启发式）"),
    ])


_init_sigs()

B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


# ------------------------------------------------------------------ 节表（用于报偏移归属）

def sections(buf: bytes):
    out = []
    if buf[:2] == b"MZ":
        lfa = struct.unpack_from("<I", buf, 0x3C)[0]
        nsec = struct.unpack_from("<H", buf, lfa + 6)[0]
        optsz = struct.unpack_from("<H", buf, lfa + 20)[0]
        base = lfa + 24 + optsz
        for i in range(nsec):
            o = base + i * 40
            if o + 40 > len(buf):
                break
            name = buf[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
            rsz, ptr = struct.unpack_from("<I", buf, o + 16)[0], struct.unpack_from("<I", buf, o + 20)[0]
            out.append((name, ptr, rsz))
    elif buf[:4] == b"\x7fELF":
        is64 = buf[4] == 2
        e = "<" if buf[5] == 1 else ">"
        if is64:
            shoff = struct.unpack_from(e + "Q", buf, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x3A)
        else:
            shoff = struct.unpack_from(e + "I", buf, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", buf, 0x2E)
        raw = []
        for i in range(shnum):
            o = shoff + i * shentsize
            if o + shentsize > len(buf):
                break
            if is64:
                nm, _, _, _, of, sz = struct.unpack_from(e + "IIQQQQ", buf, o)
            else:
                nm, _, _, _, of, sz = struct.unpack_from(e + "IIIIII", buf, o)
            raw.append((nm, of, sz))
        if shstrndx < len(raw):
            stroff = raw[shstrndx][1]
            for nm, of, sz in raw:
                p = stroff + nm
                end = buf.find(b"\0", p)
                name = buf[p:end].decode("latin-1", "replace") if end > 0 else ""
                out.append((name, of, sz))
    return out


def _where(spans, off):
    for name, ptr, size in spans:
        if ptr <= off < ptr + max(size, 1):
            return name
    return "?"


# ------------------------------------------------------------------ scan

def cmd_scan(ns):
    with open(ns.file, "rb") as fh:
        buf = fh.read()
    spans = sections(buf)
    hits = []
    for name, sig, note in SIGS:
        start, found = 0, []
        while True:
            off = buf.find(sig, start)
            if off < 0 or len(found) >= 5:
                break
            found.append({"offset": hex(off), "section": _where(spans, off)})
            start = off + 1
        if found:
            hits.append({"name": name, "note": note, "len": len(sig), "sites": found})
    # 自定义 Base64 码表
    alphabets = []
    import re
    for m in re.finditer(rb"[A-Za-z0-9+/=_-]{64,}", buf):
        cand = m.group().decode("latin-1")[:64]
        if len(set(cand)) < 60:
            continue
        std = "standard" if cand == B64_STD else ("url-safe" if cand == B64_URL else "custom")
        alphabets.append({"offset": hex(m.start()), "section": _where(spans, m.start()),
                          "kind": std, "alphabet": cand})
        if len(alphabets) >= 5:
            break
    verdict = []
    names = {h["name"] for h in hits}
    if names & {"aes_sbox", "aes_inv_sbox", "aes_te0_head"}:
        got = []
        if "aes_sbox" in names:
            got.append("正 S-Box")
        if "aes_inv_sbox" in names:
            got.append("逆 S-Box")
        if "aes_te0_head" in names:
            got.append("Te0")
        verdict.append("aes-like（命中 %s；T 表实现常只留逆 S-Box/Te0，没有正 S-Box 不代表不是 AES；"
                       "首字节非 0x63 即被换表）" % "/".join(got))
    if names & {"tea_delta_le", "tea_delta_be", "tea_nega_le", "xxtea_delta_le"}:
        verdict.append("tea-family（delta 命中；魔改常改 delta/轮数/位移 4-5）")
    if "sm4_fk" in names:
        verdict.append("sm4（FK 命中；S-Box 被换则需人工比对 256 字节）")
    if names & {"crc32_poly_tbl", "crc32c_poly_tbl"}:
        verdict.append("crc32（查表实现；改表头 = 魔改多项式）")
    if names & {"md5_iv", "sha1_iv", "sha256_iv", "sha256_k_head", "sha512_iv"}:
        verdict.append("hash（IV/轮常量命中；改 IV = 魔改哈希）")
    if "chacha_sigma" in names:
        verdict.append("chacha/salsa20（sigma 命中）")
    if "blowfish_p_head" in names:
        verdict.append("blowfish（P 数组命中）")
    if alphabets:
        verdict.append("base64（码表 %d 处，其中 custom %d 处）"
                       % (len(alphabets), sum(1 for a in alphabets if a["kind"] == "custom")))
    if not verdict:
        verdict.append("no-known-constant：先按字符串找 encrypt/decrypt，再断点抓轮密钥")
    actions = [
        "定位常量后：re-mcp get_xrefs_to(常量地址) 找引用它的函数，即加密/解密体",
        "函数体里核对循环轮数（TEA 32 / XXTEA 6+52/n / AES 10-14）与位移常量（4/5）",
        "断点取真实轮密钥：gdb break *ADDR / x64dbg SetBreakpoint(ADDR) → GetAllRegisters/ReadMemory",
        "用 helper.py cipher 按抓到的参数做 enc/dec 对照，逐字节对齐后再写逆推脚本",
    ]
    out = {"file": ns.file, "size": len(buf), "sha256": hashlib.sha256(buf).hexdigest(),
           "hits": hits, "base64_alphabets": alphabets, "verdict": verdict,
           "next_actions": actions}
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("file   :", out["file"], " size:", out["size"])
    print("sha256 :", out["sha256"])
    for h in hits:
        print("  %-18s %-42s %s" % (h["name"], ",".join(s["offset"] + "@" + s["section"] for s in h["sites"]),
                                    h["note"]))
    for a in alphabets:
        print("  base64[%s] %s %s" % (a["kind"], a["offset"], a["alphabet"]))
    print("verdict:", "; ".join(verdict))
    for a in actions:
        print("  ->", a)
    return 0


# ------------------------------------------------------------------ 分组加解密

def tea_enc(v0, v1, k, rounds, delta):
    s = 0
    for _ in range(rounds):
        s = (s + delta) & M32
        v0 = (v0 + ((((v1 << 4) & M32) + k[0]) ^ ((v1 + s) & M32) ^ ((v1 >> 5) + k[1]))) & M32
        v1 = (v1 + ((((v0 << 4) & M32) + k[2]) ^ ((v0 + s) & M32) ^ ((v0 >> 5) + k[3]))) & M32
    return v0, v1


def tea_dec(v0, v1, k, rounds, delta):
    s = (delta * rounds) & M32
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) & M32) + k[2]) ^ ((v0 + s) & M32) ^ ((v0 >> 5) + k[3]))) & M32
        v0 = (v0 - ((((v1 << 4) & M32) + k[0]) ^ ((v1 + s) & M32) ^ ((v1 >> 5) + k[1]))) & M32
        s = (s - delta) & M32
    return v0, v1


def xtea_enc(v0, v1, k, rounds, delta):
    s = 0
    for _ in range(rounds):
        v0 = (v0 + (((((v1 << 4) & M32) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M32
        s = (s + delta) & M32
        v1 = (v1 + (((((v0 << 4) & M32) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M32
    return v0, v1


def xtea_dec(v0, v1, k, rounds, delta):
    s = (delta * rounds) & M32
    for _ in range(rounds):
        v1 = (v1 - (((((v0 << 4) & M32) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M32
        s = (s - delta) & M32
        v0 = (v0 - (((((v1 << 4) & M32) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M32
    return v0, v1


def xxtea_enc(v, k, delta):
    n = len(v)
    if n < 2:
        return v
    rounds = 6 + 52 // n
    s, z = 0, v[n - 1]
    while rounds > 0:
        s = (s + delta) & M32
        e = (s >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & M32) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z))
            v[p] = (v[p] + mx) & M32
            z = v[p]
        y = v[0]
        mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & M32) ^ ((s ^ y) + (k[((n - 1) & 3) ^ e] ^ z))
        v[n - 1] = (v[n - 1] + mx) & M32
        z = v[n - 1]
        rounds -= 1
    return v


def xxtea_dec(v, k, delta):
    n = len(v)
    if n < 2:
        return v
    rounds = 6 + 52 // n
    s = (rounds * delta) & M32
    y = v[0]
    while rounds > 0:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & M32) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z))
            v[p] = (v[p] - mx) & M32
            y = v[p]
        z = v[n - 1]
        mx = ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) & M32) ^ ((s ^ y) + (k[e] ^ z))
        v[0] = (v[0] - mx) & M32
        y = v[0]
        s = (s - delta) & M32
        rounds -= 1
    return v


def rc4(data: bytes, key: bytes, drop: int = 0) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for _ in range(drop):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
    for ch in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(ch ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def b64_decode(data: str, alphabet: str) -> bytes:
    tbl = {c: i for i, c in enumerate(alphabet)}
    bits = nbits = 0
    out = bytearray()
    for ch in data:
        if ch in "=\r\n ":
            continue
        if ch not in tbl:
            raise ValueError("字符 %r 不在码表里" % ch)
        bits = (bits << 6) | tbl[ch]
        nbits += 6
        if nbits >= 8:
            nbits -= 8
            out.append((bits >> nbits) & 0xFF)
    return bytes(out)


def b64_encode(data: bytes, alphabet: str) -> str:
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk + b"\0" * (3 - len(chunk)), "big")
        for k in range(4):
            if k <= len(chunk):
                out.append(alphabet[(n >> (18 - 6 * k)) & 63])
            else:
                out.append("=")
    return "".join(out)


# ------------------------------------------------------------------ cipher

def cmd_cipher(ns):
    algo = ns.algo
    mode = ns.mode
    raw = b""
    if not (algo == "b64" and mode == "dec"):
        if ns.data:
            try:
                raw = bytes.fromhex(ns.data.replace("0x", "").replace(" ", ""))
            except ValueError:
                print("error: --data 不是合法 hex（b64 解密请用 --data 直接给密文串）", file=sys.stderr)
                return 2
        else:
            raw = (ns.text or "").encode()
    key = bytes.fromhex((ns.key or "").replace("0x", "").replace(" ", ""))
    delta = ns.delta & M32
    out = {"algo": algo, "mode": mode, "delta": hex(delta), "rounds": ns.rounds,
           "in": (ns.data or ns.text or "") if (algo == "b64" and mode == "dec") else raw.hex()}
    if algo in ("tea", "xtea"):
        if len(key) != 16 or len(raw) % 8:
            print("error: %s 需要 16 字节 key 与 8 的倍数长度数据" % algo, flush=True)
            return 2
        k = list(struct.unpack("<4I", key))
        res = bytearray()
        fn = (tea_enc if algo == "tea" else xtea_enc) if mode == "enc" else (tea_dec if algo == "tea" else xtea_dec)
        for i in range(0, len(raw), 8):
            v0, v1 = struct.unpack_from("<2I", raw, i)
            a, b = fn(v0, v1, k, ns.rounds, delta)
            res += struct.pack("<2I", a, b)
        out["out"] = bytes(res).hex()
    elif algo == "xxtea":
        if len(key) != 16 or len(raw) % 4:
            print("error: xxtea 需要 16 字节 key 与 4 的倍数长度数据", flush=True)
            return 2
        k = list(struct.unpack("<4I", key))
        v = list(struct.unpack("<%dI" % (len(raw) // 4), raw))
        v = xxtea_enc(v, k, delta) if mode == "enc" else xxtea_dec(v, k, delta)
        out["out"] = struct.pack("<%dI" % len(v), *v).hex()
    elif algo == "rc4":
        out["out"] = rc4(raw, key, ns.drop).hex()
    elif algo == "b64":
        if mode == "dec":
            txt = ns.data or (ns.text or "")
            out["out"] = b64_decode(txt, ns.alphabet).hex()
        else:
            out["out"] = b64_encode(raw, ns.alphabet)
    else:
        print("unknown algo", file=sys.stderr)
        return 2
    if ns.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print("%s/%s delta=%s rounds=%d" % (algo, mode, hex(delta), ns.rounds))
    print("in :", out["in"])
    print("out:", out["out"])
    try:
        print("txt:", bytes.fromhex(out["out"]).decode("utf-8"))
    except Exception:
        pass
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-crypto-algo-recovery：魔改加密常量扫描 + 可定制参数加解密验算",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py scan ./chall --json\n"
               "  helper.py cipher --algo tea --mode enc --key 00000000000000000000000000000000 "
               "--data 0000000000000000 --json\n"
               "  helper.py cipher --algo b64 --mode dec --alphabet 'ZYX...' --data 'xxx'")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan", help="常量指纹扫描")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)
    p = sub.add_parser("cipher", help="TEA/XTEA/XXTEA/RC4/Base64 验算")
    p.add_argument("--algo", required=True, choices=["tea", "xtea", "xxtea", "rc4", "b64"])
    p.add_argument("--mode", required=True, choices=["enc", "dec"])
    p.add_argument("--key", default="")
    p.add_argument("--data", default="", help="hex 数据（b64 模式可直接给密文串）")
    p.add_argument("--text", default="")
    p.add_argument("--delta", type=lambda v: int(v, 0), default=0x9E3779B9)
    p.add_argument("--rounds", type=int, default=32)
    p.add_argument("--drop", type=int, default=0)
    p.add_argument("--alphabet", default=B64_STD)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_cipher)
    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
