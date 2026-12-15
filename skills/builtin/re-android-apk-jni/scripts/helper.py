#!/usr/bin/env python3
"""re-android-apk-jni 辅助脚本 —— APK 分诊 / 加固指纹 / 串与端点抽取 / Frida 模板生成（零第三方依赖）。

子命令：
  scan         APK 分诊：zip 条目、dex 数量、abi/.so 清单、加固指纹（lib/类名/条目名三路）、
               URL / api 路径 / 疑似密钥 / 证书抽取，出 verdict + next_actions
  strings      在 dex / lib/**/*.so / assets 里做 ASCII + UTF-16LE 串提取，逐条报来源条目
  gen-frida    生成 Java 层 / Native 层 / RegisterNatives 三套 hook 模板（--out 可省略走 stdout）

示例：
  python3 helper.py scan ./app.apk --json
  python3 helper.py strings ./app.apk --grep 'api|sign' --json
  python3 helper.py gen-frida --kind native --module libfoo.so --export Java_com_x_y_z --out hook.js

约定：每个子命令失败都打中文错误并以 rc=2 退出；--json 的 stdout 只放 JSON，人类提示走 stderr。
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import zipfile
from collections import Counter

# ------------------------------------------------------------------ 常量

MAX_ENTRY_BYTES = 8 * 1024 * 1024       # 单条目最多读这么多，超了截断并记账
MAX_TOTAL_BYTES = 96 * 1024 * 1024      # 一次 scan/strings 的总读取预算
MAX_ROWS = 4000                         # 抽取结果上限，防 dex 里几十万条串把 JSON 撑爆

DEX_RE = re.compile(r"^classes\d*\.dex$")
LIB_RE = re.compile(r"^lib/([^/]+)/(lib[^/]+\.so)$")
TEXTISH_RE = re.compile(r"^(?:assets|res/raw|res/xml)/")

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s\"'<>()\\]{4,200}")
API_RE = re.compile(r"(?i)(?<![\w.])/(?:api|apis|rest|gateway|v\d{1,2})/[A-Za-z0-9_\-./{}$?=&#%]{1,120}")
HEX_RE = {32: re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
          40: re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])"),
          64: re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")}
B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
PEM_RE = re.compile(r"-----BEGIN [A-Z ]+-----")

# 加固指纹：lib 名 / 类名 / zip 条目名 三路，任一命中只算"方向"，三方交叉才叫结论。
# classes 里写 java 点分名，比对时换成 dex 里的 Lcom/stub/StubApp; 形态。
HARDENING = [
    {"vendor": "360加固", "libs": ["libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so", "libjiagu_a64.so"],
     "classes": ["com.stub.StubApp"], "entries": ["assets/libjiagu*", "assets/libjiagu*.so"]},
    {"vendor": "腾讯乐固", "libs": ["libshell*.so", "libshella-*.so", "libshellx-*.so"],
     "classes": ["com.tencent.StubShell"], "entries": ["assets/0OO00l111l1l*"]},
    {"vendor": "梆梆加固", "libs": ["libsecexe.so", "libsecmain.so", "libDexHelper.so", "libDexHelper-x86.so"],
     "classes": ["com.secneo.apkwrapper.ApplicationWrapper"], "entries": ["assets/bangcle_classes.jar"]},
    {"vendor": "爱加密", "libs": ["libexec.so", "libexecmain.so", "libijm*.so", "libijiami*.so"],
     "classes": ["com.shell.SuperApplication", "s.h.e.l.l.S"],
     "entries": ["assets/ijiami.dat", "assets/ijiami.ajm"]},
    {"vendor": "娜迦加固", "libs": ["libchaosvmp.so", "libddog.so", "libfdog.so", "libedog.so"],
     "classes": ["com.chaosvmp.ApplicationWrapperClass"], "entries": []},
    {"vendor": "百度加固", "libs": ["libbaiduprotect.so", "libbaiduprotect_x86.so"],
     "classes": ["com.baidu.protect.StubApplication"], "entries": []},
    {"vendor": "阿里聚安全", "libs": ["libmobisec.so", "libsgmain.so", "libsgsecuritybody.so", "libfakejni.so"],
     "classes": ["com.ali.mobisecenhance.StubApplication"], "entries": []},
]

MANIFEST_TOKENS = ["networkSecurityConfig", "usesCleartextTraffic", "exported", "debuggable",
                   "allowBackup", "scheme", "android.intent.action.VIEW", "taskAffinity"]

DEFAULT_STRINGS_FILTER = re.compile(r"(?i)http|api|key|token|secret|sign|/v\d/")


# ------------------------------------------------------------------ 基础

def _err(msg: str) -> None:
    print("[错误] " + msg, file=sys.stderr)


def _note(msg: str) -> None:
    print("[提示] " + msg, file=sys.stderr)


def open_apk(path: str):
    """打开 APK（就是个 zip）。返回 (ZipFile, err)。"""
    try:
        return zipfile.ZipFile(path, "r"), None
    except FileNotFoundError:
        _err("文件不存在: %s" % path)
        return None, "missing"
    except IsADirectoryError:
        _err("这是目录不是 APK: %s" % path)
        return None, "isdir"
    except zipfile.BadZipFile:
        _err("不是合法 zip/APK（APK 本身就是 zip，先 unzip -l 确认）: %s" % path)
        return None, "badzip"
    except OSError as exc:
        _err("打开失败: %s (%s)" % (path, exc))
        return None, "oserror"


def read_entry(zf, info, limit: int = MAX_ENTRY_BYTES):
    """读一个 zip 条目，最多 limit 字节。返回 (blob, note)；note 非空表示截断/读取问题。"""
    try:
        with zf.open(info) as fh:
            blob = fh.read(limit + 1)
    except RuntimeError as exc:          # 加密条目
        return b"", "加密条目读不出(%s)" % exc
    except (OSError, zipfile.BadZipFile) as exc:
        return b"", "读取失败(%s)" % exc
    if len(blob) > limit:
        return blob[:limit], "超长截断至 %d 字节" % limit
    return blob, None


def iter_strings(blob: bytes, min_len: int = 4):
    """ASCII + UTF-16LE 双路提取。产出 (offset, encoding, text)。"""
    for m in ASCII_RE.finditer(blob):
        if len(m.group()) >= min_len:
            yield m.start(), "ascii", m.group().decode("ascii", "replace")
    for m in UTF16_RE.finditer(blob):
        raw = m.group()
        if len(raw) // 2 >= min_len:
            yield m.start(), "utf16le", raw.decode("utf-16-le", "replace")


def _uniq_push(bucket, seen, value, src, limit=80):
    """去重入桶。value 允许是 str 或 dict（dict 用 json 键去重）。"""
    key = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    if key in seen or len(bucket) >= limit:
        return
    seen.add(key)
    bucket.append({"value": value, "source": src})


# ------------------------------------------------------------------ scan：结构

def entry_stats(infos):
    top = Counter()
    for info in infos:
        parts = info.filename.split("/")
        top[parts[0] if len(parts) > 1 else "<root>"] += 1
    return [{"name": k, "count": v} for k, v in top.most_common(12)]


def manifest_scan(zf, infos):
    target = next((i for i in infos if i.filename == "AndroidManifest.xml"), None)
    if target is None:
        return {"present": False, "format": None, "size": 0, "attr_hits": [],
                "note": "缺 AndroidManifest.xml，不是可安装 APK（或已被剥离）"}
    blob, note = read_entry(zf, target, 2 * 1024 * 1024)
    head = blob[:4]
    if head == b"\x03\x00\x08\x00":
        fmt = "axml"
    elif head[:1] == b"<":
        fmt = "plainxml"
    else:
        fmt = "unknown"
    hits = []
    for tok in MANIFEST_TOKENS:
        in_ascii = tok.encode("ascii") in blob
        in_utf16 = tok.encode("utf-16-le") in blob
        if in_ascii or in_utf16:
            hits.append({"token": tok,
                         "encoding": "ascii" if in_ascii else "utf16le"})
    return {"present": True, "format": fmt, "size": target.file_size,
            "attr_hits": hits, "note": note}


def dex_stats(zf, infos):
    out = []
    for info in infos:
        if DEX_RE.match(info.filename):
            out.append({"name": info.filename, "size": info.file_size,
                        "compress": info.compress_size})
    out.sort(key=lambda x: x["name"])
    return out


def native_stats(infos):
    abis = {}
    for info in infos:
        m = LIB_RE.match(info.filename)
        if m:
            abis.setdefault(m.group(1), []).append(m.group(2))
    rows = [{"abi": abi, "libs": sorted(set(libs)), "count": len(set(libs))}
            for abi, libs in sorted(abis.items())]
    flat = sorted({lib for r in rows for lib in r["libs"]})
    return {"abi_count": len(rows), "abis": rows, "all_libs": flat, "lib_count": len(flat)}


# ------------------------------------------------------------------ scan：加固指纹

def hardening_scan(zf, infos, dex_rows, native, unc_bytes):
    """三路命中：lib 名（zip 条目）、类名（dex/so 字节里的 Lcom/x/Y; 描述符）、条目名（通配）。"""
    lib_names = set(native["all_libs"])
    entry_names = [i.filename for i in infos]

    # 类名对比只需要 dex 与 .so；一次读进来复用，超出预算就跳过
    haystacks, used = [], 0
    for info in infos:
        if not (DEX_RE.match(info.filename) or LIB_RE.match(info.filename)):
            continue
        if used >= MAX_TOTAL_BYTES:
            _note("预算用尽，加固类名比对只覆盖了前 %d 字节" % used)
            break
        blob, _ = read_entry(zf, info)
        used += len(blob)
        haystacks.append((info.filename, blob))

    vendors = []
    for spec in HARDENING:
        lib_hits = [n for n in lib_names
                    if any(fnmatch.fnmatchcase(n, p) for p in spec["libs"])]
        cls_hits = []
        for cls in spec["classes"]:
            needle = cls.replace(".", "/").encode("ascii")
            for fname, blob in haystacks:
                if needle in blob:
                    cls_hits.append({"class": cls, "in": fname})
                    break
        ent_hits = [e for e in entry_names
                    if spec["entries"] and any(fnmatch.fnmatchcase(e, p) for p in spec["entries"])]
        cats = sum(1 for x in (lib_hits, cls_hits, ent_hits) if x)
        if cats == 0:
            continue
        vendors.append({"vendor": spec["vendor"],
                        "hits": {"lib": lib_hits, "class": cls_hits, "entry": ent_hits},
                        "categories": cats})
    vendors.sort(key=lambda v: (-v["categories"], v["vendor"]))

    dex_bytes = sum(d["size"] for d in dex_rows)
    unc_bytes = max(unc_bytes, 1)          # 分母用未压缩总量：dex 与 res 同口径比才叫占比
    cross = {"lib_hit": any(v["hits"]["lib"] for v in vendors),
             "class_hit": any(v["hits"]["class"] for v in vendors),
             "entry_hit": any(v["hits"]["entry"] for v in vendors),
             "dex_count": len(dex_rows),
             "so_count": native["lib_count"],
             "dex_bytes": dex_bytes,
             "dex_share": round(dex_bytes / unc_bytes, 4)}
    return {"matched": bool(vendors), "vendors": vendors, "cross_check": cross}


def build_verdict(scan_struct):
    hard = scan_struct["hardening"]
    cross = hard["cross_check"]
    basis = []
    if hard["matched"]:
        top = hard["vendors"][0]
        basis.append("lib 命中: %s" % (", ".join(top["hits"]["lib"]) or "无"))
        basis.append("类名命中: %s" % (", ".join(c["class"] for c in top["hits"]["class"]) or "无"))
        basis.append("dex 数量=%d, .so=%d, dex 占未压缩内容 %.1f%%"
                     % (cross["dex_count"], cross["so_count"], cross["dex_share"] * 100))
        strength = "high" if top["categories"] >= 2 else "medium"
        return {"hardening": "yes" if top["categories"] >= 2 else "likely",
                "vendor": top["vendor"],
                "confidence": strength,
                "basis": basis,
                "caveat": "指纹只给方向：必须以 lib 清单 + Application 类名 + dex 数量三方交叉确认后再下结论"}
    return {"hardening": "no", "vendor": None, "confidence": "medium",
            "basis": ["未命中已知壳的 lib/类名/条目签名",
                      "dex 数量=%d，.so=%d 个，dex 占未压缩内容 %.1f%%"
                      % (cross["dex_count"], cross["so_count"], cross["dex_share"] * 100)],
            "caveat": "dex 数量偏少、体积远小于未压缩内容时，仍按壳处理：跑 Frida 看 Application 实际类名"}


# ------------------------------------------------------------------ scan：端点与密钥

def extract_iocs(zf, infos):
    urls, api, keys, b64s, pems = [], [], [], [], []
    seen_url, seen_api, seen_key, seen_b64, seen_pem = set(), set(), set(), set(), set()
    read_total, truncated = 0, []
    for info in infos:
        if not (DEX_RE.match(info.filename) or LIB_RE.match(info.filename)
                or TEXTISH_RE.match(info.filename)):
            continue
        if read_total >= MAX_TOTAL_BYTES:
            truncated.append({"entry": info.filename, "reason": "总预算用尽"})
            break
        blob, note = read_entry(zf, info)
        if note:
            truncated.append({"entry": info.filename, "reason": note})
        read_total += len(blob)
        if not blob:
            continue
        for off, enc, text in iter_strings(blob):
            src = "%s@0x%x(%s)" % (info.filename, off, enc)
            for m in URL_RE.finditer(text):
                _uniq_push(urls, seen_url, m.group().rstrip(".,;'\")}"), src)
            for m in API_RE.finditer(text):
                _uniq_push(api, seen_api, m.group(), src)
            for width, rx in HEX_RE.items():
                for m in rx.finditer(text):
                    _uniq_push(keys, seen_key,
                               {"hex": m.group(), "hex_len": width, "bits": width * 4}, src)
            if B64_RE.search(text) and len(text) <= 200:
                for m in B64_RE.finditer(text):
                    _uniq_push(b64s, seen_b64, m.group(), src, limit=40)
            if PEM_RE.search(text):
                _uniq_push(pems, seen_pem, {"pem": PEM_RE.search(text).group()}, src, limit=20)
    cert_entries = [i.filename for i in infos
                    if re.search(r"\.(pem|p12|pfx|jks|bks|keystore|cer|crt|rsa|dsa|ec)$",
                                 i.filename, re.I)]
    return {"urls": urls, "api_paths": api, "hex_keys": keys, "base64_blobs": b64s,
            "pem_blocks": pems, "cert_entries": cert_entries,
            "budget": {"read_bytes": read_total, "limit": MAX_TOTAL_BYTES,
                       "skipped_or_truncated": truncated[:20]}}


# ------------------------------------------------------------------ scan：收尾

def next_actions(scan_struct):
    act = []
    native = scan_struct["native"]
    verdict = scan_struct["verdict"]
    iocs = scan_struct["iocs"]
    manifest = scan_struct["manifest"]

    if verdict["hardening"] in ("yes", "likely"):
        act.append("先脱壳再静态：Frida hook Application.attachBaseContext/onCreate 打印实际类名，"
                   "用 frida-dexdump / BlackDex 在 attach 之后 dump dex，落盘后再喂 jadx-mcp")
    if manifest["present"] and manifest["format"] == "axml":
        act.append("AndroidManifest.xml 是二进制 AXML：jadx-mcp 打开后先读 application/@android:name、"
                   "exported=true 组件、networkSecurityConfig、<data android:scheme>")
    if native["lib_count"]:
        act.append("逐个 .so 列导出：`unzip -p app.apk lib/%s/libxxx.so > x.so && "
                   "nm -D --defined-only x.so | grep -E 'JNI_OnLoad|Java_'`，"
                   "或 re-mcp get_exports；两种都得看到 JNI_OnLoad 才能谈动态注册"
                   % (native["abis"][0]["abi"] if native["abis"] else "<abi>"))
    if not native["lib_count"]:
        act.append("没有 .so：签名只可能在 dex 里，jadx-mcp 按 sign/token/timestamp 关键字定位拼接点")
    if iocs["hex_keys"]:
        act.append("疑似密钥 %d 条，优先验证 32 位那条与端点组合后能否复算出同一签名"
                   % len(iocs["hex_keys"]))
    if iocs["urls"]:
        act.append("把 %d 个 URL 与 %d 条 api 路径落成 capability 节点，edge_label=leads_to 指向接口测试"
                   % (len(iocs["urls"]), len(iocs["api_paths"])))
    if any(h["token"] == "usesCleartextTraffic" for h in manifest.get("attr_hits", [])):
        act.append("manifest 里出现 usesCleartextTraffic：确认是 true 还是 false，决定能否直接抓明文流量")
    act.append("分诊结论落画布 entity 节点，字段带 sha256/abi/dex 数/加固厂商，别只写“已分析”")
    return act


def scan(path: str):
    zf, err = open_apk(path)
    if err:
        return None, err
    try:
        infos = zf.infolist()
        try:
            apk_bytes = os.path.getsize(path)
        except OSError:
            apk_bytes = sum(max(i.file_size, 0) for i in infos)
        struct = {
            "file": path,
            "size": apk_bytes,
            "uncompressed_bytes": sum(max(i.file_size, 0) for i in infos),
            "entries": {"total": len(infos), "top_dirs": entry_stats(infos)},
            "manifest": manifest_scan(zf, infos),
            "dex": dex_stats(zf, infos),
            "native": native_stats(infos),
            "meta_inf": [i.filename for i in infos if i.filename.startswith("META-INF/")][:12],
        }
        struct["entries"]["dex_count"] = len(struct["dex"])
        struct["entries"]["abi_count"] = struct["native"]["abi_count"]
        struct["hardening"] = hardening_scan(zf, infos, struct["dex"], struct["native"],
                                            struct["uncompressed_bytes"])
        struct["iocs"] = extract_iocs(zf, infos)
        struct["verdict"] = build_verdict(struct)
        struct["next_actions"] = next_actions(struct)
        struct["dex_list"] = struct["dex"]
        return struct, None
    finally:
        zf.close()


# ------------------------------------------------------------------ strings

def collect_strings(path: str, grep, use_default: bool, limit: int):
    try:
        rx = re.compile(grep) if grep else (DEFAULT_STRINGS_FILTER if use_default else None)
    except re.error as exc:
        _err("--grep 不是合法正则: %r (%s)" % (grep, exc))
        return None, "badre"
    zf, err = open_apk(path)
    if err:
        return None, err
    rows, seen, read_total = [], set(), 0
    per_entry = Counter()
    try:
        for info in zf.infolist():
            if not (DEX_RE.match(info.filename) or LIB_RE.match(info.filename)
                    or TEXTISH_RE.match(info.filename)):
                continue
            if read_total >= MAX_TOTAL_BYTES:
                _note("总读取预算用尽，后续条目未扫")
                break
            blob, note = read_entry(zf, info)
            read_total += len(blob)
            if not blob:
                continue
            for off, enc, text in iter_strings(blob):
                if rx is not None and not rx.search(text):
                    continue
                key = (info.filename, text)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"entry": info.filename, "offset": "0x%x" % off,
                             "encoding": enc, "text": text})
                per_entry[info.filename] += 1
                if len(rows) >= limit:
                    break
            if len(rows) >= limit:
                _note("命中数到达上限 %d，提前收工" % limit)
                break
    except zipfile.BadZipFile:
        _err("zip 结构损坏，读到一半失败: %s" % path)
        return None, "badzip"
    finally:
        zf.close()
    return {"file": path, "count": len(rows), "filter": grep or (DEFAULT_STRINGS_FILTER.pattern
                                                                if use_default else None),
            "budget": {"read_bytes": read_total, "limit": MAX_TOTAL_BYTES},
            "per_entry": [{"entry": k, "count": v} for k, v in per_entry.most_common(20)],
            "strings": rows}, None


# ------------------------------------------------------------------ gen-frida

T_PKG = "com.example.app"

TPL_JAVA = r"""// frida -U -f __PKG__ -l __OUTNAME__ --no-pause
// Java 层打点：枚举 overload -> 逐个挂 -> 入参/返回值都打。
// 为什么不用 this.__METHOD__(...)：那会再进 hook，无限递归；调原实现用 ov.apply(this, arguments)。
Java.perform(function () {
  var CLASS = "__CLASS__";
  var METHOD = "__METHOD__";
  var cls;
  try { cls = Java.use(CLASS); } catch (e) { console.log("[!] Java.use 失败: " + e); return; }
  var group = cls[METHOD];
  var overloads = (group && group.overloads) || [];
  console.log("[*] " + CLASS + "." + METHOD + " 共 " + overloads.length + " 个 overload");
  overloads.forEach(function (ov, idx) {
    var sig = ov.argumentTypes.map(function (t) { return t.className; }).join(", ");
    console.log("[*] #" + idx + " (" + sig + ") -> " + ov.returnType.className);
    ov.implementation = function () {
      var args = [].slice.call(arguments).map(function (a) {
        try { return (a === null ? "null" : a.toString()); } catch (e) { return "<" + typeof a + ">"; }
      });
      console.log("[>] " + METHOD + "(" + args.join(", ") + ")");
      var out = ov.apply(this, arguments);
      console.log("[<] " + METHOD + " -> " + out);
      return out;
    };
  });
});
"""

TPL_NATIVE = r"""// frida -U -f __PKG__ -l __OUTNAME__ --no-pause
// Native 层：__MODULE__!__EXPORT__
// 铁律：jstring 不是普通 char*。直接 args[1].readUtf8String() 读到的是 jobject 指针的字节，
// 必须走 JNIEnv->GetStringUTFChars（Frida 封装成 Java.vm.getEnv().getStringUtf8Chars）。
var MODULE = "__MODULE__";
var EXPORT = "__EXPORT__";
var PTR = Process.pointerSize;

function jstr(env, h) {
  if (h === null || h.isNull()) return "<null>";
  var p = env.getStringUtf8Chars(h);      // 返回 const char*
  var s = p.readUtf8String();
  env.releaseStringUtf8Chars(h, p);       // 与 GetStringUTFChars 配对，长跑不漏 JNI 引用
  return s;
}

function install() {
  var addr = Module.findExportByName(MODULE, EXPORT);   // getExportByName 找不到会抛，这里自己判空
  if (addr === null) return false;
  console.log("[*] attach " + MODULE + "!" + EXPORT + " @ " + addr);
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.env = Java.vm.getEnv();
      console.log("[>] arg0(JNIEnv*)=" + args[0] + " arg1(jstring)=" + jstr(this.env, args[1]));
      if (PTR && !args[2].isNull()) console.log("[>] arg2=" + jstr(this.env, args[2]));
    },
    onLeave: function (retval) {
      console.log("[<] retval(jstring)=" + jstr(this.env, retval));
    }
  });
  return true;
}

// 静态注册的导出可能在 JNI_OnLoad 之后才可解析；模块没加载就轮询。
var tries = 0;
(function wait() {
  if (install()) return;
  if (++tries > 200) { console.log("[!] 200 次仍未等到 " + MODULE + "，确认 abi 与进程一致"); return; }
  setTimeout(wait, 50);
})();
"""

TPL_REGNATIVES = r"""// frida -U -f __PKG__ -l __OUTNAME__ --no-pause
// 动态注册抓表：RegisterNatives(JNIEnv*, jclass, const JNINativeMethod*, jint)
// JNINativeMethod = { const char* name; const char* signature; void* fnPtr; }  => 64 位每项 24 字节
var PTR = Process.pointerSize;
var ART_SYMS = [
  "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodi",
  "RegisterNatives"
];
var HOOKED = {};
var registered = 0;

function readTable(base, n) {
  var out = [];
  for (var i = 0; i < n; i++) {
    var ent = base.add(i * PTR * 3);
    var namePtr = ent.readPointer();
    var sigPtr = ent.add(PTR).readPointer();
    var fnPtr = ent.add(PTR * 2).readPointer();
    out.push({
      name: namePtr.isNull() ? "<null>" : namePtr.readUtf8String(),
      sig: sigPtr.isNull() ? "<null>" : sigPtr.readUtf8String(),
      fn: fnPtr
    });
  }
  return out;
}

function attachFn(it) {
  var key = it.fn.toString();
  if (HOOKED[key]) return;                 // 同一个 fnPtr 可能被多个类重复注册，去重
  HOOKED[key] = true;
  registered++;
  console.log("[+] #" + registered + " " + it.name + it.sig + " -> " + it.fn);
  Interceptor.attach(it.fn, {
    onEnter: function (args) {
      this.env = Java.vm.getEnv();
      var first = it.sig.charAt(1);
      console.log("[>] " + it.name + " arg1=" + args[1] +
                  (first === "L" || first === "[" ? "" : " (非引用参数，按签名解析)"));
    },
    onLeave: function (retval) {
      console.log("[<] " + it.name + " retval=" + retval);
    }
  });
}

function findArt() {
  for (var i = 0; i < ART_SYMS.length; i++) {
    var a = Module.findExportByName("libart.so", ART_SYMS[i]);
    if (a !== null) return a;
  }
  // release 版 libart 常把导出剥掉：退到符号枚举（新版 Frida 是 enumerateSymbols）
  var syms = Module.enumerateSymbolsSync ? Module.enumerateSymbolsSync("libart.so")
                                          : Module.enumerateSymbols("libart.so");
  for (var j = 0; j < syms.length; j++) {
    if (syms[j].name.indexOf("RegisterNatives") !== -1) return syms[j].address;
  }
  return null;
}

Java.perform(function () {
  var addr = findArt();
  if (addr === null) { console.log("[!] libart.so 里找不到 RegisterNatives"); return; }
  console.log("[*] RegisterNatives @ " + addr);
  Interceptor.attach(addr, {
    onEnter: function (args) {
      var n = args[3].toInt32();
      if (n <= 0 || n > 512) return;       // 异常条目数直接跳过，防读飞
      var cls = "<unknown>";
      try { cls = Java.vm.getEnv().getClassName(args[1]); } catch (e) {}
      console.log("[*] " + cls + " 注册 " + n + " 个 native 方法");
      var list = readTable(args[2], n);
      list.forEach(function (it) {
        console.log("    " + it.name + " " + it.sig + " @ " + it.fn);
        attachFn(it);
      });
    }
  });
});
"""

TEMPLATES = {
    "java": ("frida_java_hook.js", TPL_JAVA),
    "native": ("frida_native_hook.js", TPL_NATIVE),
    "registernatives": ("frida_registernatives.js", TPL_REGNATIVES),
}


def render_template(kind: str, cls: str, method: str, module: str, export: str,
                    pkg: str, outname: str) -> str:
    tpl = TEMPLATES[kind][1]
    return (tpl.replace("__PKG__", pkg)
               .replace("__OUTNAME__", outname)
               .replace("__CLASS__", cls)
               .replace("__METHOD__", method)
               .replace("__MODULE__", module)
               .replace("__EXPORT__", export))


def gen_frida(kind: str, cls, method, module, export, pkg, out):
    default_name, _ = TEMPLATES[kind]
    outname = out if out else default_name
    code = render_template(kind, cls, method, module, export, pkg, outname)
    written = None
    if out:
        try:
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(code)
            written = out
        except OSError as exc:
            _err("模板写入失败: %s (%s)" % (out, exc))
            return None, "oserror"
    return {"kind": kind, "out": written, "default_filename": default_name,
            "params": {"package": pkg, "class": cls, "method": method,
                       "module": module, "export": export},
            "lines": code.count("\n"), "bytes": len(code.encode("utf-8")),
            "code": code}, None


# ------------------------------------------------------------------ CLI

def cmd_scan(ns):
    r, err = scan(ns.apk)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    v = r["verdict"]
    print("file    : %s  %d 字节  %d 个 zip 条目" % (r["file"], r["size"], r["entries"]["total"]))
    print("manifest: %s  format=%s  %d 字节"
          % ("有" if r["manifest"]["present"] else "无", r["manifest"]["format"],
             r["manifest"]["size"]))
    if r["manifest"]["attr_hits"]:
        print("  attrs : " + ", ".join("%s(%s)" % (h["token"], h["encoding"])
                                       for h in r["manifest"]["attr_hits"]))
    print("dex     : %d 个" % len(r["dex"]))
    for d in r["dex"]:
        print("  %-14s %9d 字节  (zip 压缩后 %d)" % (d["name"], d["size"], d["compress"]))
    print("native  : %d 个 abi, %d 个 .so" % (r["native"]["abi_count"], r["native"]["lib_count"]))
    for row in r["native"]["abis"]:
        print("  %-12s %2d 个: %s" % (row["abi"], row["count"], ", ".join(row["libs"])))
    print("hardening: %s" % ("命中" if r["hardening"]["matched"] else "未命中已知签名"))
    for vend in r["hardening"]["vendors"]:
        print("  %s  类别=%d  lib=%s  class=%s  entry=%s"
              % (vend["vendor"], vend["categories"],
                 ",".join(vend["hits"]["lib"]) or "-",
                 ",".join(c["class"] for c in vend["hits"]["class"]) or "-",
                 ",".join(vend["hits"]["entry"]) or "-"))
    c = r["hardening"]["cross_check"]
    print("  cross  : lib=%s class=%s entry=%s dex=%d so=%d dex占比=%.1f%%"
          % (c["lib_hit"], c["class_hit"], c["entry_hit"], c["dex_count"],
             c["so_count"], c["dex_share"] * 100))
    print("verdict : %s%s  置信度=%s" % (v["hardening"],
                                        (" / " + v["vendor"]) if v["vendor"] else "", v["confidence"]))
    for b in v["basis"]:
        print("  basis :", b)
    print("  caveat:", v["caveat"])
    iocs = r["iocs"]
    print("iocs    : urls=%d api=%d hex_keys=%d base64=%d pem=%d cert_entries=%d"
          % (len(iocs["urls"]), len(iocs["api_paths"]), len(iocs["hex_keys"]),
             len(iocs["base64_blobs"]), len(iocs["pem_blocks"]), len(iocs["cert_entries"])))
    for it in iocs["urls"][:8]:
        print("  url   : %s   <- %s" % (it["value"], it["source"]))
    for it in iocs["api_paths"][:8]:
        print("  api   : %s   <- %s" % (it["value"], it["source"]))
    for it in iocs["hex_keys"][:8]:
        print("  key   : %s (%d 位 hex / %d bit)   <- %s"
              % (it["value"]["hex"], it["value"]["hex_len"], it["value"]["bits"], it["source"]))
    for it in iocs["cert_entries"][:8]:
        print("  cert  : %s" % it)
    print("next:")
    for a in r["next_actions"]:
        print("  ->", a)
    return 0


def cmd_strings(ns):
    r, err = collect_strings(ns.apk, ns.grep, not ns.all, ns.limit)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print("file    : %s  命中 %d 条  过滤=%s" % (r["file"], r["count"], r["filter"]))
    for row in r["strings"][:40]:
        print("  %-28s %-10s %-8s %s" % (row["entry"], row["offset"], row["encoding"], row["text"]))
    if r["count"] > 40:
        print("  ... 余 %d 条（--json 取全量）" % (r["count"] - 40))
    print("per entry:")
    for it in r["per_entry"][:10]:
        print("  %-28s %d" % (it["entry"], it["count"]))
    return 0


def cmd_gen(ns):
    r, err = gen_frida(ns.kind, ns.cls, ns.method, ns.module, ns.export,
                       ns.package, ns.out)
    if err:
        return 2
    if ns.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    if r["out"]:
        print("已写出: %s  (%s, %d 行, %d 字节)"
              % (r["out"], r["kind"], r["lines"], r["bytes"]))
        return 0
    # --out 省略：模板走 stdout，文件名提示走 stderr，保证重定向到文件后仍是纯 JS
    _note("未指定 --out，模板已打到 stdout；默认文件名: %s" % r["default_filename"])
    sys.stdout.write(r["code"])
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        prog="helper.py",
        description="re-android-apk-jni：APK 分诊 / 加固指纹 / 串与端点抽取 / Frida 模板生成",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  helper.py scan ./app.apk --json\n"
               "  helper.py strings ./app.apk --grep 'api|sign' --json\n"
               "  helper.py gen-frida --kind registernatives --out rn.js\n"
               "  helper.py gen-frida --kind java            # 不给 --out 就打到 stdout")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="APK 分诊：结构/abi/加固指纹/端点与密钥")
    p.add_argument("apk")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("strings", help="dex/so/assets 里的 ASCII+UTF-16LE 串提取")
    p.add_argument("apk")
    p.add_argument("--grep", default=None, help="正则过滤（默认按 http|api|key|token|sign 过滤）")
    p.add_argument("--all", action="store_true", help="不过滤，全量输出")
    p.add_argument("--limit", type=int, default=4000)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_strings)

    p = sub.add_parser("gen-frida", help="生成 Java / Native / RegisterNatives hook 模板")
    p.add_argument("--kind", choices=sorted(TEMPLATES), required=True)
    p.add_argument("--class", dest="cls", default="com.example.app.SignUtil")
    p.add_argument("--method", default="sign")
    p.add_argument("--module", default="libfoo.so")
    p.add_argument("--export", default="Java_com_example_app_SignUtil_sign")
    p.add_argument("--package", default=T_PKG)
    p.add_argument("--out", default=None, help="省略时模板打到 stdout，默认文件名见 stderr")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gen)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
