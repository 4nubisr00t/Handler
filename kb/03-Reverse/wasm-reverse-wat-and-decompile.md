---
id: wasm-reverse-wat-and-decompile
title: "WebAssembly 逆向：段表、线性内存数据段与 JS 胶水"
category: 03-Reverse
subcategory: language
summary: "按段表与 LEB128 定位数据段和导出函数，结合 WAT/反编译与 Node 预言机还原逻辑。"
glibc_versions: ["any"]
arch: [wasm32, wasm64, any]
platform: [windows, linux, any]
primitives: [wasm, linear-memory]
provides: [unpacking, symbol-recovery, oracle-call]
mitigations_bypass: [wasm-anti-debug, minified-js]
reliability: medium
verified_on: []
tags: [wasm, WebAssembly, wasm2wat, wasm-decompile, wasm-objdump, wasm2c, wabt, LEB128, linear-memory, data-segment, nodejs]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/field-notes.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/reversing-tools-basic-methods/README.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

- 文件头 8B：`00 61 73 6d`（`\0asm`）+ `01 00 00 00`（version=1，LE u32）。只有前 8B、后面空的文件是截断，必须报错而不是给空段表。
- 段编码：`id(u8) + size(u16 变长 LEB128 的 u32) + 载荷(size 字节)`。u32 LEB128 最多 5 字节；第 6 字节仍带 continuation bit 说明坏文件。段边界必须能精确走到文件末尾。

| id | 段 | 关键内容 | id | 段 | 关键内容 |
| --- | --- | --- | --- | --- | --- |
| 0 | custom | 首字段是名字；`"name"` 是符号恢复唯一来源 | 6 | global | 初始化表达式、可变性 |
| 1 | type | `0x60` 函数类型 + 参数/返回类型向量 | 7 | export | 名字 + kind(0 func/1 table/2 mem/3 global) + **索引** |
| 2 | import | `module.name` + kind + 描述 | 8 | start | 启动函数索引；实例化时立即执行 |
| 3 | function | 本地函数类型索引向量 | 9 | element | `call_indirect` 的表初始化 |
| 4 | table | 元素类型 + limits | 10 | code | 函数体，逐个带 size 前缀 |
| 5 | memory | limits（页数） | 11 | data | 静态数据段，明文常量/字符串通常在这里 |
| 6 | global | 见右 | 12 | data count | bulk memory 的 data 段计数（出现时在 code 前） |

- **线性内存**：每页 65536 字节。memory limits 常见 flags `0x00`=仅 min、`0x01`=min+max；threads/memory64 扩展另有 flag/宽度，先按实际工具链确认。
- **data 段（bulk memory）**：flag `0`=active、内存 0、offset 表达式（以 `0x0b` end）+ 字节；flag `1`=passive、仅字节；flag `2`=active、显式 memidx + offset 表达式 + 字节。MVP 只支持 flag 0。WAT 中形如 `(data (i32.const 1024) "flag{...}")`。
- **索引空间**：import 的函数占用最低索引；函数索引 = 内部函数在 code 段的体序号 + `n_imports`。export/start/element 用的是完整索引。查 code 体必须先做这个减法。
- name custom 段常见于带名字的构建；线上/Emscripten 默认常没有，此时只能靠 export 表、import 表、start 与调用图给函数命名。
- JS 胶水典型形态：Emscripten 导出 `_main`/`_malloc`/`_free`、`HEAPU8`/`HEAP32`，提供 `ccall`/`cwrap`、`onRuntimeInitialized`；WASI 常见 `fd_write`/`proc_exit`/`path_open` 导入；有些模块用 `WebAssembly.instantiateStreaming` 或把 wasm 字节 base64 内嵌在 JS 中。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 标准 section 顺序固定：type → import → function → table → memory → global → export → start → element → data count → code → data；custom 可在任意位置，但工具链通常把 `name` 放末尾。手工拼 fixture 时顺序错会触发“Type section can not occur after Name section”等错误。
- `data` 段是否在实例化后立即写入线性内存，取决于活动性：active 段自动拷贝；passive 段要等 `memory.init`/`data.drop`。看到“offset 0 / 找不到常量”先确认是不是 passive，或 offset 由 `global.get` 算出来。
- 线性内存的地址从 0 开始；WAT 里的 `(data (i32.const N) ...)` 的 N 就是线性的字节偏移。字符串通常没有 NUL 结尾，长度由代码里的长度参数/`strlen`-like 循环决定；读内存时用 `(addr,len)`。
- 导出函数可以作为预言机：先按 `WebAssembly.Module.imports()` 给每个 import 建桩，缺一个就会 `LinkageError`。若导出为空，逻辑可能在 `start`、element 表初始化或 JS 胶水里，不是“没逻辑”。
- 导出 index 不是 code 体序号：`body_index = func_index - n_imported_funcs`；`call_indirect` 的目标在 table 中，是另一套索引空间，别把 element 段当成代码。
- 内存增长会 detach 旧的 `ArrayBuffer`/类型数组视图；每次 `memory.grow` 后重新取 `new Uint8Array(memory.buffer)`。导入的内存由 JS 持有，导出内存从 `instance.exports.memory` 取；两者可能同时存在。
- `wasm2wat` 是文本反汇编（保真度高）；`wasm-decompile` 是类 C 伪代码（好读但可能丢控制流细节）；`wasm2c` 生成 C 后依赖 `wasm-rt.h`/`wasm-rt-impl.c` 编译。遇到不一致时以 `wasm-objdump -d` 和原始字节为准。
- 模块和 JS 胶水要一起看：密钥、数据解码、参数整形、网络请求、flag 拆分都可能在 JS 里；只逆 wasm 会漏掉一半。反编译 wasm 前先 `strings`/格式化 JS，找 `WebAssembly.instantiate`、`exports`、`HEAP`、`ccall`。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
wasm-objdump -x -d m.wasm > m.dump          # 段详情 + 反汇编，先看 import/export/data
wasm2wat m.wasm -o m.wat                    # 保留 type/function 索引关系，适合改常量/跳转
wasm-decompile m.wasm -o m.dcmp             # 类 C，大模块更好读
wasm2c m.wasm -o m.c && gcc -O2 m.c wasm-rt-impl.c -o m   # 需要 wasm-rt.h/wasm-rt-impl.h
# 改完 WAT 回编并跑
wat2wasm patched.wat -o patched.wasm
```

```python
# wasm_sections.py：校验文件头、逐段打印 id/offset/size，截断立即报错
import sys
b = open(sys.argv[1], "rb").read()
assert b[:4] == b"\0asm" and b[4:8] == b"\x01\0\0\0", "bad wasm header/version"
def uleb(p):
    v = s = 0
    while True:
        if p >= len(b):
            raise ValueError("truncated LEB128")
        x = b[p]; p += 1
        v |= (x & 0x7f) << s
        if not (x & 0x80):
            return v, p
        s += 7
        if s > 35:
            raise ValueError("LEB128 u32 too long")
p = 8
while p < len(b):
    start = p
    sid = b[p]; p += 1
    size, p = uleb(p)
    end = p + size
    if end > len(b):
        raise ValueError("section %d truncated: %d > %d" % (sid, end, len(b)))
    print("id=%2d off=%#x size=%d head=%s" % (sid, start, size, b[p:p+16].hex()))
    p = end
assert p == len(b), "trailing bytes"
```

```javascript
// wasm_oracle.mjs：node wasm_oracle.mjs m.wasm [ONLY_EXPORT]；缺 import 时按报错补桩
import fs from "node:fs";
const bytes = fs.readFileSync(process.argv[2]);
const ONLY = process.argv[3] || null;
const MEM_PAGES = 16;                        // 有导入 memory 时按其 min/max 调整
const mod = new WebAssembly.Module(bytes);
const imports = {};
for (const imp of WebAssembly.Module.imports(mod)) {
  imports[imp.module] ??= {};
  if (imp.kind === "function") imports[imp.module][imp.name] = (...a) => 0;
  else if (imp.kind === "memory") imports[imp.module][imp.name] = new WebAssembly.Memory({ initial: MEM_PAGES });
  else if (imp.kind === "table") imports[imp.module][imp.name] = new WebAssembly.Table({ initial: 16, element: "anyfunc" });
  else if (imp.kind === "global") imports[imp.module][imp.name] = new WebAssembly.Global({ value: "i32", mutable: true }, 0);
}
console.log("imports", WebAssembly.Module.imports(mod));
console.log("exports", WebAssembly.Module.exports(mod));
let inst;
try { inst = new WebAssembly.Instance(mod, imports); }
catch (e) { console.log("instantiate failed:", e.message); process.exit(1); }
for (const e of WebAssembly.Module.exports(mod)) {
  if (e.kind !== "function" || (ONLY && e.name !== ONLY)) continue;
  for (let i = 0; i < 256; i++) {
    try { const r = inst.exports[e.name](i); if (i < 8 || r) console.log(e.name, i, r); }
    catch (err) { console.log(e.name, i, "trap:", err.message); break; }
  }
}
const mem = inst.exports.memory ||
  Object.values(imports).flatMap((m) => Object.values(m)).find((x) => x instanceof WebAssembly.Memory);
if (mem) {
  const s = Buffer.from(new Uint8Array(mem.buffer));
  for (const needle of ["flag{", "ctf{", "HTB{"]) {
    const i = s.indexOf(needle); if (i >= 0) console.log("mem", needle, i, s.subarray(i, i + 80).toString());
  }
}
```

```javascript
// 在页面/Node 加载前包一层，记录真实胶水传了什么 import、拿到哪些 export
const real = WebAssembly.instantiate;
WebAssembly.instantiate = async function (bytes, imports = {}) {
  console.log("imports", Object.keys(imports), "memory?", Object.keys(imports.env || {}));
  const r = await real.call(WebAssembly, bytes, imports);
  console.log("exports", Object.keys((r.instance || r).exports));
  return r;
};
```

- 若 `export index` 与 code 体对不上：打印 `wasm-objdump -x` 的 import 函数数，按 `index - n_imports` 换算。若某段字符串被拆成多块，按 `data` 段的 offset 顺序拼接后再看 JS 的使用方式。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| Node 实例化报 `LinkageError` / missing import | import 未桩或类型/页数不匹配 | 用 `WebAssembly.Module.imports()` 列出全部 import；按 kind 建桩，memory 的 min/max 对齐 |
| 导出索引换算后函数错位 | 忘了 import 函数占低索引 | `body_index = export_index - n_imported_funcs`；用 objdump 的 import 列表复核 |
| 找不到 `flag{` / 数据段常量 | 字符串被拆段、passive 未初始化、offset 是 `global.get` | 看 data 段 flags；在实例化后扫线性内存；不用只扫文件里的 WAT |
| `memory.grow` 后读取旧视图得到空/旧数据 | ArrayBuffer 被 detach | 每次增长后重新取 `instance.exports.memory.buffer`；不要缓存旧 Uint8Array |
| `wasm2wat` 报 section 顺序/Type after Name | 手工改/拼二进制破坏了标准段顺序 | 标准段按固定顺序；custom `name` 放末尾；必要时用原始字节+段解析器校验 |
| `wasm2c` 编译失败 | 缺 `wasm-rt.h`/`wasm-rt-impl.c` 或实例化接口不匹配 | 从 WABT 源码的 `wasm-rt-impl.c`/`wasm-rt.h` 一起编译；或改用 WAT/objdump 读取 |
