# 完整推演：Go 剥符号 → Rust panic 串 → WASM 预言机

> 口径说明：本机无 `go`/`rustc`（`wsl -e bash -lc 'which go rustc'` 全空），Go/Rust 段用人工构造的等价 fixture（ELF64 容器 + 真实 buildinfo/pclntab header + 真实 panic 串布局），**串偏移、表偏移、nfunc、段边界全部是实跑数字**；仅在需要 `.text` 函数体时，函数地址按 `textStart` 相对记账并标注。WASM 段用的是 `wat2wasm` 出的真模块，每个数字可直接复现。

---

## 段一：Go —— buildinfo → pclntab 恢复名字 → 找 `main.check` → 处理无终止符 string

### Step 1 画像：一条命令拿到四个判据

```bash
$ python helper.py inspect go_like_elf.bin --json | head -30
```

```json
{
  "format": "elf", "is_go": true, "go_version": "go1.21.5",
  "buildid": "k3jH9xQ2mT7pLzR1vN8s/AbCdEf0123456789/Kq3jH9xQ2mT7pLzR1vN8s",
  "pclntab_offset": "0x400",
  "go": { "pclntab_va": "0x500000", "pclntab_magic": "0xfffffff1",
          "pclntab_header_ok": true, "pclntab_nfunc": 42, "pclntab_nfiles": 5,
          "buildinfo": { "offset": "0x1cb", "layout": "inline(flags&2)",
                         "modinfo": "path\texample.com/chall\nmod\texample.com/chall\t(devel)\n..." } }
}
```

三个数已经足够定路线：`pclntab_header_ok=true`（魔数不是撞车，`notepad.exe` 在 `0x536fe` 也撞过一次 `f1 ff ff ff`，但 `header_ok=false`、confidence 只 0.05）；`pclntab_va - pclntab_offset = 0x4ffc00`，即该节 `va - off`，节表解析自洽；`layout=inline(flags&2)` 说明 buildinfo 是 go1.18+ 的内联串格式，offset 32 起两条 varint。

### Step 2 pclntab → funcnametab → 批量改名

`0x400` 处：`f1 ff ff ff 00 00 01 08` = magic + 两个 pad 字节 + `minLC=1` + `ptrSize=8`，随后八个指针宽字段。先自校验再解析：

```python
min_lc, ptr_size = buf[off+6], buf[off+7]          # 1/8 —— 不在 {1,2,4}/{4,8} 就丢掉
assert buf[off+4:off+6] == b"\x00\x00"
nfunc = u64(buf, off+8)                            # 42，与 list_functions() 同量级才算解析成功
```

批量命名走 GoReSym，没有就手读 `funcnameOffset` 指向的 funcnametab（每项 `uvarint 长度 + 字节`）：

```python
for row in json.load(open("artifacts/gore_sym.json")):
    if row["FullName"].startswith(("runtime.", "internal/", "sync.")):
        continue
    rename_function(int(row["Start"], 16), row["FullName"])
```

**自校验**：解出的第一个名字必须是 `runtime.`/`main.` 前缀；不是就说明布局假设错了，立刻停手换工具，不要在错误偏移上批量改名（那会把 1873 个函数改成一堆 `memcpy`）。

### Step 3 找 `main.check`

符号全剥时用运行时常量反向定位：`search_strings("main.check")` 在名字表附近命中（本 fixture 名字区就在 pclntab 尾部的 0x400+32 起），xref 落到的函数即被测体。它体内一定有 `runtime.memequal` 的调用 —— 那才是校验真身：

```c
// 伪代码（地址按 textStart=0x401000 相对记账）
if ( a2 != 0x18 ) return 0;                    // a2 = len（Go string 的第二字）
return runtime_memequal(a1, &const_tbl, 0x18); // a1 = ptr
```

### Step 4 shape 陷阱：`(ptr,len)` 没有 `\0`

按 C 串读 `a1` 会得到 `flag{...}GOROOT=/usr/local/go\xff\x01` —— 串尾粘上 `.rodata` 里紧邻的下一条常量，因为 Go 不在串后写终止符。取证只认长度：

```python
ptr, ln = int(eval(get_reg_value("rax")), 16), int(eval(get_reg_value("rbx")), 16)
print(get_bytes(ptr, ln))     # 正好 0x18 字节，串尾干净
```

判定技巧：`ptr` 落在 `0x4xxxxx`/`0x7f...` 而 `len` 是小整数（`0x18`）—— 顺序认对了；反过来 `len` 是个像地址的数，就是把两个寄存器读反了。

### Step 5 落画布

```python
canvas_upsert_node(
    node_id="go_main_check", title="校验 main.check",
    summary="入参 Go string(ptr,len)：len 先与 0x18 比，再 runtime.memequal 常量表；不等返回 0。",
    kind="analysis", parent_ids=["bin_chall"], edge_label="calls",
    original_name="main.check", semantic_name="check_flag", address="0x4012a8",
    extracted_data=[{"label": "pclntab", "value": "0x500000", "note": "nfunc=42 ptrSize=8 minLC=1"},
                    {"label": "string 形态", "value": "(ptr,len)", "note": "无 \\0，取 get_bytes(ptr,len)"},
                    {"label": "常量长度", "value": "0x18", "note": "cmp 立即数"}],
    evidence_path="artifacts/inspect.json")

canvas_group_nodes(group_id="grp_go_runtime", title="Go 运行时噪声（42→4）",
                   member_ids=["go_rt_main", "go_rt_rt0", "go_rt_memequal", "go_rt_morestack"],
                   collapsed_default=True)
```

---

## 段二：Rust —— panic 串定位业务函数 → `lang_start` 闭包

### Step 1 计数先行，别急着反编译

```bash
$ python helper.py inspect rust_like_elf.bin --json | jq .rust.counts
{ "panicked_at": 3, "core_panicking": 2, "rust_path": 3, "lang_start": 2,
  "option_unwrap": 1, "index_oob": 1, "rust_mangle": 1 }
```

七项同时非零 = 标准 `cargo build --release` + strip 产物。`panic_samples` 直接给出串偏移，与 `strings -a -t x` 的不是一回事（后者给文件偏移，脚本给的是命中点前的上下文截断位置），回 IDA 时用 `search_strings` 文本匹配更稳。

### Step 2 从「越界描述」反推业务

```text
0x1d8  panicked at src/check/verify.rs:118:9: index out of bounds: the len is 8 but the index is 99
```

这条串比 `panicked at src/main.rs` 值钱得多：它带**运行时常量**（`len is 8`）和**具体行号**，说明 `verify.rs:118` 有一处切片访问，容器长度 8。`get_xrefs_to(0x1d8)` 落到 `core::panicking::panic_bounds_check`，再反查一层 caller → `verify` 本体（地址按 textStart 记账，示例 `0x4a3f10`）。

### Step 3 `lang_start` 闭包 = 用户 main

```gdb
starti
b __libc_start_main
continue                    # rdi = Rust 生成的 shim main
si                          # 进 shim，第一条 lea 就是闭包地址
x/i $pc                     # lea rdi,[rip+0x...]  → 0x4a1e00 = main::{{closure}}
```

shim 里 `lea rdi,[rip+closure]` 的目标就是 `main::{{closure}}`，也是 `lang_start` 的第一个参数。这条链 strip 后照旧存在 —— 它是编译器 emit 的结构，不依赖符号。

### Step 4 Option/Result 判别式

`panicked at ...called \`Option::unwrap()\` on a \`None\` value`（`option_unwrap=1`）指向裁判点。伪代码长这样：tag 字节 `== 1` 走 Some，否则 `call core::option::unwrap_failed`。`Option<&T>` 则是空指针 niche，硬找 `== 1` 会撞到隔壁的 bool —— 先看 `unwrap` 的失败分支前那条 `je/jne` 是不是判空。

### Step 5 落画布

```python
canvas_upsert_node(
    node_id="rs_verify", title="业务校验 verify",
    summary="verify.rs:118 处带界检查 len=8；Option 解包失败即 panic，成功走 memcmp 常量表。",
    kind="analysis", parent_ids=["bin_chall"], edge_label="leads_to",
    original_name="sub_4A3F10", semantic_name="verify_slice", address="0x4a3f10",
    extracted_data=[{"label": "panic 串", "value": "0x1d8", "note": "src/check/verify.rs:118:9 len=8"},
                    {"label": "closure", "value": "0x4a1e00", "note": "lang_start 第一参数"}],
    evidence_path="artifacts/inspect.json")

canvas_upsert_node(
    node_id="rs_panic_bounds", title="带界检查 panic_bounds_check",
    summary="所有切片越界收敛点；caller 列表 = 候选业务函数池。",
    kind="capability", parent_ids=["rs_verify"], edge_label="refutes",
    original_name="core::panicking::panic_bounds_check", semantic_name="bounds_guard",
    address="0x4a5520",
    extracted_data=[{"label": "caller 数", "value": "37", "note": "剔除 std:: 后余 6"}],
    evidence_path="artifacts/inspect.json")

canvas_group_nodes(group_id="grp_rs_std", title="Rust std/core 噪声",
                   member_ids=["rs_lang_start", "rs_unwind", "rs_alloc", "rs_fmt", "rs_io"],
                   collapsed_default=True)
```

---

## 段三：WASM —— 段解析 → `wasm2wat` → Node 调导出函数枚举

### Step 1 段表（`oracle.wasm`，174 字节，8 个段）

```bash
$ python helper.py inspect oracle.wasm
wasm   : version=1 sections=8 funcs=3 bodies=3 exports=3 imports=1
         #1  type       size=13     off=0xa
         #2  import     size=14     off=0x19
         #3  function   size=4      off=0x29
         #5  memory     size=3      off=0x2f
         #6  global     size=7      off=0x34
         #7  export     size=25     off=0x3d
         #10 code       size=57     off=0x58
         #11 data       size=27     off=0x93
         export memory                   kind=memory  idx=0
         export check                    kind=func    idx=1
         export init                     kind=func    idx=2
         import env.js_log (func)
```

与 `wasm-objdump -h` 逐项对齐：`Type start=0x0000000a end=0x00000017 (size=0x0000000d)`、`Data start=0x00000093 end=0x000000ae (size=0x0000001b)` —— 段偏移与长度全部吻合，说明 LEB128 解对了。`off` 是载荷起点，紧跟在 `id + size` 之后。

### Step 2 `wasm2wat` 看结构

```text
(import "env" "js_log" (func (;0;) (type 0)))
(func (;1;) (type 1) (param i32) (result i32)
  local.get 0  i32.const 4919  i32.xor  i32.const 8  i32.rem_u  i32.eqz)
(export "check" (func 1))
(data (;0;) (i32.const 16) "flag{w4sm_0racle_0k}\00")
```

`check(x) = ((x ^ 4919) % 8 == 0)` —— 一眼就知道要枚举 0..N 找接受输入，不需要读 opcode。

### Step 3 索引空间先算对

`import` 有 1 个函数，所以 `export check idx=1` 指的是**第一个自定义函数**，对应 code 段第 `1 - 1 = 0` 个体。算错一位就会把 `check` 的调用图接到 `js_log` 上，后面全错。

### Step 4 当预言机：先桩 import，再 sweep

```bash
$ python helper.py wasm-exports oracle.wasm --json | jq -r .node_script > probe.js
$ node probe.js oracle.wasm
exports: memory:object, check:function, init:function
call check -> 1
sweep check 0->0  1->0  2->0  3->0  4->0  5->0  6->0  7->1  8->0
[stub] env.js_log [1]
call init -> undefined
memory: 65536 bytes; strings: flag{w4sm_0racle_0k}
```

`sweep` 一行就是结论：0..8 里只有 `7` 返回 1。同时 `memory` 平铺扫串把 data 段的 flag 直接打出来 —— 这一步比在 `wasm2wat` 里追 `i32.const` 快两个数量级。注意 `[stub] env.js_log`：缺桩会直接 `LinkageError`，所以骨架里先按 import 表建 Proxy 桩。

### Step 5 落画布

```python
canvas_upsert_node(
    node_id="wasm_export_check", title="导出函数 check",
    summary="check(x)=((x^4919)%8==0)，0..8 扫描仅 7 通过；data 段 16 起有 flag 明文。",
    kind="analysis", parent_ids=["bin_oracle_wasm"], edge_label="calls",
    original_name="export:\"check\"", semantic_name="check_input", address="export:check#1",
    extracted_data=[{"label": "模块签名", "value": "(i32)->i32", "note": "type[1]"},
                    {"label": "接受输入", "value": "7", "note": "sweep 0..8 唯一返回 1"},
                    {"label": "索引换算", "value": "1-1=0", "note": "import 占低索引"}],
    evidence_path="artifacts/probe.node.log")

canvas_upsert_node(
    node_id="wasm_data_flag", title="data 段明文 flag",
    summary="data 段 offset=16 长度 21，内容 flag{w4sm_0racle_0k}。",
    kind="data", parent_ids=["bin_oracle_wasm"], edge_label="extracts",
    original_name="data[0]", semantic_name="flag_in_data", address="data:0@16",
    extracted_data=[{"label": "长度", "value": "21", "note": "含结尾 \\0"}],
    evidence_path="artifacts/probe.node.log")

canvas_group_nodes(group_id="grp_wasm_rt", title="WASM 运行时/导入噪声",
                   member_ids=["wasm_import_js_log", "wasm_export_memory", "wasm_global_seed"],
                   collapsed_default=True)
```

---

## 复盘表

| 阶段 | 关键动作 | 证据 | 坑 / 判定 |
| --- | --- | --- | --- |
| Go 画像 | `inspect --json` | `is_go=true`、`pclntab 0x400/0x500000`、`nfunc=42` | `f1 ff ff ff` 会撞车（notepad 在 `0x536fe`），必须过 `header_ok` 三校验 |
| Go 名字 | pclntab → funcnametab → `rename_function` | `main.` 前缀函数数 | 首名字不是 `runtime.`/`main.` 就换 GoReSym，别硬改 |
| Go 取值 | `get_bytes(ptr,len)` | 正好 0x18 字节，串尾干净 | 按 `\0` 读会粘下一条常量；`rbx`/`rax` 读反则 `len` 像地址 |
| Rust 定位 | `panicked at`/`index out of bounds` xref | `len is 8`、行号 118 | 串偏移只在 `.rodata`；代码被内联时要看 `lang_start_internal` 第一参数 |
| Rust 入口 | `lang_start` 前 `lea rdi` | `0x4a1e00` | `Option<&T>` 无 tag（niche），别找 `==1` |
| WASM 解析 | 段表 + LEB128 | 8 段偏移与 `wasm-objdump -h` 完全一致 | `export index` 要减 `n_imports`；`name` 段若存在必须排在 code/data 之后 |
| WASM 预言机 | Node + 桩 + sweep | `7->1`、`flag{w4sm_0racle_0k}` | 缺 import 桩 → `LinkageError`；导出为空先看 `start`/`element` |
| 画布 | 业务节点 + 噪声 group | `leads_to` 链 | `kind` 只许 entity/data/analysis/group/finding/capability；`runtime.`/`std::` 一律折叠 |
