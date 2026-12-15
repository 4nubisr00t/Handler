---
name: re-go-rust-wasm
title: "Go/Rust 剥离符号与 WebAssembly 逆向"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [golang, gopclntab, rust, lang_start, wasm, wat, webassembly, go, 剥离符号]
summary: "先用 helper.py inspect 判容器与语言指纹，Go 走 pclntab→funcnametab 批量恢复符号并处理 (ptr,len) 无终止符的 string，Rust 顺 panic 串与 lang_start 闭包反推业务函数，WASM 解段表后把导出函数当预言机枚举，业务子图落画布、运行时噪声全部折叠。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, objdump, readelf]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, jadx-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 strip 过的 Go 样本跑 helper.py inspect --json，按 pclntab 偏移用 GoReSym 回填函数名，再从 main.check 的 (ptr,len) 参数解出校验串"
  - "对 Rust 样本从 panicked at 串 xref 定位业务函数，用 lang_start 闭包指针确认用户 main，最后用 wasm-exports 生成 Node 脚本枚举 WASM 导出函数"
---

# Go/Rust 剥离符号与 WebAssembly 逆向 (`re-go-rust-wasm`)

> 打法只有一句：**这三种产物都不靠符号活着 —— Go 靠 pclntab、Rust 靠 panic 串、WASM 靠段表**。先把表读出来，再谈反编译。

## 0. 30 秒画像（先跑脚本，再开 IDA）

```bash
python3 scripts/helper.py inspect ./chall --json | tee artifacts/inspect.json
python3 scripts/helper.py inspect ./m.wasm          # 文本模式给人读
python3 scripts/helper.py wasm-exports ./m.wasm --json > artifacts/wasm_exports.json
strings -a ./chall | grep -c 'panicked at'          # 交叉验 Rust 计数
```

只看四个字段定路线，其余先不看：

| 字段 | 含义 | 决策 |
| --- | --- | --- |
| `format` | `pe`/`elf`/`wasm`/`raw` | `wasm` 直接跳 §3，别在反汇编器里耗 |
| `go.is_go` + `pclntab_offset` | Go 指纹与表位置 | 命中即走 §1，`pclntab_va` 可直接喂 `rename_function` |
| `rust.counts.panicked_at` | Rust panic 串数 | >0 或 `lang_start`>0 → §2 |
| `go.pclntab_header_ok` | header 三项自校验 | `false` 表示魔数撞车（notepad.exe 就有一次 `f1 ff ff ff` 撞车），别当真 |

`is_go` 与 `is_rust` 同时为真时才需要仲裁：静态 Go 二进制里会嵌 Rust 库的串，反之不会 —— 信 `pclntab`，它无法伪造。

## 1. Go：符号被剥离也能全量还原

### 1.1 三个指纹 + buildinfo

| 指纹 | 位置 | 判读 |
| --- | --- | --- |
| `Go build ID:` | `.text` 或 `.rodata` 里的 buildid 串 | 存在即 Go 编译产物；GNU buildid 与它同时存在是正常的 |
| `\xff Go buildinf:` | `.data`/`.rodata`，偏移固定 16 字节头 | `ptrSize` + `flags`；`flags & 2` 时 offset 32 起是两条 varint 长度串（版本、modinfo） |
| `.gopclntab` | 节名可能被剥，但表本身留着 | magic `0xFFFFFFF1` = 1.16+，`0xFFFFFFF0` = 1.2~1.15 |

buildinfo 老版本（`flags & 2 == 0`）不是内联串，而是两个 `uintptr`：低 8 字节指版本串、再 8 字节指 modinfo。读指针前先验它落在文件范围内，否则会把随机值当字符串。拿到 modinfo 就等于拿到依赖清单（`path`/`mod`/`dep`/`build` 四类行），比 `go version -m` 更可用——无 Go 环境时它就是唯一来源。

### 1.2 pclntab → funcnametab → 批量改名

1.16+ 的 header 是八个指针宽字段：`nfunc / nfiles / textStart / funcnameOffset / cuOffset / filetabOffset / pctabOffset / pclnOffset`；1.2~1.15 的 `0xFFFFFFF0` 族没有独立的 funcnameOffset，名字串表在 pclntab 内部由 `nameoff` 索引。

```python
# 先自校验：minLC ∈ {1,2,4} 且 ptrSize ∈ {4,8}，magic 后两字节为 0
# header 通过后读 nfunc，与 list_functions() 的数量同量级才算解析成功
```

批量命名走两条路，优先第一条：

```bash
GoReSym -d ./chall -p > artifacts/gore_sym.json    # 直接出 {Start, End, FullName}
```

```python
# re-mcp：把 GoReSym 的 FullName 灌进 IDA（先跳过 runtime./internal./sync. 前缀）
for row in rows:
    rename_function(int(row["Start"], 16), row["FullName"])
    set_comment(int(row["Start"], 16), "go: %s" % row["FullName"])
```

没有 GoReSym 时手读 funcnametab：`nameOff` 指向的每个名字是 `uvarint 长度 + 字节`。**解出第一个名字若不是 `runtime.`/`main.` 前缀，说明布局假设错了，立刻换工具，别在错假设上继续批量改名。** 恢复后的验收：`list_functions` 里 `main.` 前缀 ≥ 3 个。

### 1.3 shape 陷阱：Go 的 string / slice 没有 `\0`

Go `string` 是 `(ptr, len)` 两字、`slice` 是 `(ptr, len, cap)` 三字，**都不以 `\0` 结尾**。按 C 串读的后果是三种固定症状：

| 症状 | 原因 | 修法 |
| --- | --- | --- |
| 串尾粘上垃圾/下一段常量 | `len` 被忽略，读到第一个 `\0` 才停 | 用 `len` 截断 |
| 读到整段 `.rodata` 或越界报错 | `len` 落在别的字段上（错位一个字） | 先验 `len < 0x10000` 且 `ptr` 可读 |
| 明文变乱码 | 参数顺序认反（`len` 当 `ptr`） | 看哪个寄存器像地址（`0x4xxxxx`/`0x7ff...`） |

伪代码里的识别动作：出现 `(rax = ptr, rbx = len)` 成对传参、且函数体里是 `for (i = 0; i < rbx; i++) buf[i] = ...`，那就是 string/slice。取证用 `get_bytes(ptr, len)` 而不是 `get_str`：

```python
ptr = int(eval(get_reg_value("rax")), 16)
ln  = int(eval(get_reg_value("rbx")), 16)
print(get_bytes(ptr, ln))          # re-mcp 取指定长度字节，不依赖终止符
```

`runtime.memequal` / `runtime.memcmp` 调用的两个参数常常就是两段 `(ptr,len)`：这才是 flag 校验的真身，`strcmp` 的 xref 反而为空。

### 1.4 ABIInternal：1.17+ 寄存器传参的判据

Go 1.17 起默认 ABIInternal，amd64 整型/指针参数按序走 `AX BX CX DI SI R8 R9 R10 R11`，溢出部分才落栈；返回值同样走寄存器。

| 判据 | 旧栈 ABI（≤1.16） | ABIInternal（≥1.17） |
| --- | --- | --- |
| 调用前 | `mov [rsp+8], arg` 一片写栈 | `mov rax/rbx/rcx, arg` 一片写寄存器 |
| 被调函数入口 | 立刻 `mov rax, [rsp+8]` 读参 | 参数直接可用，入口只有 `SUB RSP` 与栈溢出保存 |
| 溢出 | 无 | 超 9 个参数后 `mov [rsp+..]`，会出现寄存器与栈混用 |

伪代码若把参数显示成 `undefined8 a1, a2` 却看到函数体读 `rbx`，就是 IDA 还按 SysV 建模 ABIInternal —— 用 `set_function_prototype` 改成寄存器序，或直接信任 `objdump` 的寄存器流动。

## 2. Rust：没有符号就顺着 panic 串走

### 2.1 入口链

`_start` → `__libc_start_main(main, ...)`，这里的 `main` 是 Rust 生成的 shim；shim 内 `lea rdi, [rip+closure]` 后 `call std::rt::lang_start`。所以：

```
_start → __libc_start_main → main(shim) → std::rt::lang_start → lang_start_internal → main::{{closure}}
```

`lang_start` 的第一个整型参数就是用户 `main`（`main::{{closure}}`）的函数指针 —— 断在 `libc_start_main` 拿到的 `main` 上，单步步进第一条 `call`，`$rdi` 即真身。这条链在 strip 后仍然成立，因为它是编译器 emit 的固定结构，不是符号。

### 2.2 panic 串 → 业务函数

Rust 的 panic 机制把**源码路径、行号、切片越界描述**编译进 `.rodata`，这些串是剥符号后最可靠的锚点：

| 串 | 指向 |
| --- | --- |
| `panicked at src/....rs:行:列` | 该文件内的 assert/unwrap/bounds check，xref 落在业务函数或它的内联体 |
| `called \`Option::unwrap()\` on a \`None\` value` | 上游是 `Option` 解包点，业务判定多半在同一函数 |
| `index out of bounds: the len is N but the index is M` | 切片访问点，`N`/`M` 是**运行时常量**，可反推容器长度 |
| `core::panicking::panic_bounds_check` | 所有带界检查的索引都收敛到它，拿它的 caller 列表当候选函数池 |

动作顺序：`search_strings("src/")` → 取串地址 → `get_xrefs_to(串地址)` → 落在 `core::panicking::*` 就再反查一层 caller → 得到业务函数。`panic_samples` 里已带 `offset`，直接 `search_strings` 同一段文本即可。

### 2.3 Option / Result 判别式在伪代码里的形态

| 类型 | 内存形态 | 伪代码特征 |
| --- | --- | --- |
| `Option<u8>` | 独立 tag 字节：0=None，1=Some | `if (*(_BYTE*)p == 1)` 后取 `p+1` 的值 |
| `Option<bool>` | 0/1/2 三态 | `if (tag > 1)` 就是 None 分支 |
| `Option<&T>` / `Box<T>` | niche 优化，无 tag：空指针即 None | `if (!p)` 直接判空，别找 tag |
| `Option<NonZero*>` | 同上，0 = None | 与上一条同形 |
| `Result<T,E>` | discriminant 0=Ok，1=Err | `if (tag) { /* Err 负载在 +8 */ }` |

`unwrap` 的分支永远长得一样：判 tag → 失败路径 `call core::option::unwrap_failed`（该调用前一条是无分支的 `je`）。把 `unwrap_failed` 的 caller 全列出来，就得到「所有会被业务触发的崩溃点」，再剔除 `std::` 前缀的。

### 2.4 无符号时恢复函数边界

1. `.eh_frame`：`readelf --debug-dump=frames ./chall` 列出每条 FDE 的 `pc=..` 范围，即函数起止 —— strip 不动它。
2. 闭包指针：`lang_start` 调用点前 `lea` 的目标是一个独立函数起点，名字必然是 `main::{{closure}}`。
3. 半符号残留：若剩 `_ZN...17h<hash>E`（legacy）或 `_R...`（v0），用 `nm ./chall | rustfilt` 或 `c++filt -s rust` 还原，能直接读出 `mod::fn`。

## 3. WebAssembly：段表先行，导出函数当预言机

### 3.1 段结构与 LEB128

| id | 段 | 关键内容 | id | 段 | 关键内容 |
| --- | --- | --- | --- | --- | --- |
| 0 | custom | 首个是名字（`"name"` 恢复符号的唯一来源） | 6 | global | 初始化表达式 |
| 1 | type | `0x60` + 参数/返回类型向量 | 7 | export | 名字 + kind + **索引** |
| 2 | import | `module.name` + kind + 描述 | 8 | start | 启动函数索引（常是初始化/反调试） |
| 3 | function | 类型索引向量 | 9 | element | 间接调用表初始化（`call_indirect` 目标） |
| 4 | table | 元素类型 + limits | 10 | code | 函数体，逐个带 size 前缀 |
| 5 | memory | limits（页数） | 11 | data | 静态数据，明文常量在这里 |

每个段是 `id(u8) + size(LEB128 u32) + 载荷`。`u32` 最多 5 字节，第 6 字节还有 continuation bit 就是坏文件。`helper.py` 的段表与 `wasm-objdump -h` 的 `start/end/size` 逐项对齐 —— 对不上说明解析器比文件更可信地错了。

**索引空间陷阱**：import 的函数占低索引，`export index=1` 且有 1 个 import 时，指的是第一个**自定义**函数，对应 code 段第 `1 - n_imports` 个体。算错一位就会把 `check` 的调用图接到 `js_log` 上。

### 3.2 转换链（有 WABT / 没 WABT）

```bash
wasm2wat m.wasm -o m.wat            # 可读文本，先看导入导出与 data 段明文
wasm-decompile m.wasm -o m.dcmp     # 类 C 结构，便于和 IDA 习惯对齐
wasm-objdump -x -d m.wasm           # 段详情 + 反汇编（无 wasm2wat 时也够用）
wasm2c m.wasm -o m.c && gcc -c m.c  # 生成 C 后进 IDA/ReVa，按普通二进制读
```

`wasm2c` 的 `m.c` 依赖 `wasm-rt.h`/`wasm-rt-impl.c`，编译时一起给；生成出来的函数名形如 `w2c_check`，实例结构体 `w2c_module` 里字段顺序 = 索引顺序，这是把 wasm 索引翻译回 C 变量最省事的对照表。

没有 WABT 时：`helper.py inspect` 已给出段表/导入/导出/函数体数；`wasm-objdump` 属 wabt 包，若整包缺失，用 python 手解（`leb_u` 循环 + 段长跳过）比找工具快。

### 3.3 当预言机：直接调，别读汇编

```javascript
// helper.py wasm-exports 生成的骨架：自动桩 import，再对每个导出函数扫 0..8
const imports = { env: new Proxy({}, { get: (_t, k) => (...a) => 0 }) };
WebAssembly.instantiate(fs.readFileSync(process.argv[2]), imports).then(({ instance }) => {
  const ex = instance.exports;               // 先 Object.keys() 看全部导出
  for (let i = 0; i <= 8; i++) console.log(i, ex.check(i));   // 枚举接受输入
});
```

实测（`oracle.wasm`，`check = ((x ^ 0x1337) % 8 == 0)`）：`sweep check 0->0 1->0 ... 7->1 8->0`，唯一接受值一眼可见，同时 `memory` 里的 `flag{w4sm_0racle_0k}` 被直接打出来。Node 侧有 `wasmtime` 时同理：`wasmtime.Linker` 上按 `module.name` 定义桩函数，`instance.exports(store)` 取导出。

约束：导入函数缺桩会直接 `LinkageError`，先按 `imports` 输出建桩再做别的；导出为空时先看 `start` 段与 `element` 段，逻辑可能全在初始化里。

### 3.4 name 段与"看起来有符号"的假象

非 `--debug-names` 构建（绝大多数线上产物、Emscripten 默认）没有 custom `name` 段，函数只有索引。此时唯一的命名来源是 export 表与调用图：从每个 export 出发做两层 BFS，被 3 个以上 export 共用的内部函数就是公共工具（`memcpy` 类），单独被一个 export 调用的那条链才是业务。

## 4. 画布沉淀：只留业务子图

```python
canvas_upsert_node(
    node_id="go_main_check", title="校验 main.check",
    summary="入参是 Go string(ptr,len)：cmp 两段 memequal，长度不对直接返回 0。",
    kind="analysis", parent_ids=["bin_chall"], edge_label="calls",
    original_name="main.check", semantic_name="check_flag", address="0x4a1c60",
    extracted_data=[{"label": "pclntab", "value": "0x4b1d20", "note": "nfunc=1873"}],
    evidence_path="artifacts/inspect.json")
```

- 命名规则：`node_id` 用 `语义前缀_函数名`；`original_name` 保真（`sub_4A1C60` 或 `main.check`），`semantic_name` 给人看。
- `kind` 只用 `entity`/`data`/`analysis`/`group`/`finding`/`capability`；`edge_label` 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes`。
- **跳过噪声**：`runtime.`/`internal/`/`sync.`/`std::`/`core::`/`alloc::` 前缀一律不进主图，攒够 6 个以上再打成一个 `group`：

```python
canvas_group_nodes(group_id="grp_go_runtime", title="Go 运行时噪声（1873→23）",
                   member_ids=runtime_ids, collapsed_default=True)
```

- 收敛策略：每个业务函数一个 `analysis` 节点，同层齐了立刻 group；画布上最终只应剩 `bin → 入口 → 业务主链 → 关键分支` 一条 `leads_to` 链，被证伪的假设留 `refutes` 节点别删。

## 5. 交付清单（硬指标，逐条可查）

- [ ] `artifacts/inspect.json`：`format`/`is_go`/`is_rust`/`pclntab_offset` 四项齐全
- [ ] Go：`list_functions` 里 `main.` 前缀函数 ≥ 3 个，且 `nfunc` 与实际函数数同量级
- [ ] Go：至少一处 `(ptr,len)` 用 `get_bytes(ptr,len)` 取全，串尾无垃圾（贴前后对比）
- [ ] Rust：`panicked at`/`index out of bounds` 的 xref 至少落到 1 个业务函数，并记 `lang_start` 闭包地址
- [ ] WASM：导出函数逐个列出（`wasm-exports --json`），且能被 Node 实际调到（贴 `call`/`sweep` 输出）
- [ ] 画布：业务链 `leads_to` 贯通，`runtime.`/`std::` 噪声全部 `collapsed_default=True`
- [ ] 结论可复现：一条 `helper.py` 命令 + 一段输出，而不是「我记得是这样」
