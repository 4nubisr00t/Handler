# Go/Rust 剥符号 + WebAssembly · 核查清单

## 0. 三条命令定范围

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 语言指纹 | `python3 scripts/helper.py inspect ./chall --json` | `format`、`is_go`、`is_rust`、`pclntab_offset` |
| 段表/导出 | `python3 scripts/helper.py inspect ./m.wasm` | 段 id/size/offset、import、export、函数体数 |
| 预言机骨架 | `python3 scripts/helper.py wasm-exports ./m.wasm --json` | `exported_funcs`、`node_script`、`run` |

退出码语义：`0` 正常；`2` 输入不可用（中文报错，无 Traceback）。脚本报 2 时修输入，不要改脚本绕过。

## 1. 指纹判读（含已知误报）

| 观察 | 结论 | 反例 |
| --- | --- | --- |
| `\xff Go buildinf:` 命中且 `ptr_size` ∈ {4,8} | Go 产物 | 无（该魔数无法偶然出现） |
| `f1 ff ff ff` 命中但 `pclntab_header_ok=false` | **不是** pclntab | `notepad.exe` 在 `0x536fe` 就撞车一次，confidence 只给 0.05 |
| `Go build ID:` 命中 | Go 1.5+ 产物（含 `-buildmode=c-shared` 的 `.so`） | Go 1.4 之前无 buildid，只能靠 pclntab |
| `panicked at ` ≥ 1 且 `.rs` 路径 ≥ 1 | Rust 产物 | 静态链接了 Rust 库的 C 程序也会命中，看 `lang_start` 是否同时为真 |
| `lang_start` 命中但 `panicked_at=0` | 又可能是 C++ 里同名符号 | 再验 `_ZN...17h` 或 `_R` mangling |
| `\0asm` + version=1 | WebAssembly | 只有 8 字节头、后面空 → 截断，必须报错而不是给空段表 |

判据优先级：`pclntab` > `buildinfo` > `buildid` > 运行时常量串。前者无法伪造。

## 2. Go 恢复链路（每步都有可查输出）

- [ ] `inspect`：`pclntab_offset` + `pclntab_va` 都有值；两值之差 = 该节 `va - off`，对不上说明节表解析错
- [ ] header 自校验：`minlc ∈ {1,2,4}`、`ptr_size ∈ {4,8}`、magic 后两字节为 `00 00`
- [ ] `nfunc` 与 `list_functions()` 数量同量级（差 10 倍以上说明 header 偏移错一位）
- [ ] 首名字自校验：解出的第一个名字是 `runtime.`/`main.` 前缀，否则换 GoReSym
- [ ] 批量 `rename_function` 后再跑 `decompile_function`，`sub_` 与 `vN` 数量应显著下降
- [ ] `main.` 前缀函数 ≥ 3 个
- [ ] `(ptr,len)` 取证用 `get_bytes(ptr,len)`，不信 `get_str`
- [ ] `runtime.memequal`/`runtime.memcmp` 的 xref 列表里挑出带业务常量的那个

| Go 版本 | pclntab magic | header 差异 | 名字来源 |
| --- | --- | --- | --- |
| 1.16 / 1.17 / 1.18 | `0xFFFFFFF1` | 八个指针字段，`funcnameOffset` 独立 | funcnametab（`uvarint len + 字节`） |
| 1.20+ | `0xFFFFFFF1` | 同族 header，`functab` 与 `_func` 布局变 | funcnametab |
| 1.2 ~ 1.15 | `0xFFFFFFF0` | 无 `funcnameOffset`，名字表在表内由 `nameoff` 索引 | 表内字符串 |
| 1.2 早期构建 | `0xFFFFFFFA` / `0xFFFFFFFB` | 更少字段 | 表内字符串 |

## 3. Rust 恢复链路

- [ ] `counts` 七项都拿到数；`panic_samples` 的 `offset` 与 `strings -a -t x` 的偏移一致
- [ ] `search_strings("panicked at")` → `get_xrefs_to` → 落到 `core::panicking::*` 时再反查一层 caller
- [ ] `index out of bounds: the len is N but the index is M` 的 N/M 记进画布（可反推容器尺寸）
- [ ] `lang_start` 调用点前一条 `lea rdi,[rip+closure]` 的目标已记录（= 用户 main）
- [ ] `unwrap_failed` / `panic_bounds_check` 的 caller 列表已全部列出并去掉 `std::` 前缀
- [ ] `Option`：先判有没有独立 tag（`Option<u8>`=1 字节 tag，`Option<&T>`=空指针 niche）
- [ ] `Result`：discriminant 0=Ok/1=Err，Err 负载通常在 `+8`
- [ ] 函数边界：`readelf --debug-dump=frames` 的 FDE `pc=` 范围与反汇编断点对齐

```bash
readelf --debug-dump=frames ./chall | grep -E 'pc=[0-9a-f]+' | head -40
nm ./chall | rustfilt | grep -E '::(check|verify|main)$' || echo '全剥，走 panic 串'
```

## 4. WASM 解析 / 转换 / 预言机

- [ ] 段表与 `wasm-objdump -h` 的 `start/end/size` 逐项对齐（对不齐以 objdump 为准）
- [ ] LEB128：段 `size` 出现过 >127 的值（多字节）时解析仍正确 —— 把 data 段塞 300 字节即可复现
- [ ] `import` 全部列出：Node 侧缺一个桩就 `LinkageError`
- [ ] `export` 的 `index` 已按「import 占低索引」换算成 code 段体序号
- [ ] `custom` 段里是否有 `name`：有则先读名字，没有则只靠 export + 调用图
- [ ] `start` 段与 `element` 段单独看一眼（初始化逻辑与 `call_indirect` 目标都在这里）
- [ ] 导出函数逐个 `sweep`，贴出接受输入的枚举结果

| 场景 | 命令 | 备注 |
| --- | --- | --- |
| 可读文本 | `wasm2wat m.wasm -o m.wat` | 先看 import/export/data 三处 |
| 类 C | `wasm-decompile m.wasm -o m.dcmp` | 大模块比 wat 好读 |
| 进 IDA/ReVa | `wasm2c m.wasm -o m.c` + `wasm-rt.h`/`wasm-rt-impl.c` | 函数名 `w2c_*`，实例字段顺序 = 索引顺序 |
| 无 WABT | `helper.py inspect` / 自写 `leb_u` 循环 | 段长跳过即可，不必解 opcode |
| 预言机 | Node `WebAssembly.instantiate(buf, stubs)` | 导出为空时看 `start` |

## 5. 画布字段规范

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | `语义前缀_名字`，如 `go_main_check`、`wasm_export_check` |
| `title` | 是 | 中文语义名（`校验 check_flag`） |
| `kind` | 是 | 仅 `entity`/`data`/`analysis`/`group`/`finding`/`capability` |
| `original_name` | 函数必填 | `sub_4A1C60` 或 `main.check`，保真供复查 |
| `semantic_name` | 函数必填 | 你起的名字，供人 review |
| `address` | 函数必填 | 绝对地址；pclntab 类给 VA，WASM 给 `export:check#1` |
| `parent_ids` | 有上游时必填 | 指向 `bin_*` 或上一跳业务节点 |
| `edge_label` | 有父节点时必填 | 仅 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes` |
| `extracted_data` | 有事实就填 | `[{label,value,note?}]`，nfunc/len/越界常量写这里 |
| `evidence_path` | 建议 | `artifacts/inspect.json`，点开可核 |

收敛：同层齐了立刻 `canvas_group_nodes(..., collapsed_default=True)`；`runtime.`/`internal/`/`sync.`/`std::`/`core::`/`alloc::` 一律进噪声 group，不进主图。

## 6. 误报与坑

- `f1 ff ff ff` 在普通 PE 里会偶然出现：不看 `header_ok` 就把节改名 `.gopclntab` 是纯事故。
- Go `string` 不是 C 串：按 `\0` 读会串味/越界，症状见 SKILL §1.3 三行表。
- Go 1.17+ 参数走寄存器：IDA 若还按 SysV 建模，伪代码参数名与真实寄存器对不上。
- `slice` 是 `(ptr,len,cap)` 三字，把 `cap` 当 `len` 会多读一截；`len` 与 `cap` 常相等，别靠猜，看循环上界。
- Rust `Option<&T>` 没有 tag 字节（niche 优化），硬找 `== 1` 会找到隔壁的 bool。
- `lang_start` 的闭包地址只在调用点前那条 `lea` 里，函数被内联时改看 `lang_start_internal` 的第一个参数。
- WASM 索引空间：`export index` ≠ code 段体序号，差 `n_imports`。
- `wasm2wat` 报 `Type section can not occur after Name section`：custom `name` 段必须排在 code/data 之后，手工造 fixture 时最容易犯。
- 段 `size` 与实际剩余字节不符 = 文件被截断：这必须是错误，不能当空段继续解析。
- Emscripten 产物常在 `start` 段里做 `memory.grow` 与环境探测，导出为空时先读它。

## 7. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/inspect.json` | 指纹 + pclntab 偏移 + Rust 计数 + WASM 段表 |
| `artifacts/gore_sym.json` | GoReSym 函数表（或手读 funcnametab 的结果） |
| `artifacts/rename.log` | 批量改名前后 `list_functions` 对比 |
| `artifacts/wasm_exports.json` | 导出表 + `node_script` |
| `artifacts/probe.node.log` | Node 调导出函数的 `call`/`sweep` 原始输出 |
| 画布 | `bin → 业务主链 → 关键分支` 的 `leads_to` 链 + 噪声 group |
