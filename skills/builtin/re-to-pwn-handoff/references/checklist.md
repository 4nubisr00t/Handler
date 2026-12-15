# 逆向转 Pwn：原语定位与能力交接 · 核查清单

## 0. 三条命令定性质

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 结构事实一次到位 | `python3 scripts/helper.py handoff-prep ./bin --json` | `arch/bits/type/entry`、`protections.*`、`imports.dangers[].plt_index`、`seccomp.verdict` |
| 头/段复核 | `readelf -W -l -S -d ./bin` | `GNU_STACK` 有无 `E`、`GNU_RELRO`、`FLAGS`/`FLAGS_1` 里的 `BIND_NOW`/`NOW` |
| 交叉验证 | `checksec --file=./bin` | 五项与 `handoff.json` 是否一致；不一致以 readelf 为准，并把差异写进交接 |

三者不一致时的取值顺序：`readelf`（原始结构）> `handoff.json`（解析结果）> `checksec`（打包工具口径）。**任何"听说这个样本开了 canary"都不算证据。**

## 1. `handoff-prep --json` 字段速查

| 字段 | 含义 | 复核方式 |
| --- | --- | --- |
| `arch` / `bits` / `endian` | `x86-64`/`64`/`little`；i386=`x86`/`32` | `readelf -h` 的 `Machine`/`Class`/`Data` |
| `type` / `pie` | `EXEC`/`DYN`；`ET_DYN`+`PT_INTERP` 才判 PIE | `readelf -h` + `readelf -l \| grep INTERP` |
| `entry` | 入口 RVA（PIE 下不是绝对地址） | `readelf -h` 的 `Entry point` |
| `imagebase` | 最小 `PT_LOAD` vaddr；PIE 通常 `0x0` | `readelf -l` |
| `protections.nx` | `PT_GNU_STACK` 无 `PF_X` → `true`；无该段 → `null`（未知） | `readelf -l \| grep GNU_STACK` 看 `RW` vs `RWE` |
| `protections.relro` | `none`/`partial`/`full` | `PT_GNU_RELRO` 有无 + `DT_FLAGS(BIND_NOW)`/`DT_FLAGS_1(NOW)` |
| `protections.canary` | 符号 `__stack_chk_fail`/`__stack_chk_guard` | `readelf -sW ./bin \| grep stack_chk` |
| `protections.fortify` | 出现 `__*_chk` | `readelf -sW ./bin \| grep _chk` |
| `protections.got_addr` / `got_writable` | `.got.plt` 地址；`relro != full` 才可写 | `readelf -S \| grep got` |
| `imports.dangers[]` | `symbol/category/und/plt_index/plt/got/note` | `readelf -rW ./bin` 与 `objdump -d -j .plt` |
| `imports.plt.note` | 非 JUMP_SLOT 项的降级说明 | 出现 `IRELATIVE` 时序号记 `?` 属正确行为 |
| `seccomp.verdict` | `present`/`prctl-only`/`absent` | 见 §5 |
| `next_actions[]` | 可直接执行的下一步命令 | — |

`plt_index` 的语义：`= .rela.plt` 的下标，入口地址 `= .plt + (i+1)*16`（GNU ld x86/x86-64/AArch64 同布局）；`-fcf-protection` 编出来的样本真正跳的是 `.plt.sec`，`plt_sec` 字段另给。

## 2. 原语判定门限（达不到就还是 RE 阶段）

| 原语 | 反编译里认什么 | 确认调用 | 够格写进交接的条件 |
| --- | --- | --- | --- |
| 栈溢出 | `read(0,&v4,0x200)` 且 `v4` 是 `char[64]` | `get_xrefs_to(read_ea)` → `decompile_function(caller)` | 长度来源（常量/变量链）+ 实测偏移 |
| `strcpy` 型 | `strcpy(v4,v5)`，v5 来自 `recv`/`fgets` | `get_xrefs_to(strcpy_ea)` | 源字符串的最大长度可控性 |
| 格式化字符串 | `printf(v4)` 格式串是变量 | `disassemble_function` 看 `rdi` 指向栈还是堆 | `buf` 可控 + 实测槽位号 `%n$n` |
| 堆结构体 | `malloc(0x20)` 后连续字段写 | `decompile_function(alloc_site)` + 建结构体 | 字段尺寸/对齐 + 受控字段偏移 |
| UAF | `free(v3)` 后仍有 `v3->field` | `get_xrefs_to(v3_ea)` | 复用点地址 + 复用时的字段偏移 |
| Double Free | 两条 `free(v3)` 中间无赋值 | `disassemble_function(free_site)` | 两次 free 的地址 + tcache key 是否清 |
| realloc 旧指针 | `v3 = realloc(v3,n)` 与旧引用共存 | `get_xrefs_to(v3_ea)` | 旧 chunk 是否落回 tcache |
| 整数/负数长度 | `int` 进 `read`/`malloc`；`movsxd` 符号扩展 | `disassemble_function` 定格扩展指令 | 负值或多大的值能绕过检查 |
| 数组越界 | `v4[idx]`，idx 溯源到输入 | `get_xrefs_to(table_ea)` | 索引上限 + 步长 + 越界踩到什么 |

## 3. 四段链标注模板（每段都要地址 + 表达式）

| 段 | 字段 | 反例（不许这样交） | 正例 |
| --- | --- | --- | --- |
| ① 输入源 | `src: call read @0x40113f, fd=0` | "程序从 stdin 读数据" | `read@plt=0x401030, call@0x40113f, fd=0` |
| ② 长度 | `len: mov edx,0x200 @0x401132` | "长度没检查" | 常量 0x200 vs `buf` 0x50 字节 → 差 0x1b0 |
| ③ 拷贝点 | `dst: lea rax,[rbp-0x50] @0x40112e` | "buf 在栈上" | `buf=rbp-0x50`，80 字节到 saved rbp |
| ④ 覆盖目标 | `tgt: rbp+0x8 = buf+0x58` | "能覆盖返回地址" | `offset_ret=88`（实测），`offset_rbp=80` |

## 4. `cyclic` 实测流程（偏移唯一合法来源）

```bash
python3 scripts/helper.py gen-crash --arch x86_64 --offset 200 --raw --out pattern.bin
gdb -q -nx -batch -ex 'run < pattern.bin' -ex 'info registers rip rsp rbp' -ex 'x/8gx $rsp' ./bin
```

| 现场 | 取值方式 | 期望 |
| --- | --- | --- |
| `$pc` = pattern 字节 | `cyclic -l $pc` | 直接给偏移（如 `Found at offset 88`） |
| `$pc` 停在 `ret`，`[rsp]` = pattern | `p/x *(unsigned long*)$rsp` 后 `cyclic -l 0x…` | 覆盖的是 saved rbp，偏移 = rbp 槽位置 |
| 崩在 libc（`strlen`/`memcpy`） | 不算偏移 | 先判越界读/堆破坏，别记成栈溢出 |

纪律：pattern 长度 ≥ 偏移 + 16；同一输入跑三次崩点一致；`gen-crash` 的标记是 `0xdeadbeef`（x86-64 零扩展成规范地址，`$pc` 能直接等于它）。

## 5. seccomp 三条线索与结论口径

| 线索 | 反编译特征 | 动作 |
| --- | --- | --- |
| libseccomp | `seccomp_init`/`seccomp_rule_add`/`seccomp_load` 导入或 `libseccomp.so` 依赖 | `get_xrefs_to(seccomp_init_ea)`，读规则里的 syscall 常量 |
| 手写 BPF | `prctl(22,2,&prog)`，`prog` 是 `sock_filter[]` | `get_xrefs_to(prctl_ea)`，dump 数组 |
| 字符串 | `.rodata` 里 `SCMP_ACT_*`/`SECCOMP_RET_*` | `strings -a ./bin \| grep -i seccomp` |

结论只写三档：`无 → 直接 shell`、`只放行 open/read/write → ORW`、`放行 execve → 可直接 shell`。**未 dump 只能写"未知"。** dump 命令：`seccomp-tools dump ./bin`。

## 6. 画布字段规范（交接场景）

| 字段 | capability 节点 | finding 节点 |
| --- | --- | --- |
| `kind` | `capability` | `finding` |
| `edge_label` | `unlocks`（漏洞点→能力） | `verifies`（崩点→能力） |
| `address` | 原语触发指令（`call read`） | 崩点 `$pc` 值 |
| `extracted_data` | 六要素：漏洞点地址、偏移、保护面、最小输入、libc 版本、下一步 | 崩点值、三次运行一致性、信号类型 |
| `original_name`/`semantic_name` | 必填（`sub_401126` / `main_stack_overflow`） | 可省 |
| `evidence_path` | `artifacts/handoff.json` | `artifacts/crash_run{1,2,3}.log` |

`edge_label` 全集：`unlocks`、`calls`、`extracts`、`decrypts`、`leads_to`、`verifies`、`refutes`。`canvas_group_nodes` 的 `member_ids` 必须是已存在的 `node_id`。

## 7. 误报与坑

- **帧大小当偏移**：`sub rsp,0x50` + `char[64]` → 偏移 88，不是 72。估算必错。
- **`$pc` 不动就以为没覆盖**：saved rbp 被踩时 `leave` 先炸，`ret` 上触发 #GP，`$pc` 仍是 `ret` 地址。
- **非规范标记**：`0xdeadbeefdeadbeef` 也是 #GP，`$pc` 不变 → 只有 `[rsp]` 能验证。
- **`cyclic` 太短**：pattern 落回重复区，`cyclic -l` 给出偏小的假偏移。
- **PIE 写成绝对地址**：`handoff.json` 里 `entry`/`plt` 都是 RVA，交接文档必须声明基址约定。
- **本地 libc 冒充远端**：`__free_hook`/one_gadget 全废；先比版本串 + sha256。
- **`FORTIFY` ≠ 安全**：`__read_chk` 的 size 参数照样可被污染成巨大值。
- **堆只写"UAF"**：没有 chunk 尺寸与受控字段偏移，等于把活推回去。

## 8. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/handoff.json` | `handoff-prep --json` 原始输出：结构 + 保护面 + 导入 + seccomp |
| `artifacts/pattern.bin` | `gen-crash --raw` 的纯 pattern 输入 |
| `artifacts/crash_run1..3.log` | 三次 PoC 的 gdb 输出（崩点一致性的证据） |
| `artifacts/t.gdb` | `gen-gdb` 生成的复现脚本（含 `cyclic -l`）与 `t.gdb.log` |
| 画布 | `entity →(calls) analysis →(unlocks) capability →(verifies) finding`，主链一条 |
