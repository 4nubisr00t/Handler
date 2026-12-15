# 完整推演：strip 过的 PIE ELF（`chall`）从分诊到主逻辑

样本：`./chall`，x86-64 PIE，strip，`ET_DYN`，NX + full RELRO + canary。
目标：在 15 分钟内说清「输入从哪进、在哪校验、失败走哪」。

## Step 0 30 秒画像

```text
$ python3 scripts/helper.py triage ./chall
file   : ./chall
sha256 : 3f91a0...c4d2  size: 17400
format : elf/x64 bits=64 base=0x0 entry_rva=0x10a0 entry_va=0x10a0 file_off=0x10a0
entry  : 31ed4989d15e4889e24883e4f05054   ← 标准 _start
  .text   va=0x10a0  raw=4210  ent=6.02 -X
  .rodata va=0x2080  raw=612   ent=5.11 --
mitig  : {"type":"ET_DYN(PIE)","pie":true,"nx":true,"relro":"full","canary":true}
imports: 27  dlls=1
  exec   system
  fmt    printf, puts, scanf
  mem    memcmp, memcpy
strings: 9 命中
  [flag] 0x20a4 incorrect
  [flag] 0x20b0 correct! flag is yours
  [fmt]  0x20c8 %32s
  [path] 0x2055 /proc/self/maps      ← 有反调试味道，记下来
```

```python
canvas_upsert_node(
    node_id="bin_chall_pie",
    title="样本根 chall (PIE/strip)",
    summary="x86-64 PIE，NX+full RELRO+canary；导入 system/scanf/memcmp，字符串含 correct/incorrect。",
    kind="entity",
    original_name="chall",
    address="PIE base=0（RVA 记账）",
    extracted_data=[
        {"label": "entry", "value": "0x10a0", "note": "标准 _start"},
        {"label": "关键串", "value": "0x20a4 incorrect / 0x20b0 correct!"},
        {"label": "可疑", "value": "/proc/self/maps", "note": "疑似反调试，先不追"},
    ],
    evidence_path="artifacts/triage.json",
)
```

## Step 1 入口 → main（不猜，直接问 libc）

```text
$ gdb -q -nx -ex 'set breakpoint pending on' -ex 'b __libc_start_main' -ex run -ex 'p/x $rdi' ./chall
Breakpoint 1, 0x00007ffff7ddc1e0 in __libc_start_main ()
$1 = 0x5555555552a0
```

`0x5555555552a0 - 0x555555554000 = 0x12a0` → **main = RVA 0x12A0**（PIE 基址 0x555555554000 是 gdb 默认加载址，换成运行时的实际基址同理）。

```python
get_metadata()                  # imagebase=0x0（PIE），arch=x86_64
decompile_function(0x12a0)      # main
rename_function(0x12a0, "main") # IDA 里 strip 的名就是 sub_12A0
```

## Step 2 三张图，把范围压到 2 个函数

```python
search_strings("correct")        # → 0x20b0
get_xrefs_to(0x20b0)             # → 0x1355（check 函数内部）
search_strings("%32s")
get_xrefs_to(0x20c8)             # → 0x12d2（main 里 scanf 的格式串）
get_callees(0x12a0)              # → [0x10f0(plt scanf), 0x1355, 0x1100(plt puts)]
get_callers(0x1355)              # → [0x12a0] 唯一调用者：确实是主链
disassemble_function(0x1355)     # 里面有一处 call rax（XREF 为空）
```

判读：

- `main` 只做两件事：`scanf("%32s")` 读入 → 调 `0x1355` 校验 → 按返回值 `puts(correct/incorrect)`
- `0x1355` 就是校验函数，内部有一个 `call rax`（动态分派），是唯一需要动调的点

```python
canvas_upsert_node(
    node_id="fn_12A0_main",
    title="main 输入分发",
    summary="scanf(\"%32s\") 读入到栈缓冲 → 调 sub_1355 校验 → 返回 0 打 incorrect、非 0 打 correct。",
    kind="analysis",
    parent_ids=["bin_chall_pie"],
    edge_label="calls",
    original_name="sub_12A0",
    semantic_name="main",
    address="0x12A0 (RVA)",
    raw_pseudocode="__isoc99_scanf(\"%32s\", v4); if ( sub_1355(v4) ) puts(\"correct! flag is yours\"); else puts(\"incorrect\");",
    cleaned_code="int main(void) { char buf[40]; scanf(\"%32s\", buf); return check(buf) ? puts(OK) : puts(BAD); }",
    raw_asm="48 8d 45 d0   lea rax,[rbp-0x30]\n48 89 c6      mov rsi,rax",
    extracted_data=[
        {"label": "输入缓冲", "value": "rbp-0x30", "note": "32 字节上限，无溢出"},
        {"label": "校验函数", "value": "0x1355"},
    ],
    evidence_path="artifacts/re-mcp/main_decompile.json",
)
```

## Step 3 静态停手：`call rax` 没有候选

`0x1355` 里：

```c
v2 = strlen(s);
if ( v2 != 0x18 ) return 0;
qword_40A0 = (__int64)sub_1200;      // 运行前才把函数指针填进表
return ((__int64 (__fastcall *)(char *))qword_40A0)(s);
```

IDA 里 `call rax` 的 XREF 是空的，目标表 `0x40A0` 在 `.bss`（运行时写）。这满足切动态的门限第 1 条：**间接调用无静态候选**。

```text
# artifacts/indirect_calls.txt
0x1366  call rax  ; qword_40A0 在 .bss，运行前由 0x1200 填入；要回答：真实目标是不是 0x1200
```

```python
canvas_upsert_node(
    node_id="fn_1355_check",
    title="校验 check",
    summary="长度必须 == 0x18；把 .bss 里的函数指针 qword_40A0 取出来间接调用。",
    kind="analysis",
    parent_ids=["fn_12A0_main"],
    edge_label="calls",
    original_name="sub_1355",
    semantic_name="check",
    address="0x1355 (RVA)",
    raw_pseudocode="if ( strlen(s) != 24 ) return 0; return ((__int64(*)(char*))qword_40A0)(s);",
    cleaned_code="int check(char *s){ if (strlen(s)!=24) return 0; return dyn_call(s); }",
    extracted_data=[
        {"label": "长度约束", "value": "24"},
        {"label": "间接调用点", "value": "0x1366", "note": "call rax，目标在 .bss"},
    ],
    evidence_path="artifacts/re-mcp/check_decompile.json",
)
```

## Step 4 动态只回答一个问题：`rax` 是谁

```gdb
# gdb -q -nx -x call.gdb ./chall
set pagination off
set confirm off
break *0x1366
commands
 silent
 printf "call rax -> %p | rdi=%s\n", $rax, $rdi
 continue
end
run
```

```text
$ echo 'AAAAAAAAAAAAAAAAAAAAAAAA' | gdb -q -nx -x call.gdb ./chall
call rax -> 0x555555555200 | rdi=AAAAAAAAAAAAAAAAAAAAAAAA
```

`0x555555555200 - 0x555555554000 = 0x1200` → **真实校验体是 `sub_1200`**，和静态阶段猜的 `sub_1200` 一致（`.bss` 里初始值也是它，说明没有二次改写）。

回填静态：

```python
set_comment(0x1366, "call rax -> 0x1200 (sub_1200)，实测 rdi=输入")
decompile_function(0x1200)      # 现在能顺着读校验体：24 字节 → 4 组 6 字节变换
rename_function(0x1200, "verify_core")
```

```python
canvas_upsert_node(
    node_id="fn_1200_verify",
    title="校验体 verify_core（动态确认）",
    summary="24 字节按 4 组 6 字节做位变换后与 .rodata 常量比较；由 0x1366 的 call rax 动态分派进入。",
    kind="analysis",
    parent_ids=["fn_1355_check"],
    edge_label="leads_to",
    original_name="sub_1200",
    semantic_name="verify_core",
    address="0x1200 (RVA)",
    raw_pseudocode="for ( i = 0; i != 4; ++i ) { ... sub_1180(&v6[6*i], 6, i); } return !memcmp(v6, &unk_20E0, 0x18);",
    cleaned_code="int verify_core(char *s){ uint8_t t[24]; for(i<4) xform(s+6*i, t+6*i, i); return !memcmp(t, K, 24); }",
    extracted_data=[
        {"label": "动态证据", "value": "0x1366 命中时 rax=0x1200"},
        {"label": "常量表", "value": "0x20E0 / 24B"},
    ],
    evidence_path="artifacts/gdb_call_rax.txt",
)
```

## Step 5 收敛：把三段链路折叠成一个大节点

```python
canvas_group_nodes(
    group_id="grp_main_flow",
    title="主链（main → check → verify_core）",
    summary="输入 → 长度 24 → 4×6 位变换 → 与 0x20E0 的 24 字节常量 memcmp。"
            "唯一动态点是 0x1366 的 call rax，已实测目标 0x1200。",
    member_ids=["fn_12A0_main", "fn_1355_check", "fn_1200_verify"],
    parent_ids=["bin_chall_pie"],
    collapsed_default=True,
)
```

收敛后人看到的是一张「输入 → 长度 → 变换 → memcmp」的图，点开 `verify_core` 就是变换细节；Agent 复查时仍能展开拿 `raw_pseudocode`。

## Step 6 留一条被证伪的支线

`/proc/self/maps` 这个串一开始被当成反调试，实测没有 xref（是 libc 里的残留串，静态链接时被带进来）：

```python
canvas_upsert_node(
    node_id="refute_antidbg",
    title="/proc/self/maps 不是反调试",
    summary="串来自静态链接的 libc 残留，get_xrefs_to 为空，运行时也未读取；不占用分析预算。",
    kind="finding",
    parent_ids=["bin_chall_pie"],
    edge_label="refutes",
    extracted_data=[{"label": "证据", "value": "get_xrefs_to(0x2055) == []"}],
)
```

## 复盘

| 阶段 | 耗时 | 产出 |
| --- | --- | --- |
| 画像 | 2 min | 3 个关键串 + 1 个可疑串（后被证伪） |
| 入口 → main | 1 min | `main = 0x12A0`（`__libc_start_main` 的 rdi） |
| 三张图 | 5 min | 主链 3 个函数 + 1 条断点清单 |
| 动态验证 | 3 min | `call rax -> 0x1200`，回填注释后伪代码可读 |
| 画布收敛 | 2 min | 1 个 group + 1 个 refutes 节点 |

没有动调的猜测：`sub_1200` 是校验体（静态从 `.bss` 初值推的，动态一验即中）。动调只花在 `call rax` 这一个问题上——这就是「动静结合」的省时点。
