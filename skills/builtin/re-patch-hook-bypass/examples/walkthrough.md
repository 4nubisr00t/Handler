# 完整推演：不逆算法，用 Patch/Hook/直调过掉校验

样本：`./chall`（ELF x86-64，动态链接，未 strip），行为是 `./chall <input>` 打印 `correct`/`incorrect` 并用退出码表达结果。
目标：**不还原任何算法**，用三种手段依次拿到"通过"与"可复现证据"。

## Step 0 先定位到手，不读算法

```bash
nm chall | grep -i ' check$'          # 0000000000001149 T check
objdump -d --start-address=0x1149 --stop-address=0x1180 chall
```

```text
0000000000001149 <check>:
    1149: 55                    push   rbp
    114a: 48 89 e5              mov    rbp,rsp
    114d: 48 83 ec 10           sub    rsp,0x10
    ...
    1170: c3                    ret
```

```text
$ ./chall wrong    ; echo rc=$?
incorrect
rc=1
$ ./chall s3cret   ; echo rc=$?
correct
rc=0
```

到这里已经有了"改哪里"的三个候选：`check` 的返回值、`main` 里的分支、打印前的条件。**先选最省事的：让 `check` 恒真。**

## Step 1 直调当预言机：不改程序也能问出答案

如果只想拿到正确输入而不是改程序，把 `check` 拉出来单独问：

```bash
python3 scripts/helper.py gen --kind ctypes --lib ./libchall.so --export check \
  --ret int --args 'char*' --out oracle.py
python3 oracle.py
```

```python
# 生成的脚本改两行就能枚举（argtypes 已按 --args 填好）
for i in range(0x20, 0x7F):
    if fn(bytes([i])):
        print("hit:", chr(i))
```

单字节逐位枚举 → 每个位置问 95 次，24 位输入 2280 次调用，秒级完成。**这条路不改任何文件，先走它，能出答案就不用往下走。**

本例的 `chall` 是可执行文件（`check` 在 exe 里），所以换 Frida 当预言机：

```js
// frida -f ./chall -l oracle.js     （-f 先挂再跑，避免错过初始化）
const base = Process.getModuleByName("chall").base;
const check = new NativeFunction(base.add(0x1149), "int", ["pointer"]);
for (let i = 0x20; i < 0x7f; i++) {
  const buf = Memory.alloc(2);
  buf.writeByteArray([i, 0]);
  if (check(buf) !== 0) console.log("hit:", String.fromCharCode(i));
}
```

## Step 2 Frida replace：让校验恒真，看后续流程

预言机告诉我们输入空间太大，于是换成"直接改行为"：

```bash
python3 scripts/helper.py gen --kind frida-hook --module chall --export check --nargs 1 --out hook.js
```

```js
// 把 onLeave 改成强制返回（生成的 hook.js 里已留注释位）
Interceptor.replace(Module.getExportByName(null, "check"),
  new NativeCallback(function (s) { return 1; }, "int", ["pointer"]));
```

```text
$ frida -f ./chall wrong -l hook.js
correct                     ← 任意输入都通过，说明后续逻辑没有二次校验
```

结论先记下来：**校验点只有 `check` 一处**，`main` 里没有额外的复杂度判断。这条结论直接决定下一步 Patch 只需要改一处。

## Step 3 文件 Patch：把 `check` 的前 6 字节改成 `mov eax,1; ret`

```bash
python3 scripts/helper.py patch --file ./chall --rva 0x1149 --hex b801000000c3 --json
```

```json
{"file":".../chall","offset":"0x1149","len":6,
 "old":"554889e54883","new":"b801000000c3",
 "backup":"./chall.bak",
 "sha256_before":"1f870893...","sha256_after":"abc97ebb..."}
```

```text
$ ./chall wrong ; echo rc=$?
correct
rc=0
```

`old`/`new` 就是"只改了这 6 字节"的证据；`offset 0x1149` 与 `nm` 给出的符号地址一致，说明 ELF 的 VA→文件偏移映射没有算错。

## Step 4 差分与回滚

```text
$ ./chall.bak wrong ; echo rc=$?      # 原始
incorrect
rc=1
$ ./chall wrong ; echo rc=$?          # 补丁后
correct
rc=0
$ python3 scripts/helper.py restore --file ./chall --json
{"sha256_patched":"abc97ebb...","sha256_restored":"1f870893..."}
$ ./chall wrong ; echo rc=$?
incorrect
rc=1
```

还原后 sha256 与原文件一致、行为回到 `incorrect` —— 这条记录（`patch.json` + 还原日志）才是可复核的交付物。

## Step 5 一条被证伪的支线

先试过更"精细"的方案：只把 `main` 里比较结果的那处 `jz` 改 `jmp`。结果仍打印 `incorrect` —— 因为 `check` 的返回值被用了两次（`puts` 前一次、`return` 一次），只改一处不够。
这条写进画布 `refutes`，避免下次再走一遍：

```python
canvas_upsert_node(
    node_id="refute_patch_one_branch",
    title="只改 main 的一处 jz 无效",
    summary="check 返回值被使用两次（puts 与 return），单点改分支后输出仍 incorrect；"
            "正确做法是在 check 入口强制返回。",
    kind="finding",
    parent_ids=["bin_chall"],
    edge_label="refutes",
    extracted_data=[{"label": "证据", "value": "objdump -d main：两处 test eax,eax"}],
)
```

## Step 6 画布：原始分支 / 干预点 / 差分三段式

```python
canvas_upsert_node(
    node_id="fn_check_1149",
    title="check() 原始实现（strcmp 比对）",
    summary="0x1149 push rbp; ...; 0x1170 ret；返回 eax 决定 main 的两处分支。",
    kind="analysis",
    parent_ids=["bin_chall"],
    edge_label="calls",
    original_name="check",
    semantic_name="check",
    address="0x1149",
    raw_asm="55 48 89 e5 48 83 ec 10 ... c3",
    extracted_data=[{"label": "调用点", "value": "main 内两处（puts / return）"}],
    evidence_path="artifacts/objdump_check.txt",
)

canvas_upsert_node(
    node_id="patch_check_true",
    title="Patch: check 首 6 字节 → mov eax,1; ret",
    summary="文件偏移 0x1149 写 b8 01 00 00 00 c3；不碰分支，从源头恒真。",
    kind="finding",
    parent_ids=["fn_check_1149"],
    edge_label="verifies",
    extracted_data=[
        {"label": "file offset", "value": "0x1149"},
        {"label": "old/new", "value": "554889e54883 -> b801000000c3"},
        {"label": "sha256", "value": "1f8708.. -> abc97e.."},
    ],
    evidence_path="artifacts/patch.json",
)

canvas_upsert_node(
    node_id="diff_patch_behavior",
    title="行为差分：incorrect/rc=1 → correct/rc=0",
    summary="同一输入 wrong 在校验前打印 incorrect 退出 1，补丁后打印 correct 退出 0；"
            "还原后行为完全回到原始。",
    kind="finding",
    parent_ids=["patch_check_true"],
    edge_label="verifies",
    extracted_data=[
        {"label": "orig", "value": "incorrect rc=1"},
        {"label": "patched", "value": "correct rc=0"},
        {"label": "restored", "value": "incorrect rc=1（sha256 一致）"},
    ],
    evidence_path="artifacts/diff.txt",
)
```

## Step 7 收敛

```python
canvas_group_nodes(
    group_id="grp_bypass",
    title="绕过链（直调 → Hook → 文件 Patch）",
    summary="三种手段的取舍：ctypes/NativeFunction 当预言机不改程序；Frida replace 验证"
            "「只有一处校验」；最终 6 字节文件 Patch 出一份可运行产物，并留差分与回滚记录。",
    member_ids=["fn_check_1149", "patch_check_true", "diff_patch_behavior"],
    parent_ids=["bin_chall"],
    collapsed_default=True,
)
```

收敛后画布上只剩一条链：`check() 原始 → 6 字节 Patch → 行为差分`。人 review 时点开中间节点就能看到 `old/new` 与文件偏移，不需要重新跑一遍。

## 复盘

| 手段 | 耗时 | 产出 | 什么时候该停在这一步 |
| --- | --- | --- | --- |
| `nm` + `objdump` 定位 | 2 min | `check @ 0x1149` | 已经够改 |
| Frida replace | 3 min | 确认只有一处校验 | 只需要"能过" |
| 文件 Patch | 2 min | 6 字节 + sha256 + 备份 | 需要可运行产物 |
| 差分 + 还原 | 3 min | `diff.txt` + 还原日志 | 任何要交出去的改动 |

没有逆 `strcmp` 的参数、没有还原任何算法——因为本题要的是"行为"，不是"算法"。反过来，如果目标要求"输入必须等于某个 flag"，那就回到 `re-crypto-algo-recovery`，这里的手段只用来**验证猜想**（比如先用 Frida 确认 `check` 只在末尾比对，再去逆推）。
