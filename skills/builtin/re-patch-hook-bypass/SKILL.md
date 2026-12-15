---
name: re-patch-hook-bypass
title: "二进制 Patch、Frida 插桩与 dlopen 直调"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [patch, hook, frida, interceptor, ld_preload, ctypes, dlopen, bypass, 打补丁, 插桩, 直调, oracle]
summary: "不硬逆算法，用文件 Patch 改分支、内存 Patch 改运行态、Frida Hook 改参数/返回值、NativeFunction 与 dlopen/ctypes 直调把内部函数当预言机；所有干预都要留原始/干预后行为差分与可回滚备份。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, patchelf, gcc]
required_mcp_tools: [x64dbg-mcp, re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 x.exe 在 0x1400012F4 把 jz 改成 jmp（文件偏移同改），跑原始/补丁两份对比输出"
  - "对 libchall.so 用 ctypes 直调 check(char*) 当预言机，逐字节枚举出 flag 前缀"
---

# 二进制 Patch、Frida 插桩与 dlopen 直调 (`re-patch-hook-bypass`)

> 能用一行 `Patch` 解决的，别写三百行逆推。判断标准只有一个：**你要的是"程序行为"还是"算法本体"**。

## 0. 选手段：先看你要什么

| 你要的 | 手段 | 代价 | 风险 |
| --- | --- | --- | --- |
| 走到被校验挡住的下一段逻辑 | 文件 Patch 改跳转 / 短路校验 | 最低 | 改错字节 → 崩溃；需备份回滚 |
| 观察真实参数与返回值 | Frida `Interceptor.attach` | 低 | 反附加检测；`-f` 先挂 |
| 让校验恒真、跑通后续流程 | Frida `replace` 改返回值 | 低 | 只影响本进程 |
| 暴力枚举输入空间 | `NativeFunction` / `ctypes` 直调内部函数 | 中 | 副作用（全局状态、文件写入） |
| 需要最终产物（可运行二进制） | 文件 Patch + 重算校验和 | 中 | 签名/完整性自检 |

顺序建议：**先直调当预言机（不改程序）→ 再 Hook（改一时行为）→ 最后才文件 Patch（改永久产物）**。

## 1. 文件级 Patch：先把偏移算对

```bash
# RVA → 文件偏移由脚本算（PE 用节表、ELF 用 PT_LOAD），并自动备份 + 双 sha256
python3 scripts/helper.py patch --file ./chall --rva 0x12F4 --hex 9090 --json
python3 scripts/helper.py verify --file ./chall --offset 0x8F4 --size 8
python3 scripts/helper.py restore --file ./chall          # 回滚
```

手算公式（对不上就用脚本，别硬猜）：

```
文件偏移 = 节的 PointerToRawData + (RVA - 节的 VirtualAddress)     # PE
文件偏移 = PT_LOAD.p_offset  + (VA   - PT_LOAD.p_vaddr)            # ELF
```

四个高频改法（x86/x64 通用字节）：

| 目的 | 原字节 | 改后 | 说明 |
| --- | --- | --- | --- |
| 条件反转（jz↔jnz） | `74 xx` | `75 xx` | 短跳只改 opcode，不动偏移 |
| 条件变无条件 | `75 xx` | `EB xx` | 跳转目标不变，恒跳 |
| NOP 掉一个 call | `E8 xx xx xx xx` | `90 90 90 90 90` | 常见于"跳过反调试初始化" |
| 函数恒返回 1 | 函数首字节 | `B8 01 00 00 00 C3` | `mov eax,1; ret`（x64 也合法） |
| 函数恒返回 0 | 函数首字节 | `31 C0 C3` | `xor eax,eax; ret` |

注意：**PE 文件头 CheckSum 与数字签名不影响加载**（除非开了 CI 强校验）；ELF 改 `.text` 不影响段对齐；但如果你改的是**入口附近**，先确认没有 CRC 自检（`crc32`/`memcmp` 常量比对）。

## 2. 内存级 Patch：只想跑这一遍

```
x64dbg-mcp: LoadBinary(path="C:\\work\\chall.exe")
SetBreakpoint(address="0x1400012F4")
run() ; WaitForPause(timeout_ms=3000)
Assemble(address="0x1400012F4", instruction="jmp 0x140001320")   # 改运行内存
WriteMemToAddress(address="0x1400012F4", bytes=[0x90, 0x90])     # 或直接写字节
GetAllRegisters() ; ReadMemory(address="0x1400012F4", size=8)    # 回读确认
```

`Assemble` 是**运行内存**，进程重启即失效；要落盘得先 `DumpModule` 再按 §1 对文件改。改完立刻 `GetAllRegisters` 确认 RIP 没被写坏。

## 3. Frida：attach 观测、replace 改返回、NativeFunction 当预言机

**观测 + 改参数**（不动返回值，先看清调用形态）：

```js
// frida -f ./chall -l obs.js
const target = Module.getExportByName(null, "check");
Interceptor.attach(target, {
  onEnter(args) {
    console.log("[enter] arg0=", args[0].readUtf8String(64), "arg1=", args[1].toInt32());
    args[1] = ptr(1);                       // 直接改参数，原函数看到的就是 1
  },
  onLeave(retval) {
    console.log("[leave] ret=", retval.toInt32());
  }
});
```

**强制返回值**（最省事的"绕过"）：

```js
Interceptor.replace(Module.getExportByName(null, "check"),
  new NativeCallback(function (s, n) { return 1; }, "int", ["pointer", "int"]));
```

签名必须与真实函数一致（参数个数/类型错会拿到垃圾值或崩）。不确定就用 attach 打印一轮 `args[i]` 再定。

**当作预言机批量调用**（不改任何逻辑，只问答案）：

```js
// frida -f ./chall -l oracle.js
const check = new NativeFunction(ptr("0x140001300"), "int", ["int", "pointer"]);
for (let i = 0; i < 256; i++) {
  if (check(i, ptr(0)) !== 0) console.log("hit", i);
}
```

## 4. Linux：LD_PRELOAD 与 dlopen/ctypes 直调

**LD_PRELOAD 桩**（拦截库函数，链到真函数）：

```bash
python3 scripts/helper.py gen --kind preload --export memcmp --ret int --args 'void*,void*,size_t' --out p.c
gcc -shared -fPIC -O2 -o p.so p.c -ldl && LD_PRELOAD=./p.so ./chall
```

**dlopen + ctypes 直调**（把 `.so` 里的函数拉出来单独问，不需要主程序）：

```python
import ctypes
lib = ctypes.CDLL("./libchall.so")          # Android/Linux .so 都能这么拉
lib.check.argtypes = [ctypes.c_char_p]
lib.check.restype = ctypes.c_int
for i in range(0x20, 0x7F):                 # 单字节枚举
    if lib.check(bytes([i])):
        print("hit:", chr(i))
```

三个必踩的坑：

1. `.so` 依赖的其他 `.so` 找不到 → `patchelf --set-rpath '$ORIGIN' libchall.so`，或 `LD_LIBRARY_PATH=.`
2. `JNI_OnLoad` 型（Android）函数依赖 `JNIEnv`，不能直接 `ctypes` 调 → 回到 Frida 挂 `frida-server` 或 `dlopen` 后手动构造 `JNIEnv`
3. 直调会跳过程序的初始化（全局构造、`__libc_start_main` 之前的状态）→ 结果与真实运行不符时，先用 Frida 在主程序里调一次对照

## 5. 行为差分：干预必须有对照

```bash
./chall.bak wrong_input  > artifacts/orig.out 2>&1 ; echo "rc=$?" >> artifacts/orig.out
./chall     wrong_input  > artifacts/patched.out 2>&1; echo "rc=$?" >> artifacts/patched.out
diff -u artifacts/orig.out artifacts/patched.out
```

必须记录三件事：**改前输出/退出码、改后输出/退出码、只改了这一处**（`helper.py patch` 的 `old`/`new` 字段就是证据）。在 Frida 场景下，"改前"指不加载脚本跑一次。

## 6. 画布：原始分支 vs 干预后行为

```python
canvas_upsert_node(
    node_id="fn_check_branch",
    title="check 的原始分支（jz → wrong）",
    summary="0x12F4 处 jz 跳 wrong；eax 来自 sub_1300 的返回值。",
    kind="analysis",
    parent_ids=["bin_chall"],
    original_name="sub_12A0",
    semantic_name="check_branch",
    address="0x12F4",
    raw_asm="74 2A   jz 0x1320",
    extracted_data=[{"label": "改法", "value": "74→EB", "note": "短跳 opcode 改 1 字节"}],
    evidence_path="artifacts/re-mcp/branch.json",
)

canvas_upsert_node(
    node_id="patch_jz_to_jmp",
    title="Patch: jz → jmp（0x12F4: 74→EB）",
    summary="文件偏移 0x8F4 单字节改写；改后 wrong 分支不再走，直接进 success。",
    kind="finding",
    parent_ids=["fn_check_branch"],
    edge_label="verifies",
    extracted_data=[
        {"label": "file offset", "value": "0x8F4"},
        {"label": "old/new", "value": "74 -> EB"},
        {"label": "差分", "value": "rc 1→0；stdout 由 incorrect 变 correct"},
    ],
    evidence_path="artifacts/diff.txt",
)
```

收敛时把「原始分支 + 干预点 + 差分结果」放进同一个 `canvas_group_nodes`，标题写清"哪一字节改了、行为怎么变"，人一眼就能判断这个 Patch 是否可信。

## 7. 验收

- [ ] 每次文件改动都有 `.bak` 与双 sha256（`helper.py patch --json` 直接给）
- [ ] Patch 是**最小字节集**（能改 1 字节不改 2 字节），并在画布上标出文件偏移
- [ ] 有原始/干预两份输出与退出码的 diff
- [ ] Frida 脚本先 attach 观测一轮，再 replace；签名与真实函数一致
- [ ] `ctypes`/`NativeFunction` 直调结果与"在主程序里调"对照过（防跳初始化）
- [ ] 结论可复现：给出 `patch` 命令 + `diff` 结果，而不是"我记得改完就好了"
