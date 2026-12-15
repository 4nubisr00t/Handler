---
id: binary-patching-and-frida-hooking
title: "ELF/PE 二进制 Patch、Frida Hook 与运行时 Dump"
category: 03-Reverse
subcategory: dynamic
summary: "用文件/内存 Patch 改分支，用 Frida attach/replace 观测或改行为，并在运行时 dump。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux, android, any]
primitives: [elf, pe, code-patch]
provides: [runtime-hook, code-patch, memory-dump]
mitigations_bypass: [anti-debug, integrity-check]
reliability: medium
verified_on: []
tags: [patch, frida, Frida, Interceptor, attach, replace, hook, NativeFunction, dump, elf, pe, anti-debug]
sources:
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools-dynamic.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/anti-analysis.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/tools.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/reversing/common-api-used-in-malware.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 地址口径 | 公式 / 工具 | 注意 |
| --- | --- | --- |
| PE 文件偏移 | `节.PointerToRawData + (RVA - 节.VirtualAddress)` | 用 `objdump -h`/节表；RVA 必须在节范围内 |
| ELF 文件偏移 | `PT_LOAD.p_offset + (VA - PT_LOAD.p_vaddr)` | 用 `readelf -lW`；有多个 LOAD 段逐个匹配 |
| PIE/ASLR 运行地址 | `模块 base + RVA` | Frida：`Process.getModuleByName("chall").base.add(rva)` |
| PE 虚拟地址 | `ImageBase + RVA` | 运行时会重定位；按 RVA 记账 |

**x86/x64 常改字节（先反汇编确认原字节，必须等长替换）**：

| 目的 | 原字节 | 改后 | 约束 |
| --- | --- | --- | --- |
| `jz` ↔ `jnz` | `74 xx` | `75 xx` | 短跳只改 opcode，目标不变 |
| `jnz` → 无条件 `jmp` | `75 xx` | `EB xx` | 短跳范围 ±127；远目标要重编码 |
| short jmp → nop | `EB xx` | `90 90` | 跳过一段逻辑 |
| `call rel32` → nop | `E8 xx xx xx xx` | `90 90 90 90 90` | 被调函数返回值可能仍被使用 |
| 函数恒返回 1 | 函数首字节 | `B8 01 00 00 00 C3` | `mov eax,1; ret`，x64 同样合法 |
| 函数恒返回 0 | 函数首字节 | `31 C0 C3` | `xor eax,eax; ret` |
| `jz rel32` ↔ `jnz rel32` | `0F 84 xx xx xx xx` | `0F 85 xx xx xx xx` | 6 字节指令，反转 `84`↔`85` |

- ARM64 指令固定 4 字节，不能按 1 字节 opcode 改；用 `Arm64Writer`/汇编器重编码，并处理指令缓存刷新（Frida `Memory.patchCode`）。
- **Frida API 选择**（本机 `frida 17.31.1`）：`Module.getExportByName(null,"check")`（旧别名 `findExportByName`）；模块内地址用 `Process.getModuleByName("chall").base.add(rva)`；`Interceptor.attach` 观测/改参；`Interceptor.replace` 整函数替换；`new NativeFunction(addr, ret, args)` 当预言机。
- 类型映射：`char*`/`void*`/`wchar*` → `pointer`；`short` → `int16`；`size_t` 保留；`void` 返回填 `"void"`。C++ 导出名是 mangled name，先 `Module.enumerateExports` 或 demangle。
- 运行时 dump 的锚点：`Process.getModuleByName(MODULE).base/.size`；已解密的代码常在 `rwx` 或 `r-x`匿名映射；`Memory.scanSync(base,size,"0F 1F")` 等模式可定位。内存 dump 是**加载后的映像**，节偏移/重定位已不同于磁盘文件。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 文件 Patch 持久、影响磁盘；内存 Patch/Frida 只影响当前进程。先直调/Hook 验证假设，最后才落盘 Patch；每次改文件前备份并记录 `old/new` 字节与 sha256。
- **RVA→文件偏移必须按节/段计算**，把 RVA 当文件偏移是最高频翻车点；改完回读原字节，再用反汇编确认指令边界没有被破坏。改不等长指令会错位后续代码。
- 条件反转只改 opcode 时，短跳偏移字节保持原样；但换成 `EB xx` 后只能跳 ±127 字节。需要远跳时用 `E9 rel32`（5 字节）并重算相对偏移，或找 code cave/trampoline。
- 跳过 `call` 不等于“跳过检查”：被调函数可能设置返回值/全局状态，`nop` 后寄存器里的旧值会继续流向分支。要让函数恒真，改函数首部为返回常量往往比 NOP 调用更可靠。
- Frida `attach` 保留原函数，适合先看参数/返回值；`onEnter` 里改 `args[i]` 会传给原函数，`onLeave` 里 `retval.replace(...)` 改返回值。`replace` 的 `NativeCallback` 签名（参数个数、宽度、返回类型）必须与真实函数一致，否则产生垃圾返回值/崩溃。
- Frida 需要目标进程已加载该模块；静态链接/无导出符号时用 `base+RVA`。Android 需匹配 ABI 的 `frida-server`（root）或 gadget；附加方式（attach）可能被反调试/反 DBI 检测，能 spawn 就先 spawn 再尽早挂载。
- **完整性自检**：Patch 后进程秒退，先搜 `crc32`/`memcmp`/文件自身哈希；要么同步改校验常量/比较分支，要么改用进程内 Hook（但内存 CRC 仍可能发现）。PE CheckSum 通常不阻止加载，数字签名校验是另一回事。
- 运行时 dump 要在“解密完成之后”取：在 `mprotect`/`VirtualProtect` 变为可执行处、解密循环退出处或首次调用校验函数处下断；dump 后检查 `MZ`/`\x7fELF` 头与入口字节。Frida 内存修改不写盘，dump 才能把运行时解密结果带走。
- `Memory.patchCode` 用于代码页（会自动处理权限/缓存），写数据用 `Memory.writeByteArray`；写只读页前 `Memory.protect(addr,size,'rwx')`。不要在 hook 回调里做重操作/长循环，否则目标行为被改变。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# patch.py FILE FILE_OFFSET OLD_HEX NEW_HEX：等长替换 + 自动 .bak + 双 sha256
import sys, pathlib, hashlib
p = pathlib.Path(sys.argv[1])
off = int(sys.argv[2], 0)
old, new = bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
assert len(old) == len(new), "must be equal length; otherwise use assembler/trampoline"
b = p.read_bytes()
assert b[off:off + len(old)] == old, b[off:off + len(old)].hex()
bak = p.with_name(p.name + ".bak")
if not bak.exists():
    bak.write_bytes(b)
out = bytearray(b); out[off:off + len(old)] = new
p.write_bytes(out)
print("sha256:", hashlib.sha256(b).hexdigest(), "->", hashlib.sha256(out).hexdigest())
# 用法: python patch.py ./chall 0x8F4 74 75   # jz -> jnz（先自行算好文件偏移）
```

```javascript
// hook.js：frida -f ./chall -l hook.js（Frida 17 默认不暂停；旧版可用 --no-pause）
const mod = Process.getModuleByName("chall");
const check = mod.base.add(0x1300);            // 或 Module.getExportByName(null, "check")
Interceptor.attach(check, {
  onEnter(args) {
    this.s = args[0].isNull() ? "" : args[0].readUtf8String(64);
    console.log("[enter]", this.s, "arg1=", args[1].toInt32());
    args[1] = ptr(1);                          // 改参数（按实际原型调整）
  },
  onLeave(retval) {
    console.log("[leave] ret=", retval.toInt32());
    retval.replace(ptr(1));                    // 不改原逻辑，只改返回值
  }
});
// 整函数替换（与上面的 attach 二选一；签名必须和真实函数一致）
// Interceptor.replace(check, new NativeCallback(function (s) { return 1; }, "int", ["pointer"]));
```

```javascript
// mempatch.js：x86_64 把目标地址两条指令 NOP 成 90 90（按需换字节）
const target = Process.getModuleByName("chall").base.add(0x12F4);
Memory.protect(target, 4, "rwx");
Memory.patchCode(target, 4, (code) => {
  const w = new X86Writer(code, { pc: target });
  w.putNop(); w.putNop(); w.flush();
});
console.log("readback", target.readByteArray(4));
// 预言机：const f = new NativeFunction(ptr("0x140001300"), "int", ["int", "pointer"]);
//         for (let i = 0; i < 256; i++) if (f(i, ptr(0))) console.log("hit", i);
```

```python
# frida_dump.py PID MODULE OUT：把已加载模块的内存镜像 dump 出来
import sys, json, time, frida
PID, MODULE, OUT = int(sys.argv[1]), sys.argv[2], sys.argv[3]
session = frida.attach(PID)
agent = """
const m = Process.findModuleByName(%s);
if (!m) throw new Error("module not found");
send({name: m.name, base: m.base.toString(), size: m.size}, m.base.readByteArray(m.size));
"""
script = session.create_script(agent % json.dumps(MODULE))
script.on("message", lambda msg, data: open(OUT, "wb").write(data) if data else print(msg))
script.load()
time.sleep(1)
session.detach()
```

```bash
# 找模块/段/偏移的静态命令
readelf -lW ./chall | grep -E 'LOAD|GNU_STACK|GNU_RELRO'
objdump -h ./chall | sed -n '1,20p'
# 运行时从 gdb dump 一段内存：dump memory dump.bin 0xADDR 0xADDR+SIZE
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 症状 | 真因 | 直接修法 |
| --- | --- | --- |
| Patch 后无变化或秒崩 | 把 RVA 当文件偏移，改到了错误字节；或跳转长度/指令边界被破坏 | 用节/段公式算文件偏移；先比对 `old` 字节；反汇编确认等长替换 |
| 跳过 `call` 后行为不对 | 被调函数返回值/状态仍被使用 | 改成函数头返回常量；或在调用点改分支；看调用后 RIP/寄存器数据流 |
| Frida 报 `target is null` / attach 后无命中 | 符号被剥、用错模块名、模块尚未加载；或用 RVA 但基址错 | `Process.enumerateModules()` 查模块；`base+RVA`；在加载完成钩子后再挂 |
| `Interceptor.replace` 后崩溃/返回垃圾 | `NativeCallback` 签名与真实函数不一致；x86 calling convention 不匹配 | 先用 attach 打印参数/返回值确定原型；按宽度/调用约定重写 |
| Patch 被自检赶出 | 启动时 CRC/SHA256/`memcmp` 检测到磁盘或内存变化 | 找校验点并 patch 返回值/期望值；或改用 Frida 并绕过内存校验 |
| dump 文件不可分析/仍是旧代码 | dump 时机在解密前，或 dump 范围/基址错；dump 是加载映像 | 在 `mprotect/VirtualProtect` 或解密循环退出处断下；按模块 base/size dump；用正确基址加载 |
