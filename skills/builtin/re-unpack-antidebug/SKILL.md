---
name: re-unpack-antidebug
title: "加壳脱壳与反调试绕过（动静结合）"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [upx, packer, unpack, smc, oep, iat, anti-debug, frida, x64dbg, ptrace, rdtsc, 脱壳, 加壳, 反调试]
summary: "30 秒判型 UPX/魔改壳/SMC 样本；静态定位解密循环并让 Unicorn 自己解出明文；静态卡住再切 x64dbg-mcp 抓 OEP 与已填 IAT，Frida/GDB 过 Windows 与 Linux 反调试；脱壳映像回灌 IDA/ReVa 修符号并收敛到画布。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, checksec, readelf, objdump, patchelf, radare2, qemu-x86_64]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 D:/ctf/packed.exe 先 helper.py scan --json 判型，再走 x64dbg-mcp：DetectOEP 定 OEP → DumpModule 落盘 → 回灌 re-mcp 重建 IAT 与 real_main"
  - "对 ./chall 静态定位 SMC 解密循环，用 Unicorn 让样本自己解出明文 .text，只对干净代码做 IDA 分析"
---

# 加壳脱壳与反调试绕过（动静结合） (`re-unpack-antidebug`)

> 铁律：**能静态算出来的绝不靠动调**。动态只做三件事——抓 OEP、抓"解密完成那一瞬"的内存、抓已填充的 IAT；其余全部回静态。

## 1. 判型：30 秒决定路线

```bash
python3 scripts/helper.py scan ./chall --json | tee artifacts/scan.json
checksec --file=./chall ; readelf -lSW ./chall | grep -E 'WAX|WE|INIT'
upx -l ./chall 2>&1 | head -3
```

| 观察（`scan.json` 字段） | 定性 | 第一动作 |
| --- | --- | --- |
| `packer_hits` 含 `UPX!`/`UPX0`/`UPX1` | 标准 UPX | `cp ./chall ./chall.orig && upx -d -o ./chall.upx ./chall`；魔改签名先 `helper.py patch --file ./chall --offset 0x<UPX!偏移> --hex 55505821` 还原再 `upx -d --force` |
| 末节熵 > 7.2 且 EP 落在末节，`imports` 只剩 `LoadLibraryA/GetProcAddress/VirtualProtect` | 压缩壳（非 UPX） | 跳 §5 抓 OEP；IAT 只能在 OEP 处从内存取 |
| EP 后大段 `db`、两次载入 IDA 字节不同、`rdtsc_count` 偏高 | SMC 自解密 | §2 定位循环 → §3 Unicorn 求解 |
| `anti_debug_apis` 非空 | Windows 反调试 | 先过 §6，否则 `run` 之后 `WaitForPause` 直接超时 |
| `markers` 含 `ptrace`/`TracerPid`/`/proc/self/status`/`tgkill` | Linux 反调试 | §7 的 gdb `break ptrace` 或 Frida 脚本 |
| `wx_sections` 非空 + `DT_INIT` 指向 EP 前 | ELF 入口劫持 | `readelf -d` 核对 `DT_INIT/DT_INIT_ARRAY`，改回原始入口再脱 |

## 2. 静态第一段：把壳拆成四个锚点

```python
# re-mcp（IDA 9.3）——地址一律按 imagebase + RVA 记账
get_metadata() ; get_entry_points()                  # 拿 imagebase / arch
ea = imagebase + ep_rva
decompile_function(ea) ; disassemble_function(ea)
get_strings() ; get_imports() ; get_segments()
rename_function(ea, "packer_stub")                   # 命名即落画布
set_comment(ea, "SMC: xor byte [rbx+rcx], al → .text@0x401000")
get_xrefs_to(decrypt_loop_ea) ; get_callers(ea) ; get_callees(ea)
```

四个锚点必须写进画布 `extracted_data`，后面所有断点地址全靠它：

- `getpc`：`call $+5; pop rbx` / `lea rbx,[rip+0]` —— 壳头第一条定位指令
- `delta`：`[rbx+0x1234]` 里 `0x1234 = 目标RVA - 下一条指令RVA`，错一位后面全错
- `loop`：`movzx r,byte[rsi+rcx]` → `xor/add/rol` → `mov [rdi+rcx],r` → `inc rcx; cmp rcx,N; jl`，`N` 即明文长度
- `protect`：`VirtualProtect(addr,len,0x40,&old)` / `mprotect(addr,len,7)`，命中处往上找被保护的目标节

ReVa 侧（v7.3.2 的工具名是**短横线**风格，符号清单就叫 `get-symbols`；反编译 / XREF / 调用图 / 重命名各有对应短横线工具，拼写一律以 `tools/list` 返回为准，别把 IDA 的下划线名硬套过去）：先 `check_connection` 拉清单再按名调；同一函数在"壳文件"与"dump 后"各反编译一次做 diff，差异处的立即数就是 SMC 的 key。

## 3. SMC：让样本自己把明文字节写出来

静态算不动 key 就别人肉跟踪，把壳当解释器跑。Unicorn 只记录"谁被写了"，执行流第一次踏进刚写过的页 = 解密完成 = OEP 候选。

```python
# unicorn_smc.py —— python3 unicorn_smc.py ./chall 0x1ca0 5000000
import struct, sys
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, UC_HOOK_MEM_WRITE, UC_HOOK_CODE, UcError
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_GS_BASE
path, ep = sys.argv[1], int(sys.argv[2], 16)          # ep = EP 的 RVA
steps = int(sys.argv[3]) if len(sys.argv) > 3 else 2_000_000
buf = open(path, "rb").read()
lfa = struct.unpack_from("<I", buf, 0x3C)[0]
nsec, optsz = struct.unpack_from("<H", buf, lfa + 6)[0], struct.unpack_from("<H", buf, lfa + 20)[0]
opt = lfa + 24
base = struct.unpack_from("<Q", buf, opt + 24)[0]     # PE32 用 <I 与 opt+28，并换 UC_MODE_32
segs = [(va, max(v, r), ptr, r) for v, va, r, ptr in
        (struct.unpack_from("<IIII", buf, opt + optsz + i * 40 + 8) for i in range(nsec))]
size = (max(va + s for va, s, _, _ in segs) + 0xFFF) & ~0xFFF
uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(base, size, UC_PROT_ALL)
for va, s, ptr, r in segs:
    uc.mem_write(base + va, buf[ptr:ptr + r] if r else b"\0" * s)
uc.mem_map(0x30000000, 0x200000)
uc.reg_write(UC_X86_REG_RSP, 0x30100000)
try: uc.reg_write(UC_X86_REG_GS_BASE, 0x30000000)     # x64 的 PEB 在 gs:[0x60]、TEB 在 gs:[0x30]
except Exception: pass
dirty, oep = set(), []
def on_write(u, a, ad, s, v, d):
    if base <= ad < base + size:
        dirty.add(ad & ~0xFFF)
def on_code(u, ad, s, d):
    if (ad & ~0xFFF) in dirty and not (base + ep <= ad < base + ep + 0x1000):
        oep.append(ad) ; u.emu_stop()                 # 踏进刚解密区 = 解密完成
uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
uc.hook_add(UC_HOOK_CODE, on_code)
try: uc.emu_start(base + ep, 0, 0, steps)
except UcError as e: print("emu stop:", e)
open(path + ".smc.bin", "wb").write(bytes(uc.mem_read(base, size)))
print("OEP:", hex(oep[0]) if oep else "未命中 → 调大 steps / 铺 TEB / 换 32 位", "| 映像:", path + ".smc.bin")
```

未命中三档退路：调大 `steps`；给 `GS_BASE` 铺 TEB→PEB→Ldr（x64 是 `gs:[0x30]`=TEB、`gs:[0x60]`=PEB，`PEB+0x18`=Ldr；x86 才是 `fs:[0x18]`/`fs:[0x30]`）；壳头用 `CPUID`/`rdtsc` 就把那几条 patch 成常量。解出后核对指令密度（`sum(b in (0x00,0x48,0x89,0x8B))` 明显上升），再用 `helper.py patch --file ... --offset <文件偏移> --hex <字节>` 回填（`SectionAlignment==FileAlignment` 时 RVA 与文件偏移同构，否则按节表换算）。

## 4. 切动态的门：满足任一才动调

- 静态 15 分钟没解出 OEP（不是没看会，是壳依赖运行时数据）
- key 来自 `GetTickCount`/`rdtscp`/`CPUID`/`PEB→Ldr`/注册表/网络回包
- 壳先 `VirtualAlloc` 再逐块 `memcpy` 到新映射区，文件层根本不存在明文
- 解密循环跨 `.text` 与堆，仿真拿不到堆内容

切之前冻结四个数：`EP RVA`、`镜像基址`、`目标节 VA 范围`、§2 定位到的 `解密循环地址`——它们就是动态阶段的断点地址。

## 5. Windows 脱壳（x64dbg-mcp）

```
LoadBinary(path="C:\\work\\packed.exe", args="", current_dir="C:\\work")
GetAllRegisters()                      # 抄下初始 RSP，堆栈平衡法要用
run() ; WaitForPause(timeout_ms=5000)  # 命中 EP 系统断点
DetectOEP()                            # 优先取"落在 .text 且前一条是 pop/leave/ret"的候选
DumpModule(base="0x140000000", path="C:\\work\\packed.dump.exe")   # 必须在 OEP 处落盘
DumpMemory(address="0x140000000", size=0x1A000, path="C:\\work\\packed.dump.raw")
GetCallStack()                                                     # 回灌 IDA 时对照
```

三条抓 OEP 的硬路子（按命中率排序）：① **堆栈平衡法** —— `TraceInto(count=20000)` 配合 `GetAllRegisters()` 盯 RSP，壳头 `push` 一串寄存器后一次性 `pop` 回初始 RSP 的下一条就是 OEP，对该地址 `SetBreakpoint` + `run` + `WaitForPause`；② **硬件执行断点** —— `FindPattern("FF 25")`（`jmp [IAT]`）在目标节内首个命中 `SetHardwareBreakpoint(address=..., type="execute")`，壳跳真实入口必经此处；③ **内存写断点** —— 对目标节首地址 `SetHardwareBreakpoint(address=<.text VA>, type="write", size=1)`，反复 `run`/`WaitForPause` 直到写入风暴停止。

**必须在 OEP 处 dump**：此刻 IAT 已被壳填成真实指针，文件层全是壳桩。dump 完 `ReadMemory(.text, 16)` 确认壳头已变真实指令；若 EP 处仍是壳字节说明断早了一拍，继续 `run`。

## 6. Windows 反调试：Frida 先挂再跑

```js
// frida -f C:\work\packed.exe -l win_antidbg.js   反附加型壳必须 -f，attach 已经晚了
const k32 = 'kernel32.dll', nt = 'ntdll.dll';
Interceptor.replace(Module.getExportByName(k32, 'IsDebuggerPresent'), new NativeCallback(() => 0, 'int', []));
Interceptor.replace(Module.getExportByName(k32, 'CheckRemoteDebuggerPresent'),
  new NativeCallback((h, out) => { if (!out.isNull()) out.writeInt(0); return 1; }, 'int', ['pointer', 'pointer']));
Interceptor.replace(Module.getExportByName(nt, 'NtSetInformationThread'),
  new NativeCallback(() => 0, 'long', ['pointer', 'int', 'pointer', 'int']));   // ThreadHideFromDebugger
Interceptor.attach(Module.getExportByName(nt, 'NtQueryInformationProcess'), {
  onEnter(a) { this.cls = a[1].toInt32(); this.buf = a[2]; },
  onLeave(rv) {
    if (this.cls === 7 && !this.buf.isNull()) { this.buf.writeU32(0); rv.replace(0); }     // DebugPort
    if (this.cls === 0x1e && !this.buf.isNull()) { this.buf.writeU32(0); rv.replace(0); }  // DebugObjectHandle
    if (this.cls === 0x1f && !this.buf.isNull()) { this.buf.writeU32(1); rv.replace(0); }  // DebugFlags
  }});
let tick = 0;
Interceptor.replace(Module.getExportByName(k32, 'QueryPerformanceCounter'),   // 裸 rdtsc 见下方补丁
  new NativeCallback(out => { if (!out.isNull()) out.writeU64(++tick); return 1; }, 'int', ['pointer']));
```

裸 `rdtsc` 不走 API，Frida 挂不住：用 `FindPattern("0F 31")` 拿到全部点位，对紧随的 `jcc` 打掉（短跳 `7x` 补 `90 90`，近跳 `0F 8x` 补 6 个 `90`），完整补丁片段见 `references/checklist.md §2`。SEH 反调试（`SetUnhandledExceptionFilter` + 故意触发异常）用 `GetCallStack()` 看"异常→回调"是否落在壳段，是则 `Assemble` 把回调首字节改 `C3`。

## 7. Linux 脱壳与非 libc 反调试

标准 UPX 直接 `upx -d -o chall.upx ./chall`；魔改签名先 `helper.py patch --file ./chall --offset 0x<UPX!> --hex 55505821` 补回再 `upx -d --force`。开跑前记基线：`checksec --file=./chall`、`readelf -lW ./chall | grep -E 'LOAD|RWX'`。

动态链接直接用 `break ptrace` + `return (long)0` 假返回成功（实测：gdb 下 `ptrace(PTRACE_TRACEME)` 由 -1 变 0）：

```gdb
# gdb -q -nx -x linux_antidbg.gdb ./chall
set pagination off
set confirm off
handle SIGILL SIGSEGV nostop noprint nopass     # 自打信号既别被 gdb 吞掉，也别交回程序
break ptrace
commands
 silent
 return (long)0
 continue
end
run
```

静态链接没有 `ptrace` 符号：`catch syscall ptrace` 撞一次停点，`x/2i $rip-2` 确认 `syscall` 指令地址，再把 `0F 05` 就地补成 `31 C0`（`xor eax,eax`，等长替换，syscall 不再执行）：`set {char[2]} ADDR = "\061\300"`。字符串法同会话补：`start` 后 `find &_start, &_start+0x200000, "/proc/self/status"`，命中处 `set {char[18]} ADDR = "/proc/self/stat\000\000\000"` 把 `TracerPid` 整段换成不存在的短路径。

动态链接、检查项更多时用 Frida 一次过掉 `ptrace` + `/proc/self/status` + 自打信号：

```js
// frida -f ./chall -l linux_antidbg.js
const pt = Module.findExportByName(null, 'ptrace');
if (pt) Interceptor.replace(pt, new NativeCallback(r => r === 0 ? 0 : -1, 'long', ['int','int','pointer','pointer']));
const txt = "Name:\tchall\nState:\tR (running)\nTracerPid:\t0\n", u8 = new Uint8Array(txt.length);
for (let i = 0; i < txt.length; i++) u8[i] = txt.charCodeAt(i);
File.writeAllBytes("/tmp/.fstatus", u8.buffer);          // 老 Frida 无 File 时改用 fopen/fwrite
const fake = Memory.allocUtf8String("/tmp/.fstatus");
const sub = p => { const s = p.isNull() ? null : p.readUtf8String(); return s && s.indexOf("/proc/self/status") >= 0 ? fake : p; };
for (const [n, i] of [["open",0], ["open64",0], ["fopen",0], ["fopen64",0], ["openat",1]]) {
  const f = Module.findExportByName(null, n); if (f) Interceptor.attach(f, { onEnter(a) { a[i] = sub(a[i]); } }); }
for (const [n, i] of [["raise",0], ["tgkill",2], ["kill",1]]) {
  const f = Module.findExportByName(null, n); if (f) Interceptor.attach(f, { onEnter(a) { if ([4,5,6,11].indexOf(a[i].toInt32()) >= 0) a[i] = ptr(0); } }); }
```

脱壳后 ELF 若 `patchelf` 后跑不起来：`readelf -lW ./chall.upx | head -20`，把 dump 段按原 `p_offset` 回贴，别整块覆盖。

## 8. 回灌 IDA/ReVa：把 dump 变成可读代码

```python
# re-mcp 载入 dump 后
get_metadata()                  # 核对 imagebase 与 dump 基址，不一致先 rebase
list_functions()                # 壳段现在应能识别出函数体
decompile_function(oep_ea) ; rename_function(oep_ea, "real_main")
get_xrefs_to(oep_ea)            # 从入口反推真正业务路径
get_imports()                   # 仍指向壳段 = dump 时机不对或节表未修
```

- **地址对齐**：`delta = dump_va - static_va`；静态阶段记的所有地址都要 +delta 才在 dump 里成立，`address` 写进画布节点而不是只写在脑子里。
- **IAT**：按 `call [reg+off]` 的 `off` 顺序 `disassemble_function` 拉回调用点，用 `rename_global_variable` 把 `qword_14001A000` 这类桩改成 `__imp_IsDebuggerPresent`。
- **ReVa 批量**：`run_ghidra_script` 导出全部函数伪代码 JSON，`get_call_graph` 建图，与 IDA 侧 `get_callees` 交叉验证——两边不一致的函数优先人工看，多半是 SMC 残段。

## 9. 画布：让人几秒看懂"先过检测才能到 OEP"

- 每个壳阶段一个 `analysis` 节点，`original_name`/`semantic_name` 双留，`raw_pseudocode`/`cleaned_code` 双留（人看 cleaned，Agent 复查看 raw）。
- 局部节点（壳头、解密循环、OEP、IAT）齐了之后用 `canvas_group_nodes` 收敛成"脱壳链"大节点，`collapsed_default=true`。
- 反调试绕过单独成 `capability` 节点，`edge_label="leads_to"` 指向 OEP；被证伪的假设（`DetectOEP` 的非 OEP 候选）用 `edge_label="refutes"` 留痕，别删。
- 卡住的点做成 `finding` 节点，`extracted_data` 写具体阈值（如"rdtsc 差值 > 0x3E8 则 exit"），人扫一眼就能给 Hint。

完整节点/边/收敛调用见 `examples/walkthrough.md`。

## 10. 验收

- [ ] 原文件只读备份 `<name>.orig`，dump 与原文件 SHA-256 都进 `artifacts/`
- [ ] OEP 有两条独立证据（`DetectOEP` 候选 + 堆栈平衡法或硬件断点命中）
- [ ] 绕过前后各一份寄存器快照（`GetAllRegisters()` / `info registers`）
- [ ] 脱壳后 `objdump -d` 无大段 `(bad)`，`checksec` 结果不再与壳特征矛盾
- [ ] 画布上一条完整链：判型 → 壳头 → 解密循环 → OEP → IAT → `real_main`

## 附属资源

- `scripts/helper.py`：壳指纹扫描（`scan`）、SMC 滚动 key 反解（`smc-solve`）、带备份的字节补丁（`patch`），全部支持 `--json`。
- `references/checklist.md`：壳家族签名表、反调试技法→绕过对照、关键常量、MCP 工具映射、误报排除。
- `examples/walkthrough.md`：Windows 魔改 UPX + SMC + 反调试样本的完整推演与画布调用。
