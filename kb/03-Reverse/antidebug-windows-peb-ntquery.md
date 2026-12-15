---
id: antidebug-windows-peb-ntquery
title: "Windows 反调试：PEB、NtQueryInformationProcess 与 TLS 回调"
category: 03-Reverse
subcategory: anti-debug
summary: "按 x86/x64 读 PEB 标志与 NtQuery 类检测，枚举 TLS 回调并用 ScyllaHide/钩子绕过。"
glibc_versions: ["any"]
arch: [amd64, x86]
platform: [windows]
primitives: [struct-offset, api-hook]
provides: [peb-walk, tls-callback-enum, ntquery-bypass]
mitigations_bypass: [beingdebugged, ntglobalflag, ntqueryinformationprocess, tls-callback]
reliability: medium
verified_on: []
tags: ["PEB", "gs:[0x60]", "fs:[0x30]", "BeingDebugged", "NtGlobalFlag", "NtQueryInformationProcess", "ProcessDebugPort", "ProcessDebugObjectHandle", "ProcessDebugFlags", "TLS-callback", "ScyllaHide", "x64dbg", "WOW64"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/anti-debug/isdebuggerpresent.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/anti-debug/ntglobalflag.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/anti-debug/ntqueryinformationprocess.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/platform/windows/anti-debug/thread_local_storage.md"
  - "D:/Workspace/ctf/ctf-skills/ctf-reverse/anti-analysis.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

**PEB/TEB 指针链（Windows 内部布局，随版本可能变化）**

| 字段 | x86（32-bit 进程） | x64（64-bit 进程） | 说明 |
|---|---|---|---|
| TEB 自指针 | `fs:[0x18]` | `gs:[0x30]` | TEB 基址 |
| PEB 指针 | `fs:[0x30]`（即 TEB+0x30） | `gs:[0x60]`（即 TEB+0x60） | 本文核心入口 |
| `BeingDebugged` | `PEB+0x02`（byte） | `PEB+0x02`（byte） | `IsDebuggerPresent()` 直接返回它 |
| `NtGlobalFlag` | `PEB+0x68`（DWORD） | `PEB+0xBC`（DWORD） | 由调试器创建进程时常见 `0x70`：`0x10|0x20|0x40` |
| `Ldr` | `PEB+0x0C` | `PEB+0x18` | `PEB_LDR_DATA`，遍历模块用 |
| `ProcessHeap` | `PEB+0x18` | `PEB+0x30` | 堆 `Flags/ForceFlags` 检查入口 |
| WOW64 64-bit PEB | 有资料记为 `PEB32+0x1000` | — | `BeingDebugged` 在 `PEB32+0x1002`，`NtGlobalFlag` 在 `PEB32+0x10BC`；版本相关，先用调试器核实 |

**NtQueryInformationProcess 信息类**

| 信息类 | 值 | 输出缓冲 | 调试器存在时的结果 | 备注 |
|---|---|---|---|---|
| ProcessBasicInformation | `0` | `PROCESS_BASIC_INFORMATION` | `PebBaseAddress` 可读 | 远程/本进程取 PEB 基址 |
| ProcessDebugPort | `7` | `ULONG_PTR`（x86 4B / x64 8B） | 返回 `-1`（全 1） | `CheckRemoteDebuggerPresent` 内部走此路径 |
| ProcessDebugObjectHandle | `0x1E` | `HANDLE` | `NT_SUCCESS(status)` 且句柄非空；无调试器通常 `STATUS_PORT_NOT_SET=0xC0000353` | 需要可写句柄缓冲 |
| ProcessDebugFlags | `0x1F` | `ULONG` | `0`（表示被调试） | 无调试器返回 `1`（`NoDebugInherit` 的反值） |

**TLS 回调与入口前检查**

| 检查点 | 识别方式 | 触发时机 | 绕过前提 |
|---|---|---|---|
| TLS callback | PE 可选头 DataDirectory 索引 9（`IMAGE_DIRECTORY_ENTRY_TLS`）；`AddressOfCallBacks` 指向以 0 结尾的 VA 数组 | 进程/线程初始化、入口点（`main`/EP）之前 | 必须在回调执行前加载绕过；启动调试器时启用 TLS callback break 或预注入 ScyllaHide |
| `BeingDebugged`/`NtGlobalFlag` | 读 PEB 字段；`IsDebuggerPresent` | 任意时机，常在 TLS/入口 stub | 修正 PEB 字段，同时处理直接读取 PEB 的代码 |
| NtQuery 系列 | 导入 `NtQueryInformationProcess` 或直接 syscall | 任意时机 | 用户态 hook/返回覆盖；直接 syscall 要补丁判断分支 |
| `ThreadHideFromDebugger` | `NtSetInformationThread(thread, 0x11, 0, 0)` | 常在初始化早期 | hook/跳过该调用；ScyllaHide 可拦截 |
| 反调试异常/INT3/DRx | `int 3`、`GetThreadContext` 读 DR0-DR3、异常计数 | 任意时机 | 仅当没有更早的入口前检查时，可用 x64dbg 隐藏/补丁处理 |

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **PEB 字段是进程内存**：`PEB.BeingDebugged` 与 `NtGlobalFlag` 可直接由用户态读写，调试器/插件可在断点处把 `BeingDebugged=0`、`NtGlobalFlag=0`（并处理 HeapFlags）。但 `NtQueryInformationProcess(7/0x1E/0x1F)` 的结果来自内核，单改 PEB 对这些检测无效。
- **创建 vs 附加差异**：`NtGlobalFlag` 的 `0x70` 主要在**调试器创建进程**时设置，附加已存在进程未必设置；`BeingDebugged` 与 NtQuery 类通常对两者都敏感。必须同时检查源码实际调用的 API/直接 PEB 读取路径。
- **架构与版本**：x86 使用 `fs:[0x30]`，x64 使用 `gs:[0x60]`；PEB 内部偏移不是微软稳定 ABI（`NtGlobalFlag` 的 0x68/0xBC 在常见版本中稳定，但仍属内部结构）。WOW64 的 `+0x1000` 关系只可作为线索，优先用 `NtQueryInformationProcess(ProcessBasicInformation)` 取真实 PEB 基址并用调试器校验。
- **TLS 回调在入口前执行**：它可能调用 `IsDebuggerPresent`、读 PEB 或直接 NtQuery；如果调试器/注入器等到 EP 才介入，已经错过了拦截窗口。要在“进程创建时就加载 ScyllaHide/开始调试”，并在调试器里设置 TLS callback 断点或手动在回调地址下断。
- **NtQuery 绕过方式**：ScyllaHide 在 ntdll 导出上挂钩并伪造结果，同时修复 PEB 标志。手工方式可用 Frida `Interceptor.attach` 覆盖返回缓冲/状态。若程序用内联 syscall 或从 ntdll 复制 syscall 指令，用户态导出钩子可能被绕过，此时需补丁结果比较、模拟执行或内核/虚拟化层方案。
- **ScyllaHide 使用时机**：x64dbg 启动调试时由插件加载；若采用 Attach，必须在进程执行到反调试前把 ScyllaHide DLL 注入（插件菜单的 inject 功能），否则早期 NtQuery/TLS 检查已经跑完。x64dbg 还可在设置/事件里开启 TLS callback 断点，先停在回调再处理。
- **HeapFlags 等附加项**：`ProcessHeap` 的 Flags/ForceFlags 偏移随版本和架构变化，别硬抄；ScyllaHide 默认修复项覆盖常见检查，手工改时用对应架构调试器的结构解析确认。
- **直接输出槽检查**：验证绕过时不能只看 `NtQueryInformationProcess` 返回值，必须看程序写入的 `DebugPort`/`DebugObjectHandle`/`DebugFlags` 缓冲以及它对 `NTSTATUS` 的判断方式（`==0`、`NT_SUCCESS`、非零等）。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```c
/* 1) 打印当前进程 x86/x64 的 PEB 关键字段；用 cl / gcc 分别按目标架构编译 */
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
int main(void) {
#ifdef _WIN64
    PEB *peb = (PEB *)(uintptr_t)__readgsqword(0x60);
    printf("x64 PEB=%p BeingDebugged=%u NtGlobalFlag=%#lx\n",
           (void *)peb, peb->BeingDebugged, *(DWORD *)((BYTE *)peb + 0xBC));
#else
    PEB *peb = (PEB *)(uintptr_t)__readfsdword(0x30);
    printf("x86 PEB=%p BeingDebugged=%u NtGlobalFlag=%#lx\n",
           (void *)peb, peb->BeingDebugged, *(DWORD *)((BYTE *)peb + 0x68));
#endif
    return 0;
}
```

```python
# 2) 枚举 PE TLS 回调（pefile）；TARGET 换成样本路径
import pefile
TARGET = "TARGET.exe"
pe = pefile.PE(TARGET)
tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
if tls is None:
    print("no TLS directory (DataDirectory[9] empty)")
else:
    va = tls.struct.AddressOfCallBacks
    ib = pe.OPTIONAL_HEADER.ImageBase
    w = 8 if pe.PE_TYPE == 0x20B else 4
    i = 0
    while va:
        cb = int.from_bytes(pe.get_data(va - ib, w), "little")
        if cb == 0:
            break
        print(f"TLS callback[{i}] VA={cb:#x} RVA={cb - ib:#x}")
        va += w
        i += 1
```

```javascript
// 3) Frida：早期注入时伪造 NtQueryInformationProcess 的三类结果
function hookNtQuery() {
  const p = Module.getExportByName("ntdll.dll", "NtQueryInformationProcess");
  Interceptor.attach(p, {
    onEnter(args) {
      this.cls = args[1].readU32();
      this.buf = args[2];
    },
    onLeave(ret) {
      if (this.cls === 7) {                 // ProcessDebugPort
        this.buf.writePointer(ptr(0)); ret.replace(ptr(0));
      } else if (this.cls === 0x1e) {       // ProcessDebugObjectHandle
        this.buf.writePointer(ptr(0)); ret.replace(ptr("0xc0000353"));
      } else if (this.cls === 0x1f) {       // ProcessDebugFlags: 1 = 未调试
        this.buf.writeU32(1); ret.replace(ptr(0));
      }
    }
  });
}
hookNtQuery();
// 注入太晚则无效：TLS 回调/入口 stub 已跑过；优先用 ScyllaHide 或 Gadget 预加载
```

```text
# 4) x64dbg / ScyllaHide 操作序列（按目标版本核对插件菜单名）
# 选项页启用：Hook NtQueryInformationProcess、Fix PEB->BeingDebugged、
#              Fix PEB->NtGlobalFlag、Fix PEB->HeapFlags（必要时加 NtSetInformationThread）
# 启动调试：由调试器创建进程，插件在入口前加载；x64dbg 事件设置里勾选 TLS callbacks 断点
# Attach 场景：在代码执行前 Plugins -> ScyllaHide -> 注入 DLL，再继续运行
# 检查 PEB：在 x64dbg 命令栏/内存窗口查看
dq gs:[60]        # x64 PEB 指针
db gs:[60]+2      # x64 BeingDebugged
dd gs:[60]+BC     # x64 NtGlobalFlag
dq fs:[30]        # x86 进程 PEB 指针
bp NtQueryInformationProcess
```

**验证顺序**：先在 TLS 回调与 EP 下断，确认哪些检查先跑；用 ScyllaHide/钩子覆盖早期检查，再单步核对 PEB 与 NtQuery 的输出缓冲是否都被改成“未调试”语义，最后运行到真实逻辑确认分支未被篡改。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 只改了 PEB 的 BeingDebugged | 程序仍退出/走反调试分支 | 补 NtQueryInformationProcess 钩子（ScyllaHide 或 Frida），并处理 NtSetInformationThread 0x11；确认是否有直接 syscall |
| 架构/偏移取错 | 读出垃圾或错误字段，x86 进程却用 gs:[0x60] | 用进程位数选 `fs:[0x30]`/`gs:[0x60]`；用调试器结构窗口核对字段；WOW64 不轻信 `+0x1000` |
| TLS 回调已先执行 | 断点设在 EP 已经晚了，程序退出 | 启用 TLS callback 断点/ScyllaHide 预加载；必要时先 patch PE TLS 目录或回调内的判断分支，再进入入口 |
| Attach 模式注入太晚 | ScyllaHide 显示已加载但仍检测到调试 | 在目标还没执行到检查前注入；优先重启并由调试器创建进程；对早期检查逐个下断验证 |
| 信息类/缓冲长度对应错 | 绕过 NtQuery 后仍失败或缓冲区写坏 | 按 32/64 位写 4/8 字节；ProcessDebugPort 写全 0，DebugObjectHandle 同时改返回值为 `STATUS_PORT_NOT_SET`，DebugFlags 写 1 |
| 直接 syscall/UCRT 内联绕过钩子 | 导出钩子没有被命中，检查仍触发 | 在比较/结果使用点下断并 patch；用硬件断点；复杂情况下改用仿真/内核层方案 |

**未核对项**：本文未在目标样本上实际编译运行；PEB/HeapFlags/TLS 结构偏移属 Windows 内部实现，必须按目标 Windows 版本与位数复核。
