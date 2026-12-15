# Patch / Hook / 直调 · 核查清单

## 0. 偏移换算

| 场景 | 公式 / 命令 | 坑 |
| --- | --- | --- |
| PE 文件偏移 | `节.PointerToRawData + (RVA - 节.VirtualAddress)` | 用 `helper.py patch --rva` 让脚本算 |
| PE 虚拟地址 | `ImageBase + RVA` | 默认 ImageBase 常被 ASLR 改，静态按 RVA 记账 |
| ELF 文件偏移 | `PT_LOAD.p_offset + (VA - PT_LOAD.p_vaddr)` | 有 4 个 LOAD，逐个试 |
| ELF/PIE 运行地址 | `模块 base + RVA` | Frida 里 `Process.getModuleByName("chall").base.add(rva)` |
| Android `.so` in APK | 先 `unzip -o app.apk 'lib/*'`，再按 ELF 算 | 压缩过的 `.so` 要先用 `unzip` 解出来 |
| 反汇编对位 | `objdump -d --start-address=0x.. --stop-address=0x..` | 先确认反汇编的地址是 VA 还是 RVA |

## 1. opcode 速查（最常用的五类改法）

| 目的 | 原 → 改后 | 备注 |
| --- | --- | --- |
| `jz` → `jnz` | `74 xx` → `75 xx` | 只改 opcode，短跳偏移不变 |
| `jnz` → `jmp` | `75 xx` → `EB xx` | 恒跳，目标不变 |
| `jmp` → `nop` | `EB xx` → `90 90` | 跳过一段逻辑 |
| `call rel32` → nop | `E8 xx xx xx xx` → `90 90 90 90 90` | 跳过反调试/初始化 |
| 函数恒真 | 首字节 → `B8 01 00 00 00 C3` | `mov eax,1; ret`，x64 同样合法 |
| 函数恒假 | 首字节 → `31 C0 C3` | `xor eax,eax; ret` |
| 强制返回指定值 | `B8 imm32 C3` | imm 小端，如返回 7 → `B8 07 00 00 00 C3` |
| x64 近跳 | `0F 84 rel32` / `0F 85 rel32` | 反转要改 `84`↔`85`，长度不变 |

改完必须回读验证：`helper.py verify --file X --offset OFF --size N`，或 x64dbg `ReadMemory`。

## 2. x64dbg-mcp 干预速查

| 目的 | 调用 | 坑 |
| --- | --- | --- |
| 改一条指令 | `Assemble(address="0x1400012F4", instruction="jmp 0x140001320")` | 只改运行内存，重启失效 |
| 写原始字节 | `WriteMemToAddress(address="0x1400012F4", bytes=[0xEB,0x2A])` | 需先确认内存可写，否则失败 |
| 回读 | `ReadMemory(address="0x1400012F4", size=8)` | 与静态字节逐位比对 |
| 断点 | `SetBreakpoint` / `SetHardwareBreakpoint(type="execute")` | 软件断点写 `0xCC` 会被自校验发现 |
| 跑起来 | `run()` + `WaitForPause(timeout_ms=3000)` | 超时先看 `GetAllRegisters` 的 RIP |
| 落盘 | `DumpModule(base=..., path=...)` | 拿到改动后的模块镜像 |

## 3. Frida 速查

| 目的 | 写法 | 说明 |
| --- | --- | --- |
| 找函数（导出） | `Module.getExportByName(null, "check")` | 静态链接无导出 → 用地址 |
| 找函数（模块内 RVA） | `Process.getModuleByName("chall").base.add(0x1300)` | PIE 必用 |
| 观测/改参 | `Interceptor.attach(t, { onEnter(a){ a[1] = ptr(1); } })` | 直接改 `args[i]` 生效 |
| 改返回 | `onLeave(rv){ rv.replace(1); }` | 只影响本进程 |
| 整函数替换 | `Interceptor.replace(t, new NativeCallback(fn, "int", ["pointer"]))` | 签名必须与真实函数一致 |
| 当预言机 | `new NativeFunction(addr, "int", ["int","pointer"])` | 类型名用 Frida 的：`pointer`/`int`/`uint`/`size_t` |
| 扫指令 | `Memory.scanSync(base, size, "0F 31")` | 配 `Memory.protect` + `writeByteArray` 打补丁 |

Frida 类型对照：`char*`/`void*`/`wchar*` → `pointer`；`short` → `int16`；`size_t` 保留；`void` 返回填 `"void"`。

## 4. 直调速查

| 方式 | 命令 | 适用 |
| --- | --- | --- |
| LD_PRELOAD 桩 | `helper.py gen --kind preload --export memcmp --ret int --args 'void*,void*,size_t'` 后 `gcc -shared -fPIC` | 拦截动态链接库函数 |
| ctypes 直调 | `ctypes.CDLL("./lib.so")` + `argtypes/restype` | 纯算法 `.so`，无 `JNIEnv` 依赖 |
| Frida NativeFunction | `new NativeFunction(addr, ret, args)` | 需要在真实进程上下文里调 |
| `patchelf` 修依赖 | `patchelf --set-rpath '$ORIGIN' lib.so` | `libnotfound` 时 |

坑：`ctypes` 传 `int` 给指针参数 → 段错误；`.so` 依赖 `liblog`/`libandroid` → 需 `LD_LIBRARY_PATH`；Android `JNI_OnLoad` 型不能用 `ctypes` 直调。

## 5. 差分实验模板

```bash
# 1) 原始
cp chall chall.bak
./chall.bak '<input>' > artifacts/orig.out 2>&1; echo "rc=$?" >> artifacts/orig.out
# 2) Patch
python3 scripts/helper.py patch --file ./chall --rva 0x12F4 --hex EB --json > artifacts/patch.json
# 3) 干预后
./chall '<input>' > artifacts/patched.out 2>&1; echo "rc=$?" >> artifacts/patched.out
# 4) 比对
diff -u artifacts/orig.out artifacts/patched.out || true
```

判读：只差在目标分支上 → Patch 命中；输出全乱/崩溃 → 改错字节（先 restore 再回看反汇编）。

## 6. 误报与风险

- **CRC/完整性自检**：Patch 后进程秒退，先搜 `crc32`/`memcmp`/文件自身哈希；要么同时改校验常量，要么改用 Frida（内存改动不落盘，但内存 CRC 仍会发现）。
- **PE 校验和**：`objdump -p` 里的 CheckSum 不匹配不会阻止加载（除驱动签名场景）。
- **条件反转改错方向**：`74`(jz) 与 `75`(jnz) 只差 1 位，改完一定回读确认。
- **`Assemble` 写坏后续指令**：它会重编码整条指令，长度可能变化 → 只在你确认指令边界时用。
- **Frida `replace` 签名错**：参数个数不符时返回值是垃圾，表现为"时好时坏"。
- **`NativeFunction` 调用时机**：模块未加载完时 `ptr` 还是空 → 在 `setImmediate` 或首次 `attach` 之后再调。
- **直调跳初始化**：全局构造未跑，结果可能与真实运行不同；用主程序内 Hook 对照一次。

## 7. 画布字段规范

| 节点 | kind | 必填 |
| --- | --- | --- |
| 原始分支 | `analysis` | `address`、`raw_asm`、`original_name`、`extracted_data{改法}` |
| 干预点 | `finding` | `extracted_data{file offset, old, new}`、`evidence_path`（patch.json） |
| 行为差分 | `finding` | `extracted_data{rc 变化, stdout 变化}`、`evidence_path`（diff.txt） |
| 收敛 | `group` | 三个节点放一组，标题写"改了哪一字节 + 行为怎么变" |

边标签：干预点 → 原始分支用 `verifies`（证明这个分支被命中）；失败尝试用 `refutes`。
