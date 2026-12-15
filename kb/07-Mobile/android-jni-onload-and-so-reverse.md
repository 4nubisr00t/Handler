---
id: android-jni-onload-and-so-reverse
title: "Android JNI_OnLoad、RegisterNatives 动态注册表与 JNIEnv 偏移还原"
category: 07-Mobile
subcategory: android-native
granularity: payload
summary: "定位 JNI_OnLoad/RegisterNatives，还原方法表并换算 JNIEnv 槽位偏移。"
prerequisites:
  - "有目标 ABI 对应的 .so 与 APK，能执行符号/重定位分析；设备已 root 且 frida-server 可用"
  - "目标为 ART 环境（Android 5.0+）且能在 JNI_OnLoad/RegisterNatives 之前注入；有 Java bridge 的 Frida 才能读取类名"
  - "需要按指针宽度区分 arm64/armeabi-v7a/x86；反调试或 .init_array 早检查可能要求 spawn/Gadget"
reliability: medium
tags: [android, jni, JNI_OnLoad, RegisterNatives, JNINativeMethod, JNINativeInterface, JNIEnv, libart, frida, ARM64, arm32, native-registration, elf, reverse-engineering]
sources:
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/reversing-native-libraries.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/android/basic_operating_mechanism/native_layer/so.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/android-anti-instrumentation-and-ssl-pinning-bypass.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

JNI 回调不是 `JNIEnv` 结构体里的裸函数指针，而是“指向函数表指针的指针”。下表下标从 0 开始，`slot` 对应 C 的 `JNINativeInterface` 函数表；64 位下第 n 项地址偏移为 `n * 8`（ARM64 例子见后文）。

| JNI 函数 | 表下标 | 64 位槽位偏移 | 用途 |
|---|---:|---:|---|
| `FindClass` | 6 | `0x30` | JNI_OnLoad 中按内部名解析 `jclass` |
| `GetObjectClass` | 31 | `0xf8` | 从 jobject 取类 |
| `GetMethodID` | 33 | `0x108` | 查 Java 方法 |
| `NewStringUTF` | 167 | `0x538` | 构造 Java 字符串 |
| `GetStringUTFChars` | 169 | `0x548` | 读取 Java 字符串 |
| `ReleaseStringUTFChars` | 170 | `0x550` | 释放 GetStringUTFChars 结果 |
| `GetByteArrayElements` | 184 | `0x5c0` | 取 byte[] 元素（可能返回副本） |
| `ReleaseByteArrayElements` | 192 | `0x600` | 回写/释放数组元素 |
| `RegisterNatives` | 215 | `0x6b8` | 批量注册 JNI 方法 |
| `UnregisterNatives` | 216 | `0x6c0` | 取消注册 |
| `GetJavaVM` | 219 | `0x6d8` | 从 env 获取 JavaVM |

| 结构/常量 | 精确布局或值 | 说明 |
|---|---|---|
| `JNINativeMethod`（64 位） | `+0x00 name*`，`+0x08 signature*`，`+0x10 fnPtr*`，步长 `0x18` | 数组索引 i 的行地址 = 基址 + i × pointerSize × 3 |
| `JNINativeMethod`（32 位） | `+0x00`、`+0x04`、`+0x08`，步长 `0x0c` | 不要把 64 位步长套到 armv7/x86 |
| `JNI_OnLoad` | `JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved)` | 常规返回 `JNI_VERSION_1_6` = `0x00010006`；失败返回 `JNI_ERR` = `-1` |
| ELF 初始化顺序 | `.init` → `.init_array` → 动态 linker 调用 `JNI_OnLoad` | 初始化/反调试校验若在 `.init_array` 已执行，JNI_OnLoad Hook 就太晚 |
| 静态导出命名 | `Java_<mangled-class>_<method>`；重载用长名 | 精确符号可由 `javac -h` 生成的头文件对照，不要凭记忆拼接 |
| 重定位 | 静态出现的注册函数指针可能是 0，由 `R_AARCH64_RELATIVE` 等重定位填 addend | 静态 dump 前先看 `readelf -Wr libfoo.so` |

- **JNI_OnLoad 不是必须导出所有 native 方法的证据。** `nm -D` 中有 `JNI_OnLoad`，只说明 linker 会调用库初始化；真正的 `Java_*` 方法可能一个都没导出，全部走 `RegisterNatives` 动态绑定。反过来，`RegisterNatives` 一般也不是应用 .so 的导出符号，而是在 `JNIEnv` 函数表中以槽位 215 调用。
- **版本/ABI 判据。** 64 位系统上 `JNIEnv*` 首先解引用为函数表指针；arm64 汇编常表现为 `ldr x8, [x0]` 然后 `ldr x9, [x8, #0x6b8]`。32 位下同一槽位是 `#0x35c`（215 × 4 = 860 = 0x35c）。不同 Android/ART 版本只影响内部 C++ 符号名，不改变上表槽位编号。
- **类加载上下文。** `JNI_OnLoad` 中的 `FindClass` 会受外部传入的 ClassLoader 影响；动态注册发生在错误的 loader 上会回报 `NoSuchMethodError`/`ClassNotFoundException`。同一个类名可能在插件/DexClassLoader 下有不同的 `jclass`。
- **动态函数指针是事实来源。** 静态字符串 `foo`/`bar` 只能作搜索线索；以运行时 `(jclass, name, signature, fnPtr)` 的绑定为准，再用 `fnPtr - module.base` 换算模块内偏移，避免 ASLR 干扰。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **初始化链路：** linker 定位 `JNI_OnLoad` 后调用它，库内通常先 `GetEnv` 得到 `JNIEnv*`，再 `FindClass`、构造 `JNINativeMethod[]`，最后 `RegisterNatives`。注册表可位于 `.data.rel.ro`、`.data` 或临时栈上；动态表可能只存在注册瞬间，静态扫描未必能直接定位。
- **行布局必须按 ABI：** `JNINativeMethod` 的三个字段都是指针大小的槽；读取函数指针要先按 `Process.pointerSize` 循环，不能把 `row = args[2] + i*24` 硬编码给 32 位设备。若用 Python/pwntools 解析 dump，也要用 ELF machine/class 决定步长。
- **调用约定与参数位置：** `JNINativeMethod` 中 `name` 是 C 字符串，`signature` 是 JNI 类型描述符（如 `(Ljava/lang/String;)Z`），`fnPtr` 是实际 C 函数地址。`RegisterNatives` 的 C 签名是 `(JNIEnv*, jclass, const JNINativeMethod*, jint)`；如果在 libart 内部 C++ 符号上挂钩，要确认没有隐藏的 `this` 或其他包装参数，不能仅凭函数名含 `RegisterNatives` 就假定 `args[2]` 是表。
- **定位动态注册的两条路径：** 运行时在 `libart.so` 的 JNI 注册实现上 Hook（最贴近事实，但符号名随版本变化）；静态反编译 `JNI_OnLoad`，找到对 `env` 函数表 `0x6b8` 槽的间接调用或 `RegisterNatives` 的 PLT/GOT 引用，再反推 `FindClass` 的类名和 `JNINativeMethod` 地址。Ghidra 中应按 ARM64 的 GOT/PLT 和 `JNIEnv` 双解引用建立类型。
- **JNIEnv 偏移不是结构体绝对地址：** 64 位设备计算 `slot*8`，32 位设备计算 `slot*4`；若用 `JNIEnv*` 直接读函数指针，只会读到表地址。`GetStringUTFChars` 返回指针何时需要 `ReleaseStringUTFChars`、`GetByteArrayElements` 写入是否回写 Java 数组，取决于 VM 是否返回副本；不能仅凭写入元素指针就断言 Java 侧已修改，需检查 `ReleaseByteArrayElements` 的 mode 或显式回写。
- **抢占时间窗：** 早期校验常放在 `.init_array` 或 `JNI_OnLoad` 内，晚 attach 时绑定已经完成且检测已执行。需要 Hook `RegisterNatives` 或观察 JNI_OnLoad 时用 spawn，并确保脚本在库加载前已生效。`system.load()` 与 `dlopen` 最终都走 linker，不要只 Hook Java 的 `System.load`。
- **静态 Thumb 位：** ARM32 的函数指针可能是 Thumb 地址（最低位 1）；`Process.findModuleByAddress`/反编译器匹配前清除最低位再算偏移，否则会得到错误的 `+offset` 或找不到函数。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```c
// JNI 注册的最小可核对形态：JNI_OnLoad 内取得 env，FindClass 后调用 RegisterNatives
#include <jni.h>

// 对应 Java 中的实例 native 方法；若 Java 声明为 static，第二参改为 jclass
static jboolean check(JNIEnv *env, jobject thiz, jstring s) { return JNI_TRUE; }

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass c = (*env)->FindClass(env, "com/example/app/Native");
    if (c == NULL) return JNI_ERR;
    JNINativeMethod methods[] = {
        {"check", "(Ljava/lang/String;)Z", (void *)check}
    };
    if ((*env)->RegisterNatives(env, c, methods, 1) != 0) return JNI_ERR;
    return JNI_VERSION_1_6; // 0x00010006
}
```

```javascript
// register_natives.js：先 spawn 再加载；按需修改 CFG.targetModule 与过滤条件
const CFG = { targetModule: "libfoo.so", maxMethods: 256 };
const art = Process.getModuleByName("libart.so");
const all = art.enumerateSymbols().filter(s => s.name.includes("RegisterNatives"));
console.log("[*] RegisterNatives candidates:\n" + all.map(s => s.name).join("\n"));

const hooks = all.filter(s => s.name.includes("art3JNI"));
if (hooks.length === 0) console.log("[!] 无 art3JNI 符号：改用静态定位 JNI_OnLoad 或核对 ART 符号版本");

hooks.forEach(sym => {
  Interceptor.attach(sym.address, {
    onEnter(args) {
      const count = args[3].toInt32();
      if (count < 1 || count > CFG.maxMethods) return;
      let className = "?";
      try {
        const env = Java.vm.tryGetEnv();
        if (env && !args[1].isNull()) className = env.getClassName(args[1]);
      } catch (e) {}
      for (let i = 0; i < count; i++) {
        const row = args[2].add(i * 3 * Process.pointerSize);
        const namePtr = row.readPointer();
        const sigPtr = row.add(Process.pointerSize).readPointer();
        const fnPtr = row.add(2 * Process.pointerSize).readPointer();
        if (namePtr.isNull() || sigPtr.isNull()) continue;
        const fn = Process.arch === "arm" ? fnPtr.and(ptr(-2)) : fnPtr; // 清 ARM32 Thumb 位
        const owner = Process.findModuleByAddress(fn);
        if (owner && owner.name === CFG.targetModule) {
          console.log(`[JNI] ${className}.${namePtr.readCString()}${sigPtr.readCString()}`
            + ` -> ${owner.name}+0x${fn.sub(owner.base).toString(16)}`);
        }
      }
    }
  });
});
```

```bash
# 静态入口与重定位：按 ABI 读取 JNI_OnLoad、Java_* 与 init_array/RELATIVE 重定位
readelf -W -h libfoo.so
readelf -W --dyn-syms libfoo.so | grep -E 'JNI_OnLoad|Java_'
readelf -Wr libfoo.so | head -n 40
strings -a libfoo.so | grep -E '^\(.*\)(Z|I|V|J|Ljava/|\[|\{)' | head
frida-trace -U -f com.example.app -i 'JNI_OnLoad'
frida -U -f com.example.app -l register_natives.js --no-pause
```

- 在 Ghidra 中定位 `JNI_OnLoad` 时按 ABI 手工设置函数原型；看到 `env` 寄存器（arm64 常见 x0）先解引用得到函数表，再识别 `FindClass` 的 `+0x30` 和 `RegisterNatives` 的 `+0x6b8`。JNI 函数参数中 `JNIEnv*` 永远排在 `jclass` 前面（C 写法需要手动传 env，C++ 写法接收者由编译器隐式传递）。
- 用 Python 计算槽位时先确认指针宽度：`slot_offset = 0x6b8 if ptr_size == 8 else 0x35c`；读取 `JNINativeMethod` 时用 `ptr_size * 3` 作为步长。不要把从 x86-64 样本推导出的 `0x18` 直接用到 32 位 so。
- 如果静态找到 `JNI_OnLoad` 但函数被控制流平坦化，先用 Ghidra 的交叉引用和字符串定位 `FindClass` 的类名，再从类名反向找 `JNINativeMethod`；不要在没有上下文时对 `.rodata` 做无差别扫描并声称已恢复全部方法。
- 在真实运行时记录 `owner.name + offset`，再回 ELF 的 `.text` 按偏移找函数；同一 `name`/`signature` 出现在不同类时，以 `args[1]` 的 `jclass` 归属为准，静态长名不能单独证明 owner。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车现象 | 常见原因 | 修法 |
|---|---|---|
| `RegisterNatives` 符号在 `libart.so` 找不到 | ART 版本不同/符号被 strip，或候选名不匹配 | 打印所有含 `RegisterNatives` 的符号并核对参数原型；回退到静态 `JNI_OnLoad` + `JNIEnv+0x6b8` 槽定位，或用 Frida Stalker 追踪函数表调用 |
| 没有打印注册表，但应用功能正常 | 注册已在脚本加载前完成；`.init_array` 在 JNI_OnLoad 前执行；或 Hook 的是错误 C++ 包装 | 用 `-f` spawn 而不是 attach；在 `dlopen/android_dlopen_ext` 和 JNI_OnLoad 前后布点；确认候选符号是 `art3JNI` 签名而非隐藏 `this` 的实现 |
| `args[2]` 解析乱码或崩溃 | 误用 64 位步长、把 `JNIEnv*` 当作表、读取前未判空，或 count 异常 | 用 `Process.pointerSize` 计算步长；先检查 `count` 范围与指针非空；按 64 位显示所有参数/寄存器，确认函数原型 |
| 函数指针能读到但无法定位到模块函数 | 32 位 Thumb 低位未清除、`fnPtr` 指向 JIT/匿名内存、或模块已被换名 | ARM32 先按 `fn.and(ptr(-2))`（清 bit0）找模块；对匿名可执行内存打印 `Process.findRangeByAddress` 与管理内存范围，改用内存 dump/反汇编 |
| 类名显示 `?` 或 JNI 调用报 class not found | 自定义 Frida agent 未打包 Java bridge；`FindClass` 发生在错误 ClassLoader；或 `jclass` 为空 | 在 agent 显式引入 `frida-java-bridge`；跟踪 `FindClass` 的字符串；设置正确类加载器或换用能走到该方法的启动路径 |
