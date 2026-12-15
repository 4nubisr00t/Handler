---
id: android-frida-java-and-native-hook
title: "Android Frida：Java 重载/类加载器 Hook 与 Native Interceptor"
category: 07-Mobile
subcategory: android-dynamic
granularity: payload
summary: "用 Frida 17+ 精确 Hook Java 重载、自定义类加载器与 Native 导出函数。"
prerequisites:
  - "测试设备已 root 且 frida-server 可执行，或已注入可用的 Frida Gadget"
  - "frida-tools/frida-python/frida-server/Gadget 版本一致；目标 ABI 与 JS 中模块名匹配"
  - "自定义 Frida 17+ agent 若调用 Java API，须打包 frida-java-bridge；有反调试时另配前置处理"
reliability: medium
tags: [android, frida, frida-17, Java.perform, overload, classloader, Java.ClassFactory, Interceptor, Module.findExportByName, native-hook, jni, dynamic-analysis]
sources:
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/frida-tutorial/frida-tutorial-2.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/frida-tutorial/README.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/reversing-native-libraries.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| Frida / Android 场景 | 精确写法或判据 | 关键差异 |
|---|---|---|
| Frida 16 及更早 | `Module.findExportByName("libc.so", "open")`；CLI 脚本直接使用 `Java.use` | 全局 Module API 存在，Java bridge 内置于 GumJS agent |
| Frida 17.0+ | `Process.getModuleByName(...)`、模块实例 `enumerateSymbols()/enumerateExports()` | 全局 `Module.findExportByName` 已移除；模块实例 API 替代 |
| Frida 17 自定义 agent | `import Java from "frida-java-bridge"` | GumJS 不再自动内置 Java/ObjC bridge；`Java is not defined` 就是未打包 bridge |
| Android 16 / Frida 17.1.4 | 内部 `frida-java-bridge` 7.0.3 增加 Android 16 支持 | 版本不齐时先升级 frida-tools、frida-python、server/Gadget，不要先怀疑脚本 |
| Java 实例/静态方法 | `Cls.method.overload("java.lang.String", "int")` | 同名方法必须写参数类型；无参用 `.overload()` |
| Java 数组类型 | `[B`、`[I`、`[Ljava.lang.String;`、`[Ljava.security.cert.Certificate;` | Frida overload 类型串用点号类名；字节数组常用 `[B` |
| 自定义 ClassLoader | 枚举 `Java.enumerateClassLoaders`，再 `Java.ClassFactory.get(loader).use(name)` | 首个 `Java.use` 失败不代表类不存在；插件、动态加载 DEX 常有独立 loader |
| Native 函数 | 参数通过 `args[i]` 读指针；返回值在 `onLeave(retval)` 改 | pointerSize 随 ABI 变化；重载/隐藏/JNI 动态注册符号不会出现在导出表 |
| Java 方法名定位 | `.overloads` 打印参数类型；`Java.choose` 找存活实例 | `Java.perform` 在 VM ready 后回调；早启动检测需 spawn/Gadget 先装脚本 |

- **重载签名是前缀匹配陷阱。** `.overload("java.lang.String")` 只匹配单 String 参数；调用方有 `(String, int)` 时会抛 `Error: no such method with id ...`，必须显式列出完整类型列表。
- **Java 对象不是 JS 字符串。** `String`/数组/`List` 返回值保持 Frida wrapper；`Java.use("java.lang.String").$new(...)` 或 `Java.array` 构造入参，不要直接把 JS 对象塞给非 `Object` 参数。
- **Native 符号缺失的判据。** `nm -D`/`readelf --dyn-syms` 有 `JNI_OnLoad` 或 `Java_*` 才可能按名字命中；`RegisterNatives` 动态注册的方法通常只能从 `JNINativeMethod` 表还原，Frida 导出查找可能返回 null。
- **提前加载是硬前提。** `Application.attachBaseContext()`、静态初始化器、`.init_array` 都可能早于 UI；脚本只 attach 到已运行进程时，早期方法已执行过，Hook 不会补跑。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- `Java.perform(fn)` 等待 Java VM attached 后执行；它不是“等目标类加载”。目标类已能被正确 ClassLoader 解析时 `use` 才成功。动态 feature、壳、插件先等 `DexClassLoader`/`InMemoryDexClassLoader` 完成加载。
- Frida 注入 `implementation` 时替换方法体入口；在实现内调用保存的 overload 引用 `orig.call(this, ...args)` 才会执行原逻辑。直接递归调 `this.method(...)` 可能再次进入 Hook。需要保留 `this`，实例字段才能读到。
- **类加载器切换会改变静态字段/类身份。** 用错 loader 的 `use` 会得到 `ClassNotFoundException`，或拿到同名不同类的包装。先枚举 loader，再用 `ClassFactory.get(loader)` 构造该 loader 的所有后续 wrapper。
- **Hook 生命周期和对象引用。** `Java.choose` 的回调只保证实例在回调期间有效；跨 RPC/定时器复用要 `Java.retain(instance)`。在 Hook 中阻塞（`recv().wait()`、睡眠）会卡原线程，优先异步 `send()`。
- **Native Interceptor 修改的是机器码入口。** `attach` 可保留原函数并观察/改参，`replace` 会用 NativeCallback 替换实现；`onLeave` 改 `retval` 适用于基本整型/指针返回值，结构体或浮点要按 ABI 类型处理。32 位 ARM 的 Thumb 函数地址最低位可能为 1，静态地址匹配和换算要处理该位。
- **API 版本差异要验证，不要猜。** Frida 17 的模块 API 与全局 Module API 不能混用；Java bridge 版本与 Android 大版本相关。业务代码本身的目标 API 决定 `@JavascriptInterface`、动态广播 flag 等语义，必要时先静态核对。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```javascript
// 保存为 java_hook.js：按需改 CFG 后执行 frida -U -f PKG -l java_hook.js
const CFG = {
  className: "com.example.app.Check",
  method: "verify",
  overload: ["java.lang.String", "int"],
  package: "com.example.app"
};

Java.perform(() => {
  let loader = null;
  Java.enumerateClassLoaders({
    onMatch(l) {
      try { if (l.loadClass(CFG.className)) loader = l; } catch (e) {}
    },
    onComplete() {}
  });

  const C = loader
    ? Java.ClassFactory.get(loader).use(CFG.className)
    : Java.use(CFG.className);

  console.log("[*] overloads:", C[CFG.method].overloads.map(o =>
    o.argumentTypes.map(t => t.className).join(",")));
  const m = C[CFG.method].overload(...CFG.overload);

  m.implementation = function (...args) {
    console.log("[+] enter", CFG.method, args.map(a => String(a)));
    const ret = m.call(this, ...args);       // 调用原方法，不是递归进 Hook
    console.log("[+] leave", CFG.method, "=>", ret);
    return ret;                              // 类型必须与原 Java 返回类型一致
  };

  // 可选：不依赖 Java.choose 的全局实例访问
  Java.choose(CFG.className, {
    onMatch(inst) { console.log("[instance]", inst); return "stop"; },
    onComplete() {}
  });
});
```

```javascript
// 保存为 native_hook.js：Frida 16 用全局 Module.findExportByName，17+ 用模块实例
const CFG = { moduleName: "libc.so", symbol: "open", logOnly: true };

function findSymbol16(moduleName, symbol) {
  if (typeof Module === "undefined" || !Module.findExportByName) return null;
  return Module.findExportByName(moduleName, symbol);
}
function findSymbol17(moduleName, symbol) {
  const mod = Process.getModuleByName(moduleName);
  return mod.enumerateExports().find(e => e.name === symbol)?.address ?? null;
}
const addr = findSymbol16(CFG.moduleName, CFG.symbol) || findSymbol17(CFG.moduleName, CFG.symbol);
if (addr === null) throw new Error("symbol not found: " + CFG.symbol);

Interceptor.attach(addr, {
  onEnter(args) {
    const p = args[0];                        // open(const char*, int, ...) 的第 1 参
    if (!p.isNull()) console.log("[open]", p.readCString());
  },
  onLeave(retval) {
    console.log("[open] fd =", retval);
    // if (CFG.logOnly === false) retval.replace(-1);  // 需返回 int 时才能替换
  }
});
```

```bash
# CLI：spawn 时加载脚本；处理早期检测时先装 Hook 再恢复进程
frida-ps -Uai
frida -U -f com.example.app -l java_hook.js --no-pause
frida -U -f com.example.app -l native_hook.js --no-pause

# 静态确认按名字可命中的 JNI 导出
readelf -W --dyn-syms lib/arm64-v8a/libfoo.so | grep -E 'JNI_OnLoad|Java_'
nm -D lib/arm64-v8a/libfoo.so | grep -E 'JNI_OnLoad|Java_'

# 需要自定义 Frida 17 agent 时，Java bridge 必须显式打包
# frida-create -t agent -o mod && cd mod && npm install frida-java-bridge
# npm run build && frida -U -f PKG -l _agent.js --no-pause
```

- 如果 `libc.so` 被 linker namespace 暴露为其他名字，先用 `Process.enumerateModules()` 打印模块名；不要硬编码 `/system/lib64/libc.so` 路径。
- 如果目标对象由自定义类加载器定义，Hook 回调和 `Java.use` 都要使用同一个 factory；不要混用默认 loader 的 wrapper 比较 `instanceof`。
- 对 `String` 参数先做边界检查：`args[0].isNull()` 时不要 `readCString()`；对 Java 引用则用 wrapper 的 `.value` / `.toString()`，不要把 Java 对象当 C 指针读。
- 早于 `Application.onCreate` 的检测只能靠 spawn 或 Gadget；`frida -U -n PKG` 是 attach 路径，无法修复已发生的初始化副作用。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车现象 | 常见原因 | 修法 |
|---|---|---|
| `ClassNotFoundException` / `TypeError: not a function` | 类在动态/自定义 loader 中，或方法名被混淆 | 打印 `Java.enumerateClassLoaders`，用 `ClassFactory.get(loader).use`；先跑 `Java.enumerateLoadedClasses` 按包过滤真实类名 |
| `Error: no such method with id ...` | 同名重载参数类型不完整；Java 数组签名写错 | 先打印 `C[method].overloads` 的 `argumentTypes`，再选完整 `.overload(...)`；数组用 `[B` 等格式 |
| `Java is not defined` / Java bridge 进入后全失效 | Frida 17 自定义 agent 未打包 bridge；CLI 和 Gadget 版本不匹配 | agent 中显式 `import Java from "frida-java-bridge"` 并重新编译；对齐 frida-tools、frida-python、server/Gadget |
| `findSymbol` 为空或 Hook 不触发 | 模块尚未加载、符号被隐藏、函数经 `RegisterNatives` 注册，或函数被内联/未调用 | spawn 并等待加载；用 `enumerateSymbols()` 找内部符号；对 JNI 动态注册转 `JNI_OnLoad`/RegisterNatives 定位；确认业务路径确实调用 |
| `SIGSEGV` / 返回值类型错误 | 在 onEnter 解引用空指针；`retval.replace` 类型不匹配；Hook 改了原方法依赖的副作用 | 对每个 pointer `isNull` 检查；用 ABI 正确类型（int/pointer）；保留原调用并先只记录再改参 |
