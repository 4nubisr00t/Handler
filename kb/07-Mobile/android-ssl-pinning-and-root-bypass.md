---
id: android-ssl-pinning-and-root-bypass
title: "Android SSL Pinning 分层绕过与 Root 检测绕过"
category: 07-Mobile
subcategory: android-dynamic
granularity: payload
summary: "分层绕过 TrustManager、OkHttp、Flutter、Cronet 的证书绑定与常见 Root 检测。"
prerequisites:
  - "测试设备已 root，可将代理 CA 装入系统信任库；Android 7+ 普通用户 CA 对 targetSdk>=24 默认不生效"
  - "frida-server 与 frida-tools/Python 版本匹配；对目标包已授权动态分析"
  - "Flutter/Cronet 绕过还需匹配精确库版本、ABI 与加载时机；本地无需联网抓包时可用离线脚本验证 Hook 命中"
reliability: medium
tags: [android, frida, "SSL-pinning", ssl-pinning, ssl-unpinning, TrustManager, OkHttp, CertificatePinner, Flutter, BoringSSL, Cronet, SSLContext, root-detection, root-bypass, anti-instrumentation]
sources:
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/android-anti-instrumentation-and-ssl-pinning-bypass.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/flutter.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/frida-tutorial/frida-tutorial-2.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 层 / 库 | 精确签名或特征 | 版本差异与前提 |
|---|---|---|
| Java TLS | `SSLContext.init(KeyManager[], TrustManager[], SecureRandom)`；`X509TrustManager.checkServerTrusted(X509Certificate[], String)` | 只影响 JCA/`HttpsURLConnection` 等 Java 栈；mTLS 时不要丢弃 `KeyManager[]` |
| TrustManager | `X509TrustManager.getAcceptedIssuers()` 返回证书数组；自定义实现可能在 `checkServerTrusted` 抛 `CertificateException` | 直接改接口方法会命中实现类；需返回合法返回类型，不能把 void 改成 `null` |
| OkHttp 3.x | `okhttp3.CertificatePinner.check(String, Certificate[])` 一类 varargs 方法 | 先枚举 `.overloads` 确认真实参数；不能假设 List 重载存在 |
| OkHttp 4.x | 常见 `okhttp3.CertificatePinner.check(String, List<Certificate>)` | Kotlin 内部方法可能带 `$okhttp` 后缀且随版本变化；用 `.overloads` 和声明方法名核对 |
| WebView TLS | `android.webkit.SslErrorHandler.proceed()/cancel()`；`WebViewClient.onReceivedSslError` | WebView 不走 Java OkHttp pinner；错误回调可能被应用自定义类覆盖，需逐个 WebView 实例看行为 |
| Flutter | 验证逻辑静态链接在 `libflutter.so`；BoringSSL 的 `ssl_crypto_x509_session_verify_cert_chain`（bool）或旧版 `ssl_verify_peer_cert` | `libflutter.so` 常已 strip；必须匹配 Flutter engine/架构。bool 链校验成功返回 1，旧 `ssl_verify_peer_cert` 成功返回 0 |
| Cronet | `org.chromium.net.CronetEngine$Builder.enablePublicKeyPinningBypassForLocalTrustAnchors(boolean)`；`setPublicKeyPins(String, Set, boolean)` | 前者只对本地信任锚有效，不是通用关闭 pinning；原生 BoringSSL 验证可能导出 `SSL_CTX_set_custom_verify` |
| Root（Java） | `File.exists()`、`Runtime.exec()`、`ActivityManager.getRunningAppProcesses()`、`Build.TAGS`、`Debug.isDebuggerConnected()` | 检测常发生在 `Application.attachBaseContext`/`onCreate`；隐藏 su/root 路径只是该层手段 |
| Root（环境） | `/system/bin/su`、`/system/xbin/su`、`/sbin/su`、`/data/adb/magisk`、`/system/app/Superuser.apk` | 不同 ROM 路径不同；Magisk/Zygisk/DenyList 只对部分检测有效 |
| Root（强证明） | Google Play Integrity、SafetyNet 后继服务、硬件密钥 attestation | 服务端验证设备/应用完整性；本地 Java 返回 false 无法伪造有效 attestation |

- **先分层定位再写 Hook。** 崩溃栈/静态字符串出现 `CertificatePinner`、`TrustManagerImpl`、`CronetEngine`、`libflutter.so` 时，要分别命中对应层；只替换 `X509TrustManager` 不足以覆盖 Flutter 和 Cronet 原生栈。
- **绑定与主机名校验是两件事。** 证书 pinning 失败与 `HostnameVerifier` 失败表现可能相似；保底脚本先 hook `X509TrustManager`，仍失败再检查 `HostnameVerifier`/`CertificatePinner`/native verifier。
- **必须能捕获早期调用。** TLS pin 在首屏网络请求前即可能执行；应先 spawn 注入脚本，或确保 Gadget 在 `Application` 启动前加载。晚 attach 只能观察后续请求。
- **Android 用户 CA 的硬限制。** 将代理 CA 放到用户库（`/data/misc/user/0/cacerts-added`）不够；targetSdk 24+ 默认忽略用户 CA，需应用允许，或把 CA 作为系统 CA（root 环境下写入系统分区/用可写系统镜像）。不改 APK 时这只是环境前提。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **Java 层根因：** 应用把“服务端证书链验证”替换为“固定公钥/证书哈希”。`SSLContext.init` 注入的 TrustAll 可能只解决链验证，而 OkHttp 的 `CertificatePinner.check` 会额外比较 pin；两者必须同时满足才能发出请求。OkHttp 的 `CertificatePinner` 与 `X509TrustManager` 是独立检查链路。
- **WebView 例外：** WebView HTTP 栈不使用应用 OkHttp 的 `CertificatePinner`，而是自己处理 TLS；导入系统 CA 或强制 `SslErrorHandler.proceed()` 可能才是可行层。`proceed()` 只是让这一次 SSL 错误继续，事后不应忽略原回调的 UI/业务语义。
- **mTLS 不能误伤 KeyManager：** `SSLContext.init` 的第一个数组用于客户端证书/私钥，第三个随机源必须保留；把 `KeyManager[]` 置空会让服务端无法收到客户端证书，代理证书虽然被接受，握手仍失败。只替换 `TrustManager[]`。
- **Flutter 的静态链接约束：** Dart 网络库经 Flutter engine 内的 BoringSSL 发起，Java CA store 不会自动同步。常见路径是定位验证函数的首字节并 `Interceptor.attach`，或按引擎版本做二进制补丁。验证函数没有稳定导出符号，偏移/RVA 必须从相同 Flutter engine 版本、ABI、构建模式中获取；`libapp.so` 只用于 AOT 业务，不能替代 `libflutter.so` 的引擎匹配。
- **Cronet 的分层约束：** Cronet 的 Java Builder 只改配置阶段，若 pinner 已在 native 初始化，需在目标加载前 Hook Builder 或直接改 native BoringSSL 验证；`SSL_CTX_set_custom_verify` 的参数是 `(SSL_CTX*, mode, callback)`，在导出的库里可把 mode 设为 0、callback 设为 NULL，符号隐藏时只能走 Java 层或重打包。
- **Root 绕过的约束：** 隐藏/Stub 自定义的 `isDeviceRooted` 比全局伪造 `File.exists` 更稳定，后者会破坏应用正常文件逻辑。绕过 `Debug.isDebuggerConnected` 不等于绕过 Frida 扫描；`/proc`、线程名、maps、native syscall、校验 APK 签名等仍是独立检测。Play Integrity 的签名/远端判定不能通过本地返回常量绕过。
- **版本差异必须验证：** Frida 17+ 自定义 agent 需 `frida-java-bridge`，模块 API 从全局改为模块实例；Flutter 的旧 `ssl_verify_peer_cert` 与 BoringSSL 的 `ssl_crypto_x509_session_verify_cert_chain` 返回值语义不同，不能直接共用成功值。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```javascript
// unpin.js：Java TLS + OkHttp + Cronet + 常见 Root 检测；按需改包名/类名
const CFG = {
  rootPaths: ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/data/adb/magisk", "/system/app/Superuser.apk"],
  rootClass: "com.example.app.security.RootCheck",
  rootMethod: "isDeviceRooted"
};

Java.perform(function () {
  // 1) 替换 SSLContext 的 TrustManager[]，保留 KeyManager[] 以支撑 mTLS
  const X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
  const TrustAll = Java.registerClass({
    name: "org.kb.TrustAll",
    implements: [X509TrustManager],
    methods: {
      checkClientTrusted: function (chain, authType) {},
      checkServerTrusted: function (chain, authType) {},
      getAcceptedIssuers: function () { return []; }
    }
  });
  const SSLContext = Java.use("javax.net.ssl.SSLContext");
  const init = SSLContext.init.overload(
    "[Ljavax.net.ssl.KeyManager;",
    "[Ljavax.net.ssl.TrustManager;",
    "java.security.SecureRandom"
  );
  init.implementation = function (km, tm, sr) {
    return init.call(this, km, Java.array("javax.net.ssl.TrustManager", [TrustAll.$new()]), sr);
  };

  // 2) OkHttp 3/4 的公钥 pinner；只放过 String 参数开头的 check 链
  for (const cn of ["okhttp3.CertificatePinner"]) {
    try {
      const P = Java.use(cn);
      for (const name of ["check", "check$okhttp"]) {
        try {
          P[name].overloads.forEach(o => {
            o.implementation = function () { console.log("[okhttp pin]", cn, name); };
          });
        } catch (e) {}
      }
    } catch (e) { console.log("[okhttp missing]", e); }
  }

  // 3) Cronet Builder：禁用本地锚 pinning 对应的两个配置入口
  try {
    const B = Java.use("org.chromium.net.CronetEngine$Builder");
    B.enablePublicKeyPinningBypassForLocalTrustAnchors.overload("boolean")
      .implementation = function (v) { return this; };
    B.setPublicKeyPins.overload("java.lang.String", "java.util.Set", "boolean")
      .implementation = function (host, pins, includeSubdomains) { return this; };
  } catch (e) { console.log("[cronet builder missing]", e); }

  // 4) WebView 的 TLS 错误：让 proceed 继续（应用若重写 onReceivedSslError 仍需单独覆盖）
  try {
    const H = Java.use("android.webkit.SslErrorHandler");
    H.cancel.implementation = function () { return H.proceed.call(this); };
  } catch (e) {}

  // 5) 针对性隐藏 su/root 路径；避免无差别影响其他 File 操作
  const File = Java.use("java.io.File");
  const exists = File.exists.overload();
  exists.implementation = function () {
    const p = this.getAbsolutePath();
    if (CFG.rootPaths.some(x => p === x || p.startsWith(x + "/"))) return false;
    return exists.call(this);
  };

  // 6) 先替换应用自定义 Root 检测，再考虑调试器/进程列表等广谱 Hook
  try {
    const C = Java.use(CFG.rootClass);
    C[CFG.rootMethod].overloads
      .filter(o => o.argumentTypes.length === 0)
      .forEach(o => { o.implementation = function () { return false; }; });
  } catch (e) { console.log("[root class missing]", e); }
  try {
    const D = Java.use("android.os.Debug");
    D.isDebuggerConnected.overload().implementation = function () { return false; };
  } catch (e) {}
});
```

```javascript
// flutter_unpin.js：先按精确 Flutter engine 求出 RVA，BORINGSSL bool 验证成功返回 1
const CFG = { rva: "0x0", success: 1 }; // 改为 Ghidra: verifier - image_base；旧 ssl_verify_peer_cert 可能为 0
if (CFG.rva === "0x0") throw new Error("set CFG.rva from the matching Flutter engine first");
const mod = Process.getModuleByName("libflutter.so");
Interceptor.attach(mod.base.add(ptr(CFG.rva)), {
  onLeave(retval) {
    retval.replace(CFG.success);
    console.log("[flutter] verifier forced to", CFG.success);
  }
});
```

```bash
# 先版本对齐并启动；Flutter 在首屏发起请求时必须加载前注入
frida-ps -Uai
frida -U -f com.example.app -l unpin.js --no-pause
frida -U -f com.example.app -l flutter_unpin.js --no-pause
adb shell settings put global http_proxy 10.0.2.2:8080

# Flutter 版本匹配：从 libapp.so 的 snapshot hash 推导 engine，而不是用 libflutter.so 猜
unzip -l app.apk | grep -E 'libflutter.so|libapp.so'
python3 get_snapshot_hash.py libapp.so
# 将得到的 hash 对照 reFlutter 的 enginehash.csv，再用同版本/ABI 反推 verifier 的 RVA
```

- `CFG.rva` 必须来自目标 ABI 的实际 ELF：`RVA = 验证函数地址 - 镜像基址`；函数被 strip 时，用 Ghidra 搜索字符串/错误路径/交叉引用复核，不能把 x86_64 的字节串套到 arm64。
- `Interceptor.attach` 只作用于当前进程；若 `libflutter.so` 尚未加载，应先 Hook `android_dlopen_ext`/`dlopen` 或使用 spawn、Gadget 的早期加载配置。
- Cronet 原生兜底：`Process.getModuleByName("CRONET_LIB")` 后枚举 exports 找 `SSL_CTX_set_custom_verify`，在 `onEnter(args)` 设置 `args[1] = ptr(0); args[2] = NULL;`；模块名可能是 `libcronet.so` 或带版本号，且符号常被隐藏。
- Magisk DenyList/Zygisk 是环境级手段，不能替代这里的 Java Hook；Root 隐藏与 TLS 绕过应分开验证，避免把 root 检测失败误判为 pinning 失败。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车现象 | 常见原因 | 修法 |
|---|---|---|
| 替换 TrustManager 后仍抛 `SSLPeerUnverifiedException`/pin mismatch | 使用 OkHttp `CertificatePinner`、Cronet 或 Flutter native BoringSSL，Java TLS 栈未覆盖 | 在异常栈中确认 `okhttp3.CertificatePinner`/`libflutter.so`/Cronet；补对应层 Hook 或按精确版本修改 verifier |
| mTLS 握手失败，服务端提示无客户端证书 | 把 `SSLContext.init` 的 `KeyManager[]` 一起替换/清空 | 保留原始 `km`，只替换 `TrustManager[]`；不要用 `null` 覆盖第三参 `SecureRandom` |
| Flutter 脚本无命中或直接崩溃 | RVA/ABI/Flutter engine 版本不匹配；成功返回值写反；脚本加载晚于首请求 | 用 `libapp.so` 的 snapshot hash 对齐 engine；Ghidra 重算 RVA；确认 bool=1，旧 `ssl_verify_peer_cert` 可能为 0；spawn 时加载 |
| Root 仍然被检测或应用启动崩溃 | 检测放在 `attachBaseContext`、native syscall 或 Play Integrity；过宽的 `File.exists` Hook 破坏业务 | 先 spawn；只 stub 命中类的 `isDeviceRooted`；必要时 Hook `libc` 的 `access/stat` 并逐路径白名单；Play Integrity 需要有效设备/签名环境 |
| 证书接受但流量看不到 | 应用忽略系统代理、使用 Cronet/Flutter 自建连接或证书透明度/pinning 在 native 层完成 | 配置模拟器/`http_proxy`，并用 Frida 强制 proxy selector/正向代理；先确认 TLS 断言已解除再调路由 |
