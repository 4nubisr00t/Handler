---
name: re-android-apk-jni
title: "Android APK / DEX / JNI 逆向与 Web SRC 衔接"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [apk, dex, jni, android, frida, register_natives, 加固, 签名, src]
summary: "APK 先当 zip 分诊（dex 数 / abi / 壳指纹三路交叉），jadx 定位签名拼接点；签名落在 native 就从 JNI_OnLoad→RegisterNatives 抓表，用 Frida 在 Java 与 Native 两侧打出同一组明文入参，两侧对不上，还原出的算法就是自洽的错。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, unzip, keytool]
required_mcp_tools: [jadx-mcp, re-mcp, ghidra-reva-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "app.apk 跑 helper.py scan --json：dex=2、abi=2、libjiagu.so + com/stub/StubApp 双命中 360，先 dump dex 再让 jadx-mcp 读 @POST 路径"
  - "签名在 libnative-lib.so 的动态注册表：JNI_OnLoad 的 x2 抓到 5 项 JNINativeMethod，Frida 双层 hook 打出 sign(String,long) 入参与 32 位 hex 返回，Python 复算逐字节一致"
---

# Android APK / DEX / JNI 逆向与 Web SRC 衔接 (`re-android-apk-jni`)

> 一句话：**签名两侧必须打出同一组明文**。Java 侧 hook 到的入参、Native 侧 GetStringUTFChars 读到的入参、最终 hex 返回，三者对齐才算还原；只对上一侧就是猜。

## 0. 30 秒分诊：先跑脚本，别急着开 jadx
```bash
python3 scripts/helper.py scan app.apk --json | tee artifacts/apk_scan.json
unzip -l app.apk | head -40
```
| 扫描字段 | 阈值 / 判据 | 决定的下一步 |
| --- | --- | --- |
| `dex` 数量 | =1 且 `dex_share` < 10% → 壳；≥2 但 `dex_bytes` < 1MB 一样是壳 | 单 dex 小包体：先脱壳；多 dex 正常包：直接 jadx |
| `native.abi_count` | 有 `arm64-v8a` 就在真机跑 arm64，别用 `x86_64` 模拟器猜寄存器 | 决定 `re-mcp` 的 arch 与 Frida 的 `Module` 尺寸 |
| `hardening.vendors` | `categories` ≥2（lib+类名 / lib+条目）才算命中 | 命中即脱壳，未命中也要看 dex 是否被剥 |
| `manifest.format` | `axml`=二进制要 jadx 读，`plainxml`=直接文本 | 决定读组件的方式 |
| `iocs.urls` / `api_paths` | 出现 `/v1/`、`/api/` | 这就是 Web SRC 的第一批接口 |
| `iocs.hex_keys` | 32/40 位 hex | 立刻与端点组合做签名复算 |

`scan` 的 `verdict.caveat` 不是免责声明，是操作要求：**指纹只给方向，靠 lib 清单 + Application 类名 + dex 数量三方交叉确认**。

## 1. APK 是 zip：五类条目，各有各的看法
```text
AndroidManifest.xml      二进制 AXML（头 03 00 08 00）：application/@android:name、exported、intent-filter
classes.dex classes2.dex 实际代码；dex 数量与总大小是最快的壳判据
lib/<abi>/lib*.so        arm64-v8a / armeabi-v7a / x86 / x86_64；JNI 与签名算法的常驻点
assets/                  config.json、证书、被壳塞进来的 .so 与加密 dex（如 assets/ijiami.dat）
META-INF/                CERT.RSA/.SF/MANIFEST.MF：签名校验用；篡改后必须重签，否则装不上
```
AXML 不可当文本读，但字符串池是明文，可以直接告诉 `scan` 结果（本脚本就是这么做的）：

```bash
python3 -c "import sys;d=open('AndroidManifest.xml','rb').read();print(d[:4].hex())"   # 03000800 → AXML
grep -a -o -E 'networkSecurityConfig|usesCleartextTraffic|exported|scheme' AndroidManifest.xml | sort -u
```
`jadx-mcp` 打开后按这个顺序读，三个字段定 60% 的攻击面：
1. `application/@android:name` —— 壳几乎必然改它（`StubApp`/`StubShell`/`ApplicationWrapper`），正常业务包这里是 `App`/`MyApplication`。
2. `exported="true"` 的 Activity/Service/Receiver/Provider —— 越权与 intent 注入的入口；`<provider android:grantUriPermissions>` 重点看。
3. `networkSecurityConfig` 指向的 xml + `usesCleartextTraffic` —— 决定能不能直接抓 HTTPS 明文；`<domain-config cleartextTrafficPermitted="true">` 就是自带降级。
4. 顺带：`<data android:scheme="x" android:host="y">` 的 deep link 是未授权入口的常见来源。

## 2. 加固指纹表：三条命中路径，缺一不下结论
| 厂商 | lib 名（`lib/<abi>/`） | Application / 特征类 | zip 条目 |
| --- | --- | --- | --- |
| 360加固 | `libjiagu.so` `libjiagu_art.so` `libjiagu_x86.so` `libjiagu_a64.so` | `com.stub.StubApp` | `assets/libjiagu*.so` |
| 腾讯乐固 | `libshell.so` `libshellx-*.so` `libshella-*.so` | `com.tencent.StubShell` | `assets/0OO00l111l1l*` |
| 梆梆加固 | `libsecexe.so` `libsecmain.so` `libDexHelper.so` | `com.secneo.apkwrapper.ApplicationWrapper` | `assets/bangcle_classes.jar` |
| 爱加密 | `libexec.so` `libexecmain.so` `libijm*.so` | `com.shell.SuperApplication`、`s.h.e.l.l.S` | `assets/ijiami.dat`、`assets/ijiami.ajm` |
| 娜迦加固 | `libchaosvmp.so` `libddog.so` `libfdog.so` | `com.chaosvmp.ApplicationWrapperClass` | — |
| 百度加固 | `libbaiduprotect.so` | `com.baidu.protect.StubApplication` | — |
| 阿里聚安全 | `libmobisec.so` `libsgmain.so` `libsgsecuritybody.so` | `com.ali.mobisecenhance.StubApplication` | — |

判定纪律：
- lib 名可被改（`libjiagu.so` 改名成 `liba.so` 很常见）→ 单看 lib 只能到 `likely`；
- 类名在 dex 字符串池里是 `Lcom/stub/StubApp;` 形态，`scan` 就是按这个描述符搜字节的，改名函数不改描述符，所以类名比 lib 名硬；
- dex 数量是第三条：**正常包 dex 占未压缩内容 30% 以上（大包 40~60%）**，壳包只有一个几百 KB 的壳 dex、占比常是个位数，业务 dex 运行时才解密（`dex_share` 的分母就是全部条目的未压缩总量，别拿 APK 文件大小当分母）。

## 3. 真壳才脱，脱壳顺序写死
```bash
# 1) 先确认 Application 被换掉（Frida 一行）
frida -U -f com.example.app -e 'Java.perform(()=>console.log(Java.use("android.app.Application").class.getName()))'
# 2) attach 之后 dump dex（壳在 attachBaseContext 解密，onCreate 前 dump）
frida-dexdump -U -f com.example.app -d 30000
# 3) 落盘的 dex 校验：magic 必须是 6465780a，否则是被二次加密的残片
python3 -c "import glob;[print(f, open(f,'rb').read(8).hex()) for f in glob.glob('*.dex')]"
```
脱壳只做一件事：**拿到 dex 再回到第 4 节**。壳里硬刚 jadx 得到的是桩代码，浪费时间。

## 4. jadx 层：先找接口，再找签名拼接
`jadx-mcp` 的方法名以 `tools/list` 为准（ReVa 系是短横线风格，IDA 系是下划线风格），照名取用，不要按记忆硬拼：

```python
get-symbols(query="sign", kind="method")          # 按名字批量搜，先拿类名候选
search-class(query="ApiService")                  # Retrofit 接口按接口名找
get-class-source(class_name="com.example.app.net.ApiService")
search-string(query="sign=")                       # 拼接模板通常在字符串池里
get-xrefs-to(method="com.example.app.SignUtil.sign")
```
| 目标 | 在 jadx 里认什么 | 判据 |
| --- | --- | --- |
| 接口清单 | `@POST("/api/v1/user/info")`、`@GET`、`@FormUrlEncoded` + `@FieldMap` | 注解 value 直接就是 endpoint 与参数名 |
| 签名入口 | `sign(String, long)`、`getSign(Map)`、`nativeSign` 声明处 | 方法体为空 + `native` 关键字 → 立刻转第 5 节 |
| 拼接形态 | `TreeMap`/`sortedKeys` → `StringBuilder` → `md5/hmac` | 排序 + 拼接 + 哈希三段式是 90% 的服务端签名 |
| 密钥来源 | `BuildConfig.XXX`、`getString(R.string.xxx)`、`assets` 读取 | 常量池里 grep 32 位 hex 往往一次命中 |
| 时间窗 | `System.currentTimeMillis()/1000`、`timestamp` | 决定重放窗口，测试时先对时 |

## 5. JNI 边界：静态注册看名字，动态注册看表
**静态注册**的符号名可预测，直接对 `nm` 与 `get_exports()`：

```bash
unzip -p app.apk lib/arm64-v8a/libnative-lib.so > libnative-lib.so
nm -D --defined-only libnative-lib.so | grep -E 'JNI_OnLoad|Java_'
```
mangling 规则（`Java_` + 包名/类名/方法名，分隔符一律 `_`）：
| 原名 | 符号片段 | 说明 |
| --- | --- | --- |
| `com.example.app.SignUtil.sign` | `Java_com_example_app_SignUtil_sign` | 点与 `/` 都变 `_` |
| 方法名含 `_`，如 `get_sign` | `Java_com_example_app_SignUtil_get_1sign` | `_` → `_1` |
| 类名含 `$`，如 `Outer$Inner` | `Java_com_example_app_Outer_00024Inner_m` | `$` → `_00024` |
| 非 ASCII 字符 | `_0` + 4 位 UTF-16 十六进制 | 中文类名会被编码 |

**动态注册**才是重点：符号表里只有 `JNI_OnLoad`，业务函数全藏在表里。
```c
JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved);        // x0=vm, x1=reserved
typedef struct { const char *name; const char *signature; void *fnPtr; } JNINativeMethod;  // 64 位每项 24B
jint RegisterNatives(JNIEnv *env, jclass clazz, const JNINativeMethod *methods, jint nMethods);
```
在 arm64 上，`RegisterNatives` 的四个参数按 AAPCS64 落在 `x0..x3`：`x0`=env、`x1`=clazz、**`x2`=表地址、`w3`=条目数**；32 位 ARM 查 `r2`/`r3`。`JNI_OnLoad` 自己的 `x2` 是第三个参数槽，编译器把 `RegisterNatives` 内联/尾调用时，`x2`/`w3` 就是表与条目数，所以断在 `JNI_OnLoad` 入口后单步跟到 `adrp/add` 出来的那一对寄存器即可。

IDA 里反推表的三步：
1. `get_xrefs_to` 表地址：应该只有一个引用（`RegisterNatives` 调用点）；多个引用说明是共享表或按类分批注册。
2. 把表地址处 `n*24` 字节按 `dq name_ptr, sig_ptr, fn_ptr` 解析，`name_ptr/sig_ptr` 指向 `.rodata`，点进去就是明文。
3. 条目数 `w3` 来自立即数（`mov w3, #5`）；若是变量，向上找 `FindClass` 后紧邻的 `GetMethodID` 计数——**表条目数应等于该类的 native 方法数**，不等就是漏了批次。

## 6. 切 `re-mcp` / `ghidra-reva-mcp` 看 arm64：先元信息再表
```python
get_metadata(); get_entry_points()                    # imagebase / arch / PIE，之后地址按 RVA 记
get_exports()                                         # 有 Java_* 就先读，没有只剩 JNI_OnLoad → 动态注册
decompile_function(jni_on_load_ea)                    # 找 RegisterNatives 调用点 / FindClass 的类名
get_xrefs_to(table_ea)                                # 表被谁引用
get_bytes(table_ea, 24 * n, 1)                        # 拿原始字节自己按 8 字节指针拆，比读结构稳
```
`ghidra-reva-mcp`（`get-symbols` 短横线那套）同样先 `get-symbols` 过滤 `Java_` 与 `JNI_OnLoad`，再 `decompile`；名字以 `tools/list` 为准。arm64 上没有 `-1` 的 thumb 位，32 位 arm 的 `fnPtr` 低位可能是 1（thumb 标记），取地址前先 `& ~1`。

## 7. Frida 双层：Java 侧看入参，Native 侧看同一组入参
生成模板（`--out` 可省，省了走 stdout）：
```bash
python3 scripts/helper.py gen-frida --kind java  --class com.example.app.SignUtil --method sign --out frida_java.js
python3 scripts/helper.py gen-frida --kind native --module libnative-lib.so --export Java_com_example_app_SignUtil_sign --out frida_native.js
python3 scripts/helper.py gen-frida --kind registernatives --out frida_rn.js
frida -U -f com.example.app -l frida_java.js -l frida_native.js --no-pause
```
Java 侧：`Java.perform` 里 `Java.use(类名)`，**必须按 overload 逐个挂**，否则只命中第一个签名：
```javascript
var cls = Java.use("com.example.app.SignUtil");
cls.sign.overloads.forEach(function (ov) {
  console.log("[*] (" + ov.argumentTypes.map(t => t.className).join(",") + ")");
  ov.implementation = function () {
    var out = ov.apply(this, arguments);   // 调原实现；this.sign(...) 会递归
    console.log("[<] " + out);
    return out;
  };
});
```
Native 侧：**`jstring` 不是 `char*`**，`args[1].readUtf8String()` 读到的是句柄字节，必须走 JNI 函数：
```javascript
var env = Java.vm.getEnv();                 // 顶层 Java.vm.getEnv() 在 attach 回调里可用
var p = env.getStringUtf8Chars(args[1]);    // 等价 GetStringUTFChars，返回 const char*
console.log(p.readUtf8String());
env.releaseStringUtf8Chars(args[1], p);     // 配对释放，长跑不漏 JNI 引用
```
动态注册表拦截：hook `libart.so` 的 `RegisterNatives`，把 `name/signature/fnPtr` 打出来，再对 `fnPtr` 二次 `Interceptor.attach`：
- 导出名：`_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodi`；
- release 版常被剥符号 → 退到 `Module.enumerateSymbolsSync("libart.so")` 里按 `RegisterNatives` 子串找（新版 Frida 是 `enumerateSymbols`）；
- 表项按 `ptr*3` 步进读，`nMethods` 先用 `toInt32()` 并做 `0 < n <= 512` 的边界检查，防读飞；
- **同一 `fnPtr` 会被多个类重复注册**，按指针去重，否则一个方法被 hook 五层。

## 8. 回验：签名必须能自己复算
```python
import hashlib, hmac
def sign(params, secret):                       # 与 jadx 里读到的拼接顺序逐字对齐
    s = "&".join("%s=%s" % (k, params[k]) for k in sorted(params)) + "&key=" + secret
    return hashlib.md5(s.encode()).hexdigest()
print(sign({"uid": "1", "ts": "1700000000"}, KEY))   # 与 frida 打出的返回值逐字节比
```
三次比对缺一不可：①Java 侧入参 vs Native 侧入参（同一组明文）；②复算结果 vs 运行时返回；③改一个字节后两侧同时变（证明不是常量）。**只有 ② 对上不算还原**，可能只是抄了返回值。

## 9. 落画布：把"能签"变成"能测"
```python
canvas_upsert_node(node_id="apk_entity_app", title="样本 app.apk", kind="entity", parent_ids=[],
    summary="1191B，9 条目，dex=2（594B），abi=2，libjiagu.so + Lcom/stub/StubApp; → 360 加固 2 类命中。",
    original_name="app.apk", semantic_name="hardened_apk_360", address="file offset 0x0",
    extracted_data=[{"label": "sha256", "value": SHA}, {"label": "dex_count", "value": "2"},
                    {"label": "abis", "value": "arm64-v8a, armeabi-v7a"}],
    evidence_path="artifacts/apk_scan.json")

canvas_upsert_node(node_id="jni_sign_bridge", title="签名 native 桥 sign(String,long)", kind="analysis",
    parent_ids=["apk_entity_app"], edge_label="leads_to",
    summary="JNI_OnLoad 内 RegisterNatives 注册 5 项；x2=0x7a1c0 表地址，w3=5；sign 签名 (Ljava/lang/String;J)Ljava/lang/String;。",
    original_name="JNI_OnLoad+0x48 -> RegisterNatives", semantic_name="jni_register_natives_table",
    address="0x7a1c0", extracted_data=[{"label": "entries", "value": "5", "note": "与 FindClass 类 native 数一致"}],
    evidence_path="artifacts/jni_table.json")

canvas_upsert_node(node_id="cap_sign_api", title="可签名调用：/api/v1/user/info", kind="capability",
    parent_ids=["jni_sign_bridge"], edge_label="leads_to",
    summary="入参排序 md5(params+&key=) 复算一致，可对受保护接口重放/改包。",
    original_name="nativeSign", semantic_name="sign_capability",
    address="n/a",
    extracted_data=[{"label": "endpoint", "value": "/api/v1/user/info"},
                    {"label": "param_order", "value": "sorted(uid,ts,nonce)"},
                    {"label": "secret", "value": "0123...cdef", "note": "32 位 hex，来自 assets/config.json"},
                    {"label": "algo", "value": "md5(sorted_kv + '&key=' + secret)"}],
    evidence_path="artifacts/sign_verify.txt")
```
`kind` 只用 `entity/data/analysis/group/finding/capability`，`edge_label` 只用 `calls/extracts/decrypts/leads_to/verifies/refutes`。**能力必须落成 `capability` 并带 endpoint + 参数顺序 + 密钥 + 算法四件**，只写"已分析签名"对 Web SRC 无用；接口测试节点用 `leads_to` 接上。

## 10. 验收清单
- [ ] `scan --json` 的 `verdict.basis` 三条（lib/类名/dex 数）都有具体值，不是"疑似加固"
- [ ] 壳包已脱：`frida-dexdump` 落盘 dex 的 magic 全是 `6465780a`，dex 占未压缩内容回到 30% 以上且业务类名出现
- [ ] `nm -D` 或 `get_exports()` 输出里 `JNI_OnLoad` 与每一个 `Java_*` 都记了 RVA，静态/动态注册二选一写明
- [ ] `RegisterNatives` 表条目数 == `FindClass` 那个类的 native 方法数；不等就补批次
- [ ] 签名函数在 Java 与 Native 两侧打出**同一组明文入参**（逐字符比对，含分隔符与顺序）
- [ ] 复算脚本对 3 组不同输入都命中运行时返回值；改 1 字节后两侧同时变
- [ ] 32/40 位 hex 密钥与端点同源验证过（端点回包 200 且签名被接受）
- [ ] 画布上 `entity --leads_to--> analysis --leads_to--> capability` 一条链可点开，`capability` 四件齐全
- [ ] `evidence_path` 指向真实文件，里面是原始输出而不是转述
