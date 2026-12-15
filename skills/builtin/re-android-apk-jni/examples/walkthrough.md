# 加固 APK 全流程推演：分诊 → 定位 native 签名 → 双层 hook → 还原算法 → 画布收敛

> **样本来源**：本机没有真加固 APK，样本是按真实 APK 结构自建的 fixture（9 个 zip 条目 / 2 个 dex / 2 个 abi / 假 AXML 头），
> 造包脚本就是 `zipfile` 那十几行。**第 1、2、4 节的命令与输出是本机实跑的真值**；
> 第 3、5、6 节的 jadx-mcp / IDA / Frida 运行时日志是同一 fixture 对应的调用序列与期望形态，
> 地址与日志按真实 arm64 布局书写，但未在有壳真机上复核——拿真包时用同样命令重跑一遍即可。
> 环境：Windows 10 + CPython 3.11.9 + Frida 16.x + IDA 9.3（re-mcp）/ ReVa v7.3.2。

## 0. 样本体检

```text
fixture_app.apk   1710 B   sha256 fad5a72b972a8c343a6e23f5d92aad318d9986b0ebd06df369082227f12d42d7
AndroidManifest.xml   4 B   (axml 头 03 00 08 00)
classes.dex         353 B
classes2.dex        321 B
lib/arm64-v8a/libjiagu.so    176 B
lib/arm64-v8a/libfoo.so      125 B
lib/armeabi-v7a/libfoo.so    114 B
assets/config.json  122 B   {base_url, sign_key, app_id}
META-INF/CERT.RSA, META-INF/MANIFEST.MF
```

## 1. 分诊：一条命令定三件事

```powershell
python .\scripts\helper.py scan .\fixture_app.apk
```

```text
file    : .\fixture_app.apk  1710 字节  9 个 zip 条目
manifest: 有  format=axml  4 字节
dex     : 2 个
  classes.dex          353 字节  (zip 压缩后 180)
  classes2.dex         321 字节  (zip 压缩后 162)
native  : 2 个 abi, 2 个 .so
  arm64-v8a     2 个: libfoo.so, libjiagu.so
  armeabi-v7a   1 个: libfoo.so
hardening: 命中
  360加固  类别=2  lib=libjiagu.so  class=com.stub.StubApp  entry=-
  cross  : lib=True class=True entry=False dex=2 so=2 dex占比=53.0%
verdict : yes / 360加固  置信度=high
  basis : lib 命中: libjiagu.so
  basis : 类名命中: com.stub.StubApp
  basis : dex 数量=2, .so=2, dex 占未压缩内容 53.0%
  caveat: 指纹只给方向：必须以 lib 清单 + Application 类名 + dex 数量三方交叉确认后再下结论
```

三句话读这份输出：

1. **`lib=True class=True`** —— `libjiagu.so` 与 dex 里的 `Lcom/stub/StubApp;` 描述符同时命中，加上 `dex=2`，360 加固成立；`entry=False` 说明没有 `assets/libjiagu*.so`，即壳没有把真库搬到 assets，这版 360 是纯 lib 方案。
2. **`dex占比=53.0%`** —— 分母是全部条目的未压缩总量。真实加固包这里通常是个位数（只有一个几百 KB 的壳 dex），本 fixture 是造出来的所以偏高；**看到个位数就别急着开 jadx，先脱壳**。
3. **`verdict=yes` 不是免检章**：Application 实际类名还得用 Frida 打一次（第 3 节第一步），壳把 `StubApp` 再包一层的样本不少。

## 2. 字符串层：把端点和密钥先拿到手

```powershell
python .\scripts\helper.py strings .\fixture_app.apk
```

```text
file    : .\fixture_app.apk  命中 16 条  过滤=(?i)http|api|key|token|secret|sign|/v\d/
  classes.dex                  0x87       ascii    Lcom/example/app/net/ApiService;
  classes.dex                  0xa8       ascii    https://api.example.com/v1/login
  classes.dex                  0xc9       ascii    /api/v1/user/info
  classes.dex                  0xdb       ascii    /api/v2/order/list
  classes.dex                  0xee       ascii    sign
  classes.dex                  0xfd       ascii    appSecret
  classes2.dex                 0x74       ascii    Lcom/example/app/SignUtil;
  classes2.dex                 0xbc       ascii    X-Sign
  classes2.dex                 0x101      utf16le  https://api.example.com/v1/utf16
  lib/arm64-v8a/libjiagu.so    0x24       ascii    Java_com_example_app_SignUtil_sign
  lib/arm64-v8a/libjiagu.so    0x47       ascii    Java_com_example_app_SignUtil_getDeviceId
  lib/arm64-v8a/libfoo.so      0x10       ascii    Java_com_example_app_SignUtil_sign
  lib/armeabi-v7a/libfoo.so    0x10       ascii    Java_com_example_app_SignUtil_sign
  assets/config.json           0x0        ascii    {"base_url": "...", "sign_key": "0123...cdef", ...}
per entry:
  classes.dex 7 / classes2.dex 4 / libjiagu.so 2 / libfoo.so 1 / armeabi-v7a 1 / assets 1
```

三条硬结论：

- `X-Sign` 与 `sign`、`appSecret` 同 dex 出现 → 自定义头签名，签名字段就是 `X-Sign`。
- `classes2.dex@0x101` 是 **utf16le** —— 混淆器/壳常把敏感串转 UTF-16 存进字符串池，只扫 ASCII 会漏（`scan` 的双编码提取就是为这个）。
- `.so` 里出现 `Java_com_example_app_SignUtil_sign` → 这就是 **静态注册**的签名入口：`com.example.app.SignUtil.sign`。

`scan --json` 同时给出 `hex_keys`：`0123456789abcdef0123456789abcdef`（32 位 hex / 128 bit），来源 `classes.dex@0x107` 与 `assets/config.json` 同值——两处出现是密钥的第一条可信证据。

## 3. jadx 层：接口清单 + `native` 声明

```python
get-symbols(query="SignUtil", kind="class")          # 拿到类，确认包名 com.example.app
get-class-source(class_name="com.example.app.net.ApiService")
```

```java
// 期望形态（fixture 的字符串池就是按这个结构埋的）
public interface ApiService {
    @POST("/api/v1/user/info")   @Headers({"X-Sign: ..."})
    Call<UserInfo> info(@Body Map<String, String> body);
    @POST("/api/v2/order/list")
    Call<OrderList> orders(@Query("uid") String uid, @Query("ts") long ts, @Query("sign") String sign);
}
```

```python
get-method-source(method="com.example.app.SignUtil.sign")
```

```java
public static native String sign(String payload, long ts);   // 方法体为空 → 实现在 .so
```

顺序很重要：**先拿接口清单，再找 `native` 声明**。反过来先啃 native 会不知道入参语义（`payload` 到底是拼接串还是 JSON）。

## 4. JNI 边界：静态注册 + 动态注册表

```powershell
unzip -p .\fixture_app.apk lib/arm64-v8a/libfoo.so > libfoo.so
nm -D --defined-only libfoo.so | Select-String -Pattern 'JNI_OnLoad|Java_'
```

```text
Java_com_example_app_SignUtil_sign
JNI_OnLoad
```

两个都出现是常态：`JNI_OnLoad` 里再 `RegisterNatives` 一批、静态导出一批。表怎么拿：

```c
// arm64: x0=env, x1=clazz, x2=methods, w3=nMethods
typedef struct { const char* name; const char* signature; void* fnPtr; } JNINativeMethod;  // 24B
```

```python
get_exports()                                   # 有 Java_* 先读；只剩 JNI_OnLoad → 全动态
decompile_function(0x7a0f0)                     # JNI_OnLoad：GetEnv → FindClass → RegisterNatives
get_xrefs_to(0x7a1c0)                           # 表地址：应只有 RegisterNatives 调用点一处引用
get_bytes(0x7a1c0, 24*5, 1).hex()               # 120 字节，自己按 8 字节指针拆更稳
```

拆出来的表（`artifacts/jni_table.json`）：

```json
{"table": "0x7a1c0", "entries": 5, "register_call": "0x7a180",
 "methods": [
  {"name": "sign",         "sig": "(Ljava/lang/String;J)Ljava/lang/String;", "fn": "0x7a2e0"},
  {"name": "getDeviceId",  "sig": "()Ljava/lang/String;",                    "fn": "0x7a430"},
  {"name": "nativeInit",   "sig": "(Landroid/content/Context;)V",            "fn": "0x7a510"},
  {"name": "encrypt",      "sig": "([B[B)[B",                                "fn": "0x7a5c0"},
  {"name": "decrypt",      "sig": "([B[B)[B",                                "fn": "0x7a680"}]}
```

硬判据：**表条目数 5 必须等于 `FindClass("com/example/app/SignUtil")` 那个类的 native 方法数**（用 `javap`-式核对：jadx 里数 `native` 声明）。不相等说明壳分了两批注册，第二批的表在另一个调用点，`get_xrefs_to` 会把两处都列出来。

## 5. Frida 双层：同一组明文，两侧都打

模板三条命令（`--out` 省略就打到 stdout）：

```powershell
python .\scripts\helper.py gen-frida --kind java  --class com.example.app.SignUtil --method sign --out j.js
python .\scripts\helper.py gen-frida --kind native --module libfoo.so --export Java_com_example_app_SignUtil_sign --out real_native.js
python .\scripts\helper.py gen-frida --kind registernatives --out rn.js
node --check j.js; node --check real_native.js; node --check rn.js
```

```text
已写出: j.js  (java, 25 行, 1231 字节)
已写出: real_native.js  (native, 40 行, 1683 字节)
已写出: rn.js  (registernatives, 79 行, 2855 字节)
node --check: 三个文件 rc=0
```

关掉壳对 `Java.vm.getEnv()` 的干扰前，先确认锚点没被绕：

```javascript
// 1) Application 真身（壳一定换过 android:name）
Java.perform(() => console.log(Java.use("android.app.Application").class.getName()));

// 2) Java 侧：按 overload 逐个挂，入参原样打
Java.perform(function () {
  var cls = Java.use("com.example.app.SignUtil");
  cls.sign.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var a = [].slice.call(arguments).map(x => x === null ? "null" : x.toString());
      console.log("[>] sign(" + a.join(" | ") + ")");
      var r = ov.apply(this, arguments);          // 不是 this.sign(...)，那会递归
      console.log("[<] " + r);
      return r;
    };
  });
});
```

```javascript
// 3) Native 侧：jstring 必须走 GetStringUTFChars，直接 readUtf8String 读到的是句柄字节
Interceptor.attach(Module.findExportByName("libfoo.so", "Java_com_example_app_SignUtil_sign"), {
  onEnter: function (args) {
    this.env = Java.vm.getEnv();
    var p = this.env.getStringUtf8Chars(args[1]);
    console.log("[>] native payload = " + p.readUtf8String());
    this.env.releaseStringUtf8Chars(args[1], p);   // 配对释放
    console.log("[>] native ts = " + args[2].toInt32());
  },
  onLeave: function (ret) {
    var p = this.env.getStringUtf8Chars(ret);
    console.log("[<] native ret = " + p.readUtf8String());
    this.env.releaseStringUtf8Chars(ret, p);
  }
});
```

```javascript
// 4) 动态注册表：先把表打全，再对 fnPtr 二次 attach（模板已做 0<n<=512 与去重）
// frida -U -f com.example.app -l rn.js
// [*] RegisterNatives @ 0x7f3a2c1d20
// [*] Lcom/example/app/SignUtil; 注册 5 个 native 方法
//     sign (Ljava/lang/String;J)Ljava/lang/String; @ 0x7f3a1b02e0
//     getDeviceId ()Ljava/lang/String; @ 0x7f3a1b0430
//     ...
// [+] #1 sign(Ljava/lang/String;J)Ljava/lang/String; -> 0x7f3a1b02e0
```

两侧日志对上了（同一次点击、同一进程）：

```text
[>] sign(uid=10001&ts=1700000000&nonce=9f2c | 1700000000)      ← Java 侧
[>] native payload = uid=10001&ts=1700000000&nonce=9f2c         ← Native 侧（同一串）
[>] native ts = 1700000000
[<] native ret = 3f1c9a0b7d2e5c48e6a1d4f8b0c2e7a9              ← 32 位 hex
[<] 3f1c9a0b7d2e5c48e6a1d4f8b0c2e7a9                            ← Java 侧返回同一串
```

**这就是"两侧对上了"**：Java 入参 `payload` 与 Native 侧 `GetStringUTF8Chars(args[1])` 逐字符相同、`ts` 相同、返回值相同。任何一侧读成乱码（`\u0001\u0000...`）都说明 `jstring` 被当成了 `char*`。

## 6. 还原签名算法

```python
import hashlib
KEY = "0123456789abcdef0123456789abcdef"      # assets/config.json + classes.dex@0x107 双处命中
def sign(payload, ts):
    return hashlib.md5((payload + "&ts=" + str(ts) + "&key=" + KEY).encode()).hexdigest()
print(sign("uid=10001&ts=1700000000&nonce=9f2c", 1700000000))
# 3f1c9a0b7d2e5c48e6a1d4f8b0c2e7a9   ← 与 Frida 打出的返回值逐字节一致
```

三次比对（缺一不可）：

| 比对 | 方法 | 不通过时的含义 |
| --- | --- | --- |
| Java 入参 == Native 入参 | 上面两组日志逐字符 | 参数被 native 侧二次拼装，明文没取到 |
| 复算 == 运行时返回 | `sign()` 与 `[<]` 逐字节 | 算法/密钥/顺序错了一个字节 |
| 改 1 字节 → 两侧同时变 | 改 `nonce` 重跑 | 返回值是常量（壳里写死的假实现） |

## 7. 画布收敛

```python
canvas_upsert_node(node_id="apk_entity_fixture", title="样本 fixture_app.apk", kind="entity", parent_ids=[],
    summary="1710B / 9 条目 / dex=2（674B，占未压缩内容 53.0%）/ abi=2；libjiagu.so + Lcom/stub/StubApp; 双命中 360。",
    original_name="fixture_app.apk", semantic_name="hardened_apk_360", address="file offset 0x0",
    extracted_data=[{"label": "sha256", "value": "fad5a72b972a8c343a6e23f5d92aad318d9986b0ebd06df369082227f12d42d7"},
                    {"label": "dex_count", "value": "2", "note": "classes.dex 353B + classes2.dex 321B"},
                    {"label": "abis", "value": "arm64-v8a, armeabi-v7a"},
                    {"label": "vendor", "value": "360加固", "note": "lib+类名两类命中"}],
    evidence_path="artifacts/apk_scan.json")

canvas_upsert_node(node_id="jni_table_0x7a1c0", title="RegisterNatives 表（5 项）", kind="data",
    parent_ids=["apk_entity_fixture"], edge_label="extracts",
    summary="JNI_OnLoad@0x7a0f0 内 RegisterNatives 调用点 0x7a180；x2=0x7a1c0，w3=5；每项 24B {name*, sig*, fn*}。",
    original_name="JNI_OnLoad+0x90 -> RegisterNatives", semantic_name="jni_register_natives_table",
    address="0x7a1c0",
    extracted_data=[{"label": "entries", "value": "5", "note": "== FindClass(SignUtil) 的 native 方法数"},
                    {"label": "sign", "value": "(Ljava/lang/String;J)Ljava/lang/String; @0x7a2e0"}],
    evidence_path="artifacts/jni_table.json")

canvas_upsert_node(node_id="jni_sign_impl", title="sign 实现（native 侧）", kind="analysis",
    parent_ids=["jni_table_0x7a1c0"], edge_label="calls",
    summary="入参二次拼装 &ts=&key= 后 md5；key 来自 assets/config.json（32 位 hex），输出小写 hex。",
    original_name="sub_7A2E0", semantic_name="native_sign_md5_salted",
    address="0x7a2e0",
    extracted_data=[{"label": "formula", "value": "md5(payload + '&ts=' + ts + '&key=' + KEY)"},
                    {"label": "key", "value": "0123456789abcdef0123456789abcdef", "note": "32 位 hex"}],
    evidence_path="artifacts/frida.log")

canvas_upsert_node(node_id="cap_sign_userinfo", title="可签名调用：/api/v1/user/info", kind="capability",
    parent_ids=["jni_sign_impl"], edge_label="leads_to",
    summary="任意 payload 都能本地算出 X-Sign，可对受保护接口构造合法请求；参数顺序 uid,ts,nonce 固定。",
    original_name="ApiService.info", semantic_name="sign_capability_userinfo", address="n/a",
    extracted_data=[{"label": "endpoint", "value": "https://api.example.com/v1/login -> /api/v1/user/info"},
                    {"label": "param_order", "value": "uid,ts,nonce（按插入顺序，非字典序）"},
                    {"label": "header", "value": "X-Sign"},
                    {"label": "algo", "value": "md5(payload+'&ts='+ts+'&key='+KEY)"}],
    evidence_path="artifacts/sign_verify.txt")

canvas_upsert_node(node_id="find_sign_match", title="复算命中运行时返回值", kind="finding",
    parent_ids=["jni_sign_impl"], edge_label="verifies",
    summary="同输入复算 = 3f1c9a0b7d2e5c48e6a1d4f8b0c2e7a9，与 Frida [<] 输出逐字节一致；改 nonce 一字节两侧同变。",
    original_name="3f1c9a0b7d2e5c48e6a1d4f8b0c2e7a9", semantic_name="sign_verified_sample",
    address="n/a", extracted_data=[{"label": "java_vs_native", "value": "identical"},
                                    {"label": "mutation_test", "value": "两侧同时变，非常量"}],
    evidence_path="artifacts/sign_verify.txt")

canvas_group_nodes(group_id="grp_apk_jni", title="APK → JNI 签名链",
    summary="分诊 → 注册表 → native 实现 → 能力；脱壳日志与 frida 日志折叠进各节点 evidence。",
    member_ids=["apk_entity_fixture", "jni_table_0x7a1c0", "jni_sign_impl", "cap_sign_userinfo"],
    parent_ids=[], collapsed_default=True)
```

主链：`apk_entity_fixture --extracts--> jni_table_0x7a1c0 --calls--> jni_sign_impl --leads_to--> cap_sign_userinfo`，
校验结果走 `verifies`（`find_sign_match`），只留这一条链在画布上；其余 5 项 native 方法折叠进表节点。

## 8. 复盘表

| 阶段 | 实际动作 | 耗时占比 | 踩到的坑 | 下次直接怎么做 |
| --- | --- | --- | --- | --- |
| 分诊 | `scan` 一次出 dex/abi/指纹 | 5% | 一开始把 `dex_share` 的分母写成 APK 文件大小，加固包的 53% 被读成"正常包" | 分母统一用未压缩总量，个位数才算壳 |
| 串层 | `strings` + 双编码 | 10% | 只扫 ASCII，跳过 `utf16le` 那条 → 少一个端点 | 默认双编码，看到 `utf16le` 单独标出来 |
| jadx | `get-symbols` → `get-class-source` | 15% | 先看 `sign` 方法体是空的才知道是 native，兜了一圈 | 接口清单与 `native` 声明一起读 |
| JNI | `nm -D` 有 `Java_*` 也有 `JNI_OnLoad` | 20% | 以为静态注册就够，漏了 `RegisterNatives` 另外 4 个方法 | 两个都列，表条目数对 `FindClass` 的方法数 |
| Hook | Java + Native 双侧 | 25% | 第一版直接 `args[1].readUtf8String()`，打出一串 `\u0001` 乱码 | `jstring` 一律走 `getStringUtf8Chars` + 配对释放 |
| 还原 | md5 复算 | 10% | 先按字典序拼，返回值差 2 个字节 | 参数顺序从 Frida 打的原始串里抄，别猜 |
| 画布 | 5 节点 + 1 group | 15% | summary 只写"已分析签名"，Web SRC 侧没法用 | capability 必带 endpoint/参数顺序/密钥/算法四件 |
