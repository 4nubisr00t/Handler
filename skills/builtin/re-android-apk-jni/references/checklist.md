# Android APK / DEX / JNI 逆向与 Web SRC 衔接 · 核查清单

## 0. 三分钟分诊：三条命令出结论

| 目的 | 命令 | 看什么 |
| --- | --- | --- |
| 全量分诊 | `python3 scripts/helper.py scan app.apk --json` | `dex` 数量 / `native.abi_count` / `hardening.vendors` / `iocs` / `verdict` |
| 结构对照 | `unzip -l app.apk \| head -40` | 有无 `lib/`、`assets/` 里是否塞了 `.so` 或 `.dat`、dex 是否只有一个 |
| 先验字符串 | `python3 scripts/helper.py strings app.apk` | 默认按 `http|api|key|token|secret|sign|/v\d/` 过滤，端点与密钥一次出 |

`verdict.hardening` 三档：`yes`（同一厂商命中 ≥2 类证据）、`likely`（只命中 1 类）、`no`（未命中已知签名，但 `caveat` 仍然要求按 Application 类名复核）。

## 1. zip 条目：路径即语义

| 路径形态 | 内容 | 动作 |
| --- | --- | --- |
| `AndroidManifest.xml` | 二进制 AXML，头 `03 00 08 00` | jadx-mcp 读 `application/@android:name`、`exported`、`networkSecurityConfig`、`<data android:scheme>` |
| `classes.dex` `classes2.dex` … | 代码；壳包里常是桩 | 计数与总体积是最快的壳判据 |
| `lib/<abi>/lib*.so` | JNI 与算法常驻点 | `scan` 报 `abis/libs`，逐个 `nm -D` 或 `get_exports()` |
| `assets/` | 配置、证书、壳自带 `.so`/加密 dex | `assets/ijiami.dat`、`assets/libjiagu*.so`、`assets/bangcle_classes.jar` 直接指认厂商 |
| `META-INF/` | `CERT.RSA` `.SF` `MANIFEST.MF` | 重签后 `CERT.RSA` 必变；篡改未重签装不上 |
| `resources.arsc` | 资源索引；`@string/` 里的 key 常在此 | `strings` 抓不到就去 jadx 的 `R.string.*` 交叉 |

`scan` 的 `manifest.format` 只有两种有效值：`axml`（二进制，必须 jadx/axml 解析）与 `plainxml`（罕见的明文，可 `grep`）。

## 2. 加固指纹：三条路径的强弱顺序

| 路径 | 抗篡改性 | 采集方式 | 单独命中能否定论 |
| --- | --- | --- | --- |
| Application/特征类名（`Lcom/stub/StubApp;`） | 强：改名函数不改描述符 | 在 dex/so 字节里搜类描述符 | 只能到 `likely` |
| lib 名（`libjiagu.so` 等） | 弱：改名即失效 | `unzip -l` 的 `lib/<abi>/` 清单 | 只能到 `likely` |
| zip 条目（`assets/ijiami.dat`） | 中：壳自身依赖该名字 | `unzip -l` 全量条目 | 只能到 `likely` |
| **dex 数量与体积分布** | 强：脱壳前的结构性事实 | `scan` 的 `dex_count` / `dex_bytes` / `dex_share` | 与前三条任一组合 → `yes` |

厂商 → 证据对照（三路任一命中即记一条）：360 `libjiagu*.so` + `com.stub.StubApp`；腾讯乐固 `libshell*.so` + `com.tencent.StubShell`；梆梆 `libsecexe.so`/`libDexHelper.so` + `com.secneo.apkwrapper.ApplicationWrapper`；爱加密 `libexec*.so` + `com.shell.SuperApplication` + `assets/ijiami.dat`；娜迦 `libchaosvmp.so`/`libddog.so`；百度 `libbaiduprotect.so`；阿里 `libmobisec.so`/`libsgmain.so`。

## 3. 脱壳前后必查

| 检查 | 命令 | 通过标准 |
| --- | --- | --- |
| Application 实际类名 | `frida -U -f PKG -e 'Java.perform(()=>console.log(Java.use("android.app.Application").class.getName()))'` | 不是 `StubApp`/`StubShell` 一类 |
| dex dump | `frida-dexdump -U -f PKG -d 30000` | 落盘 dex 的 magic 全为 `6465780a` |
| 业务类出现 | `python3 scripts/helper.py strings 脱壳目录 --grep 'SignUtil|ApiService'` | 命中关键类，说明拿到的是业务 dex |
| 体积回归 | `scan` 的 `dex_share` | 回到 30% 以上 |

## 4. jadx-mcp 高频调用（名字以 `tools/list` 为准）

| 目的 | 调用 | 备注 |
| --- | --- | --- |
| 符号检索 | `get-symbols(query="sign", kind="method")` | 先批量拿候选，再逐个开类 |
| 按类开源 | `get-class-source(class_name="com.x.net.ApiService")` | Retrofit 接口一开就是 endpoint 清单 |
| 字符串检索 | `search-string(query="sign=")` | 拼接模板 `&key=` 常在字符串池 |
| 反向引用 | `get-xrefs-to(method="com.x.SignUtil.sign")` | 找调用链与参数来源 |
| 方法源码 | `get-method-source(...)` | 看是不是 `native` 声明（方法体为空） |

ReVa 系短横线（`get-symbols`）与 IDA 系下划线（`get_xrefs_to`）不要混用；工具清单里没有的名字就去 `search-` 前缀下找等价的，别按记忆硬拼参数。

## 5. JNI 符号与注册表

| 项 | 判据 | 命令 / 调用 |
| --- | --- | --- |
| 静态注册 | 符号形如 `Java_<pkg>_<Class>_<method>` | `nm -D --defined-only x.so \| grep Java_` / `get_exports()` |
| mangling | `_`→`_1`、`$`→`_00024`、非 ASCII→`_0xxxx`、`.` 与 `/`→`_` | 手算后与 `nm` 输出对齐 |
| 动态注册 | 只有 `JNI_OnLoad`，没有 `Java_*` | `nm` 输出里只剩一个导出的典型形态 |
| 表地址 | arm64 `RegisterNatives` 的 `x2`；32 位 `r2` | 在 `JNI_OnLoad` 内跟到 `RegisterNatives` 调用点 |
| 条目数 | `w3` / `r3` 立即数 | 应与 `FindClass` 该类的 native 方法数相等 |
| 表项布局 | `{name*, sig*, fn*}` = 64 位 24B / 32 位 12B | `get_bytes(table, n*24, 1)` 自己按 8 字节拆 |
| thumb 位 | 32 位 arm 的 `fnPtr` 低位可能是 1 | 取地址前 `& ~1` |

## 6. Frida 三类模板的坑（`gen-frida` 已内置）

| 层 | 正确写法 | 错误写法与后果 |
| --- | --- | --- |
| Java | `cls.method.overloads.forEach` + `ov.implementation` + `ov.apply(this, arguments)` | `this.method(...)` 递归到爆栈；只挂 `cls.method` 只命中一个 overload |
| Native 入参 | `env.getStringUtf8Chars(args[1])` 后 `readUtf8String()` | `args[1].readUtf8String()` 读的是句柄字节，输出乱码或崩 |
| Native 释放 | `env.releaseStringUtf8Chars(h, p)` | 不释放 → JNI 局部引用堆积，跑几分钟后 VM abort |
| Native 符号 | `Module.findExportByName(MOD, EXP)` 自己判空 | `getExportByName` 找不到直接抛，脚本整段死 |
| 模块未加载 | `setTimeout` 轮询 + 次数上限 | 一次性 attach 空指针 |
| RegisterNatives | `0 < n <= 512` 边界检查 + `fnPtr` 去重 | 表读飞；同一方法被多层 hook |

## 7. 常见误报与坑

- **改名的 `libjiagu.so`**：lib 名单独命中不算壳，必须叠类名或 dex 数。
- **多 dex 就以为没壳**：部分壳自己就吐两个 dex（壳 dex + 空 dex），看 `dex_bytes` 与业务类是否出现。
- **`assets` 里的 `.so`**：壳把真库放 `assets`，运行时 `System.load` 出来，`lib/<abi>/` 反而是壳自己 → `strings` 时要覆盖 `assets/`。
- **`scan` 的 `iocs` 是字符串级证据**：命中 `/api/v1/x` 不等于接口存在，必须用签名后的真实请求验证一次。
- **32 位 hex 误报**：MD5 摘要、资源 id 拼接都会撞 32 位 hex → 只把 `assets`/`BuildConfig` 里出现、且与端点同文件的密钥当候选。
- **`nm -D` 空**：`.so` 被 strip 到只剩 `JNI_OnLoad`，此时只能走 RegisterNatives 动态抓表。
- **动态注册表在 `.data.rel.ro`**：`get_xrefs_to` 可能返回 0（相对寻址），改用“`RegisterNatives` 调用点回溯 `adrp/add`”找表基址。
- **Frida 打的是 x86_64 模拟器**：abi 与寄存器名全对不上，先 `scan` 看 `abis` 再决定设备。

## 8. 画布字段（本 skill 场景）

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `node_id` | 是 | `apk_entity_*` / `jni_*_0xADDR` / `cap_*` |
| `kind` | 是 | 包用 `entity`，表/密钥用 `data`，注册逻辑用 `analysis`，能力用 `capability`，卡点用 `finding` |
| `original_name` | 是 | `JNI_OnLoad+0x48`、`nativeSign`、`classes2.dex` |
| `semantic_name` | 是 | `jni_register_natives_table`、`sign_capability` |
| `address` | 是 | RVA 或 `file offset 0x0` |
| `extracted_data` | 有事实就填 | `[{label, value, note?}]`：条目数、表地址、endpoint、参数顺序、密钥、算法 |
| `edge_label` | 有父节点必填 | 只用 `calls`/`extracts`/`decrypts`/`leads_to`/`verifies`/`refutes` |
| `evidence_path` | 建议 | `artifacts/apk_scan.json`、`artifacts/jni_table.json`、`artifacts/frida.log` |

`canvas_group_nodes` 的 `member_ids` 必须全是已存在的 `node_id`；`collapsed_default=True` 让画布只留主链。

## 9. 交付物

| 文件 | 内容 |
| --- | --- |
| `artifacts/apk_scan.json` | `scan --json` 原始输出：dex/abi/指纹/iocs/verdict |
| `artifacts/strings.txt` | `strings` 输出：逐条目来源的端点与密钥 |
| `artifacts/jni_table.json` | `RegisterNatives` 表：`name/signature/fnPtr` + 条目数 + 表地址 |
| `artifacts/frida.log` | 双层 hook 原始日志：Java 入参、Native 入参、返回值三行一组 |
| `artifacts/sign_verify.txt` | 复算脚本输出与运行时返回的逐字节比对 |
| 画布 | `entity --leads_to--> analysis --leads_to--> capability`，密钥走 `decrypts`，比对结果走 `verifies`/`refutes` |
