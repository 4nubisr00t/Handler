---
id: android-packer-detection-and-dex-dump
title: "Android 加固识别、frida-dexdump 内存脱壳与 DEX 修复"
category: 07-Mobile
subcategory: android-dynamic
granularity: payload
summary: "识别常见 Android 加固特征，运行时 dump 内存 DEX 并校验修复后交给 JADX。"
prerequisites:
  - "root 设备或可控模拟器，frida-server 版本与 host 工具一致；目标进程允许调试/注入"
  - "能获取 base.apk 与所有 split；样本在隔离环境运行，具备启动后触发业务页面的条件"
  - "DEX 解析工具（jadx、androguard 或 baksmali）版本支持目标 DEX magic；dump 文件另存，不覆盖原件"
reliability: medium
tags: [android, packer, apkid, jiagu, tencent-legu, ijiami, bangcle, dexdump, frida-dexdump, frida, memory-dump, dex, checksum, adler32, unpacking]
sources:
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/apk-decompilers.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/manual-deobfuscation.md"
  - "D:/MyMarkdown/CTF-Resources/hacktricks/src/mobile-pentesting/android-app-pentesting/frida-tutorial/README.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/android/basic_operating_mechanism/java_layer/dex/dex.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 加固 / 壳线索 | 可直接搜到的精确特征 | 备注 |
|---|---|---|
| 360 Jiagu | 原生 ELF 同时出现 `libjiagu`、`uncompress`、`libz.so`，以及 `JIAGU_APP_NAME`/`JIAGU_SO_BASE_NAME`/`JIAGU_ENCRYPTED_DEX_NAME` 之一 | APKiD 规则以 ELF 字符串组合判定，不要只凭文件名 |
| 腾讯乐固 | DEX 含 `libshella.so`/`libshellb.so`/`libshellc.so` 两条以上，或 `Lcom/tencent/StubShell/TxAppEntry;` | 原生 VMP 另见 `libxgVipSecurity.so` |
| 梆梆 / SecNeo（UPX 变体） | ARM32 UPX stub 末尾标记为 `SEC!`，或末尾有 `03 02 01 00` | 检测位置在文件尾部附近，需同时有 UPX stub 结构 |
| 爱加密（UPX 变体） | UPX stub 文件尾部标记 `AJM!` | 与通用 UPX 分开；不要仅凭壳名判断 |
| KiwiSec | `Lcom/kiwisec/crash/CrashUtils;` 或 `Lcom/kiwivm/security/StubApplication;`；ELF 含 `libKwProtectSDK.so`/`kiwi_dumper` | DEX 与 native 规则可交叉 |
| DPT-Shell | 小 `ProxyApplication`/`JniBridge` stub、`assets/OoooooOooo`、`assets/vwwwwwvwww/` 下有各 ABI loader | 方法体被抽空，需看运行时内存或代码存储 |
| Promon Shield | native 库 `libshield.so` 与 ELF 段名组合 `.ncu`、`.ncc`、`.ncd` 中至少两个 | 其段结构比字符串更稳定 |
| 通用动态壳 | `attachBaseContext`/`DexClassLoader`/`InMemoryDexClassLoader`；assets 中高熵 `.dex/.jar/.zip` 或加密二进制；`classes*.dex` 很小、`class_defs_size` 极少 | 需运行时 dump 才能恢复原业务 |

- **DEX 文件头快速核对**：`magic` 偏移 `0x00`（如 `64 65 78 0a 30 33 35 00` 即 `dex\n035\0`）；`checksum` 偏移 `0x08`；20 字节 `signature` 偏移 `0x0c`；`file_size` 偏移 `0x20`；`header_size` 偏移 `0x24`；`map_off` 偏移 `0x34`；`class_defs_size` 偏移 `0x60`。常见版本串为 `035/037/038/039/040/041`，`v40` 及以前 header 为 `0x70`，规范中 `v41` 起为 `0x78`。
- **两类 dump**：`frida-dexdump` 在内存扫 `dex\n` 魔数并按结构重组，开启 `-d` 可模糊搜索头损坏的 DEX；`clsdumper` 使用 ART 类表、VDEX/OAT 解析、内存扫描等多策略，可覆盖 Java bridge 失效或代码由类加载器持有的情况。
- **加固识别不能只看 `classes.dex` 大小。** 多 DEX、split 与正常业务也会多；APKiD（compiler/packer/obfuscator 识别）、`unzip -l`、`strings -a`、JADX 组合判断，遇到 APK 解析异常先考虑 ZIP/AXML/资源畸形而非直接判为壳。
- **运行时前提**：`frida-dexdump` 需要能读取目标进程内存；App 若在启动阶段检查 Frida/root 并退出，先使用未被检测的注入路径或改为 Gadget，再谈 dump 完整性。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **壳在运行时才恢复代码。** 静态 `classes.dex` 只有壳入口；真正的 DEX/方法体可能在 `Application.attachBaseContext`、`Application.onCreate` 或首次业务调用后解密并 `DexClassLoader` 加载。必须让进程运行到壳完成加载的阶段，再扫描内存。
- **dump 要抓已加载的 DexFile/内存镜像，不是原始 APK 字节。** 头部损坏的 DEX 仍可被 ART 使用，Frida dump 依赖重建；若使用的工具只扫描完整 magic，可能漏掉头部被改写的 DexFile。`-d` 会增加扫描时间和噪声。
- **多进程/多 ClassLoader 是常见漏项。** 加固壳可能在独立进程或动态加载 DEX 后调用业务；dump 前用 `frida-ps -Uai`/`ps` 确认 PID，运行触发业务流程，必要时对目标进程重复操作。split APK 也会带独立 DEX。
- **DEX 可信性校验链：** 恢复的数据要同时核验 `magic`、`file_size`（不超出 dump 大小）、`header_size`、`map_off` 与 `class_defs_size`；如果修改了任何字节，重新计算 SHA-1 signature 和 Adler-32 checksum，否则严格工具报错或拒绝加载。JADX 对校验和可能较宽容，不能以“能打开”证明 DEX 完整。
- **补丁不一定能放入原壳运行。** 即使重打包恢复的 DEX，原壳的 native 校验、签名校验或 VMP 仍可能让应用崩溃；对分析而言，优先直接把恢复的 DEX 交给 JADX/androguard，避免和壳的运行环境纠缠。
- **抽取壳和 VM 壳不同。** DPT-Shell 这类会抽空 `code_item`，运行后会恢复方法体；纯 VM/指令翻译壳可能保留原方法体的壳跳板，内存 DEX 仍不是完整业务逻辑，需要从 native 代码存储或 VM dispatcher 继续分析。
- **版本约束：** `frida-dexdump` 依赖 Frida 版本和工具链，Android 大版本升级先对齐 frida-tools、frida-python、frida-server；新版 DEX（`v041`）的 `0x78` header 与旧解析脚本可能错位。`--sleep` 默认只解决 spawn 后初启等待，不等于壳必已解密，要按 App 行为调整并触发业务。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```bash
# 1) 先用多个指纹交叉识别；APKiD 用 yara 规则标签输出
pip3 install apkid frida-tools frida-dexdump
apkid app.apk
unzip -l app.apk | grep -E 'classes[0-9]*\.dex|assets/.*\.(dex|jar|zip|bin)|lib/.+\.so'
rg -a -n 'libjiagu|JIAGU_APP_NAME|libshella|TxAppEntry|libKwProtect|kiwi_dumper|libshield' unpacked_apk/

# 2) 对 APK 内 DEX 做头校验（会打印 version/file_size/header_size/class_defs_size）
python3 - app.apk <<'PY'
import struct, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for n in z.namelist():
        if not n.endswith(".dex"):
            continue
        d = z.read(n)
        if d[:4] != b"dex\n":
            print(n, "not DEX", d[:8].hex())
            continue
        ver = d[4:7].decode("ascii", "replace")
        fsz, hsz = struct.unpack_from("<II", d, 32)
        classes = struct.unpack_from("<I", d, 96)[0]
        print(f"{n}: ver={ver} file_size={fsz} header_size=0x{hsz:x} classes={classes}")
PY

# 3) 运行时 dump：-FU 抓前台 app，或 -f 指定包名；-d 开启深度扫描
frida-dexdump -FU -d --sleep 8 -o dumps
frida-dexdump -U -f com.example.app -d --sleep 8 -o dumps

# 4) 某些壳/桥失效时用多策略 dumper（参数以本地安装版本 --help 为准）
pip3 install clsdumper
clsdumper com.example.app --spawn --strategies fart_dump,oat_extract,memory_scan --extract-classes
```

```python
# dex_repair.py：对恢复/修补的 DEX 重算签名和 Adler-32；只改副本，保留 magic 与版本
import hashlib
import struct
import sys
import zlib

src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
if data[:4] != b"dex\n":
    raise SystemExit("not a DEX file")
if struct.unpack_from("<I", data, 32)[0] > len(data):
    raise SystemExit("declared file_size exceeds actual data; dump is truncated")
data[12:32] = hashlib.sha1(data[32:]).digest()
data[8:12] = struct.pack("<I", zlib.adler32(data[12:]) & 0xFFFFFFFF)
open(dst, "wb").write(data)
print("repaired", dst, "version", bytes(data[4:8]), "file_size", struct.unpack_from("<I", data, 32)[0])
```

```bash
# 5) 分析恢复结果：优先直接打开 DEX，避免壳的重打包校验
sha256sum dumps/*.dex
jadx -d jadx_recovered dumps/classes.dex
apktool d -f app.apk -o stub_apk       # 只用于核对 Manifest、资源和壳入口
rg -n 'attachBaseContext|DexClassLoader|InMemoryDexClassLoader|loadDex|ProxyApplication' stub_apk jadx_recovered

# 6) 仅用于静态分析的重打包必须保留原始壳文件副本，不要覆盖原始 APK
#    将恢复 DEX 按 classes.dex/classes2.dex 放回解包目录，再重新打包、对齐、签名
# apktool b patched_dir -o analysis.apk
# zipalign -f -p 4 analysis.apk analysis-aligned.apk
# apksigner sign --ks debug.jks --out analysis-signed.apk analysis-aligned.apk
# 只安装到隔离设备；壳的签名/完整性校验可能阻止运行
```

- 不要对 dump 目录做“按文件名覆盖”的去重：先按 SHA-256 去重，再保留每个唯一 DEX；同名的 `classes.dex` 可能来自不同 ClassLoader 或不同时刻。
- 要断言恢复成功，至少让 JADX 能解析关键业务包、方法体非空，并在 `jadx_recovered` 中找到与 Manifest/运行时日志对应的类；仅有 DEX magic 不算成功。
- 如果启动后壳会清掉临时 DEX 文件，可优先从内存 dump；`frida-dexdump` 是在内存里搜索并重组，不是复制应用数据目录中的残留文件。
- 若 App 使用多 split，应拉取完整 split 集合或合并 APK 后再做静态比对；单看 base.apk 的 `classes*.dex` 会漏掉功能模块。

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车现象 | 常见原因 | 修法 |
|---|---|---|
| 只 dump 到壳的几十个小类，看不到业务代码 | 扫描太早，壳尚未解出 DEX；或只扫描了一个 ClassLoader/进程 | 在 spawn/启动后等待并触发登录、首页、插件加载；`--sleep` 调大或多次运行，开启 `-d`；检查多进程和所有 split |
| 进程一启动就被杀/退出 | 应用检测到 root/Frida、调试器或篡改；注入过晚触发反调试 | 先处理检测或使用可控 Gadget/未被检测的 Frida 配置；避开业务校验；必要时在隔离设备上延后注入后收集已加载 DEX |
| JADX 报 `bad magic`/`file_size`/checksum 或解析到一半失败 | DEX 头部被壳改写、dump 截断、校验和未更新、v041 的 header 长度被旧脚本当 v040 | 用 `-d` 和内存扫描重取；先格式化判 `magic/file_size/header_size`；按 `v41=0x78` 处理；对修补副本重算 SHA-1/Adler-32 |
| 恢复出的 DEX 中多数方法为空/只有壳跳板 | 抽取壳方法体尚未恢复，或纯 VM 保护，或 dump 到了错误加载阶段 | 在恢复方法体后触发对应业务；换 `clsdumper` 的类表/OAT 策略；对 DPT-Shell 等从代码存储/ native loader 还原 `insns`；必要时转向 native 逆向 |
| 所有 dump 文件都能打开但大量重复/缺失 | 多时刻、多 loader、不同 DEX 片段被同名覆盖；split 没拉全 | 先 SHA-256 去重并保留来源进程/PID/时间；按 `class_defs` 与包名标识合并；拉全 split 后重跑并触发全部业务入口 |
