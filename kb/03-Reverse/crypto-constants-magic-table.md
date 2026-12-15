---
id: crypto-constants-magic-table
title: "密码常量魔数速查表：AES/SM4/TEA/RC4/ChaCha20/MD5/SHA/CRC32"
category: 03-Reverse
subcategory: crypto
summary: "按字节序与首尾指纹识别常见密码算法，并给出完整常量表与提取代码。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux]
primitives: [constant-table, pseudo-code]
provides: [cipher-identification, constant-extraction]
mitigations_bypass: []
reliability: medium
verified_on: []
tags: ["AES-sbox", "SM4-sbox", "0x9E3779B9", "TEA", "XTEA", "XXTEA", "RC4", "ChaCha20", "0x61707865", "MD5", "SHA-1", "SHA-256", "0xEDB88320", "0x04C11DB7", "crc32"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/identify-encode-encryption/introduction.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/crypto/blockcipher/aes.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/crypto/blockcipher/arx-operations.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 算法 | 固定常量（hex） | 出现形态 / 识别判据 |
|---|---|---|
| TEA | delta `0x9E3779B9`，解密 sum 初值 `0xC6EF3720` | 32 轮 `sum += delta`，`(v<<4)+k` 与 `(v>>5)+k`；64-bit 分组 |
| XTEA | delta `0x9E3779B9` | 32 个 Feistel 周期；用移位与索引取子密钥，不再直接四密钥表达式 |
| XXTEA | delta `0x9E3779B9` | n 个 32-bit 字，轮数 `6+52/n`；`MX` 宏 |
| AES S-box | 首 `63 7c 77 7b`，末行首 `8c a1 89 0d`，末四字节 `b0 54 bb 16`；Rcon `01 02 04 08 10 20 40 80 1b 36` | 256 字节单表；轮数 10/12/14；GF(2^8) 模 `0x11B`，MixColumns 乘 `0x1B` |
| AES inv S-box | 首 `52 09 6a d5` | 解密表；与 S-box 逆映射互验 |
| SM4 | S-box 首 `d6 90 e9 fe cc e1 3d b7`，尾 `18 f0 7d ec 3a dc 4d 20`；FK `a3b1bac6 56aa3350 677d9197 b27022dc`；CK0 `00070e15` | 128-bit、32 轮；4 个 32-bit 字，线性层 `<<<2/10/18/24`；`ck_ij=(4i+j)*7 mod 256` |
| RC4 | 无固定魔数 | `S[0..255]=0..255` 后 256 次 `j=(j+S[i]+key[i%len])&0xff; swap`（KSA），PRGA 异或输出字节 |
| ChaCha20 | sigma `0x61707865 0x3320646e 0x79622d32 0x6b206574` | ASCII `expand 32-byte k`；20 轮后加初态；32-bit LE 字 |
| MD5 | IV `67452301 efcdab89 98badcfe 10325476`；K 首 `d76aa478 e8c7b756 242070db c1bdceee`，尾 `eb86d391` | `K[i]=floor(abs(sin(i+1))*2^32)`；64 步；左移表 `7,12,17,22,...` |
| SHA-1 | IV `67452301 efcdab89 98badcfe 10325476 c3d2e1f0`；K `5a827999 6ed9eba1 8f1bbcdc ca62c1d6` | 80 轮，16 字扩展为 80 字 |
| SHA-256 | IV `6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19`；K 首 `428a2f98 71374491 b5c0fbcf e9b5dba5`，尾 `c67178f2` | `K[i]=floor(frac(prime_i^(1/3))*2^32)`；64 轮 |
| CRC-32 | 反射多项式 `0xEDB88320`；非反射 `0x04C11DB7`；`table[1]=0x77073096`；`crc32("123456789")=0xCBF43926` | 查表 `c=(c>>1)^poly`；初值/终值常见全 1 |

> 多字节常量在 x86/ARM 小端机器码中常以字节倒序出现：`0x9E3779B9` 显示为 `b9 79 37 9e`，`0x61707865` 显示为 `65 78 70 61`（ASCII `expa`）。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- 先定 `bit width`、`endianness`、`block size`、轮数，再匹配常量；LTO/常量折叠可能只留下首尾值，S-box 则通常保留 256 B 只读表。
- S-box 必须是 `0..255` 的排列：AES 与 SM4 的 256 字节都互不相同，可用“长度 + 首 8 字节 + 是否双射”秒判；任意 256 B 表不能直接认成 AES。
- SM4 的 `FK/CK` 与 AES `Rcon` 只在密钥扩展出现；数据段找不到 S-box 时仍可凭这些常量定位密钥扩展。
- TEA 系列 `delta`/轮数可被魔改：`0x9E3779B9` 只是入口特征；再确认 64-bit 分组、`(v0,v1)` 更新顺序和 32 轮。
- ChaCha20 常量是可打印 ASCII 串，可能作为字符串引用；Salsa20 使用同一串且轮数同为 20，但状态布局与 quarterround 不同，需看 shuffle 顺序。
- 散列常量可能在 `.rodata` 或动态生成的轮常量区；K 表未静态出现时在压缩函数入口/密钥扩展循环下断点 dump。
- CRC 若参与反调试/完整性校验，改字节前要重算；反射实现的表与初值/终值必须一起对齐。
- 现成工具 `FindCrypt`、`signsrch`、`binwalk` 只给线索，必须在真实调用点（交叉引用、循环、导出表）确认，避免把 decoy AES 当真。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# 完整常量（可直接复制到 solver）；AES/SM4 为 256 字节全表
AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
AES_RCON = bytes.fromhex("01020408102040801b36")
SM4_SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)
SM4_FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc]
SM4_CK = [sum((((4*i+j)*7) & 0xff) << (24-8*j) for j in range(4)) for i in range(32)]
SHA256_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
import math
MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xffffffff for i in range(64)]
CRC32_TABLE = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
    CRC32_TABLE.append(c)
def crc32(data, crc=0xffffffff):
    for b in data:
        crc = (crc >> 8) ^ CRC32_TABLE[(crc ^ b) & 0xff]
    return crc ^ 0xffffffff
assert AES_SBOX[:4] == bytes.fromhex("637c777b") and AES_SBOX[-4:] == bytes.fromhex("b054bb16")
assert SM4_SBOX[:4] == bytes.fromhex("d690e9fe") and SM4_SBOX[-4:] == bytes.fromhex("d7cb3948")
assert SHA256_K[-1] == 0xc67178f2 and crc32(b"123456789") == 0xcbf43926
print("constants OK")
```

```python
# 从题目二进制提取候选 256B 置换表并与已知指纹比对
from pathlib import Path
data = Path("TARGET").read_bytes()
for off in range(len(data) - 255):
    t = data[off:off + 256]
    if len(set(t)) == 256 and t[:4] in (b"\x63\x7c\x77\x7b", b"\xd6\x90\xe9\xfe"):
        print(hex(off), "AES" if t[0] == 0x63 else "SM4", "len=256")
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 字节序判断错 | 按 `0x9E3779B9` 搜不到，按 `b9 79 37 9e` 才出现 | 大小端都试，按 32/64-bit 分组验证；确认目标端序 |
| 仅凭 256B 表认 AES | 自定义表/白盒表被误当 AES | 校验首尾指纹与 GF(2^8) 逆+仿射关系；检查密钥扩展及轮数 |
| 混淆 AES-192/256 轮数 | 解密后块不正确 | 按密钥长度取 12/14 轮；SM4 固定 32 轮，不与 AES 混用 |
| 常量被优化或动态生成 | 静态搜索无 K 表/Rcon | 在密钥扩展/压缩函数下断点或仿真，dump 轮密钥/栈上 K 表；公式已给 |
| CRC 初值/反射方向错 | 校验值不匹配 | 用 `123456789 -> 0xCBF43926` 自测；区分 `0xEDB88320` 与 `0x04C11DB7` |

**未核对项**：本地未编译运行具体题目样本；SM4 表来自本机 `gmssl.sm4` 模块，AES 表由 GF(2^8) 公式生成核对首尾值，SHA-256 K 由素数立方根公式生成核对。
