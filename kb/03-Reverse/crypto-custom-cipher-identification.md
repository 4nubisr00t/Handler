---
id: crypto-custom-cipher-identification
title: "自定义密码结构识别：Feistel/ARX/SPN/流密码的伪代码判据"
category: 03-Reverse
subcategory: crypto
summary: "从伪代码结构、循环拆分和常量快速判定 Feistel/ARX/SPN/流密码并选择求逆路线。"
glibc_versions: ["any"]
arch: [amd64, x86, arm64, any]
platform: [windows, linux]
primitives: [pseudo-code, constant-table]
provides: [cipher-identification, inverse-analysis]
mitigations_bypass: []
reliability: medium
verified_on: []
tags: ["Feistel", "ARX", "SPN", "stream-cipher", "RC4", "TEA", "XTEA", "XXTEA", "0x9E3779B9", "ChaCha20", "0x61707865", "AES", "S-box", "key-schedule", "block-mode", "custom-cipher"]
sources:
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/reverse/identify-encode-encryption/introduction.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/crypto/blockcipher/arx-operations.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/crypto/blockcipher/des.md"
  - "D:/MyMarkdown/CTF-Resources/ctf-wiki/docs/zh/docs/crypto/blockcipher/aes.md"
---

## 精确特征 / 触发判据（版本差异矩阵、结构体偏移表、常量魔数、识别特征或前提条件）

| 结构 | 伪代码/汇编判据 | 典型算法与常量 | 逆向入口 |
|---|---|---|---|
| Feistel | 明文/密文拆两半；每轮 `newL=R; newR=L ^ F(R, rk)`；每轮只过一半 | DES：64-bit、16 轮；Blowfish；XTEA：64-bit、32 周期 | 找 `F` 与轮密钥数组；解密逆序轮密钥、无需逆 `F` |
| SPN | 每轮对整块逐字节查表替换，再做行/列置换与轮密钥异或 | AES：16 B state、10/12/14 轮；S-box 首 `63 7c 77 7b`、Rcon 首 `01` | 找 256B S-box、`ShiftRows`、`MixColumns`（`0x1B`/`0x11B`） |
| ARX | 全程只有模加、循环移位、异或；无 S-box；按 32/64-bit 字循环 | TEA/XTEA/XXTEA：delta `0x9E3779B9`；ChaCha20：`0x61707865,0x3320646e,0x79622d32,0x6b206574` | 找字宽、rotate 常量、轮数、常数与密钥扩展 |
| 流密码 | 初始化状态后逐字节/逐字生成 `ks`，输出 `in ^ ks`；加密/解密同一函数 | RC4：256 字节 S 盒 + KSA 256 次 swap + PRGA；ChaCha20：20 轮 | 先提取 keystream 生成器；不需求逆，重放状态即可 |
| 分组模式 | 按 8/16 B 分块调用核心加密；重复明文块是否同密文、首块是否先异或 IV/计数器 | ECB/CBC/CTR；CBC：`C0=E(P0^IV)`；CTR：`C_i=E(ctr+i)` | 边界/长度检查与 XOR/加法点；先判模式再判算法 |
| 自定义/混合 | 轮函数内既有查表又有 ARX，或每轮 S-box 换表 | 白盒/改 S-box AES、带常量密钥的 XTEA、轻量级分组密码 | 先分层（替换层/线性层/密钥加层），不要强行归入标准名 |
| 校验/散列 | 固定块长、单向压缩、无逆循环；输出与常量表比较 | MD5/SHA/CRC32；无密钥或固定常量 | 不可逆时用 Z3/angr/暴力/中间相遇，而不是写“解密” |

**前提**：先找到外部输入到比较/输出的数据流，确认 block size（4/8/16 B）、word size、轮数、字节序、是否存在初始/末轮白化；只拿到 `check` 函数时优先考虑符号执行或 Oracle 调用。

## 核心原理与关键约束（只写决定成败的硬约束与绕过条件）

- **Feistel**：`Li+1=Ri`、`Ri+1=Li^F(Ri,Ki)`；解密只用逆序轮密钥而不求 `F` 的逆。必须核对最后一轮后是否有额外左右交换，以及轮密钥是正序还是逆序展开。DES 的 IP/FP 置换可整体外包，不影响逆推路线。
- **SPN**：替换层与线性层都可逆才有标准解密；AES 从末轮逆推时，末轮无 MixColumns，顺序为 `AddRoundKey → InvShiftRows → InvSubBytes`，其余轮再在 InvShiftRows 前加 `InvMixColumns`（按实现顺序调整）。S-box 是双射只是必要条件，自定义 S-box 不可套用 AES 逆表。
- **ARX**：模加的进位链是非线性来源；`rol/ror` 常数、`add` 宽度（32 vs 64）、掩码决定正确性。TEA 解密从 `sum=0xC6EF3720` 开始；XTEA 的轮周期为 64 个 half-round；XXTEA 轮数 `6+52/n`，`n` 为 32-bit 字数。常量被改时只能信结构，不可只信 `0x9E3779B9`。
- **流密码**：关键是 keystream 的同步点与 counter/IV；RC4 的 KSA 无 IV、PRGA 每字节更新 `i,j`，解密与加密完全相同；ChaCha20/ Salsa20 要确认 nonce/counter 拼接和字序。拿到 keystream 后异或即可，不要试图“逆加密函数”。
- **模式**：ECB 下相同明文块密文相同；CBC 首块会异或 IV，后续块依赖前一块；CTR 是异或 keystream 且需要唯一 counter。块长异常通常先怀疑模式/填充（PKCS#7）而不是核心密码。
- **分层识别**：先判别“每轮是否有 256B 表替换”（SPN/白盒）、“是否只有 add/rol/xor”（ARX）、“是否逐字节输出 keystream”（流）、“是否只处理一半”（Feistel）。混合结构允许 Feistel 内嵌 ARX 轮函数，或 SPN 的线性层用 ARX 构造。
- **可逆性**：若只有加密/校验函数且密钥/常量都硬编码，可直接在二进制中调用、用 Unicorn 仿真或用 angr 约束求解；先检查函数是否真的是双射，避免对散列做无意义的逆推。

## 可直接改参的 Payload / 代码片段 / 命令（完整可改参的 C/Python/pwntools/Frida/GDB/HTTP 片段）

```python
# 1) 常量和 S-box 指纹扫描（改 TARGET、镜像基址/大小端后可直接运行）
from pathlib import Path
import struct

TARGET = "TARGET"
data = Path(TARGET).read_bytes()
patterns = {
    "TEA delta LE": struct.pack("<I", 0x9e3779b9),
    "TEA delta BE": struct.pack(">I", 0x9e3779b9),
    "ChaCha sigma": b"expand 32-byte k",
    "AES sbox prefix": bytes.fromhex("637c777b"),
    "SM4 sbox prefix": bytes.fromhex("d690e9fe"),
    "ChaCha word0 LE": struct.pack("<I", 0x61707865),
}
for name, pat in patterns.items():
    off = 0
    while True:
        off = data.find(pat, off)
        if off < 0:
            break
        print(f"{name:18s} file_off={off:#x} va={off + (IMAGE_BASE if False else 0):#x}")
        off += 1
# 256B 双射表候选：先看首 4B 指纹，再判断是否真的是 0..255 排列
for off in range(0, max(0, len(data) - 255)):
    t = data[off:off + 256]
    if len(set(t)) == 256 and t[:4] in (b"\x63\x7c\x77\x7b", b"\xd6\x90\xe9\xfe"):
        print("perm_table", hex(off), "AES-like" if t[0] == 0x63 else "SM4-like")
```

```python
# 2) 通用 Feistel 解密骨架：F 用 Python 回调替换，轮密钥按二进制实际顺序传入
def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def feistel_decrypt(ct: bytes, round_keys, F, half: int,
                    swap_after_rounds: bool = True) -> bytes:
    # 约定：加密 L'=R, R'=L^F(R,K)；密文默认是 (L_n,R_n)
    L, R = ct[:half], ct[half:2 * half]
    for k in reversed(round_keys):
        L, R = xor(R, F(L, k)), L
    if swap_after_rounds:          # 若目标最后交换两半，解密后还原顺序
        L, R = R, L
    return L + R

# 例：轮函数只做字节异或时，仅用于验证连接逻辑；把 F 换成目标轮函数
# F = lambda half_block, rk: bytes(x ^ rk[0] for x in half_block)
# pt = feistel_decrypt(ct, round_keys, F, half=4, swap_after_rounds=False)
```

```c
// 3) C 侧调用题目内部加密函数做 Oracle（把函数签名/地址改成题目实际值）
#include <stdio.h>
#include <stdint.h>
#include <string.h>
extern void target_encrypt(const uint8_t *in, uint8_t *out); // 或按题目签名修改
int main(void) {
    uint8_t p[32] = {0}, c[32] = {0};
    for (int i = 0; i < 2; i++) {
        memset(p, i + 1, sizeof p);           // 相同块用于判 ECB；改首字节再比 CBC/CTR
        target_encrypt(p, c);
        for (int j = 0; j < 32; j++) printf("%02x", c[j]);
        putchar('\n');
    }
    return 0;
}
```

```bash
# 定位入口/候选函数：先看交叉引用和常量；再对加密函数做静态+动态交叉验证
r2 -q -A -c 'afl~crypt; axt @ sym.check' TARGET
gdb -q ./TARGET -ex 'b *ENCRYPT_ADDR' -ex 'run' -ex 'x/16bx $rdi' -ex 'x/16bx $rsi'
```

## 失败模式与排障（列出最常见的 3~5 种翻车原因与直接修法）

| 翻车原因 | 症状 | 直接修法 |
|---|---|---|
| 分组/字号判错 | 拆半或字序错，解密结果无意义 | 看循环边界、`lea`/`mov` 宽度和 32/64-bit 运算；试 4/8/16 B 与大小端，以已知 Oracle 验证 |
| Feistel 末轮/密钥顺序错 | 只差一个 half 或整块错乱 | 翻转 `swap_after_rounds`，对比正/逆序轮密钥；检查加密循环最后一次是否还会更新 |
| SPN 逆变换漏层 | AES-like 解密全错或只差前几字节 | 明确最后一轮是否省略 MixColumns 或 AddRoundKey；按实际轮函数逆序，使用逆 S-box 与 InvMixColumns |
| ARX 位宽/rotate 错 | 解密前几轮对、后面全乱 | 严格使用 32/64-bit 掩码与对应 rotate；检查 `sum` 初值、轮数和 XXTEA 的 `6+52/n` |
| 模式/IV/填充判断错 | 首块错但后续正确，或所有块都错 | 对比相同明文块判 ECB；检查首块 XOR 点、counter 递增方式、PKCS#7 长度；确认 IV 是否硬编码 |
| S-box 不是标准表 | 用 AES 逆表解出乱码 | 只信“256 字节双射”，不假定是 AES；检查是否仿射等价/白盒/每轮换表，必要时直接调用加密 Oracle 逆推 |
| 把散列/不可逆变换当分组密码 | 找不到逆 S-box 或轮密钥 | 先判断是否单向；改用 Z3/angr 约束求解、中间相遇或输入爆破，勿浪费时间构造“逆函数” |
