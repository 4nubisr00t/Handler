---
name: re-crypto-algo-recovery
title: "魔改加密与校验算法还原"
category: binary-re
stages: [recon, exploitation, verification]
triggers: [crypto, tea, xtea, xxtea, rc4, aes, sm4, base64, crc, sbox, encrypt, decrypt, z3, 加密, 验签]
summary: "先靠常量指纹判定算法族与魔改点（S-Box/Delta/FK/码表/CRC 表），再断点抓真实轮密钥与明密文做差分，最后用 Python/Z3 逆推并把解出的输入回灌原程序确定性验真。"
offline_ready: true
author: 4nubisr00t
license: Apache-2.0
version: "1.0.0"
os_support: [windows, wsl, linux]
requires_bins: [python3, gdb, objdump]
required_mcp_tools: [re-mcp, ghidra-reva-mcp, x64dbg-mcp, kali-mcp, canvas_upsert_node, canvas_group_nodes]
examples:
  - "对 ./chall 先 helper.py scan 定位 AES S-Box 与 TEA delta，再断点抓轮密钥，用 cipher 验算后写 Z3 逆推"
  - "对 x.exe 用 x64dbg-mcp 在 S-Box 地址下读断点，采样 (索引,值) 判断是否被换表"
---

# 魔改加密与校验算法还原 (`re-crypto-algo-recovery`)

> 顺序不能反：**先认族（常量），再认魔改（差分），最后才逆推**。跳过前两步直接写 Z3，十次有九次在给错误模型调参。

## 0. 判型：常量指纹先跑脚本

```bash
python3 scripts/helper.py scan ./chall --json | tee artifacts/crypto_scan.json
python3 scripts/helper.py scan C:\\Windows\\System32\\bcryptprimitives.dll   # 已知库做对照组
```

`verdict` 直接告诉你命中了哪一族，以及**魔改点在哪**：

| 命中项 | 族 | 魔改第一嫌疑 |
| --- | --- | --- |
| `aes_sbox` / `aes_inv_sbox` / `aes_te0_head` | AES（查表实现） | 换 S-Box、改 Te0 系数、去 ShiftRows |
| `tea_delta_le/be`、`tea_nega_le` | TEA/XTEA/XXTEA | 改 delta（`0x61C88647`）、轮数、位移 4/5 |
| `sm4_fk`、`sm4_ck_head` | SM4 | 换 S-Box、改循环左移位数 |
| `crc32_poly_tbl` / `crc32c_poly_tbl` | CRC32/C | 改 poly、init、xorout、反射 |
| `md5_iv` / `sha256_iv` / `sha256_k_head` | MD5/SHA 家族 | 改 IV 或轮常量即"魔改哈希" |
| `chacha_sigma` | ChaCha/Salsa20 | 改轮数（8/12/20）、改常量 |
| `blowfish_p_head` | Blowfish | 改 P/S 盒初值 |
| `base64_alphabets[].kind=custom` | Base64 换表 | 码表顺序、去 padding、附加异或 |

注意两个真实世界的坑：Windows 的 AES 实现常**只有逆 S-Box 和 Te0、没有正 S-Box**；RC4 **没有任何常量**（命中 `rc4_identical_table` 也只是启发式 0..255 初始化表）。这两种情况都回到字符串与函数结构去认。

## 1. 静态定位加密体：从常量反查函数

```python
get_metadata()
get_xrefs_to(0x8C400)              # S-Box / delta 所在地址
decompile_function(caller_ea)      # 引用常量的函数就是加密体
disassemble_function(caller_ea)    # 看循环上界与移位常量
```

认函数体的五个抓手，按可靠度排序：

1. **循环次数常量**：TEA `32`、XTEA `32`、XXTEA `6 + 52/n`、AES `10/12/14`、SM4 `32`、ChaCha `20`
2. **移位常量**：Feistel 家族必有 `<<4` / `>>5`（魔改常变 `<<3` / `>>6`）
3. **查表形态**：`movzx eax, byte [rsi + rcx]`（S-Box）与 `mov eax, [table + rcx*4]`（T 表/CRC）
4. **密钥扩展**：`for (i=0;i<Nk;i++) w[i]=key[i]` 之后跟着 `w[i] = w[i-Nk] ^ ...` 的循环
5. **收尾比较**：`memcmp(out, K, 16/24/32)` 或逐字节 `==`，这条直接给出"加密结果去哪了"

ReVa v7.3.2 的工具名是短横线风格（符号清单 `get-symbols`），反编译/XREF 用对应短横线工具，拼写以 `tools/list` 为准。

## 2. 标准 vs 魔改：先做一次对照实验

**别急着逆推，先证明它是不是标准实现。** 拿一组已知明文喂样本，再用 `helper.py cipher` 跑标准算法，比对输出：

```bash
# 样本里 TEA 的结果（断点/自写 driver 拿到）：
#   pt=0000000000000000 key=0 delta=0x9E3779B9 → ct=0a3aea4140a9ba94
python3 scripts/helper.py cipher --algo tea --mode enc \
  --key 00000000000000000000000000000000 --data 0000000000000000 --json
```

一致 → 算法标准，只需抓 key（`cipher --mode dec` 立刻出明文）。
不一致 → 按上表逐项试参：`--delta`、`--rounds`、`--drop`（RC4）、`--alphabet`（Base64）。三组参数内拟合不上，才进入差分逆推。

| 族 | 标准参数 | 常见魔改 | 用 `cipher` 拟合的开关 |
| --- | --- | --- | --- |
| TEA | delta `0x9E3779B9`，32 轮 | delta 换 `0x61C88647`、轮数 16/64、位移 3/6 | `--delta` `--rounds` |
| XTEA | 索引 `s&3` / `(s>>11)&3` | 改索引移位 | 需改脚本（`cipher` 只做标准 XTEA） |
| XXTEA | `6 + 52/n` 轮 | 改 key 索引 `(p&3)^e` | 需改脚本 |
| RC4 | 256 KSA + PRGA | 加 drop、改 swap 顺序、换 S 初值 | `--drop` |
| AES | S-Box + 10/12/14 轮 | 换 S-Box、MixColumns 系数 `2/3` 改 `3/5` | 断点采样判断 |
| SM4 | FK/CK + 32 轮 | 换 S-Box、改移位 `2/10/18/24` | 反编译看移位立即数 |
| Base64 | 标准 64 字符表 | 换表、去 padding、加异或 | `--alphabet` |

## 3. 动态取样：把"轮密钥/真实表"抓出来

静态只能看到"应该是什么"，动态才能拿到"实际是什么"。

**换表类（AES/SM4/自定义查表）——对表地址下读断点，采样 (索引, 值)：**

```
x64dbg-mcp: SetHardwareBreakpoint(address="0x14008C400", type="read", size=1)
run() ; WaitForPause()
GetAllRegisters()                  # rcx=索引（按寻址方式取），读 [表+rcx] 得实际值
ReadMemory(address="0x14008C400+idx", size=1)
```

采 8~16 组就能判定：若 `S[0]==0x63 && S[1]==0x7C` → 标准表；否则把采到的点与标准表比对，差异位置直接告诉你哪几项被改。

**轮密钥类（TEA/AES/SM4）——对密钥缓冲区下写断点：**

```
x64dbg-mcp: SetHardwareBreakpoint(address=<w 数组地址>, type="write", size=4)
run() ; WaitForPause()
ReadMemory(address=<w 数组地址>, size=0x40)   # 一次拿 16 个轮密钥
```

gdb 侧同样思路（kali-mcp）：

```gdb
# gdb -q -nx -x key.gdb ./chall
set pagination off
set confirm off
break *0x4012C6                 # 轮函数入口（静态里定位到的循环体首地址）
commands
 silent
 printf "r=%d v0=%08x v1=%08x k=%08x %08x %08x %08x\n", $ecx, $eax, $edx, *(int*)$r8, *(int*)($r8+4), *(int*)($r8+8), *(int*)($r8+12)
 continue
end
run
```

**流密码/keystream**：不需要断点。已知明文前缀（如 `flag{`）XOR 密文即得 keystream 前几字节，再用它验证 RC4/ChaCha 假设。

## 4. 逆推：先解析、再 Z3

规则：**能量守恒**——未知量少、约束强，才用 Z3；未知多、扩散性强，先按算法结构反推。

典型 Z3 场景：静态里已经抄出完整的逐字节表达式，只差输入（且输入可打印）。下面是可直接跑的模板，先用真实明文自证，再替换 `out`：

```python
from z3 import *

def enc(c, i):                       # 从反编译里原样抄下来的那一行
    return ((((c << 3) & 0xFF) ^ 0x5A) + (i & 7)) & 0xFF

known = b"flag{z3_beats_tea_round}"  # 真实明文：用来验证脚本本身没问题
out = bytes(enc(c, i) for i, c in enumerate(known))

xs = [BitVec(f"x{i}", 8) for i in range(len(out))]
s = Solver()
for x in xs:
    s.add(x >= 0x20, x <= 0x7E)      # 可打印约束比"猜字符集"有用得多
for i, x in enumerate(xs):
    s.add(enc(x, i) == out[i])
print(s.check())
m = s.model()
print(bytes(m[x].as_long() for x in xs).decode())   # 期望输出 known
```

分组密码的 key 反推（4 个 32 位未知 + 已知明密文对）同样可行，但要把轮函数整体写进约束；32 轮 TEA 的 Z3 模型建议先用 `--rounds 1` 验证模型正确，再逐步加轮。

```python
from z3 import *
def tea_round(v0, v1, k0, k1, s):
    return v0 + ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)))
# 关键：所有算术都要 & 0xFFFFFFFF（BitVec 自动截断，但移位前要确保位宽 32）
```

## 5. 回灌验真：确定性是唯一标准

1. 解出的输入喂回原程序：输出必须与预期一致
2. 改一位再跑：必须失败（证明不是"恰好通过"）
3. 同一输入跑三次：结果一致（排除时间/随机数参与）

```bash
./chall "$(python3 -c 'print("flag{...}")')"      # 期望 correct
./chall "$(python3 -c 'print("flag{...}")' | sed 's/a/b/')"   # 期望 incorrect
```

## 6. 画布：常量表必须单独成 `data` 节点

加密题的 review 体验取决于"魔改点能不能一眼看到"。做法：函数节点上挂 `cleaned_code`，**表/常量/密文一律抽成 `data` 节点**，用 `extracts` 边连到函数。

```python
canvas_upsert_node(
    node_id="data_aes_sbox",
    title="AES S-Box（已换表：S[0]=0xA7）",
    summary="0x8C400 处 256 字节；与标准表比对 37 项不同，前 4 项 A7 5C 11 9E。",
    kind="data",
    parent_ids=["fn_1400013A0"],
    edge_label="extracts",
    extracted_data=[
        {"label": "offset", "value": "0x8C400"},
        {"label": "diff_count", "value": "37/256"},
        {"label": "前 4 字节", "value": "A7 5C 11 9E", "note": "标准为 63 7C 77 7B"},
    ],
    evidence_path="artifacts/sbox_compare.json",
)
```

同一题的 `data` 节点通常有 3~5 个：S-Box / 轮密钥 / delta / 密文常量 / 码表。收敛时用 `canvas_group_nodes(group_id="grp_crypto", title="加密链", member_ids=[...])`，函数与表放在同一组里，人点开就能对比。

## 7. 验收

- [ ] `crypto_scan.json` 里每一处命中都有归属函数（`get_xrefs_to` 结果）
- [ ] 至少一组「标准实现 vs 样本输出」的对照实验记录（一致或不一致都要留）
- [ ] 换表类有 ≥ 8 组 `(索引, 值)` 采样；轮密钥类有完整一轮 key 的 dump
- [ ] 逆推脚本对已知明文自证通过，再对真实密文求解
- [ ] 回灌验真：正确输入过、错误输入挂、三次一致
- [ ] 画布上 `data` 节点与函数节点用 `extracts` 连通，魔改点写在节点标题里
