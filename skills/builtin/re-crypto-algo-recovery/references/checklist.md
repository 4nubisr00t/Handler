# 魔改加密还原 · 核查清单

## 0. 常量速查（写代码、对表都用这份）

| 项 | 值 | 说明 |
| --- | --- | --- |
| TEA/XTEA/XXTEA delta | `0x9E3779B9`（= `2654435769`，黄金比例 2^32） | 变体常用 `0x61C88647`（= -delta） |
| TEA 位移 | `v << 4` / `v >> 5` | 魔改常改 `<<3` / `>>6` |
| XXTEA 轮数 | `6 + 52 / n`（n = 32 位字数） | n=2 → 32 轮 |
| AES S-Box 前 4 字节 | `63 7C 77 7B` | 首字节不是 `0x63` = 换表 |
| AES 轮数 | 128/192/256 位密钥 → 10/12/14 | `Nr = Nk + 6` |
| AES Te0 首 4 字节 | `C6 63 63 A5`（大端） | T 表实现特征 |
| SM4 FK | `A3B1BAC6 56AA3350 677D9197 B27022DC` | 系统参数，固定 |
| SM4 CK 前 3 个 | `00070E15 1C232A31 383F464D` | 固定参数表 |
| CRC32 poly（反射） | `0xEDB88320`，表首 `0x77073096` | CRC32C 用 `0x82F63B78` |
| MD5 IV | `67452301 EFCDAB89 98BADCFE 10325476` | 改即魔改哈希 |
| SHA-256 IV | `6A09E667 BB67AE85 3C6EF372 A54FF53A` | 前 4 个 |
| SHA-256 K[0..3] | `428A2F98 71374491 B5C0FBCF E9B5DBA5` | 轮常量 |
| ChaCha sigma | `"expand 32-byte k"` | 8/12/20 轮看循环次数 |
| Blowfish P[0..1] | `243F6A88 85A308D3` | pi 的小数 |
| 标准 Base64 | `A-Za-z0-9+/` | 换表后判 `custom` |

## 1. 函数体特征 → 疑似算法

| 反编译里看到 | 疑似 | 下一步 |
| --- | --- | --- |
| `for (i=0;i<32;i++)` + `<<4`/`>>5` + 一个累加常量 | TEA/XTEA | 看 delta 与索引方式区分 |
| `v[(p&3)^e]` + `6 + 52/n` | XXTEA | 确认 n 与 key 打包顺序 |
| 256 字节表 + `for(i<256) S[i]=i` | RC4 | 检查 swap 顺序与 drop |
| 256 字节表 + `<<1`/`<<2`/`<<3`/`<<4` 混合 | AES `MixColumns` | 看 Nr 与 S-Box 是否标准 |
| 32 轮 + `<<2/<<10/<<18/<<24` | SM4 | 查 FK/CK |
| `qword` 表 + 多项式移位 | CRC | 试 init/xorout/反射 四种组合 |
| 64 字符码表 + `<<6` 拼接 | Base64 | 取码表与 padding 规则 |
| 大量 `imul` + 取模常量 | 自定义块密码 / 模幂 | 抓参数，考虑 Z3 |

## 2. 动态采样命令

| 目标 | x64dbg-mcp | gdb（kali-mcp） |
| --- | --- | --- |
| 表被换（读表） | `SetHardwareBreakpoint(address=SBOX, type="read", size=1)` → `GetAllRegisters` 取索引 | `rwatch *(char*)SBOX_IDX` 或 `break *表访问指令` |
| 轮密钥（写 key 缓冲） | `SetHardwareBreakpoint(address=W, type="write", size=4)` → `ReadMemory(W, 0x40)` | `watch *(int*)W` |
| 加密入口 | `SetBreakpoint(address=ENC)` → `WaitForPause` → `GetAllRegisters` | `break *ENC` + `commands` |
| 出口比对 | `SetBreakpoint(address=MEMCMP)` → `ReadMemory(arg1, n)` | `b memcmp` + `x/24bx $rdi` |
| 内存里的明文 | — | pwndbg `search -s "flag{"` |

## 3. 差分实验设计

1. **固定 key，改 1 位明文**：输出变化位数 ≈ 一半 → 分组密码（有扩散）；只变对应位 → 流密码/异或。
2. **固定明文，改 key 长度**：结果随长度变化 → 有 key schedule；只取前 N 字节 → 简单异或。
3. **同输入跑两次**：结果不同 → 掺了时间/随机数（回去找 `time`/`rand`/`rdtsc`）。
4. **分组边界**：输入长度 +1 时输出长度跳变 → 判断分组大小（8/16）与 padding 规则。
5. **表格采样**：对 S-Box 采 `(idx, val)` 8~16 组，与标准表比对，差异位置即魔改点。

## 4. Z3 使用边界

| 该用 | 不该用 |
| --- | --- |
| 未知量 ≤ 8 字节且约束是逐字节表达式 | 未知 16 字节 + 32 轮完整分组密码（爆炸） |
| 输入有强约束（可打印、前缀已知） | 输入完全自由 |
| 单轮/两轮结构已验证正确 | 还没确认轮函数抄对了 |
| 需要"唯一解"证明 | 只是想跑一遍加密（直接写 Python 更快） |

陷阱：`BitVec(...,8)` 做 `<<` 后位宽会扩展，比较前要 `& 0xFF`；`>>` 是算术右移，负数会补 1；`Solver` 默认非唯一，要枚举第二解得加 `s.add(Or(x != m[x], ...))`。

## 5. 常见魔改清单

- TEA：delta 换 `0x61C88647`、轮数 16/64、位移 `3/6`、key 顺序调换（`k3k2k1k0`）
- XTEA：索引改 `(s>>11)&3` → `(s>>10)&3`，或先加再移位
- XXTEA：`mx` 里的 `(p&3)^e` 改成 `(p^e)&3`
- RC4：KSA 里 `j=(j+S[i]+key[i%len])` 改成 `+key[i&3]`；PRGA 加 drop N
- AES：换 S-Box（最常见）、`MixColumns` 系数 `2/3` 改 `3/5`、少一轮 `AddRoundKey`
- SM4：换 S-Box、移位常量改 `1/9/17/23`
- Base64：换表、去 padding、编码后再 XOR 单字节
- 校验类：CRC 改 init/xorout、MD5 改 IV、自定义 rolling hash（`h = h*31 + c`）

## 6. 误报排除

- `.rdata` 里 256 字节"看起来像表"不等于 S-Box：必须 `get_xrefs_to` 有引用，且在函数里被 `[table+idx]` 访问。
- `0x9E3779B9` 是黄金比例常数，被哈希表/负载均衡代码用得很随意——看它是不是在循环里累加。
- `expand 32-byte k` 也可能来自字符串常量池（文档/帮助文本），要看引用位置。
- Base64 码表 64 字符匹配到"随机可打印串"很常见：要求 64 字符互不重复且被 `<<6` 拼接代码引用。
- Windows 的 AES 实现可能只有逆 S-Box/Te0，没有正 S-Box，别据此判定"不是 AES"。

## 7. 画布字段规范（`kind="data"` 必填项）

| 字段 | 示例 | 说明 |
| --- | --- | --- |
| `title` | `AES S-Box（已换表：S[0]=0xA7）` | 魔改点写进标题，别只写"表" |
| `edge_label` | `extracts` | 表被函数抽出来的固定动词 |
| `extracted_data` | `[{label:"offset",value:"0x8C400"},{label:"diff_count",value:"37/256"}]` | 至少给地址 + 一个可比对的值 |
| `evidence_path` | `artifacts/sbox_compare.json` | 采样结果落文件 |
| 父节点 | 加密函数地址 | 保证 `data` 节点挂在函数下面，不悬空 |
