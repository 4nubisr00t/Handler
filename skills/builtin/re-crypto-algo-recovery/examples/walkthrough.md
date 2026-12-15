# 完整推演：魔改 TEA（delta 换向 + 16 轮）还原

样本：`./chall`（ELF x86-64，strip），校验函数用 TEA 变体做输入校验。
目标：拿到明文 flag，并证明"这就是全部魔改点，没有别的坑"。

## Step 0 常量扫描：先看命中

```text
$ python3 scripts/helper.py scan ./chall
file   : ./chall  size: 20144
sha256 : 7c1e33...9a4b
  tea_nega_le        0x2088@.rodata    TEA 变体 delta = -0x9E3779B9
  tea_delta_le       0x2090@.rodata    TEA/XTEA delta（小端）
verdict: tea-family（delta 命中；魔改常改 delta/轮数/位移 4-5）
```

`.rodata` 0x2088 是 `0x61C88647`，0x2090 是 `0x9E3779B9` ——**两个 delta 同时存在**，说明样本里有两条路径（或一个是诱饵）。先查引用。

```python
get_xrefs_to(0x2088)      # → [0x1305]
get_xrefs_to(0x2090)      # → []          诱饵
decompile_function(0x1300)
```

```c
// sub_1300 —— 校验体
v4 = 0x61C88647;
for ( i = 0; i < 16; ++i ) {
    v5 += v4;
    v1 += (((v2 << 4) + k0) ^ (v2 + v5) ^ ((v2 >> 5) + k1));
    v2 += (((v1 << 4) + k2) ^ (v1 + v5) ^ ((v1 >> 5) + k3));
}
```

三个事实立刻拿到：**delta = `0x61C88647`**、**轮数 = 16**、**位移仍是 4/5**。`0x2090` 无人引用，写进 refutes 节点。

## Step 1 一次对照实验，确认"只是换参"

拿标准 TEA 跑同参数比对（样本输出用断点在出口读，或直接用已知密文反推）：

```bash
# 标准 TEA（delta=0x9E3779B9, 32 轮）
python3 scripts/helper.py cipher --algo tea --mode enc \
  --key 0123456789abcdef0011223344556677 --data 666c61677b6d6f64746561313621217d --json
# → out 与样本密文完全不同

# 换成样本参数（delta=0x61C88647, 16 轮）
python3 scripts/helper.py cipher --algo tea --mode enc --rounds 16 --delta 0x61C88647 \
  --key 0123456789abcdef0011223344556677 --data 666c61677b6d6f64746561313621217d --json
```

实测输出：

```json
{"algo":"tea","mode":"enc","delta":"0x61c88647","rounds":16,
 "in":"666c61677b6d6f64746561313621217d",
 "out":"defdad8936838029cefbdc5452958008"}
```

与样本在 `memcmp` 前抓到的密文 `defdad8936838029cefbdc5452958008` 一致 → **魔改点只有 delta 与轮数**，位移和 key 打包顺序都是标准的。

## Step 2 动调只确认一件事：key 有没有被运行时改写

静态里 key 由四个立即数拼成 `01234567 89abcdef 00112233 44556677`（按小端读成 `0x67452301, 0xEFCDAB89, 0x33221100, 0x77665544`）。但 key 缓冲区在栈上，可能在调用前被写一次。

```gdb
# gdb -q -nx -x key.gdb ./chall
set pagination off
set confirm off
break *0x1305                       # 轮循环入口
commands
 silent
 x/16bx $rsp+0x20                 # 栈上 key 缓冲
 printf "round0 v1=%08x v2=%08x\n", $eax, $edx
 continue
end
run
```

```text
$ echo 'AAAAAAAAAAAAAAAA' | gdb -q -nx -x key.gdb ./chall
0x7fffffffe310: 01 23 45 67 89 ab cd ef 00 11 22 33 44 55 66 77
round0 v1=00000000 v2=00000000
```

key 与静态立即数逐字节一致 → **没有运行时改写，静态结论可用**。这一步花了 2 分钟，省掉后面所有"要不要重新抓 key"的怀疑。

## Step 3 解密：一条命令出明文

```bash
python3 scripts/helper.py cipher --algo tea --mode dec --rounds 16 --delta 0x61C88647 \
  --key 0123456789abcdef0011223344556677 --data defdad8936838029cefbdc5452958008
```

```text
tea/dec delta=0x61c88647 rounds=16
in : defdad8936838029cefbdc5452958008
out: 666c61677b6d6f64746561313621217d
txt: flag{modtea16!!}
```

## Step 4 回灌验真（不做这一步等于没做完）

```text
$ ./chall 'flag{modtea16!!}'
correct
$ ./chall 'flag{modtea16!!'          # 少一位
incorrect
$ ./chall 'glag{modtea16!!}'         # 改一位
incorrect
```

三次一致（正确过、长度错挂、内容错挂），且连跑三次结果相同 → 没有时间/随机数参与。

## Step 5 差分实验（顺手把结论钉死）

改明文 1 位，输出前 4 字节变 20 位（实测 `bin(ct0^ct0').count('1') == 20`）→ 典型分组密码扩散，排除"简单异或"这条歧路。这条记录写进 `artifacts/diff.txt`，省得复审时再问。

## Step 6 画布：三个 `data` 节点 + 一个函数节点

```python
canvas_upsert_node(
    node_id="fn_1300_verify",
    title="校验体 verify（魔改 TEA）",
    summary="delta=0x61C88647、16 轮、位移 4/5；4 组 key 由立即数拼装，无运行时改写。",
    kind="analysis",
    parent_ids=["bin_chall"],
    edge_label="calls",
    original_name="sub_1300",
    semantic_name="verify_tea16",
    address="0x1300",
    raw_pseudocode="v4 = 0x61C88647; for ( i = 0; i != 16; ++i ) { v5 += v4; v1 += ...; v2 += ...; }",
    cleaned_code="uint32_t d = 0x61C88647; for (int i=0;i<16;i++){ s+=d; v1+=((v2<<4)+k0)^(v2+s)^((v2>>5)+k1); v2+=((v1<<4)+k2)^(v1+s)^((v1>>5)+k3);}",
    raw_asm="c7 45 f0 47 86 c8 61   mov dword [rbp-0x10], 0x61C88647",
    extracted_data=[
        {"label": "delta", "value": "0x61C88647", "note": "标准值被取反"},
        {"label": "rounds", "value": "16"},
        {"label": "key", "value": "0123456789abcdef0011223344556677"},
    ],
    evidence_path="artifacts/re-mcp/verify_decompile.json",
)
```

```python
canvas_upsert_node(
    node_id="data_tea_delta",
    title="delta = 0x61C88647（取反后的黄金比例）",
    summary="0x2088 处常量，唯一引用在 0x1305；同文件 0x2090 的 0x9E3779B9 无引用，是诱饵。",
    kind="data",
    parent_ids=["fn_1300_verify"],
    edge_label="extracts",
    extracted_data=[
        {"label": "offset", "value": "0x2088"},
        {"label": "标准值", "value": "0x9E3779B9"},
        {"label": "魔改", "value": "0x61C88647", "note": "等于 -delta mod 2^32"},
    ],
    evidence_path="artifacts/crypto_scan.json",
)

canvas_upsert_node(
    node_id="data_key_words",
    title="轮密钥 4 个字（立即数拼装，动调已确认未改写）",
    summary="0x67452301 0xEFCDAB89 0x33221100 0x77665544；栈上缓冲 0x7fffffffe310 逐字节一致。",
    kind="data",
    parent_ids=["fn_1300_verify"],
    edge_label="extracts",
    extracted_data=[
        {"label": "stack", "value": "rsp+0x20", "note": "gdb x/16bx 采样"},
        {"label": "byte order", "value": "little-endian"},
    ],
    evidence_path="artifacts/gdb_key_dump.txt",
)

canvas_upsert_node(
    node_id="refute_tea_std",
    title="0x2090 的 0x9E3779B9 是诱饵",
    summary="get_xrefs_to(0x2090) 为空；样本从不使用标准 delta，按标准 TEA 解会得到乱码。",
    kind="finding",
    parent_ids=["fn_1300_verify"],
    edge_label="refutes",
    extracted_data=[{"label": "证据", "value": "get_xrefs_to(0x2090) == []"}],
)
```

## Step 7 收敛

```python
canvas_group_nodes(
    group_id="grp_crypto_tea",
    title="加密链（delta 取反 + 16 轮 TEA）",
    summary="常量 0x2088 → 校验体 0x1300 → 与 .rodata 密文 memcmp。"
            "魔改仅两处：delta 取反、轮数 16；用 cipher 同参数即可双向验算。",
    member_ids=["fn_1300_verify", "data_tea_delta", "data_key_words"],
    parent_ids=["bin_chall"],
    collapsed_default=True,
)
```

收敛后人看到的是一张「常量 → 算法 → 密文」的图，魔改点在标题里直接写着；要复核就点开 `data_tea_delta` 看 `0x61C88647` 与标准值的对照。

## 复盘

| 阶段 | 耗时 | 关键判断 |
| --- | --- | --- |
| 常量扫描 | 1 min | 两个 delta 同时存在 → 必有一个是诱饵 |
| 静态定位 | 4 min | 轮数 16、位移 4/5、key 立即数 |
| 对照实验 | 3 min | 同参数 `cipher` 输出与样本密文完全一致 → 停止逆推 |
| 动调确认 key | 2 min | 栈上 key 未被改写 |
| 解密 + 回灌 | 2 min | 一次出 flag，三组验真 |

省时点：**对照实验在逆推之前做**。如果先写 Z3 模型去解 16 轮 TEA 的 key，至少要一小时，而且最后会发现"其实参数已知，只是一条 `cipher --delta --rounds` 的事"。
