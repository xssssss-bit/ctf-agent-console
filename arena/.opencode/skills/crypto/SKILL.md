---
name: crypto
description: CRYPTO 打法 —— 编码、RSA（Wiener/共模/小 e）、OTP 复用恢复、MD5 长度扩展、TEA/分组密码、LCG。
license: 仅限授权练习
metadata:
  author: cf-orchestrator
  version: "1.0"
---

# CRYPTO 打法

## 一、识别

先把所有输入转成 bytes，确认：编码（hex/base64/ASCII）、算法线索（n/e/c、IV、nonce、delta、密钥长度）。

## 二、RSA

- 小 e / 广播：`m = iroot(c, e)`
- 共模：`gcd(n1,n2)` 分解
- p≈q：Fermat 分解
- **小私钥 d（Wiener）**：

```python
import math
def contfrac(a,b):
    while b: yield a//b; a,b=b,a%b
def convergents(cf):
    h0,h1,k0,k1=0,1,1,0
    for a in cf:
        h0,h1=h1,a*h1+h0; k0,k1=k1,a*k1+k0; yield h1,k1
def wiener(n,e):
    for k,d in convergents(contfrac(e,n)):
        if k==0 or (e*d-1)%k: continue
        phi=(e*d-1)//k; s=n-phi+1; disc=s*s-4*n
        if disc<0: continue
        r=math.isqrt(disc)
        if r*r==disc and (s+r)%2==0: return d
```

`m = pow(c, d, n)`，再 `to_bytes`。

## 三、OTP / 流密码复用（多密文 XOR）

1. 所有密文共享同一密钥：`ct_i ^ ct_j = pt_i ^ pt_j`。
2. 已知一句明文/格式词（如 `please rotate...`）时，按偏移试 crib，解出 key 段。
3. 未知时用“每位置枚举 key 字节，让所有明文都可打印/像英文”的评分法：

```python
for pos in range(minlen):
    cands=[k for k in range(256) if all(32<=c[pos]^k<127 for _,c in items)]
    key.append(cands[0])
```

4. 找到 `flag{` 后逐字符扩展：对每个候选字符，用其他密文同位置解密结果的英文字符频率打分。
5. **注意大小写陷阱**：如果其他明文出现 `pleasE`、`dOor` 这种第 5 位大写，说明该位 key 差了 0x20，flag 对应字符应改小写。

## 四、MD5 长度扩展

- `mac = md5(secret + message)`，已知 `len(secret)`、`message`、`mac`。
- 用已知 mac 作为初始状态，压缩 `glue_padding + append`，得到 `new_mac`。
- 新消息 = `message + glue_padding + append`（glue 里含非法字节，构造请求时保留）。
- 之后常把 `new_mac`（32 位 hex ASCII）当密钥解密其他密文；先试 **重复密钥 XOR**，再试 AES-CTR/CFB/OFB/CBC。

## 五、TEA / XTEA

- 识别 `0x9e3779b9`（或其补码 `0x61c88647`）与轮数。
- 典型变体每轮：
  ```
  v0 += ((v1<<4)+k0) ^ (v1+sum) ^ ((v1>>5)+k1)
  v1 += ((v0<<4)+k2) ^ (v0+sum) ^ ((v0>>5)+k3)
  ```
- 有自定义常量/移位时，按反汇编逐条还原；逆运算顺序：先减 v1 再减 v0，sum 回退。

## 六、其他

- LCG/MT19937：连续输出反推参数/状态。
- 哈希：盐长度爆破、长度扩展。
- 古典：频率分析、维吉尼亚、仿射。

## 输出

`FLAG: flag{...}` + 攻击类型 + 关键参数 + 复现脚本。
