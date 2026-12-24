# X / Twitter Launch Thread — ATNP/0.1 (`attn-trust`)

---

## English Thread (7 Tweets)

### 1/7
Code is cheap now. The protocol is the moat.

Today we're open-sourcing **ATNP/0.1** (Attention-as-Trust Network Protocol) + a zero-dependency Go 1.27 reference node.

No central DB. No global reputation score. No single authority that can silence dissent.

https://github.com/xrefft/attn-trust

### 2/7
The core hypothesis is simple: *Attention is trust; attention is credit.*

Help a stranger solve a real problem today so another stranger tomorrow has verifiable, cryptographic reasons to take your question seriously—even if you've never met and no platform sits in the middle.

### 3/7
**Cold-Root Custody (ATNP-0002):**
0 hot nodes ever hold your 12-word root mnemonic.

Air-gapped cold roots sign time-bounded, scope-limited `DelegationSession`s. If a hot key leaks, `RevocationSession(effective_at)` rejects everything `>= effective_at` while preserving historical work signed before it.

### 4/7
**Post-quantum ready, zero external deps:**
The reference node uses pure Go 1.27 stdlib:
- Ed25519 signatures
- NIST FIPS 203 **ML-KEM-768** (`crypto/mlkem`)
- SHA-384 content addressing
- AES-256-GCM selective disclosure envelopes
- Embedded offline Web Studio (zero external CDNs)

### 5/7
**Anti-spam without a censor (ATNP-0003):**
- Hard dual-cap daily quotas (messages + bytes across push/pull/peers/topics, with a protected correction reserve)
- Local pre-screening before burning LLM tokens: collapses Sybil floods, but **MUST NEVER** merge opposite-polarity contradictions.

### 6/7
It's a language-agnostic standard, not a Go silo:
- 5 RFC 2119 specs (`ATNP-0001..0005`)
- Protobuf v3 (`atnp.proto`) + 8 JSON Schemas (Draft 2020-12)
- Deterministic golden vectors verified **51/51 PASS** by an independent zero-dep Python 3 script.

Certify any Rust/TS/Py/Go node in 30s.

### 7/7
We treat ATNP/0.1 as a falsifiable instrument—6 open hypotheses (Sybil quota tradeoffs, correlated LLM blind spots, verifier sustainability) are published openly alongside the LaTeX preprint (`paper/atnp_paper.tex`).

Read the protocol & try it locally:
- Site: https://xrefft.github.io/attn-trust/
- Repo: https://github.com/xrefft/attn-trust
- Archival DOI: https://doi.org/10.5281/zenodo.25610572

---

## 中文版推文（7 条）

### 1/7
AI 时代，代码越来越便宜，开放协议才是真正的护城河。

今天正式开源 **ATNP/0.1（Attention-as-Trust Network Protocol）** 开放协议标准 + 零外部依赖 Go 1.27 参考节点。

没有中心数据库，没有全局信用分，也没有能删帖封网的单一权威。

https://github.com/xrefft/attn-trust

### 2/7
核心假设很朴素：**注意力即信任，注意力即信用。**

今天你帮一个陌生人解决真实问题，明天另一个陌生人就有可密码学验证的理由认真对待你的提问——哪怕彼此素未谋面，也没有中心平台做背书。

### 3/7
**冷根托管（ATNP-0002）：**
热节点里 **0 个** 持有 12 词根助记词。

离线冷根只签发限时限权的 `DelegationSession`。热私钥泄露时，用带 `effective_at` 时间边界的 `RevocationSession` 吊销：边界之前的历史贡献继续有效，之后的签名全网拒收。

### 4/7
**零外部依赖 + 实装抗量子加密：**
参考节点纯 Go 1.27 标准库实现：
- Ed25519 签名 + SHA-384 内容寻址
- **NIST FIPS 203 ML-KEM-768**（`crypto/mlkem`）
- AES-256-GCM 选择性披露信封
- 内嵌离线 Web Studio 与 5 节点 HTTP P2P 实验网（零外部 CDN）

### 5/7
**没有审核员，如何防刷屏又保护反例？（ATNP-0003）**
- **硬双上限每日配额**：条数 + 字节数双控，推拉响应方同扣，群发按接收者乘算，并保留受保护的纠错额度
- **烧 LLM Token 前本地预筛**：折叠水军同义复读，但**绝对禁止合并观点极性相反的反例**

### 6/7
不绑死任何语言，开箱可互操作：
- 5 份 RFC 2119 规范（`ATNP-0001..0005`）
- Protobuf v3（`atnp.proto`）+ 8 份 JSON Schema 2020-12
- 独立零依赖 Python 3 黄金向量校验 **51/51 PASS**

用 Rust / TypeScript / Python / Go 实现节点，30 秒就能跑官方一致性认证。

### 7/7
我们把 ATNP/0.1 当作一台可证伪的实验仪器，而非终局答案——6 项尚未验证的开放假设（女巫配额边界、同源大模型盲区、求证激励可持续性等）已与 LaTeX 预印本（`paper/atnp_paper.tex`）一并公开。

欢迎拆台与提交第三方实现：
- 协议主页：https://xrefft.github.io/attn-trust/
- GitHub：https://github.com/xrefft/attn-trust
- CERN Zenodo 永久 DOI：https://doi.org/10.5281/zenodo.25610572
