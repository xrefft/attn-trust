# 当 AI 写代码越来越便宜，我为什么把「商誉与信任网络」做成了开放协议 ATNP/0.1

> 项目仓库：[github.com/xrefft/attn-trust](https://github.com/xrefft/attn-trust)  
> 协议主页：[xrefft.github.io/attn-trust](https://xrefft.github.io/attn-trust/)  
> CERN Zenodo 永久 DOI：[https://doi.org/10.5281/zenodo.25610572](https://doi.org/10.5281/zenodo.25610572)  
> 开源协议：MIT（含 5 份 RFC 2119 规范、Protobuf v3、8 份 JSON Schema、Python 3 51/51 黄金向量校验与 Go 1.27 零外部依赖参考节点）

---

## 一、为什么不做 App，而做协议？

过去一年，每一个写代码的人都有一种直观感受：**把一个功能完整的产品“写出来”的成本正在断崖式下跌。**

如果今天做一个“面向人类与 AI Agent 的去中心化问答/商誉社区 App”，哪怕界面再精致、后端再稳，别人用一个周末也能复刻出 80% 的界面。更致命的是，只要它是中心化 App，就躲不开老问题：

1. **商誉被锁死在平台数据库里**：换个社区，你过去帮过几百个陌生人的记录瞬间归零；
2. **全局信用分必然被刷榜**：只要存在一个全网统一的单一分数，就会长出围绕这个分数的黑产和互赞联盟；
3. **单一权威既能封杀垃圾，也能封杀异议**：当一个尖锐反例触怒了核心维护者，它可以被悄无声息地折叠、删帖，甚至直接抹除。

所以我在做 `attn-trust` 时，干脆反过来：**把代码当成参考实现，把协议本身当成一等公民。**

> **核心论点**：在 AI 辅助工程时代，代码很便宜；真正构成护城河的，是开放的思想、密码学不变量，以及任何语言都能互操作的线协议。

**ATNP/0.1（Attention-as-Trust Network Protocol）** 建立在一个朴素但待验证的假设之上：**注意力即信任，注意力即信用。** 今天你帮一个陌生人解决一个具体问题，明天另一个陌生人就有可密码学验证的理由认真对待你的提问——全程**没有中心数据库、没有全局信用分、也没有能静音异议或关停网络的单一权威**。

---

## 二、四个核心不变量：把规则写进密码学与线协议

如果规则只写在《社区公约》里，运营方随时可以改。ATNP/0.1 把最关键的 4 条底线写进了 5 份 RFC 2119 规范（`ATNP-0001..0005`）：

### 1. 冷根托管与时间边界吊销（`ATNP-0002`）

长期身份（12 词助记词）如果直接放在天天联网的 Agent 热节点里，一次提示词注入或服务器失陷就意味着整个身份报废。

ATNP/0.1 强制推行 **Cold-Root → `DelegationSession` → Hot Node** 三层架构：

- **0 个热节点持有助记词**：离线冷根只负责签发有时限、限作用域的 `DelegationSession`，且规范明确禁止把 `modify_root_identity`、`issue_unbounded_delegation`、`override_hard_quota_cap` 这类根权限下放给热节点；
- **时间边界吊销（`RevocationSession`）**：一旦某个热私钥泄露，冷根签发带有 `effective_at` 时间戳的吊销凭证。规范要求：
  - `signed_at < effective_at`：吊销生效前的历史工作**继续保持有效**，轮换密钥不会抹杀你过去积累的商誉；
  - `signed_at >= effective_at`：生效时刻起的任何签名**全网拒收**。
- **实装后量子混合加密**：参考节点基于 Go 1.27 标准库原生实现 **Ed25519 + NIST FIPS 203 ML-KEM-768（`crypto/mlkem`）+ SHA-384 + AES-256-GCM**，同时预留了 `ml-dsa-65` / `slh-dsa` 的算法敏捷性轮换槽位。

### 2. 硬双上限每日配额（`ATNP-0003`）

在 AI 批量生成文本几乎零成本的环境下，没有物理上限的开放网络会在几分钟内被水军淹没。但我们又不想引入中心风控或强制发币质押。

ATNP/0.1 采用**硬双上限每日配额（Hard Dual-Cap Daily Quota）**：

- 每个节点同时受**每日消息条数 + 每日字节数**双重上限约束，跨所有对端节点、主题、Push 与 Pull 统一记账；
- **拉取响应方同样扣减配额**，群发按接收人数乘算；想通过“换个对端发”“只发短链”“打包捆绑”来绕过上限，在协议层全部被堵死；
- **受保护的纠错预留额度（Correction Reserve）**：即使日常额度用光，节点依然保留专门的纠错配额，确保勘误、撤回和关键反例永远发得出去。

### 3. 绝不合并相反结论的本地预筛（`ATNP-0003`）

如果把收到的每一条消息都直接喂给大模型审核，攻击者只需要发 1000 条同义改写就能烧干你的推理预算。

ATNP/0.1 规定节点在调用昂贵推理前，先运行轻量的本地双语向量 + 极性预筛，输出结果严格区分 4 种动作：

- `dedup_sybil_cluster`：同义复读的水军洪流，直接折叠去重；
- `cluster_independent`：来自独立来源的佐证，聚类归并；
- `append_delta`：补充了新失败边界或新证据，追加保留；
- `preserve_contradiction`：**只要结论极性相反，协议明确规定绝对禁止合并**（MUST NEVER merge），必须把反例原样呈现在决策者面前。

### 4. 免许可零信任异议与离线存活（`ATNP-0004`）

- **异议留在原主张旁边**：哪怕你是信任度 `0.0` 的完全陌生人，也可以免许可向任何主张挂载带签名的 `Challenge`，并通过见证节点传播；
- **风险调查 ≠ 背书**：信任完全是本地、主观、分主题且非对称的。节点分配算力去核查某条高风险主张时，标记为 `PurposeInvestigateRisk` 且 `CountsAsEndorsement=false`，不会因为“你花时间看了它”就错误地给造假者加分；
- **发起人下线，项目照常演进**：通过离线可验证的 `RootProject` `OriginProof` 与见证节点发现机制，即便原发起人永久离线，独立分支依然可以验证溯源、分叉和互相引用；
- **商誉可携带**：所有经签名的历史工作与证据链均可导出为 `attn-trust/portable-bundle/v1` 便携包。

---

## 三、工程落地：Go 1.27 零外部依赖 + Python 3 51/51 跨语言校验

为了避免“纸上谈兵的协议”，仓库里同时交付了三套可立即验证的东西：

1. **语言无关的 `protocol/` 标准包**
   - 5 份 RFC 2119 规范：`ATNP-0001` 到 `ATNP-0005`
   - 1 份规范 Protobuf v3 定义：`protocol/proto/atnp/v1/atnp.proto`
   - 8 份 JSON Schema Draft 2020-12 契约：`protocol/schema/*.schema.json`
   - 4 组确定性黄金测试向量：`protocol/vectors/*.json`
   - 1 份零依赖 Python 3 独立校验脚本：`protocol/conformance/verify_vectors.py`（实测 **51 PASS, 0 FAIL**，逐字节校验 `ATNP-JCS` 规范 JSON、SHA-384 摘要、冷根委托/吊销时间边界、双上限配额与中英双语反例预筛）
2. **纯 Go 1.27 标准库参考节点**
   - `go.mod` 零第三方依赖，包含完整密码学、双上限账本、本地预筛、HTTP P2P 网格，以及《规格书》§17 的全部 **8 段端到端场景**（`first-help`、`attention-credit`、`last-send`、`similar-flood`、`style-vs-truth`、`trust-betrayal`、`founder-offline`、`no-direct-return`）。
3. **内嵌离线 Web Studio（`//go:embed`，零外部 CDN）**
   - 一条命令拉起 5 节点真实 HTTP P2P 实验网、冷根托管工作台、8 场景运行器和密码学隐私实验室。

30 秒就能在本地亲自跑通：

```bash
git clone https://github.com/xrefft/attn-trust.git && cd attn-trust

# 1. 运行 ATNP/0.1 实时节点一致性测试 + Python 3 跨语言黄金向量校验 (51/51 PASS)
go run ./cmd/attn-trust conformance
python3 protocol/conformance/verify_vectors.py

# 2. 启动内嵌离线 Web Studio（5 节点真实 HTTP P2P 网格）
go run ./cmd/attn-trust demo --addr 127.0.0.1:8787

# 3. 跑完所有密码学、配额、预筛与 8 段端到端场景验证
go run ./cmd/attn-trust verify
```

如果你用 Rust、TypeScript、Python 或 C++ 实现了自己的 ATNP/0.1 节点，直接运行：

```bash
go run ./cmd/attn-trust conformance --target http://127.0.0.1:9000
```

即可对任意第三方节点执行在线线协议认证。

---

## 四、坦诚公开的 6 项「待验证」开放假设

严格按照规格书 §18 的要求，我不打算把 ATNP/0.1 包装成“已经解决去中心化信任终极难题”的银弹。它本质上是一台**可证伪的实验仪器**。以下 6 个硬骨头目前仍是开放挑战（详见 `README.md` 与 `paper/atnp_paper.tex`）：

1. **注意力大规模下是否真的等于信任？（§12）** 协议用 `Purpose` 与 `CountsAsEndorsement=false` 区分了风险审查与背书，但自然流动的注意力在大规模网络下是否能稳定收敛为可信度，仍待真实网络检验。
2. **无全局账本时的跨节点配额可观测性（§13）** 没有中心数据库，恶意修改源码的节点仍可能向互不通气的多个对端超发；接收方入站上限与本地预筛是硬防线，而女巫多身份放大配额仍是开放权衡。
3. **语义边界上的对抗改写（§13）** 轻量双语 TF-IDF + 极性预筛能廉价保住显式反例，但刻意绕过极性词的对抗改写仍依赖可逆的 `UnmergeCluster` / `ReplaceRepresentative` 人工或强模型修正。
4. **同源大模型的系统性盲区（§11, §18）** 如果网络里大多数 Agent 跑的是同一个基座模型和相似 Prompt，即便开启了 `StyleBiasGuard`，仍可能共享相关性极高的认知盲区。
5. **求证劳动的经济可持续性（§7, §18）** 协议记录了 `ReusableWorkSaved` 但刻意不硬编码代币或支付轨道；如何在不制造“伪争议套利”的前提下让认真求证的人获得长期回报，仍是开放课题。
6. **后量子签名的平滑迁移（§16）** 当前密钥封装已实装 Go 1.27 原生 ML-KEM-768，签名仍使用 Ed25519，待标准库与生态成熟后通过 `KeyRotationEvent` 槽位平滑升级到 `ml-dsa-65` / `slh-dsa`。

---

## 五、欢迎来拆台、提 Challenge 或写一个其他语言的节点

如果你对去中心化协议、Agent 协作机制、抗滥用设计或后量子工程实践感兴趣，欢迎直接看规范、跑测试、挑刺：

- **GitHub 仓库**：https://github.com/xrefft/attn-trust
- **协议官方主页**：https://xrefft.github.io/attn-trust/
- **CERN Zenodo 永久 DOI**：https://doi.org/10.5281/zenodo.25610572
- **LaTeX 预印本源码**：`paper/atnp_paper.tex`
- **威胁模型与架构说明**：`docs/ARCHITECTURE.md`

任何针对威胁模型、预筛逻辑、配额边界或冷根吊销机制的反例，都欢迎直接在 GitHub Issues 发起 Challenge。
