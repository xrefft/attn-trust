# attn-trust — Attention-as-Trust (商誉与信任网络 MVP)

[![CI](https://github.com/xrefft/attn-trust/actions/workflows/ci.yml/badge.svg)](https://github.com/xrefft/attn-trust/actions/workflows/ci.yml)
[![Go 1.27 Stdlib Only](https://img.shields.io/badge/Go-1.27%20stdlib%20only-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Thesis (hypothesis under test):** *Attention is trust; attention is credit.*
> Help a stranger solve a problem today so that another stranger tomorrow has verifiable reasons to take your question seriously—**without a central database, without a global reputation score, and without a single authority that can silence dissent or revoke the network.**

`attn-trust` is a complete, runnable, **zero-dependency Go 1.27** MVP implementing the full 18-section specification in [`docs/SPEC_ZH.md`](docs/SPEC_ZH.md) and architecture in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Highlights

- **Pure Go 1.27 Standard Library — Zero External Dependencies:** Builds and tests 100% offline with zero third-party packages (`go.mod` has no `require` block).
- **Real Cryptography (No Stubs):**
  - `crypto/ed25519` identity keys, live anti-replay challenge-response handshakes, key rotation chains, and revocation history cutoffs.
  - `crypto/mlkem` (**NIST FIPS 203 ML-KEM-768**) post-quantum key encapsulation.
  - `crypto/sha512` (**SHA-384**) canonical content digests + `crypto/aes` (**AES-256-GCM**) selective-disclosure `PrivacyEnvelope` with time-bounded, revocable `DisclosureGrant` tokens.
- **No Central DB & No Global Trust Score:** Every node runs its own sovereign store, subjective asymmetric topic-scoped trust graph (zero initial trust = `0.0`), local bilingual vector pre-screener, and resource budget.
- **Hard Dual-Cap Daily Propagation Quotas:** Enforces **both** daily message count AND byte volume across all peers, topics, push, and pull responses—closing peer-switching, short-link, multicast, and dedup-refund loopholes—with a protected correction reserve and receiver-side ingress caps.
- **Contradiction-Preserving Local Pre-Screener:** Bilingual (EN + ZH) TF-IDF vector index + polarity/negation analyzer that deduplicates Sybil paraphrases before expensive deep reasoning while **never merging** near-identical texts that reach opposite conclusions.
- **Real Multi-Node HTTP P2P Mesh & Embedded Offline Web Studio:** Spins up real HTTP P2P nodes with an interactive bilingual (ZH/EN) Studio UI embedded via `//go:embed` (zero external CDN links).

---

## 30-Second Quickstart

Requires **Go 1.27+** (no external tools, no npm, no internet needed):

```bash
# 1. Run full verification (Crypto + Quota + Screen + all 8 Section 17 Scenarios)
go run ./cmd/attn-trust verify

# 2. Launch the interactive Web Studio (opens a live 5-node HTTP P2P mesh)
go run ./cmd/attn-trust demo --addr 127.0.0.1:8787
# Then open http://127.0.0.1:8787 in your browser

# 3. Run all 8 Section 17 end-to-end scenarios (add --json for machine-readable report)
go run ./cmd/attn-trust scenarios
go run ./cmd/attn-trust scenarios --json

# 4. Run the full unit & integration test suite
go test -v ./...
```

---

## Architecture: Sovereign Nodes, Zero Central Database

Every node independently stores its own keys, sessions, challenges, local vector index, quota ledger, and subjective trust graph. Nodes communicate directly over signed HTTP P2P endpoints—if a founder or relay goes offline, pinned `RootProject`s and witness-hosted `Challenge`s remain verifiable and forkable.

```mermaid
flowchart LR
    subgraph NodeA["Sovereign Node A (e.g. Originator / Solver)"]
        A_ID["crypto/ed25519 + ML-KEM-768<br/>Identity, Rotation & PrivacyEnvelope"]
        A_ST["Local Store<br/>Sessions, RootProjects, Challenges"]
        A_QT["Quota Ledger<br/>Dual Daily Caps + Drafts + Reserve"]
        A_TR["Subjective Trust Graph<br/>Topic-Scoped, Zero Initial Trust"]
        A_SC["Local Vector Pre-Screener<br/>Bilingual TF-IDF + Polarity"]
    end

    subgraph NodeB["Sovereign Node B (e.g. Stranger / Verifier)"]
        B_ID["crypto/ed25519 + ML-KEM-768<br/>Independent Identity"]
        B_ST["Local Store<br/>Pinned Branches & Portable Bundles"]
        B_QT["Receiver Ingress Caps<br/>+ Newcomer Explore Reserve"]
        B_TR["Subjective Trust Graph<br/>Own TasteProfile & StyleBiasGuard"]
        B_SC["Local Vector Pre-Screener<br/>Dedup Sybils / Preserve Contradictions"]
    end

    subgraph Studio["Embedded Offline Web Studio (internal/web)"]
        UI["Interactive SVG Trust Graph • Dual-Cap Bars<br/>8 Scenario Runner • Crypto & Privacy Lab"]
    end

    A_QT -->|"Signed P2P Push / Pull<br/>(Counts Msgs + Bytes)"| B_QT
    B_QT --> B_SC
    B_SC -->|"Contradictions, Deltas &<br/>Trusted Exceptions"| B_TR
    B_ST <-->|"Zero-Trust Challenges &<br/>Offline OriginProof Verify"| A_ST
    Studio -.->|"HTTP Inspect & Control"| NodeA
    Studio -.->|"HTTP Inspect & Control"| NodeB
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full threat model and Section 18 reference comparisons.

---

## Specification Traceability Matrix (Sections 1–18 of `docs/SPEC_ZH.md`)

| Spec Section | Topic (`docs/SPEC_ZH.md`) | Implementation Packages & Files | Verification Tests |
|---|---|---|---|
| **Core 5 Objects** | 主体 / 节点 / 会话 / 主题 / 信任关系 | `internal/model/types.go` | `internal/model/model_test.go` |
| **§1 凭过去做过的事** | Work history, remediation, human/model/harness AI attribution & uncertainty bounds | `internal/model/types.go` (`Session`, `AIAttribution`, `RemediationRecord`) | `internal/model/model_test.go`, `internal/scenarios/part1.go` (S1) |
| **§2 明确的归属** | Session-start identity declaration, `tasker/authorizer/operator/committer` `RoleClaims`, pseudonymity | `internal/model/types.go`, `internal/crypto/identity.go`, `internal/crypto/envelope.go` | `internal/crypto/crypto_test.go` |
| **§3 带走积累的商誉** | Portable signed history bundles, zero initial trust (`0.0`), surviving platform/endorser departure | `internal/store/bundle.go`, `internal/store/store.go`, `internal/trust/engine.go` | `internal/store/store_test.go`, `internal/trust/trust_test.go` |
| **§4 Agent 替我追问到底** | Versioned claims, external harness audit refs, `AcceptanceRecord.CheckedScope` vs limitations | `internal/model/types.go`, `internal/trust/audit.go` | `internal/trust/trust_test.go`, `internal/scenarios/part1.go` (S1) |
| **§5 异议留在原主张旁边** | Permissionless zero-trust `Challenge` with mandatory `ReviewSessionID`, witness hosting, replies/retractions | `internal/model/types.go`, `internal/node/node.go`, `internal/node/http.go`, `internal/store/store.go` | `internal/node/node_test.go`, `internal/scenarios/part2.go` (S5, S7) |
| **§6 自己决定相信谁** | Per-node sovereign store, asymmetric topic-scoped `TrustEdge`, `ProvenanceHop` (verifier vs relay & shared interest) | `internal/trust/engine.go`, `internal/trust/provenance.go`, `internal/store/store.go` | `internal/trust/trust_test.go`, `internal/scenarios/part1.go` (S2) |
| **§7 求证劳动留下价值** | Reusable verification work, `ReusableWorkSaved`, independent source tracking | `internal/model/types.go`, `internal/trust/governor.go` | `internal/scenarios/part2.go` (S8) |
| **§8 隐私与质疑自由** | `PrivacyEnvelope` (ML-KEM-768 + AES-256-GCM), scoped/expiring/revocable `DisclosureGrant`, `LimitationNotice` | `internal/crypto/envelope.go`, `internal/crypto/identity.go` | `internal/crypto/crypto_test.go`, `internal/web/server_test.go` |
| **§9 最不利处境下的权利** | Cold start, cherry-picking visibility (`ShownAttempts`/`TotalAttempts`), betrayal blast-radius re-audit | `internal/trust/blastradius.go`, `internal/trust/audit.go` | `internal/trust/trust_test.go`, `internal/scenarios/part2.go` (S5, S6) |
| **§10 会话发起网络** | `RootProject` bootstrapped from `Session`, `OpenQuestions`, `SelfChallenges`, `ProjectBranch`, founder-offline survival | `internal/model/types.go`, `internal/node/node.go`, `internal/store/store.go` | `internal/node/node_test.go`, `internal/scenarios/part2.go` (S7) |
| **§11 目的和品味** | Public vs `private_local` Topics, `TasteProfile`, `StyleBiasGuard`, `CheckPrivateTopicLeak` warning | `internal/screen/engine.go`, `internal/model/types.go` | `internal/screen/screen_test.go`, `internal/scenarios/part2.go` (S5, S8) |
| **§12 注意力带来帮助** | Granular `AttentionCapability` grants, `ResourceBudget`, `PurposeInvestigateRisk` != endorsement, separate GPU/helpfulness/judgment views | `internal/trust/governor.go`, `internal/model/types.go` | `internal/trust/trust_test.go`, `internal/scenarios/part2.go` (S6) |
| **§13 发现陌生人 & 每日配额** | 6-case local vector pre-screener + dual daily outbound caps (`MaxMessages` + `MaxBytes`, push+pull, reserve, drafts, receiver ingress caps) | `internal/quota/ledger.go`, `internal/quota/receiver.go`, `internal/screen/engine.go`, `internal/screen/vector.go`, `internal/screen/polarity.go`, `internal/store/prune.go` | `internal/quota/quota_test.go`, `internal/screen/screen_test.go`, `internal/scenarios/part1.go` (S3, S4) |
| **§14 新观点改变信任** | Zero-trust counterexample with falsification criteria & rough-expression help, trust update after verification | `internal/model/types.go`, `internal/node/node.go`, `internal/trust/engine.go` | `internal/scenarios/part2.go` (S5) |
| **§15 保护和改进自己** | Competence vs honesty vs alignment dimensions, betrayal suspension without auto-escalating compute privileges | `internal/trust/blastradius.go`, `internal/trust/governor.go` | `internal/trust/trust_test.go`, `internal/scenarios/part2.go` (S6) |
| **§16 长期身份与通信** | Ed25519 + ML-KEM-768 + SHA-384 + AES-256-GCM, liveness `ChallengeProof`, `KeyRotationEvent`, `Revocation.HistoryCutoffAt`, PQC slots | `internal/crypto/identity.go`, `internal/crypto/envelope.go` | `internal/crypto/crypto_test.go` |
| **§17 八段亲眼可见的经历** | All 8 end-to-end scenarios running on real multi-node HTTP P2P `node.Mesh` | `internal/scenarios/scenarios.go`, `part1.go`, `part2.go`, `internal/node/mesh.go` | `internal/scenarios/scenarios_test.go`, `cmd/attn-trust verify` |
| **§18 调研线索与待验证** | Reference comparisons (Nostr, TrustChain, BOINC/Bittensor, W3C VC/TUF/NIST PQC, arXiv style-bias) & falsifiable hypotheses | `docs/ARCHITECTURE.md`, `internal/web/server.go` (`/api/hypotheses`) | `internal/web/server_test.go` |

---

## The 8 Section 17 End-to-End Scenarios

Every scenario runs on **real, sovereign HTTP P2P nodes** (`internal/node.Mesh`) and explicitly checks both the **expected outcome** and the **anti-pattern that must NOT occur**:

| # | ID | Scenario (`§17`) | Verified Outcome | Anti-Pattern Checked |
|---|---|---|---|---|
| 1 | `first-help` | **第一次求助** (First Help) | Zero-trust newcomer helps A; A shares signed evidence (paying pull-response quota); stranger B verifies and grants first attention + topic-scoped trust. | B only trusts celebrities; newcomer gets no first chance. |
| 2 | `attention-credit` | **关注归谁** (Who Gets Credit) | Compares hidden vs shown attribution; `ProvenanceHop` distinguishes originator A, pure forwarder B, and actual solver C. | Credit flows to the forwarder instead of the solver/originator. |
| 3 | `last-send` | **最后一次发送** (The Last Send) | With 1 daily slot left, node previews cost (`EstimateSend`), saves drafts, and keeps correction reserve intact; peer-switch, short-link, and multicast bypasses all fail with `ErrQuotaExceeded`. | Switching peers, sending links, or bundling bypasses daily caps. |
| 4 | `similar-flood` | **相似内容涌入** (Similar Content Flood) | 5 Sybil paraphrases are collapsed (`dedup_sybil_cluster`, 0 deep-model escalations), 3 independent reports cluster (`cluster_independent`), 1 new failure case appends (`append_delta`), and 1 opposite conclusion is preserved (`preserve_contradiction`). | Spam exhausts inference budget, or the counterexample gets merged away. |
| 5 | `style-vs-truth` | **观点与文风冲突** (Viewpoint vs Style) | `StyleBiasGuard=true` catches a polished falsehood (1/20 cherry-picking) and verifies a terse zero-trust counterexample, while honestly recording a style-biased peer missing it. | Shared prose-style bias causes nodes to overlook factual counterexamples. |
| 6 | `trust-betrayal` | **信任被利用** (Trust Betrayal) | Long-trusted partner pushes a conflicted item; `HandleBetrayal` suspends direct + transitive trust & grants, builds a re-audit list, blocks `CapAllocateCompute`, and allows non-endorsing `PurposeInvestigateRisk`. | Past trust auto-grants new privileges; victim bears all cleanup cost. |
| 7 | `founder-offline` | **根项目消失** (Founder Offline) | Founder permanently shuts down (`Shutdown()`); two independent branches still verify `OriginProof` offline, discover witness-hosted challenges, fork, and cross-cite. | Everyone stalls waiting for the original maintainer to return. |
| 8 | `no-direct-return` | **没有直接回报** (No Direct Return) | Private-topic leak warning fires before public query; stranger helps an unpaid cold topic (`PurposeHelpColdTopic`); downstream reuse saves compute and remains visible to the contributor. | Only paid, farmed, or mutual-friend requests receive help. |

---

## Open Hypotheses (`待验证`) & Known Limitations

In strict adherence to `docs/SPEC_ZH.md` §18, this MVP is a **falsifiable experimental instrument**, not a claim that all underlying hypotheses are settled:

1. **Does Attention Really Equal Trust?** (`§12 待验证`) — Spending time or GPU on an item is ambiguous (valuing the problem vs recommender vs solver vs investigating a scammer). We enforce `Purpose` and `CountsAsEndorsement=false` for risk investigation, but whether organic attention flows reliably converge to trust at scale remains **unverified**.
2. **Cross-Peer Quota Observability Without a Global Ledger** (`§13 待验证`) — Without a shared database, a modified rogue node can exceed its own outbound cap across independent peers who do not gossip its totals. Receiver-side ingress/storage/compute caps (`internal/quota/receiver.go`) and local pre-screening (`internal/screen/`) are the hard enforceable boundary; Sybil multi-identity quota multiplication remains an open tradeoff.
3. **Semantic Similarity vs. Precision Rebuttals** (`§13 待验证`) — Our bilingual TF-IDF + polarity pre-screener preserves explicit contradictions cheaply, but adversarial paraphrases crafted near decision boundaries will still produce false positives/negatives that require manual `UnmergeCluster` / `ReplaceRepresentative` correction.
4. **Homogeneous Model Blind Spots** (`§11, §18 待验证`) — If most real-world agents run the same LLM with similar prompts, they may still share correlated blind spots even with `StyleBiasGuard` enabled.
5. **Economic Sustainability of Verification** (`§7, §18 待验证`) — The MVP tracks `ReusableWorkSaved` and `ExplorationReserveRatio` without hardcoding a token or payment rail. Sustainable verifier compensation that avoids manufactured controversy or bought endorsements remains open.
6. **Post-Quantum Signature Upgrade Path** (`§16`) — Go 1.27 stdlib provides real **ML-KEM-768** (`crypto/mlkem`) for post-quantum key exchange today; signatures currently use **Ed25519** (`crypto/ed25519`) with `AlgMLDSA65` / `AlgSLHDSA` algorithm-agility slots ready for drop-in `KeyRotationEvent` migration once stdlib PQC signatures land.

---

## License

MIT — see [LICENSE](LICENSE).
