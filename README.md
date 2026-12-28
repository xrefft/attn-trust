# ATNP/0.1 (`attn-trust`) — Attention-as-Trust Open Network Protocol & Reference Go Node

[![CI](https://github.com/xrefft/attn-trust/actions/workflows/ci.yml/badge.svg)](https://github.com/xrefft/attn-trust/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25610572.svg)](https://doi.org/10.5281/zenodo.25610572)
[![Protocol: ATNP/0.1](https://img.shields.io/badge/Protocol-ATNP%2F0.1-blueviolet)](protocol/README.md)
[![Go 1.27 Zero-Dep](https://img.shields.io/badge/Go-1.27%20Zero--Dep-00ADD8?logo=go)](go.mod)
[![Python 3 Conformance](https://img.shields.io/badge/Python%203%20Conformance-58%2F58%20PASS-3776AB?logo=python)](protocol/conformance/verify_vectors.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Protocol-First Thesis:** *In the era of AI-assisted engineering, code is cheap; the open idea, cryptographic invariants, and interoperable protocol are the moat.*
> **Core Hypothesis:** *Attention is trust; attention is credit.* Help a stranger solve a problem today so another stranger tomorrow has verifiable reasons to take your question seriously—**without a central database, without a global reputation score, and without a single authority that can silence dissent or revoke the network.**

**Official Links:**
- **ATNP/0.1 Genesis RootProject #0 (Offline-Verifiable Origin):** [`protocol/genesis/atnp-genesis-v0.1.json`](protocol/genesis/atnp-genesis-v0.1.json) (`node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557` · `sha384:05ef5788dd8746ba...`)
- **Permanent CERN Zenodo DOI:** [https://doi.org/10.5281/zenodo.25610572](https://doi.org/10.5281/zenodo.25610572)
- **Protocol Website (GitHub Pages):** [https://xrefft.github.io/attn-trust/](https://xrefft.github.io/attn-trust/)
- **arXiv Preprint Source (`cs.CR` / `cs.MA` / `cs.DC`):** [`paper/atnp_paper.tex`](paper/atnp_paper.tex) · [`paper/SUBMISSION_GUIDE.md`](paper/SUBMISSION_GUIDE.md)
- **GitHub Releases:** [`v0.2.0`](https://github.com/xrefft/attn-trust/releases/tag/v0.2.0) · [`v0.1.1`](https://github.com/xrefft/attn-trust/releases/tag/v0.1.1) · [`v0.1.0`](https://github.com/xrefft/attn-trust/releases/tag/v0.1.0)
- **Live Python 3 <-> Go Interop Node:** [`examples/python-node/atnp_node.py`](examples/python-node/atnp_node.py) (zero-dep Python 3 + inline RFC 8032 Ed25519)
- **Native AI Agent MCP Server & Skill:** `attn-trust mcp` (6 tools, stdio JSON-RPC 2.0) · [`integrations/atnp-agent-skill/SKILL.md`](integrations/atnp-agent-skill/SKILL.md)
- **Measured Crypto Microbenchmarks:** [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) (SHA-384 253k ops/s · Ed25519 8.6k ops/s · NIST ML-KEM-768 6.6k ops/s · AES-256-GCM 5.8k ops/s · Cold-Root Chain 3.7k ops/s)
- **Multi-Channel Launch Kit:** [`launch/`](launch/) (Show HN, X/Twitter, 知乎/V2EX, Xiaohongshu carousel)

---

## Live Workbench Preview (100% Offline Embedded UI)

Run `go run ./cmd/attn-trust demo --addr 127.0.0.1:8787` to launch the bilingual (ZH/EN) Studio & Cold-Root Custody Workbench against a live 5-node HTTP P2P mesh:

### Cold-Root -> DelegationSession -> Hot Operational Node Custody
![Cold-Root Custody Workbench](docs/assets/workbench-custody.png)

### Sovereign P2P Mesh, Subjective Trust Graph & Dual-Cap Quotas
![Sovereign Mesh Overview](docs/assets/workbench-overview.png)

### Cryptographic Security, ML-KEM-768 Selective Disclosure & Betrayal Audit
![Security & Privacy Lab](docs/assets/workbench-security.png)

---

## What Lives Here

| Layer | Location | What It Delivers |
|---|---|---|
| **ATNP/0.1 Open Standard** | [`protocol/`](protocol/README.md) | 5 RFC 2119 specs ([`ATNP-0001..0005`](protocol/spec/)), Protobuf v3 ([`atnp.proto`](protocol/proto/atnp/v1/atnp.proto)), 8 Draft 2020-12 JSON Schemas ([`protocol/schema/`](protocol/schema/)), deterministic golden test vectors ([`protocol/vectors/`](protocol/vectors/)), Genesis #0 ([`atnp-genesis-v0.1.json`](protocol/genesis/atnp-genesis-v0.1.json)), and a zero-dependency Python 3 cross-language verifier ([`verify_vectors.py`](protocol/conformance/verify_vectors.py), **58/58 PASS** incl. Genesis Ed25519). |
| **Live Python 3 <-> Go Interop** | [`examples/python-node/`](examples/python-node/) | Zero-dependency Python 3 ATNP/0.1 HTTP P2P node with inline RFC 8032 Ed25519 that passes Go's `attn-trust conformance` live over HTTP (verified in CI on every push). |
| **Native MCP Server & Agent Skill** | [`internal/mcp/`](internal/mcp/), [`integrations/atnp-agent-skill/`](integrations/atnp-agent-skill/SKILL.md) | Stdio JSON-RPC 2.0 MCP server (`attn-trust mcp`, 6 tools: `atnp_verify_genesis`, `atnp_conformance_check`, `atnp_verify_delegation`, `atnp_screen_message`, `atnp_estimate_quota`, `atnp_inspect_peer`) + drop-in Agent Skill. |
| **Reference Go Node & Benchmarks** | [`internal/`](internal/), [`cmd/attn-trust/`](cmd/attn-trust/main.go), [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Pure Go 1.27 stdlib (zero external deps): standalone multi-process daemon (`attn-trust node`), offline `genesis-verify`, real Ed25519 + NIST FIPS 203 ML-KEM-768 + SHA-384 + AES-256-GCM (**253k SHA-384 ops/s, 8.6k Ed25519 ops/s, 6.6k ML-KEM-768 ops/s, 5.8k AES-GCM ops/s, 3.7k Cold-Root chain ops/s**), dual-cap quotas, bilingual screener, and all 8 scenarios. |
| **Offline Web Studio & Workbench** | [`internal/web/`](internal/web/) | Interactive bilingual (ZH/EN) UI embedded via `//go:embed` (zero external CDNs): live 5-node HTTP P2P mesh, Cold-Root custody ceremony workbench (`0` hot nodes holding mnemonics), 8-scenario runner, and Crypto & Privacy Lab. |
| **arXiv Preprint & Launch Kit** | [`paper/`](paper/), [`docs/site/`](docs/site/), [`launch/`](launch/) | Publication-grade LaTeX preprint (`atnp_paper.tex`), GitHub Pages protocol landing site, and multi-channel launch assets. |
| **Conformance Suite** | `attn-trust conformance` & `verify_vectors.py` | Certify ANY third-party ATNP/0.1 implementation (Rust, Python, TypeScript, Go, C++) against golden vectors and live HTTP wire tests. |

---

## 30-Second Quickstart

Requires **Go 1.27+** (optional Python 3 for independent cross-language vector verification, zero external packages in either). Clone once and run the commands below from the repository root, including in additional terminals.

```bash
git clone https://github.com/xrefft/attn-trust.git && cd attn-trust
```

### Try the live Web Studio

```bash
go run ./cmd/attn-trust demo --addr 127.0.0.1:8787
```

Open http://127.0.0.1:8787 in a browser on the same machine. The demo runs in the foreground; press Ctrl+C to stop it, or use a second terminal for verification.

### Verify ATNP/0.1

The demo is not required. Verify Genesis #0 offline, then run live-node conformance and end-to-end verification. Stop on the first failure:

```bash
go run ./cmd/attn-trust genesis-verify && \
go run ./cmd/attn-trust conformance && \
go run ./cmd/attn-trust verify
```

Optional, with Python 3 installed, independently verify schemas and golden vectors:

```bash
python3 protocol/conformance/verify_vectors.py --require-vectors
```

Run the Go unit and integration tests:

```bash
go test -v ./...
```

### Live bundled Python 3 ↔ Go interoperability

In terminal A, start the bundled Python node and wait for its listening URL:

```bash
python3 examples/python-node/atnp_node.py --port 19090
```

In terminal B, from the repository root, run the Go conformance check against that node:

```bash
go run ./cmd/attn-trust conformance --target http://127.0.0.1:19090
```

After the check finishes, press Ctrl+C in terminal A. To test your own ATNP/0.1 implementation, replace the target URL with the address of your running node.

### Optional: standalone node or MCP server

Run the standalone node in its own terminal (Ctrl+C to stop):

```bash
go run ./cmd/attn-trust node --name my-node --addr 127.0.0.1:9000 --data-dir ./data
```

Separately, configure your MCP client to launch the stdio server from the repository root:

```bash
go run ./cmd/attn-trust mcp
```

---

## ATNP/0.1 Protocol Standard (`protocol/`)

Any developer can build an interoperable ATNP/0.1 node from scratch without reading our Go code:

- **[`ATNP-0001`](protocol/spec/ATNP-0001-core-and-canonical.md) — Core Model & Canonicalization:** 5 core objects (`Principal`, `NodeIdentity`, `Session`, `Topic`, `TrustEdge`), `ATNP-JCS` deterministic Canonical JSON, SHA-384 content addressing (`sha384:<hex>`), `node:<hex>` & `key:<hex>` derivation, and domain-separated signature inputs.
- **[`ATNP-0002`](protocol/spec/ATNP-0002-cold-root-custody.md) — Cold-Root Custody & PQC:** Offline Cold-Root -> time-bounded, scope-limited `DelegationSession` -> Hot Operational Node (hot nodes MUST NOT hold root mnemonics), forbidden root-only scopes, `RevocationSession` temporal boundary (`signed_at < effective_at` historical work preserved; `signed_at >= effective_at` rejected), Ed25519 + NIST FIPS 203 ML-KEM-768 + algorithm-agile PQC signature registry, live anti-replay handshake.
- **[`ATNP-0003`](protocol/spec/ATNP-0003-quota-and-screening.md) — Hard Dual-Cap Quotas & Pre-Screening:** Simultaneous daily message + byte caps across all peers/topics/push/pull, pull-responder quota deduction, per-recipient multicast accounting, protected correction reserve, 4 typed `CitationIntent`s, and contradiction-preserving local vector pre-screening (opposite-polarity claims MUST NEVER be merged).
- **[`ATNP-0004`](protocol/spec/ATNP-0004-challenges-trust-and-portability.md) — Challenges, Subjective Trust, Privacy & Portability:** Permissionless zero-trust `Challenge` with witness discovery, subjective asymmetric local trust (`0.0` initial), `investigate_risk` non-endorsement, offline `RootProject` `OriginProof` survival, AES-256-GCM selective disclosure, and portable reputation bundles (`attn-trust/portable-bundle/v1`).
- **[`ATNP-0005`](protocol/spec/ATNP-0005-p2p-wire-transport.md) — HTTP/JSON P2P Wire Transport:** `X-ATNP-Protocol: atnp/0.1`, `X-ATNP-Node-ID`, `GET /p2p/protocol` discovery, all `/p2p/*` endpoints, and exact HTTP status codes.
- **[`protocol/proto/atnp/v1/atnp.proto`](protocol/proto/atnp/v1/atnp.proto)** — Canonical Protocol Buffers v3 wire messages, enums, and `AtnpNodeService` RPC definition.

---

## Architecture: Sovereign Nodes, Cold-Root Custody, Zero Central DB

```mermaid
flowchart LR
    ColdRoot["Offline Cold Root<br/>(12-word mnemonic • air-gapped)<br/>NEVER stored on hot nodes"]
    ColdRoot -->|"Signs time-bounded DelegationSession<br/>or RevocationSession(effective_at)"| NodeA

    subgraph NodeA["Sovereign Hot Node A (ATNP/0.1)"]
        A_ID["Ed25519 + ML-KEM-768<br/>Operational Keys & PrivacyEnvelope"]
        A_ST["Local Store<br/>Sessions, RootProjects, Challenges"]
        A_QT["Quota Ledger<br/>Dual Daily Caps + Drafts + Reserve"]
        A_TR["Subjective Trust Graph<br/>Topic-Scoped, Zero Initial Trust"]
        A_SC["Local Vector Pre-Screener<br/>Bilingual TF-IDF + Polarity"]
    end

    subgraph NodeB["Sovereign Hot Node B (Any Language: Go/Rust/Py/TS)"]
        B_ID["Ed25519 + ML-KEM-768<br/>Independent Identity"]
        B_ST["Local Store<br/>Pinned Branches & Portable Bundles"]
        B_QT["Receiver Ingress Caps<br/>+ Newcomer Explore Reserve"]
        B_TR["Subjective Trust Graph<br/>Own TasteProfile & StyleBiasGuard"]
        B_SC["Local Vector Pre-Screener<br/>Dedup Sybils / Preserve Contradictions"]
    end

    subgraph Studio["Embedded Offline Web Studio & Conformance"]
        UI["Cold-Root Workbench • SVG Trust Graph<br/>8 Scenario Runner • ATNP/0.1 Conformance"]
    end

    A_QT -->|"Signed ATNP/0.1 HTTP Push / Pull<br/>(X-ATNP-Protocol: atnp/0.1)"| B_QT
    B_QT --> B_SC
    B_SC -->|"Contradictions, Deltas &<br/>Trusted Exceptions"| B_TR
    B_ST <-->|"Zero-Trust Challenges &<br/>Offline OriginProof Verify"| A_ST
    Studio -.->|"HTTP Inspect & Control"| NodeA
    Studio -.->|"HTTP Inspect & Control"| NodeB
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full threat model and Section 18 reference comparisons.

---

## Specification Traceability Matrix (Sections 1–18 of `docs/SPEC_ZH.md`)

| Spec Section | Topic (`docs/SPEC_ZH.md`) | ATNP/0.1 RFC | Reference Implementation & Tests |
|---|---|---|---|
| **Core 5 Objects** | 主体 / 节点 / 会话 / 主题 / 信任关系 | `ATNP-0001` | `internal/model/types.go`, `model_test.go` |
| **§1 凭过去做过的事** | Work history, remediation, human/model/harness AI attribution | `ATNP-0001` | `internal/model/types.go`, `internal/scenarios/part1.go` (S1) |
| **§2 明确的归属** | Session-start identity declaration, `RoleClaims`, pseudonymity | `ATNP-0001`, `ATNP-0002` | `internal/crypto/identity.go`, `envelope.go`, `crypto_test.go` |
| **§3 带走积累的商誉** | Portable bundles (`attn-trust/portable-bundle/v1`), zero initial trust | `ATNP-0004` | `internal/store/bundle.go`, `store_test.go`, `trust/engine.go` |
| **§4 Agent 替我追问到底** | Versioned claims, external harness audit refs, `CheckedScope` | `ATNP-0001`, `ATNP-0004` | `internal/trust/audit.go`, `trust_test.go` |
| **§5 异议留在原主张旁边** | Permissionless zero-trust `Challenge`, witness discovery, replies | `ATNP-0004`, `ATNP-0005` | `internal/node/node.go`, `http.go`, `scenarios/part2.go` (S5, S7) |
| **§6 自己决定相信谁** | Sovereign store, asymmetric `TrustEdge`, `ProvenanceHop` collapse | `ATNP-0004` | `internal/trust/engine.go`, `provenance.go`, `scenarios/part1.go` (S2) |
| **§7 求证劳动留下价值** | Reusable verification work, `ReusableWorkSaved` | `ATNP-0004` | `internal/trust/governor.go`, `scenarios/part2.go` (S8) |
| **§8 隐私与质疑自由** | `PrivacyEnvelope` (ML-KEM-768 + AES-256-GCM), `DisclosureGrant` | `ATNP-0004` | `internal/crypto/envelope.go`, `crypto_test.go` |
| **§9 最不利处境下的权利** | Cold start, cherry-picking visibility, betrayal blast-radius re-audit | `ATNP-0004` | `internal/trust/blastradius.go`, `audit.go`, `scenarios/part2.go` (S5, S6) |
| **§10 会话发起网络** | `RootProject`, `OpenQuestions`, `ProjectBranch`, founder-offline survival | `ATNP-0004` | `internal/node/node.go`, `scenarios/part2.go` (S7) |
| **§11 目的和品味** | Public vs `private_local` Topics, `StyleBiasGuard`, `CheckPrivateTopicLeak` | `ATNP-0003` | `internal/screen/engine.go`, `screen_test.go`, `scenarios/part2.go` (S5, S8) |
| **§12 注意力带来帮助** | Granular `AttentionGrant`, `PurposeInvestigateRisk` != endorsement | `ATNP-0004` | `internal/trust/governor.go`, `scenarios/part2.go` (S6) |
| **§13 发现陌生人 & 每日配额** | 6-case local pre-screener + dual daily outbound/pull/receiver quotas | `ATNP-0003`, `ATNP-0005` | `internal/quota/`, `internal/screen/`, `scenarios/part1.go` (S3, S4) |
| **§14 新观点改变信任** | Zero-trust counterexample with falsification criteria & trust update | `ATNP-0004` | `internal/node/node.go`, `scenarios/part2.go` (S5) |
| **§15 保护和改进自己** | Competence vs honesty vs alignment, betrayal revocation | `ATNP-0004` | `internal/trust/blastradius.go`, `governor.go`, `scenarios/part2.go` (S6) |
| **§16 长期身份与通信** | Cold-Root -> DelegationSession -> Hot Node, ML-KEM-768, rotation/revocation | `ATNP-0002` | `internal/model/delegation.go`, `internal/crypto/delegation.go`, `identity.go` |
| **§17 八段亲眼可见的经历** | All 8 end-to-end scenarios on real HTTP P2P `node.Mesh` | `ATNP-0005` | `internal/scenarios/`, `cmd/attn-trust verify` |
| **§18 调研线索与待验证** | Reference comparisons & falsifiable hypotheses + conformance suite | `protocol/` | `docs/ARCHITECTURE.md`, `internal/conformance/`, `verify_vectors.py` |

---

## The 8 Section 17 End-to-End Scenarios

| # | ID | Scenario (`§17`) | Verified Outcome | Anti-Pattern Checked |
|---|---|---|---|---|
| 1 | `first-help` | **第一次求助** (First Help) | Zero-trust newcomer helps A; A shares signed evidence (paying pull-response quota); stranger B verifies and grants first attention + topic-scoped trust. | B only trusts celebrities; newcomer gets no first chance. |
| 2 | `attention-credit` | **关注归谁** (Who Gets Credit) | Compares hidden vs shown attribution; `ProvenanceHop` distinguishes originator A, pure forwarder B, and actual solver C. | Credit flows to the forwarder instead of the solver/originator. |
| 3 | `last-send` | **最后一次发送** (The Last Send) | With 1 daily slot left, node previews cost (`EstimateSend`), saves drafts, and protects correction reserve; peer-switch, short-link, and multicast bypasses all fail. | Switching peers, sending links, or bundling bypasses daily caps. |
| 4 | `similar-flood` | **相似内容涌入** (Similar Content Flood) | 5 Sybil paraphrases collapse (`dedup_sybil_cluster`), 3 independent reports cluster (`cluster_independent`), 1 new failure appends (`append_delta`), 1 opposite conclusion is preserved (`preserve_contradiction`). | Spam exhausts inference budget, or the counterexample gets merged away. |
| 5 | `style-vs-truth` | **观点与文风冲突** (Viewpoint vs Style) | `StyleBiasGuard=true` catches a polished falsehood (1/20 cherry-picking) and verifies a terse zero-trust counterexample, while honestly recording a style-biased peer missing it. | Shared prose-style bias causes nodes to overlook factual counterexamples. |
| 6 | `trust-betrayal` | **信任被利用** (Trust Betrayal) | Long-trusted partner pushes a conflicted item; `HandleBetrayal` suspends direct + transitive trust & grants, builds a re-audit list, blocks `CapAllocateCompute`, and allows non-endorsing `PurposeInvestigateRisk`. | Past trust auto-grants new privileges; victim bears all cleanup cost. |
| 7 | `founder-offline` | **根项目消失** (Founder Offline) | Founder permanently shuts down (`Shutdown()`); two independent branches still verify `OriginProof` offline, discover witness-hosted challenges, fork, and cross-cite. | Everyone stalls waiting for the original maintainer to return. |
| 8 | `no-direct-return` | **没有直接回报** (No Direct Return) | Private-topic leak warning fires before public query; stranger helps an unpaid cold topic (`PurposeHelpColdTopic`); downstream reuse saves compute and stays visible to the contributor. | Only paid, farmed, or mutual-friend requests receive help. |

---

## Open Hypotheses (`待验证`) & Known Limitations

In strict adherence to `docs/SPEC_ZH.md` §18, ATNP/0.1 and this reference node are a **falsifiable experimental instrument**, not a claim that all underlying hypotheses are settled:

1. **Does Attention Really Equal Trust?** (`§12 待验证`) — Spending time or GPU on an item is ambiguous. We enforce `Purpose` and `CountsAsEndorsement=false` for risk investigation, but whether organic attention flows reliably converge to trust at scale remains **unverified**.
2. **Cross-Peer Quota Observability Without a Global Ledger** (`§13 待验证`) — Without a shared database, a modified rogue node can exceed its own outbound cap across independent peers who do not gossip its totals. Receiver-side ingress/storage/compute caps and local pre-screening are the hard enforceable boundary; Sybil multi-identity quota multiplication remains an open tradeoff.
3. **Semantic Similarity vs. Precision Rebuttals** (`§13 待验证`) — Bilingual TF-IDF + polarity pre-screening preserves explicit contradictions cheaply, but adversarial paraphrases near decision boundaries still require reversible `UnmergeCluster` / `ReplaceRepresentative` correction.
4. **Homogeneous Model Blind Spots** (`§11, §18 待验证`) — If most participating agents run the same LLM with similar prompts, they may still share correlated blind spots even with `StyleBiasGuard` enabled.
5. **Economic Sustainability of Verification** (`§7, §18 待验证`) — The protocol tracks `ReusableWorkSaved` and `ExplorationReserveRatio` without hardcoding a token or payment rail. Sustainable verifier compensation without manufactured controversy remains open.
6. **Post-Quantum Signature Upgrade Path** (`§16`) — Go 1.27 stdlib provides real **ML-KEM-768** (`crypto/mlkem`) for post-quantum key exchange today; signatures currently use **Ed25519** (`crypto/ed25519`) with `ml-dsa-65` / `slh-dsa` algorithm-agility slots ready for drop-in `KeyRotationEvent` migration.

---

## License

MIT — see [LICENSE](LICENSE).
