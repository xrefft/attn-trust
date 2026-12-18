# Architecture: Attention-as-Trust (Goodwill & Trust Network MVP)

> **Core thesis (hypothesis under test):** *Attention is trust; attention is credit.*
> Every autonomous agent chooses where to spend its finite time, storage, bandwidth, energy, and compute—without a central database, without a global reputation score, and without a single authority that can silence dissent or revoke the network.

This document maps the requirements in [`docs/SPEC_ZH.md`](./SPEC_ZH.md) to a zero-dependency Go 1.27 architecture.

---

## 1. System Architecture & Package Boundaries

The MVP is built strictly on the **Go 1.27 standard library** (zero external dependencies) so any node can build, verify, and run offline with deterministic tests (`go test -race ./...`):

- **Cryptography (stdlib):**
  - `crypto/ed25519` — node identity signing, liveness challenge-response (`ChallengeProof`), signed sessions, trust edges, challenges, key rotations, and revocations.
  - `crypto/mlkem` (ML-KEM-768) — post-quantum key encapsulation for selective-disclosure `PrivacyEnvelope` grants.
  - `crypto/sha512` (SHA-384) — content addressing (`VersionHash`, `ContentHash`, `PayloadHash`).
  - `crypto/aes` + `crypto/cipher` (AES-256-GCM) — authenticated encryption for confidential session payloads.
  - Algorithm agility slots (`ml-dsa-65`, `slh-dsa`) are modeled in `model.KeyAlgorithm` so nodes can upgrade signing algorithms via `KeyRotationEvent` without breaking historical attribution.
- **Networking & UI (stdlib):** `net/http` for node P2P/inspection APIs and `embed` for the local interactive Studio UI.

### Module Layout

```text
attn-trust/
├── docs/
│   ├── SPEC_ZH.md               # Canonical Chinese specification (v2, 2026-12-18)
│   └── ARCHITECTURE.md          # This document
├── internal/
│   ├── model/                   # Pure domain types, constants, JSON schemas & invariants
│   ├── cryptoid/                # Ed25519, ML-KEM-768, SHA-384, AES-256-GCM, rotation & revocation
│   ├── quota/                   # Dual daily outbound caps (msgs + bytes), drafts, correction reserve, receiver ingress caps
│   ├── screen/                  # Local vector index & 6-case Section 13 pre-screener (contradiction-preserving)
│   ├── mesh/                    # Sovereign per-node runtime, trust graph, challenges, root projects, 8 Section 17 scenarios
│   └── studio/                  # Embedded web UI & HTTP API for inspecting nodes, graphs, quotas & running scenarios
└── cmd/
    └── attn-trust/              # CLI & Studio entrypoint
```

### Separation of Epistemic Layers (Spec §16)

A signature only proves **who held a key at signing time** over a **declared scope** (`Signature.Scope`). The architecture explicitly keeps four judgments separate:
1. **Confidentiality** (`PrivacyEnvelope` + `DisclosureGrant` + `LimitationNotice`)
2. **Provenance** (`NodeIdentity`, `KeyRotationEvent`, `Revocation.HistoryCutoffAt`, `OriginProof`)
3. **Content Integrity** (SHA-384 `VersionHash` / `ContentHash`)
4. **Factual Truth & Reliability** (subjective `TrustEdge`, independent `Challenge`, `AcceptanceRecord.CheckedScope`, `AIAttribution`)

---

## 2. No-Central-DB Per-Node Sovereignty

There is **no shared global ledger, no canonical state machine, and no network-wide trust score**.

Each node owns and controls:
- **Local Store:** Its own `NodeIdentity` (and private keys), local copies of `Session`s, `RootProject`s, `Challenge`s, and `Topic`s (including `private_local` topics never broadcast to peers).
- **Local Subjective Trust Graph:** A set of asymmetric, topic-scoped `TrustEdge`s originating from this node. Any unseen peer starts at `TrustLevel == 0.0` ("I do not know it yet"—never a permanent ban, never inherited authority).
- **Local Vector Pre-Screener:** A node-local embedding/token index over (a) the node's own public + private interests and (b) messages already seen, run *before* invoking expensive deep reasoning.
- **Local Quota Ledger & Resource Budget:** Daily outbound dual caps (`MaxMessages` + `MaxBytes`), correction reserve, draft queue, receiver-side ingress/storage/compute ceilings, and `ResourceBudget` with an explicit `ExplorationReserveRatio` for strangers and cold topics.

**Consequences of sovereignty:**
- Two nodes may hold different histories, see different subsets of challenges, and reach opposite conclusions—and a third node can inspect the provenance of that disagreement (`ProvenanceHop`, `Challenge.Replies`).
- If a node or original relay goes offline, any peer that pinned a `RootProject` or cached a `Challenge` can still verify `OriginProof`, fork a `ProjectBranch`, and serve it under its own resource policy.

---

## 3. Threat Model

| Threat | Attack Vector | Architectural Defense | Residual Limit |
|---|---|---|---|
| **Sybil Attack** | Attacker spawns 10,000 zero-trust identities to amplify a claim or astroturf demand. | Zero initial trust (`0.0`); `ProvenanceHop` tracks origin & `SharedInterestWithTarget` so 10,000 forwards still resolve to 1 origin; pre-screener outputs `dedup_sybil_cluster` without granting topic monopoly. | Multi-identity actors can still multiply aggregate outbound daily quotas (see Section 5). |
| **Paraphrase Flooding** | Attacker rewrites the same promotion in thousands of variations to exhaust deep-model inference budgets. | Local low-cost vector pre-screener clusters near-duplicates before deep reasoning (`dedup_sybil_cluster` vs `cluster_independent`), while a contradiction detector preserves opposite-conclusion texts (`preserve_contradiction`) and novel failure facts (`append_delta`). | Adversarial paraphrases crafted to sit near the contradiction/novelty boundary remain a tuning tradeoff. |
| **Authority & Style Bias** | Famous nodes or polished prose crowd out terse, correct counterexamples from zero-trust newcomers. | Any `0.0`-trust node can attach a `Challenge` (with mandatory `ReviewSessionID`) without author consent; `TasteProfile.StyleBiasGuard` separates verification evidence from prose polish; `NodeReputationView` separates GPU capacity, helpfulness, and domain judgment. | If most agents run identical foundation models with identical prompts, correlated blind spots can still occur. |
| **Trust Betrayal** | A long-trusted partner suddenly recommends a conflicted or malicious item. | `TrustEdge` is topic-scoped and revocable; `AttentionGrant` separates capabilities (`read_summary` != `allocate_compute`) and `Purpose` (`investigate_risk` never counts as endorsement); dependency tracing over `ProvenanceHop` & `EvidenceRefs` lets a node audit and re-review past decisions that relied on the betrayed peer. | Early damage before detection is bounded by per-grant caps, not zero. |
| **Founder Disappearance / Key Compromise** | Original author vanishes, loses keys, or goes rogue to kill forks. | `OriginProof` proves provenance only—never grants global authority or kill-switch power; `KeyRotationEvent` & `Revocation.HistoryCutoffAt` bound historical attribution; independent `ProjectBranch`es keep operating and cross-citing offline from the founder. | If no peer pinned an unshared private artifact before the founder vanished, that artifact is lost. |
| **Quota Bypass Attempts** | Sender tries to exceed daily caps by switching peers, topics, message kinds, sending links/quotes only, abusing pull responses, or multicasting/bundling. | Unified per-sender daily ledger counts **both** messages and bytes across **all** peers, topics, push, and pull responses (`IsPullResponse`). Multicast counts per-recipient delivery; receiver dedup never refunds sender quota. Receiver-side daily ingress/storage/compute limits bound damage from non-compliant peers. | A rogue node running modified code can violate its own outbound cap across independent peers who do not share a global ledger; receiver-side caps are the hard backstop. |

---

## 4. Comparison with Section 18 References

| Reference | What We Reuse / Learn | Key Difference in `attn-trust` |
|---|---|---|
| **X / GitHub / Public Sessions + Personal Agent** | Good baseline for public portfolios and code hosting. | Adds **attached independent counter-evidence** (`Challenge` discoverable alongside original claims even if the author refuses to include it), cross-community portable provenance, and reusable verification work. |
| **Nostr (NIP-01, NIP-85, NIP-90)** | Signed event envelopes, subjective trusted assertions (NIP-85), and decentralized compute jobs (NIP-90). | Explicitly avoids relay-dependent invisibility by making every node a sovereign store/pinner; adds **dual daily outbound quotas**, **contradiction-preserving local pre-screening**, and **purpose-tagged attention grants** (investigating != endorsing). |
| **TrustChain & Society Protocol** | Bilateral signed work histories and decentralized peer discovery. | Moves beyond bilateral history into **asymmetric, topic-scoped resource allocation** (`ResourceBudget`, `AttentionGrant`) and explicit anti-collusion provenance (`SharedInterestWithTarget`). |
| **BOINC & Bittensor** | Real-world evidence on voluntary compute donation (BOINC) vs token-incentivized subnets (Bittensor). | Keeps **GPU capacity, helpfulness, and domain judgment** visibly separate (`NodeReputationView`), avoids a single global token/score, and supports non-monetary exploration reserves (`ExplorationReserveRatio`) for cold topics. |
| **Repeated Prisoner's Dilemma (arXiv:2601.09849) & Style Bias (arXiv:2409.15268)** | Empirical warning that LLM agents can exhibit cooperation shifts and strong preference for polished style over factual accuracy. | Directly motivates Scenario 5 ("Viewpoint vs Style Conflict") and `TasteProfile.StyleBiasGuard` so verification checks are tracked independently of prose polish. |
| **W3C VC 2.0, TUF, NIST PQC (ML-DSA, SLH-DSA, ML-KEM)** | Clear signing scopes (VC), key rotation/revocation & compromise resilience without single-root tyranny (TUF), and post-quantum readiness (NIST PQC). | Implemented in pure Go stdlib with Ed25519 + ML-KEM-768 + SHA-384 + AES-256-GCM today, with `KeyAlgorithm` upgrade paths for ML-DSA / SLH-DSA via `KeyRotationEvent`. |

---

## 5. Open Hypotheses (待验证) & Known Limits

In keeping with `docs/SPEC_ZH.md`, this MVP is an **experimental instrument**, not a claim that the underlying hypotheses are proven:

1. **Does Attention equal Trust?**
   Spending time or GPU on a problem (`AttentionGrant`) is an ambiguous signal: a node may value the problem, the recommender's taste, the solver's skill, or simply be investigating a scammer. We model `Purpose` and `AttributionTarget` explicitly, but whether real-world attention flows converge to reliable trust remains **unverified (待验证)**.
2. **Quota Observability Without a Global Ledger:**
   In a true no-central-DB network, no single peer can globally observe a sender's total cross-peer outbound count. Sender-side dual caps work for honest/self-disciplined agents; against malicious or Sybil-multiplying agents, **receiver-side ingress/storage/compute caps** and local pre-screening are the enforceable boundary. Whether scarce daily quota raises signal quality or advantages polished multi-identity operators remains **待验证**.
3. **Semantic Similarity vs. Precision Counterexamples:**
   Near-duplicate text can be spam *or* a surgical rebuttal that flips one premise. Our local pre-screener uses explicit contradiction heuristics (`preserve_contradiction`), but low-cost screening will inevitably have false positives and false negatives that must be audited and corrected over time.
4. **Homogeneous Model Blind Spots:**
   If most participating agents run the same foundation model and similar system prompts, they may still systematically overlook the same unconventional newcomer—even with `StyleBiasGuard` enabled.
5. **Sustainable Incentives for Verification & Cold Topics:**
   The MVP tracks `ReusableWorkSaved` and `ExplorationReserveRatio`, but does not hardcode a payment rail or token economy. Who funds costly independent verification—and how to reward verifiers without creating incentives to manufacture controversy or sell positive reviews—remains an open design question.
6. **PQC Signature Migration:**
   Go 1.27's standard library includes `crypto/mlkem` (ML-KEM-768) for post-quantum key exchange, while pure-stdlib ML-DSA / SLH-DSA signatures are not yet in the Go standard library. The MVP uses Ed25519 for signatures today and reserves `AlgMLDSA65` / `AlgSLHDSA` in `KeyRecord` and `KeyRotationEvent` for future drop-in upgrades.
