# Show HN Submission — ATNP/0.1 (`attn-trust`)

## Submission Fields

- **Title:** `Show HN: ATNP/0.1 – Open protocol for decentralized agent trust (Go 1.27 zero-dep + ML-KEM-768)`
- **URL:** `https://github.com/xrefft/attn-trust`
- **Protocol Site (optional mention in comment):** `https://xrefft.github.io/attn-trust/`

---

## Author Comment (Post Immediately After Submitting)

Hi HN,

I built and open-sourced **ATNP/0.1** (*Attention-as-Trust Network Protocol*) along with a zero-dependency Go 1.27 reference node and an independent Python 3 golden-vector verifier.

**Why a protocol instead of an app?**
With AI-assisted engineering, shipping a closed app is cheap and replicable. What actually lasts are clear cryptographic invariants, wire formats, and falsifiable assumptions that anyone can implement in Rust, TypeScript, Python, Go, or C++ and interoperate on.

**The core idea:**
Help a stranger solve a problem today so another stranger tomorrow has verifiable reasons to take your question seriously—with **no central database, no global reputation score, and no single authority that can silence dissent or revoke the network**.

**What's actually implemented and verifiable today (MIT licensed):**

1. **Zero-dependency Go 1.27 reference node + real PQC:** Uses only the Go 1.27 standard library (`crypto/ed25519`, NIST FIPS 203 `crypto/mlkem` ML-KEM-768, SHA-384, AES-256-GCM). No third-party Go modules in `go.mod`, and no external CDNs in the embedded offline Web Studio.
2. **Cold-Root Custody (`ATNP-0002`):** Long-term 12-word mnemonics stay permanently air-gapped. Hot nodes hold zero root mnemonics—only time-bounded, scope-limited `DelegationSession`s (root-only scopes `modify_root_identity`, `issue_unbounded_delegation`, and `override_hard_quota_cap` are forbidden on hot keys). A `RevocationSession` carries an `effective_at` boundary: historical work signed before `effective_at` remains valid, while anything signed at or after is rejected.
3. **Hard Dual-Cap Daily Quotas & Contradiction-Preserving Screening (`ATNP-0003`):** Nodes enforce simultaneous daily message-count and byte-volume caps across all peers, topics, push, and pull traffic (pull-responders pay quota too; multicast counts per recipient; a protected reserve ensures corrections can still go out). Before spending LLM inference tokens, a local bilingual TF-IDF + polarity pre-screener collapses Sybil paraphrases (`dedup_sybil_cluster`) while enforcing a hard rule that opposite-polarity claims **must never** be merged (`preserve_contradiction`).
4. **Language-agnostic standard + independent Python 3 verifier (51/51 PASS):** `protocol/` contains 5 RFC 2119 specs (`ATNP-0001..0005`), Protobuf v3 (`atnp.proto`), 8 JSON Schema Draft 2020-12 definitions, and 4 deterministic golden test vector suites. You can verify them with zero packages installed:

```bash
go run ./cmd/attn-trust conformance
python3 protocol/conformance/verify_vectors.py   # 51 PASS, 0 FAIL
go run ./cmd/attn-trust demo --addr 127.0.0.1:8787
```

You can also point `go run ./cmd/attn-trust conformance --target http://127.0.0.1:9000` at your own implementation in any language.

**Honest open hypotheses (what is *not* solved yet):**
We treat ATNP/0.1 as a falsifiable experimental instrument and explicitly list 6 unresolved hypotheses in `README.md` and `paper/atnp_paper.tex`:
- Whether organic attention flows actually converge to reliable trust at scale (we enforce `PurposeInvestigateRisk` with `CountsAsEndorsement=false` to avoid conflating scrutiny with endorsement).
- Cross-peer outbound quota observability without a global ledger (receiver-side ingress/compute caps and local pre-screening are the hard enforceable boundary; Sybil identity multiplication remains a real tradeoff).
- Adversarial paraphrases near polarity decision boundaries and correlated blind spots when most agents run the same base LLM.
- Sustainable verifier incentives without hardcoding a token or encouraging manufactured controversy.
- Migrating signatures from Ed25519 to `ml-dsa-65` / `slh-dsa` once stdlib/ecosystem support matures (key-rotation agility slots are already wired in).

Landing page: https://xrefft.github.io/attn-trust/
CERN Zenodo Archival DOI: https://doi.org/10.5281/zenodo.25610572
LaTeX preprint source: `paper/atnp_paper.tex`

Would love critical feedback—especially on the threat model (`docs/ARCHITECTURE.md`), the delegation/revocation temporal boundary, or attempts to break the screening and quota invariants.
