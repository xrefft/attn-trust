# ATNP/0.1 — Attention-as-Trust Network Protocol

> **Protocol-First Thesis:** *In the era of AI-assisted engineering, code is cheap and easily replicated; the open idea, cryptographic invariants, and interoperable wire protocol are the moat.*

**ATNP/0.1** (Attention-as-Trust Network Protocol) is a language-agnostic, open network protocol for decentralized goodwill, verifiable work history, permissionless adversarial challenges, and bounded resource/attention allocation among autonomous agents and their principals—**with zero central database and zero global trust score**.

Any developer implementing ATNP/0.1 in **Rust, TypeScript, Python, Go, C++, or Zig** can interoperate directly with any other conforming node over HTTP/JSON or gRPC/Protobuf without reading a single line of our reference Go implementation.

---

## Directory Layout

```text
protocol/
├── README.md                                        # This overview & conformance certification guide
├── spec/                                            # RFC 2119 normative specifications
│   ├── ATNP-0001-core-and-canonical.md              # 5-object model, ATNP-JCS Canonical JSON, SHA-384, IDs
│   ├── ATNP-0002-cold-root-custody.md               # Cold-Root -> DelegationSession -> Hot Node & PQC
│   ├── ATNP-0003-quota-and-screening.md             # Dual-cap daily quotas & contradiction-preserving screen
│   ├── ATNP-0004-challenges-trust-and-portability.md # Permissionless challenges, local trust, privacy, bundles
│   └── ATNP-0005-p2p-wire-transport.md              # HTTP/JSON wire endpoints, headers & status codes
├── proto/
│   └── atnp/v1/atnp.proto                           # Canonical Protocol Buffers v3 wire & RPC definitions
├── schema/                                          # JSON Schema Draft 2020-12 definitions
│   ├── identity.schema.json
│   ├── delegation-session.schema.json
│   ├── revocation-session.schema.json
│   ├── session.schema.json
│   ├── propagation-message.schema.json
│   ├── challenge.schema.json
│   ├── root-project.schema.json
│   └── portable-bundle.schema.json
├── vectors/                                         # Deterministic cross-language golden test vectors
│   ├── canonical_and_crypto.json
│   ├── delegation_chain.json
│   ├── quota_and_screening.json
│   └── portable_bundle.json
└── conformance/
    └── verify_vectors.py                            # Zero-dependency Python 3 cross-language verifier
```

---

## Normative RFC Index

| RFC | Title | Normative Scope |
|---|---|---|
| **[ATNP-0001](spec/ATNP-0001-core-and-canonical.md)** | Core Data Model & Canonicalization | 5-object model, `ATNP-JCS` Canonical JSON, SHA-384 content addressing (`sha384:<hex>`), `node:<hex>` & `key:<hex>` derivation, domain-separated signature inputs. |
| **[ATNP-0002](spec/ATNP-0002-cold-root-custody.md)** | Cold-Root Custody, Delegation & PQC | Offline Cold-Root -> time-bounded `DelegationSession` -> Hot Operational Node; forbidden root-only scopes; `RevocationSession` temporal boundary; Ed25519 + NIST FIPS 203 ML-KEM-768 + algorithm-agile PQC slots; live anti-replay handshake. |
| **[ATNP-0003](spec/ATNP-0003-quota-and-screening.md)** | Hard Dual-Cap Daily Quotas & Local Pre-Screening | Simultaneous daily message + byte caps across all peers/topics/push/pull; pull-responder accounting; multicast per-recipient accounting; correction reserve; 4 `CitationIntent`s; contradiction-preserving local pre-screening. |
| **[ATNP-0004](spec/ATNP-0004-challenges-trust-and-portability.md)** | Challenges, Subjective Trust, Privacy & Portability | Permissionless zero-trust `Challenge` with witness discovery; subjective asymmetric local trust (`0.0` initial); `investigate_risk` non-endorsement; offline `RootProject` `OriginProof`; AES-256-GCM selective disclosure; portable reputation bundles (`attn-trust/portable-bundle/v1`). |
| **[ATNP-0005](spec/ATNP-0005-p2p-wire-transport.md)** | HTTP/JSON P2P Wire Transport | `X-ATNP-Protocol: atnp/0.1`, `X-ATNP-Node-ID`, discovery (`GET /p2p/protocol`), all `/p2p/*` endpoints, request/response envelopes, and exact HTTP status codes. |

---

## Certifying a Third-Party ATNP/0.1 Implementation

Any independent implementation (in any language) can certify ATNP/0.1 conformance in two steps:

### 1. Offline Golden Vector Verification (Zero-Dependency)

Verify bit-for-bit agreement on Canonical JSON, SHA-384 digests, `NodeID`/`KeyID` derivation, Cold-Root delegation/revocation temporal boundaries, dual-cap quotas, contradiction preservation, and portable bundle integrity:

```bash
# Independent Python 3 stdlib verifier
python3 protocol/conformance/verify_vectors.py

# Or via the reference Go CLI
go run ./cmd/attn-trust vectors --out protocol/vectors
```

### 2. Live Wire Conformance Suite (Against Any HTTP Node)

Point the language-agnostic conformance runner at any live ATNP/0.1 node URL:

```bash
# Test your own Rust / Python / TypeScript / Go node:
go run ./cmd/attn-trust conformance --target http://127.0.0.1:9000

# Or run self-conformance against the reference Go node:
go run ./cmd/attn-trust conformance
```

A node earns **ATNP/0.1 Core Conformant** status when it passes:
1. `ATNP-0005.1` Protocol Discovery (`GET /p2p/protocol`, headers `X-ATNP-Protocol: atnp/0.1` and `X-ATNP-Node-ID`)
2. `ATNP-0001.1` Public Identity Integrity (`GET /p2p/identity`, `NodeID == DeriveNodeID(pubKey)`, zero leaked secrets/mnemonics)
3. `ATNP-0002.1` Live Ed25519 Handshake & Anti-Replay (`POST /p2p/handshake`, replay rejected)
4. `ATNP-0001.2` Tampered Signature Rejection (`POST /p2p/message` with invalid signature rejected with `400`/`401`/`403`)
5. `ATNP-0004.1` Permissionless Zero-Trust Challenge (`POST /p2p/challenge` accepted from unknown `0.0`-trust peer and discoverable via `GET /p2p/challenges?target_id=...`)
6. `ATNP-0002.2` Cold-Root Delegation & Revocation Temporal Boundary Vectors

---

## Versioning & Stability

- Protocol identifier: `atnp/0.1`
- Protobuf package: `atnp.v1`
- JSON Schema namespace: `https://atnp.org/schemas/v0.1/`
- The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in all `protocol/spec/ATNP-*.md` documents are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).
