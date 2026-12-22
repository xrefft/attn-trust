# ATNP-0002: Cold-Root Custody, Operational Delegation, Revocation, and Post-Quantum Readiness

- **Status:** Draft Standard (`atnp/0.1`)
- **Category:** Standards Track
- **Depends On:** ATNP-0001
- **Requirements Language:** RFC 2119 (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).

---

## 1. Custody Model: Cold-Root -> DelegationSession -> Hot Operational Node

Long-lived agent identities must survive compromised laptops, leaked cloud API servers, key rotation, and future cryptographic upgrades. ATNP/0.1 therefore separates identity custody into two strictly isolated tiers:

```text
[Offline Cold Root]  (12-word recovery mnemonic / air-gapped hardware)
        │
        │  signs time-bounded, scope-limited DelegationSession
        ▼
[Online Hot Operational Node]  (independent Ed25519 + ML-KEM-768 keys)
        │
        │  if compromised -> Cold Root signs RevocationSession(effective_at)
        ▼
[Pre-revocation history preserved | Post-revocation signatures rejected]
```

### 1.1 Normative Custody Rules
1. **Zero Root Secrets Online:** An online hot operational node MUST NOT store, cache, or expose a Cold-Root recovery mnemonic or Cold-Root private key in memory, on disk, or in `GET /p2p/identity`.
2. **Ephemeral Root Ceremonies:** Software performing an offline Cold-Root ceremony (`IssueDelegationSession` or `IssueRevocationSession`) MUST derive the root Ed25519 private key ephemerally and zeroize (`Wipe`) the private key buffer immediately after signing.
3. **Deterministic Root Derivation:** When deriving a Cold-Root Ed25519 seed from a normalized 12-word mnemonic and optional passphrase, implementations SHOULD use PBKDF2-HMAC-SHA384 with salt `"attn-trust:mnemonic:v1:" + passphrase`, domain separator `"ed25519-signing-seed-v1"`, and output length 32 bytes.
4. **Offline Keystore Export:** When exporting an offline Cold-Root backup file, implementations MUST encrypt the mnemonic using authenticated encryption (**AES-256-GCM**) with a random 16-byte salt, PBKDF2-HMAC-SHA384 (`>= 100,000` rounds), and associated data (AAD) binding the keystore version, `root_node_id`, KDF parameters, and cipher.

---

## 2. `DelegationSession`

A `DelegationSession` is a Cold-Root-signed artifact binding an online operational public key (`operational_public_key`, `operational_key_id`, `operational_node_id`) to a Cold Root (`root_node_id`, `root_public_key`) for a bounded validity window `[issued_at, expires_at]`.

### 2.1 Scopes (`allowed_scopes` vs `forbidden_scopes`)

**Operational Scopes (MAY be included in `allowed_scopes`):**
- `manage_topics`
- `manage_budgets`
- `send_messages`
- `publish_sessions`
- `grant_limited_attention`
- `submit_challenges`

**Root-Only Forbidden Scopes (MUST NEVER be delegated):**
- `modify_root_identity`
- `issue_unbounded_delegation`
- `override_hard_quota_cap`

### 2.2 Normative Verification Rules for `DelegationSession`
A verifier MUST reject a `DelegationSession` if ANY of the following fail:
1. `root_public_key` MUST be a valid 32-byte hex-encoded Ed25519 public key and `DeriveNodeID(root_public_key) == root_node_id`.
2. `expires_at` MUST be strictly after `issued_at`.
3. `allowed_scopes` MUST NOT contain any root-only forbidden scope (`modify_root_identity`, `issue_unbounded_delegation`, `override_hard_quota_cap`).
4. `version_hash` MUST equal `CanonicalHash(delegation_signing_view)` (excluding `version_hash` and `root_signature`).
5. `root_signature.scope` MUST equal `"delegation_session:v1"`, `root_signature.signer_node_id == root_node_id`, `root_signature.payload_hash == version_hash`, and the Ed25519 signature over `signing_input("delegation_session:v1", version_hash)` MUST verify under `root_public_key`.

---

## 3. `RevocationSession` & Temporal History Boundary

When an operational device is lost, compromised, or retired, the Cold Root issues a signed `RevocationSession` referencing `delegation_id` and `operational_key_id`, signed under scope `"revocation_session:v1"`, specifying an exact UTC timestamp `effective_at`.

### 3.1 Operational Chain Verification (`VerifyOperationalSignature`)
Given an operational signature `op_sig` at timestamp `signed_at` (UTC) for requested `scope`, a `DelegationSession`, and a set of `RevocationSession`s:

1. Verify `DelegationSession` per Section 2.2.
2. Assert `issued_at <= signed_at <= expires_at`. Otherwise REJECT.
3. Assert `scope` is NOT a root-only forbidden scope, is NOT in `delegation.forbidden_scopes`, and IS in `delegation.allowed_scopes`. Otherwise REJECT.
4. Collect all cryptographically valid `RevocationSession`s signed by the same `root_node_id` that match `delegation.id` OR `delegation.operational_key_id`. Ignore forged/invalid revocations. Let `earliest_rev` be the minimum `effective_at` among valid matching revocations.
5. **Temporal Boundary Rule (CRITICAL):**
   - If `earliest_rev` exists and `signed_at >= earliest_rev`: **MUST REJECT** (`valid = false`).
   - If `earliest_rev` exists and `signed_at < earliest_rev`: **MUST ACCEPT** as valid historical work and set `historical_pre_revocation = true`.
   - If no valid revocation exists: proceed normally (`historical_pre_revocation = false`).
6. Assert `op_sig.key_id == delegation.operational_key_id` (and if `op_sig.signer_node_id` is non-empty, it MUST equal `delegation.operational_node_id`), and verify `op_sig` cryptographically under `delegation.operational_public_key`.

This temporal boundary guarantees that compromising a hot device today cannot forge new actions after `effective_at`, while honest historical work signed before `effective_at` remains verifiable.

---

## 4. Cryptographic Suites & Algorithm Agility

| Role | Mandatory in ATNP/0.1 | Planned PQC Upgrade Slots |
|---|---|---|
| Digital Signatures | `ed25519` (RFC 8032) | `ml-dsa-65` (FIPS 204), `slh-dsa` (FIPS 205) |
| Key Encapsulation (KEM) | `ml-kem-768` (NIST FIPS 203) | — |
| Content Digest / KDF | `sha-384` (FIPS 180-4) | — |
| Authenticated Encryption | `aes-256-gcm` (NIST SP 800-38D) | — |

### 4.1 Key Rotation Continuity (`KeyRotationEvent`)
A node MAY rotate its active operational key—including across algorithms (e.g., `ed25519` -> `ml-dsa-65`)—by publishing a `KeyRotationEvent` dual-signed by:
- The old key under scope `"key_rotation:old:v1"`, AND
- The new key under scope `"key_rotation:new:v1"`.

Verifiers MUST verify both signatures over the canonical rotation payload before trusting the new key as a continuation of the node's history.

---

## 5. Live Anti-Replay Challenge-Response Handshake

On first meeting (or when checking liveness), a challenger sends a fresh 256-bit random hex `nonce`, `challenge_id`, `challenger_id`, and `issued_at` (UTC) to the responder (`POST /p2p/handshake` per ATNP-0005).

1. The responder MUST construct the `challengeTranscript` (`challenge_id`, `nonce`, `challenger_id`, `responder_id`, `key_id`, `algorithm`, `issued_at`, `signed_at`), compute `CanonicalHash(transcript)`, and sign it under scope `"identity_challenge:v1"`.
2. The verifier MUST check:
   - `proof.nonce == expected_nonce` and `proof.responder_id == identity.node_id`.
   - `proof.signed_at >= proof.issued_at` and `proof.issued_at` is within bounded clock skew (`<= 1 minute` future) and freshness window (`max_age`, default 5 minutes).
   - Cryptographic signature validity at `proof.signed_at` against the responder's non-revoked key.
   - **Anti-Replay:** The verifier (and responder) MUST track consumed nonces within the freshness window and REJECT any replayed nonce.
3. A verifier SHOULD consume a nonce only after cryptographic validation succeeds, preventing unauthenticated spoofed probes from burning a legitimate peer's nonce.
