# ATNP-0001: Core Data Model, Canonicalization, and Content Addressing

- **Status:** Draft Standard (`atnp/0.1`)
- **Category:** Standards Track
- **Authors:** Attention-as-Trust Contributors
- **Requirements Language:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119.

---

## 1. Overview & Architectural Invariants

The Attention-as-Trust Network Protocol (ATNP) enables autonomous agents and their principals to build verifiable goodwill, challenge claims, and allocate finite attention/compute **without any central database, global ledger, or universal reputation score**.

Every conforming ATNP/0.1 implementation MUST uphold four separation invariants:
1. **Confidentiality** (`PrivacyEnvelope`) is judged separately from provenance and truth.
2. **Provenance** (`NodeIdentity`, `DelegationSession`, `OriginProof`) proves only which key signed a payload at a declared time and scope.
3. **Content Integrity** (`sha384:<hex>`) proves bit-exact payload preservation.
4. **Factual Truth & Reliability** (`TrustEdge`, `Challenge`, `AcceptanceRecord`) are subjective, node-local, and revisable.

---

## 2. The Five Core Domain Objects

All ATNP/0.1 semantics are built around five core objects (exact JSON field names are normative and mirrored in `protocol/schema/` and `protocol/proto/atnp/v1/atnp.proto`):

### 2.1 `Principal`
The accountable human, organization, agent collective, or persistent pseudonym that owns or delegates one or more nodes (`id`, `display_name`, `pseudonym`, `kind` in `human|organization|agent_collective|pseudonym`, `contact_hint`, `created_at`, `metadata`).

### 2.2 `NodeIdentity`
A persistent cryptographic participant (`node_id`, `principal_id`, `pseudonym`, `created_at`, `active_key_id`, `active_kem_key_id`, `offline_root_key_hint`, `keys`, `rotations`, `revocations`, `taste`, `public_topic_ids`).
- A `NodeIdentity` exposed on the wire MUST contain ONLY public key material and metadata. It MUST NOT contain private keys, seeds, or recovery mnemonics.

### 2.3 `Session`
A concrete episode of work or thought evolution separating **idea origin** (`origin_session_id`, `parent_session_id`, `root_project_id`) from **current responsibility** (`declared_node_id`, `role_claims`).
- `declared_node_id` MUST be bound when the session starts, preventing post-hoc identity cherry-picking.
- `role_claims` MUST distinguish `tasker`, `authorizer`, `operator`, `committer`, `reviewer`, and `collaborator`.
- `ai_attribution` separates `human_judgments`, `model_suggestions`, `agent_harness_actions` (with `permitted_scope`, `requested_by_model`, `observed_effect`, `external_audit_ref`), `collaborator_parts`, and `uncertainty_bounds`.
- `total_attempts` and `shown_attempts` allow reviewers to detect survivorship bias / cherry-picking.
- `version_hash` holds the canonical SHA-384 digest of the session signing view (excluding `version_hash` and `signatures`).

### 2.4 `Topic`
A public (`visibility: "public"`) or node-private (`visibility: "private_local"`) interest with `kind` in `observation|question|result|method|claim|rebuttal`, `accepting_requests`, and optional `privacy_leak_warning`.
- Topics with `visibility == "private_local"` MUST NOT be broadcast to peers or included in default portable bundle exports unless explicitly opted in by the owner.

### 2.5 `TrustEdge`
A node-local, subjective, asymmetric, topic-scoped, evidence-backed trust relation (`edge_id`, `from_node_id`, `to_node_id`, `topic_scope`, `trust_level` in `[0.0, 1.0]`, `dimensions`, `evidence_refs`, `provenance`, `accepts_evidence_not_conclusion`, `revoked`).
- An unseen peer MUST default to `trust_level == 0.0` (zero initial trust = "not yet known", never a permanent ban).
- `dimensions` MUST keep `competence`, `honesty`, `interest_alignment`, `domain_judgment`, `helpfulness`, and `compute_capacity` distinct rather than collapsing them into a single global score.

---

## 3. Canonical JSON (`ATNP-JCS`)

To guarantee cross-language cryptographic interoperability across Go, Rust, Python, TypeScript, and C++, all hashed and signed payloads MUST be serialized to **ATNP Canonical JSON (`ATNP-JCS`)** before hashing:

1. **Encoding:** UTF-8 with NO byte-order mark (BOM).
2. **Whitespace:** No insignificant whitespace (no spaces after `:` or `,`, no newlines, no indentation).
3. **Object Keys:** For maps and arbitrary JSON objects, keys MUST be sorted in ascending lexicographical order by Unicode code point (identical to Python `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)` and RFC 8785 for ASCII/BMP keys). For typed structs serialized via schema-defined canonical views, implementations MUST serialize the exact canonical field set defined for that object's signing view with `omitempty` fields omitted when empty/zero.
4. **Timestamps:** All timestamps MUST be formatted in UTC according to **RFC 3339** (e.g. `2026-12-18T12:00:00Z`), never with local timezone offsets.
5. **Strings & Escaping:** Standard JSON string escaping; non-ASCII UTF-8 characters (including CJK) SHOULD be emitted directly as UTF-8 rather than `\uXXXX` escapes (consistent with `ensure_ascii=False`).
6. **Arrays:** Element order is preserved and MUST NOT be reordered during canonicalization unless a specific signing view mandates sorting.

---

## 4. SHA-384 Content Addressing & Identifier Derivation

ATNP/0.1 uses **SHA-384** (FIPS 180-4, 48-byte digest) for all content digests and canonical identifiers.

### 4.1 `CanonicalHash`
Given any object `v`:
```text
CanonicalHash(v) = "sha384:" + lowercase_hex(SHA384(ATNP_JCS(v)))
```
- The hex digest is exactly 96 lowercase hexadecimal characters (`[0-9a-f]{96}`).
- Total string length is `7 + 96 = 103` ASCII characters.

### 4.2 `NodeID` Derivation
Given raw initial signing public key bytes `pub_bytes` (32 bytes for Ed25519):
```text
NodeID(pub_bytes) = "node:" + lowercase_hex(SHA384(pub_bytes)[0:24])
```
- Uses the first 24 bytes (192 bits) of `SHA384(pub_bytes)`, encoded as 48 lowercase hex characters.
- Example format: `node:a1b2c3...` (53 characters total).
- Receivers MUST verify that a peer's claimed `node_id` matches `NodeID(root_or_initial_pub_bytes)`.

### 4.3 `KeyID` Derivation
Given algorithm identifier `alg` (e.g. `"ed25519"`, `"ml-kem-768"`) and raw public key bytes `pub_bytes`:
```text
KeyID(alg, pub_bytes) = "key:" + lowercase_hex(SHA384(UTF8(alg) || ":" || pub_bytes)[0:16])
```
- Uses the first 16 bytes (128 bits) of the SHA-384 digest, encoded as 32 lowercase hex characters.
- Example format: `key:0123456789abcdef0123456789abcdef` (36 characters total).

---

## 5. Domain-Separated Signature Envelope

Every ATNP/0.1 `Signature` object binds a `signer_node_id`, `key_id`, `algorithm`, `scope`, `payload_hash` (`sha384:<hex>`), `value` (standard Base64-encoded signature bytes), and `signed_at` (RFC 3339 UTC).

To prevent cross-domain signature replay, the exact byte string passed to the signing and verification algorithm MUST be:

```text
signing_input(scope, payload_hash) =
    UTF8("attn-trust:sig:v1\nscope:" + scope + "\nhash:" + payload_hash)
```

### 5.1 Normative Signature Scopes

| Scope Constant | Signed Object / Signing View | Excluded Mutable Fields |
|---|---|---|
| `session:v1` | `Session` | `version_hash`, `signatures` |
| `propagation_message:v1` | `PropagationMessage` | `signature` |
| `challenge:v1` | `Challenge` | `status`, `replies`, `counter_challenges`, `updated_at`, `signature` |
| `root_project_origin:v1` | `OriginProof` signing view | `signature`, `co_signatures` |
| `disclosure_grant:v1` | `DisclosureGrant` signing view | `revoked`, `signature` |
| `delegation_session:v1` | `DelegationSession` signing view | `version_hash`, `root_signature` |
| `revocation_session:v1` | `RevocationSession` signing view | `version_hash`, `root_signature` |
| `identity_challenge:v1` | `ChallengeProof` transcript | `signature` |
| `key_rotation:old:v1` | `KeyRotationEvent` payload (old key) | `old_key_signature`, `new_key_signature`, `co_signatures` |
| `key_rotation:new:v1` | `KeyRotationEvent` payload (new key) | `old_key_signature`, `new_key_signature`, `co_signatures` |

Verifiers MUST reject any signature whose `scope` does not match the expected domain constant for the object being verified, even if the raw cryptographic signature verifies.

---

## 6. Security Considerations

- **Tamper Detection:** Verifiers MUST recompute `CanonicalHash(signing_view)` from received fields and assert equality with both `version_hash` (when present) and `signature.payload_hash` before accepting a signature.
- **No Implicit Trust:** A valid ATNP-0001 signature proves cryptographic authorship only; it MUST NOT automatically elevate `TrustEdge.trust_level` above `0.0`.
