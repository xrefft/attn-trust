# ATNP-0004: Permissionless Challenges, Subjective Trust, Selective Disclosure, and Reputation Portability

- **Status:** Draft Standard (`atnp/0.1`)
- **Category:** Standards Track
- **Depends On:** ATNP-0001, ATNP-0002
- **Requirements Language:** RFC 2119 (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).

---

## 1. Permissionless Adversarial Challenges

In ATNP/0.1, any newly joined `0.0`-trust node MUST be able to attach a structured objection (`Challenge`) beside any `Session`, `Claim`, `RootProject`, or prior `Challenge` **without prior reputation, followers, or the target author's permission**.

### 1.1 Mandatory Challenge Structure
A valid `Challenge` MUST include:
- `challenge_id`, `challenger_node_id`, `challenger_trust_at_filing` (`0.0` is explicitly valid)
- `review_session_id` (**REQUIRED** — challengers MUST attach their own review session showing what they inspected)
- `target_id`, `target_kind` (`session|claim|root_project|challenge|review`), and `target_version_hash`
- `checked_scope` (explicitly bounding what was verified vs unverified)
- `evidence` (`[]EvidenceItem`, distinguishing `independent_source: true/false`)
- `status` (`open|responded|retracted|revised|upheld`)
- `signature` signed under scope `"challenge:v1"` over the immutable challenge signing view (excluding mutable `status`, `replies`, `counter_challenges`, `updated_at`, `signature`).

### 1.2 Witness Discovery & Censorship Resistance
- A target author MAY refuse to store external challenges (HTTP `403 Forbidden` on `POST /p2p/challenge`).
- Challengers MUST be able to publish the same signed `Challenge` to independent witness nodes.
- Any third party querying `GET /p2p/challenges?target_id=<id>` on a witness node MUST be able to retrieve the challenge and independently verify `challenge.signature` even if the original author refused to host it or went offline.
- Target authors and third parties MAY append `ChallengeReply` records (`response|supplement_evidence|correction|retraction|appeal|independent_review`) or file counter-challenges (`counter_challenges`), ensuring early readers can discover subsequent clarifications or retractions.

---

## 2. Subjective Local Trust & Provenance Collapse

ATNP/0.1 forbids any global reputation oracle. Every `TrustEdge` is owned locally by `from_node_id`:

1. **Zero Initial Trust:** If no local `TrustEdge` exists from node `A` to node `B` for `topic_scope`, `A` MUST treat `B`'s trust level as `0.0`.
2. **Topic-Scoped & Asymmetric:** High trust in `B` on `"frontend-a11y"` MUST NOT automatically grant trust on `"delivery-deadlines"` or `"allocate_compute"`.
3. **Accept Evidence Without Conclusion:** `accepts_evidence_not_conclusion: true` allows a node to reuse verified evidence supplied by a peer while rejecting that peer's subjective conclusion.
4. **Provenance Collapse (Anti-Amplification):** `ProvenanceHop` lists distinguish `origin`, `direct_verifier`, `relay`, and `recommender`, along with `verified_original` and `shared_interest_with_target`. Even after 10,000 relays, a node MUST be able to trace back to the single origin and detect shared-interest conflicts.
5. **Separate Visibility Dimensions:** Nodes MUST keep `gpu_capacity_score`, `helpfulness_score`, and per-topic `domain_judgment_scores` (`NodeReputationView`) visibly separate so raw compute wealth never masquerades as domain judgment.

---

## 3. Granular Attention Grants & Non-Endorsement of Risk Investigation

An `AttentionGrant` explicitly scopes what a grantor authorizes (`capabilities`: `read_summary`, `read_full_session`, `pin_root_project`, `reproduce`, `recommend`, `allocate_compute`), bounded by `budget_allocated` and revocable at any time.

- **CRITICAL INVARIANT:** When `purpose == "investigate_risk"`, `counts_as_endorsement` MUST be `false`. Implementations MUST reject any `AttentionGrant` with `purpose == "investigate_risk"` and `counts_as_endorsement == true`. Spending time or compute to investigate a scammer MUST NEVER inflate their endorsement score.
- **No Automatic Privilege Escalation on Betrayal:** Historical trust MUST NOT automatically authorize `allocate_compute` without an explicit grant. Upon detecting betrayal by peer `P`, a node MUST be able to suspend/revoke `TrustEdge`s and active `AttentionGrant`s involving `P` and compute the dependency blast radius (past decisions referencing `P` via `evidence_refs` or `provenance`) for re-audit.

---

## 4. Root Projects & Founder-Offline Survival

A `RootProject` bootstraps a decentralized collaboration graph from a single `Session` (`origin_session_id`), openly publishing `open_questions`, `self_challenges`, and `branches`.

- `OriginProof` is signed under scope `"root_project_origin:v1"` over the project's immutable origin fields (`project_id`, `origin_session_id`, `founder_node_id`, `title`, `vision`, `created_at`, `open_questions`).
- **No Global Authority:** `OriginProof` proves initial provenance ONLY. It MUST NOT grant the founder permanent trust, exclusive traffic rights, or the power to invalidate independent `ProjectBranch`es.
- If the founder permanently shuts down, any peer holding the pinned `RootProject` and the founder's cached `NodeIdentity` MUST still be able to verify `OriginProof` offline, fork new branches, cross-cite other branches, and attach challenges.

---

## 5. Selective Disclosure (`PrivacyEnvelope`)

To prove confidential work without exposing client source code or private conversations:
1. Scoped secrets (`map[scope]string`) are serialized via `ATNP-JCS` and encrypted with **AES-256-GCM** using AAD `"attn-trust:privacy:v1|<visibility>|<cipher_algorithm>"`.
2. The 32-byte AES key SHOULD be encapsulated to the recipient (or owner) via **NIST FIPS 203 ML-KEM-768** (`kem_algorithm: "ml-kem-768"`, `kem_ciphertext` Base64).
3. Access is authorized via a signed `DisclosureGrant` (scope `"disclosure_grant:v1"`) binding `grantee_node_id`, `allowed_scopes`, `purpose`, `issued_at`, and optional `expires_at`.
4. Decryptors MUST reject requests if the grantee does not match, the grant is `revoked`, `now > expires_at`, the signature is invalid, or any requested scope is outside `allowed_scopes`.
5. `PrivacyEnvelope.limitation_notice` and `redacted_fields` MUST remain readable in plaintext so reviewers always know what confidentiality prevents them from inspecting.

---

## 6. Portable Reputation Bundles (`attn-trust/portable-bundle/v1`)

To allow any node to leave a community, relay, or platform with its accumulated goodwill intact, a node MAY export a self-contained `PortableBundle`:

- `bundle_version`: `"attn-trust/portable-bundle/v1"` (wire/media alias: `atnp.bundle.v1`)
- `exported_at` (RFC 3339 UTC), `subject_node_id`, `identity`, `sessions`, `topics`, `trust_edges`, `challenges`, `root_projects`, `attention_grants`
- `content_digest`: SHA-384 hex digest computed over the canonical bundle content (excluding `content_digest`).

### 6.1 Sovereign Import Rules
When a receiving node imports a `PortableBundle`:
1. It MUST verify `content_digest` before importing.
2. It MUST NOT import `private_local` topics or sessions unless explicitly present and permitted.
3. It MUST NOT allow a bundle to overwrite its own local trust edges (`from_node_id == receiver.node_id`); self-asserted trust edges targeting the receiver MUST be skipped (`skipped_self_trust_edges`) so each node remains sovereign over its own trust graph.
