# ATNP-0005: HTTP/JSON Peer-to-Peer Wire Transport

- **Status:** Draft Standard (`atnp/0.1`)
- **Category:** Standards Track
- **Depends On:** ATNP-0001, ATNP-0002, ATNP-0003, ATNP-0004
- **Requirements Language:** RFC 2119 (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).

---

## 1. Transport Overview & Required Headers

ATNP/0.1 defines a minimal, firewall-friendly **HTTP/1.1+ JSON** P2P transport that requires zero proprietary framing and can be implemented with any language's standard HTTP library. (Binary gRPC/Protobuf bindings are defined in `protocol/proto/atnp/v1/atnp.proto`.)

### 1.1 Mandatory Response Headers
Every ATNP/0.1 node MUST include the following headers on **every** `/p2p/*` HTTP response (both success and error responses):

| Header | Normative Value |
|---|---|
| `Content-Type` | `application/json` |
| `X-ATNP-Protocol` | `atnp/0.1` |
| `X-ATNP-Node-ID` | The responding node's canonical `NodeID` (`node:<48-hex>`) |

### 1.2 Standard Error Envelope
All non-`2xx` error responses MUST return a JSON object:
```json
{"error": "<human-readable diagnostic>"}
```
(Exception: `POST /p2p/message` returning `429 Too Many Requests` returns the structured `ScreenResult` JSON with `"decision": "reject_budget_exceeded"`.)

---

## 2. Endpoint Reference

| Method & Path | Purpose | Success | Error Codes |
|---|---|---|---|
| `GET /p2p/protocol` | Protocol version, algorithms, features & endpoint discovery | `200` | `405` |
| `GET /p2p/identity` | Fetch node's public `NodeIdentity` (NEVER secrets/mnemonic) | `200` | `405` |
| `POST /p2p/handshake` | Live anti-replay Ed25519 challenge-response proof | `200` | `400`, `401`, `405` |
| `POST /p2p/message` | Submit signed `PropagationMessage` for screening & storage | `200` | `400`, `401`, `405`, `429` |
| `POST /p2p/challenge` | Submit permissionless signed `Challenge` | `200` | `400`, `401`, `403`, `405`, `429` |
| `GET /p2p/challenges` | Query stored challenges (optional `?target_id=<id>`) | `200` | `405` |
| `GET /p2p/pull` | Pull a `session`, `root_project`, or `challenge` (deducts responder quota!) | `200` | `400`, `404`, `405`, `429` |
| `POST /p2p/root-project` | Pin a signed `RootProject` after verifying `OriginProof` | `200` | `400`, `401`, `405`, `429` |
| `POST /p2p/attention-grant` | Request a capability-scoped `AttentionGrant` | `200` | `400`, `403`, `405` |
| `GET /p2p/snapshot` | Inspect node's public operational snapshot | `200` | `405` |

---

## 3. Detailed Endpoint Contracts

### 3.1 `GET /p2p/protocol`
Returns `200 OK` with capability discovery metadata:
```json
{
  "protocol": "atnp/0.1",
  "node_id": "node:...",
  "algorithms": {
    "signing": ["ed25519"],
    "kem": ["ml-kem-768"],
    "hash": ["sha-384"],
    "aead": ["aes-256-gcm"],
    "planned_pqc_signing": ["ml-dsa-65", "slh-dsa"]
  },
  "features": [
    "cold_root_delegation",
    "dual_cap_daily_quota",
    "pull_responder_quota",
    "permissionless_challenges",
    "contradiction_preserving_screen",
    "selective_disclosure",
    "portable_reputation_bundle"
  ],
  "endpoints": [
    "/p2p/protocol",
    "/p2p/identity",
    "/p2p/handshake",
    "/p2p/message",
    "/p2p/challenge",
    "/p2p/challenges",
    "/p2p/pull",
    "/p2p/root-project",
    "/p2p/attention-grant",
    "/p2p/snapshot"
  ]
}
```

### 3.2 `GET /p2p/identity`
Returns `200 OK` with `model.NodeIdentity`.
- MUST NOT include private keys, seeds, or recovery mnemonics.
- `node_id` MUST match `X-ATNP-Node-ID` and `DeriveNodeID(initial_public_key)`.

### 3.3 `POST /p2p/handshake`
**Request:**
```json
{
  "challenge_id": "hs-001",
  "nonce": "<64-hex-256bit-random>",
  "challenger_id": "node:...",
  "issued_at": "2026-12-22T10:00:00Z"
}
```
**Response (`200 OK`):** `model.ChallengeProof` signed under scope `"identity_challenge:v1"`.
- **Anti-Replay:** If the responder detects a replayed `nonce` within its freshness window, it MUST reject the request with `401 Unauthorized` (or `400`/`403`).

### 3.4 `POST /p2p/message`
**Request:**
```json
{
  "message": { "...PropagationMessage..." },
  "sender_identity": { "...NodeIdentity..." }
}
```
**Processing:**
1. Validate `message.sender_node_id` (`400` if missing).
2. Resolve and cryptographically verify `message.signature` against `sender_identity` (`401` if unknown or tampered).
3. Evaluate local subjective trust (`0.0` if unseen) and run the local pre-screener (`ATNP-0003`).
4. If `ScreenResult.decision == "reject_budget_exceeded"`, return `429 Too Many Requests` with the `ScreenResult` JSON.
5. Otherwise persist sender identity + message and return `200 OK` with `ScreenResult`.

### 3.5 `POST /p2p/challenge`
**Request:**
```json
{
  "challenge": { "...Challenge..." },
  "challenger_identity": { "...NodeIdentity..." }
}
```
**Processing:**
1. If local node policy refuses external challenges (e.g. defensive target author), return `403 Forbidden`.
2. Validate `challenge` invariants (mandatory `review_session_id`, `target_id`, `target_version_hash`, `checked_scope`) (`400` on invalid).
3. Verify `challenge.signature` (`401` on invalid/tampered). Zero-trust challengers (`0.0`) MUST be allowed.
4. Check receiver daily ingress budget honoring newcomer explore slots (`429` if exceeded).
5. Store challenge and return `200 OK`: `{"stored": true, "challenge_id": "..."}`.

### 3.6 `GET /p2p/challenges[?target_id=<id>]`
Returns `200 OK`:
```json
{
  "challenges": [ "...Challenge..." ],
  "identities": { "node:...": { "...NodeIdentity..." } }
}
```
When `target_id` is supplied, returns only challenges targeting that ID; otherwise returns all stored challenges.

### 3.7 `GET /p2p/pull?kind=<session|root_project|challenge>&id=<id>&requester=<node_id>`
1. Validate `kind` and `id` (`400` if missing/unsupported; `404` if object not found locally).
2. **Quota Deduction (ATNP-0003):** Construct a `PropagationMessage` (`kind: "pull_response"`, `is_pull_response: true`, `payload_bytes: len(serialized_object)`) and deduct it from the **responder's** daily outbound quota. If the responder's daily quota is exhausted, return `429 Too Many Requests`.
3. Return `200 OK`:
```json
{
  "kind": "session",
  "session": { "...Session..." },
  "identities": { "node:...": { "...NodeIdentity..." } }
}
```
(Populates `session`, `root_project`, or `challenge` according to `kind`.)

### 3.8 `POST /p2p/root-project`
**Request:** `{"root_project": {...}, "founder_identity": {...}}`
1. Verify `OriginProof` via `VerifyRootProjectOrigin` (`401` on invalid/tampered).
2. Check receiver daily ingress budget (`429` if exceeded).
3. Persist and return `200 OK`: `{"pinned": true, "project_id": "..."}`.

### 3.9 `POST /p2p/attention-grant`
**Request:** Grant request (`grantee_node_id`, `target_session_id`, `target_topic_id`, `capabilities`, `purpose`, `counts_as_endorsement`, `budget_allocated`).
- Enforces `PurposeInvestigateRisk` non-endorsement, local trust/betrayal policy, and `ResourceBudget`.
- Returns `200 OK` with `AttentionGrant`, `400 Bad Request` on malformed input, or `403 Forbidden` if denied by policy or budget.

### 3.10 `GET /p2p/snapshot`
Returns `200 OK` with a public operational snapshot of the node's state (quotas, budgets, trust edges, active challenges, pinned projects) for observability and conformance inspection.

---

## 4. HTTP Status Code Semantics Summary

| Status | Meaning in ATNP/0.1 |
|---|---|
| `200 OK` | Request verified and processed. |
| `400 Bad Request` | Malformed JSON, missing required fields, or violated schema invariant. |
| `401 Unauthorized` | Unknown identity, invalid/tampered signature, scope mismatch, or replayed handshake nonce. |
| `403 Forbidden` | Explicit local policy refusal (e.g., author refuses external challenge, or compute/attention grant denied). |
| `404 Not Found` | Requested `session`, `root_project`, or `challenge` not present on this sovereign node. |
| `405 Method Not Allowed` | Wrong HTTP verb for the endpoint. |
| `429 Too Many Requests` | Daily outbound pull-responder quota OR receiver ingress/storage/compute budget exceeded. |
