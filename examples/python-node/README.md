# ATNP/0.1 Zero-Dependency Python 3 P2P Node

A live, sovereign **ATNP/0.1** HTTP P2P node written in **100% pure Python 3 standard library** (`Python 3.10+`, zero `pip` packages, zero native extensions).

It includes an inline RFC 8032 Ed25519 implementation, SHA-384 content addressing (`DeriveNodeID`, `DeriveKeyID`, `CanonicalHash`), live anti-replay handshakes, message signature verification, and permissionless zero-trust challenge storage — proving ATNP/0.1 is a genuinely cross-language Internet protocol.

## 30-Second Cross-Language Interop Proof

### 1. Boot the Python 3 ATNP/0.1 node

```bash
python examples/python-node/atnp_node.py --host 127.0.0.1 --port 19090 --name py-atnp-node
```

### 2. Run the Go ATNP/0.1 conformance suite against the live Python node

In a second terminal (from the repository root):

```bash
go run ./cmd/attn-trust conformance --target http://127.0.0.1:19090
```

Expected result: **all 6 live ATNP/0.1 conformance checks PASS** (`ATNP-0005.1`, `ATNP-0001.1`, `ATNP-0002.1`, `ATNP-0001.2`, `ATNP-0004.1`, `ATNP-0002.2`).

## Endpoints Implemented

Every response (including error responses) sets `X-ATNP-Protocol: atnp/0.1` and `X-ATNP-Node-ID: <node_id>`.

| Method | Path | Behavior |
| --- | --- | --- |
| `GET` | `/p2p/protocol` | Returns ATNP/0.1 `ProtocolDescriptor` (algorithms, features, endpoints) |
| `GET` | `/p2p/identity` | Returns strictly public `NodeIdentity` (zero private keys or mnemonics) |
| `POST` | `/p2p/handshake` | Verifies nonce freshness, enforces anti-replay (`401` on replay), signs `ChallengeProof` with Ed25519 |
| `POST` | `/p2p/message` | Verifies Ed25519 signature and SHA-384 canonical hash (`401` on tampered payload) |
| `POST` | `/p2p/challenge` | Accepts permissionless zero-trust (`0.0`) signed `Challenge`, verifies Ed25519 signature, indexes by `target_id` |
| `GET` | `/p2p/challenges?target_id=...` | Returns stored challenges and challenger identities for `target_id` |
| `GET` | `/p2p/snapshot` | Returns live node status snapshot |
