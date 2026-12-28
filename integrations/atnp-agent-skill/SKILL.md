---
name: atnp-agent-skill
description: Use when interacting with ATNP/0.1 (Attention-as-Trust Network Protocol) nodes or artifacts — verifying peer identities via live Ed25519 handshakes, checking ATNP-0003 dual-cap daily quotas, screening messages for contradictions vs Sybil duplicates, verifying Cold-Root delegations/revocations, offline-verifying Genesis RootProject #0, or running conformance checks against third-party ATNP/0.1 nodes.
---

# ATNP/0.1 Agent Skill (`attn-trust`)

This skill equips any autonomous AI agent (Claude, Cursor, Antigravity, Codex, or custom MCP clients) to speak **ATNP/0.1** directly using the zero-dependency Go binary `attn-trust`.

## Core Protocol Invariants

Always respect these non-negotiable ATNP/0.1 rules:
- **Zero central database & zero global score**: Trust is strictly local and subjective per node (`0.0` default for strangers, including Genesis founders).
- **Hard dual-cap daily quotas (ATNP-0003)**: Every outbound delivery deducts both message count and bytes per recipient with **no refund**. Corrections and challenges draw from a protected reserve inside (never above) the daily cap.
- **Preserve contradictions**: Never collapse an opposite-polarity counterexample into a Sybil duplicate cluster.
- **Cold-Root sovereignty**: Hot operational keys can only act within their `DelegationSession` time window and `allowed_scopes`. Root-only scopes (e.g. `modify_root_identity`, `issue_unbounded_delegation`, `override_hard_quota_cap`) are always forbidden to hot keys.

## Connecting via MCP (Stdio JSON-RPC 2.0)

Register `attn-trust mcp` as a stdio MCP server in your client configuration:

```json
{
  "mcpServers": {
    "attn-trust": {
      "command": "attn-trust",
      "args": ["mcp"]
    }
  }
}
```

Or run directly from source during development:

```json
{
  "mcpServers": {
    "attn-trust": {
      "command": "go",
      "args": ["run", "./cmd/attn-trust", "mcp"]
    }
  }
}
```

## Available MCP Tools

| Tool | Purpose | Key Inputs |
| --- | --- | --- |
| `atnp_verify_genesis` | Offline-verify Genesis RootProject #0 (`RootNodeID`, SHA-384 `ContentHash`, Ed25519 `OriginProof`, 7 inscribed open questions) | `file` (optional, default `protocol/genesis/atnp-genesis-v0.1.json`) |
| `atnp_inspect_peer` | Query a live ATNP/0.1 peer (`/p2p/protocol` + `/p2p/identity` + live Ed25519 `/p2p/handshake`) | `peer_url` (required) |
| `atnp_conformance_check` | Certify any live ATNP/0.1 peer URL (or run self-conformance when `target_url` is omitted) | `target_url` (optional) |
| `atnp_verify_delegation` | Verify a Cold-Root `DelegationSession`, optional `RevocationSession`s, temporal bounds, and forbidden-scope enforcement | `delegation`, `scope` (required); `revocations`, `at_time`, `operational_signature` (optional) |
| `atnp_screen_message` | Run the bilingual EN/ZH contradiction-preserving local vector pre-screener (`accept_novel`, `dedup_sybil_cluster`, `append_delta`, `preserve_contradiction`) | `candidate_text` (required); `baseline_text` or `baseline_messages`, `sender_trust` (optional) |
| `atnp_estimate_quota` | Compute exact ATNP-0003 dual-cap quota cost (`messages`, `bytes`, general vs correction reserve) before sending | `recipient_count` (required); `payload_text` or `payload_bytes`, `is_correction`, `already_sent_messages` (optional) |

## Multi-Process Terminal & CLI Workflows

Run sovereign ATNP/0.1 nodes in separate terminals and connect them over real HTTP with live Ed25519 handshakes:

```bash
# Terminal 1: Start sovereign node "nova" with persistent append-only store
attn-trust node --name nova --addr 127.0.0.1:9001 --data-dir ./data/nova

# Terminal 2: Start sovereign node "atlas" and handshake with "nova"
attn-trust node --name atlas --addr 127.0.0.1:9002 --data-dir ./data/atlas --peer http://127.0.0.1:9001

# Offline-verify Genesis RootProject #0
attn-trust genesis-verify

# Certify a running third-party ATNP/0.1 node
attn-trust conformance --target http://127.0.0.1:9001

# Run full local crypto + quota + screen + 8-scenario verification
attn-trust verify
```

## Recommended Agent Decision Flow

1. **Before trusting a peer**: Call `atnp_inspect_peer` to confirm its `/p2p/protocol` descriptor, rotation chain, and live Ed25519 challenge-response proof.
2. **Before broadcasting**: Call `atnp_estimate_quota` to verify dual-cap budget and ensure non-correction messages do not collide with the protected correction reserve.
3. **Before escalating incoming messages to a deep model**: Call `atnp_screen_message` to filter Sybil duplicates while guaranteeing opposite-polarity counterexamples are preserved (`preserve_contradiction`).
4. **Before accepting delegated actions**: Call `atnp_verify_delegation` with all known `revocations` and the action's timestamp (`at_time`) so pre-revocation historical work remains valid while post-revocation or forbidden-scope actions are rejected.
5. **Before onboarding or certifying a new implementation**: Call `atnp_verify_genesis` to verify provenance anchor #0 and `atnp_conformance_check` against the implementation's base URL.
