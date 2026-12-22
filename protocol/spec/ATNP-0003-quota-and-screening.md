# ATNP-0003: Hard Dual-Cap Daily Propagation Quotas and Contradiction-Preserving Local Pre-Screening

- **Status:** Draft Standard (`atnp/0.1`)
- **Category:** Standards Track
- **Depends On:** ATNP-0001
- **Requirements Language:** RFC 2119 (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).

---

## 1. Hard Dual-Cap Daily P2P Propagation Quota

To make every P2P transmission a deliberate choice of scarce attention rather than free spam, every ATNP/0.1 node MUST enforce **two simultaneous daily outbound limits** in its local `QuotaConfig`:
- `max_messages > 0`: maximum outbound P2P deliveries per UTC day (`YYYY-MM-DD`).
- `max_bytes > 0`: maximum outbound P2P payload bytes per UTC day.

### 1.1 Anti-Loophole Normative Invariants
1. **Unified Global-Per-Node Ledger:** Both caps MUST apply uniformly across **all** destination peers, **all** connections, **all** topics, and **all** `MessageKind` values (`original`, `reply`, `request`, `recommendation`, `citation`, `forward`, `challenge`, `correction`, `summary`, `link`, `attachment`, `root_project_share`, `pull_response`). Switching peers, topics, or message kinds MUST NOT grant fresh quota.
2. **Pull-Responder Accounting:** Responding to a peer's `GET /p2p/pull` request (`is_pull_response: true`, `kind: "pull_response"`) MUST deduct from the **responder's** own daily message and byte quota.
3. **No Short-Link / Quote Bypass:** Forwarding a one-line quote or URI pointer (`kind: "link"` or `kind: "citation"`) MUST still consume message count and actual byte volume.
4. **Per-Recipient Multicast Accounting:** Sending a message to `N` recipients (`N >= 1`) MUST consume `N` messages and `N * payload_bytes` from the sender's daily quota. Bundling or multicasting MUST NOT amplify reach beyond the daily cap.
5. **No Deduplication Refund:** If a receiver deduplicates, clusters, or rejects an incoming message, the sender's consumed quota MUST NOT be refunded.
6. **Local-Only Exclusion:** Purely local reads, writes, bookmarks, and draft saves MUST NOT consume P2P propagation quota.
7. **Atomic Rejection & Draft Queue:** Before sending, a node MUST be able to query `Estimate` (`QuotaEstimate`) to inspect estimated cost and remaining general/correction balances. Once either `messages_sent + cost_msgs > max_messages` OR `bytes_sent + cost_bytes > max_bytes`, sending MUST fail atomically; the node SHOULD allow saving the message as a `DraftMessage` (`saved|deferred|abandoned`).

### 1.2 Protected Correction Reserve
A `QuotaConfig` MAY reserve `reserved_for_corrections` messages and `reserved_bytes_for_corrections` bytes **inside** (not on top of) `max_messages` and `max_bytes`:
- General (non-correction) traffic MUST NOT consume the reserved correction bucket (`general_limit = max - reserved`).
- Messages marked `is_correction: true` or `kind` in `{correction, challenge}` MAY draw from the correction reserve after general quota is exhausted, while STILL remaining strictly bounded by total `max_messages` and `max_bytes`.

### 1.3 Typed `CitationIntent`
Because citing another node spends scarce daily quota, `PropagationMessage.citation_intent` distinguishes four trust meanings:
- `endorse` — affirmative recommendation
- `dispute` — structured disagreement / counterexample
- `verify` — independent verification report
- `warn` — risk or integrity alert

All four intents MUST consume outbound quota identically, while receivers MUST NOT treat `dispute` or `warn` as endorsement.

---

## 2. Receiver-Side Daily Ingress Budget & Newcomer Reserve

Because ATNP/0.1 has **no global ledger**, a modified rogue peer can violate its own outbound cap across independent peers. Therefore, every receiving node MUST enforce its own `ReceiverBudget`:
- `receiver_max_ingress_messages`
- `receiver_max_ingress_bytes`
- `receiver_max_storage_bytes`
- `receiver_max_compute_seconds`

To prevent flood attacks from starving legitimate zero-trust newcomers, receivers SHOULD reserve a dedicated `newcomer_explore_slots` subset of daily ingress capacity exclusively for previously unseen (`trust_level == 0.0`) peers. When a peer exceeds the receiver's daily budget, the receiver MUST return `ScreenDecision = "reject_budget_exceeded"` (HTTP `429 Too Many Requests`).

---

## 3. Contradiction-Preserving Local Vector Pre-Screening

Every node SHOULD maintain a local, low-cost pre-screening index over (a) its public + `private_local` topics and (b) previously seen messages/clusters, executing **before** invoking expensive deep-reasoning models.

### 3.1 Normative Six-Case Classification (`ScreenDecision`)
An ATNP/0.1 pre-screener MUST distinguish the following decisions:

| `ScreenDecision` | Trigger Condition | Deep Model Escalation |
|---|---|---|
| `accept_novel` | Relevant new content not matching an existing cluster. | `true` |
| `dedup_sybil_cluster` | Near-duplicate paraphrase with **same polarity** and low principal independence (e.g., Sybil flood). | `false` (budget protected) |
| `cluster_independent` | Same underlying topic/problem reported by **distinct independent principals/evidence**. | `false` (increments `independent_source_count`) |
| `append_delta` | Existing topic/cluster, but carries **novel facts or a new failure case** (`delta_facts`). | `true` (inspect delta only) |
| `preserve_contradiction` | High semantic/lexical similarity to an existing item, **BUT opposite conclusion/polarity**. | `true` (sets `contradicts_id`) |
| `trusted_exception` | Out-of-interest topic solemnly recommended by a locally trusted peer (`sender_trust >= threshold`). | `true` (records `recommender_node_id`, `recommendation_reason`) |
| `reject_budget_exceeded` | Receiver daily ingress/storage/compute budget exhausted. | `false` |

### 3.2 Critical Safety Invariant: Contradictions MUST NEVER Be Merged
Near-identical text frequently signals a surgical counterexample that flips one premise or conclusion (e.g. `"Method X converges"` vs `"Method X fails to converge"` or `"方法X有效"` vs `"方法X在边界条件下失效"`).
- A conforming pre-screener MUST evaluate polarity/negation cues before collapsing a high-similarity message into an existing cluster.
- When opposite polarity is detected against an existing message `M`, the screener MUST emit `ScreenDecision = "preserve_contradiction"`, MUST set `contradicts_id = M.message_id`, and MUST NOT silently deduplicate it as a Sybil paraphrase.

### 3.3 Reversible Clustering & Private-Topic Leak Guard
- Nodes SHOULD support `UnmergeCluster(cluster_id, message_id)` and `ReplaceRepresentative(cluster_id, message_id)` to repair mistaken merges.
- Before publishing a public message, recommendation, or query, a node SHOULD check its `private_local` topics (`CheckPrivateTopicLeak`) and warn the operator if public text semantically leaks a private interest.
