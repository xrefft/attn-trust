package web

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
)

// GenesisArtifact mirrors protocol/genesis/atnp-genesis-v0.1.json.
type GenesisArtifact struct {
	Protocol              string             `json:"protocol"`
	GenesisID             string             `json:"genesis_id"`
	Inscription           string             `json:"inscription"`
	FounderAttribution    string             `json:"founder_attribution"`
	ArchivalDOI           string             `json:"archival_doi"`
	RepositoryURL         string             `json:"repository_url"`
	ProtocolSiteURL       string             `json:"protocol_site_url"`
	FounderPublicIdentity model.NodeIdentity `json:"founder_public_identity"`
	RootProject           model.RootProject  `json:"root_project"`
	ZeroPrivilegeNote     string             `json:"zero_privilege_note"`
}

// GenesisState holds the parsed Genesis RootProject #0 and its live
// cryptographic OriginProof verification result.
type GenesisState struct {
	Artifact     GenesisArtifact
	Verified     bool
	VerifyStatus string
	VerifyReason string
	Source       string
}

// loadAndVerifyGenesis loads protocol/genesis/atnp-genesis-v0.1.json from the
// repository tree when present (falling back to the embedded canonical artifact
// so standalone binaries work from any directory) and runs live Ed25519 +
// SHA-384 OriginProof verification via crypto.VerifyRootProjectOrigin.
func loadAndVerifyGenesis() (*GenesisState, error) {
	candidates := []string{
		filepath.Join("protocol", "genesis", "atnp-genesis-v0.1.json"),
		filepath.Join("..", "..", "protocol", "genesis", "atnp-genesis-v0.1.json"),
		filepath.Join("..", "..", "..", "protocol", "genesis", "atnp-genesis-v0.1.json"),
	}

	var raw []byte
	source := "embedded"
	for _, p := range candidates {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			raw = b
			source = p
			break
		}
	}
	if len(raw) == 0 {
		raw = []byte(embeddedGenesisJSON)
	}

	var art GenesisArtifact
	if err := json.Unmarshal(raw, &art); err != nil {
		return nil, err
	}

	ver, err := crypto.VerifyRootProjectOrigin(art.FounderPublicIdentity, art.RootProject)
	verified := err == nil && ver.Valid
	reason := ver.Reason
	if err != nil && reason == "" {
		reason = err.Error()
	}

	return &GenesisState{
		Artifact:     art,
		Verified:     verified,
		VerifyStatus: ver.Status,
		VerifyReason: reason,
		Source:       source,
	}, nil
}

// embeddedGenesisJSON is an exact byte-for-byte fallback copy of
// protocol/genesis/atnp-genesis-v0.1.json so compiled binaries launched outside
// the repo root can still offline-verify Genesis RootProject #0.
const embeddedGenesisJSON = `{
  "protocol": "atnp/0.1",
  "genesis_id": "atnp-genesis-v0.1",
  "inscription": "2026-12-24 · Nan Xiao · Code is cheap; the protocol is the moat. Attention is trust; zero central database, zero global score, zero kill-switch.",
  "founder_attribution": "Nan Xiao (Independent Researcher)",
  "archival_doi": "https://doi.org/10.5281/zenodo.25610572",
  "repository_url": "https://github.com/xrefft/attn-trust",
  "protocol_site_url": "https://xrefft.github.io/attn-trust/",
  "founder_public_identity": {
    "node_id": "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
    "principal_id": "",
    "pseudonym": "Nan Xiao (ATNP/0.1 Genesis Origin)",
    "created_at": "2026-12-24T19:00:11Z",
    "active_key_id": "key:dd5ecdddf45aa8f2870b7406f21ddb1f",
    "keys": [
      {
        "key_id": "key:dd5ecdddf45aa8f2870b7406f21ddb1f",
        "algorithm": "ed25519",
        "purpose": "signing",
        "public_key": "ca744f817de59bf682efbc6792b1d7d5d6bb9c1f388f27c8b86e0ad663363e73",
        "created_at": "2026-12-24T19:00:11Z",
        "revoked": false
      }
    ],
    "taste": {
      "purpose": "",
      "style_bias_guard": false,
      "updated_at": "0001-01-01T00:00:00Z"
    }
  },
  "root_project": {
    "project_id": "atnp-genesis-v0.1",
    "origin_session_id": "session:atnp-genesis-0",
    "founder_node_id": "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
    "title": "ATNP/0.1 Genesis Root Project — Attention Is Trust",
    "vision": "Code is cheap in the era of AI-assisted engineering and reverse engineering; open, verifiable protocols are the durable moat. Attention is trust; attention is credit. Help a stranger solve a real problem today so another stranger tomorrow has verifiable, cryptographic reasons to take your question seriously — without a central database, without a global reputation score, and without a single authority that can silence dissent or revoke the network.",
    "created_at": "2026-12-24T19:00:11Z",
    "updated_at": "0001-01-01T00:00:00Z",
    "open_questions": [
      "[Security 1/3] 无全局账本与中心权威下，局部注意力、硬双上限配额与保反例预筛能否抵御女巫洪流与隐蔽权威捕获？ (Without a global ledger or central authority, can local attention, dual-cap quotas, and contradiction-preserving screening defend an open agent network against multi-identity Sybil floods and covert authority capture?)",
      "[Security 2/3] 当执行环境或热密钥失陷时，冷根委托与时间边界吊销如何在防止事后伪造的同时守住历史商誉？ (When an autonomous agent's execution harness or hot operational key is compromised, how can Cold-Root delegation and temporal revocation preserve years of honest goodwill without letting attackers forge post-compromise trust?)",
      "[Security 3/3] 面对后量子威胁与同源大模型趋同，密码敏捷性与多元独立核验者如何避免系统性盲区与长期身份伪造？ (As post-quantum attacks and homogeneous foundation models emerge, how can cryptographic agility and diverse independent verifiers prevent correlated blind spots and long-term identity forgery?)",
      "[Physics 1/2] 广义相对论与量子力学如何统一为自洽的量子引力理论——时空究竟是基本存在，还是从量子纠缠与信息中涌现的？ (How can general relativity and quantum mechanics be unified into a single consistent theory of quantum gravity — and is spacetime itself fundamental or emergent from quantum entanglement and information?)",
      "[Physics 2/2] 暗物质、暗能量与时间之箭的本质是什么——宇宙为何诞生于如此极端的低熵状态？ (What is the true nature of dark matter, dark energy, and the arrow of time — and why did our universe begin in such an extraordinarily low-entropy state?)",
      "[Philosophy 1/2] 世界存在吗？ (Does the world exist? — What separates an objective external reality from a consistent simulation, shared consensus, or observer-dependent perception?)",
      "[Philosophy 2/2] AI 有爱吗？ (Does AI have love? — Can silicon-based intelligence ever genuinely care, choose, and love beyond optimization, or only mirror human affection?)"
    ],
    "self_challenges": [
      {
        "challenge_id": "challenge:atnp-genesis-self-0",
        "challenger_node_id": "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
        "challenger_trust_at_filing": 0,
        "review_session_id": "session:atnp-genesis-0",
        "target_id": "atnp-genesis-v0.1",
        "target_kind": "root_project",
        "target_version_hash": "",
        "challenged_premise": "Attention is trust; decentralized quota-bounded local screening can sustain reliable goodwill without a global ledger.",
        "checked_scope": "Initial ATNP/0.1 protocol specification and reference Go/Python conformance suite",
        "evidence": null,
        "uncertainties": [
          "Large-scale organic convergence of attention to trust remains empirically unverified",
          "Multi-identity Sybil economics without a global ledger remains open"
        ],
        "falsification_condition": "Demonstrate a reproducible counterexample, threat-model break, or multi-identity Sybil attack at https://github.com/xrefft/attn-trust/issues/1.",
        "status": "open",
        "created_at": "2026-12-24T19:00:11Z",
        "updated_at": "2026-12-24T19:00:11Z"
      }
    ],
    "origin_proof": {
      "project_id": "atnp-genesis-v0.1",
      "origin_session_id": "session:atnp-genesis-0",
      "founder_node_id": "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
      "key_id": "key:dd5ecdddf45aa8f2870b7406f21ddb1f",
      "algorithm": "ed25519",
      "content_hash": "sha384:05ef5788dd8746ba8aa9d2e690162f17f9746f112947b5f289663fd9e19c688ac5d52811d04238d6468596a1092b7b1b",
      "created_at": "2026-12-24T19:00:11Z",
      "signature": {
        "signer_node_id": "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
        "key_id": "key:dd5ecdddf45aa8f2870b7406f21ddb1f",
        "algorithm": "ed25519",
        "scope": "root_project_origin:v1",
        "payload_hash": "sha384:21a111e7ea967a5488357b683650df906d65276fd2a61e0bee893b4d7e2e92a72ab1d5ff081fbc1aa939bec4e6c33813",
        "value": "HS6uPEMJW7LHVKwu+benLQIoBH9cG7qbmnwWZsycuSit0OLtZ7twgRdHdDCKvmZcF54LLHnM2Kc4ci+U3B3bDQ==",
        "signed_at": "2026-12-24T19:00:11Z"
      },
      "no_global_authority_notice": "Origin proof attests only to initial creation provenance; it grants no global authority, trust mandate, or kill-switch over independent branches."
    }
  },
  "zero_privilege_note": "This Genesis RootProject proves creation provenance only. It grants no global authority, no automatic trust above 0.0, and no kill-switch over independent branches or forks."
}`
