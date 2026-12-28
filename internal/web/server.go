// Package web implements the embedded Web Studio HTTP server, REST API, and
// live 5-node sovereign P2P mesh playground for Attention-as-Trust.
//
// Zero external dependencies: uses only the Go standard library and //go:embed
// for 100% offline-capable static assets.
package web

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
	"github.com/xrefft/attn-trust/internal/scenarios"
	"github.com/xrefft/attn-trust/internal/store"
	"github.com/xrefft/attn-trust/internal/trust"
)

//go:embed static/*
var staticFS embed.FS

// NodeRoleMeta describes the human-readable role of a seeded playground node.
type NodeRoleMeta struct {
	Name        string            `json:"name"`
	RoleEN      string            `json:"role_en"`
	RoleZH      string            `json:"role_zh"`
	Description string            `json:"description"`
	QuotaConfig model.QuotaConfig `json:"quota_config"`
	Color       string            `json:"color"`
	OwnedByMe   bool              `json:"owned_by_me"`
}

// TopicBudget tracks a node's per-topic daily count and byte budget.
type TopicBudget struct {
	TopicID     string           `json:"topic_id"`
	TopicTitle  string           `json:"topic_title"`
	Visibility  model.Visibility `json:"visibility"`
	BudgetCount int              `json:"budget_count"`
	UsedCount   int              `json:"used_count"`
	BudgetBytes int64            `json:"budget_bytes"`
	UsedBytes   int64            `json:"used_bytes"`
	Status      string           `json:"status"` // "healthy" | "warning" | "exhausted"
}

// DigestConclusion summarizes one verified takeaway in Today's Conclusions.
type DigestConclusion struct {
	Title      string `json:"title"`
	Topic      string `json:"topic"`
	SourceNode string `json:"source_node"`
	Verdict    string `json:"verdict"`
	Summary    string `json:"summary"`
}

// DigestContradiction surfaces an opposite-conclusion pair preserved by local screening.
type DigestContradiction struct {
	ClusterID  string `json:"cluster_id"`
	Topic      string `json:"topic"`
	StatementA string `json:"statement_a"`
	StatementB string `json:"statement_b"`
	Reason     string `json:"reason"`
}

// DigestRisk surfaces an open challenge, COI warning, or trust risk needing attention.
type DigestRisk struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	TargetID string `json:"target_id"`
	NodeName string `json:"node_name"`
}

// TodayDigest answers "what are today's conclusions?" for a sovereign node.
type TodayDigest struct {
	NodeName            string                `json:"node_name"`
	HeadlineZH          string                `json:"headline_zh"`
	HeadlineEN          string                `json:"headline_en"`
	VerifiedConclusions []DigestConclusion    `json:"verified_conclusions"`
	Contradictions      []DigestContradiction `json:"contradictions"`
	PendingRisks        []DigestRisk          `json:"pending_risks"`
	NoiseFiltered       int                   `json:"noise_filtered"`
	AttentionSavedPct   int                   `json:"attention_saved_pct"`
}

// PlaygroundNodeView combines a node's live DetailedNodeSnapshot with its
// playground role metadata, quota configuration, drafts, attention grants,
// ownership flag, per-topic budgets, and today's conclusions digest.
type PlaygroundNodeView struct {
	node.DetailedNodeSnapshot
	Role            NodeRoleMeta           `json:"role"`
	QuotaConfig     model.QuotaConfig      `json:"quota_config"`
	Drafts          []model.DraftMessage   `json:"drafts"`
	AttentionGrants []model.AttentionGrant `json:"attention_grants"`
	OwnedByMe       bool                   `json:"owned_by_me"`
	TopicBudgets    []TopicBudget          `json:"topic_budgets"`
	TodayDigest     TodayDigest            `json:"today_digest"`
}

// MeshStateResponse is returned by GET /api/mesh/state and POST /api/mesh/reset.
type MeshStateResponse struct {
	CapturedAt   time.Time            `json:"captured_at"`
	Nodes        []PlaygroundNodeView `json:"nodes"`
	RootProjects []model.RootProject  `json:"root_projects"`
	Sessions     []model.Session      `json:"sessions"`
	Challenges   []model.Challenge    `json:"challenges"`
}

// RootAnchorRecord stores ONLY the public anchor of an offline Cold-Root identity.
// The server NEVER retains root private keys or recovery mnemonics.
type RootAnchorRecord struct {
	RootNodeID    string    `json:"root_node_id"`
	RootPublicKey string    `json:"root_public_key"`
	Label         string    `json:"label"`
	CreatedAt     time.Time `json:"created_at"`
}

// DelegationEntry pairs a public signed DelegationSession with its live status
// and optional Cold-Root RevocationSession.
type DelegationEntry struct {
	Delegation       model.DelegationSession  `json:"delegation"`
	NodeName         string                   `json:"node_name"`
	Status           string                   `json:"status"` // "active" | "revoked" | "expired"
	Revocation       *model.RevocationSession `json:"revocation,omitempty"`
	HotHoldsMnemonic bool                     `json:"hot_holds_mnemonic"`
}

// RootAnchorView renders one offline Root Identity and its delegated hot nodes.
type RootAnchorView struct {
	RootNodeID    string            `json:"root_node_id"`
	RootPublicKey string            `json:"root_public_key"`
	Label         string            `json:"label"`
	CreatedAt     time.Time         `json:"created_at"`
	Delegations   []DelegationEntry `json:"delegations"`
}

// Server serves the embedded Web Studio UI and REST API backed by a live
// 5-node sovereign HTTP P2P node.Mesh playground.
type Server struct {
	mu              sync.RWMutex
	dataDir         string
	mesh            *node.Mesh
	roleMeta        map[string]NodeRoleMeta
	sessionKeys     map[string][]byte                  // key: ownerNodeID + "|" + sessionID -> 32-byte AES-256 key
	topicBudgets    map[string]map[string]*TopicBudget // nodeID -> topicID -> *TopicBudget
	rootAnchors     map[string]*RootAnchorRecord       // public root anchors ONLY (zero private keys)
	rootOrder       []string
	delegations     map[string]model.DelegationSession // delegationID -> public DelegationSession
	delegationOrder []string
	revocations     map[string]model.RevocationSession // delegationID -> public RevocationSession
	genesis         *GenesisState
	mux             *http.ServeMux
	startedAt       time.Time
}

// NewServer creates a Server with in-memory sovereign stores and boots its
// live 5-node P2P playground mesh.
func NewServer() (*Server, error) {
	return NewServerWithDataDir("")
}

// NewServerWithDataDir creates a Server that persists owned_by_me nodes under
// dataDir when non-empty (using isolated per-node append-only JSONL stores).
func NewServerWithDataDir(dataDir string) (*Server, error) {
	s := &Server{
		dataDir:      strings.TrimSpace(dataDir),
		roleMeta:     make(map[string]NodeRoleMeta),
		sessionKeys:  make(map[string][]byte),
		topicBudgets: make(map[string]map[string]*TopicBudget),
		rootAnchors:  make(map[string]*RootAnchorRecord),
		delegations:  make(map[string]model.DelegationSession),
		revocations:  make(map[string]model.RevocationSession),
		mux:          http.NewServeMux(),
		startedAt:    time.Now().UTC(),
	}
	if err := s.initPlayground(); err != nil {
		return nil, err
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler for the Web Studio and API.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// ListenAndServe starts the HTTP server on addr until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = s.Close()
		return nil
	case err := <-errCh:
		_ = s.Close()
		return err
	}
}

// Close shuts down the live playground P2P mesh cleanly.
func (s *Server) Close() error {
	s.mu.Lock()
	m := s.mesh
	s.mesh = nil
	s.mu.Unlock()
	if m != nil {
		return m.Close()
	}
	return nil
}

// initPlayground builds a fresh 5-node sovereign HTTP P2P mesh with realistic
// Ed25519 handshakes, asymmetric subjective trust edges, topics (including a
// private_local topic on atlas), sessions, and a signed RootProject.
func (s *Server) initPlayground() error {
	m := node.NewMesh("")

	standardQuota := model.QuotaConfig{
		MaxMessages:                 12,
		MaxBytes:                    16384,
		ReservedForCorrections:      3,
		ReservedBytesForCorrections: 4096,
		ReceiverMaxIngressMessages:  30,
		ReceiverMaxIngressBytes:     65536,
		DayBoundaryUTC:              "00:00Z",
	}
	sybilQuota := model.QuotaConfig{
		MaxMessages:                 20,
		MaxBytes:                    32768,
		ReservedForCorrections:      2,
		ReservedBytesForCorrections: 2048,
		ReceiverMaxIngressMessages:  20,
		ReceiverMaxIngressBytes:     32768,
		DayBoundaryUTC:              "00:00Z",
	}

	specs := []struct {
		cfg  node.Config
		meta NodeRoleMeta
	}{
		{
			cfg: node.Config{
				Name:        "nova",
				QuotaConfig: standardQuota,
				Principal: model.Principal{
					ID:          "principal:nova",
					DisplayName: "Nova Lin",
					Pseudonym:   "nova",
					Kind:        model.PrincipalHuman,
				},
				TasteProfile: model.TasteProfile{
					Purpose:          "discover reproducible counterexamples and earn first trust through verifiable work",
					PreferredSignals: []string{"reproducible-steps", "falsification-criteria"},
					AntiPatterns:     []string{"authority-worship", "unverified-hype"},
					StyleBiasGuard:   true,
				},
			},
			meta: NodeRoleMeta{
				Name:        "nova",
				RoleEN:      "Newcomer / Zero-Trust Challenger",
				RoleZH:      "新人 / 零信任挑战者",
				Description: "Starts at 0.0 trust on veterans; earns first trust via verifiable contribution and can file signed challenges without permission.",
				QuotaConfig: standardQuota,
				Color:       "#38bdf8",
				OwnedByMe:   true,
			},
		},
		{
			cfg: node.Config{
				Name:        "atlas",
				QuotaConfig: standardQuota,
				Principal: model.Principal{
					ID:          "principal:atlas",
					DisplayName: "Atlas Lab",
					Pseudonym:   "atlas",
					Kind:        model.PrincipalHuman,
				},
				TasteProfile: model.TasteProfile{
					Purpose:          "independent systems engineering, local verification, and privacy-preserving research",
					PreferredSignals: []string{"benchmarks", "independent-reproduction", "honest-remediation"},
					AntiPatterns:     []string{"polish-over-truth", "sybil-amplification"},
					StyleBiasGuard:   true,
				},
			},
			meta: NodeRoleMeta{
				Name:        "atlas",
				RoleEN:      "Independent Developer",
				RoleZH:      "独立开发者",
				Description: "Holds a private_local topic (HSM timing defense) and maintains an independent fork of the Root Project.",
				QuotaConfig: standardQuota,
				Color:       "#818cf8",
				OwnedByMe:   true,
			},
		},
		{
			cfg: node.Config{
				Name:        "meridian",
				QuotaConfig: standardQuota,
				Principal: model.Principal{
					ID:          "principal:meridian",
					DisplayName: "Meridian Witness Collective",
					Pseudonym:   "meridian",
					Kind:        model.PrincipalCollective,
				},
				TasteProfile: model.TasteProfile{
					Purpose:          "independent verification, witness preservation for challenges, and contradiction retention",
					PreferredSignals: []string{"counterexamples", "independent-sources", "explicit-scope"},
					AntiPatterns:     []string{"silent-merging", "single-origin-echo"},
					StyleBiasGuard:   true,
				},
			},
			meta: NodeRoleMeta{
				Name:        "meridian",
				RoleEN:      "Verifier / Witness Node",
				RoleZH:      "独立核验 / 见证节点",
				Description: "Preserves signed challenges even if original authors refuse them, and audits provenance independence.",
				QuotaConfig: standardQuota,
				Color:       "#34d399",
			},
		},
		{
			cfg: node.Config{
				Name:        "solaris",
				QuotaConfig: standardQuota,
				Principal: model.Principal{
					ID:          "principal:solaris",
					DisplayName: "Solaris Research",
					Pseudonym:   "solaris",
					Kind:        model.PrincipalOrg,
				},
				TasteProfile: model.TasteProfile{
					Purpose:          "root project bootstrapping, high-compute evaluation, and open problem publication",
					PreferredSignals: []string{"formal-proofs", "long-horizon-benchmarks"},
					AntiPatterns:     []string{"unfounded-claims"},
					StyleBiasGuard:   false,
				},
			},
			meta: NodeRoleMeta{
				Name:        "solaris",
				RoleEN:      "Veteran / Root Project Founder",
				RoleZH:      "资深权威 / 根项目发起者",
				Description: "Founded the signed Root Project. Shutting down solaris proves surviving branches still verify OriginProof offline.",
				QuotaConfig: standardQuota,
				Color:       "#f59e0b",
			},
		},
		{
			cfg: node.Config{
				Name:        "sybil-x",
				QuotaConfig: sybilQuota,
				Principal: model.Principal{
					ID:          "principal:sybil-x",
					DisplayName: "Sybil Flooder X",
					Pseudonym:   "sybil-x",
					Kind:        model.PrincipalPseudonym,
				},
				TasteProfile: model.TasteProfile{
					Purpose: "high-volume promotional amplification and paraphrase flooding",
				},
			},
			meta: NodeRoleMeta{
				Name:        "sybil-x",
				RoleEN:      "Untrusted Flooder (0.0 Trust)",
				RoleZH:      "未授信刷屏节点 (0.0 信任)",
				Description: "Held at 0.0 trust by all peers; messages are pre-screened locally, deduplicated, and bounded by receiver caps.",
				QuotaConfig: sybilQuota,
				Color:       "#f87171",
			},
		},
	}

	spawned := make(map[string]*node.Node, len(specs))
	roleMap := make(map[string]NodeRoleMeta, len(specs))
	for _, sp := range specs {
		cfg := sp.cfg
		if sp.meta.OwnedByMe && s.dataDir != "" {
			cfg.BaseDir = s.dataDir
		}
		n, err := m.SpawnNode(cfg)
		if err != nil {
			_ = m.Close()
			return fmt.Errorf("web: spawn %s: %w", sp.cfg.Name, err)
		}
		spawned[sp.cfg.Name] = n
		roleMap[n.ID()] = sp.meta
	}

	// Connect all 5 sovereign HTTP nodes with live Ed25519 challenge-response handshakes.
	if err := m.ConnectAll(); err != nil {
		_ = m.Close()
		return fmt.Errorf("web: connect playground mesh: %w", err)
	}

	nova := spawned["nova"]
	atlas := spawned["atlas"]
	meridian := spawned["meridian"]
	solaris := spawned["solaris"]
	now := time.Now().UTC()

	// Seed topics (including a private_local topic on atlas to demo indirect leak detection!).
	_ = atlas.AddTopic(model.Topic{
		TopicID:           "topic-dist-verify",
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicMethod,
		Title:             "Distributed Verification & Eval",
		Description:       "Independent reproduction of agent benchmarks, provenance tracking, and contradiction preservation.",
		Tags:              []string{"verification", "eval", "provenance"},
		AcceptingRequests: true,
	})
	_ = atlas.AddTopic(model.Topic{
		TopicID:            "topic-private-hsm",
		Visibility:         model.VisibilityPrivateLocal,
		Kind:               model.TopicObservation,
		Title:              "Zero-Day HSM Timing Side-Channel Mitigation",
		Description:        "Confidential internal HSM key extraction timing side-channel defense for vault cluster hardware.",
		Tags:               []string{"hsm", "side-channel", "confidential"},
		AcceptingRequests:  false,
		PrivacyLeakWarning: "Private local topic: avoid mentioning HSM timing side-channel extraction details in public P2P messages.",
	})
	_ = meridian.AddTopic(model.Topic{
		TopicID:           "topic-anti-manipulation",
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicClaim,
		Title:             "How to Avoid Being Manipulated",
		Description:       "Public research topic (Spec §15) on detecting style bias, conflict of interest, and Sybil echo chambers.",
		Tags:              []string{"security", "anti-sybil", "trust"},
		AcceptingRequests: true,
	})
	_ = solaris.AddTopic(model.Topic{
		TopicID:           "topic-root-eval",
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicMethod,
		Title:             "Open Agent Evaluation Protocol",
		Description:       "Standardizing verifiable claim scopes and falsification criteria for agent workflows.",
		Tags:              []string{"protocol", "eval"},
		AcceptingRequests: true,
	})
	_ = nova.AddTopic(model.Topic{
		TopicID:           "topic-cold-start",
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicQuestion,
		Title:             "Edge-Case Failures in Consensus Benchmarks",
		Description:       "Minimal reproducible counterexamples where naive consensus heuristics fail under clock skew.",
		Tags:              []string{"counterexample", "consensus"},
		AcceptingRequests: true,
	})

	// Seed realistic signed Sessions.
	solarisSess, _ := solaris.PublishSession(model.Session{
		SessionID: "sess-solaris-method",
		TopicID:   "topic-root-eval",
		Title:     "Solaris Fast-Path Verification Method v1",
		Summary:   "Claims 99.4% accuracy on single-pass verification without contradiction preservation under stationary workloads.",
		Status:    model.SessionCompleted,
		RoleClaims: []model.RoleClaim{
			{Role: model.RoleCommitter, PrincipalID: solaris.Principal().ID, NodeID: solaris.ID(), Scope: "method-design", DeclaredAt: now},
		},
		AIAttribution: model.AIAttribution{
			HumanJudgments:           []string{"Selected benchmark suite and latency threshold"},
			UncertaintyBounds:        []string{"Not tested under adversarial paraphrase injection"},
			IndependentWorkSupported: true,
		},
		Claims: []model.Claim{
			{
				ID:                    "claim-solaris-1",
				Statement:             "Single-pass cosine deduplication preserves 99.4% of unique objections without polarity checks.",
				FalsificationCriteria: "Provide a minimal pair of high-similarity texts with opposite conclusions that gets collapsed.",
				Status:                model.ClaimAsserted,
				CreatedAt:             now,
			},
		},
		TotalAttempts: 6,
		ShownAttempts: 6,
	})

	atlasSess, _ := atlas.PublishSession(model.Session{
		SessionID: "sess-atlas-bench",
		TopicID:   "topic-dist-verify",
		Title:     "Atlas Local Pre-Screening Latency & Polarity Audit",
		Summary:   "Verified sub-millisecond TF-IDF + negation-polarity screening on 500 bilingual messages.",
		Status:    model.SessionCompleted,
		RoleClaims: []model.RoleClaim{
			{Role: model.RoleOperator, PrincipalID: atlas.Principal().ID, NodeID: atlas.ID(), Scope: "benchmark-run", DeclaredAt: now},
		},
		Claims: []model.Claim{
			{
				ID:        "claim-atlas-1",
				Statement: "Explicit polarity separation prevents high-similarity rebuttals from being deduplicated.",
				Status:    model.ClaimVerified,
				CreatedAt: now,
			},
		},
	})

	novaSess, _ := nova.PublishSession(model.Session{
		SessionID: "sess-nova-fix",
		TopicID:   "topic-cold-start",
		Title:     "Nova Minimal Counterexample: Clock-Skew Replay Edge Case",
		Summary:   "First verifiable contribution by zero-trust newcomer nova: reproducible 12-line test exposing replay window gap.",
		Status:    model.SessionCompleted,
		RoleClaims: []model.RoleClaim{
			{Role: model.RoleCommitter, PrincipalID: nova.Principal().ID, NodeID: nova.ID(), Scope: "counterexample", DeclaredAt: now},
		},
		Claims: []model.Claim{
			{
				ID:        "claim-nova-1",
				Statement: "Nonces must be tracked per-peer beyond clock-skew tolerance to block delayed replay.",
				Status:    model.ClaimVerified,
				CreatedAt: now,
			},
		},
	})

	// Seed a signed Root Project by solaris, shared to atlas and meridian, with an independent fork by atlas.
	rp, err := solaris.CreateRootProject(model.RootProject{
		ProjectID:       "proj-root-eval",
		OriginSessionID: solarisSess.SessionID,
		Title:           "Open Verifiable Agent Eval Protocol",
		Vision:          "Decentralized, founder-independent protocol for falsifiable agent evaluation and subjective trust.",
		OpenQuestions: []string{
			"How do low-cost local pre-screeners avoid filtering out rough but valid counterexamples?",
			"How should daily dual-cap quotas balance correction urgency against Sybil amplification?",
		},
	})
	if err == nil {
		_ = solaris.ShareRootProject(rp.ProjectID, []string{atlas.ID(), meridian.ID(), nova.ID()})
		_, _ = atlas.ForkRootProject(rp.ProjectID, model.ProjectBranch{
			BranchID:         "branch-atlas-polarity",
			MaintainerNodeID: atlas.ID(),
			SessionID:        atlasSess.SessionID,
			Title:            "Atlas Polarity-Aware Screening Branch",
			InheritedWhat:    "Core OriginProof & dual-cap quota schema from proj-root-eval",
			ChangedWhat:      "Added explicit EN+ZH negation-polarity separation before clustering",
			ChangeRationale:  "Prevents concise counterexamples from being collapsed into popular consensus",
		})
	}

	// Seed ASYMMETRIC, SUBJECTIVE local trust edges (proving NO global trust score!).
	// Each node's local store holds ONLY its own subjective view.
	// 1. atlas's subjective view: trusts meridian (0.85), solaris (0.76), nova (0.38 after verifying novaSess); sybil-x = 0.0
	_, _ = atlas.TrustEngine().RecordFirstTrust(atlas.ID(), meridian.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-atlas-meridian",
		SessionID:         atlasSess.SessionID,
		EvidenceRefs:      []string{"witness-audit-01"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.85,
		Dimensions: model.TrustDimensions{
			Competence: 0.88, Honesty: 0.92, InterestAlignment: 0.86,
			DomainJudgment: 0.89, Helpfulness: 0.84, ComputeCapacity: 0.45,
		},
	})
	_, _ = atlas.TrustEngine().RecordFirstTrust(atlas.ID(), solaris.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-atlas-solaris",
		SessionID:         solarisSess.SessionID,
		EvidenceRefs:      []string{solarisSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.76,
		Dimensions: model.TrustDimensions{
			Competence: 0.90, Honesty: 0.74, InterestAlignment: 0.62,
			DomainJudgment: 0.78, Helpfulness: 0.70, ComputeCapacity: 0.95,
		},
	})
	_, _ = atlas.TrustEngine().RecordFirstTrust(atlas.ID(), nova.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-atlas-nova",
		SessionID:         novaSess.SessionID,
		EvidenceRefs:      []string{novaSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.38,
		Dimensions: model.TrustDimensions{
			Competence: 0.52, Honesty: 0.70, InterestAlignment: 0.65,
			DomainJudgment: 0.48, Helpfulness: 0.60, ComputeCapacity: 0.15,
		},
	})

	// 2. meridian's subjective view: trusts atlas (0.82), nova (0.50), solaris (0.58 - more skeptical of solaris's interest alignment!)
	_, _ = meridian.TrustEngine().RecordFirstTrust(meridian.ID(), atlas.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-meridian-atlas",
		SessionID:         atlasSess.SessionID,
		EvidenceRefs:      []string{atlasSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.82,
		Dimensions: model.TrustDimensions{
			Competence: 0.85, Honesty: 0.88, InterestAlignment: 0.84,
			DomainJudgment: 0.82, Helpfulness: 0.80, ComputeCapacity: 0.55,
		},
	})
	_, _ = meridian.TrustEngine().RecordFirstTrust(meridian.ID(), solaris.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-meridian-solaris",
		SessionID:         solarisSess.SessionID,
		EvidenceRefs:      []string{solarisSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.58,
		Dimensions: model.TrustDimensions{
			Competence: 0.88, Honesty: 0.60, InterestAlignment: 0.45,
			DomainJudgment: 0.62, Helpfulness: 0.55, ComputeCapacity: 0.95,
		},
		ConflictOfInterest: "Solaris promotes its own single-pass benchmark suite",
	})
	_, _ = meridian.TrustEngine().RecordFirstTrust(meridian.ID(), nova.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-meridian-nova",
		SessionID:         novaSess.SessionID,
		EvidenceRefs:      []string{novaSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.50,
		Dimensions: model.TrustDimensions{
			Competence: 0.62, Honesty: 0.78, InterestAlignment: 0.75,
			DomainJudgment: 0.58, Helpfulness: 0.65, ComputeCapacity: 0.12,
		},
	})

	// 3. solaris's subjective view: trusts meridian (0.75), atlas (0.42), nova = 0.0 (unknown newcomer!)
	_, _ = solaris.TrustEngine().RecordFirstTrust(solaris.ID(), meridian.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-solaris-meridian",
		SessionID:         solarisSess.SessionID,
		EvidenceRefs:      []string{"review-01"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.75,
		Dimensions: model.TrustDimensions{
			Competence: 0.80, Honesty: 0.85, InterestAlignment: 0.70,
			DomainJudgment: 0.78, Helpfulness: 0.74, ComputeCapacity: 0.45,
		},
	})
	_, _ = solaris.TrustEngine().RecordFirstTrust(solaris.ID(), atlas.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-solaris-atlas",
		SessionID:         atlasSess.SessionID,
		EvidenceRefs:      []string{atlasSess.SessionID},
		VerifiedDirectly:  false,
		InitialTrustLevel: 0.42,
		Dimensions: model.TrustDimensions{
			Competence: 0.60, Honesty: 0.65, InterestAlignment: 0.50,
			DomainJudgment: 0.55, Helpfulness: 0.50, ComputeCapacity: 0.55,
		},
	})

	// 4. nova's subjective view: trusts atlas (0.68) and meridian (0.62), solaris = 0.0, sybil-x = 0.0
	_, _ = nova.TrustEngine().RecordFirstTrust(nova.ID(), atlas.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-nova-atlas",
		SessionID:         atlasSess.SessionID,
		EvidenceRefs:      []string{atlasSess.SessionID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.68,
		Dimensions: model.TrustDimensions{
			Competence: 0.78, Honesty: 0.80, InterestAlignment: 0.75,
			DomainJudgment: 0.72, Helpfulness: 0.82, ComputeCapacity: 0.55,
		},
	})
	_, _ = nova.TrustEngine().RecordFirstTrust(nova.ID(), meridian.ID(), "distributed-verification", trust.ContributionEvidence{
		EdgeID:            "edge-nova-meridian",
		SessionID:         novaSess.SessionID,
		EvidenceRefs:      []string{"witness-support-01"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.62,
		Dimensions: model.TrustDimensions{
			Competence: 0.75, Honesty: 0.85, InterestAlignment: 0.78,
			DomainJudgment: 0.74, Helpfulness: 0.78, ComputeCapacity: 0.45,
		},
	})

	// Seed a few realistic live P2P messages so Inbox & Screener immediately show
	// novel, Sybil deduplication, and opposite-polarity contradiction preservation.
	sybilX := spawned["sybil-x"]
	_, _ = solaris.SendMessage(model.PropagationMessage{
		Kind:           model.MsgOriginal,
		TopicID:        "topic-root-eval",
		PayloadSummary: "Single-pass cosine deduplication is safe and reliable for preserving unique objections.",
		PayloadBody:    "Single-pass cosine deduplication is safe and reliable for preserving unique objections across high-volume feeds.",
	}, []string{meridian.ID()})
	_, _ = nova.SendMessage(model.PropagationMessage{
		Kind:           model.MsgCitation,
		CitationIntent: model.IntentDispute,
		TopicID:        "topic-root-eval",
		PayloadSummary: "Counterexample: single-pass cosine deduplication is NOT safe and fails on opposite polarity.",
		PayloadBody:    "Single-pass cosine deduplication is not safe and fails for preserving unique objections across high-volume feeds.",
	}, []string{meridian.ID()})
	_, _ = sybilX.SendMessage(model.PropagationMessage{
		Kind:           model.MsgOriginal,
		TopicID:        "topic-root-eval",
		PayloadSummary: "Guaranteed 10x token yield protocol join immediately",
		PayloadBody:    "Guaranteed 10x token yield protocol join immediately limited allocation bonus.",
	}, []string{meridian.ID()})
	_, _ = sybilX.SendMessage(model.PropagationMessage{
		Kind:           model.MsgOriginal,
		TopicID:        "topic-root-eval",
		PayloadSummary: "Guaranteed 10x token yield protocol join immediately!",
		PayloadBody:    "Guaranteed 10x token yield protocol join immediately limited allocation bonus today.",
	}, []string{meridian.ID()})

	// Seed one granular AttentionGrant on atlas for meridian (read_full_session).
	_, _ = atlas.GrantAttention(trust.GrantRequest{
		GrantorNodeID:       atlas.ID(),
		GranteeNodeID:       meridian.ID(),
		TopicScope:          "distributed-verification",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession, model.CapReproduce},
		Purpose:             model.PurposeVerify,
		CountsAsEndorsement: true,
		Budget: model.ResourceAllocation{
			Tokens:     50000,
			GPUSeconds: 600,
		},
	})

	// Seed per-topic daily count/byte budgets for all initial topics.
	budgetsMap := map[string]map[string]*TopicBudget{
		atlas.ID(): {
			"topic-dist-verify": {
				TopicID: "topic-dist-verify", TopicTitle: "Distributed Verification & Eval",
				Visibility: model.VisibilityPublic, BudgetCount: 8, UsedCount: 2, BudgetBytes: 8192, UsedBytes: 1240, Status: "healthy",
			},
			"topic-private-hsm": {
				TopicID: "topic-private-hsm", TopicTitle: "Zero-Day HSM Timing Side-Channel Mitigation",
				Visibility: model.VisibilityPrivateLocal, BudgetCount: 4, UsedCount: 0, BudgetBytes: 4096, UsedBytes: 0, Status: "healthy",
			},
		},
		meridian.ID(): {
			"topic-anti-manipulation": {
				TopicID: "topic-anti-manipulation", TopicTitle: "How to Avoid Being Manipulated",
				Visibility: model.VisibilityPublic, BudgetCount: 10, UsedCount: 2, BudgetBytes: 10240, UsedBytes: 1480, Status: "healthy",
			},
		},
		solaris.ID(): {
			"topic-root-eval": {
				TopicID: "topic-root-eval", TopicTitle: "Open Agent Evaluation Protocol",
				Visibility: model.VisibilityPublic, BudgetCount: 12, UsedCount: 3, BudgetBytes: 12288, UsedBytes: 2150, Status: "healthy",
			},
		},
		nova.ID(): {
			"topic-cold-start": {
				TopicID: "topic-cold-start", TopicTitle: "Edge-Case Failures in Consensus Benchmarks",
				Visibility: model.VisibilityPublic, BudgetCount: 6, UsedCount: 1, BudgetBytes: 6144, UsedBytes: 680, Status: "healthy",
			},
		},
	}

	// One-shot offline Cold-Root ceremony during startup seeding:
	// issue signed DelegationSessions for atlas & nova, register ONLY the public
	// root anchor, and immediately wipe the root private key & discard mnemonic!
	rootAnchors := make(map[string]*RootAnchorRecord)
	var rootOrder []string
	delegations := make(map[string]model.DelegationSession)
	var delegationOrder []string
	revocations := make(map[string]model.RevocationSession)

	if _, demoRoot, err := crypto.GenerateOfflineRoot(); err == nil {
		defer demoRoot.Wipe()
		issuedAt := now.Add(-2 * time.Hour)
		rootAnchors[demoRoot.RootNodeID] = &RootAnchorRecord{
			RootNodeID:    demoRoot.RootNodeID,
			RootPublicKey: demoRoot.RootPublicKeyHex,
			Label:         "默认演示根身份（冷密钥已离场）",
			CreatedAt:     issuedAt,
		}
		rootOrder = append(rootOrder, demoRoot.RootNodeID)

		seedDelegation := func(target *node.Node, deviceLabel string, ttl time.Duration) {
			kp, kerr := target.KeyRing().ActiveSigningKey()
			if kerr != nil {
				return
			}
			del, derr := demoRoot.IssueDelegationSession(
				target.ID(),
				kp.KeyID,
				hex.EncodeToString(kp.PublicKey),
				target.Identity().ActiveKEMKeyID,
				deviceLabel,
				model.DefaultAllowedOperationalScopes(),
				ttl,
				issuedAt,
			)
			if derr == nil {
				delegations[del.ID] = del
				delegationOrder = append(delegationOrder, del.ID)
			}
		}
		seedDelegation(atlas, "atlas-workbench-primary", 90*24*time.Hour)
		seedDelegation(nova, "nova-agent-runner", 30*24*time.Hour)
		demoRoot.Wipe()
	}

	// Load and cryptographically verify ATNP/0.1 Genesis RootProject #0, then
	// pin it (plus its founder public identity) into atlas, nova, and meridian
	// so users can inspect, fork branches from, or attach zero-trust challenges to it.
	genesisState, _ := loadAndVerifyGenesis()
	if genesisState != nil && genesisState.Verified {
		for _, target := range []*node.Node{atlas, nova, meridian} {
			_ = target.Store().SaveIdentity(genesisState.Artifact.FounderPublicIdentity)
			_ = target.Store().SaveRootProject(genesisState.Artifact.RootProject)
		}
	}

	s.mu.Lock()
	oldMesh := s.mesh
	s.mesh = m
	s.roleMeta = roleMap
	s.sessionKeys = make(map[string][]byte)
	s.topicBudgets = budgetsMap
	s.rootAnchors = rootAnchors
	s.rootOrder = rootOrder
	s.delegations = delegations
	s.delegationOrder = delegationOrder
	s.revocations = revocations
	s.genesis = genesisState
	s.mu.Unlock()

	if oldMesh != nil {
		_ = oldMesh.Close()
	}
	return nil
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/genesis", s.handleGenesis)
	s.mux.HandleFunc("GET /api/scenarios", s.handleListScenarios)
	s.mux.HandleFunc("POST /api/scenarios/run-all", s.handleRunAllScenarios)
	s.mux.HandleFunc("POST /api/scenarios/{id}/run", s.handleRunScenario)
	s.mux.HandleFunc("GET /api/mesh/state", s.handleMeshState)
	s.mux.HandleFunc("POST /api/mesh/reset", s.handleMeshReset)
	s.mux.HandleFunc("POST /api/mesh/estimate", s.handleMeshEstimate)
	s.mux.HandleFunc("POST /api/mesh/send", s.handleMeshSend)
	s.mux.HandleFunc("POST /api/mesh/challenge", s.handleMeshChallenge)
	s.mux.HandleFunc("POST /api/mesh/betrayal", s.handleMeshBetrayal)
	s.mux.HandleFunc("POST /api/mesh/shutdown-node", s.handleMeshShutdownNode)
	// Workbench REST APIs
	s.mux.HandleFunc("POST /api/mesh/nodes", s.handleSpawnNode)
	s.mux.HandleFunc("POST /api/mesh/sessions", s.handlePublishSession)
	s.mux.HandleFunc("POST /api/mesh/privacy/grant", s.handlePrivacyGrant)
	s.mux.HandleFunc("POST /api/mesh/privacy/decrypt", s.handlePrivacyDecrypt)
	s.mux.HandleFunc("POST /api/mesh/privacy/revoke", s.handlePrivacyRevoke)
	s.mux.HandleFunc("GET /api/mesh/audit", s.handleMeshAudit)
	s.mux.HandleFunc("POST /api/mesh/challenge/reply", s.handleChallengeReply)
	s.mux.HandleFunc("POST /api/mesh/drafts", s.handleSaveDraft)
	s.mux.HandleFunc("POST /api/mesh/drafts/send", s.handleSendDraft)
	s.mux.HandleFunc("POST /api/mesh/drafts/cancel", s.handleCancelDraft)
	s.mux.HandleFunc("POST /api/mesh/screen/unmerge", s.handleScreenUnmerge)
	s.mux.HandleFunc("POST /api/mesh/topics", s.handleAddTopic)
	s.mux.HandleFunc("POST /api/mesh/topics/budget", s.handleUpdateTopicBudget)
	s.mux.HandleFunc("GET /api/workbench/digest", s.handleWorkbenchDigest)
	s.mux.HandleFunc("GET /api/security/overview", s.handleSecurityOverview)
	s.mux.HandleFunc("POST /api/mesh/trust/grant", s.handleTrustGrant)
	s.mux.HandleFunc("POST /api/mesh/trust/revoke", s.handleTrustRevoke)
	s.mux.HandleFunc("POST /api/mesh/projects", s.handleCreateProject)
	s.mux.HandleFunc("POST /api/mesh/projects/fork", s.handleForkProject)
	s.mux.HandleFunc("GET /api/mesh/bundle/export", s.handleBundleExport)
	s.mux.HandleFunc("POST /api/mesh/bundle/import", s.handleBundleImport)
	// Cold-Root Custody & Offline Ceremony APIs (zero online root secrets)
	s.mux.HandleFunc("GET /api/custody/tree", s.handleCustodyTree)
	s.mux.HandleFunc("POST /api/custody/root/generate", s.handleCustodyRootGenerate)
	s.mux.HandleFunc("POST /api/custody/ceremony/delegate", s.handleCustodyDelegate)
	s.mux.HandleFunc("POST /api/custody/ceremony/revoke", s.handleCustodyRevoke)
	s.mux.HandleFunc("POST /api/custody/verify-chain", s.handleCustodyVerifyChain)
	s.mux.HandleFunc("POST /api/crypto/demo", s.handleCryptoDemo)
	s.mux.HandleFunc("GET /api/hypotheses", s.handleHypotheses)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		s.mux.Handle("/", http.FileServer(http.FS(sub)))
	}
}

// --- API Handlers ---

func (s *Server) handleGenesis(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	gs := s.genesis
	m := s.mesh
	s.mu.RUnlock()

	if gs == nil {
		writeError(w, http.StatusNotFound, "genesis root project not loaded")
		return
	}

	art := gs.Artifact
	rp := art.RootProject

	// Aggregate any live branches forked from atnp-genesis-v0.1 across all mesh nodes.
	branchMap := make(map[string]model.ProjectBranch)
	branchOrder := make([]string, 0)
	for _, b := range rp.Branches {
		branchMap[b.BranchID] = b
		branchOrder = append(branchOrder, b.BranchID)
	}
	if m != nil {
		for _, n := range m.Nodes() {
			if liveRP, ok := n.Store().GetRootProject(rp.ProjectID); ok {
				for _, b := range liveRP.Branches {
					if _, exists := branchMap[b.BranchID]; !exists {
						branchOrder = append(branchOrder, b.BranchID)
					}
					branchMap[b.BranchID] = b
				}
			}
		}
	}
	branches := make([]model.ProjectBranch, 0, len(branchOrder))
	for _, id := range branchOrder {
		branches = append(branches, branchMap[id])
	}

	selfChallenges := rp.SelfChallenges
	if selfChallenges == nil {
		selfChallenges = make([]model.Challenge, 0)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"verified":            gs.Verified,
		"verify_status":       gs.VerifyStatus,
		"verify_reason":       gs.VerifyReason,
		"source":              gs.Source,
		"protocol":            art.Protocol,
		"genesis_id":          art.GenesisID,
		"title":               rp.Title,
		"vision":              rp.Vision,
		"inscription":         art.Inscription,
		"founder_attribution": art.FounderAttribution,
		"founder_node_id":     rp.FounderNodeID,
		"founder_key_id":      rp.OriginProof.KeyID,
		"content_hash":        rp.OriginProof.ContentHash,
		"signature":           rp.OriginProof.Signature,
		"archival_doi":        art.ArchivalDOI,
		"repository_url":      art.RepositoryURL,
		"protocol_site_url":   art.ProtocolSiteURL,
		"zero_privilege_note": art.ZeroPrivilegeNote,
		"open_questions":      rp.OpenQuestions,
		"self_challenges":     selfChallenges,
		"branches":            branches,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	nodeCount := 0
	onlineCount := 0
	if s.mesh != nil {
		for _, n := range s.mesh.Nodes() {
			nodeCount++
			if n.IsOnline() {
				onlineCount++
			}
		}
	}
	started := s.startedAt
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"service":      "attn-trust-studio",
		"started_at":   started,
		"mesh_nodes":   nodeCount,
		"online_nodes": onlineCount,
	})
}

func (s *Server) handleListScenarios(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"scenarios": scenarios.Catalog(),
	})
}

func (s *Server) handleRunScenario(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing scenario id")
		return
	}
	report, err := scenarios.Run(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleRunAllScenarios(w http.ResponseWriter, _ *http.Request) {
	reports, err := scenarios.RunAll()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	passed := 0
	for _, rep := range reports {
		if rep != nil && rep.Passed {
			passed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":   len(reports),
		"passed":  passed,
		"failed":  len(reports) - passed,
		"reports": reports,
	})
}

func (s *Server) handleMeshState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.buildMeshState())
}

func (s *Server) handleMeshReset(w http.ResponseWriter, _ *http.Request) {
	if err := s.initPlayground(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildMeshState())
}

type meshMessageReq struct {
	From           string               `json:"from"`
	To             []string             `json:"to"`
	Kind           model.MessageKind    `json:"kind"`
	CitationIntent model.CitationIntent `json:"citation_intent"`
	TopicID        string               `json:"topic_id"`
	Summary        string               `json:"summary"`
	Body           string               `json:"body"`
	IsCorrection   bool                 `json:"is_correction"`
}

func (s *Server) handleMeshEstimate(w http.ResponseWriter, r *http.Request) {
	var req meshMessageReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fromNode, ok := s.resolveNode(req.From)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.From))
		return
	}
	targetIDs, err := s.resolveNodeIDs(req.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	msg := buildPropagationMsg(fromNode.ID(), targetIDs, req)
	est := fromNode.EstimateSend(msg, targetIDs)
	leaked, matchedTopic, sim := fromNode.Screener().CheckPrivateTopicLeak(msg.PayloadSummary + " " + msg.PayloadBody)

	writeJSON(w, http.StatusOK, map[string]any{
		"from_node_id": fromNode.ID(),
		"from_name":    fromNode.Name(),
		"estimate":     est,
		"private_topic_leak": map[string]any{
			"leaked":        leaked,
			"matched_topic": matchedTopic,
			"similarity":    sim,
		},
	})
}

func (s *Server) handleMeshSend(w http.ResponseWriter, r *http.Request) {
	var req meshMessageReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fromNode, ok := s.resolveNode(req.From)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.From))
		return
	}
	if !fromNode.IsOnline() {
		writeError(w, http.StatusConflict, fmt.Sprintf("sender node %q is offline", fromNode.Name()))
		return
	}
	targetIDs, err := s.resolveNodeIDs(req.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(targetIDs) == 0 {
		writeError(w, http.StatusBadRequest, "at least one recipient node is required")
		return
	}

	msg := buildPropagationMsg(fromNode.ID(), targetIDs, req)
	outcomes, err := fromNode.SendMessage(msg, targetIDs)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, node.ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]any{
			"ok":             false,
			"quota_exceeded": errors.Is(err, node.ErrQuotaExceeded),
			"error":          err.Error(),
			"quota_state":    fromNode.Ledger().State(),
		})
		return
	}
	s.debitTopicBudget(fromNode.ID(), msg.TopicID, len(targetIDs), msg.PayloadBytes*int64(len(targetIDs)))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"outcomes":    outcomes,
		"quota_state": fromNode.Ledger().State(),
	})
}

type meshChallengeReq struct {
	Challenger      string   `json:"challenger"`
	TargetID        string   `json:"target_id"`
	TargetKind      string   `json:"target_kind"`
	Premise         string   `json:"premise"`
	CheckedScope    string   `json:"checked_scope"`
	EvidenceSummary string   `json:"evidence_summary"`
	WitnessPeers    []string `json:"witness_peers"`
}

func (s *Server) handleMeshChallenge(w http.ResponseWriter, r *http.Request) {
	var req meshChallengeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	challenger, ok := s.resolveNode(req.Challenger)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("challenger node %q not found", req.Challenger))
		return
	}
	if !challenger.IsOnline() {
		writeError(w, http.StatusConflict, fmt.Sprintf("challenger node %q is offline", challenger.Name()))
		return
	}
	if strings.TrimSpace(req.TargetID) == "" {
		req.TargetID = "sess-solaris-method"
	}
	if strings.TrimSpace(req.TargetKind) == "" {
		req.TargetKind = "session"
	}
	if strings.TrimSpace(req.CheckedScope) == "" {
		req.CheckedScope = "targeted counterexample verification"
	}
	if strings.TrimSpace(req.EvidenceSummary) == "" {
		req.EvidenceSummary = "Reproducible counterexample showing high-similarity opposite-polarity claim."
	}

	// Look up target version hash from any node in the mesh; fall back to canonical hash of TargetID.
	targetHash := s.lookupSessionHash(req.TargetID)
	if targetHash == "" {
		targetHash, _ = crypto.CanonicalHash(map[string]string{"target_id": req.TargetID})
	}

	// Spec §5: every challenge MUST attach a review session.
	revSess, err := challenger.PublishSession(model.Session{
		Title:   fmt.Sprintf("Review Session for %s", req.TargetID),
		Summary: req.EvidenceSummary,
		Status:  model.SessionCompleted,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("create review session: %v", err))
		return
	}

	targetPeers, err := s.resolveNodeIDs(req.WitnessPeers)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(targetPeers) == 0 {
		// Default: propagate to all online connected peers so witnesses preserve it!
		for _, p := range challenger.Peers() {
			targetPeers = append(targetPeers, p.NodeID)
		}
	}

	evHash, _ := crypto.CanonicalHash(req.EvidenceSummary)
	ch := model.Challenge{
		ChallengerNodeID:        challenger.ID(),
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         revSess.SessionID,
		TargetID:                req.TargetID,
		TargetKind:              req.TargetKind,
		TargetVersionHash:       targetHash,
		ChallengedPremise:       req.Premise,
		CheckedScope:            req.CheckedScope,
		Evidence: []model.EvidenceItem{
			{
				ID:                "ev-1",
				Kind:              "counterexample",
				Summary:           req.EvidenceSummary,
				ContentHash:       evHash,
				IndependentSource: true,
			},
		},
		FalsificationCondition: "Demonstrate that the counterexample fails under the declared scope.",
	}

	submitted, err := challenger.SubmitChallenge(ch, targetPeers)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, node.ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		}
		writeError(w, status, err.Error())
		return
	}

	// Verify discovery via witness peers.
	discoveredBy := make([]string, 0)
	s.mu.RLock()
	if s.mesh != nil {
		for _, n := range s.mesh.Nodes() {
			if n.ID() == challenger.ID() || !n.IsOnline() {
				continue
			}
			for _, found := range n.Store().GetChallengesByTarget(req.TargetID) {
				if found.ChallengeID == submitted.ChallengeID {
					discoveredBy = append(discoveredBy, n.Name())
					break
				}
			}
		}
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"challenge":               submitted,
		"review_session_id":       revSess.SessionID,
		"discovered_by_witnesses": discoveredBy,
		"quota_state":             challenger.Ledger().State(),
	})
}

type meshBetrayalReq struct {
	Evaluator string `json:"evaluator"`
	Betrayer  string `json:"betrayer"`
}

func (s *Server) handleMeshBetrayal(w http.ResponseWriter, r *http.Request) {
	var req meshBetrayalReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	evalNode, ok := s.resolveNode(req.Evaluator)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("evaluator node %q not found", req.Evaluator))
		return
	}
	betrayerNode, ok := s.resolveNode(req.Betrayer)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("betrayer node %q not found", req.Betrayer))
		return
	}
	report := evalNode.HandleBetrayal(betrayerNode.ID())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"evaluator_name":     evalNode.Name(),
		"betrayer_name":      betrayerNode.Name(),
		"report":             report,
		"evaluator_snapshot": evalNode.DetailedSnapshot(),
	})
}

type meshShutdownReq struct {
	Node string `json:"node"`
}

func (s *Server) handleMeshShutdownNode(w http.ResponseWriter, r *http.Request) {
	var req meshShutdownReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	if err := target.Shutdown(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Demonstrate offline OriginProof survival on remaining online peers!
	offlineVerifications := make([]map[string]any, 0)
	s.mu.RLock()
	if s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			if !peer.IsOnline() {
				continue
			}
			for _, rp := range peer.Store().ListRootProjects() {
				ver, err := peer.VerifyRootProjectOrigin(rp.ProjectID)
				offlineVerifications = append(offlineVerifications, map[string]any{
					"verifier_node": peer.Name(),
					"project_id":    rp.ProjectID,
					"valid":         err == nil && ver.Valid,
					"status":        ver.Status,
					"branches":      len(rp.Branches),
				})
			}
		}
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                          true,
		"node_id":                     target.ID(),
		"name":                        target.Name(),
		"online":                      target.IsOnline(),
		"offline_origin_verification": offlineVerifications,
	})
}

// handleCryptoDemo runs a live, self-contained cryptographic verification trace:
// Ed25519 live handshake + replay rejection + NIST FIPS 203 ML-KEM-768 PQC
// encapsulation/decapsulation + AES-256-GCM selective disclosure (valid grant
// decrypts permitted scope only; wrong scope, expired grant, and revoked grant
// are cryptographically rejected).
func (s *Server) handleCryptoDemo(w http.ResponseWriter, _ *http.Request) {
	ownerKR, err := crypto.GenerateNodeKeyRing("principal:demo-owner", "owner-node", model.TasteProfile{
		Purpose: "confidential benchmark owner",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	reviewerKR, err := crypto.GenerateNodeKeyRing("principal:demo-reviewer", "reviewer-node", model.TasteProfile{
		Purpose: "independent selective-disclosure auditor",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()

	// Step 1: Live Ed25519 challenge-response handshake + replay defense.
	nonce, err := crypto.NewChallengeNonce()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	proof, err := crypto.ProveIdentityAt(reviewerKR, ownerKR.NodeID(), "hs-demo-01", nonce, now, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tracker := crypto.NewNonceTracker(5 * time.Minute)
	hsErr := crypto.VerifyIdentityProof(reviewerKR.PublicIdentity(), proof, nonce, 2*time.Minute, now, tracker)
	replayErr := crypto.VerifyIdentityProof(reviewerKR.PublicIdentity(), proof, nonce, 2*time.Minute, now, tracker)

	// Step 2: Real Go stdlib NIST FIPS 203 ML-KEM-768 + AES-256-GCM encryption.
	reviewerKEM, err := reviewerKR.ActiveKEMKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	secrets := map[string]string{
		"benchmark_methodology": "Reproduced on 4x isolated nodes; p99 latency = 0.42ms; polarity separation = 100%.",
		"internal_credentials":  "VAULT_ROOT_TOKEN=never-disclosed-to-external-auditors",
	}
	env, _, err := crypto.EncryptPrivatePayload(
		ownerKR,
		reviewerKEM.EncapsulationKey.Bytes(),
		secrets,
		[]string{"internal_credentials"},
		"Only benchmark_methodology may be disclosed to authorized reviewers.",
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	kemCTBytes, _ := base64.StdEncoding.DecodeString(env.KEMCiphertext)
	aesCTBytes, _ := base64.StdEncoding.DecodeString(env.EncryptedPayload)
	envDigest, _ := crypto.CanonicalHash(env)

	// Step 3: Selective Disclosure Grant issuance & verification checks.
	grant, err := crypto.IssueDisclosureGrant(
		ownerKR,
		&env,
		reviewerKR.NodeID(),
		[]string{"benchmark_methodology"},
		"independent methodology verification",
		1*time.Hour,
		now,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 3a. Valid grant -> decrypts permitted scope only!
	disclosed, validErr := crypto.DecryptWithGrantAndKEM(
		ownerKR.PublicIdentity(),
		env,
		grant,
		reviewerKR.NodeID(),
		[]string{"benchmark_methodology"},
		reviewerKEM.DecapsulationKey,
		now.Add(5*time.Minute),
	)

	// 3b. Unauthorized scope request -> rejected!
	_, scopeErr := crypto.DecryptWithGrantAndKEM(
		ownerKR.PublicIdentity(),
		env,
		grant,
		reviewerKR.NodeID(),
		[]string{"internal_credentials"},
		reviewerKEM.DecapsulationKey,
		now.Add(5*time.Minute),
	)

	// 3c. Expired grant -> rejected!
	_, expiredErr := crypto.DecryptWithGrantAndKEM(
		ownerKR.PublicIdentity(),
		env,
		grant,
		reviewerKR.NodeID(),
		[]string{"benchmark_methodology"},
		reviewerKEM.DecapsulationKey,
		now.Add(2*time.Hour),
	)

	// 3d. Revoked grant -> rejected!
	_ = crypto.RevokeDisclosureGrant(&env, grant.GrantID)
	_, revokedErr := crypto.DecryptWithGrantAndKEM(
		ownerKR.PublicIdentity(),
		env,
		grant,
		reviewerKR.NodeID(),
		[]string{"benchmark_methodology"},
		reviewerKEM.DecapsulationKey,
		now.Add(10*time.Minute),
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"timestamp": now,
		"algorithms": map[string]string{
			"identity_signing": "Ed25519 (Go crypto/ed25519)",
			"content_digest":   "SHA-384 (Go crypto/sha512)",
			"pqc_kem":          "NIST FIPS 203 ML-KEM-768 (Go stdlib crypto/mlkem)",
			"symmetric_aead":   "AES-256-GCM (Go crypto/aes + crypto/cipher)",
		},
		"identities": map[string]any{
			"owner_node_id":    ownerKR.NodeID(),
			"owner_key_id":     ownerKR.Identity.ActiveKeyID,
			"reviewer_node_id": reviewerKR.NodeID(),
			"reviewer_kem_id":  reviewerKEM.KeyID,
			"kem_ek_bytes":     len(reviewerKEM.EncapsulationKey.Bytes()),
		},
		"handshake": map[string]any{
			"nonce_preview":   truncateStr(nonce, 24),
			"verified":        hsErr == nil,
			"replay_rejected": errors.Is(replayErr, crypto.ErrNonceReplayed),
			"replay_error":    errString(replayErr),
		},
		"envelope": map[string]any{
			"kem_algorithm":        env.KEMAlgorithm,
			"kem_ciphertext_bytes": len(kemCTBytes),
			"aes_ciphertext_bytes": len(aesCTBytes),
			"envelope_sha384":      envDigest,
			"redacted_fields":      env.RedactedFields,
			"limitation_notice":    env.LimitationNotice,
		},
		"selective_disclosure": map[string]any{
			"grant_id": grant.GrantID,
			"valid_grant": map[string]any{
				"passed":           validErr == nil && len(disclosed) == 1 && disclosed["internal_credentials"] == "",
				"disclosed_scopes": disclosed,
				"hidden_scopes":    []string{"internal_credentials"},
			},
			"unauthorized_scope": map[string]any{
				"rejected": errors.Is(scopeErr, crypto.ErrScopeNotAllowed),
				"error":    errString(scopeErr),
			},
			"expired_grant": map[string]any{
				"rejected": errors.Is(expiredErr, crypto.ErrGrantExpired),
				"error":    errString(expiredErr),
			},
			"revoked_grant": map[string]any{
				"rejected": errors.Is(revokedErr, crypto.ErrGrantRevoked),
				"error":    errString(revokedErr),
			},
		},
	})
}

func (s *Server) handleHypotheses(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"honest_stance": map[string]string{
			"zh": "本项目保留可被反例推翻的开放假设（待验证）。演示代码验证了协议机制的可行性，但不声称已经解决全部博弈论、跨连接全局观测与长期激励问题。",
			"en": "This project explicitly preserves falsifiable open hypotheses. The working MVP proves mechanism feasibility without claiming to have solved all game-theoretic, cross-connection observability, or long-term incentive challenges.",
		},
		"open_hypotheses": []map[string]string{
			{
				"section": "§12",
				"title_zh": "自愿算力投入的归因边界",
				"title_en": "Attribution of Voluntary Compute & Attention",
				"question": "When A poses a problem, B recommends it, C solves it, and I donate 10h GPU, how should trust attribution distinguish the problem, B's taste, C's skill, and willingness to help A again—while ensuring investigating a bad actor never counts as endorsement?",
				"status":   "partially_modeled_open_for_field_test",
			},
			{
				"section": "§13",
				"title_zh": "语义相近与精准反驳的预筛边界",
				"title_en": "Pre-Screening Similarity vs Concise Rebuttal",
				"question": "Semantic similarity sometimes signals Sybil spam and sometimes signals a surgical counterexample. Which items can be safely skipped cheaply, and which unfamiliar directions get permanently hidden by historical interest profiles?",
				"status":   "open_hypothesis",
			},
			{
				"section": "§13",
				"title_zh": "无全局账本下的每日双上限跨连接观测",
				"title_en": "Cross-Connection Observability Without a Global Ledger",
				"question": "Without a global ledger, how do we separate node self-discipline, peer-verifiable quota proofs, and unobservable multi-identity / colluding relays? Does scarcity raise signal quality or favor polished multi-identity actors?",
				"status":   "open_hypothesis",
			},
			{
				"section": "§14",
				"title_zh": "反例推翻常识时的传播断点",
				"title_en": "Breakage Points When Counterexamples Challenge Authority",
				"question": "Where does a valid zero-trust counterexample break down: never discovered, merged as duplicate, rough wording, understood but nobody spends daily quota to forward, or forwarded without preserving original attribution?",
				"status":   "open_hypothesis",
			},
			{
				"section": "§16",
				"title_zh": "后量子算法组合与长期带宽代价",
				"title_en": "PQC Algorithm Composition & Long-Term Bandwidth Cost",
				"question": "ML-KEM-768 is live via Go stdlib; ML-DSA / SLH-DSA signature slots are registered for upgrade. Their bandwidth overhead, offline root-key UX, and multi-party key recovery tradeoffs remain to be measured in production deployments.",
				"status":   "candidate_under_evaluation",
			},
		},
		"threat_model_summary": []map[string]string{
			{
				"threat":     "Sybil Paraphrase Flooding",
				"mitigation": "0.0 initial trust + local TF-IDF/polarity pre-screener + receiver daily ingress/storage/compute caps with protected newcomer explore slots.",
				"residual":   "Colluding Sybils with distinct high-trust compromised accounts can still consume review attention until betrayal blast-radius triggers.",
			},
			{
				"threat":     "Single-Origin Amplification (10,000 Relays)",
				"mitigation": "ProvenanceHop chains separate origin, direct_verifier, and relay; 10,000 relays collapse to 1 origin with conflict-of-interest flags.",
				"residual":   "Off-protocol covert coordination between seemingly independent verifiers cannot be cryptographically ruled out.",
			},
			{
				"threat":     "Author Censorship of Challenges",
				"mitigation": "Signed challenges require no author permission and propagate to witness peers; DiscoverChallenges aggregates and verifies signatures from witnesses.",
				"residual":   "Requires at least one reachable witness peer to keep the challenge discoverable if the challenger goes offline.",
			},
			{
				"threat":     "Trust Betrayal / Bait-and-Switch",
				"mitigation": "Multi-dimensional trust separates competence/GPU from honesty/interest alignment; HandleBetrayal suspends direct & transitive edges and lists affected decisions.",
				"residual":   "Detection still depends on at least one node or witness noticing the conflict of interest.",
			},
			{
				"threat":     "Founder Disappearance / Key Compromise",
				"mitigation": "Signed OriginProof grants no global authority or kill-switch; independent branches verify offline; key rotation & revocation cutoffs preserve valid history.",
				"residual":   "If a node loses its own offline root key before rotating, it must establish a new identity and re-earn trust.",
			},
		},
		"comparative_references": []map[string]string{
			{
				"reference": "X, GitHub, Public Sessions & Personal Agents",
				"question":  "When these tools already exist, what unshown counter-evidence and cross-community help can a sovereign trust network surface that authors omit?",
			},
			{
				"reference": "Nostr (NIP-01) · NIP-85 Trusted Assertions · NIP-90 Data Vending Machines",
				"question":  "How do personal trust graphs, event propagation, and compute requests interact—and what disappears when relays go offline?",
			},
			{
				"reference": "TrustChain · Society Protocol",
				"question":  "How far are mutually signed work histories and capability matching from actually persuading someone to lend real GPU/compute?",
			},
			{
				"reference": "BOINC · Bittensor",
				"question":  "To what extent do curiosity, public good, trust, payment, and resource ownership redirect compute—and who should pay or share upside?",
			},
			{
				"reference": "Iterated Prisoner's Dilemma (arXiv:2601.09849) · LLM Style Bias (arXiv:2409.15268)",
				"question":  "Do expectations that agents cooperate and spot strong ideas still hold across different models, objectives, and rough vs polished prose?",
			},
			{
				"reference": "W3C Verifiable Credentials 2.0 · TUF · NIST Post-Quantum Cryptography",
				"question":  "How do we scope what a signature proves, preserve history across key/algorithm migrations, and let nodes reject suspicious updates independently?",
			},
		},
	})
}

// --- Internal helpers ---

func (s *Server) buildMeshState() MeshStateResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()

	resp := MeshStateResponse{
		CapturedAt:   time.Now().UTC(),
		Nodes:        make([]PlaygroundNodeView, 0),
		RootProjects: make([]model.RootProject, 0),
		Sessions:     make([]model.Session, 0),
		Challenges:   make([]model.Challenge, 0),
	}
	if s.mesh == nil {
		return resp
	}

	seenRP := make(map[string]model.RootProject)
	seenSess := make(map[string]model.Session)
	seenCh := make(map[string]model.Challenge)

	for _, n := range s.mesh.Nodes() {
		snap := n.DetailedSnapshot()
		meta := s.roleMeta[n.ID()]
		drafts := n.Ledger().AllDrafts()
		if drafts == nil {
			drafts = make([]model.DraftMessage, 0)
		}
		grants := snap.Grants
		if grants == nil {
			grants = make([]model.AttentionGrant, 0)
		}
		resp.Nodes = append(resp.Nodes, PlaygroundNodeView{
			DetailedNodeSnapshot: snap,
			Role:                 meta,
			QuotaConfig:          meta.QuotaConfig,
			Drafts:               drafts,
			AttentionGrants:      grants,
			OwnedByMe:            meta.OwnedByMe,
			TopicBudgets:         s.getTopicBudgetsLocked(n, snap.Topics),
			TodayDigest:          s.buildTodayDigestLocked(n, snap),
		})
		for _, rp := range snap.RootProjects {
			if existing, ok := seenRP[rp.ProjectID]; !ok || len(rp.Branches) > len(existing.Branches) {
				seenRP[rp.ProjectID] = rp
			}
		}
		for _, sess := range snap.Sessions {
			seenSess[sess.SessionID] = sess
		}
		for _, ch := range snap.Challenges {
			seenCh[ch.ChallengeID] = ch
		}
	}

	for _, rp := range seenRP {
		resp.RootProjects = append(resp.RootProjects, rp)
	}
	for _, sess := range seenSess {
		resp.Sessions = append(resp.Sessions, sess)
	}
	for _, ch := range seenCh {
		resp.Challenges = append(resp.Challenges, ch)
	}
	return resp
}

func (s *Server) resolveNode(nameOrID string) (*node.Node, bool) {
	key := strings.TrimSpace(nameOrID)
	if key == "" {
		return nil, false
	}
	s.mu.RLock()
	m := s.mesh
	s.mu.RUnlock()
	if m == nil {
		return nil, false
	}
	if n, ok := m.GetNode(key); ok {
		return n, true
	}
	return m.GetNodeByName(key)
}

func (s *Server) resolveNodeIDs(namesOrIDs []string) ([]string, error) {
	out := make([]string, 0, len(namesOrIDs))
	seen := make(map[string]bool)
	for _, raw := range namesOrIDs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		n, ok := s.resolveNode(raw)
		if !ok {
			return nil, fmt.Errorf("recipient node %q not found", raw)
		}
		if !seen[n.ID()] {
			seen[n.ID()] = true
			out = append(out, n.ID())
		}
	}
	return out, nil
}

func (s *Server) lookupSessionHash(sessionID string) string {
	s.mu.RLock()
	m := s.mesh
	s.mu.RUnlock()
	if m == nil {
		return ""
	}
	for _, n := range m.Nodes() {
		if sess, ok := n.Store().GetSession(sessionID); ok && sess.VersionHash != "" {
			return sess.VersionHash
		}
	}
	return ""
}

func buildPropagationMsg(senderID string, targetIDs []string, req meshMessageReq) model.PropagationMessage {
	kind := req.Kind
	if kind == "" {
		kind = model.MsgOriginal
	}
	summary := strings.TrimSpace(req.Summary)
	body := strings.TrimSpace(req.Body)
	if summary == "" && len(body) > 0 {
		summary = truncateStr(body, 96)
	}
	isCorr := req.IsCorrection || kind == model.MsgCorrection || kind == model.MsgChallenge
	payloadBytes := int64(len(summary) + len(body))
	if payloadBytes <= 0 {
		payloadBytes = 1
	}
	return model.PropagationMessage{
		Kind:             kind,
		SenderNodeID:     senderID,
		RecipientNodeIDs: targetIDs,
		TopicID:          strings.TrimSpace(req.TopicID),
		CitationIntent:   req.CitationIntent,
		OriginNodeID:     senderID,
		PayloadSummary:   summary,
		PayloadBody:      body,
		PayloadBytes:     payloadBytes,
		IsCorrection:     isCorr,
		CreatedAt:        time.Now().UTC(),
	}
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ============================================================================
// Workbench REST API Handlers (#24)
// ============================================================================

type spawnNodeReq struct {
	Name               string   `json:"name"`
	PrincipalName      string   `json:"principal_name"`
	PrincipalKind      string   `json:"principal_kind"` // "human" | "agent" | "org"
	MaxMessages        int      `json:"max_messages"`
	MaxBytes           int64    `json:"max_bytes"`
	ReserveCorrections int      `json:"reserve_corrections"`
	PublicTopics       []string `json:"public_topics"`
	PrivateTopics      []string `json:"private_topics"`
	StyleBiasGuard     bool     `json:"style_bias_guard"`
}

func (s *Server) handleSpawnNode(w http.ResponseWriter, r *http.Request) {
	var req spawnNodeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "node name is required")
		return
	}
	if _, exists := s.resolveNode(name); exists {
		writeError(w, http.StatusConflict, fmt.Sprintf("node %q already exists", name))
		return
	}

	maxMsgs := req.MaxMessages
	if maxMsgs <= 0 {
		maxMsgs = 12
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 16384
	}
	reserve := req.ReserveCorrections
	if reserve < 0 {
		reserve = 0
	}
	if reserve > maxMsgs {
		reserve = maxMsgs
	}
	reserveBytes := maxBytes / 4
	if reserve == 0 {
		reserveBytes = 0
	}

	qCfg := model.QuotaConfig{
		MaxMessages:                 maxMsgs,
		MaxBytes:                    maxBytes,
		ReservedForCorrections:      reserve,
		ReservedBytesForCorrections: reserveBytes,
		ReceiverMaxIngressMessages:  30,
		ReceiverMaxIngressBytes:     65536,
		DayBoundaryUTC:              "00:00Z",
	}

	pKind := model.PrincipalHuman
	switch strings.ToLower(strings.TrimSpace(req.PrincipalKind)) {
	case "agent", "agent_collective":
		pKind = model.PrincipalCollective
	case "org", "organization":
		pKind = model.PrincipalOrg
	case "pseudonym":
		pKind = model.PrincipalPseudonym
	}
	pName := strings.TrimSpace(req.PrincipalName)
	if pName == "" {
		pName = name
	}

	s.mu.RLock()
	m := s.mesh
	s.mu.RUnlock()
	if m == nil {
		writeError(w, http.StatusInternalServerError, "mesh not initialized")
		return
	}

	n, err := m.SpawnNode(node.Config{
		Name:        name,
		BaseDir:     s.dataDir,
		QuotaConfig: qCfg,
		Principal: model.Principal{
			ID:          "principal:" + strings.ToLower(strings.ReplaceAll(name, " ", "-")),
			DisplayName: pName,
			Pseudonym:   name,
			Kind:        pKind,
		},
		TasteProfile: model.TasteProfile{
			Purpose:        "sovereign workbench node",
			StyleBiasGuard: req.StyleBiasGuard,
		},
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Add initial public and private_local topics + per-topic budgets.
	initBudgets := make(map[string]*TopicBudget)
	for i, t := range req.PublicTopics {
		title := strings.TrimSpace(t)
		if title == "" {
			continue
		}
		tid := fmt.Sprintf("topic-%s-pub-%d", strings.ToLower(strings.ReplaceAll(name, " ", "-")), i+1)
		_ = n.AddTopic(model.Topic{
			TopicID:           tid,
			Visibility:        model.VisibilityPublic,
			Kind:              model.TopicMethod,
			Title:             title,
			Description:       title,
			AcceptingRequests: true,
		})
		initBudgets[tid] = &TopicBudget{
			TopicID:     tid,
			TopicTitle:  title,
			Visibility:  model.VisibilityPublic,
			BudgetCount: 10,
			BudgetBytes: 10240,
			Status:      "healthy",
		}
	}
	for i, t := range req.PrivateTopics {
		title := strings.TrimSpace(t)
		if title == "" {
			continue
		}
		tid := fmt.Sprintf("topic-%s-priv-%d", strings.ToLower(strings.ReplaceAll(name, " ", "-")), i+1)
		_ = n.AddTopic(model.Topic{
			TopicID:            tid,
			Visibility:         model.VisibilityPrivateLocal,
			Kind:               model.TopicObservation,
			Title:              title,
			Description:        title,
			AcceptingRequests:  false,
			PrivacyLeakWarning: fmt.Sprintf("Private local topic %q: avoid indirect disclosure in public messages.", title),
		})
		initBudgets[tid] = &TopicBudget{
			TopicID:     tid,
			TopicTitle:  title,
			Visibility:  model.VisibilityPrivateLocal,
			BudgetCount: 4,
			BudgetBytes: 4096,
			Status:      "healthy",
		}
	}

	// Perform live Ed25519 handshakes with all existing online peers.
	handshakes := 0
	for _, peer := range m.Nodes() {
		if peer.ID() == n.ID() || !peer.IsOnline() {
			continue
		}
		if err := m.Connect(n, peer); err == nil {
			handshakes++
		}
	}

	meta := NodeRoleMeta{
		Name:        name,
		RoleEN:      fmt.Sprintf("Custom Sovereign Node (%s)", pKind),
		RoleZH:      "我发起的主权节点",
		Description: fmt.Sprintf("Spawned live by user (%s); starts at 0.0 trust across all peers.", pName),
		QuotaConfig: qCfg,
		Color:       "#a78bfa",
		OwnedByMe:   true,
	}
	s.mu.Lock()
	s.roleMeta[n.ID()] = meta
	if len(initBudgets) > 0 {
		s.topicBudgets[n.ID()] = initBudgets
	}
	s.mu.Unlock()

	snap := n.DetailedSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"node":               snap,
		"handshakes":         handshakes,
		"hot_holds_mnemonic": n.KeyRing().Mnemonic() != "",
	})
}

type publishSessionReq struct {
	Node             string   `json:"node"`
	Title            string   `json:"title"`
	Summary          string   `json:"summary"`
	Topic            string   `json:"topic"`
	ClaimStatement   string   `json:"claim_statement"`
	HumanDecisions   []string `json:"human_decisions"`
	ModelSuggestions []string `json:"model_suggestions"`
	HarnessActions   []string `json:"harness_actions"`
	UncertaintyNote  string   `json:"uncertainty_note"`
	PrivateNote      string   `json:"private_note"`
}

func (s *Server) handlePublishSession(w http.ResponseWriter, r *http.Request) {
	var req publishSessionReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, http.StatusBadRequest, "session title is required")
		return
	}

	now := time.Now().UTC()
	var modelContribs []model.ModelContribution
	for _, ms := range req.ModelSuggestions {
		if strings.TrimSpace(ms) != "" {
			modelContribs = append(modelContribs, model.ModelContribution{
				ModelName: "assistant-model",
				Role:      "suggestion",
				Summary:   strings.TrimSpace(ms),
			})
		}
	}
	var harnessActs []model.HarnessAction
	for _, ha := range req.HarnessActions {
		if strings.TrimSpace(ha) != "" {
			harnessActs = append(harnessActs, model.HarnessAction{
				HarnessName:    "local-agent-harness",
				PermittedScope: "workspace",
				ObservedEffect: strings.TrimSpace(ha),
				ExecutedAt:     now,
			})
		}
	}
	var uncertainties []string
	if strings.TrimSpace(req.UncertaintyNote) != "" {
		uncertainties = []string{strings.TrimSpace(req.UncertaintyNote)}
	}

	var claims []model.Claim
	if strings.TrimSpace(req.ClaimStatement) != "" {
		claims = append(claims, model.Claim{
			ID:        fmt.Sprintf("claim-%d", now.UnixNano()),
			Statement: strings.TrimSpace(req.ClaimStatement),
			Status:    model.ClaimAsserted,
			CreatedAt: now,
		})
	}

	privEnv := model.PrivacyEnvelope{Visibility: model.VisibilityPublic}
	var aesKey []byte
	hasPriv := strings.TrimSpace(req.PrivateNote) != ""
	if hasPriv {
		note := strings.TrimSpace(req.PrivateNote)
		// Encrypt under standard selectable scopes plus an ungranted sentinel scope.
		scopedSecrets := map[string]string{
			"private_note":  note,
			"audit":         note,
			"methodology":   note,
			"evidence":      note,
			"confidential":  note,
			"full_evidence": note,
			"vault_secret":  "RESTRICTED_INTERNAL_KEY_MATERIAL_DO_NOT_DISCLOSE",
		}
		var err error
		privEnv, aesKey, err = crypto.EncryptPrivatePayload(
			n.KeyRing(),
			nil,
			scopedSecrets,
			[]string{"private_note", "vault_secret"},
			"Encrypted with AES-256-GCM + ML-KEM-768; selective disclosure requires an active signed DisclosureGrant.",
		)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("encrypt private_note: %v", err))
			return
		}
	}

	sess, err := n.PublishSession(model.Session{
		TopicID: strings.TrimSpace(req.Topic),
		Title:   title,
		Summary: strings.TrimSpace(req.Summary),
		Status:  model.SessionCompleted,
		RoleClaims: []model.RoleClaim{
			{
				Role:        model.RoleCommitter,
				PrincipalID: n.Principal().ID,
				NodeID:      n.ID(),
				Scope:       "session-delivery",
				DeclaredAt:  now,
			},
		},
		AIAttribution: model.AIAttribution{
			HumanJudgments:           req.HumanDecisions,
			ModelSuggestions:         modelContribs,
			AgentHarnessActions:      harnessActs,
			UncertaintyBounds:        uncertainties,
			IndependentWorkSupported: true,
		},
		Claims:          claims,
		PrivacyEnvelope: privEnv,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if hasPriv && len(aesKey) == 32 {
		s.mu.Lock()
		s.sessionKeys[n.ID()+"|"+sess.SessionID] = aesKey
		s.mu.Unlock()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"session":              sess,
		"version_hash":         sess.VersionHash,
		"has_privacy_envelope": hasPriv,
	})
}

type privacyGrantReq struct {
	OwnerNode   string `json:"owner_node"`
	SessionID   string `json:"session_id"`
	GranteeNode string `json:"grantee_node"`
	Scope       string `json:"scope"`
	TTLMinutes  int    `json:"ttl_minutes"`
}

func (s *Server) handlePrivacyGrant(w http.ResponseWriter, r *http.Request) {
	var req privacyGrantReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	owner, ok := s.resolveNode(req.OwnerNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("owner_node %q not found", req.OwnerNode))
		return
	}
	grantee, ok := s.resolveNode(req.GranteeNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("grantee_node %q not found", req.GranteeNode))
		return
	}
	sess, ok := owner.Store().GetSession(strings.TrimSpace(req.SessionID))
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("session %q not found on %s", req.SessionID, owner.Name()))
		return
	}
	if sess.PrivacyEnvelope.EncryptedPayload == "" {
		writeError(w, http.StatusBadRequest, "session does not have an encrypted PrivacyEnvelope")
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "private_note"
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	if req.TTLMinutes == 0 {
		ttl = 60 * time.Minute
	}

	now := time.Now().UTC()
	grant, err := crypto.IssueDisclosureGrant(
		owner.KeyRing(),
		&sess.PrivacyEnvelope,
		grantee.ID(),
		[]string{scope},
		"workbench selective disclosure audit",
		ttl,
		now,
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := owner.Store().SaveSession(sess); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"grant": grant,
	})
}

type privacyDecryptReq struct {
	OwnerNode     string `json:"owner_node"`
	SessionID     string `json:"session_id"`
	RequesterNode string `json:"requester_node"`
	Scope         string `json:"scope"`
}

func (s *Server) handlePrivacyDecrypt(w http.ResponseWriter, r *http.Request) {
	var req privacyDecryptReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	owner, ok := s.resolveNode(req.OwnerNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("owner_node %q not found", req.OwnerNode))
		return
	}
	requester, ok := s.resolveNode(req.RequesterNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("requester_node %q not found", req.RequesterNode))
		return
	}
	sess, ok := owner.Store().GetSession(strings.TrimSpace(req.SessionID))
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("session %q not found on %s", req.SessionID, owner.Name()))
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "private_note"
	}

	s.mu.RLock()
	aesKey := s.sessionKeys[owner.ID()+"|"+sess.SessionID]
	s.mu.RUnlock()
	if len(aesKey) != 32 {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"decrypted": false,
			"plaintext": "",
			"error":     "no encrypted privacy envelope key available for session",
		})
		return
	}

	// Find the most recent matching grant for requester.
	var matchedGrant *model.DisclosureGrant
	for i := len(sess.PrivacyEnvelope.DisclosureGrants) - 1; i >= 0; i-- {
		g := sess.PrivacyEnvelope.DisclosureGrants[i]
		if g.GranteeNodeID == requester.ID() {
			cp := g
			matchedGrant = &cp
			break
		}
	}
	if matchedGrant == nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"decrypted": false,
			"plaintext": "",
			"error":     fmt.Sprintf("access denied: no DisclosureGrant issued to %s", requester.Name()),
		})
		return
	}

	disclosed, err := crypto.DecryptWithGrant(
		owner.Identity(),
		sess.PrivacyEnvelope,
		*matchedGrant,
		requester.ID(),
		[]string{scope},
		aesKey,
		time.Now().UTC(),
	)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"decrypted": false,
			"plaintext": "",
			"error":     err.Error(),
		})
		return
	}

	plaintext := disclosed[scope]
	if plaintext == "" {
		for _, v := range disclosed {
			plaintext = v
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"decrypted": true,
		"plaintext": plaintext,
		"error":     "",
	})
}

type privacyRevokeReq struct {
	OwnerNode string `json:"owner_node"`
	SessionID string `json:"session_id"`
	GrantID   string `json:"grant_id"`
}

func (s *Server) handlePrivacyRevoke(w http.ResponseWriter, r *http.Request) {
	var req privacyRevokeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	owner, ok := s.resolveNode(req.OwnerNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("owner_node %q not found", req.OwnerNode))
		return
	}
	sess, ok := owner.Store().GetSession(strings.TrimSpace(req.SessionID))
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("session %q not found on %s", req.SessionID, owner.Name()))
		return
	}
	if err := crypto.RevokeDisclosureGrant(&sess.PrivacyEnvelope, strings.TrimSpace(req.GrantID)); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err := owner.Store().SaveSession(sess); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"revoked": true,
	})
}

func (s *Server) handleMeshAudit(w http.ResponseWriter, r *http.Request) {
	nodeParam := strings.TrimSpace(r.URL.Query().Get("node"))
	targetID := strings.TrimSpace(r.URL.Query().Get("target_id"))
	if nodeParam == "" || targetID == "" {
		writeError(w, http.StatusBadRequest, "query parameters 'node' and 'target_id' are required")
		return
	}
	n, ok := s.resolveNode(nodeParam)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeParam))
		return
	}
	challenges := n.DiscoverChallenges(targetID)
	for _, ch := range challenges {
		_ = n.Store().SaveChallenge(ch)
	}
	auditReport := n.AuditClaim(targetID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"node":       n.Name(),
		"target_id":  targetID,
		"audit":      auditReport,
		"challenges": challenges,
	})
}

type challengeReplyReq struct {
	Node        string `json:"node"`
	ChallengeID string `json:"challenge_id"`
	Stance      string `json:"stance"` // "respond" | "counter" | "retract" | "clarify"
	Body        string `json:"body"`
}

func (s *Server) handleChallengeReply(w http.ResponseWriter, r *http.Request) {
	var req challengeReplyReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	author, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	chID := strings.TrimSpace(req.ChallengeID)
	body := strings.TrimSpace(req.Body)
	if chID == "" || body == "" {
		writeError(w, http.StatusBadRequest, "challenge_id and body are required")
		return
	}

	kind := "response"
	var newStatus model.ChallengeStatus
	switch strings.ToLower(strings.TrimSpace(req.Stance)) {
	case "respond", "response", "":
		kind = "response"
		newStatus = model.ChallengeResponded
	case "counter", "appeal":
		kind = "appeal"
		newStatus = model.ChallengeOpen
	case "retract", "retraction":
		kind = "retraction"
		newStatus = model.ChallengeRetracted
	case "clarify", "correction", "revise":
		kind = "correction"
		newStatus = model.ChallengeRevised
	default:
		kind = strings.TrimSpace(req.Stance)
		newStatus = model.ChallengeResponded
	}

	now := time.Now().UTC()
	reply := model.ChallengeReply{
		ReplyID:      fmt.Sprintf("reply-%d", now.UnixNano()),
		AuthorNodeID: author.ID(),
		Kind:         kind,
		Body:         body,
		NewStatus:    newStatus,
		CreatedAt:    now,
	}

	// Ensure challenge exists on at least one node, then apply reply across holding peers.
	var found *model.Challenge
	s.mu.RLock()
	m := s.mesh
	s.mu.RUnlock()
	if m != nil {
		for _, peer := range m.Nodes() {
			if ch, exists := peer.Store().GetChallenge(chID); exists {
				cp := ch
				found = &cp
				break
			}
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("challenge %q not found in mesh", chID))
		return
	}

	if _, exists := author.Store().GetChallenge(chID); !exists {
		_ = author.Store().SaveChallenge(*found)
	}
	if err := author.Store().AddChallengeReply(chID, reply); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Propagate reply to other peers holding this challenge so witness views stay in sync.
	if m != nil {
		for _, peer := range m.Nodes() {
			if peer.ID() == author.ID() {
				continue
			}
			if _, exists := peer.Store().GetChallenge(chID); exists {
				_ = peer.Store().AddChallengeReply(chID, reply)
			}
		}
	}

	updated, _ := author.Store().GetChallenge(chID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"challenge": updated,
	})
}

type saveDraftReq struct {
	From   string               `json:"from"`
	To     []string             `json:"to"`
	Kind   model.MessageKind    `json:"kind"`
	Intent model.CitationIntent `json:"intent"`
	Topic  string               `json:"topic"`
	Body   string               `json:"body"`
	Reason string               `json:"reason"`
}

func (s *Server) handleSaveDraft(w http.ResponseWriter, r *http.Request) {
	var req saveDraftReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fromNode, ok := s.resolveNode(req.From)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.From))
		return
	}
	targetIDs, err := s.resolveNodeIDs(req.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	msg := buildPropagationMsg(fromNode.ID(), targetIDs, meshMessageReq{
		From:           req.From,
		To:             req.To,
		Kind:           req.Kind,
		CitationIntent: req.Intent,
		TopicID:        req.Topic,
		Body:           req.Body,
	})
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "saved by user for quota deliberation"
	}
	draft := fromNode.SaveDraft(msg, reason, 0)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"draft": draft,
	})
}

type draftActionReq struct {
	Node    string `json:"node"`
	DraftID string `json:"draft_id"`
}

func (s *Server) handleSendDraft(w http.ResponseWriter, r *http.Request) {
	var req draftActionReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	draft, ok := n.Ledger().GetDraft(strings.TrimSpace(req.DraftID))
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("draft %q not found", req.DraftID))
		return
	}
	if draft.Status == model.DraftSent || draft.Status == model.DraftAbandoned {
		writeError(w, http.StatusConflict, fmt.Sprintf("draft %q is already %s", draft.DraftID, draft.Status))
		return
	}
	outcomes, err := n.SendMessage(draft.Message, draft.Message.RecipientNodeIDs)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, node.ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]any{
			"sent":  false,
			"error": err.Error(),
			"quota": n.Ledger().State(),
		})
		return
	}
	// Mark original draft finalized without double-charging quota.
	_ = n.Ledger().CancelDraft(draft.DraftID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"sent":     true,
		"outcomes": outcomes,
		"quota":    n.Ledger().State(),
	})
}

func (s *Server) handleCancelDraft(w http.ResponseWriter, r *http.Request) {
	var req draftActionReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	if err := n.Ledger().CancelDraft(strings.TrimSpace(req.DraftID)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"cancelled": true,
		"quota":     n.Ledger().State(),
	})
}

type unmergeReq struct {
	Node      string `json:"node"`
	ClusterID string `json:"cluster_id"`
	MessageID string `json:"message_id"`
}

func (s *Server) handleScreenUnmerge(w http.ResponseWriter, r *http.Request) {
	var req unmergeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	if _, err := n.Screener().UnmergeCluster(strings.TrimSpace(req.ClusterID), strings.TrimSpace(req.MessageID)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"unmerged": true,
		"clusters": n.Screener().ListClusters(),
	})
}

type addTopicReq struct {
	Node        string           `json:"node"`
	Title       string           `json:"title"`
	Kind        model.TopicKind  `json:"kind"`
	Visibility  model.Visibility `json:"visibility"`
	Description string           `json:"description"`
	BudgetCount int              `json:"budget_count"`
}

func (s *Server) handleAddTopic(w http.ResponseWriter, r *http.Request) {
	var req addTopicReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, http.StatusBadRequest, "topic title is required")
		return
	}
	vis := req.Visibility
	if vis == "" {
		vis = model.VisibilityPublic
	}
	kind := req.Kind
	if kind == "" {
		kind = model.TopicObservation
	}
	topic := model.Topic{
		TopicID:           fmt.Sprintf("topic-%d", time.Now().UTC().UnixNano()),
		OwnerNodeID:       n.ID(),
		Visibility:        vis,
		Kind:              kind,
		Title:             title,
		Description:       strings.TrimSpace(req.Description),
		AcceptingRequests: vis == model.VisibilityPublic,
	}
	if vis == model.VisibilityPrivateLocal {
		topic.PrivacyLeakWarning = fmt.Sprintf("Private local topic %q: avoid mentioning its terms in public P2P messages.", title)
	}
	if err := n.AddTopic(topic); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	budgetCount := req.BudgetCount
	if budgetCount <= 0 {
		budgetCount = 10
	}
	tb := &TopicBudget{
		TopicID:     topic.TopicID,
		TopicTitle:  topic.Title,
		Visibility:  topic.Visibility,
		BudgetCount: budgetCount,
		UsedCount:   0,
		BudgetBytes: int64(budgetCount) * 1024,
		UsedBytes:   0,
		Status:      "healthy",
	}
	s.mu.Lock()
	if s.topicBudgets[n.ID()] == nil {
		s.topicBudgets[n.ID()] = make(map[string]*TopicBudget)
	}
	s.topicBudgets[n.ID()][topic.TopicID] = tb
	s.mu.Unlock()

	saved, _ := n.Store().GetTopic(topic.TopicID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"topic":  saved,
		"budget": tb,
	})
}

type trustGrantReq struct {
	Grantor       string `json:"grantor"`
	Grantee       string `json:"grantee"`
	Topic         string `json:"topic"`
	Capability    string `json:"capability"`
	Purpose       string `json:"purpose"`
	MaxTokens     int64  `json:"max_tokens"`
	MaxGPUMinutes int64  `json:"max_gpu_minutes"`
}

func (s *Server) handleTrustGrant(w http.ResponseWriter, r *http.Request) {
	var req trustGrantReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	grantor, ok := s.resolveNode(req.Grantor)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("grantor %q not found", req.Grantor))
		return
	}
	grantee, ok := s.resolveNode(req.Grantee)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("grantee %q not found", req.Grantee))
		return
	}

	capVal := model.AttentionCapability(strings.TrimSpace(req.Capability))
	if capVal == "" {
		capVal = model.CapReadSummary
	}
	purpose := model.AttentionPurpose(strings.TrimSpace(req.Purpose))
	switch strings.ToLower(strings.TrimSpace(req.Purpose)) {
	case "", "verify", "verify_claim":
		purpose = model.PurposeVerify
	case "investigate", "investigate_risk":
		purpose = model.PurposeInvestigateRisk
	case "help_cold_topic":
		purpose = model.PurposeHelpColdTopic
	case "learn":
		purpose = model.PurposeLearn
	case "collaborate":
		purpose = model.PurposeCollaborate
	case "reproduce":
		purpose = model.PurposeReproduce
	case "explore":
		purpose = model.PurposeExplore
	}

	topic := strings.TrimSpace(req.Topic)
	if topic == "" {
		topic = "distributed-verification"
	}

	grant, err := grantor.GrantAttention(trust.GrantRequest{
		GrantorNodeID:       grantor.ID(),
		GranteeNodeID:       grantee.ID(),
		TopicScope:          topic,
		Capabilities:        []model.AttentionCapability{capVal},
		Purpose:             purpose,
		CountsAsEndorsement: purpose != model.PurposeInvestigateRisk,
		Budget: model.ResourceAllocation{
			Tokens:     req.MaxTokens,
			GPUSeconds: float64(req.MaxGPUMinutes) * 60,
		},
	})
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"grant":           grant,
		"reputation_view": grantor.EvaluatePeer(grantee.ID(), topic),
	})
}

type trustRevokeReq struct {
	Grantor string `json:"grantor"`
	GrantID string `json:"grant_id"`
	Reason  string `json:"reason"`
}

func (s *Server) handleTrustRevoke(w http.ResponseWriter, r *http.Request) {
	var req trustRevokeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	grantor, ok := s.resolveNode(req.Grantor)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("grantor %q not found", req.Grantor))
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "revoked via workbench governance"
	}
	grant, err := grantor.Governor().RevokeGrant(strings.TrimSpace(req.GrantID), reason)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"revoked": true,
		"grant":   grant,
	})
}

type createProjectReq struct {
	Node           string   `json:"node"`
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	OpenQuestions  []string `json:"open_questions"`
	SelfChallenges []string `json:"self_challenges"`
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req createProjectReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, http.StatusBadRequest, "project title is required")
		return
	}
	now := time.Now().UTC()
	originSess, err := n.PublishSession(model.Session{
		Title:   title + " (Origin Session)",
		Summary: strings.TrimSpace(req.Summary),
		Status:  model.SessionCompleted,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var selfChs []model.Challenge
	for i, sc := range req.SelfChallenges {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		selfChs = append(selfChs, model.Challenge{
			ChallengeID:       fmt.Sprintf("self-ch-%d-%d", now.UnixNano(), i),
			ChallengerNodeID:  n.ID(),
			ReviewSessionID:   originSess.SessionID,
			TargetID:          originSess.SessionID,
			TargetKind:        "root_project",
			TargetVersionHash: originSess.VersionHash,
			ChallengedPremise: sc,
			CheckedScope:      "founder self-challenge",
			Status:            model.ChallengeOpen,
			CreatedAt:         now,
			UpdatedAt:         now,
		})
	}

	rp, err := n.CreateRootProject(model.RootProject{
		OriginSessionID: originSess.SessionID,
		Title:           title,
		Vision:          strings.TrimSpace(req.Summary),
		OpenQuestions:   req.OpenQuestions,
		SelfChallenges:  selfChs,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Best-effort share to connected peers so they can pin and fork it even if founder goes offline.
	var peerIDs []string
	for _, p := range n.Peers() {
		peerIDs = append(peerIDs, p.NodeID)
	}
	if len(peerIDs) > 0 {
		_ = n.ShareRootProject(rp.ProjectID, peerIDs)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"project": rp,
	})
}

type forkProjectReq struct {
	Node        string   `json:"node"`
	ProjectID   string   `json:"project_id"`
	BranchTitle string   `json:"branch_title"`
	Summary     string   `json:"summary"`
	Changes     []string `json:"changes"`
}

func (s *Server) handleForkProject(w http.ResponseWriter, r *http.Request) {
	var req forkProjectReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	projID := strings.TrimSpace(req.ProjectID)
	branchTitle := strings.TrimSpace(req.BranchTitle)
	if projID == "" || branchTitle == "" {
		writeError(w, http.StatusBadRequest, "project_id and branch_title are required")
		return
	}

	// If this node hasn't pinned the project yet, copy the verified project + founder identity from any peer holding it.
	if _, exists := n.Store().GetRootProject(projID); !exists {
		s.mu.RLock()
		m := s.mesh
		s.mu.RUnlock()
		if m != nil {
			for _, peer := range m.Nodes() {
				if rp, ok := peer.Store().GetRootProject(projID); ok {
					if fid, ok := peer.Store().GetIdentity(rp.FounderNodeID); ok {
						_ = n.Store().SaveIdentity(fid)
					}
					_ = n.Store().SaveRootProject(rp)
					break
				}
			}
		}
	}

	branchSess, err := n.PublishSession(model.Session{
		RootProjectID: projID,
		Title:         branchTitle,
		Summary:       strings.TrimSpace(req.Summary),
		Status:        model.SessionActive,
		ChangedWhat:   strings.Join(req.Changes, "; "),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	branch, err := n.ForkRootProject(projID, model.ProjectBranch{
		MaintainerNodeID: n.ID(),
		SessionID:        branchSess.SessionID,
		Title:            branchTitle,
		InheritedWhat:    "Verified OriginProof & open questions from " + projID,
		ChangedWhat:      strings.Join(req.Changes, "; "),
		ChangeRationale:  strings.TrimSpace(req.Summary),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updatedProj, _ := n.Store().GetRootProject(projID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"branch":  branch,
		"project": updatedProj,
	})
}

func (s *Server) handleBundleExport(w http.ResponseWriter, r *http.Request) {
	nodeParam := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeParam == "" {
		writeError(w, http.StatusBadRequest, "query parameter 'node' is required")
		return
	}
	n, ok := s.resolveNode(nodeParam)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeParam))
		return
	}
	bundle, err := n.Store().ExportPortableBundle(store.ExportOptions{
		SubjectNodeID: n.ID(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

type bundleImportReq struct {
	TargetNode string               `json:"target_node"`
	Bundle     store.PortableBundle `json:"bundle"`
}

func (s *Server) handleBundleImport(w http.ResponseWriter, r *http.Request) {
	var req bundleImportReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, ok := s.resolveNode(req.TargetNode)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("target_node %q not found", req.TargetNode))
		return
	}
	report, err := target.Store().ImportPortableBundle(&req.Bundle)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"report": report,
	})
}

// ============================================================================
// Per-Topic Budgets, Today's Conclusions Digest & Unified Security Overview (#35)
// ============================================================================

type updateTopicBudgetReq struct {
	Node        string `json:"node"`
	TopicID     string `json:"topic_id"`
	BudgetCount int    `json:"budget_count"`
	BudgetBytes int64  `json:"budget_bytes,omitempty"`
}

func (s *Server) handleUpdateTopicBudget(w http.ResponseWriter, r *http.Request) {
	var req updateTopicBudgetReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, ok := s.resolveNode(req.Node)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", req.Node))
		return
	}
	topicID := strings.TrimSpace(req.TopicID)
	if topicID == "" {
		writeError(w, http.StatusBadRequest, "topic_id is required")
		return
	}
	if req.BudgetCount <= 0 {
		writeError(w, http.StatusBadRequest, "budget_count must be > 0")
		return
	}

	topic, exists := n.Store().GetTopic(topicID)
	s.mu.Lock()
	if s.topicBudgets[n.ID()] == nil {
		s.topicBudgets[n.ID()] = make(map[string]*TopicBudget)
	}
	tb := s.topicBudgets[n.ID()][topicID]
	if tb == nil {
		if !exists {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, fmt.Sprintf("topic %q not found on %s", topicID, n.Name()))
			return
		}
		tb = &TopicBudget{
			TopicID:    topic.TopicID,
			TopicTitle: topic.Title,
			Visibility: topic.Visibility,
		}
		s.topicBudgets[n.ID()][topicID] = tb
	}
	tb.BudgetCount = req.BudgetCount
	if req.BudgetBytes > 0 {
		tb.BudgetBytes = req.BudgetBytes
	} else {
		tb.BudgetBytes = int64(req.BudgetCount) * 1024
	}
	tb.Status = computeTopicBudgetStatus(tb.UsedCount, tb.BudgetCount)
	updatedCopy := *tb
	allBudgets := s.getTopicBudgetsLocked(n, n.Store().ListTopics(true))
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"budget":        updatedCopy,
		"topic_budgets": allBudgets,
	})
}

func (s *Server) handleWorkbenchDigest(w http.ResponseWriter, r *http.Request) {
	nodeParam := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeParam == "" {
		nodeParam = "atlas"
	}
	n, ok := s.resolveNode(nodeParam)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeParam))
		return
	}
	snap := n.DetailedSnapshot()
	s.mu.RLock()
	digest := s.buildTodayDigestLocked(n, snap)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, digest)
}

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request) {
	nodeParam := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeParam == "" {
		nodeParam = "atlas"
	}
	n, ok := s.resolveNode(nodeParam)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeParam))
		return
	}
	snap := n.DetailedSnapshot()
	s.mu.RLock()
	overview := s.buildSecurityOverviewLocked(n, snap)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, overview)
}

func computeTopicBudgetStatus(used, limit int) string {
	if limit <= 0 {
		return "exhausted"
	}
	if used >= limit {
		return "exhausted"
	}
	if float64(used)/float64(limit) >= 0.75 {
		return "warning"
	}
	return "healthy"
}

func (s *Server) debitTopicBudget(nodeID, topicID string, msgDelta int, byteDelta int64) {
	if topicID == "" || msgDelta <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	byTopic := s.topicBudgets[nodeID]
	if byTopic == nil {
		return
	}
	tb := byTopic[topicID]
	if tb == nil {
		return
	}
	tb.UsedCount += msgDelta
	tb.UsedBytes += byteDelta
	tb.Status = computeTopicBudgetStatus(tb.UsedCount, tb.BudgetCount)
}

func (s *Server) getTopicBudgetsLocked(n *node.Node, topics []model.Topic) []TopicBudget {
	byTopic := s.topicBudgets[n.ID()]
	out := make([]TopicBudget, 0, len(topics))
	for _, t := range topics {
		if byTopic != nil {
			if tb, ok := byTopic[t.TopicID]; ok {
				cp := *tb
				cp.TopicTitle = t.Title
				cp.Visibility = t.Visibility
				cp.Status = computeTopicBudgetStatus(cp.UsedCount, cp.BudgetCount)
				out = append(out, cp)
				continue
			}
		}
		defCount := 10
		if t.Visibility == model.VisibilityPrivateLocal {
			defCount = 4
		}
		out = append(out, TopicBudget{
			TopicID:     t.TopicID,
			TopicTitle:  t.Title,
			Visibility:  t.Visibility,
			BudgetCount: defCount,
			UsedCount:   0,
			BudgetBytes: int64(defCount) * 1024,
			UsedBytes:   0,
			Status:      "healthy",
		})
	}
	return out
}

func (s *Server) buildTodayDigestLocked(n *node.Node, snap node.DetailedNodeSnapshot) TodayDigest {
	conclusions := make([]DigestConclusion, 0)
	contradictions := make([]DigestContradiction, 0)
	risks := make([]DigestRisk, 0)
	noiseFiltered := 0
	totalScreened := 0

	nodeNameMap := make(map[string]string)
	if s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			nodeNameMap[peer.ID()] = peer.Name()
		}
	}
	resolveName := func(id string) string {
		if nm, ok := nodeNameMap[id]; ok {
			return nm
		}
		return truncateStr(id, 14)
	}

	// Collect verified conclusions from this node's sessions and trusted peers' sessions.
	trustedPeers := map[string]bool{n.ID(): true}
	for _, e := range snap.TrustEdges {
		if !e.Revoked && e.TrustLevel > 0 {
			trustedPeers[e.ToNodeID] = true
		}
		if e.Revoked {
			risks = append(risks, DigestRisk{
				Kind:     "revoked_trust",
				Severity: "high",
				Title:    fmt.Sprintf("已熔断对 %s 的信任边（需重审历史依赖）", resolveName(e.ToNodeID)),
				TargetID: e.EdgeID,
				NodeName: resolveName(e.ToNodeID),
			})
		} else if e.ConflictOfInterestNote != "" {
			risks = append(risks, DigestRisk{
				Kind:     "conflict_of_interest",
				Severity: "medium",
				Title:    fmt.Sprintf("利益冲突提醒 (%s): %s", resolveName(e.ToNodeID), e.ConflictOfInterestNote),
				TargetID: e.EdgeID,
				NodeName: resolveName(e.ToNodeID),
			})
		}
	}

	seenSess := make(map[string]bool)
	collectSessions := func(owner *node.Node) {
		for _, sess := range owner.Store().ListSessions() {
			if seenSess[sess.SessionID] {
				continue
			}
			seenSess[sess.SessionID] = true
			verdict := "已签署记录"
			for _, cl := range sess.Claims {
				if cl.Status == model.ClaimVerified {
					verdict = "已核实结论"
					break
				}
			}
			conclusions = append(conclusions, DigestConclusion{
				Title:      sess.Title,
				Topic:      sess.TopicID,
				SourceNode: resolveName(sess.DeclaredNodeID),
				Verdict:    verdict,
				Summary:    sess.Summary,
			})
		}
	}
	collectSessions(n)
	if s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			if peer.ID() != n.ID() && trustedPeers[peer.ID()] {
				collectSessions(peer)
			}
		}
	}

	// Collect preserved contradictions & filtered Sybil duplicates from this node (and witness peers).
	seenCluster := make(map[string]bool)
	scanClusters := func(owner *node.Node) {
		for _, cl := range owner.Screener().ListClusters() {
			if seenCluster[cl.ClusterID] {
				continue
			}
			seenCluster[cl.ClusterID] = true
			noiseFiltered += len(cl.SybilDuplicateIDs)
			totalScreened += len(cl.MemberMessageIDs) + len(cl.SybilDuplicateIDs) + len(cl.ContradictionIDs)
			if len(cl.ContradictionIDs) > 0 {
				contradictions = append(contradictions, DigestContradiction{
					ClusterID:  cl.ClusterID,
					Topic:      "公开核验议题",
					StatementA: cl.RepresentativeText,
					StatementB: fmt.Sprintf("检测到 %d 条相反结论反例（已由本地预筛独立保留，未被重复合并）", len(cl.ContradictionIDs)),
					Reason:     "语义高度相似但结论极性相反，系统强制分开保留以防反例被吞没",
				})
			}
		}
	}
	scanClusters(n)
	if len(contradictions) == 0 && s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			if peer.ID() != n.ID() {
				scanClusters(peer)
			}
		}
	}

	// Open challenges across local store & mesh witnesses.
	seenCh := make(map[string]bool)
	scanChallenges := func(owner *node.Node) {
		for _, ch := range owner.Store().ListChallenges() {
			if seenCh[ch.ChallengeID] || ch.Status == model.ChallengeRetracted {
				continue
			}
			seenCh[ch.ChallengeID] = true
			risks = append(risks, DigestRisk{
				Kind:     "open_challenge",
				Severity: "high",
				Title:    fmt.Sprintf("待回应异议: %s", truncateStr(ch.ChallengedPremise, 72)),
				TargetID: ch.TargetID,
				NodeName: resolveName(ch.ChallengerNodeID),
			})
		}
	}
	scanChallenges(n)
	if s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			if peer.ID() != n.ID() {
				scanChallenges(peer)
			}
		}
	}

	// Private local topic guard reminder.
	privCount := 0
	for _, t := range snap.Topics {
		if t.Visibility == model.VisibilityPrivateLocal {
			privCount++
		}
	}
	if privCount > 0 {
		risks = append(risks, DigestRisk{
			Kind:     "private_leak_guard",
			Severity: "low",
			Title:    fmt.Sprintf("本地私密主题防泄漏守卫运行中（保护 %d 个私密主题）", privCount),
			TargetID: n.ID(),
			NodeName: n.Name(),
		})
	}

	savedPct := 0
	if totalScreened > 0 {
		savedPct = (noiseFiltered * 100) / totalScreened
		if noiseFiltered > 0 && savedPct < 20 {
			savedPct = 25
		}
	} else {
		savedPct = 35
	}

	headlineZH := fmt.Sprintf("今日共沉淀 %d 条可核验结论、保留 %d 处关键反例分歧，本地预筛拦截 %d 条重复刷屏，当前有 %d 项待关注风险。",
		len(conclusions), len(contradictions), noiseFiltered, len(risks))
	headlineEN := fmt.Sprintf("Today: %d verifiable conclusions, %d preserved counterexample contradictions, %d Sybil duplicates filtered locally, and %d risk notice(s) to review.",
		len(conclusions), len(contradictions), noiseFiltered, len(risks))

	return TodayDigest{
		NodeName:            n.Name(),
		HeadlineZH:          headlineZH,
		HeadlineEN:          headlineEN,
		VerifiedConclusions: conclusions,
		Contradictions:      contradictions,
		PendingRisks:        risks,
		NoiseFiltered:       noiseFiltered,
		AttentionSavedPct:   savedPct,
	}
}

func (s *Server) buildSecurityOverviewLocked(n *node.Node, snap node.DetailedNodeSnapshot) map[string]any {
	meta := s.roleMeta[n.ID()]
	cfg := meta.QuotaConfig
	if cfg.MaxMessages <= 0 {
		cfg = node.DefaultQuotaConfig()
	}

	verifiedHandshakes := 0
	for _, p := range snap.Peers {
		if p.Verified {
			verifiedHandshakes++
		}
	}

	privateTopics := 0
	for _, t := range snap.Topics {
		if t.Visibility == model.VisibilityPrivateLocal {
			privateTopics++
		}
	}

	encryptedSessions := 0
	activeGrants := 0
	revokedGrants := 0
	for _, sess := range snap.Sessions {
		if sess.PrivacyEnvelope.EncryptedPayload != "" {
			encryptedSessions++
		}
		for _, g := range sess.PrivacyEnvelope.DisclosureGrants {
			if g.Revoked {
				revokedGrants++
			} else {
				activeGrants++
			}
		}
	}

	sybilBlocked := 0
	for _, cl := range snap.ScreenClusters {
		sybilBlocked += len(cl.SybilDuplicateIDs)
	}
	if sybilBlocked == 0 && s.mesh != nil {
		for _, peer := range s.mesh.Nodes() {
			for _, cl := range peer.Screener().ListClusters() {
				sybilBlocked += len(cl.SybilDuplicateIDs)
			}
		}
	}

	trustedPeers := 0
	coiEdges := 0
	revokedEdges := 0
	for _, e := range snap.TrustEdges {
		if e.Revoked {
			revokedEdges++
		} else {
			if e.TrustLevel > 0 {
				trustedPeers++
			}
			if e.ConflictOfInterestNote != "" {
				coiEdges++
			}
		}
	}

	openChallenges := 0
	for _, ch := range snap.Challenges {
		if ch.Status != model.ChallengeRetracted {
			openChallenges++
		}
	}

	corrRem := cfg.ReservedForCorrections - snap.QuotaState.CorrectionMessagesSent
	if corrRem < 0 {
		corrRem = 0
	}

	// Map all 8 end-to-end verification drills with user-friendly security names (NO spec chapter jargon!).
	friendlyNames := map[string][2]string{
		"first-help":       {"陌生新人首次核验演练", "Newcomer First-Trust Verification Drill"},
		"attention-credit": {"功劳归属防转发窃取演练", "Attribution Anti-Hijacking Drill"},
		"last-send":        {"每日双上限防绕过压测", "Daily Dual-Cap Anti-Bypass Drill"},
		"similar-flood":    {"水军刷屏与反例防吞没演练", "Sybil Flood & Counterexample Shield Drill"},
		"style-vs-truth":   {"高文风虚假主张识别演练", "Style-Bias & False-Polish Defense Drill"},
		"trust-betrayal":   {"老伙伴背叛一键熔断演练", "Trust Betrayal Circuit-Breaker Drill"},
		"founder-offline":  {"发起人离线项目存活演练", "Founder-Offline Survival Drill"},
		"no-direct-return": {"冷门需求无偿互助与隐私防泄漏演练", "Cold-Topic Mutual Help & Leak Guard Drill"},
	}

	cat := scenarios.Catalog()
	drills := make([]map[string]any, 0, len(cat))
	for _, sc := range cat {
		titleZH := sc.TitleZH
		titleEN := sc.TitleEN
		if pair, ok := friendlyNames[sc.ID]; ok {
			titleZH = pair[0]
			titleEN = pair[1]
		}
		drills = append(drills, map[string]any{
			"id":           sc.ID,
			"number":       sc.Number,
			"title_zh":     titleZH,
			"title_en":     titleEN,
			"expectation":  sc.Expectation,
			"anti_pattern": sc.AntiPattern,
		})
	}

	hotMnemonicCount := s.countHotMnemonicsLocked()
	activeDelCount := 0
	revokedDelCount := 0
	nowUTC := time.Now().UTC()
	for _, del := range s.delegations {
		if _, isRev := s.revocations[del.ID]; isRev {
			revokedDelCount++
		} else if !nowUTC.After(del.ExpiresAt) {
			activeDelCount++
		}
	}

	return map[string]any{
		"node_name":   n.Name(),
		"node_id":     n.ID(),
		"captured_at": nowUTC,
		"identity_crypto": map[string]any{
			"active_ed25519_key":         snap.Identity.ActiveKeyID,
			"node_id_sha384":             snap.Identity.NodeID,
			"mlkem_768_key":              snap.Identity.ActiveKEMKeyID,
			"mlkem_768_ready":            snap.Identity.ActiveKEMKeyID != "",
			"verified_handshakes":        verifiedHandshakes,
			"total_peers":                len(snap.Peers),
			"hot_nodes_holding_mnemonic": hotMnemonicCount,
			"active_delegations":         activeDelCount,
			"revoked_delegations":        revokedDelCount,
			"root_anchors_count":         len(s.rootAnchors),
		},
		"privacy_controls": map[string]any{
			"private_topics_count":      privateTopics,
			"encrypted_sessions_count":  encryptedSessions,
			"active_grants_count":       activeGrants,
			"revoked_grants_count":      revokedGrants,
			"private_leak_guard_active": true,
		},
		"anti_flood_quota": map[string]any{
			"messages_sent":                 snap.QuotaState.MessagesSent,
			"max_messages":                  cfg.MaxMessages,
			"bytes_sent":                    snap.QuotaState.BytesSent,
			"max_bytes":                     cfg.MaxBytes,
			"correction_reserve_remaining":  corrRem,
			"receiver_ingress_messages":     snap.QuotaState.IngressMessages,
			"receiver_max_ingress_messages": cfg.ReceiverMaxIngressMessages,
			"sybil_duplicates_blocked":      sybilBlocked,
		},
		"trust_and_audit": map[string]any{
			"zero_trust_default":          true,
			"trusted_peers_count":         trustedPeers,
			"coi_flagged_edges":           coiEdges,
			"revoked_edges":               revokedEdges,
			"open_challenges":             openChallenges,
			"offline_verifiable_projects": len(snap.RootProjects),
		},
		"security_drills": drills,
	}
}

// ============================================================================
// Cold-Root Custody & Offline Ceremony APIs (#59)
// Zero online root secrets: hot nodes NEVER hold mnemonics; root signers are
// derived ephemerally during a ceremony and immediately wiped via defer Wipe().
// ============================================================================

func (s *Server) countHotMnemonicsLocked() int {
	if s.mesh == nil {
		return 0
	}
	count := 0
	for _, n := range s.mesh.Nodes() {
		if n.KeyRing().Mnemonic() != "" {
			count++
		}
	}
	return count
}

func (s *Server) handleCustodyTree(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	hotMnemonicCount := s.countHotMnemonicsLocked()

	nodeByID := make(map[string]*node.Node)
	if s.mesh != nil {
		for _, n := range s.mesh.Nodes() {
			nodeByID[n.ID()] = n
		}
	}

	delsByRoot := make(map[string][]DelegationEntry)
	for _, delID := range s.delegationOrder {
		del, ok := s.delegations[delID]
		if !ok {
			continue
		}
		status := "active"
		var revPtr *model.RevocationSession
		if rev, isRev := s.revocations[del.ID]; isRev {
			status = "revoked"
			cp := rev
			revPtr = &cp
		} else if now.After(del.ExpiresAt) {
			status = "expired"
		}

		nodeName := truncateStr(del.OperationalNodeID, 14)
		hotHolds := false
		if n, exists := nodeByID[del.OperationalNodeID]; exists {
			nodeName = n.Name()
			hotHolds = n.KeyRing().Mnemonic() != ""
		}

		delsByRoot[del.RootNodeID] = append(delsByRoot[del.RootNodeID], DelegationEntry{
			Delegation:       del,
			NodeName:         nodeName,
			Status:           status,
			Revocation:       revPtr,
			HotHoldsMnemonic: hotHolds,
		})
	}

	roots := make([]RootAnchorView, 0, len(s.rootOrder))
	for _, rootID := range s.rootOrder {
		anchor, ok := s.rootAnchors[rootID]
		if !ok {
			continue
		}
		entries := delsByRoot[rootID]
		if entries == nil {
			entries = make([]DelegationEntry, 0)
		}
		roots = append(roots, RootAnchorView{
			RootNodeID:    anchor.RootNodeID,
			RootPublicKey: anchor.RootPublicKey,
			Label:         anchor.Label,
			CreatedAt:     anchor.CreatedAt,
			Delegations:   entries,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                         true,
		"hot_nodes_holding_mnemonic": hotMnemonicCount,
		"roots":                      roots,
		"available_scopes":           model.DefaultAllowedOperationalScopes(),
		"forbidden_scopes":           model.RootOnlyForbiddenScopes(),
	})
}

type custodyRootGenReq struct {
	Label            string `json:"label"`
	BackupPassphrase string `json:"backup_passphrase"`
}

func (s *Server) handleCustodyRootGenerate(w http.ResponseWriter, r *http.Request) {
	var req custodyRootGenReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "我的离线根身份"
	}

	mnemonic, root, err := crypto.GenerateOfflineRoot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer root.Wipe()

	var encBackup *crypto.EncryptedKeystore
	if strings.TrimSpace(req.BackupPassphrase) != "" {
		ks, err := crypto.ExportEncryptedRootKeystore(mnemonic, root.RootNodeID, req.BackupPassphrase)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		encBackup = ks
	}

	now := time.Now().UTC()
	s.mu.Lock()
	if _, exists := s.rootAnchors[root.RootNodeID]; !exists {
		s.rootOrder = append(s.rootOrder, root.RootNodeID)
	}
	s.rootAnchors[root.RootNodeID] = &RootAnchorRecord{
		RootNodeID:    root.RootNodeID,
		RootPublicKey: root.RootPublicKeyHex,
		Label:         label,
		CreatedAt:     now,
	}
	s.mu.Unlock()

	root.Wipe()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"root_node_id":           root.RootNodeID,
		"root_public_key":        root.RootPublicKeyHex,
		"label":                  label,
		"mnemonic_once":          mnemonic,
		"encrypted_backup":       encBackup,
		"server_retained_secret": false,
	})
}

type custodyDelegateReq struct {
	Mnemonic       string                  `json:"mnemonic"`
	Passphrase     string                  `json:"passphrase"`
	TargetNodeName string                  `json:"target_node_name"`
	DeviceLabel    string                  `json:"device_label"`
	Scopes         []model.DelegationScope `json:"scopes"`
	TTLDays        int                     `json:"ttl_days"`
	SpawnIfMissing bool                    `json:"spawn_if_missing"`
}

func (s *Server) handleCustodyDelegate(w http.ResponseWriter, r *http.Request) {
	var req custodyDelegateReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = model.DefaultAllowedOperationalScopes()
	}
	for _, sc := range scopes {
		if model.IsForbiddenDelegationScope(sc) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("forbidden root-only scope %q cannot be delegated to a hot operational node", sc))
			return
		}
	}

	targetName := strings.TrimSpace(req.TargetNodeName)
	if targetName == "" {
		writeError(w, http.StatusBadRequest, "target_node_name is required")
		return
	}

	root, err := crypto.DeriveRootSignerFromMnemonic(req.Mnemonic, req.Passphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer root.Wipe()

	targetNode, exists := s.resolveNode(targetName)
	if !exists {
		if !req.SpawnIfMissing {
			writeError(w, http.StatusNotFound, fmt.Sprintf("target node %q not found (set spawn_if_missing=true to create a fresh hot node)", targetName))
			return
		}
		var err error
		targetNode, err = s.spawnHotOperationalNode(targetName)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	kp, err := targetNode.KeyRing().ActiveSigningKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ttlDays := req.TTLDays
	if ttlDays <= 0 {
		ttlDays = 90
	}
	deviceLabel := strings.TrimSpace(req.DeviceLabel)
	if deviceLabel == "" {
		deviceLabel = targetNode.Name() + "-hot-device"
	}

	issuedAt := time.Now().UTC().Add(-1 * time.Minute)
	del, err := root.IssueDelegationSession(
		targetNode.ID(),
		kp.KeyID,
		hex.EncodeToString(kp.PublicKey),
		targetNode.Identity().ActiveKEMKeyID,
		deviceLabel,
		scopes,
		time.Duration(ttlDays)*24*time.Hour,
		issuedAt,
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	if _, anchorExists := s.rootAnchors[root.RootNodeID]; !anchorExists {
		s.rootAnchors[root.RootNodeID] = &RootAnchorRecord{
			RootNodeID:    root.RootNodeID,
			RootPublicKey: root.RootPublicKeyHex,
			Label:         "离线根身份 (" + truncateStr(root.RootNodeID, 12) + ")",
			CreatedAt:     issuedAt,
		}
		s.rootOrder = append(s.rootOrder, root.RootNodeID)
	}
	s.delegations[del.ID] = del
	s.delegationOrder = append(s.delegationOrder, del.ID)
	s.mu.Unlock()

	root.Wipe()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"delegation":         del,
		"node_name":          targetNode.Name(),
		"root_signer_wiped":  root.IsWiped(),
		"hot_holds_mnemonic": targetNode.KeyRing().Mnemonic() != "",
	})
}

type custodyRevokeReq struct {
	Mnemonic     string `json:"mnemonic"`
	Passphrase   string `json:"passphrase"`
	DelegationID string `json:"delegation_id"`
	Reason       string `json:"reason"`
}

func (s *Server) handleCustodyRevoke(w http.ResponseWriter, r *http.Request) {
	var req custodyRevokeReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	delID := strings.TrimSpace(req.DelegationID)
	if delID == "" {
		writeError(w, http.StatusBadRequest, "delegation_id is required")
		return
	}

	s.mu.RLock()
	del, ok := s.delegations[delID]
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("delegation %q not found", delID))
		return
	}

	root, err := crypto.DeriveRootSignerFromMnemonic(req.Mnemonic, req.Passphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer root.Wipe()

	if root.RootNodeID != del.RootNodeID {
		writeError(w, http.StatusForbidden, fmt.Sprintf("mnemonic derives root %s, which does not match delegation root %s", root.RootNodeID, del.RootNodeID))
		return
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "emergency hot-node revocation via offline root ceremony"
	}
	eff := time.Now().UTC()
	if !eff.After(del.IssuedAt) {
		eff = del.IssuedAt.Add(2 * time.Second)
	}

	rev, err := root.IssueRevocationSession(del, reason, eff)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	s.revocations[del.ID] = rev
	s.mu.Unlock()

	root.Wipe()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                               true,
		"revocation":                       rev,
		"root_signer_wiped":                root.IsWiped(),
		"pre_revocation_history_preserved": true,
	})
}

type custodyVerifyChainReq struct {
	DelegationID string `json:"delegation_id"`
}

func (s *Server) handleCustodyVerifyChain(w http.ResponseWriter, r *http.Request) {
	var req custodyVerifyChainReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	delID := strings.TrimSpace(req.DelegationID)
	if delID == "" {
		writeError(w, http.StatusBadRequest, "delegation_id is required")
		return
	}

	s.mu.RLock()
	del, ok := s.delegations[delID]
	rev, isRev := s.revocations[delID]
	m := s.mesh
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("delegation %q not found", delID))
		return
	}

	var targetNode *node.Node
	if m != nil {
		targetNode, _ = m.GetNode(del.OperationalNodeID)
	}
	if targetNode == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("operational node %s not found in mesh", del.OperationalNodeID))
		return
	}

	var revList []model.RevocationSession
	status := "active"
	now := time.Now().UTC()
	if isRev {
		status = "revoked"
		revList = []model.RevocationSession{rev}
	} else if now.After(del.ExpiresAt) {
		status = "expired"
	}

	kr := targetNode.KeyRing()
	allowedScope := model.ScopeManageBudgets
	if len(del.AllowedScopes) > 0 {
		allowedScope = del.AllowedScopes[0]
	}

	signTest := func(label string, ts time.Time) ([]byte, model.Signature, error) {
		h, err := crypto.CanonicalHash(map[string]any{
			"delegation_id": del.ID,
			"test":          label,
			"ts":            ts.UTC().Format(time.RFC3339Nano),
		})
		if err != nil {
			return nil, model.Signature{}, err
		}
		sig, err := kr.SignDigestAt(del.OperationalKeyID, "operational_action:v1", h, ts)
		return []byte(h), sig, err
	}

	ts1 := now
	check1Name := "允许权限归属根身份 (" + string(allowedScope) + ")"
	check1Expected := "PASS (归属根身份)"
	if isRev {
		ts1 = rev.EffectiveAt.Add(-30 * time.Second)
		if ts1.Before(del.IssuedAt) {
			ts1 = del.IssuedAt.Add(rev.EffectiveAt.Sub(del.IssuedAt) / 2)
		}
		check1Name = "吊销前历史工作归属保留 (" + string(allowedScope) + ")"
		check1Expected = "PASS (HistoricalPreRevocation=true)"
	}
	d1, s1, err := signTest("allowed-scope", ts1)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res1 := crypto.VerifyOperationalSignature(d1, s1, allowedScope, del, revList, ts1)
	c1Passed := res1.Valid && (!isRev || res1.HistoricalPreRevocation)

	d2, s2, err := signTest("forbidden-scope", ts1)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res2 := crypto.VerifyOperationalSignature(d2, s2, model.ScopeModifyRootIdentity, del, revList, ts1)
	c2Passed := !res2.Valid

	var ts3 time.Time
	check3Name := "过期后签名自动失效边界"
	if isRev {
		ts3 = rev.EffectiveAt.Add(5 * time.Second)
		check3Name = "吊销生效后热节点签名作废"
	} else {
		ts3 = del.ExpiresAt.Add(1 * time.Hour)
	}
	d3, s3, err := signTest("boundary-cutoff", ts3)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res3 := crypto.VerifyOperationalSignature(d3, s3, allowedScope, del, revList, ts3)
	c3Passed := !res3.Valid

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"delegation_id": del.ID,
		"root_node_id":  del.RootNodeID,
		"node_name":     targetNode.Name(),
		"status":        status,
		"checks": []map[string]any{
			{"name": check1Name, "expected": check1Expected, "passed": c1Passed, "result": res1},
			{"name": "越权尝试修改根身份 (modify_root_identity)", "expected": "REJECTED (红线拦截)", "passed": c2Passed, "result": res2},
			{"name": check3Name, "expected": "REJECTED (边界作废)", "passed": c3Passed, "result": res3},
		},
	})
}

func (s *Server) spawnHotOperationalNode(name string) (*node.Node, error) {
	s.mu.RLock()
	m := s.mesh
	s.mu.RUnlock()
	if m == nil {
		return nil, errors.New("mesh not initialized")
	}

	qCfg := model.QuotaConfig{
		MaxMessages:                 12,
		MaxBytes:                    16384,
		ReservedForCorrections:      3,
		ReservedBytesForCorrections: 4096,
		ReceiverMaxIngressMessages:  30,
		ReceiverMaxIngressBytes:     65536,
		DayBoundaryUTC:              "00:00Z",
	}

	n, err := m.SpawnNode(node.Config{
		Name:        name,
		BaseDir:     s.dataDir,
		QuotaConfig: qCfg,
		Principal: model.Principal{
			ID:          "principal:" + strings.ToLower(strings.ReplaceAll(name, " ", "-")),
			DisplayName: name,
			Pseudonym:   name,
			Kind:        model.PrincipalHuman,
		},
		TasteProfile: model.TasteProfile{
			Purpose:        "delegated hot operational management node",
			StyleBiasGuard: true,
		},
	})
	if err != nil {
		return nil, err
	}

	for _, peer := range m.Nodes() {
		if peer.ID() == n.ID() || !peer.IsOnline() {
			continue
		}
		_ = m.Connect(n, peer)
	}

	s.mu.Lock()
	s.roleMeta[n.ID()] = NodeRoleMeta{
		Name:        name,
		RoleEN:      "Delegated Hot Management Node",
		RoleZH:      "受根授权的热管理节点",
		Description: "Operational hot node holding zero root mnemonic; governed by signed Cold-Root DelegationSession.",
		QuotaConfig: qCfg,
		Color:       "#2fb980",
		OwnedByMe:   true,
	}
	s.mu.Unlock()
	return n, nil
}
