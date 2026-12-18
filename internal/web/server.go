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
}

// PlaygroundNodeView combines a node's live DetailedNodeSnapshot with its
// playground role metadata and quota configuration.
type PlaygroundNodeView struct {
	node.DetailedNodeSnapshot
	Role        NodeRoleMeta      `json:"role"`
	QuotaConfig model.QuotaConfig `json:"quota_config"`
}

// MeshStateResponse is returned by GET /api/mesh/state and POST /api/mesh/reset.
type MeshStateResponse struct {
	CapturedAt   time.Time            `json:"captured_at"`
	Nodes        []PlaygroundNodeView `json:"nodes"`
	RootProjects []model.RootProject  `json:"root_projects"`
	Sessions     []model.Session      `json:"sessions"`
	Challenges   []model.Challenge    `json:"challenges"`
}

// Server serves the embedded Web Studio UI and REST API backed by a live
// 5-node sovereign HTTP P2P node.Mesh playground.
type Server struct {
	mu        sync.RWMutex
	mesh      *node.Mesh
	roleMeta  map[string]NodeRoleMeta
	mux       *http.ServeMux
	startedAt time.Time
}

// NewServer creates a Server and boots its live 5-node P2P playground mesh.
func NewServer() (*Server, error) {
	s := &Server{
		roleMeta:  make(map[string]NodeRoleMeta),
		mux:       http.NewServeMux(),
		startedAt: time.Now().UTC(),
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
		n, err := m.SpawnNode(sp.cfg)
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

	s.mu.Lock()
	oldMesh := s.mesh
	s.mesh = m
	s.roleMeta = roleMap
	s.mu.Unlock()

	if oldMesh != nil {
		_ = oldMesh.Close()
	}
	return nil
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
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
	s.mux.HandleFunc("POST /api/crypto/demo", s.handleCryptoDemo)
	s.mux.HandleFunc("GET /api/hypotheses", s.handleHypotheses)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		s.mux.Handle("/", http.FileServer(http.FS(sub)))
	}
}

// --- API Handlers ---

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
		resp.Nodes = append(resp.Nodes, PlaygroundNodeView{
			DetailedNodeSnapshot: snap,
			Role:                 meta,
			QuotaConfig:          meta.QuotaConfig,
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
