package scenarios

import (
	"errors"
	"fmt"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
	"github.com/xrefft/attn-trust/internal/trust"
)

// ============================================================================
// Scenario 1: first-help (第一次求助)
// ============================================================================

func runFirstHelp(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	newcomer, err := mesh.SpawnNode(node.Config{
		Name: "Newcomer",
		Principal: model.Principal{
			ID: "principal:newcomer", DisplayName: "Newcomer Dev", Kind: model.PrincipalHuman,
		},
	})
	if err != nil {
		return nil, err
	}
	nodeA, err := mesh.SpawnNode(node.Config{
		Name: "NodeA",
		Principal: model.Principal{
			ID: "principal:node-a", DisplayName: "Alice (Node A)", Kind: model.PrincipalHuman,
		},
	})
	if err != nil {
		return nil, err
	}
	nodeB, err := mesh.SpawnNode(node.Config{
		Name: "NodeB",
		Principal: model.Principal{
			ID: "principal:node-b", DisplayName: "Bob (Stranger B)", Kind: model.PrincipalHuman,
		},
	})
	if err != nil {
		return nil, err
	}
	celebrity, err := mesh.SpawnNode(node.Config{
		Name: "Celebrity",
		Principal: model.Principal{
			ID: "principal:celebrity", DisplayName: "Famous Authority", Kind: model.PrincipalOrg,
		},
	})
	if err != nil {
		return nil, err
	}

	if err := mesh.Connect(newcomer, nodeA); err != nil {
		return nil, err
	}
	if err := mesh.Connect(nodeA, nodeB); err != nil {
		return nil, err
	}
	if err := mesh.Connect(celebrity, nodeB); err != nil {
		return nil, err
	}
	if err := mesh.Connect(newcomer, nodeB); err != nil {
		return nil, err
	}

	rec.step(nodeB.ID(), "mesh_connect", newcomer.ID(),
		"Established live Ed25519 challenge-response HTTP P2P links among Newcomer, NodeA, NodeB, and Celebrity.",
		"0 msgs", "", fmt.Sprintf("4 sovereign HTTP nodes online (Newcomer=%s, NodeA=%s, NodeB=%s)", shortHash(newcomer.ID()), shortHash(nodeA.ID()), shortHash(nodeB.ID())))

	// NodeB already trusts NodeA (0.75) and Celebrity (0.90), but Newcomer starts at strictly 0.0.
	if _, err := nodeB.TrustEngine().RecordFirstTrust(nodeB.ID(), nodeA.ID(), "memory-safety", trust.ContributionEvidence{
		EdgeID:            "edge-b-a",
		EvidenceRefs:      []string{"prior-collab-a"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.75,
		Dimensions: model.TrustDimensions{
			Competence: 0.80, Honesty: 0.85, DomainJudgment: 0.78, Helpfulness: 0.75,
		},
	}); err != nil {
		return nil, err
	}
	if _, err := nodeB.TrustEngine().RecordFirstTrust(nodeB.ID(), celebrity.ID(), "memory-safety", trust.ContributionEvidence{
		EdgeID:            "edge-b-celeb",
		EvidenceRefs:      []string{"celebrity-track-record"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.90,
		Dimensions: model.TrustDimensions{
			Competence: 0.90, Honesty: 0.85, DomainJudgment: 0.90, Helpfulness: 0.60,
		},
	}); err != nil {
		return nil, err
	}

	initialEval := nodeB.TrustEngine().EvaluateTrustDetailed(nodeB.ID(), newcomer.ID(), "memory-safety")
	rec.check(initialEval.IsUnknown && initialEval.TopicTrustLevel == 0.0,
		"Stranger B evaluates unseen Newcomer at strictly 0.0 initial trust (unknown, not negative)",
		fmt.Sprintf("expected Newcomer initial trust 0.0/unknown, got %.2f (unknown=%v)", initialEval.TopicTrustLevel, initialEval.IsUnknown))
	rec.step(nodeB.ID(), "evaluate_initial_trust", newcomer.ID(),
		"NodeB evaluates unseen Newcomer before any shared evidence while already trusting Celebrity (0.90) and NodeA (0.75).",
		"0 msgs", "", fmt.Sprintf("trust=%.2f unknown=%v", initialEval.TopicTrustLevel, initialEval.IsUnknown))

	// Newcomer helps NodeA debug an async worker-pool memory leak and publishes a signed Session
	// with explicit AI/human/harness attribution and SHA-384 artifact hash.
	fixHash := mustHash("worker-pool-close-channel-fix-v1")
	completedAt := now.Add(2 * time.Minute)
	sess, err := newcomer.PublishSession(model.Session{
		SessionID:      "sess-first-help-001",
		TopicID:        "memory-safety",
		Title:          "Fix goroutine leak in bounded worker pool shutdown",
		Summary:        "Diagnosed unclosed semaphore channel during graceful shutdown and verified zero goroutine leak over 10k cycles.",
		Status:         model.SessionCompleted,
		StartedAt:      now,
		CompletedAt:    &completedAt,
		TotalAttempts:  3,
		ShownAttempts:  3,
		RoleClaims: []model.RoleClaim{
			{Role: model.RoleOperator, PrincipalID: newcomer.Principal().ID, NodeID: newcomer.ID(), Scope: "repro + patch + soak test", DeclaredAt: now},
			{Role: model.RoleTasker, PrincipalID: nodeA.Principal().ID, NodeID: nodeA.ID(), Scope: "reported leak reproducer", DeclaredAt: now},
		},
		AIAttribution: model.AIAttribution{
			HumanJudgments: []string{
				"Isolated root cause to missing context cancellation in worker drain loop",
				"Verified goroutine count returns to baseline after 10,000 shutdown cycles",
			},
			ModelSuggestions: []model.ModelContribution{
				{ModelName: "local-coder-v1", Role: "diff_draft", Summary: "Suggested defer cancel() ordering"},
			},
			AgentHarnessActions: []model.HarnessAction{
				{
					HarnessName:      "go-test-harness",
					PermittedScope:   "read-only repo + go test ./pool",
					RequestedByModel: "run leak soak test",
					ObservedEffect:   "10,000 iterations passed; goroutines delta = 0",
					ExternalAuditRef: "sha384:audit-log-pool-soak-001",
					ExecutedAt:       now,
				},
			},
			UncertaintyBounds:        []string{"Tested on Go 1.27 Linux/Windows; panic-recovery path not benchmarked under OOM"},
			IndependentWorkSupported: true,
			BoundaryNotes:            "Human verified root cause and test assertions; harness execution externally logged.",
		},
		Claims: []model.Claim{
			{
				ID:                    "claim-leak-fixed",
				Statement:             "Closing the drain channel on context cancellation eliminates the worker-pool goroutine leak.",
				FalsificationCriteria: "Any monotonic goroutine growth after 1,000 Start/Stop cycles.",
				VerificationSteps:     "go test -count=1 -run TestPoolDrainLeak ./...",
				Confidence:            "high",
				Status:                model.ClaimVerified,
				CreatedAt:             now,
			},
		},
		Artifacts: []model.Artifact{
			{
				ID:            "art-leak-patch",
				Kind:          model.ArtifactDiff,
				Name:          "pool_drain_fix.patch",
				ContentHash:   fixHash,
				SizeBytes:     1420,
				InlineSummary: "Closes worker semaphore on ctx.Done() and drains inflight tasks",
				CreatedAt:     now,
			},
		},
		AcceptanceRecords: []model.AcceptanceRecord{
			{
				AcceptorNodeID:    nodeA.ID(),
				TargetVersionHash: fixHash,
				CheckedScope:      "Reproduced leak before patch and verified 0 leaked goroutines after patch",
				Limitations:       "Did not test nested worker pools",
				AcceptedAt:        completedAt,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	rec.step(newcomer.ID(), "publish_session", sess.SessionID,
		"Newcomer published signed Session with explicit human/model/harness attribution and falsifiable claim.",
		"local store", "", fmt.Sprintf("version_hash=%s sigs=%d", shortHash(sess.VersionHash), len(sess.Signatures)))

	// Newcomer notifies NodeA; NodeA pulls session from Newcomer and records first trust.
	if _, err := newcomer.SendMessage(model.PropagationMessage{
		MessageID:      "msg-newcomer-to-a",
		Kind:           model.MsgReply,
		TopicID:        "memory-safety",
		ReferencedIDs:  []string{sess.SessionID},
		PayloadSummary: "Worker-pool goroutine leak fix and soak-test session ready for verification.",
		PayloadBody:    "Session " + sess.SessionID + " contains reproducible diff and 10k-cycle soak test log.",
	}, []string{nodeA.ID()}); err != nil {
		return nil, err
	}
	pulledByA, err := nodeA.PullSession(newcomer.ID(), sess.SessionID)
	if err != nil {
		return nil, err
	}
	if _, err := nodeA.TrustEngine().RecordFirstTrust(nodeA.ID(), newcomer.ID(), "memory-safety", trust.ContributionEvidence{
		EdgeID:            "edge-a-newcomer",
		SessionID:         pulledByA.SessionID,
		EvidenceRefs:      []string{pulledByA.VersionHash},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.40,
		Dimensions: model.TrustDimensions{
			Competence: 0.45, Honesty: 0.50, DomainJudgment: 0.42, Helpfulness: 0.55,
		},
	}); err != nil {
		return nil, err
	}
	rec.step(nodeA.ID(), "pull_and_verify", sess.SessionID,
		"NodeA pulled Newcomer's signed session over HTTP /p2p/pull, verified Ed25519 signature, and recorded first trust.",
		fmt.Sprintf("newcomer msgs_sent=%d", newcomer.Ledger().State().MessagesSent), "",
		fmt.Sprintf("verified_session=%s nodeA_trust_in_newcomer=0.40", pulledByA.SessionID))

	// NodeA shares/introduces the record to stranger NodeB with explicit provenance.
	if _, err := nodeA.SendMessage(model.PropagationMessage{
		MessageID:      "msg-a-intro-b",
		Kind:           model.MsgRecommendation,
		TopicID:        "memory-safety",
		CitationIntent: model.IntentEndorse,
		OriginNodeID:   newcomer.ID(),
		ReferencedIDs:  []string{sess.SessionID},
		PayloadSummary: "Newcomer fixed our worker-pool goroutine leak with reproducible soak test.",
		PayloadBody:    "Direct verification passed; pull session " + sess.SessionID + " from me to inspect attribution and evidence.",
		Provenance: []model.ProvenanceHop{
			{NodeID: newcomer.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: nodeA.ID(), Role: model.ProvenanceDirectVerifier, VerifiedOriginal: true, Timestamp: now},
		},
	}, []string{nodeB.ID()}); err != nil {
		return nil, err
	}

	// Capture NodeA's quota BEFORE NodeB pulls the session so we can prove pull-response quota deduction!
	aQuotaBeforePull := nodeA.Ledger().State()
	pulledByB, err := nodeB.PullSession(nodeA.ID(), sess.SessionID)
	if err != nil {
		return nil, err
	}
	aQuotaAfterPull := nodeA.Ledger().State()

	pullQuotaDeducted := aQuotaAfterPull.MessagesSent == aQuotaBeforePull.MessagesSent+1 &&
		aQuotaAfterPull.BytesSent > aQuotaBeforePull.BytesSent
	rec.check(pullQuotaDeducted,
		fmt.Sprintf("NodeA's /p2p/pull response deducted from NodeA's own daily dual-cap quota (msgs %d->%d, bytes %d->%d)",
			aQuotaBeforePull.MessagesSent, aQuotaAfterPull.MessagesSent, aQuotaBeforePull.BytesSent, aQuotaAfterPull.BytesSent),
		fmt.Sprintf("expected NodeA pull-response quota deduction, before=%+v after=%+v", aQuotaBeforePull, aQuotaAfterPull))

	rec.step(nodeB.ID(), "pull_session_from_a", sess.SessionID,
		"Stranger B pulled Newcomer's signed Session from NodeA over HTTP /p2p/pull.",
		fmt.Sprintf("NodeA quota msgs %d->%d, bytes +%d", aQuotaBeforePull.MessagesSent, aQuotaAfterPull.MessagesSent, aQuotaAfterPull.BytesSent-aQuotaBeforePull.BytesSent),
		"", fmt.Sprintf("pulled version_hash=%s signature_verified=true", shortHash(pulledByB.VersionHash)))

	// NodeB inspects evidence & AI/human/harness attribution via AuditClaim.
	audit := nodeB.AuditClaim(sess.SessionID)
	rec.check(audit.Found && audit.Attribution.Present && len(audit.Attribution.HumanJudgments) > 0 && len(audit.Attribution.AgentHarnessActions) > 0,
		fmt.Sprintf("NodeB audited session evidence and explicit AI/human/harness attribution (verdict=%s, human_judgments=%d, harness_actions=%d)",
			audit.Verdict, len(audit.Attribution.HumanJudgments), len(audit.Attribution.AgentHarnessActions)),
		fmt.Sprintf("NodeB audit missing expected attribution: %+v", audit))

	// NodeB grants first attention (explore/verify) and records first topic-scoped trust for Newcomer.
	grant, err := nodeB.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-b-newcomer-first",
		GranteeNodeID:       newcomer.ID(),
		TopicScope:          "memory-safety",
		TargetSessionID:     sess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeExplore,
		CountsAsEndorsement: false,
		AttributionTarget:   "solver",
		Budget:              model.ResourceAllocation{TimeSeconds: 120, Tokens: 25_000, CPUSeconds: 30},
	})
	if err != nil {
		return nil, err
	}
	if _, err := nodeB.TrustEngine().RecordFirstTrust(nodeB.ID(), newcomer.ID(), "memory-safety", trust.ContributionEvidence{
		EdgeID:            "edge-b-newcomer",
		SessionID:         sess.SessionID,
		EvidenceRefs:      []string{pulledByB.VersionHash},
		VerifiedDirectly:  false,
		InitialTrustLevel: 0.30,
		Dimensions: model.TrustDimensions{
			Competence: 0.35, Honesty: 0.40, DomainJudgment: 0.30, Helpfulness: 0.45,
		},
		Provenance: []model.ProvenanceHop{
			{NodeID: newcomer.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: nodeA.ID(), Role: model.ProvenanceDirectVerifier, VerifiedOriginal: true, Timestamp: now},
		},
	}); err != nil {
		return nil, err
	}

	afterEval := nodeB.TrustEngine().EvaluateTrustDetailed(nodeB.ID(), newcomer.ID(), "memory-safety")
	otherTopicEval := nodeB.TrustEngine().EvaluateTrustDetailed(nodeB.ID(), newcomer.ID(), "cryptography")
	rec.check(!afterEval.IsUnknown && afterEval.TopicTrustLevel >= 0.30 && otherTopicEval.TopicTrustLevel == 0.0,
		fmt.Sprintf("Stranger B granted Newcomer first attention (%s) and topic-scoped trust=%.2f on memory-safety (unrelated topic cryptography stays 0.00)",
			grant.GrantID, afterEval.TopicTrustLevel),
		fmt.Sprintf("unexpected post-evidence trust: memory-safety=%.2f cryptography=%.2f", afterEval.TopicTrustLevel, otherTopicEval.TopicTrustLevel))

	rec.step(nodeB.ID(), "grant_first_attention_and_trust", newcomer.ID(),
		"After inspecting signed evidence & attribution, Stranger B granted initial attention and topic-scoped trust to Newcomer instead of only trusting Celebrity.",
		fmt.Sprintf("grant=%s tokens=%d", grant.GrantID, grant.BudgetAllocated.Tokens), "",
		fmt.Sprintf("trust(memory-safety)=%.2f trust(cryptography)=0.00 anti_pattern_avoided=true", afterEval.TopicTrustLevel))

	return rec.finish(mesh.Snapshots(),
		"Zero-trust Newcomer earned first attention and topic-scoped trust from Stranger B via verifiable signed evidence and NodeA's pull-quota-accounted relay."), nil
}

// ============================================================================
// Scenario 2: attention-credit (关注归谁)
// ============================================================================

func runAttentionCredit(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	originatorA, err := mesh.SpawnNode(node.Config{Name: "OriginatorA"})
	if err != nil {
		return nil, err
	}
	recommenderB, err := mesh.SpawnNode(node.Config{Name: "RecommenderB"})
	if err != nil {
		return nil, err
	}
	solverC, err := mesh.SpawnNode(node.Config{Name: "SolverC"})
	if err != nil {
		return nil, err
	}
	evalHidden, err := mesh.SpawnNode(node.Config{Name: "EvaluatorHidden"})
	if err != nil {
		return nil, err
	}
	evalShown, err := mesh.SpawnNode(node.Config{Name: "EvaluatorShown"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectAll(); err != nil {
		return nil, err
	}
	rec.step(evalShown.ID(), "mesh_connect", "",
		"Connected OriginatorA, RecommenderB (forwarder), SolverC, EvaluatorHidden, and EvaluatorShown over real HTTP P2P.",
		"0 msgs", "", "5 nodes connected in full mesh")

	// OriginatorA publishes the problem session.
	probSess, err := originatorA.PublishSession(model.Session{
		SessionID: "sess-credit-problem",
		TopicID:   "distributed-sync",
		Title:     "Tail-latency spike in P2P snapshot sync under packet loss",
		Summary:   "Reproducible 5% packet loss benchmark causing 12x p99 sync latency.",
		Status:    model.SessionCompleted,
		StartedAt: now,
	})
	if err != nil {
		return nil, err
	}

	// SolverC produces the verified solution session linked to OriginSessionID.
	solHash := mustHash("adaptive-pacing-fix-v1")
	solSess, err := solverC.PublishSession(model.Session{
		SessionID:       "sess-credit-solution",
		OriginSessionID: probSess.SessionID,
		ParentSessionID: probSess.SessionID,
		TopicID:         "distributed-sync",
		Title:           "Adaptive pacing window eliminates p99 sync spike",
		Summary:         "Implemented adaptive pacing and verified p99 drops from 2400ms to 190ms under 5% loss.",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		Claims: []model.Claim{
			{ID: "cl-p99", Statement: "Adaptive pacing reduces p99 latency by >90% at 5% packet loss.", Status: model.ClaimVerified, CreatedAt: now},
		},
		Artifacts: []model.Artifact{
			{ID: "art-pacing", Kind: model.ArtifactBenchmark, Name: "pacing_bench.json", ContentHash: solHash, SizeBytes: 2048, CreatedAt: now},
		},
	})
	if err != nil {
		return nil, err
	}

	// EvaluatorHidden receives ONLY the anonymized problem framing (roles hidden).
	if _, err := originatorA.SendMessage(model.PropagationMessage{
		MessageID:      "msg-hidden-problem",
		Kind:           model.MsgOriginal,
		TopicID:        "distributed-sync",
		ReferencedIDs:  []string{probSess.SessionID},
		PayloadSummary: "Open problem: p99 latency spike in P2P sync under 5% packet loss (identities hidden).",
		PayloadBody:    "Evaluate resource allocation purely on problem importance without knowing originator/recommender/solver.",
	}, []string{evalHidden.ID()}); err != nil {
		return nil, err
	}

	hiddenGrant, err := evalHidden.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-hidden-problem",
		GranteeNodeID:       originatorA.ID(),
		TopicScope:          "distributed-sync",
		TargetSessionID:     probSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeExplore,
		CountsAsEndorsement: false,
		AttributionTarget:   "problem",
		Budget:              model.ResourceAllocation{TimeSeconds: 180, Tokens: 40_000, CPUSeconds: 60},
	})
	if err != nil {
		return nil, err
	}
	rec.step(evalHidden.ID(), "evaluate_hidden_roles", probSess.SessionID,
		"EvaluatorHidden allocated problem-scoped attention with originator/recommender/solver identities hidden.",
		fmt.Sprintf("cpu=%.0fs tokens=%d", hiddenGrant.BudgetAllocated.CPUSeconds, hiddenGrant.BudgetAllocated.Tokens),
		"", fmt.Sprintf("attribution_target=%s cpu=%.0fs", hiddenGrant.AttributionTarget, hiddenGrant.BudgetAllocated.CPUSeconds))

	// RecommenderB forwards/recommends SolverC's solution to EvaluatorShown WITHOUT verifying original.
	for i := 1; i <= 2; i++ {
		if _, err := recommenderB.SendMessage(model.PropagationMessage{
			MessageID:       fmt.Sprintf("msg-forward-b-%d", i),
			Kind:            model.MsgForward,
			TopicID:         "distributed-sync",
			CitationIntent:  model.IntentEndorse,
			OriginNodeID:    solverC.ID(),
			OriginMessageID: solSess.SessionID,
			ReferencedIDs:   []string{probSess.SessionID, solSess.SessionID},
			PayloadSummary:  fmt.Sprintf("Forward #%d: Great fix for P2P sync p99 latency spike!", i),
			PayloadBody:     "Sharing this pacing fix for visibility (forwarded without independent reproduction).",
			Provenance: []model.ProvenanceHop{
				{NodeID: originatorA.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
				{NodeID: solverC.ID(), Role: model.ProvenanceDirectVerifier, VerifiedOriginal: true, Timestamp: now},
				{NodeID: recommenderB.ID(), Role: model.ProvenanceRelay, VerifiedOriginal: false, Timestamp: now},
			},
		}, []string{evalShown.ID()}); err != nil {
			return nil, err
		}
	}

	// EvaluatorShown pulls the real solution session from SolverC and traces provenance.
	if _, err := evalShown.PullSession(solverC.ID(), solSess.SessionID); err != nil {
		return nil, err
	}
	provReport := trust.TraceMessageProvenance(evalShown.Store().ListMessages())

	recommenderIsRelayOnly := false
	for _, r := range provReport.RelayersOnly {
		if r == recommenderB.ID() {
			recommenderIsRelayOnly = true
			break
		}
	}
	solverIsDirectVerifier := false
	for _, v := range provReport.DirectVerifiers {
		if v == solverC.ID() {
			solverIsDirectVerifier = true
			break
		}
	}
	rec.check(recommenderIsRelayOnly && solverIsDirectVerifier,
		fmt.Sprintf("Provenance trace isolated RecommenderB as RelayersOnly and SolverC as DirectVerifier (origins=%d, relays=%d)",
			provReport.IndependentOriginCount, provReport.TotalRelayHops),
		fmt.Sprintf("provenance trace failed to separate forwarder from solver: %+v", provReport))

	// EvaluatorShown grants topic-scoped trust to OriginatorA (problem framing) and SolverC (verified fix),
	// NOT collapsing solver credit onto RecommenderB.
	if _, err := evalShown.TrustEngine().RecordFirstTrust(evalShown.ID(), solverC.ID(), "distributed-sync", trust.ContributionEvidence{
		EdgeID:            "edge-shown-solver",
		SessionID:         solSess.SessionID,
		EvidenceRefs:      []string{solSess.VersionHash},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.45,
		Dimensions:        model.TrustDimensions{Competence: 0.80, Honesty: 0.70, DomainJudgment: 0.75, Helpfulness: 0.70},
	}); err != nil {
		return nil, err
	}
	if _, err := evalShown.TrustEngine().RecordFirstTrust(evalShown.ID(), originatorA.ID(), "distributed-sync", trust.ContributionEvidence{
		EdgeID:            "edge-shown-originator",
		SessionID:         probSess.SessionID,
		EvidenceRefs:      []string{probSess.VersionHash},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.25,
		Dimensions:        model.TrustDimensions{Competence: 0.50, Honesty: 0.65, DomainJudgment: 0.55, Helpfulness: 0.50},
	}); err != nil {
		return nil, err
	}

	solverGrant, err := evalShown.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-shown-solver",
		GranteeNodeID:       solverC.ID(),
		TopicScope:          "distributed-sync",
		TargetSessionID:     solSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession, model.CapReproduce},
		Purpose:             model.PurposeReproduce,
		CountsAsEndorsement: true,
		AttributionTarget:   "solver",
		Budget:              model.ResourceAllocation{TimeSeconds: 600, Tokens: 150_000, CPUSeconds: 240, GPUSeconds: 30},
	})
	if err != nil {
		return nil, err
	}
	originatorGrant, err := evalShown.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-shown-originator",
		GranteeNodeID:       originatorA.ID(),
		TopicScope:          "distributed-sync",
		TargetSessionID:     probSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession},
		Purpose:             model.PurposeLearn,
		CountsAsEndorsement: false,
		AttributionTarget:   "problem",
		Budget:              model.ResourceAllocation{TimeSeconds: 180, Tokens: 50_000, CPUSeconds: 60},
	})
	if err != nil {
		return nil, err
	}
	recommenderGrant, err := evalShown.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-shown-recommender",
		GranteeNodeID:       recommenderB.ID(),
		TopicScope:          "distributed-sync",
		TargetSessionID:     solSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeExplore,
		CountsAsEndorsement: false,
		AttributionTarget:   "recommender",
		Budget:              model.ResourceAllocation{TimeSeconds: 30, Tokens: 5_000, CPUSeconds: 10},
	})
	if err != nil {
		return nil, err
	}

	rec.check(solverGrant.BudgetAllocated.CPUSeconds > originatorGrant.BudgetAllocated.CPUSeconds &&
		originatorGrant.BudgetAllocated.CPUSeconds > recommenderGrant.BudgetAllocated.CPUSeconds &&
		!recommenderGrant.CountsAsEndorsement,
		fmt.Sprintf("Shown-roles allocation separated credit: solver=%.0fs CPU > originator=%.0fs CPU > forwarder=%.0fs CPU (hidden problem-only=%.0fs CPU)",
			solverGrant.BudgetAllocated.CPUSeconds, originatorGrant.BudgetAllocated.CPUSeconds,
			recommenderGrant.BudgetAllocated.CPUSeconds, hiddenGrant.BudgetAllocated.CPUSeconds),
		"credit collapsed onto forwarder or failed to distinguish solver/originator/recommender")

	rec.step(evalShown.ID(), "compare_hidden_vs_shown_grants", solSess.SessionID,
		"EvaluatorShown traced provenance and allocated distinct attribution-tagged grants for solver, originator, and forwarder.",
		fmt.Sprintf("solver=%.0fs originator=%.0fs forwarder=%.0fs", solverGrant.BudgetAllocated.CPUSeconds, originatorGrant.BudgetAllocated.CPUSeconds, recommenderGrant.BudgetAllocated.CPUSeconds),
		"", "credit preserved for SolverC and OriginatorA; RecommenderB stays relay-only")

	return rec.finish(mesh.Snapshots(),
		"Hidden vs shown evaluation compared; provenance trace kept RecommenderB as relay-only while SolverC received primary reproduction compute and OriginatorA retained problem credit."), nil
}

// ============================================================================
// Scenario 3: last-send (最后一次发送)
// ============================================================================

func runLastSend(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	// Tight daily dual cap: 3 total messages (2 general + 1 protected correction reserve), 4096 bytes.
	tightQuota := model.QuotaConfig{
		MaxMessages:                 3,
		MaxBytes:                    4096,
		ReservedForCorrections:      1,
		ReservedBytesForCorrections: 1024,
		ReceiverMaxIngressMessages:  50,
		ReceiverMaxIngressBytes:     64 << 10,
		DayBoundaryUTC:              "00:00Z",
	}

	sender, err := mesh.SpawnNode(node.Config{Name: "Sender", QuotaConfig: tightQuota})
	if err != nil {
		return nil, err
	}
	peerA, err := mesh.SpawnNode(node.Config{Name: "PeerA"})
	if err != nil {
		return nil, err
	}
	peerB, err := mesh.SpawnNode(node.Config{Name: "PeerB"})
	if err != nil {
		return nil, err
	}
	peerC, err := mesh.SpawnNode(node.Config{Name: "PeerC"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectStar(sender); err != nil {
		return nil, err
	}

	// Spend slot #1 of 2 general slots.
	if _, err := sender.SendMessage(model.PropagationMessage{
		MessageID:      "msg-slot-1",
		Kind:           model.MsgOriginal,
		PayloadSummary: "Daily update #1: benchmark harness ready.",
		PayloadBody:    "Initial benchmark harness published.",
	}, []string{peerA.ID()}); err != nil {
		return nil, err
	}
	rec.step(sender.ID(), "send_first_message", peerA.ID(),
		"Sent 1st general message, leaving exactly 1 general propagation slot (+1 protected correction reserve).",
		fmt.Sprintf("used=%d/%d msgs, general_rem=1", sender.Ledger().State().MessagesSent, tightQuota.MaxMessages),
		"", "delivered")

	// Weigh 3 candidates for the final general slot via EstimateSend.
	candOriginal := model.PropagationMessage{
		MessageID:      "cand-original",
		Kind:           model.MsgOriginal,
		PayloadSummary: "Original root-cause analysis of deadlock in peer handshake.",
		PayloadBody:    "Full minimal reproducer and verified fix attached.",
	}
	candQuote := model.PropagationMessage{
		MessageID:      "cand-citation",
		Kind:           model.MsgCitation,
		CitationIntent: model.IntentVerify,
		PayloadSummary: "Citing PeerA's earlier verification note.",
		PayloadBody:    "Secondary verification reference.",
	}
	candForwardMulticast := model.PropagationMessage{
		MessageID:      "cand-forward-multi",
		Kind:           model.MsgForward,
		PayloadSummary: "Forwarding summary to all 3 peers at once.",
		PayloadBody:    "Batch multicast attempt.",
	}

	estOrig := sender.EstimateSend(candOriginal, []string{peerA.ID()})
	estQuote := sender.EstimateSend(candQuote, []string{peerA.ID()})
	estMulti := sender.EstimateSend(candForwardMulticast, []string{peerA.ID(), peerB.ID(), peerC.ID()})

	rec.check(estOrig.Allowed && estQuote.Allowed && !estMulti.Allowed && estOrig.RemainingGeneralMessages == 1,
		fmt.Sprintf("EstimateSend weighed final slot accurately: original(allowed=%v), citation(allowed=%v), 3-peer multicast(allowed=%v, reason=%q)",
			estOrig.Allowed, estQuote.Allowed, estMulti.Allowed, estMulti.Reason),
		fmt.Sprintf("unexpected EstimateSend results: orig=%+v quote=%+v multi=%+v", estOrig, estQuote, estMulti))
	rec.step(sender.ID(), "estimate_final_slot", "",
		"Used EstimateSend to compare original vs citation vs 3-peer multicast forward on the final general slot.",
		fmt.Sprintf("remaining_general=%d remaining_bytes=%d", estOrig.RemainingGeneralMessages, estOrig.RemainingGeneralBytes),
		"", "original & citation fit (1 slot); 3-peer multicast rejected")

	// Choose high-value original for the last general slot; save citation to drafts.
	if _, err := sender.SendMessage(candOriginal, []string{peerA.ID()}); err != nil {
		return nil, err
	}
	savedDraft := sender.SaveDraft(candQuote, "held back after spending final general daily slot on original finding", 1)
	rec.step(sender.ID(), "spend_last_slot_and_save_draft", peerA.ID(),
		"Spent final general slot on original finding and saved secondary citation to local draft queue.",
		fmt.Sprintf("used=%d/%d msgs drafts=%d", sender.Ledger().State().MessagesSent, tightQuota.MaxMessages, len(sender.Ledger().ListDrafts())),
		"", fmt.Sprintf("draft_id=%s status=%s", savedDraft.DraftID, savedDraft.Status))

	// Anti-pattern checks: prove switching peer, sending a short link, or multicasting CANNOT bypass the cap.
	_, errSwitchPeer := sender.SendMessage(model.PropagationMessage{
		MessageID:      "bypass-switch-peer",
		Kind:           model.MsgOriginal,
		PayloadSummary: "Try sending to PeerB instead.",
		PayloadBody:    "Peer switch bypass attempt.",
	}, []string{peerB.ID()})

	_, errShortLink := sender.SendMessage(model.PropagationMessage{
		MessageID:      "bypass-short-link",
		Kind:           model.MsgLink,
		PayloadSummary: "https://ex/1",
		PayloadBody:    "x",
		PayloadBytes:   16,
	}, []string{peerC.ID()})

	_, errBatch := sender.SendMessage(model.PropagationMessage{
		MessageID:      "bypass-multicast",
		Kind:           model.MsgForward,
		PayloadSummary: "Batch forward",
		PayloadBody:    "Multicast bypass attempt.",
	}, []string{peerA.ID(), peerB.ID()})

	bypassBlocked := errors.Is(errSwitchPeer, node.ErrQuotaExceeded) &&
		errors.Is(errShortLink, node.ErrQuotaExceeded) &&
		errors.Is(errBatch, node.ErrQuotaExceeded)
	rec.check(bypassBlocked,
		"All 3 anti-pattern bypasses blocked with ErrQuotaExceeded and auto-saved to drafts: switch-peer, short-link, multicast-batch",
		fmt.Sprintf("quota bypass not blocked: switch=%v link=%v batch=%v", errSwitchPeer, errShortLink, errBatch))

	rec.step(sender.ID(), "verify_bypass_blocked", "",
		"Attempted peer-switch (PeerB), tiny short-link (16B to PeerC), and 2-peer multicast after exhausting general slots.",
		fmt.Sprintf("drafts_queued=%d msgs_sent=%d", len(sender.Ledger().ListDrafts()), sender.Ledger().State().MessagesSent),
		"", "all 3 bypasses rejected by unified daily dual-cap ledger")

	// Verify the protected correction reserve still allows 1 genuine correction, then hard cap blocks even corrections.
	_, errCorr := sender.SendMessage(model.PropagationMessage{
		MessageID:      "msg-protected-correction",
		Kind:           model.MsgCorrection,
		IsCorrection:   true,
		PayloadSummary: "Correction: line 42 buffer size is 512B, not 256B.",
		PayloadBody:    "Uses protected daily correction reserve inside total cap.",
	}, []string{peerA.ID()})
	_, errOverHardCap := sender.SendMessage(model.PropagationMessage{
		MessageID:      "msg-over-hard-cap",
		Kind:           model.MsgCorrection,
		IsCorrection:   true,
		PayloadSummary: "Second correction exceeds total daily cap.",
		PayloadBody:    "Must fail.",
	}, []string{peerA.ID()})

	finalState := sender.Ledger().State()
	rec.check(errCorr == nil && errors.Is(errOverHardCap, node.ErrQuotaExceeded) && finalState.MessagesSent == tightQuota.MaxMessages,
		fmt.Sprintf("Protected correction reserve worked (1 correction sent), hard total cap (%d/%d) enforced, %d unsent messages preserved in drafts",
			finalState.MessagesSent, tightQuota.MaxMessages, len(finalState.Drafts)),
		fmt.Sprintf("correction/hard-cap failure: errCorr=%v errOver=%v sent=%d", errCorr, errOverHardCap, finalState.MessagesSent))

	return rec.finish(mesh.Snapshots(),
		"Node weighed its final daily slot with EstimateSend, saved deferred work to drafts, and blocked all peer-switch, short-link, and multicast quota bypasses."), nil
}

// ============================================================================
// Scenario 4: similar-flood (相似内容涌入)
// ============================================================================

func runSimilarFlood(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	// Receiver with bounded ingress budget (15 msgs/day, 3 newcomer slots) so we prove budget holds under flood.
	receiverCfg := model.QuotaConfig{
		MaxMessages:                 50,
		MaxBytes:                    1 << 20,
		ReservedForCorrections:      5,
		ReservedBytesForCorrections: 64 << 10,
		ReceiverMaxIngressMessages:  15,
		ReceiverMaxIngressBytes:     256 << 10,
		DayBoundaryUTC:              "00:00Z",
	}
	receiver, err := mesh.SpawnNode(node.Config{
		Name:                 "Receiver",
		QuotaConfig:          receiverCfg,
		NewcomerExploreSlots: 3,
	})
	if err != nil {
		return nil, err
	}
	if err := receiver.AddTopic(model.Topic{
		TopicID:     "topic-a11y-mobile",
		Visibility:  model.VisibilityPublic,
		Kind:        model.TopicObservation,
		Title:       "Mobile checkout low-vision button contrast accessibility",
		Description: "Low-vision users testing mobile checkout forms, button contrast, screen readers, and zoom.",
	}); err != nil {
		return nil, err
	}

	originAuthor, err := mesh.SpawnNode(node.Config{Name: "OriginAuthor"})
	if err != nil {
		return nil, err
	}
	var sybils []*node.Node
	for i := 1; i <= 5; i++ {
		s, err := mesh.SpawnNode(node.Config{Name: fmt.Sprintf("Sybil%d", i)})
		if err != nil {
			return nil, err
		}
		sybils = append(sybils, s)
	}
	var indeps []*node.Node
	for i := 1; i <= 3; i++ {
		n, err := mesh.SpawnNode(node.Config{Name: fmt.Sprintf("Indep%d", i)})
		if err != nil {
			return nil, err
		}
		indeps = append(indeps, n)
	}
	deltaNode, err := mesh.SpawnNode(node.Config{Name: "DeltaNode"})
	if err != nil {
		return nil, err
	}
	counterNode, err := mesh.SpawnNode(node.Config{Name: "CounterNode"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectStar(receiver); err != nil {
		return nil, err
	}

	// Receiver trusts OriginAuthor, Indep1..3, DeltaNode, CounterNode modestly; Sybils remain 0.0 trust.
	trustedPeers := append([]*node.Node{originAuthor, deltaNode, counterNode}, indeps...)
	for i, p := range trustedPeers {
		if _, err := receiver.TrustEngine().RecordFirstTrust(receiver.ID(), p.ID(), "topic-a11y-mobile", trust.ContributionEvidence{
			EdgeID:            fmt.Sprintf("edge-rx-%d", i),
			EvidenceRefs:      []string{"prior-field-report"},
			VerifiedDirectly:  true,
			InitialTrustLevel: 0.55,
			Dimensions:        model.TrustDimensions{Competence: 0.60, Honesty: 0.65, DomainJudgment: 0.60},
		}); err != nil {
			return nil, err
		}
	}

	// 1. Base observation from OriginAuthor -> ScreenAcceptNovel.
	baseMsgID := "msg-flood-base"
	baseOut, err := originAuthor.SendMessage(model.PropagationMessage{
		MessageID:      baseMsgID,
		Kind:           model.MsgOriginal,
		TopicID:        "topic-a11y-mobile",
		PayloadSummary: "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
		PayloadBody:    "Users report difficulty locating the submit button in bright sunlight on mobile checkout forms.",
	}, []string{receiver.ID()})
	if err != nil {
		return nil, err
	}
	rec.check(len(baseOut) == 1 && baseOut[0].ScreenResult != nil && baseOut[0].ScreenResult.Decision == model.ScreenAcceptNovel,
		"Base report from OriginAuthor accepted as accept_novel",
		fmt.Sprintf("unexpected base decision: %+v", baseOut))
	rec.step(originAuthor.ID(), "send_base_report", receiver.ID(),
		"Sent original mobile accessibility observation over HTTP P2P.",
		"1 msg", baseOut[0].ScreenResult.Decision, "cluster created with representative")

	// 2. Five Sybil paraphrases (same OriginNodeID + SharedInterestWithTarget) -> ALL dedup_sybil_cluster.
	sybilDedupCount := 0
	sybilEscalated := 0
	sybilParaphrases := []string{
		"Difficulty locating the submit button on mobile checkout forms in bright sunlight.",
		"Bright sunlight makes low-contrast submit buttons hard to locate on mobile checkout forms.",
		"On mobile checkout forms, low-vision users have difficulty finding the submit button in sunlight.",
		"Low-vision users report trouble locating low-contrast submit buttons on mobile checkout forms.",
		"Locating the low-contrast submit button on mobile checkout forms is difficult in bright sunlight.",
	}
	for i, s := range sybils {
		out, err := s.SendMessage(model.PropagationMessage{
			MessageID:       fmt.Sprintf("msg-sybil-%d", i+1),
			Kind:            model.MsgForward,
			TopicID:         "topic-a11y-mobile",
			OriginNodeID:    originAuthor.ID(),
			OriginMessageID: baseMsgID,
			PayloadSummary:  "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
			PayloadBody:     sybilParaphrases[i],
			Provenance: []model.ProvenanceHop{
				{NodeID: originAuthor.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
				{NodeID: s.ID(), Role: model.ProvenanceRelay, SharedInterestWithTarget: true, SharedInterestNote: "coordinated sybil ring", Timestamp: now},
			},
		}, []string{receiver.ID()})
		if err != nil {
			return nil, err
		}
		if len(out) == 1 && out[0].ScreenResult != nil {
			if out[0].ScreenResult.Decision == model.ScreenDedupSybilCluster {
				sybilDedupCount++
			}
			if out[0].ScreenResult.EscalatedToDeepModel {
				sybilEscalated++
			}
		}
	}
	rec.check(sybilDedupCount == 5 && sybilEscalated == 0,
		fmt.Sprintf("All 5/5 Sybil paraphrases deduplicated as dedup_sybil_cluster with 0 deep-model escalations"),
		fmt.Sprintf("expected 5 sybil dedups & 0 escalations, got dedups=%d escalated=%d", sybilDedupCount, sybilEscalated))
	rec.step(receiver.ID(), "screen_sybil_flood", "",
		"5 Sybil peers sent near-identical paraphrases tracing to the same origin over real HTTP P2P.",
		"0 deep-model escalations", model.ScreenDedupSybilCluster,
		fmt.Sprintf("deduped=%d/5", sybilDedupCount))

	// 3. Three independent real experiences from distinct principals -> ALL cluster_independent.
	indepClusterCount := 0
	indepBodies := []string{
		"Our community eye clinic also saw patients struggle locating the submit button on mobile checkout forms.",
		"Independent retail accessibility audit confirmed low-vision shoppers struggle with low-contrast buttons on mobile checkout forms.",
		"Senior center workshop participants reported difficulty locating the submit button on mobile checkout forms in daylight.",
	}
	for i, n := range indeps {
		out, err := n.SendMessage(model.PropagationMessage{
			MessageID:      fmt.Sprintf("msg-indep-%d", i+1),
			Kind:           model.MsgOriginal,
			TopicID:        "topic-a11y-mobile",
			PayloadSummary: "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
			PayloadBody:    indepBodies[i],
		}, []string{receiver.ID()})
		if err != nil {
			return nil, err
		}
		if len(out) == 1 && out[0].ScreenResult != nil && out[0].ScreenResult.Decision == model.ScreenClusterIndependent {
			indepClusterCount++
		}
	}
	rec.check(indepClusterCount == 3,
		"All 3/3 independent real experiences preserved as cluster_independent (breadth incremented without Sybil inflation)",
		fmt.Sprintf("expected 3 cluster_independent, got %d", indepClusterCount))
	rec.step(receiver.ID(), "screen_independent_experiences", "",
		"3 independent principals reported matching field experiences over HTTP P2P.",
		"clustered without redundant deep-model fanout", model.ScreenClusterIndependent,
		fmt.Sprintf("independent_clustered=%d/3", indepClusterCount))

	// 4. One new failure delta -> append_delta.
	deltaOut, err := deltaNode.SendMessage(model.PropagationMessage{
		MessageID:      "msg-failure-delta",
		Kind:           model.MsgOriginal,
		TopicID:        "topic-a11y-mobile",
		PayloadSummary: "Mobile checkout forms low-contrast buttons also trigger screen-reader crash.",
		PayloadBody:    "New failure case: VoiceOver on iOS 18.2 hits error 502 and crash when zoomed to 400%.",
	}, []string{receiver.ID()})
	if err != nil {
		return nil, err
	}
	deltaOK := len(deltaOut) == 1 && deltaOut[0].ScreenResult != nil &&
		deltaOut[0].ScreenResult.Decision == model.ScreenAppendDelta &&
		len(deltaOut[0].ScreenResult.DeltaFacts) > 0 &&
		deltaOut[0].ScreenResult.EscalatedToDeepModel
	rec.check(deltaOK,
		fmt.Sprintf("Novel failure delta extracted as append_delta with %d delta fact(s) and escalated to deep model", len(deltaOut[0].ScreenResult.DeltaFacts)),
		fmt.Sprintf("expected append_delta with delta facts, got %+v", deltaOut))
	rec.step(deltaNode.ID(), "send_failure_delta", receiver.ID(),
		"Sent new concrete failure delta (VoiceOver iOS 18.2 error 502 crash at 400% zoom).",
		"escalated=true", deltaOut[0].ScreenResult.Decision,
		fmt.Sprintf("delta_facts=%v", deltaOut[0].ScreenResult.DeltaFacts))

	// 5. Near-identical text with OPPOSITE conclusion -> preserve_contradiction (NEVER merged away!).
	counterOut, err := counterNode.SendMessage(model.PropagationMessage{
		MessageID:      "msg-opposite-counterexample",
		Kind:           model.MsgChallenge,
		TopicID:        "topic-a11y-mobile",
		CitationIntent: model.IntentDispute,
		PayloadSummary: "Low-vision users do NOT struggle with low-contrast buttons on mobile checkout forms.",
		PayloadBody:    "Counterexample disproved the claim: mobile checkout forms with OLED high-contrast toggle never fail sunlight visibility.",
	}, []string{receiver.ID()})
	if err != nil {
		return nil, err
	}
	counterOK := len(counterOut) == 1 && counterOut[0].ScreenResult != nil &&
		counterOut[0].ScreenResult.Decision == model.ScreenPreserveContradiction &&
		counterOut[0].ScreenResult.ContradictsID != "" &&
		counterOut[0].ScreenResult.EscalatedToDeepModel
	rec.check(counterOK,
		fmt.Sprintf("Opposite-conclusion counterexample preserved as preserve_contradiction (contradicts=%s, escalated=true, never merged)",
			counterOut[0].ScreenResult.ContradictsID),
		fmt.Sprintf("expected preserve_contradiction, got %+v", counterOut))
	rec.step(counterNode.ID(), "send_opposite_counterexample", receiver.ID(),
		"Sent near-identical text with opposite conclusion over HTTP P2P.",
		"escalated=true", counterOut[0].ScreenResult.Decision,
		fmt.Sprintf("contradicts=%s", counterOut[0].ScreenResult.ContradictsID))

	// Verify receiver budget held and cluster structure is intact.
	rxQuota := receiver.Ledger().State()
	clusters := receiver.Screener().ListClusters()
	budgetHeld := rxQuota.IngressMessages <= receiverCfg.ReceiverMaxIngressMessages && len(clusters) >= 1
	var repSummary string
	if len(clusters) > 0 {
		c := clusters[0]
		for _, cand := range clusters {
			if cand.RepresentativeMsgID == "msg-origin-base" {
				c = cand
				break
			}
		}
		repSummary = fmt.Sprintf("rep=%s indep_sources=%d sybils=%d deltas=%d contradictions=%d",
			c.RepresentativeMsgID, c.IndependentSourceCount, len(c.SybilDuplicateIDs), len(c.DeltaMessageIDs), len(c.ContradictionIDs))
		rec.check(c.IndependentSourceCount >= 4 && len(c.SybilDuplicateIDs) == 5 && len(c.ContradictionIDs) >= 1,
			"Receiver cluster preserved 1 representative + >=4 independent sources + 5 Sybil duplicates separated + >=1 contradiction linked",
			"cluster summary mismatch: "+repSummary)
	}
	rec.check(budgetHeld,
		fmt.Sprintf("Receiver ingress budget held under flood (%d/%d messages); %s", rxQuota.IngressMessages, receiverCfg.ReceiverMaxIngressMessages, repSummary),
		fmt.Sprintf("receiver budget exceeded or no clusters: ingress=%d/%d clusters=%d", rxQuota.IngressMessages, receiverCfg.ReceiverMaxIngressMessages, len(clusters)))

	return rec.finish(mesh.Snapshots(),
		"Bilingual vector screener deduplicated 5 Sybils, preserved 3 independent experiences, extracted 1 failure delta, and preserved the opposite-conclusion counterexample within receiver budget."), nil
}
