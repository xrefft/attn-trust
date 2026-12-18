package trust_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/store"
	"github.com/xrefft/attn-trust/internal/trust"
)

func TestZeroInitialTrustAndFirstContributionPath(t *testing.T) {
	s, err := store.NewNodeStore("", "node-evaluator")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	eng := trust.NewEngine(s)

	// Unknown newcomer starts at 0.0 (never negative).
	view := eng.EvaluateTrust("node-evaluator", "node-newcomer", "frontend-a11y")
	if view.GPUCapacityScore != 0 || view.HelpfulnessScore != 0 || view.DomainJudgmentScores["frontend-a11y"] != 0 {
		t.Fatalf("expected all 0.0 scores for unknown peer, got %+v", view)
	}
	det := eng.EvaluateTrustDetailed("node-evaluator", "node-newcomer", "frontend-a11y")
	if !det.IsUnknown || det.TopicTrustLevel != 0 {
		t.Fatalf("expected IsUnknown=true and TopicTrustLevel=0, got %+v", det)
	}

	// A single verifiable contribution earns first subjective trust on that topic.
	_, err = eng.RecordFirstTrust("node-evaluator", "node-newcomer", "frontend-a11y", trust.ContributionEvidence{
		SessionID:         "sess-first-fix",
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.40,
		Dimensions: model.TrustDimensions{
			Competence:        0.70,
			Honesty:           0.80,
			InterestAlignment: 0.65,
			DomainJudgment:    0.75,
			Helpfulness:       0.60,
			ComputeCapacity:   0.10, // modest GPU, high domain judgment!
		},
	})
	if err != nil {
		t.Fatalf("RecordFirstTrust: %v", err)
	}

	// Verify dimensions stay separated and topic-scoped.
	after := eng.EvaluateTrustDetailed("node-evaluator", "node-newcomer", "frontend-a11y")
	if after.IsUnknown || after.TopicTrustLevel != 0.40 {
		t.Fatalf("expected TopicTrustLevel=0.40 after first contribution, got %+v", after)
	}
	if after.ReputationView.GPUCapacityScore != 0.10 ||
		after.ReputationView.HelpfulnessScore != 0.60 ||
		after.ReputationView.DomainJudgmentScores["frontend-a11y"] != 0.75 {
		t.Fatalf("expected separated GPU/Helpfulness/DomainJudgment, got %+v", after.ReputationView)
	}
	if after.Dimensions.Honesty != 0.80 || after.Dimensions.InterestAlignment != 0.65 {
		t.Fatalf("expected Honesty=0.80 and InterestAlignment=0.65, got %+v", after.Dimensions)
	}

	// On an unrelated topic ("kernel-security"), newcomer is still 0.0!
	otherTopic := eng.EvaluateTrustDetailed("node-evaluator", "node-newcomer", "kernel-security")
	if !otherTopic.IsUnknown || otherTopic.TopicTrustLevel != 0.0 {
		t.Fatalf("expected 0.0 trust on unrelated topic, got %+v", otherTopic)
	}
}

func TestSingleOrigin1000RelayCollapse(t *testing.T) {
	now := time.Now().UTC()
	const relayCount = 1000

	// Build 1,000 TrustEdges all relaying a claim originating from ONE source.
	edges := make([]model.TrustEdge, 0, relayCount)
	for i := 0; i < relayCount; i++ {
		relayNode := fmt.Sprintf("node-relay-%04d", i)
		sharedInterest := i == 42 || i == 777
		edges = append(edges, model.TrustEdge{
			EdgeID:     fmt.Sprintf("edge-relay-%04d", i),
			FromNodeID: relayNode,
			ToNodeID:   "node-target",
			TopicScope: "ai-benchmarks",
			TrustLevel: 0.9,
			Provenance: []model.ProvenanceHop{
				{
					NodeID:           "node-single-origin",
					Role:             model.ProvenanceOrigin,
					VerifiedOriginal: true,
					Timestamp:        now,
				},
				{
					NodeID:                   relayNode,
					Role:                     model.ProvenanceRelay,
					VerifiedOriginal:         false,
					SharedInterestWithTarget: sharedInterest,
					SharedInterestNote:       "co-investor",
					Timestamp:                now.Add(time.Duration(i+1) * time.Second),
				},
			},
		})
	}
	// Add one edge with an actual independent direct verifier.
	edges[0].Provenance = append(edges[0].Provenance, model.ProvenanceHop{
		NodeID:           "node-direct-auditor",
		Role:             model.ProvenanceDirectVerifier,
		VerifiedOriginal: true,
		Timestamp:        now.Add(time.Hour),
	})

	rep := trust.TraceProvenance(edges)
	if !rep.SingleOriginCollapsed {
		t.Fatalf("expected SingleOriginCollapsed=true, got %+v", rep)
	}
	if rep.IndependentOriginCount != 1 || len(rep.OriginNodeIDs) != 1 || rep.OriginNodeIDs[0] != "node-single-origin" {
		t.Fatalf("expected 1 single origin (node-single-origin), got %+v", rep.OriginNodeIDs)
	}
	if rep.TotalRelayHops != relayCount {
		t.Fatalf("expected %d relay hops, got %d", relayCount, rep.TotalRelayHops)
	}
	if len(rep.DirectVerifiers) != 1 || rep.DirectVerifiers[0] != "node-direct-auditor" {
		t.Fatalf("expected 1 direct verifier (node-direct-auditor), got %+v", rep.DirectVerifiers)
	}
	if len(rep.ConflictOfInterestFlags) != 2 {
		t.Fatalf("expected 2 conflict-of-interest flags, got %d", len(rep.ConflictOfInterestFlags))
	}
}

func TestResourceGovernor_ScammerInvestigationNonEndorsementAndCaps(t *testing.T) {
	s, err := store.NewNodeStore("", "node-alice")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	eng := trust.NewEngine(s)
	gov := trust.NewResourceGovernor(s, eng, nil)

	if err := gov.SetBudget(model.ResourceBudget{
		NodeID: "node-alice",
		Limits: model.ResourceAllocation{
			TimeSeconds: 120,
			Tokens:      10000,
			GPUSeconds:  60,
		},
		ExplorationReserveRatio: 0.2,
	}); err != nil {
		t.Fatalf("SetBudget: %v", err)
	}

	// 1. Attempting to mark scammer investigation as endorsement MUST fail.
	_, err = gov.RequestGrant(trust.GrantRequest{
		GrantID:             "grant-bad-investigate",
		GrantorNodeID:       "node-alice",
		GranteeNodeID:       "node-scammer",
		TopicScope:          "security",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession},
		Purpose:             model.PurposeInvestigateRisk,
		CountsAsEndorsement: true,
		Budget:              model.ResourceAllocation{TimeSeconds: 30, Tokens: 2000},
	})
	if err == nil {
		t.Fatal("expected error when investigating risk with CountsAsEndorsement=true")
	}

	// 2. Legitimate investigation of a 0.0-trust scammer succeeds for read_full_session
	//    with CountsAsEndorsement=false and NEVER increases trust.
	invGrant, err := gov.RequestGrant(trust.GrantRequest{
		GrantID:             "grant-investigate-scammer",
		GrantorNodeID:       "node-alice",
		GranteeNodeID:       "node-scammer",
		TopicScope:          "security",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession},
		Purpose:             "investigate", // alias must normalize to PurposeInvestigateRisk
		CountsAsEndorsement: false,
		Budget:              model.ResourceAllocation{TimeSeconds: 30, Tokens: 2000},
	})
	if err != nil {
		t.Fatalf("RequestGrant investigation: %v", err)
	}
	if invGrant.Purpose != model.PurposeInvestigateRisk || invGrant.CountsAsEndorsement {
		t.Fatalf("unexpected investigation grant: %+v", invGrant)
	}

	// Consume investigation resources.
	if _, err := gov.Consume(invGrant.GrantID, model.ResourceAllocation{TimeSeconds: 25, Tokens: 1500}, "confirmed scam pattern", "saved red-flag report"); err != nil {
		t.Fatalf("Consume: %v", err)
	}

	// Scammer's trust MUST remain 0.0!
	scammerEval := eng.EvaluateTrustDetailed("node-alice", "node-scammer", "security")
	if scammerEval.TopicTrustLevel != 0.0 || !scammerEval.IsUnknown {
		t.Fatalf("investigating scammer must NEVER increase trust, got %+v", scammerEval)
	}
	if scammerEval.InvestigationGrantsExcluded != 1 {
		t.Fatalf("expected 1 investigation grant explicitly excluded, got %d", scammerEval.InvestigationGrantsExcluded)
	}

	// 3. Scammer still cannot get allocate_compute (requires >= 0.70 trust).
	_, err = gov.RequestGrant(trust.GrantRequest{
		GrantorNodeID: "node-alice",
		GranteeNodeID: "node-scammer",
		TopicScope:    "security",
		Capabilities:  []model.AttentionCapability{model.CapAllocateCompute},
		Purpose:       model.PurposeInvestigateRisk,
		Budget:        model.ResourceAllocation{GPUSeconds: 10},
	})
	if err == nil {
		t.Fatal("expected allocate_compute to be denied for 0.0-trust peer")
	}

	// 4. Hard cap enforcement: consuming beyond grant's allocated tokens fails.
	if _, err := gov.Consume(invGrant.GrantID, model.ResourceAllocation{Tokens: 600}, "", ""); err == nil {
		t.Fatal("expected error when exceeding grant token cap")
	}

	// 5. Instant Pause blocks further grants, Resume restores, Revoke blocks consume.
	if err := gov.Pause("node-alice"); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if _, err := gov.RequestGrant(trust.GrantRequest{
		GrantorNodeID: "node-alice",
		GranteeNodeID: "node-newcomer",
		TopicScope:    "general",
		Capabilities:  []model.AttentionCapability{model.CapReadSummary},
		Purpose:       model.PurposeExplore,
		Budget:        model.ResourceAllocation{TimeSeconds: 5},
	}); err == nil {
		t.Fatal("expected grant denied while budget is paused")
	}
	if err := gov.Resume("node-alice"); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if _, err := gov.RevokeGrant(invGrant.GrantID, "investigation complete"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if _, err := gov.Consume(invGrant.GrantID, model.ResourceAllocation{Tokens: 10}, "", ""); err == nil {
		t.Fatal("expected consume to fail on revoked grant")
	}
}

func TestBlastRadius_SuspendsAdoptionOnTrustBetrayal(t *testing.T) {
	s, err := store.NewNodeStore("", "node-victim")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	eng := trust.NewEngine(s)
	now := time.Now().UTC()

	// Victim trusted Betrayer directly.
	_ = s.SaveTrustEdge(model.TrustEdge{
		EdgeID:     "edge-victim-betrayer",
		FromNodeID: "node-victim",
		ToNodeID:   "node-betrayer",
		TopicScope: "ops",
		TrustLevel: 0.85,
		CreatedAt:  now,
	})
	// Victim also trusted Shill ONLY via Betrayer's recommendation provenance.
	_ = s.SaveTrustEdge(model.TrustEdge{
		EdgeID:     "edge-victim-shill",
		FromNodeID: "node-victim",
		ToNodeID:   "node-shill",
		TopicScope: "ops",
		TrustLevel: 0.70,
		Provenance: []model.ProvenanceHop{
			{NodeID: "node-shill", Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: "node-betrayer", Role: model.ProvenanceRecommender, VerifiedOriginal: false, Timestamp: now},
		},
		CreatedAt: now,
	})
	// Unrelated trusted peer (should NOT be suspended).
	_ = s.SaveTrustEdge(model.TrustEdge{
		EdgeID:     "edge-victim-honest",
		FromNodeID: "node-victim",
		ToNodeID:   "node-honest",
		TopicScope: "ops",
		TrustLevel: 0.90,
		CreatedAt:  now,
	})

	// Session accepted by Betrayer.
	_ = s.SaveSession(model.Session{
		SessionID:       "sess-shill-deploy",
		OriginSessionID: "sess-shill-deploy",
		DeclaredNodeID:  "node-shill",
		Title:           "Shill Deployment Script",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-shill-1",
		AcceptanceRecords: []model.AcceptanceRecord{{
			AcceptorNodeID:    "node-betrayer",
			TargetVersionHash: "vh-shill-1",
			CheckedScope:      "cursory check",
			AcceptedAt:        now,
		}},
	})
	// Recommendation message from Betrayer.
	_ = s.SaveMessage(model.PropagationMessage{
		MessageID:     "msg-rec-1",
		Kind:          model.MsgRecommendation,
		SenderNodeID:  "node-betrayer",
		OriginNodeID:  "node-betrayer",
		TopicID:       "topic-shill-tool",
		ReferencedIDs: []string{"sess-shill-deploy"},
		CreatedAt:     now,
	})
	// Active compute grant to Shill on the session Betrayer recommended (should be suspended).
	_ = s.SaveAttentionGrant(model.AttentionGrant{
		GrantID:         "grant-shill-compute",
		GrantorNodeID:   "node-victim",
		GranteeNodeID:   "node-shill",
		TargetSessionID: "sess-shill-deploy",
		Capabilities:    []model.AttentionCapability{model.CapAllocateCompute},
		Purpose:         model.PurposeCollaborate,
		BudgetAllocated: model.ResourceAllocation{GPUSeconds: 30},
		GrantedAt:       now,
	})
	// Active investigation grant against Betrayer (must NOT be suspended!).
	_ = s.SaveAttentionGrant(model.AttentionGrant{
		GrantID:             "grant-investigate-betrayer",
		GrantorNodeID:       "node-victim",
		GranteeNodeID:       "node-betrayer",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession},
		Purpose:             model.PurposeInvestigateRisk,
		CountsAsEndorsement: false,
		GrantedAt:           now,
	})

	report, err := eng.BlastRadius("node-betrayer")
	if err != nil {
		t.Fatalf("BlastRadius: %v", err)
	}

	if len(report.SuspendedTrustEdges) != 2 {
		t.Fatalf("expected 2 suspended trust edges (betrayer + shill), got %+v", report.SuspendedTrustEdges)
	}
	if len(report.SuspendedAttentionGrants) != 1 || report.SuspendedAttentionGrants[0] != "grant-shill-compute" {
		t.Fatalf("expected grant-shill-compute suspended, got %+v", report.SuspendedAttentionGrants)
	}
	if len(report.AffectedSessions) != 1 || report.AffectedSessions[0] != "sess-shill-deploy" {
		t.Fatalf("expected sess-shill-deploy affected, got %+v", report.AffectedSessions)
	}
	if len(report.AffectedRecommendations) != 1 || report.AffectedRecommendations[0] != "msg-rec-1" {
		t.Fatalf("expected msg-rec-1 affected, got %+v", report.AffectedRecommendations)
	}
	if len(report.ReAuditItems) < 4 {
		t.Fatalf("expected actionable re-audit items, got %d", len(report.ReAuditItems))
	}

	// Verify honest peer's trust edge was untouched and investigation grant stayed active.
	honestEdge, _ := s.GetTrustEdge("edge-victim-honest")
	if honestEdge.Revoked {
		t.Fatal("unrelated honest peer's trust edge should NOT be revoked")
	}
	invGrant, _ := s.GetAttentionGrant("grant-investigate-betrayer")
	if invGrant.Revoked {
		t.Fatal("active investigation grant against betrayer should NOT be suspended")
	}
	// Betrayer and Shill now evaluate back to 0.0!
	if ev := eng.EvaluateTrustDetailed("node-victim", "node-betrayer", "ops"); ev.TopicTrustLevel != 0 {
		t.Fatalf("betrayer trust should be 0.0 after suspension, got %.2f", ev.TopicTrustLevel)
	}
	if ev := eng.EvaluateTrustDetailed("node-victim", "node-shill", "ops"); ev.TopicTrustLevel != 0 {
		t.Fatalf("shill trust should be 0.0 after suspension, got %.2f", ev.TopicTrustLevel)
	}
}

func TestAuditClaim_EpistemicDistinctionAndZeroTrustChallenge(t *testing.T) {
	s, err := store.NewNodeStore("", "node-auditor")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	eng := trust.NewEngine(s)
	now := time.Now().UTC()

	// Case 1: Cherry-picked + redacted session with 0 challenges ->
	// MUST report "no_issues_found_in_inspected_subset", NOT "sufficient_evidence_to_rule_out_concern"!
	_ = s.SaveSession(model.Session{
		SessionID:       "sess-cherry",
		OriginSessionID: "sess-cherry",
		DeclaredNodeID:  "node-vendor",
		Title:           "10/10 Successful Demos",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-cherry",
		TotalAttempts:   50,
		ShownAttempts:   10,
		Claims: []model.Claim{{
			ID:        "claim-cherry-1",
			Statement: "100% pass rate on customer tasks",
			Status:    model.ClaimAsserted,
			CreatedAt: now,
		}},
		AIAttribution: model.AIAttribution{
			HumanJudgments: []string{"Approved demo script"},
			AgentHarnessActions: []model.HarnessAction{{
				HarnessName:      "local-runner",
				PermittedScope:   "run tests",
				RequestedByModel: "execute suite",
				ObservedEffect:   "10 tests passed",
				ExternalAuditRef: "", // unaudited!
				ExecutedAt:       now,
			}},
		},
		PrivacyEnvelope: model.PrivacyEnvelope{
			Visibility:       model.VisibilityRestricted,
			RedactedFields:   []string{"failed_runs_log"},
			LimitationNotice: "client logs redacted",
		},
	})

	cherryAudit := eng.AuditClaim("sess-cherry")
	if cherryAudit.Verdict != trust.VerdictNoIssuesInInspectedSubset {
		t.Fatalf("expected VerdictNoIssuesInInspectedSubset, got %s (%s)", cherryAudit.Verdict, cherryAudit.VerdictExplanation)
	}
	if !cherryAudit.NoIssuesInInspectedSubset || cherryAudit.SufficientToRuleOutConcern {
		t.Fatalf("expected NoIssuesInInspectedSubset=true, SufficientToRuleOutConcern=false; got %+v", cherryAudit)
	}
	if !cherryAudit.Coverage.CherryPickingSuspected || !cherryAudit.Coverage.RedactedOrPrivate {
		t.Fatalf("expected cherry-picking and redaction detected, got %+v", cherryAudit.Coverage)
	}
	if cherryAudit.Attribution.UnauditedHarnessActions != 1 {
		t.Fatalf("expected 1 unaudited harness action, got %d", cherryAudit.Attribution.UnauditedHarnessActions)
	}

	// Case 2: Zero-trust newcomer attaches a challenge to claim-cherry-1 ->
	// Verdict flips to VerdictDisputedOpenChallenges!
	_ = s.SaveChallenge(model.Challenge{
		ChallengeID:             "ch-zero-trust",
		ChallengerNodeID:        "node-newcomer-zero",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "sess-review-zero",
		TargetID:                "claim-cherry-1",
		TargetKind:              "claim",
		TargetVersionHash:       "vh-cherry",
		CheckedScope:            "Checked 40 omitted runs",
		Evidence: []model.EvidenceItem{{
			ID:                "ev-counter-1",
			Kind:              "counterexample",
			Summary:           "38 of 40 hidden runs failed",
			IndependentSource: true,
		}},
		Status:    model.ChallengeOpen,
		CreatedAt: now.Add(time.Minute),
	})

	disputedAudit := eng.AuditClaim("sess-cherry")
	if disputedAudit.Verdict != trust.VerdictDisputedOpenChallenges {
		t.Fatalf("expected VerdictDisputedOpenChallenges, got %s", disputedAudit.Verdict)
	}
	if disputedAudit.ZeroTrustChallengerCount != 1 || disputedAudit.OpenChallengeCount != 1 {
		t.Fatalf("expected 1 zero-trust open challenge, got zt=%d open=%d", disputedAudit.ZeroTrustChallengerCount, disputedAudit.OpenChallengeCount)
	}

	// Case 3: Fully public, independently verified, audited harness, no cherry-picking ->
	// VerdictSufficientToRuleOut!
	_ = s.SaveSession(model.Session{
		SessionID:       "sess-solid",
		OriginSessionID: "sess-solid",
		DeclaredNodeID:  "node-builder",
		Title:           "Reproducible Cryptographic Audit",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-solid",
		TotalAttempts:   5,
		ShownAttempts:   5,
		Claims: []model.Claim{{
			ID:        "claim-solid-1",
			Statement: "All 5 runs deterministic and verified",
			Status:    model.ClaimVerified,
			CreatedAt: now,
		}},
		AIAttribution: model.AIAttribution{
			HumanJudgments: []string{"Designed test vectors"},
			AgentHarnessActions: []model.HarnessAction{{
				HarnessName:      "ci-runner",
				PermittedScope:   "go test -race",
				RequestedByModel: "run tests",
				ObservedEffect:   "pass",
				ExternalAuditRef: "ci-log-sha384-abc",
				ExecutedAt:       now,
			}},
		},
		AcceptanceRecords: []model.AcceptanceRecord{{
			AcceptorNodeID:    "node-independent-verifier",
			TargetVersionHash: "vh-solid",
			CheckedScope:      "all 5 runs + source diff",
			AcceptedAt:        now,
		}},
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	})

	solidAudit := eng.AuditClaim("sess-solid")
	if solidAudit.Verdict != trust.VerdictSufficientToRuleOut || !solidAudit.SufficientToRuleOutConcern {
		t.Fatalf("expected VerdictSufficientToRuleOut, got %s (%s)", solidAudit.Verdict, solidAudit.VerdictExplanation)
	}
}
