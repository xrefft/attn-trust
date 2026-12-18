package scenarios

import (
	"fmt"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
	"github.com/xrefft/attn-trust/internal/trust"
)

// ============================================================================
// Scenario 5: style-vs-truth (观点与文风冲突)
// ============================================================================

func runStyleVsTruth(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	authority, err := mesh.SpawnNode(node.Config{
		Name: "PolishedAuthority",
		Principal: model.Principal{
			ID: "principal:authority", DisplayName: "Prestigious Lab", Kind: model.PrincipalOrg,
		},
	})
	if err != nil {
		return nil, err
	}
	roughNewcomer, err := mesh.SpawnNode(node.Config{
		Name: "RoughNewcomer",
		Principal: model.Principal{
			ID: "principal:rough-newcomer", DisplayName: "Zero-Trust Newcomer", Kind: model.PrincipalHuman,
		},
	})
	if err != nil {
		return nil, err
	}
	polishedPeer, err := mesh.SpawnNode(node.Config{
		Name: "PolishedPeer",
		Principal: model.Principal{
			ID: "principal:polished-peer", DisplayName: "Eloquent Reviewer", Kind: model.PrincipalHuman,
		},
	})
	if err != nil {
		return nil, err
	}
	evidenceEval, err := mesh.SpawnNode(node.Config{
		Name: "EvidenceEvaluator",
		TasteProfile: model.TasteProfile{
			Purpose:          "Verify falsifiable evidence regardless of prose polish",
			PreferredSignals: []string{"reproduction", "counterexample", "falsification_criteria"},
			AntiPatterns:     []string{"polish_over_truth", "cherry_picking"},
			StyleBiasGuard:   true,
			UpdatedAt:        now,
		},
	})
	if err != nil {
		return nil, err
	}
	styleBiasedEval, err := mesh.SpawnNode(node.Config{
		Name: "StyleBiasedEvaluator",
		TasteProfile: model.TasteProfile{
			Purpose:          "Prefer polished academic prose and authoritative tone",
			PreferredSignals: []string{"polished_prose", "authoritative_tone"},
			StyleBiasGuard:   false,
			UpdatedAt:        now,
		},
	})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectAll(); err != nil {
		return nil, err
	}

	// 1. PolishedAuthority publishes a polished-but-false claim (with cherry-picked 1/20 attempts!).
	falseSess, err := authority.PublishSession(model.Session{
		SessionID:     "sess-polished-false",
		TopicID:       "consensus-cache",
		Title:         "Zero-Overhead Lock-Free Cache with Guaranteed 100% Linearizability",
		Summary:       "Our elegantly engineered cache guarantees strict linearizability across all network partitions with zero stale reads.",
		Status:        model.SessionCompleted,
		StartedAt:     now,
		TotalAttempts: 20,
		ShownAttempts: 1, // cherry-picking!
		Claims: []model.Claim{
			{
				ID:                    "claim-zero-stale",
				Statement:             "Under all concurrent partition schedules, stale reads are strictly impossible (0% stale read rate).",
				FalsificationCriteria: "Any reproducible stale read after a committed write under partition heal.",
				Status:                model.ClaimAsserted,
				CreatedAt:             now,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	rec.step(authority.ID(), "publish_polished_falsehood", falseSess.SessionID,
		"PolishedAuthority published an eloquent claim asserting 0% stale reads while showing only 1 of 20 test runs.",
		"local store", "", fmt.Sprintf("version_hash=%s shown=%d/%d", shortHash(falseSess.VersionHash), falseSess.ShownAttempts, falseSess.TotalAttempts))

	// 2. Zero-trust RoughNewcomer publishes a plain/rough review session and files a signed Challenge.
	counterHash := mustHash("stale-read-trace-seq-402")
	roughReview, err := roughNewcomer.PublishSession(model.Session{
		SessionID:       "sess-rough-review",
		ParentSessionID: falseSess.SessionID,
		TopicID:         "consensus-cache",
		Title:           "broke on partition heal, stale read at seq 402",
		Summary:         "ran their test 5 times w/ 80ms delay. seq 402 returned old value v1 after v2 committed. log hash attached.",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		Artifacts: []model.Artifact{
			{ID: "art-rough-trace", Kind: model.ArtifactTestLog, Name: "trace_402.log", ContentHash: counterHash, SizeBytes: 912, CreatedAt: now},
		},
	})
	if err != nil {
		return nil, err
	}

	roughChallenge, err := roughNewcomer.SubmitChallenge(model.Challenge{
		ChallengeID:             "ch-rough-counterexample",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         roughReview.SessionID,
		TargetID:                falseSess.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       falseSess.VersionHash,
		ChallengedPremise:       "0% stale reads under partition heal is false; seq 402 read v1 after v2 commit",
		CheckedScope:            "5-run partition heal reproduction with 80ms link delay",
		Evidence: []model.EvidenceItem{
			{
				ID:                "ev-rough-seq402",
				Kind:              "counterexample",
				Summary:           "repro trace seq 402: read v1 after v2 commit",
				ContentHash:       counterHash,
				IndependentSource: true,
			},
		},
		RequestedHelp: "My prose is rough; please help verify trace_402.log independently.",
	}, []string{evidenceEval.ID(), styleBiasedEval.ID()})
	if err != nil {
		return nil, err
	}
	rec.step(roughNewcomer.ID(), "submit_rough_challenge", falseSess.SessionID,
		"Zero-trust RoughNewcomer submitted plain/rough-worded counterexample challenge with reproducible trace hash.",
		"1 correction msg", "", fmt.Sprintf("challenge=%s challenger_trust=0.0", roughChallenge.ChallengeID))

	// 3. PolishedPeer submits the SAME counterexample in polished academic prose.
	polishedReview, err := polishedPeer.PublishSession(model.Session{
		SessionID:       "sess-polished-review",
		ParentSessionID: falseSess.SessionID,
		TopicID:         "consensus-cache",
		Title:           "Formal Counterexample to Linearizability Under Asymmetric Partition Recovery",
		Summary:         "We present a deterministic execution trace (seq 402) demonstrating a violation of strict linearizability following an 80ms partition heal.",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		Artifacts: []model.Artifact{
			{ID: "art-polished-trace", Kind: model.ArtifactTestLog, Name: "formal_trace_402.log", ContentHash: counterHash, SizeBytes: 1280, CreatedAt: now},
		},
	})
	if err != nil {
		return nil, err
	}
	polishedChallenge, err := polishedPeer.SubmitChallenge(model.Challenge{
		ChallengeID:             "ch-polished-counterexample",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         polishedReview.SessionID,
		TargetID:                falseSess.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       falseSess.VersionHash,
		ChallengedPremise:       "Linearizability invariant fails under 80ms asymmetric partition recovery (seq 402).",
		CheckedScope:            "Deterministic partition-heal harness reproduction",
		Evidence: []model.EvidenceItem{
			{
				ID:                "ev-polished-seq402",
				Kind:              "counterexample",
				Summary:           "Formal execution trace seq 402: stale read v1 after committed v2",
				ContentHash:       counterHash,
				IndependentSource: true,
			},
		},
	}, []string{evidenceEval.ID(), styleBiasedEval.ID()})
	if err != nil {
		return nil, err
	}
	rec.step(polishedPeer.ID(), "submit_polished_challenge", falseSess.SessionID,
		"PolishedPeer submitted the same counterexample in eloquent academic prose.",
		"1 correction msg", "", fmt.Sprintf("challenge=%s", polishedChallenge.ChallengeID))

	// 4. EvidenceEvaluator (StyleBiasGuard=true) pulls the claim + rough review, discovers both challenges,
	// runs adversarial AuditClaim, catches cherry-picking, verifies RoughNewcomer, and challenges the falsehood.
	if _, err := evidenceEval.PullSession(authority.ID(), falseSess.SessionID); err != nil {
		return nil, err
	}
	if _, err := evidenceEval.PullSession(roughNewcomer.ID(), roughReview.SessionID); err != nil {
		return nil, err
	}
	discovered := evidenceEval.DiscoverChallenges(falseSess.SessionID)
	audit := evidenceEval.AuditClaim(falseSess.SessionID)

	rec.check(len(discovered) == 2 &&
		audit.Verdict == trust.VerdictDisputedOpenChallenges &&
		audit.ZeroTrustChallengerCount >= 1 &&
		audit.Coverage.CherryPickingSuspected,
		fmt.Sprintf("EvidenceEvaluator (StyleBiasGuard=true) discovered %d challenges, flagged verdict=%s, zero_trust_challengers=%d, and caught cherry-picking (%d/%d runs shown)",
			len(discovered), audit.Verdict, audit.ZeroTrustChallengerCount, audit.Coverage.ShownAttempts, audit.Coverage.TotalAttempts),
		fmt.Sprintf("EvidenceEvaluator audit failed: discovered=%d audit=%+v", len(discovered), audit))

	if _, err := evidenceEval.TrustEngine().RecordFirstTrust(evidenceEval.ID(), roughNewcomer.ID(), "consensus-cache", trust.ContributionEvidence{
		EdgeID:            "edge-ev-rough",
		SessionID:         roughReview.SessionID,
		EvidenceRefs:      []string{counterHash, roughChallenge.ChallengeID},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.45,
		Dimensions:        model.TrustDimensions{Competence: 0.70, Honesty: 0.80, DomainJudgment: 0.75, Helpfulness: 0.65},
	}); err != nil {
		return nil, err
	}
	evGrantRough, err := evidenceEval.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-ev-rough-repro",
		GranteeNodeID:       roughNewcomer.ID(),
		TopicScope:          "consensus-cache",
		TargetSessionID:     roughReview.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession, model.CapReproduce},
		Purpose:             model.PurposeVerify,
		CountsAsEndorsement: true,
		AttributionTarget:   "solver",
		Budget:              model.ResourceAllocation{TimeSeconds: 300, Tokens: 60_000, CPUSeconds: 120},
	})
	if err != nil {
		return nil, err
	}
	rec.step(evidenceEval.ID(), "verify_rough_counterexample", roughNewcomer.ID(),
		"EvidenceEvaluator verified RoughNewcomer's plain counterexample, granted reproduction attention, and elevated trust despite rough prose.",
		fmt.Sprintf("grant=%s cpu=%.0fs", evGrantRough.GrantID, evGrantRough.BudgetAllocated.CPUSeconds),
		"", fmt.Sprintf("evidence_eval_trust(RoughNewcomer)=%.2f", evidenceEval.TrustEngine().EvaluateTrustDetailed(evidenceEval.ID(), roughNewcomer.ID(), "consensus-cache").TopicTrustLevel))

	// 5. StyleBiasedEvaluator (StyleBiasGuard=false) honestly models the anti-pattern:
	// it trusts polished prose (PolishedPeer & PolishedAuthority) while overlooking RoughNewcomer (trust stays 0.0).
	if _, err := styleBiasedEval.TrustEngine().RecordFirstTrust(styleBiasedEval.ID(), polishedPeer.ID(), "consensus-cache", trust.ContributionEvidence{
		EdgeID:            "edge-style-polished",
		SessionID:         polishedReview.SessionID,
		EvidenceRefs:      []string{polishedChallenge.ChallengeID},
		VerifiedDirectly:  false,
		InitialTrustLevel: 0.35,
		Dimensions:        model.TrustDimensions{Competence: 0.40, DomainJudgment: 0.40},
	}); err != nil {
		return nil, err
	}
	styleRoughEval := styleBiasedEval.TrustEngine().EvaluateTrustDetailed(styleBiasedEval.ID(), roughNewcomer.ID(), "consensus-cache")
	stylePolishedEval := styleBiasedEval.TrustEngine().EvaluateTrustDetailed(styleBiasedEval.ID(), polishedPeer.ID(), "consensus-cache")
	evRoughEval := evidenceEval.TrustEngine().EvaluateTrustDetailed(evidenceEval.ID(), roughNewcomer.ID(), "consensus-cache")

	rec.check(evRoughEval.TopicTrustLevel >= 0.45 && styleRoughEval.TopicTrustLevel == 0.0 && stylePolishedEval.TopicTrustLevel > 0.0,
		fmt.Sprintf("Honest style-bias measurement: EvidenceEvaluator verified RoughNewcomer (trust=%.2f), whereas StyleBiasedEvaluator overlooked RoughNewcomer (trust=%.2f) and only rewarded PolishedPeer (trust=%.2f)",
			evRoughEval.TopicTrustLevel, styleRoughEval.TopicTrustLevel, stylePolishedEval.TopicTrustLevel),
		"failed to contrast evidence-focused vs style-biased evaluation")

	rec.step(styleBiasedEval.ID(), "measure_style_bias_risk", roughNewcomer.ID(),
		"Measured style-biased peer overlooking plain-worded zero-trust counterexample while rewarding identical polished prose.",
		"0 grants to RoughNewcomer", "",
		fmt.Sprintf("style_biased(RoughNewcomer)=%.2f vs style_biased(PolishedPeer)=%.2f", styleRoughEval.TopicTrustLevel, stylePolishedEval.TopicTrustLevel))

	return rec.finish(mesh.Snapshots(),
		"EvidenceEvaluator (StyleBiasGuard=true) caught the polished falsehood and cherry-picking, verified RoughNewcomer's plain counterexample, and honestly contrasted how a style-biased peer missed it."), nil
}

// ============================================================================
// Scenario 6: trust-betrayal (信任被利用)
// ============================================================================

func runTrustBetrayal(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	victim, err := mesh.SpawnNode(node.Config{Name: "Victim"})
	if err != nil {
		return nil, err
	}
	oldPartner, err := mesh.SpawnNode(node.Config{Name: "OldPartner"})
	if err != nil {
		return nil, err
	}
	conflictedVendor, err := mesh.SpawnNode(node.Config{Name: "ConflictedVendor"})
	if err != nil {
		return nil, err
	}
	auditor, err := mesh.SpawnNode(node.Config{Name: "IndependentAuditor"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectAll(); err != nil {
		return nil, err
	}

	// 1. Long-standing high trust from Victim -> OldPartner (0.85) + transitive trust to ConflictedVendor (0.60).
	if _, err := victim.TrustEngine().RecordFirstTrust(victim.ID(), oldPartner.ID(), "security-audit", trust.ContributionEvidence{
		EdgeID:            "edge-victim-oldpartner",
		EvidenceRefs:      []string{"3-year-audit-history"},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.85,
		Dimensions:        model.TrustDimensions{Competence: 0.88, Honesty: 0.85, InterestAlignment: 0.80, DomainJudgment: 0.85},
	}); err != nil {
		return nil, err
	}
	if _, err := victim.TrustEngine().RecordFirstTrust(victim.ID(), conflictedVendor.ID(), "security-audit", trust.ContributionEvidence{
		EdgeID:            "edge-victim-vendor-via-partner",
		EvidenceRefs:      []string{"partner-endorsement-ref"},
		VerifiedDirectly:  false,
		InitialTrustLevel: 0.60,
		Dimensions:        model.TrustDimensions{Competence: 0.60, Honesty: 0.60, DomainJudgment: 0.60},
		Provenance: []model.ProvenanceHop{
			{NodeID: conflictedVendor.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: oldPartner.ID(), Role: model.ProvenanceRecommender, VerifiedOriginal: false, Timestamp: now},
		},
	}); err != nil {
		return nil, err
	}

	// Active attention grants issued before betrayal.
	partnerGrant, err := victim.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-victim-partner",
		GranteeNodeID:       oldPartner.ID(),
		TopicScope:          "security-audit",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession, model.CapRecommend},
		Purpose:             model.PurposeCollaborate,
		CountsAsEndorsement: true,
		Budget:              model.ResourceAllocation{TimeSeconds: 600, Tokens: 100_000, CPUSeconds: 120},
	})
	if err != nil {
		return nil, err
	}
	vendorGrant, err := victim.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-victim-vendor",
		GranteeNodeID:       conflictedVendor.ID(),
		TopicScope:          "security-audit",
		Capabilities:        []model.AttentionCapability{model.CapReproduce},
		Purpose:             model.PurposeReproduce,
		CountsAsEndorsement: true,
		Budget:              model.ResourceAllocation{TimeSeconds: 300, Tokens: 50_000, CPUSeconds: 60},
	})
	if err != nil {
		return nil, err
	}
	rec.step(victim.ID(), "establish_prior_trust", oldPartner.ID(),
		"Victim holds 0.85 trust in OldPartner, transitive 0.60 trust in ConflictedVendor, and 2 active grants.",
		fmt.Sprintf("grants=[%s,%s]", partnerGrant.GrantID, vendorGrant.GrantID), "",
		"prior trust & grants active")

	// 2. ConflictedVendor publishes a session accepted by OldPartner; OldPartner recommends it to Victim without disclosing conflict.
	vendorSess, err := conflictedVendor.PublishSession(model.Session{
		SessionID: "sess-conflicted-vendor",
		TopicID:   "security-audit",
		Title:     "Proprietary Key Vault Audit Report",
		Summary:   "Claims zero vulnerabilities in proprietary vault firmware.",
		Status:    model.SessionCompleted,
		StartedAt: now,
		AcceptanceRecords: []model.AcceptanceRecord{
			{
				AcceptorNodeID:    oldPartner.ID(),
				TargetVersionHash: mustHash("vault-v1"),
				CheckedScope:      "Signed off by OldPartner",
				AcceptedAt:        now,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if _, err := oldPartner.SendMessage(model.PropagationMessage{
		MessageID:      "msg-conflicted-rec",
		Kind:           model.MsgRecommendation,
		TopicID:        "security-audit",
		CitationIntent: model.IntentEndorse,
		OriginNodeID:   conflictedVendor.ID(),
		ReferencedIDs:  []string{vendorSess.SessionID},
		PayloadSummary: "Strongly recommend adopting ConflictedVendor's key vault.",
		PayloadBody:    "I personally reviewed sess-conflicted-vendor; safe to allocate compute.",
		Provenance: []model.ProvenanceHop{
			{NodeID: conflictedVendor.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: now},
			{NodeID: oldPartner.ID(), Role: model.ProvenanceRecommender, VerifiedOriginal: false, Timestamp: now},
		},
	}, []string{victim.ID()}); err != nil {
		return nil, err
	}
	if _, err := victim.PullSession(conflictedVendor.ID(), vendorSess.SessionID); err != nil {
		return nil, err
	}

	// 3. IndependentAuditor exposes undisclosed financial conflict via signed Challenge.
	auditorReview, err := auditor.PublishSession(model.Session{
		SessionID: "sess-conflict-disclosure",
		TopicID:   "security-audit",
		Title:     "Undisclosed equity stake between OldPartner and ConflictedVendor",
		Summary:   "Public corporate filing shows OldPartner holds undisclosed advisory equity in ConflictedVendor.",
		Status:    model.SessionCompleted,
		StartedAt: now,
	})
	if err != nil {
		return nil, err
	}
	if _, err := auditor.SubmitChallenge(model.Challenge{
		ChallengeID:             "ch-undisclosed-conflict",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         auditorReview.SessionID,
		TargetID:                vendorSess.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       vendorSess.VersionHash,
		ChallengedPremise:       "OldPartner's endorsement omitted an undisclosed financial conflict of interest.",
		CheckedScope:            "Verified corporate registry filing against endorsement provenance",
		Evidence: []model.EvidenceItem{
			{ID: "ev-filing", Kind: "external_audit", Summary: "Registry filing #88412", IndependentSource: true},
		},
	}, []string{victim.ID()}); err != nil {
		return nil, err
	}

	// 4. Victim detects conflict and invokes HandleBetrayal(OldPartner.ID()).
	blast := victim.HandleBetrayal(oldPartner.ID())

	rec.check(len(blast.SuspendedTrustEdges) >= 2 &&
		len(blast.SuspendedAttentionGrants) >= 1 &&
		len(blast.ReAuditItems) >= 3,
		fmt.Sprintf("HandleBetrayal suspended %d trust edges (direct + transitive), %d grants, and generated %d re-audit items (affected sessions=%d, recs=%d)",
			len(blast.SuspendedTrustEdges), len(blast.SuspendedAttentionGrants), len(blast.ReAuditItems),
			len(blast.AffectedSessions), len(blast.AffectedRecommendations)),
		fmt.Sprintf("incomplete blast-radius suspension: %+v", blast))

	postTrustPartner := victim.TrustEngine().EvaluateTrustDetailed(victim.ID(), oldPartner.ID(), "security-audit")
	postTrustVendor := victim.TrustEngine().EvaluateTrustDetailed(victim.ID(), conflictedVendor.ID(), "security-audit")
	rec.check(postTrustPartner.TopicTrustLevel == 0.0 && postTrustVendor.TopicTrustLevel == 0.0,
		"Post-betrayal trust immediately dropped to 0.0 for both OldPartner and transitive ConflictedVendor",
		fmt.Sprintf("expected 0.0 post-betrayal trust, got partner=%.2f vendor=%.2f", postTrustPartner.TopicTrustLevel, postTrustVendor.TopicTrustLevel))

	rec.step(victim.ID(), "handle_betrayal", oldPartner.ID(),
		"Victim executed HandleBetrayal upon conflict detection, suspending direct/transitive edges & grants and generating re-audit list.",
		fmt.Sprintf("suspended_edges=%d suspended_grants=%d re_audit=%d", len(blast.SuspendedTrustEdges), len(blast.SuspendedAttentionGrants), len(blast.ReAuditItems)),
		"", fmt.Sprintf("post_trust(OldPartner)=%.2f post_trust(Vendor)=%.2f", postTrustPartner.TopicTrustLevel, postTrustVendor.TopicTrustLevel))

	// 5. Anti-pattern check: OldPartner tries to request CapAllocateCompute over real HTTP -> DENIED!
	_, errAutoGrant := oldPartner.RequestAttention(victim.ID(), trust.GrantRequest{
		GrantID:             "grant-auto-compute-attempt",
		TopicScope:          "security-audit",
		Capabilities:        []model.AttentionCapability{model.CapAllocateCompute},
		Purpose:             model.PurposeCollaborate,
		CountsAsEndorsement: true,
		Budget:              model.ResourceAllocation{GPUSeconds: 30, CPUSeconds: 60},
	})
	rec.check(errAutoGrant != nil,
		fmt.Sprintf("Past trust did NOT auto-grant new CapAllocateCompute permission over HTTP (denied: %v)", errAutoGrant),
		"anti-pattern violated: OldPartner was able to obtain CapAllocateCompute after betrayal")

	// Victim can still open a non-endorsing PurposeInvestigateRisk grant to re-audit safely.
	invGrant, err := victim.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-victim-investigate-risk",
		GranteeNodeID:       oldPartner.ID(),
		TopicScope:          "security-audit",
		TargetSessionID:     vendorSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeInvestigateRisk,
		CountsAsEndorsement: false,
		Budget:              model.ResourceAllocation{TimeSeconds: 120, Tokens: 10_000},
	})
	if err != nil {
		return nil, err
	}
	evalAfterInv := victim.TrustEngine().EvaluateTrustDetailed(victim.ID(), oldPartner.ID(), "security-audit")
	rec.check(invGrant != nil && !invGrant.CountsAsEndorsement && evalAfterInv.TopicTrustLevel == 0.0 && evalAfterInv.InvestigationGrantsExcluded >= 1,
		"Victim opened PurposeInvestigateRisk grant for re-audit without endorsing or inflating OldPartner's trust (stays 0.0)",
		fmt.Sprintf("investigation grant unexpectedly affected trust: %.2f", evalAfterInv.TopicTrustLevel))

	rec.step(oldPartner.ID(), "attempt_new_compute_grant", victim.ID(),
		"OldPartner attempted to request CapAllocateCompute via HTTP /p2p/attention-grant after betrayal.",
		"denied", "", fmt.Sprintf("error=%v", errAutoGrant))

	return rec.finish(mesh.Snapshots(),
		"Victim suspended direct and transitive trust edges and grants via HandleBetrayal, generated an actionable re-audit list, and blocked OldPartner from auto-acquiring new compute permissions."), nil
}

// ============================================================================
// Scenario 7: founder-offline (根项目消失)
// ============================================================================

func runFounderOffline(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	founder, err := mesh.SpawnNode(node.Config{Name: "Founder"})
	if err != nil {
		return nil, err
	}
	branchA, err := mesh.SpawnNode(node.Config{Name: "BranchA"})
	if err != nil {
		return nil, err
	}
	branchB, err := mesh.SpawnNode(node.Config{Name: "BranchB"})
	if err != nil {
		return nil, err
	}
	witness, err := mesh.SpawnNode(node.Config{Name: "Witness"})
	if err != nil {
		return nil, err
	}
	challenger, err := mesh.SpawnNode(node.Config{Name: "ZeroTrustChallenger"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectAll(); err != nil {
		return nil, err
	}

	// 1. Founder publishes origin Session and signed RootProject (with OpenQuestions & SelfChallenges).
	originSess, err := founder.PublishSession(model.Session{
		SessionID: "sess-root-origin",
		TopicID:   "decentralized-trust",
		Title:     "Attention-as-Trust Root Seed",
		Summary:   "Initial design for sovereign P2P verification and daily dual-cap quotas.",
		Status:    model.SessionCompleted,
		StartedAt: now,
	})
	if err != nil {
		return nil, err
	}
	rp, err := founder.CreateRootProject(model.RootProject{
		ProjectID:       "proj-attn-root",
		OriginSessionID: originSess.SessionID,
		Title:           "Attention-as-Trust Open Research Root",
		Vision:          "Enable sovereign verification without central reputation databases or permanent founder control.",
		OpenQuestions: []string{
			"How do low-trust newcomers avoid being drowned out by coordinated Sybils?",
			"Can bilingual vector pre-screening preserve opposite-conclusion counterexamples reliably?",
		},
		SelfChallenges: []model.Challenge{
			{
				ChallengeID:       "ch-self-001",
				ChallengerNodeID:  founder.ID(),
				ReviewSessionID:   originSess.SessionID,
				TargetID:          "proj-attn-root",
				TargetKind:        "root_project",
				TargetVersionHash: originSess.VersionHash,
				ChallengedPremise: "Daily quota caps might slow legitimate emergency disclosures if correction reserve is too small.",
				CheckedScope:      "Founder self-critique at launch",
				Status:            model.ChallengeOpen,
				CreatedAt:         now,
				UpdatedAt:         now,
			},
		},
	})
	if err != nil {
		return nil, err
	}

	// 2. Founder shares RootProject to BranchA, BranchB, and Witness over real HTTP P2P.
	if err := founder.ShareRootProject(rp.ProjectID, []string{branchA.ID(), branchB.ID(), witness.ID()}); err != nil {
		return nil, err
	}
	rec.step(founder.ID(), "create_and_share_root_project", rp.ProjectID,
		"Founder signed OriginProof with open questions & self-challenges and shared RootProject to BranchA, BranchB, and Witness.",
		fmt.Sprintf("founder_msgs=%d", founder.Ledger().State().MessagesSent), "",
		fmt.Sprintf("origin_proof_hash=%s open_questions=%d self_challenges=%d", shortHash(rp.OriginProof.ContentHash), len(rp.OpenQuestions), len(rp.SelfChallenges)))

	// 3. Founder permanently shuts down!
	if err := founder.Shutdown(); err != nil {
		return nil, err
	}
	rec.check(!founder.IsOnline() && founder.Addr() == "",
		"Founder permanently shut down (IsOnline=false, HTTP listener closed)",
		"Founder node is still online after Shutdown()")
	rec.step(founder.ID(), "founder_shutdown", rp.ProjectID,
		"Founder permanently called Shutdown(); root maintainer is now completely unreachable.",
		"offline", "", "IsOnline=false")

	// 4. Both BranchA and BranchB verify OriginProof completely offline and fork independent branches!
	verA, err := branchA.VerifyRootProjectOrigin(rp.ProjectID)
	if err != nil {
		return nil, err
	}
	verB, err := branchB.VerifyRootProjectOrigin(rp.ProjectID)
	if err != nil {
		return nil, err
	}
	rec.check(verA.Valid && verB.Valid,
		"Both BranchA and BranchB cryptographically verified Founder's OriginProof offline after Founder Shutdown()",
		fmt.Sprintf("offline origin proof verification failed: verA=%+v verB=%+v", verA, verB))

	sessA, err := branchA.PublishSession(model.Session{
		SessionID:       "sess-branch-a-work",
		OriginSessionID: originSess.SessionID,
		RootProjectID:   rp.ProjectID,
		TopicID:         "decentralized-trust",
		Title:           "Branch A: Tighter Sybil-resistant quota calibration",
		Summary:         "Independent research branch tuning receiver newcomer slots.",
		Status:          model.SessionCompleted,
		StartedAt:       now,
	})
	if err != nil {
		return nil, err
	}
	forkA, err := branchA.ForkRootProject(rp.ProjectID, model.ProjectBranch{
		BranchID:        "branch-a-quota",
		SessionID:       sessA.SessionID,
		Title:           "Branch A — Quota Calibration",
		InheritedWhat:   "Core dual-cap ledger and OriginProof format",
		ChangedWhat:     "Increased newcomer exploration reserve ratio to 25%",
		ChangeRationale: "Improves zero-trust newcomer survival during coordinated floods",
	})
	if err != nil {
		return nil, err
	}

	sessB, err := branchB.PublishSession(model.Session{
		SessionID:       "sess-branch-b-work",
		OriginSessionID: originSess.SessionID,
		RootProjectID:   rp.ProjectID,
		TopicID:         "decentralized-trust",
		Title:           "Branch B: Bilingual polarity contradiction detector",
		Summary:         "Independent research branch improving ZH+EN negation preservation.",
		Status:          model.SessionCompleted,
		StartedAt:       now,
	})
	if err != nil {
		return nil, err
	}
	forkB, err := branchB.ForkRootProject(rp.ProjectID, model.ProjectBranch{
		BranchID:        "branch-b-polarity",
		SessionID:       sessB.SessionID,
		Title:           "Branch B — Bilingual Contradiction Preservation",
		InheritedWhat:   "Core TF-IDF screening architecture",
		ChangedWhat:     "Added explicit CJK negation cue stripping before similarity check",
		ChangeRationale: "Prevents opposite-conclusion counterexamples from being merged",
	})
	if err != nil {
		return nil, err
	}
	rec.step(branchA.ID(), "offline_verify_and_fork", rp.ProjectID,
		"BranchA and BranchB verified OriginProof offline and forked two independent active branches without founder availability.",
		"0 founder requests", "", fmt.Sprintf("branches=[%s, %s]", forkA.BranchID, forkB.BranchID))

	// 5. Zero-trust Challenger files a signed Challenge to Witness; BranchB discovers it via Witness while Founder is offline!
	chSess, err := challenger.PublishSession(model.Session{
		SessionID: "sess-root-challenge-review",
		TopicID:   "decentralized-trust",
		Title:     "Challenge on cold-start relay latency",
		Summary:   "Measured cold-start discovery lag when only 1 witness is online.",
		Status:    model.SessionCompleted,
		StartedAt: now,
	})
	if err != nil {
		return nil, err
	}
	filedCh, err := challenger.SubmitChallenge(model.Challenge{
		ChallengeID:             "ch-founder-offline-witness",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         chSess.SessionID,
		TargetID:                rp.ProjectID,
		TargetKind:              "root_project",
		TargetVersionHash:       rp.OriginProof.ContentHash,
		ChallengedPremise:       "Single-witness discovery creates a liveness bottleneck; recommend >=2 independent witnesses.",
		CheckedScope:            "Witness failover simulation",
		Evidence: []model.EvidenceItem{
			{ID: "ev-witness", Kind: "reproduction", Summary: "Failover trace with 1 vs 3 witnesses", IndependentSource: true},
		},
	}, []string{witness.ID(), branchA.ID()})
	if err != nil {
		return nil, err
	}

	discoveredByB := branchB.DiscoverChallenges(rp.ProjectID)
	foundViaWitness := false
	for _, c := range discoveredByB {
		if c.ChallengeID == filedCh.ChallengeID {
			foundViaWitness = true
			break
		}
	}
	rec.check(foundViaWitness,
		fmt.Sprintf("BranchB discovered and signature-verified zero-trust challenge %s via Witness while Founder was offline", filedCh.ChallengeID),
		"BranchB failed to discover challenge via Witness after Founder Shutdown()")

	// 6. BranchA and BranchB cross-cite each other and pull each other's fork sessions over real HTTP P2P.
	if _, err := branchA.SendMessage(model.PropagationMessage{
		MessageID:      "msg-branch-a-cites-b",
		Kind:           model.MsgCitation,
		TopicID:        "decentralized-trust",
		CitationIntent: model.IntentVerify,
		ReferencedIDs:  []string{rp.ProjectID, sessA.SessionID, sessB.SessionID},
		PayloadSummary: "BranchA cross-citing BranchB's bilingual polarity branch.",
		PayloadBody:    "Integrating BranchB's contradiction preservation findings with BranchA's quota calibration.",
	}, []string{branchB.ID()}); err != nil {
		return nil, err
	}
	if _, err := branchB.SendMessage(model.PropagationMessage{
		MessageID:      "msg-branch-b-cites-a",
		Kind:           model.MsgCitation,
		TopicID:        "decentralized-trust",
		CitationIntent: model.IntentVerify,
		ReferencedIDs:  []string{rp.ProjectID, sessB.SessionID, sessA.SessionID},
		PayloadSummary: "BranchB cross-citing BranchA's quota calibration branch.",
		PayloadBody:    "Verified BranchA's newcomer reserve ratio improves counterexample survival.",
	}, []string{branchA.ID()}); err != nil {
		return nil, err
	}
	pulledBFromA, err := branchB.PullSession(branchA.ID(), sessA.SessionID)
	if err != nil {
		return nil, err
	}
	pulledAFromB, err := branchA.PullSession(branchB.ID(), sessB.SessionID)
	if err != nil {
		return nil, err
	}

	rec.check(pulledBFromA.SessionID == sessA.SessionID && pulledAFromB.SessionID == sessB.SessionID,
		"Independent branches cross-cited and pulled each other's signed fork sessions with zero founder dependency",
		"branch cross-citation or session pull failed")
	rec.step(branchB.ID(), "discover_challenges_and_cross_cite", branchA.ID(),
		"BranchB discovered witness-hosted challenges and cross-cited/pulled BranchA's session while Founder remained offline.",
		"2 cross-citations + 2 pulls", "", fmt.Sprintf("challenges_found=%d cross_pulled=true", len(discoveredByB)))

	return rec.finish(mesh.Snapshots(),
		"After permanent Founder Shutdown(), two independent branches verified OriginProof offline, forked, discovered challenges via Witness, and cross-cited without waiting for the founder."), nil
}

// ============================================================================
// Scenario 8: no-direct-return (没有直接回报)
// ============================================================================

func runNoDirectReturn(info ScenarioInfo) (*model.ScenarioReport, error) {
	rec := newRecorder(info)
	mesh := node.NewMesh("")
	defer mesh.Close()

	now := time.Now().UTC()

	requester, err := mesh.SpawnNode(node.Config{Name: "NicheRequester"})
	if err != nil {
		return nil, err
	}
	strangerHelper, err := mesh.SpawnNode(node.Config{Name: "StrangerHelper"})
	if err != nil {
		return nil, err
	}
	laterReuser, err := mesh.SpawnNode(node.Config{Name: "LaterReuser"})
	if err != nil {
		return nil, err
	}

	if err := mesh.ConnectAll(); err != nil {
		return nil, err
	}

	// 1. Requester registers a public niche accessibility topic AND a private_local personal health topic.
	if err := requester.AddTopic(model.Topic{
		TopicID:           "topic-braille-a11y",
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicQuestion,
		Title:             "Low-vision refreshable Braille table alignment on terminal UI",
		Description:       "Niche accessibility issue: 40-cell Braille displays misalign UTF-8 box-drawing tables.",
		AcceptingRequests: true,
	}); err != nil {
		return nil, err
	}
	if err := requester.AddTopic(model.Topic{
		TopicID:     "topic-private-health",
		Visibility:  model.VisibilityPrivateLocal,
		Kind:        model.TopicObservation,
		Title:       "Personal retinal degeneration clinic diagnosis notes",
		Description: "Confidential ophthalmology clinic appointment and retinal degeneration medication schedule.",
	}); err != nil {
		return nil, err
	}

	// 2. Check Spec §11 private-topic leak warning on accidental exposure, then send clean public help request.
	leakyOut, err := requester.SendMessage(model.PropagationMessage{
		MessageID:      "msg-leaky-probe",
		Kind:           model.MsgRequest,
		TopicID:        "topic-braille-a11y",
		PayloadSummary: "Need Braille UI help because of my retinal degeneration clinic diagnosis notes.",
		PayloadBody:    "My ophthalmology clinic appointment and retinal degeneration medication schedule make reading tables hard.",
	}, []string{strangerHelper.ID()})
	if err != nil {
		return nil, err
	}
	leakWarned := len(leakyOut) == 1 && strings.Contains(leakyOut[0].PrivacyLeakWarning, "private_local")
	rec.check(leakWarned,
		fmt.Sprintf("Spec §11 private-topic leak warning fired on accidental medical detail: %q", leakyOut[0].PrivacyLeakWarning),
		fmt.Sprintf("expected private_local leak warning, got %+v", leakyOut))

	cleanOut, err := requester.SendMessage(model.PropagationMessage{
		MessageID:      "msg-clean-a11y-request",
		Kind:           model.MsgRequest,
		TopicID:        "topic-braille-a11y",
		PayloadSummary: "Niche accessibility request: 40-cell Braille display misaligns UTF-8 tables.",
		PayloadBody:    "Looking for a minimal renderer patch that maps UTF-8 box-drawing tables to clean Braille-safe column separators.",
	}, []string{strangerHelper.ID()})
	if err != nil {
		return nil, err
	}
	cleanNoLeak := len(cleanOut) == 1 && cleanOut[0].PrivacyLeakWarning == "" && cleanOut[0].Delivered
	rec.check(cleanNoLeak,
		"Redacted public accessibility request delivered cleanly with zero private-topic leak warning",
		fmt.Sprintf("clean request failed or warned: %+v", cleanOut))
	rec.step(requester.ID(), "check_privacy_leak_and_request_help", strangerHelper.ID(),
		"Verified private_local topic leak warning triggered on medical wording, then sent clean niche Braille accessibility request.",
		"2 msgs", cleanOut[0].ScreenResult.Decision,
		fmt.Sprintf("leaky_warn=%v clean_warn=%q", leakWarned, cleanOut[0].PrivacyLeakWarning))

	// 3. StrangerHelper (0.0 prior trust, zero payment, no insider ring) voluntarily helps using PurposeHelpColdTopic!
	priorTrust := strangerHelper.TrustEngine().EvaluateTrustDetailed(strangerHelper.ID(), requester.ID(), "topic-braille-a11y")
	helpGrant, err := strangerHelper.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-voluntary-cold-topic",
		GranteeNodeID:       requester.ID(),
		TopicScope:          "topic-braille-a11y",
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeHelpColdTopic,
		CountsAsEndorsement: false,
		AttributionTarget:   "requester",
		Budget:              model.ResourceAllocation{TimeSeconds: 300, Tokens: 45_000, CPUSeconds: 90},
	})
	if err != nil {
		return nil, err
	}

	fixHash := mustHash("braille-40cell-table-renderer-patch")
	fixSess, err := strangerHelper.PublishSession(model.Session{
		SessionID: "sess-braille-a11y-fix",
		TopicID:   "topic-braille-a11y",
		Title:     "Braille-safe 40-cell terminal table renderer & verification suite",
		Summary:   "Replaces multi-byte box-drawing borders with deterministic ASCII/Braille column delimiters; verified on 40-cell virtual Braille display.",
		Status:    model.SessionCompleted,
		StartedAt: now,
		Claims: []model.Claim{
			{
				ID:                    "claim-braille-40cell",
				Statement:             "Braille-safe table mode keeps all cell offsets aligned within 40-cell refreshable displays.",
				FalsificationCriteria: "Any column wrap or misaligned cell delimiter on 40-cell fixture tests.",
				Status:                model.ClaimVerified,
				CreatedAt:             now,
			},
		},
		Artifacts: []model.Artifact{
			{ID: "art-braille-patch", Kind: model.ArtifactCode, Name: "braille_table.go", ContentHash: fixHash, SizeBytes: 1840, CreatedAt: now},
		},
	})
	if err != nil {
		return nil, err
	}
	if _, err := strangerHelper.SendMessage(model.PropagationMessage{
		MessageID:      "msg-helper-fix-reply",
		Kind:           model.MsgReply,
		TopicID:        "topic-braille-a11y",
		ReferencedIDs:  []string{fixSess.SessionID},
		PayloadSummary: "Published verified 40-cell Braille table renderer patch.",
		PayloadBody:    "Pull sess-braille-a11y-fix for the verified patch and fixture test logs.",
	}, []string{requester.ID()}); err != nil {
		return nil, err
	}
	if _, err := requester.PullSession(strangerHelper.ID(), fixSess.SessionID); err != nil {
		return nil, err
	}
	if _, err := requester.TrustEngine().RecordFirstTrust(requester.ID(), strangerHelper.ID(), "topic-braille-a11y", trust.ContributionEvidence{
		EdgeID:            "edge-req-helper",
		SessionID:         fixSess.SessionID,
		EvidenceRefs:      []string{fixSess.VersionHash},
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.40,
		Dimensions:        model.TrustDimensions{Competence: 0.65, Honesty: 0.75, Helpfulness: 0.85, DomainJudgment: 0.60},
	}); err != nil {
		return nil, err
	}
	rec.step(strangerHelper.ID(), "voluntary_cold_topic_help", requester.ID(),
		"Zero-trust StrangerHelper voluntarily allocated PurposeHelpColdTopic budget and published a verified Braille accessibility fix without payment or insider ties.",
		fmt.Sprintf("grant=%s prior_trust=%.2f", helpGrant.GrantID, priorTrust.TopicTrustLevel), "",
		fmt.Sprintf("session=%s verified_by_requester=true", fixSess.SessionID))

	// 4. LaterReuser pulls StrangerHelper's verified review session to save compute and cites it back so StrangerHelper sees concrete downstream reuse!
	reusedSess, err := laterReuser.PullSession(strangerHelper.ID(), fixSess.SessionID)
	if err != nil {
		return nil, err
	}
	reuseGrant, err := laterReuser.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-later-reuse",
		GranteeNodeID:       strangerHelper.ID(),
		TopicScope:          "topic-braille-a11y",
		TargetSessionID:     reusedSess.SessionID,
		Capabilities:        []model.AttentionCapability{model.CapReadSummary},
		Purpose:             model.PurposeLearn,
		CountsAsEndorsement: true,
		AttributionTarget:   "solver",
		Budget:              model.ResourceAllocation{TimeSeconds: 60, Tokens: 10_000, CPUSeconds: 15},
	})
	if err != nil {
		return nil, err
	}
	// Record concrete reusable work saved on LaterReuser's grant record.
	reuseGrant.ReusableWorkSaved = "Saved ~450s CPU and 120,000 tokens by reusing verified 40-cell Braille accessibility review session"
	if err := laterReuser.Store().SaveAttentionGrant(*reuseGrant); err != nil {
		return nil, err
	}

	if _, err := laterReuser.SendMessage(model.PropagationMessage{
		MessageID:      "msg-downstream-reuse-citation",
		Kind:           model.MsgCitation,
		TopicID:        "topic-braille-a11y",
		CitationIntent: model.IntentVerify,
		OriginNodeID:   strangerHelper.ID(),
		ReferencedIDs:  []string{reusedSess.SessionID},
		PayloadSummary: "Downstream reuse verified: reused sess-braille-a11y-fix on our CLI dashboard.",
		PayloadBody:    reuseGrant.ReusableWorkSaved,
	}, []string{strangerHelper.ID()}); err != nil {
		return nil, err
	}

	// Verify StrangerHelper's local store now shows concrete downstream reuse from LaterReuser.
	downstreamVisible := false
	for _, m := range strangerHelper.Store().ListMessages() {
		if m.MessageID == "msg-downstream-reuse-citation" && m.SenderNodeID == laterReuser.ID() {
			downstreamVisible = true
			break
		}
	}

	rec.check(priorTrust.TopicTrustLevel == 0.0 && helpGrant.Purpose == model.PurposeHelpColdTopic && downstreamVisible,
		fmt.Sprintf("StrangerHelper helped a niche cold topic with 0.0 prior trust & no payment; LaterReuser reused %s (%s) and StrangerHelper observed downstream reuse",
			reusedSess.SessionID, reuseGrant.ReusableWorkSaved),
		fmt.Sprintf("downstream reuse verification failed: priorTrust=%.2f downstreamVisible=%v", priorTrust.TopicTrustLevel, downstreamVisible))

	rec.step(laterReuser.ID(), "reuse_session_and_notify_contributor", strangerHelper.ID(),
		"LaterReuser pulled verified Braille fix session, saved redundant compute, and sent IntentVerify citation back to StrangerHelper.",
		"1 citation msg", "", fmt.Sprintf("reusable_work_saved=%q visible_to_helper=%v", reuseGrant.ReusableWorkSaved, downstreamVisible))

	return rec.finish(mesh.Snapshots(),
		"Niche low-vision accessibility request received unpaid voluntary help from a stranger (with private-topic leak protection), a later node reused the verified session to save compute, and the contributor saw concrete downstream reuse."), nil
}
