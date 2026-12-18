package trust

import (
	"fmt"
	"sort"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// EpistemicVerdict explicitly separates "no issues found in inspected subset"
// from "sufficient evidence to rule out concern" (Spec §4).
type EpistemicVerdict string

const (
	VerdictDisputedOpenChallenges    EpistemicVerdict = "disputed_with_open_challenges"
	VerdictNoIssuesInInspectedSubset EpistemicVerdict = "no_issues_found_in_inspected_subset"
	VerdictSufficientToRuleOut       EpistemicVerdict = "sufficient_evidence_to_rule_out_concern"
	VerdictRetractedOrNarrowed       EpistemicVerdict = "retracted_or_narrowed"
)

// AttributionSummary reports the human/AI/harness/collaborator boundaries
// attached to a target session (Spec §1, §4).
type AttributionSummary struct {
	Present                  bool                             `json:"present"`
	HumanJudgments           []string                         `json:"human_judgments,omitempty"`
	ModelSuggestions         []model.ModelContribution        `json:"model_suggestions,omitempty"`
	AgentHarnessActions      []model.HarnessAction            `json:"agent_harness_actions,omitempty"`
	UnauditedHarnessActions  int                              `json:"unaudited_harness_actions"`
	CollaboratorParts        []model.CollaboratorContribution `json:"collaborator_parts,omitempty"`
	UnconfirmedCollaborators int                              `json:"unconfirmed_collaborators"`
	UncertaintyBounds        []string                         `json:"uncertainty_bounds,omitempty"`
	IndependentWorkSupported bool                             `json:"independent_work_supported"`
	BoundaryNotes            string                           `json:"boundary_notes,omitempty"`
}

// CoverageGaps surfaces cherry-picking risk, lack of independent verification,
// and confidentiality/redaction limitations (Spec §4, §8, §9).
type CoverageGaps struct {
	TotalAttempts               int      `json:"total_attempts"`
	ShownAttempts               int      `json:"shown_attempts"`
	CherryPickingSuspected      bool     `json:"cherry_picking_suspected"`
	CherryPickingNote           string   `json:"cherry_picking_note,omitempty"`
	IndependentVerifiersCount   int      `json:"independent_verifiers_count"`
	IndependentEvidenceCount    int      `json:"independent_evidence_count"`
	SelfSelectedOnly            bool     `json:"self_selected_only"`
	RedactedOrPrivate           bool     `json:"redacted_or_private"`
	RedactedFields              []string `json:"redacted_fields,omitempty"`
	RedactedArtifactIDs         []string `json:"redacted_artifact_ids,omitempty"`
	PrivacyLimitationNotice     string   `json:"privacy_limitation_notice,omitempty"`
	CheckedScopes               []string `json:"checked_scopes,omitempty"`
	AcceptanceLimitations       []string `json:"acceptance_limitations,omitempty"`
	ReasonsCannotRuleOutConcern []string `json:"reasons_cannot_rule_out_concern,omitempty"`
}

// ClaimAuditReport is the structured adversarial audit of a session, claim,
// root project, or challenge (Spec §4, §5, §14).
type ClaimAuditReport struct {
	TargetID                   string               `json:"target_id"`
	TargetKind                 string               `json:"target_kind"` // "session" | "claim" | "root_project" | "challenge" | "unknown"
	Found                      bool                 `json:"found"`
	Claims                     []model.Claim        `json:"claims,omitempty"`
	Attribution                AttributionSummary   `json:"attribution"`
	Coverage                   CoverageGaps         `json:"coverage"`
	Challenges                 []model.Challenge    `json:"challenges,omitempty"`
	CounterChallenges          []model.Challenge    `json:"counter_challenges,omitempty"`
	ZeroTrustChallengerCount   int                  `json:"zero_trust_challenger_count"`
	OpenChallengeCount         int                  `json:"open_challenge_count"`
	UpheldChallengeCount       int                  `json:"upheld_challenge_count"`
	RetractedChallengeCount    int                  `json:"retracted_challenge_count"`
	RevisedChallengeCount      int                  `json:"revised_challenge_count"`
	TotalReplies               int                  `json:"total_replies"`
	Verdict                    EpistemicVerdict     `json:"verdict"`
	NoIssuesInInspectedSubset  bool                 `json:"no_issues_in_inspected_subset"`
	SufficientToRuleOutConcern bool                 `json:"sufficient_to_rule_out_concern"`
	VerdictExplanation         string               `json:"verdict_explanation"`
	AuditedAt                  time.Time            `json:"audited_at"`
}

// AuditClaim aggregates original claims, AI/human/harness attribution
// boundaries, coverage gaps (cherry-picking, independent vs self-selected,
// redacted/private), and ALL attached challenges (including from zero-trust
// newcomers), counter-challenges, replies, and retractions.
//
// It explicitly distinguishes "no issues found in inspected subset" from
// "sufficient evidence to rule out concern" (Spec §4).
func (e *Engine) AuditClaim(targetID string) ClaimAuditReport {
	now := time.Now().UTC()
	report := ClaimAuditReport{
		TargetID:   targetID,
		TargetKind: "unknown",
		AuditedAt:  now,
	}
	if e.store == nil || targetID == "" {
		report.Verdict = VerdictNoIssuesInInspectedSubset
		report.NoIssuesInInspectedSubset = false
		report.SufficientToRuleOutConcern = false
		report.VerdictExplanation = "no store or targetID provided; cannot audit"
		return report
	}

	var parentSession *model.Session

	// 1. Resolve targetID as Session, Claim within a Session, RootProject, or Challenge.
	if sess, ok := e.store.GetSession(targetID); ok {
		report.Found = true
		report.TargetKind = "session"
		report.Claims = append([]model.Claim(nil), sess.Claims...)
		cp := sess
		parentSession = &cp
	} else if proj, ok := e.store.GetRootProject(targetID); ok {
		report.Found = true
		report.TargetKind = "root_project"
		if originSess, ok := e.store.GetSession(proj.OriginSessionID); ok {
			report.Claims = append([]model.Claim(nil), originSess.Claims...)
			cp := originSess
			parentSession = &cp
		}
	} else if ch, ok := e.store.GetChallenge(targetID); ok {
		report.Found = true
		report.TargetKind = "challenge"
		report.Claims = []model.Claim{{
			ID:                    ch.ChallengeID,
			Statement:             ch.ChallengedPremise,
			FalsificationCriteria: ch.FalsificationCondition,
			Status:                model.ClaimAsserted,
			CreatedAt:             ch.CreatedAt,
		}}
	} else {
		// Search for a Claim.ID inside all stored sessions.
		for _, sess := range e.store.ListSessions() {
			for _, cl := range sess.Claims {
				if cl.ID == targetID {
					report.Found = true
					report.TargetKind = "claim"
					report.Claims = []model.Claim{cl}
					cp := sess
					parentSession = &cp
					break
				}
			}
			if report.Found {
				break
			}
		}
	}

	// 2. Inspect attribution boundaries & coverage gaps from the associated session.
	if parentSession != nil {
		report.Attribution = summarizeAttribution(parentSession.AIAttribution)
		report.Coverage = analyzeCoverage(*parentSession)
	}

	// 3. Gather ALL challenges targeting targetID (and for a session, also any
	// challenges targeting its individual Claim.IDs) — independent of author consent!
	challengeMap := make(map[string]model.Challenge)
	addChallenges := func(tid string) {
		for _, ch := range e.store.GetChallengesByTarget(tid) {
			challengeMap[ch.ChallengeID] = ch
		}
	}
	addChallenges(targetID)
	if report.TargetKind == "session" {
		for _, cl := range report.Claims {
			addChallenges(cl.ID)
		}
	}

	// Gather counter-challenges targeting any of the discovered challenges.
	counterMap := make(map[string]model.Challenge)
	for chID := range challengeMap {
		for _, cc := range e.store.GetChallengesByTarget(chID) {
			counterMap[cc.ChallengeID] = cc
		}
	}

	for _, ch := range challengeMap {
		report.Challenges = append(report.Challenges, ch)
		if ch.ChallengerTrustAtFiling == 0.0 {
			report.ZeroTrustChallengerCount++
		}
		report.TotalReplies += len(ch.Replies)
		for _, ev := range ch.Evidence {
			if ev.IndependentSource {
				report.Coverage.IndependentEvidenceCount++
			}
		}
		for _, rep := range ch.Replies {
			for _, ev := range rep.Evidence {
				if ev.IndependentSource {
					report.Coverage.IndependentEvidenceCount++
				}
			}
		}
		switch ch.Status {
		case model.ChallengeOpen, model.ChallengeResponded:
			report.OpenChallengeCount++
		case model.ChallengeUpheld:
			report.UpheldChallengeCount++
		case model.ChallengeRetracted:
			report.RetractedChallengeCount++
		case model.ChallengeRevised:
			report.RevisedChallengeCount++
		}
	}
	for _, cc := range counterMap {
		report.CounterChallenges = append(report.CounterChallenges, cc)
	}

	sort.Slice(report.Challenges, func(i, j int) bool {
		if !report.Challenges[i].CreatedAt.Equal(report.Challenges[j].CreatedAt) {
			return report.Challenges[i].CreatedAt.Before(report.Challenges[j].CreatedAt)
		}
		return report.Challenges[i].ChallengeID < report.Challenges[j].ChallengeID
	})
	sort.Slice(report.CounterChallenges, func(i, j int) bool {
		return report.CounterChallenges[i].ChallengeID < report.CounterChallenges[j].ChallengeID
	})

	// 4. Compute epistemic verdict explicitly distinguishing
	//    "no issues found in inspected subset" vs "sufficient evidence to rule out concern".
	finalizeAuditVerdict(&report)
	return report
}

func summarizeAttribution(attr model.AIAttribution) AttributionSummary {
	s := AttributionSummary{
		Present: len(attr.HumanJudgments) > 0 ||
			len(attr.ModelSuggestions) > 0 ||
			len(attr.AgentHarnessActions) > 0 ||
			len(attr.CollaboratorParts) > 0 ||
			len(attr.UncertaintyBounds) > 0 ||
			attr.BoundaryNotes != "",
		HumanJudgments:           append([]string(nil), attr.HumanJudgments...),
		ModelSuggestions:         append([]model.ModelContribution(nil), attr.ModelSuggestions...),
		AgentHarnessActions:      append([]model.HarnessAction(nil), attr.AgentHarnessActions...),
		CollaboratorParts:        append([]model.CollaboratorContribution(nil), attr.CollaboratorParts...),
		UncertaintyBounds:        append([]string(nil), attr.UncertaintyBounds...),
		IndependentWorkSupported: attr.IndependentWorkSupported,
		BoundaryNotes:            attr.BoundaryNotes,
	}
	for _, act := range attr.AgentHarnessActions {
		if act.ExternalAuditRef == "" {
			s.UnauditedHarnessActions++
		}
	}
	for _, col := range attr.CollaboratorParts {
		if !col.Confirmed {
			s.UnconfirmedCollaborators++
		}
	}
	return s
}

func analyzeCoverage(sess model.Session) CoverageGaps {
	g := CoverageGaps{
		TotalAttempts:           sess.TotalAttempts,
		ShownAttempts:           sess.ShownAttempts,
		RedactedFields:          append([]string(nil), sess.PrivacyEnvelope.RedactedFields...),
		PrivacyLimitationNotice: sess.PrivacyEnvelope.LimitationNotice,
	}

	// Anti-cherry-picking check (Spec §9).
	if sess.TotalAttempts > 0 && sess.ShownAttempts > 0 && sess.TotalAttempts > sess.ShownAttempts {
		g.CherryPickingSuspected = true
		g.CherryPickingNote = fmt.Sprintf("only %d of %d total attempts shown; unshown failures may exist", sess.ShownAttempts, sess.TotalAttempts)
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, g.CherryPickingNote)
	} else if sess.ShownAttempts > 0 && sess.TotalAttempts == 0 {
		g.CherryPickingSuspected = true
		g.CherryPickingNote = fmt.Sprintf("%d attempts shown without disclosing total_attempts; selection bias cannot be ruled out", sess.ShownAttempts)
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, g.CherryPickingNote)
	}

	// Confidentiality / redaction limitations (Spec §4, §8).
	if sess.PrivacyEnvelope.Visibility != "" && sess.PrivacyEnvelope.Visibility != model.VisibilityPublic {
		g.RedactedOrPrivate = true
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, fmt.Sprintf("session visibility is %q (not fully public)", sess.PrivacyEnvelope.Visibility))
	}
	if len(sess.PrivacyEnvelope.RedactedFields) > 0 {
		g.RedactedOrPrivate = true
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, fmt.Sprintf("%d field(s) redacted for confidentiality", len(sess.PrivacyEnvelope.RedactedFields)))
	}
	for _, art := range sess.Artifacts {
		if art.Redacted {
			g.RedactedOrPrivate = true
			g.RedactedArtifactIDs = append(g.RedactedArtifactIDs, art.ID)
		}
	}
	if len(g.RedactedArtifactIDs) > 0 {
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, fmt.Sprintf("%d artifact(s) redacted", len(g.RedactedArtifactIDs)))
	}

	// Independent verifiers vs self-selected evidence.
	independentVerifiers := make(map[string]bool)
	for _, acc := range sess.AcceptanceRecords {
		if acc.CheckedScope != "" {
			g.CheckedScopes = append(g.CheckedScopes, acc.CheckedScope)
		}
		if acc.Limitations != "" {
			g.AcceptanceLimitations = append(g.AcceptanceLimitations, acc.Limitations)
			g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, fmt.Sprintf("acceptance limitation (%s): %s", acc.AcceptorNodeID, acc.Limitations))
		}
		if acc.AcceptorNodeID != "" && acc.AcceptorNodeID != sess.DeclaredNodeID {
			independentVerifiers[acc.AcceptorNodeID] = true
		}
	}
	g.IndependentVerifiersCount = len(independentVerifiers)
	if g.IndependentVerifiersCount == 0 {
		g.SelfSelectedOnly = true
		g.ReasonsCannotRuleOutConcern = append(g.ReasonsCannotRuleOutConcern, "no independent external verifier has accepted this session; materials are self-selected only")
	}

	return g
}

func finalizeAuditVerdict(report *ClaimAuditReport) {
	// Check if all claims were retracted or narrowed.
	if len(report.Claims) > 0 {
		allRetractedOrNarrowed := true
		for _, cl := range report.Claims {
			if cl.Status != model.ClaimRetracted && cl.Status != model.ClaimNarrowed {
				allRetractedOrNarrowed = false
				break
			}
		}
		if allRetractedOrNarrowed {
			report.Verdict = VerdictRetractedOrNarrowed
			report.NoIssuesInInspectedSubset = false
			report.SufficientToRuleOutConcern = false
			report.VerdictExplanation = "target claim(s) have been retracted or narrowed"
			return
		}
	}

	// Open or upheld challenges mean the claim is actively disputed.
	if report.OpenChallengeCount > 0 || report.UpheldChallengeCount > 0 {
		report.Verdict = VerdictDisputedOpenChallenges
		report.NoIssuesInInspectedSubset = false
		report.SufficientToRuleOutConcern = false
		report.VerdictExplanation = fmt.Sprintf(
			"target has %d open challenge(s) and %d upheld challenge(s) (including %d from zero-trust newcomers); dispute remains active",
			report.OpenChallengeCount, report.UpheldChallengeCount, report.ZeroTrustChallengerCount,
		)
		return
	}

	// Additional reasons why we cannot rule out concern even with 0 open challenges.
	if report.Attribution.UnauditedHarnessActions > 0 {
		report.Coverage.ReasonsCannotRuleOutConcern = append(
			report.Coverage.ReasonsCannotRuleOutConcern,
			fmt.Sprintf("%d agent harness action(s) lack an external audit reference", report.Attribution.UnauditedHarnessActions),
		)
	}
	if report.Attribution.UnconfirmedCollaborators > 0 {
		report.Coverage.ReasonsCannotRuleOutConcern = append(
			report.Coverage.ReasonsCannotRuleOutConcern,
			fmt.Sprintf("%d collaborator contribution(s) are unconfirmed", report.Attribution.UnconfirmedCollaborators),
		)
	}
	if !report.Found {
		report.Coverage.ReasonsCannotRuleOutConcern = append(
			report.Coverage.ReasonsCannotRuleOutConcern,
			"target record not found in local store",
		)
	}

	// No open/upheld challenges found in the inspected subset.
	report.NoIssuesInInspectedSubset = true
	if len(report.Coverage.ReasonsCannotRuleOutConcern) == 0 && report.Coverage.IndependentVerifiersCount > 0 {
		report.Verdict = VerdictSufficientToRuleOut
		report.SufficientToRuleOutConcern = true
		report.VerdictExplanation = fmt.Sprintf(
			"sufficient evidence to rule out concern: %d independent verifier(s), no open challenges, no redactions or cherry-picking gaps",
			report.Coverage.IndependentVerifiersCount,
		)
	} else {
		report.Verdict = VerdictNoIssuesInInspectedSubset
		report.SufficientToRuleOutConcern = false
		report.VerdictExplanation = fmt.Sprintf(
			"no issues found in inspected subset, but NOT sufficient to rule out concern (%d coverage gap(s))",
			len(report.Coverage.ReasonsCannotRuleOutConcern),
		)
	}
}
