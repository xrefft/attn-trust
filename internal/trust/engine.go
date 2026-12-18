// Package trust implements the subjective, local trust engine, provenance
// analyzer, granular resource governor, trust-betrayal blast-radius auditor,
// and adversarial claim auditor for the Attention-as-Trust network.
//
// Design invariants (per docs/SPEC_ZH.md §3, §4, §5, §6, §9, §12, §14, §15):
//   - Zero initial trust: unknown peers always start at 0.0 ("I do not know
//     them yet"), never negative, with a clear path for a single verifiable
//     contribution to earn first trust.
//   - No global score: every evaluation is computed strictly from one node's
//     sovereign local store, scoped by topic, keeping ComputeCapacity,
//     Helpfulness, DomainJudgment, Honesty, and InterestAlignment separate.
//   - Investigating a bad actor (PurposeInvestigateRisk) NEVER increases trust
//     or counts as endorsement.
//
// Zero external dependencies: uses only the Go standard library.
package trust

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/store"
)

// TrustEvaluation is the full multi-dimensional subjective view that nodeID
// holds about targetNodeID on a specific topic, keeping capability, honesty,
// interest alignment, domain judgment, helpfulness, and GPU capacity separate
// (Spec §12, §15).
type TrustEvaluation struct {
	EvaluatorNodeID             string                   `json:"evaluator_node_id"`
	TargetNodeID                string                   `json:"target_node_id"`
	TopicScope                  string                   `json:"topic_scope"`
	IsUnknown                   bool                     `json:"is_unknown"`
	TopicTrustLevel             float64                  `json:"topic_trust_level"` // [0,1], 0.0 = unknown
	Dimensions                  model.TrustDimensions    `json:"dimensions"`
	ReputationView              model.NodeReputationView `json:"reputation_view"`
	ActiveEdgeIDs               []string                 `json:"active_edge_ids,omitempty"`
	ConflictWarnings            []string                 `json:"conflict_warnings,omitempty"`
	InvestigationGrantsExcluded int                      `json:"investigation_grants_excluded,omitempty"`
	StatusNote                  string                   `json:"status_note"`
	EvaluatedAt                 time.Time                `json:"evaluated_at"`
}

// ContributionEvidence describes a verifiable contribution that allows a
// zero-trust newcomer to earn first subjective trust from an evaluator (Spec §3, §9).
type ContributionEvidence struct {
	EdgeID             string                `json:"edge_id"`
	SessionID          string                `json:"session_id"`
	EvidenceRefs       []string              `json:"evidence_refs"`
	VerifiedDirectly   bool                  `json:"verified_directly"`
	InitialTrustLevel  float64               `json:"initial_trust_level"` // clamped to (0, 1]
	Dimensions         model.TrustDimensions `json:"dimensions"`
	Provenance         []model.ProvenanceHop `json:"provenance,omitempty"`
	ConflictOfInterest string                `json:"conflict_of_interest,omitempty"`
}

// Engine evaluates subjective local trust, provenance, blast radius, and claim
// audits strictly against one node's sovereign NodeStore.
type Engine struct {
	store *store.NodeStore
}

// NewEngine creates a local trust engine backed by the given sovereign NodeStore.
func NewEngine(s *store.NodeStore) *Engine {
	return &Engine{store: s}
}

// Store returns the underlying sovereign NodeStore.
func (e *Engine) Store() *store.NodeStore {
	return e.store
}

// EvaluateTrust computes nodeID's subjective local reputation view of
// targetNodeID scoped to topic.
//
// Invariants:
//   - Unknown peers always evaluate to 0.0 (never negative).
//   - ComputeCapacity (GPU), Helpfulness, and DomainJudgment[topic] are kept
//     explicitly separate (Spec §12).
//   - AttentionGrants with Purpose == PurposeInvestigateRisk are NEVER counted
//     as endorsement or trust.
func (e *Engine) EvaluateTrust(nodeID, targetNodeID, topic string) model.NodeReputationView {
	return e.EvaluateTrustDetailed(nodeID, targetNodeID, topic).ReputationView
}

// EvaluateTrustDetailed returns the complete multi-dimensional subjective
// evaluation, including Honesty and InterestAlignment (Spec §15).
func (e *Engine) EvaluateTrustDetailed(nodeID, targetNodeID, topic string) TrustEvaluation {
	now := time.Now().UTC()
	eval := TrustEvaluation{
		EvaluatorNodeID: nodeID,
		TargetNodeID:    targetNodeID,
		TopicScope:      topic,
		IsUnknown:       true,
		ReputationView: model.NodeReputationView{
			NodeID:               targetNodeID,
			DomainJudgmentScores: make(map[string]float64),
			ObservedAt:           now,
		},
		EvaluatedAt: now,
	}

	if e.store == nil || nodeID == "" || targetNodeID == "" {
		eval.StatusNote = "unknown peer: zero initial trust (not a penalty; verifiable contribution can establish first trust)"
		return eval
	}

	// Gather all non-revoked TrustEdges from nodeID -> targetNodeID.
	allEdges := e.store.GetTrustEdgesBetween(nodeID, targetNodeID, "")
	var activeAll []model.TrustEdge
	var activeTopic []model.TrustEdge
	for _, edge := range allEdges {
		if edge.Revoked {
			continue
		}
		activeAll = append(activeAll, edge)
		if topic == "" || edge.TopicScope == topic {
			activeTopic = append(activeTopic, edge)
		}
	}

	// Count verified contributions from sessions & active challenges against target.
	eval.ReputationView.VerifiedContributions = e.countVerifiedContributions(targetNodeID)
	eval.ReputationView.ActiveChallenges = e.countActiveChallengesAgainst(targetNodeID)

	// Explicitly count (and exclude!) any investigation grants toward targetNodeID
	// so callers can audit that investigating a bad actor never inflated trust.
	for _, g := range e.store.GetAttentionGrantsByGrantor(nodeID) {
		if g.GranteeNodeID == targetNodeID && g.Purpose == model.PurposeInvestigateRisk {
			eval.InvestigationGrantsExcluded++
		}
	}

	if len(activeAll) == 0 {
		eval.StatusNote = "unknown peer: zero initial trust (not a penalty; verifiable contribution can establish first trust)"
		return eval
	}

	// Compute topic-independent GPU capacity and helpfulness across active edges,
	// while keeping DomainJudgment strictly scoped per topic!
	var gpuSum, helpSum float64
	topicJudgment := make(map[string][]float64)
	for _, edge := range activeAll {
		gpuSum += clamp01(edge.Dimensions.ComputeCapacity)
		helpSum += clamp01(edge.Dimensions.Helpfulness)
		topicJudgment[edge.TopicScope] = append(topicJudgment[edge.TopicScope], clamp01(edge.Dimensions.DomainJudgment))
		if edge.ConflictOfInterestNote != "" {
			eval.ConflictWarnings = append(eval.ConflictWarnings, fmt.Sprintf("edge %s (%s): %s", edge.EdgeID, edge.TopicScope, edge.ConflictOfInterestNote))
		}
		for _, hop := range edge.Provenance {
			if hop.SharedInterestWithTarget {
				eval.ConflictWarnings = append(eval.ConflictWarnings, fmt.Sprintf("edge %s hop %s: shared interest with target (%s)", edge.EdgeID, hop.NodeID, hop.SharedInterestNote))
			}
		}
	}

	eval.ReputationView.GPUCapacityScore = gpuSum / float64(len(activeAll))
	eval.ReputationView.HelpfulnessScore = helpSum / float64(len(activeAll))
	for tScope, vals := range topicJudgment {
		eval.ReputationView.DomainJudgmentScores[tScope] = avg(vals)
	}

	if len(activeTopic) == 0 {
		eval.IsUnknown = true
		eval.TopicTrustLevel = 0.0
		eval.Dimensions = model.TrustDimensions{
			ComputeCapacity: eval.ReputationView.GPUCapacityScore,
			Helpfulness:     eval.ReputationView.HelpfulnessScore,
		}
		eval.StatusNote = fmt.Sprintf("no direct trust edges for topic %q: topic trust starts at 0.0 (known on other topics only)", topic)
		return eval
	}

	eval.IsUnknown = false
	var trustSum, compSum, honSum, alignSum, domSum float64
	for _, edge := range activeTopic {
		eval.ActiveEdgeIDs = append(eval.ActiveEdgeIDs, edge.EdgeID)
		trustSum += clamp01(edge.TrustLevel)
		compSum += clamp01(edge.Dimensions.Competence)
		honSum += clamp01(edge.Dimensions.Honesty)
		alignSum += clamp01(edge.Dimensions.InterestAlignment)
		domSum += clamp01(edge.Dimensions.DomainJudgment)
	}
	n := float64(len(activeTopic))
	eval.TopicTrustLevel = trustSum / n
	eval.Dimensions = model.TrustDimensions{
		Competence:        compSum / n,
		Honesty:           honSum / n,
		InterestAlignment: alignSum / n,
		DomainJudgment:    domSum / n,
		Helpfulness:       eval.ReputationView.HelpfulnessScore,
		ComputeCapacity:   eval.ReputationView.GPUCapacityScore,
	}
	eval.StatusNote = fmt.Sprintf("local subjective evaluation from %d active edge(s) on topic %q", len(activeTopic), topic)
	sort.Strings(eval.ActiveEdgeIDs)
	return eval
}

// RecordFirstTrust establishes an initial subjective TrustEdge from a single
// verifiable contribution so a 0.0-trust newcomer can earn first recognition
// without needing prior fame or an authority guarantor (Spec §3, §9).
func (e *Engine) RecordFirstTrust(fromNodeID, toNodeID, topicScope string, ev ContributionEvidence) (model.TrustEdge, error) {
	if e.store == nil {
		return model.TrustEdge{}, errors.New("engine has nil store")
	}
	if fromNodeID == "" || toNodeID == "" || topicScope == "" {
		return model.TrustEdge{}, errors.New("fromNodeID, toNodeID, and topicScope are required")
	}
	if len(ev.EvidenceRefs) == 0 && ev.SessionID == "" {
		return model.TrustEdge{}, errors.New("verifiable contribution requires at least one evidence_ref or session_id")
	}

	refs := append([]string(nil), ev.EvidenceRefs...)
	if ev.SessionID != "" {
		found := false
		for _, r := range refs {
			if r == ev.SessionID {
				found = true
				break
			}
		}
		if !found {
			refs = append(refs, ev.SessionID)
		}
	}

	level := ev.InitialTrustLevel
	if level <= 0 {
		level = 0.25 // modest first-trust step for a single verifiable contribution
	}
	level = clamp01(level)

	now := time.Now().UTC()
	edgeID := ev.EdgeID
	if edgeID == "" {
		edgeID = fmt.Sprintf("edge-%s-%s-%s-%d", fromNodeID, toNodeID, topicScope, now.UnixNano())
	}

	prov := append([]model.ProvenanceHop(nil), ev.Provenance...)
	if len(prov) == 0 {
		role := model.ProvenanceRelay
		if ev.VerifiedDirectly {
			role = model.ProvenanceDirectVerifier
		}
		prov = []model.ProvenanceHop{
			{
				NodeID:           toNodeID,
				Role:             model.ProvenanceOrigin,
				VerifiedOriginal: true,
				Timestamp:        now,
			},
			{
				NodeID:           fromNodeID,
				Role:             role,
				VerifiedOriginal: ev.VerifiedDirectly,
				Timestamp:        now,
			},
		}
	}

	dims := model.TrustDimensions{
		Competence:        clamp01(ev.Dimensions.Competence),
		Honesty:           clamp01(ev.Dimensions.Honesty),
		InterestAlignment: clamp01(ev.Dimensions.InterestAlignment),
		DomainJudgment:    clamp01(ev.Dimensions.DomainJudgment),
		Helpfulness:       clamp01(ev.Dimensions.Helpfulness),
		ComputeCapacity:   clamp01(ev.Dimensions.ComputeCapacity),
	}

	edge := model.TrustEdge{
		EdgeID:                 edgeID,
		FromNodeID:             fromNodeID,
		ToNodeID:               toNodeID,
		TopicScope:             topicScope,
		TrustLevel:             level,
		Dimensions:             dims,
		EvidenceRefs:           refs,
		Provenance:             prov,
		ConflictOfInterestNote: ev.ConflictOfInterest,
		CreatedAt:              now,
		UpdatedAt:              now,
	}

	if err := e.store.SaveTrustEdge(edge); err != nil {
		return model.TrustEdge{}, err
	}
	return edge, nil
}

func (e *Engine) countVerifiedContributions(targetNodeID string) int {
	count := 0
	for _, sess := range e.store.ListSessions() {
		if sess.DeclaredNodeID != targetNodeID {
			continue
		}
		if sess.Status == model.SessionCompleted || sess.Status == model.SessionRemediated {
			if len(sess.AcceptanceRecords) > 0 {
				count++
				continue
			}
			for _, cl := range sess.Claims {
				if cl.Status == model.ClaimVerified {
					count++
					break
				}
			}
		}
	}
	return count
}

func (e *Engine) countActiveChallengesAgainst(targetNodeID string) int {
	// Collect session IDs, claim IDs, and project IDs owned by targetNodeID.
	ownedTargets := make(map[string]bool)
	for _, sess := range e.store.ListSessions() {
		if sess.DeclaredNodeID == targetNodeID {
			ownedTargets[sess.SessionID] = true
			for _, cl := range sess.Claims {
				ownedTargets[cl.ID] = true
			}
		}
	}
	for _, proj := range e.store.ListRootProjects() {
		if proj.FounderNodeID == targetNodeID {
			ownedTargets[proj.ProjectID] = true
		}
	}

	active := 0
	for _, ch := range e.store.ListChallenges() {
		if ownedTargets[ch.TargetID] && ch.Status != model.ChallengeRetracted {
			active++
		}
	}
	return active
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func avg(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}
