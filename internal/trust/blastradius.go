package trust

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// ReAuditItem is one actionable item that a node must re-review after a
// previously trusted peer betrays trust (Spec §9, §15, §17 scenario 6).
type ReAuditItem struct {
	Kind             string `json:"kind"` // "trust_edge" | "session" | "recommendation" | "attention_grant"
	ID               string `json:"id"`
	DependencyReason string `json:"dependency_reason"`
	Severity         string `json:"severity"` // "high" | "medium"
	Suspended        bool   `json:"suspended"`
	SuggestedAction  string `json:"suggested_action"`
}

// BlastRadiusReport summarizes everything in a node's sovereign local store
// that depended on betrayerNodeID, what was immediately suspended, and what
// must be re-audited.
type BlastRadiusReport struct {
	BetrayerNodeID           string        `json:"betrayer_node_id"`
	SuspendedTrustEdges      []string      `json:"suspended_trust_edges,omitempty"`
	SuspendedAttentionGrants []string      `json:"suspended_attention_grants,omitempty"`
	AffectedSessions         []string      `json:"affected_sessions,omitempty"`
	AffectedRecommendations  []string      `json:"affected_recommendations,omitempty"`
	ReAuditItems             []ReAuditItem `json:"re_audit_items,omitempty"`
	GeneratedAt              time.Time     `json:"generated_at"`
}

// BlastRadius traces every downstream TrustEdge, Session acceptance/lineage,
// Recommendation, and AttentionGrant in the local store that depended on
// betrayerNodeID, immediately suspends active adoption (revoking affected
// TrustEdges and non-investigation AttentionGrants), and returns an actionable
// re-audit list (Spec §9, §14, §15, §17 scenario 6).
func (e *Engine) BlastRadius(betrayerNodeID string) (BlastRadiusReport, error) {
	if e.store == nil {
		return BlastRadiusReport{}, errors.New("engine has nil store")
	}
	if betrayerNodeID == "" {
		return BlastRadiusReport{}, errors.New("betrayerNodeID is required")
	}

	now := time.Now().UTC()
	report := BlastRadiusReport{
		BetrayerNodeID: betrayerNodeID,
		GeneratedAt:    now,
	}

	// 1. Identify all sessions authored, accepted, or descended from betrayerNodeID.
	affectedSessionSet := make(map[string]string) // sessionID -> reason
	allSessions := e.store.ListSessions()
	betrayerAuthoredSessions := make(map[string]bool)
	for _, sess := range allSessions {
		if sess.DeclaredNodeID == betrayerNodeID {
			betrayerAuthoredSessions[sess.SessionID] = true
			affectedSessionSet[sess.SessionID] = fmt.Sprintf("session declared by %s", betrayerNodeID)
			continue
		}
		for _, acc := range sess.AcceptanceRecords {
			if acc.AcceptorNodeID == betrayerNodeID {
				affectedSessionSet[sess.SessionID] = fmt.Sprintf("session acceptance relied on %s (checked_scope: %s)", betrayerNodeID, acc.CheckedScope)
				break
			}
		}
	}
	// Second pass: capture sessions whose OriginSessionID or ParentSessionID
	// traces to a session authored by betrayerNodeID.
	for _, sess := range allSessions {
		if _, already := affectedSessionSet[sess.SessionID]; already {
			continue
		}
		if betrayerAuthoredSessions[sess.OriginSessionID] || betrayerAuthoredSessions[sess.ParentSessionID] {
			affectedSessionSet[sess.SessionID] = fmt.Sprintf("session lineage descends from %s's session", betrayerNodeID)
		}
	}

	// 2. Identify all Recommendations / endorsements originating from, sent by,
	// or relayed through betrayerNodeID.
	affectedRecSet := make(map[string]string)      // messageID -> reason
	recommendedRefIDs := make(map[string]bool)     // referenced session/topic/target IDs
	recommendedTopics := make(map[string]bool)     // topics recommended by betrayer
	for _, msg := range e.store.ListMessages() {
		isRec := msg.Kind == model.MsgRecommendation || msg.CitationIntent == model.IntentEndorse
		if !isRec {
			continue
		}
		reason := ""
		switch {
		case msg.SenderNodeID == betrayerNodeID:
			reason = fmt.Sprintf("recommendation sent by %s", betrayerNodeID)
		case msg.OriginNodeID == betrayerNodeID:
			reason = fmt.Sprintf("recommendation originated from %s", betrayerNodeID)
		default:
			for _, hop := range msg.Provenance {
				if hop.NodeID == betrayerNodeID {
					reason = fmt.Sprintf("recommendation provenance includes %s (%s)", betrayerNodeID, hop.Role)
					break
				}
			}
		}
		if reason != "" {
			affectedRecSet[msg.MessageID] = reason
			if msg.TopicID != "" {
				recommendedTopics[msg.TopicID] = true
			}
			for _, ref := range msg.ReferencedIDs {
				recommendedRefIDs[ref] = true
			}
		}
	}

	// 3. Identify and suspend all affected TrustEdges (direct to betrayer OR
	// transitively relying on betrayer in Provenance or EvidenceRefs).
	for _, edge := range e.store.ListTrustEdges() {
		reason := ""
		switch {
		case edge.ToNodeID == betrayerNodeID:
			reason = fmt.Sprintf("direct trust edge to %s on topic %q", betrayerNodeID, edge.TopicScope)
		default:
			for _, hop := range edge.Provenance {
				if hop.NodeID == betrayerNodeID {
					reason = fmt.Sprintf("trust edge to %s relied on %s in provenance (%s)", edge.ToNodeID, betrayerNodeID, hop.Role)
					break
				}
			}
			if reason == "" {
				for _, ref := range edge.EvidenceRefs {
					if ref == betrayerNodeID || affectedSessionSet[ref] != "" || affectedRecSet[ref] != "" {
						reason = fmt.Sprintf("trust edge to %s cited evidence %q tied to %s", edge.ToNodeID, ref, betrayerNodeID)
						break
					}
				}
			}
		}
		if reason == "" {
			continue
		}

		suspended := false
		if !edge.Revoked {
			edge.Revoked = true
			edge.RevokedAt = &now
			edge.RevocationReason = fmt.Sprintf("suspended by blast-radius re-audit of %s: %s", betrayerNodeID, reason)
			edge.UpdatedAt = now
			if err := e.store.SaveTrustEdge(edge); err != nil {
				return report, fmt.Errorf("suspend trust edge %s: %w", edge.EdgeID, err)
			}
			suspended = true
			report.SuspendedTrustEdges = append(report.SuspendedTrustEdges, edge.EdgeID)
		}

		severity := "medium"
		if edge.ToNodeID == betrayerNodeID {
			severity = "high"
		}
		report.ReAuditItems = append(report.ReAuditItems, ReAuditItem{
			Kind:             "trust_edge",
			ID:               edge.EdgeID,
			DependencyReason: reason,
			Severity:         severity,
			Suspended:        suspended,
			SuggestedAction:  fmt.Sprintf("independently re-verify %s on topic %q without %s's endorsement before restoring trust", edge.ToNodeID, edge.TopicScope, betrayerNodeID),
		})
	}

	// 4. Identify and suspend affected AttentionGrants (to betrayer OR targeting
	// sessions/topics recommended by betrayer), EXCEPT PurposeInvestigateRisk
	// grants which are actively needed to investigate the betrayal!
	for _, grant := range e.store.ListAttentionGrants() {
		reason := ""
		switch {
		case grant.GranteeNodeID == betrayerNodeID:
			reason = fmt.Sprintf("attention/resource grant directly to %s", betrayerNodeID)
		case grant.TargetSessionID != "" && (affectedSessionSet[grant.TargetSessionID] != "" || recommendedRefIDs[grant.TargetSessionID]):
			reason = fmt.Sprintf("grant targets session %q tied to %s", grant.TargetSessionID, betrayerNodeID)
		case grant.TargetTopicID != "" && recommendedTopics[grant.TargetTopicID]:
			reason = fmt.Sprintf("grant targets topic %q recommended by %s", grant.TargetTopicID, betrayerNodeID)
		}
		if reason == "" {
			continue
		}

		// Never suspend an active investigation grant!
		if grant.Purpose == model.PurposeInvestigateRisk {
			continue
		}

		suspended := false
		if !grant.Revoked {
			grant.Revoked = true
			grant.RevokedAt = &now
			grant.RevocationReason = fmt.Sprintf("suspended by blast-radius re-audit of %s: %s", betrayerNodeID, reason)
			if err := e.store.SaveAttentionGrant(grant); err != nil {
				return report, fmt.Errorf("suspend attention grant %s: %w", grant.GrantID, err)
			}
			suspended = true
			report.SuspendedAttentionGrants = append(report.SuspendedAttentionGrants, grant.GrantID)
		}

		report.ReAuditItems = append(report.ReAuditItems, ReAuditItem{
			Kind:             "attention_grant",
			ID:               grant.GrantID,
			DependencyReason: reason,
			Severity:         "high",
			Suspended:        suspended,
			SuggestedAction:  "review consumed resources and require independent re-approval before re-granting",
		})
	}

	// 5. Record affected sessions and recommendations in the re-audit list.
	for sessID, reason := range affectedSessionSet {
		report.AffectedSessions = append(report.AffectedSessions, sessID)
		report.ReAuditItems = append(report.ReAuditItems, ReAuditItem{
			Kind:             "session",
			ID:               sessID,
			DependencyReason: reason,
			Severity:         "high",
			Suspended:        false,
			SuggestedAction:  fmt.Sprintf("re-audit session %q deliverables and obtain independent verification", sessID),
		})
	}
	for recID, reason := range affectedRecSet {
		report.AffectedRecommendations = append(report.AffectedRecommendations, recID)
		report.ReAuditItems = append(report.ReAuditItems, ReAuditItem{
			Kind:             "recommendation",
			ID:               recID,
			DependencyReason: reason,
			Severity:         "medium",
			Suspended:        false,
			SuggestedAction:  fmt.Sprintf("re-check recommendation %q for shared-interest conflict and independent evidence", recID),
		})
	}

	sort.Strings(report.SuspendedTrustEdges)
	sort.Strings(report.SuspendedAttentionGrants)
	sort.Strings(report.AffectedSessions)
	sort.Strings(report.AffectedRecommendations)
	sort.Slice(report.ReAuditItems, func(i, j int) bool {
		if report.ReAuditItems[i].Kind != report.ReAuditItems[j].Kind {
			return report.ReAuditItems[i].Kind < report.ReAuditItems[j].Kind
		}
		return report.ReAuditItems[i].ID < report.ReAuditItems[j].ID
	})

	return report, nil
}
