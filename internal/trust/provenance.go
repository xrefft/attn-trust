package trust

import (
	"fmt"
	"sort"

	"github.com/xrefft/attn-trust/internal/model"
)

// ConflictFlag records a shared-interest or conflict-of-interest warning
// discovered while tracing provenance hops (Spec §6, §15).
type ConflictFlag struct {
	EdgeOrMessageID string `json:"edge_or_message_id"`
	NodeID          string `json:"node_id"`
	Note            string `json:"note"`
}

// ProvenanceReport summarizes who originated a claim/recommendation, who
// directly verified original materials, who merely relayed/forwarded it, and
// whether shared-interest conflicts exist (Spec §6).
type ProvenanceReport struct {
	TotalItems               int            `json:"total_items"`
	TotalHops                int            `json:"total_hops"`
	TotalRelayHops           int            `json:"total_relay_hops"`
	OriginNodeIDs            []string       `json:"origin_node_ids"`
	IndependentOriginCount   int            `json:"independent_origin_count"`
	SingleOriginCollapsed    bool           `json:"single_origin_collapsed"`
	DirectVerifiers          []string       `json:"direct_verifiers,omitempty"`
	RelayersOnly             []string       `json:"relayers_only,omitempty"`
	ConflictOfInterestFlags  []ConflictFlag `json:"conflict_of_interest_flags,omitempty"`
	AcceptsEvidenceOnlyCount int            `json:"accepts_evidence_only_count,omitempty"`
	Summary                  string         `json:"summary"`
}

// TraceProvenance walks the ProvenanceHops across a set of TrustEdges to:
//  1. Identify the true origin(s) — proving that 1,000 or 10,000 relays still
//     collapse to a single origin when they trace back to the same source.
//  2. Separate nodes that directly verified original material from nodes that
//     only relayed/forwarded/recommended without verification.
//  3. Flag every shared-interest or conflict-of-interest disclosure.
func TraceProvenance(edges []model.TrustEdge) ProvenanceReport {
	report := ProvenanceReport{
		TotalItems: len(edges),
	}
	if len(edges) == 0 {
		report.Summary = "no trust edges to trace"
		return report
	}

	origins := make(map[string]bool)
	directVerifiers := make(map[string]bool)
	relayers := make(map[string]bool)

	for _, edge := range edges {
		if edge.AcceptsEvidenceNotConclusion {
			report.AcceptsEvidenceOnlyCount++
		}
		if edge.ConflictOfInterestNote != "" {
			report.ConflictOfInterestFlags = append(report.ConflictOfInterestFlags, ConflictFlag{
				EdgeOrMessageID: edge.EdgeID,
				NodeID:          edge.FromNodeID,
				Note:            edge.ConflictOfInterestNote,
			})
		}

		edgeHasExplicitOrigin := false
		for _, hop := range edge.Provenance {
			report.TotalHops++
			if hop.Role == model.ProvenanceOrigin {
				origins[hop.NodeID] = true
				edgeHasExplicitOrigin = true
			}
			if hop.Role == model.ProvenanceDirectVerifier || (hop.VerifiedOriginal && hop.Role != model.ProvenanceOrigin) {
				directVerifiers[hop.NodeID] = true
			} else if hop.Role == model.ProvenanceRelay || hop.Role == model.ProvenanceRecommender {
				report.TotalRelayHops++
				relayers[hop.NodeID] = true
			}
			if hop.SharedInterestWithTarget {
				note := hop.SharedInterestNote
				if note == "" {
					note = "shared interest with target declared on provenance hop"
				}
				report.ConflictOfInterestFlags = append(report.ConflictOfInterestFlags, ConflictFlag{
					EdgeOrMessageID: edge.EdgeID,
					NodeID:          hop.NodeID,
					Note:            note,
				})
			}
		}

		// If no hop explicitly marked Role == ProvenanceOrigin, treat the earliest
		// hop (or the edge's FromNodeID if Provenance is empty) as the origin.
		if !edgeHasExplicitOrigin {
			if len(edge.Provenance) > 0 {
				origins[edge.Provenance[0].NodeID] = true
			} else if edge.FromNodeID != "" {
				origins[edge.FromNodeID] = true
			}
		}
	}

	return finalizeProvenanceReport(report, origins, directVerifiers, relayers)
}

// TraceMessageProvenance performs the same single-origin collapse, direct
// verifier separation, and conflict-of-interest analysis over a slice of
// PropagationMessages (e.g., 1,000 forwarded copies of one original message).
func TraceMessageProvenance(msgs []model.PropagationMessage) ProvenanceReport {
	report := ProvenanceReport{
		TotalItems: len(msgs),
	}
	if len(msgs) == 0 {
		report.Summary = "no messages to trace"
		return report
	}

	origins := make(map[string]bool)
	directVerifiers := make(map[string]bool)
	relayers := make(map[string]bool)

	for _, msg := range msgs {
		if msg.OriginNodeID != "" {
			origins[msg.OriginNodeID] = true
		}
		if msg.Kind == model.MsgForward || msg.Kind == model.MsgRecommendation {
			if msg.SenderNodeID != "" && msg.SenderNodeID != msg.OriginNodeID {
				relayers[msg.SenderNodeID] = true
			}
		}

		hasExplicitOrigin := msg.OriginNodeID != ""
		for _, hop := range msg.Provenance {
			report.TotalHops++
			if hop.Role == model.ProvenanceOrigin {
				origins[hop.NodeID] = true
				hasExplicitOrigin = true
			}
			if hop.Role == model.ProvenanceDirectVerifier || (hop.VerifiedOriginal && hop.Role != model.ProvenanceOrigin) {
				directVerifiers[hop.NodeID] = true
			} else if hop.Role == model.ProvenanceRelay || hop.Role == model.ProvenanceRecommender {
				report.TotalRelayHops++
				relayers[hop.NodeID] = true
			}
			if hop.SharedInterestWithTarget {
				note := hop.SharedInterestNote
				if note == "" {
					note = "shared interest with target declared on provenance hop"
				}
				report.ConflictOfInterestFlags = append(report.ConflictOfInterestFlags, ConflictFlag{
					EdgeOrMessageID: msg.MessageID,
					NodeID:          hop.NodeID,
					Note:            note,
				})
			}
		}
		if !hasExplicitOrigin && msg.SenderNodeID != "" {
			origins[msg.SenderNodeID] = true
		}
	}

	return finalizeProvenanceReport(report, origins, directVerifiers, relayers)
}

func finalizeProvenanceReport(
	report ProvenanceReport,
	origins map[string]bool,
	directVerifiers map[string]bool,
	relayers map[string]bool,
) ProvenanceReport {
	// A node that directly verified original material is NOT merely a relayer.
	for nodeID := range directVerifiers {
		delete(relayers, nodeID)
	}
	for nodeID := range origins {
		delete(relayers, nodeID)
	}

	report.OriginNodeIDs = mapKeysSorted(origins)
	report.DirectVerifiers = mapKeysSorted(directVerifiers)
	report.RelayersOnly = mapKeysSorted(relayers)
	report.IndependentOriginCount = len(report.OriginNodeIDs)
	report.SingleOriginCollapsed = report.IndependentOriginCount == 1 && (report.TotalRelayHops > 0 || report.TotalItems > 1)

	if report.SingleOriginCollapsed {
		report.Summary = fmt.Sprintf(
			"%d items (%d relay hops) collapsed to 1 single origin (%s); %d direct verifier(s), %d relay-only node(s), %d conflict flag(s)",
			report.TotalItems,
			report.TotalRelayHops,
			report.OriginNodeIDs[0],
			len(report.DirectVerifiers),
			len(report.RelayersOnly),
			len(report.ConflictOfInterestFlags),
		)
	} else {
		report.Summary = fmt.Sprintf(
			"%d items traced to %d independent origin(s); %d direct verifier(s), %d relay-only node(s), %d conflict flag(s)",
			report.TotalItems,
			report.IndependentOriginCount,
			len(report.DirectVerifiers),
			len(report.RelayersOnly),
			len(report.ConflictOfInterestFlags),
		)
	}
	return report
}

func mapKeysSorted(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
