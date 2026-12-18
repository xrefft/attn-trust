package store

import (
	"fmt"
	"sort"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// UniqueMaterialWarning flags a locally stored item that appears to have no
// other known replicas or external pinners and would become hard to recover
// if deleted or if this node goes offline (Spec §13).
type UniqueMaterialWarning struct {
	Kind         string `json:"kind"` // "session" | "root_project" | "challenge" | "message"
	ID           string `json:"id"`
	Title        string `json:"title,omitempty"`
	Reason       string `json:"reason"`
	RecoveryRisk string `json:"recovery_risk"` // "high" | "medium"
}

// PruneOptions controls selective local deletion/pruning (Spec §13).
type PruneOptions struct {
	SessionIDs []string
	ProjectIDs []string
	MessageIDs []string
	TopicID    string
	OlderThan  *time.Time
	// DryRun computes what would be pruned and emits unique-material warnings
	// without deleting anything.
	DryRun bool
	// Force deletes even items flagged as unique/hard-to-recover. When Force is
	// false, unique items are preserved and reported in SkippedUnique + Warnings.
	Force bool
}

// PruneResult reports what was pruned (or would be pruned in DryRun) along with
// warnings about unique materials.
type PruneResult struct {
	PrunedSessions []string                `json:"pruned_sessions,omitempty"`
	PrunedProjects []string                `json:"pruned_projects,omitempty"`
	PrunedMessages []string                `json:"pruned_messages,omitempty"`
	SkippedUnique  []string                `json:"skipped_unique,omitempty"`
	Warnings       []UniqueMaterialWarning `json:"warnings,omitempty"`
	DryRun         bool                    `json:"dry_run"`
}

// CheckUniqueMaterials inspects all locally stored materials and returns
// warnings for items that would become hard to recover if this node goes
// offline (Spec §13).
func (s *NodeStore) CheckUniqueMaterials() []UniqueMaterialWarning {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var warnings []UniqueMaterialWarning
	for _, sess := range s.sessions {
		if w, unique := s.checkUniqueSessionLocked(sess); unique {
			warnings = append(warnings, w)
		}
	}
	for _, proj := range s.rootProjects {
		if w, unique := s.checkUniqueProjectLocked(proj); unique {
			warnings = append(warnings, w)
		}
	}
	for _, ch := range s.challenges {
		if w, unique := s.checkUniqueChallengeLocked(ch); unique {
			warnings = append(warnings, w)
		}
	}

	sort.Slice(warnings, func(i, j int) bool {
		if warnings[i].Kind != warnings[j].Kind {
			return warnings[i].Kind < warnings[j].Kind
		}
		return warnings[i].ID < warnings[j].ID
	})
	return warnings
}

// PruneLocalCopies selectively removes local copies of sessions, root projects,
// and propagation messages. Before deleting, it checks whether each candidate
// is a unique/unreplicated material that would become hard to recover if this
// node goes offline.
//
// If opts.Force is false, unique items are NOT deleted and are listed in
// PruneResult.SkippedUnique with explanations in PruneResult.Warnings.
// If opts.DryRun is true, no mutations occur.
func (s *NodeStore) PruneLocalCopies(opts PruneOptions) (PruneResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res := PruneResult{DryRun: opts.DryRun}

	sessionTargets := make(map[string]bool)
	for _, id := range opts.SessionIDs {
		if _, ok := s.sessions[id]; ok {
			sessionTargets[id] = true
		}
	}
	projectTargets := make(map[string]bool)
	for _, id := range opts.ProjectIDs {
		if _, ok := s.rootProjects[id]; ok {
			projectTargets[id] = true
		}
	}
	messageTargets := make(map[string]bool)
	for _, id := range opts.MessageIDs {
		if _, ok := s.messages[id]; ok {
			messageTargets[id] = true
		}
	}

	if opts.TopicID != "" || opts.OlderThan != nil {
		for id, sess := range s.sessions {
			if matchesTopicAndAge(sess.TopicID, sess.StartedAt, opts.TopicID, opts.OlderThan) {
				sessionTargets[id] = true
			}
		}
		for id, msg := range s.messages {
			if matchesTopicAndAge(msg.TopicID, msg.CreatedAt, opts.TopicID, opts.OlderThan) {
				messageTargets[id] = true
			}
		}
	}

	// Deterministic ordering for pruning and warnings.
	sortedSessionIDs := sortedKeys(sessionTargets)
	for _, id := range sortedSessionIDs {
		sess := s.sessions[id]
		if w, unique := s.checkUniqueSessionLocked(sess); unique {
			res.Warnings = append(res.Warnings, w)
			if !opts.Force {
				res.SkippedUnique = append(res.SkippedUnique, "session:"+id)
				continue
			}
		}
		res.PrunedSessions = append(res.PrunedSessions, id)
		if !opts.DryRun {
			if err := s.appendJournalLocked("session", "delete", id, nil); err != nil {
				return res, err
			}
			s.deleteSessionLocked(id)
		}
	}

	sortedProjectIDs := sortedKeys(projectTargets)
	for _, id := range sortedProjectIDs {
		proj := s.rootProjects[id]
		if w, unique := s.checkUniqueProjectLocked(proj); unique {
			res.Warnings = append(res.Warnings, w)
			if !opts.Force {
				res.SkippedUnique = append(res.SkippedUnique, "root_project:"+id)
				continue
			}
		}
		res.PrunedProjects = append(res.PrunedProjects, id)
		if !opts.DryRun {
			if err := s.appendJournalLocked("root_project", "delete", id, nil); err != nil {
				return res, err
			}
			delete(s.rootProjects, id)
			delete(s.branchesByProject, id)
		}
	}

	sortedMessageIDs := sortedKeys(messageTargets)
	for _, id := range sortedMessageIDs {
		msg := s.messages[id]
		if w, unique := s.checkUniqueMessageLocked(msg); unique {
			res.Warnings = append(res.Warnings, w)
			if !opts.Force {
				res.SkippedUnique = append(res.SkippedUnique, "message:"+id)
				continue
			}
		}
		res.PrunedMessages = append(res.PrunedMessages, id)
		if !opts.DryRun {
			if err := s.appendJournalLocked("message", "delete", id, nil); err != nil {
				return res, err
			}
			s.deleteMessageLocked(id)
		}
	}

	return res, nil
}

func (s *NodeStore) checkUniqueSessionLocked(sess model.Session) (UniqueMaterialWarning, bool) {
	// Private local sessions exist nowhere else by definition.
	if sess.PrivacyEnvelope.Visibility == model.VisibilityPrivateLocal {
		return UniqueMaterialWarning{
			Kind:         "session",
			ID:           sess.SessionID,
			Title:        sess.Title,
			Reason:       "private_local session has no external replicas; deleting or going offline makes it unrecoverable",
			RecoveryRisk: "high",
		}, true
	}

	// Check if any external peer has accepted, referenced, or forked this session.
	hasExternalReplica := false
	for _, acc := range sess.AcceptanceRecords {
		if acc.AcceptorNodeID != "" && acc.AcceptorNodeID != s.nodeID {
			hasExternalReplica = true
			break
		}
	}
	if !hasExternalReplica {
		for _, childID := range s.sessionsByParent[sess.SessionID] {
			if child, ok := s.sessions[childID]; ok && child.DeclaredNodeID != s.nodeID {
				hasExternalReplica = true
				break
			}
		}
	}
	if !hasExternalReplica {
		for _, msg := range s.messages {
			if msg.SenderNodeID != s.nodeID {
				for _, ref := range msg.ReferencedIDs {
					if ref == sess.SessionID {
						hasExternalReplica = true
						break
					}
				}
			}
			if hasExternalReplica {
				break
			}
		}
	}

	if !hasExternalReplica && sess.DeclaredNodeID == s.nodeID {
		return UniqueMaterialWarning{
			Kind:         "session",
			ID:           sess.SessionID,
			Title:        sess.Title,
			Reason:       "authored locally with no known external acceptances, forks, or peer replicas; hard to recover if deleted or offline",
			RecoveryRisk: "high",
		}, true
	}
	return UniqueMaterialWarning{}, false
}

func (s *NodeStore) checkUniqueProjectLocked(proj model.RootProject) (UniqueMaterialWarning, bool) {
	externalPinners := 0
	for _, pinner := range proj.PinnedByNodeIDs {
		if pinner != "" && pinner != s.nodeID {
			externalPinners++
		}
	}
	externalBranches := 0
	for _, br := range s.branchesByProject[proj.ProjectID] {
		if br.MaintainerNodeID != "" && br.MaintainerNodeID != s.nodeID {
			externalBranches++
		}
	}
	if externalPinners == 0 && externalBranches == 0 {
		return UniqueMaterialWarning{
			Kind:         "root_project",
			ID:           proj.ProjectID,
			Title:        proj.Title,
			Reason:       fmt.Sprintf("root project %q has 0 known external pinners or branches; removing local copy risks permanent loss if founder is offline", proj.ProjectID),
			RecoveryRisk: "high",
		}, true
	}
	return UniqueMaterialWarning{}, false
}

func (s *NodeStore) checkUniqueChallengeLocked(ch model.Challenge) (UniqueMaterialWarning, bool) {
	if ch.ChallengerNodeID == s.nodeID && len(ch.Replies) == 0 && len(ch.CounterChallenges) == 0 {
		return UniqueMaterialWarning{
			Kind:         "challenge",
			ID:           ch.ChallengeID,
			Title:        ch.ChallengedPremise,
			Reason:       "locally filed challenge has no external replies or known relays; offline node could make objection unavailable",
			RecoveryRisk: "medium",
		}, true
	}
	return UniqueMaterialWarning{}, false
}

func (s *NodeStore) checkUniqueMessageLocked(msg model.PropagationMessage) (UniqueMaterialWarning, bool) {
	if msg.Kind == model.MsgChallenge || msg.Kind == model.MsgCorrection {
		if msg.SenderNodeID == s.nodeID && len(msg.RecipientNodeIDs) == 0 {
			return UniqueMaterialWarning{
				Kind:         "message",
				ID:           msg.MessageID,
				Title:        msg.PayloadSummary,
				Reason:       "unpropagated challenge/correction message has no known recipients",
				RecoveryRisk: "medium",
			}, true
		}
	}
	return UniqueMaterialWarning{}, false
}

func matchesTopicAndAge(itemTopic string, ts time.Time, filterTopic string, olderThan *time.Time) bool {
	if filterTopic != "" && itemTopic != filterTopic {
		return false
	}
	if olderThan != nil && !ts.Before(*olderThan) {
		return false
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
