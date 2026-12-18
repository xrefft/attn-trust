package store

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// BundleVersion identifies the portable reputation bundle schema version.
const BundleVersion = "attn-trust/portable-bundle/v1"

// ExportOptions configures what a node includes when exporting its portable
// reputation bundle to present to a stranger or carry across communities (Spec §3).
type ExportOptions struct {
	// SubjectNodeID defaults to the store's own NodeID when empty.
	SubjectNodeID string
	// IncludePrivateTopics includes VisibilityPrivateLocal topics (default false).
	IncludePrivateTopics bool
	// IncludePrivateSessions includes VisibilityPrivateLocal sessions (default false).
	IncludePrivateSessions bool
}

// PortableBundle is a self-contained, content-digested package of a node's
// signed work history, evaluations, disputes, and revisions (Spec §3).
type PortableBundle struct {
	BundleVersion   string                 `json:"bundle_version"`
	ExportedAt      time.Time              `json:"exported_at"`
	SubjectNodeID   string                 `json:"subject_node_id"`
	Identity        *model.NodeIdentity    `json:"identity,omitempty"`
	Sessions        []model.Session        `json:"sessions,omitempty"`
	Topics          []model.Topic          `json:"topics,omitempty"`
	TrustEdges      []model.TrustEdge      `json:"trust_edges,omitempty"`
	Challenges      []model.Challenge      `json:"challenges,omitempty"`
	RootProjects    []model.RootProject    `json:"root_projects,omitempty"`
	AttentionGrants []model.AttentionGrant `json:"attention_grants,omitempty"`
	ContentDigest   string                 `json:"content_digest"` // SHA-384 hex
}

// ImportReport summarizes what a stranger's NodeStore imported from a
// PortableBundle and what was skipped to preserve local sovereignty.
type ImportReport struct {
	SubjectNodeID         string   `json:"subject_node_id"`
	ImportedIdentity      bool     `json:"imported_identity"`
	ImportedSessions      int      `json:"imported_sessions"`
	ImportedTopics        int      `json:"imported_topics"`
	ImportedTrustEdges    int      `json:"imported_trust_edges"`
	SkippedSelfTrustEdges int      `json:"skipped_self_trust_edges"`
	ImportedChallenges    int      `json:"imported_challenges"`
	ImportedRootProjects  int      `json:"imported_root_projects"`
	ImportedGrants        int      `json:"imported_grants"`
	Notes                 []string `json:"notes,omitempty"`
}

// ExportPortableBundle exports the subject node's signed work history,
// evaluations, disputes/challenges, revisions, and root projects so it can
// leave a platform/community and present its record to a stranger (Spec §3).
func (s *NodeStore) ExportPortableBundle(opts ExportOptions) (*PortableBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	subject := opts.SubjectNodeID
	if subject == "" {
		subject = s.nodeID
	}

	bundle := &PortableBundle{
		BundleVersion: BundleVersion,
		ExportedAt:    time.Now().UTC(),
		SubjectNodeID: subject,
	}

	if id, ok := s.identities[subject]; ok {
		cp := id
		bundle.Identity = &cp
	}

	// Collect all sessions involving the subject (declared by subject, or where
	// subject holds a RoleClaim or AcceptanceRecord), preserving version history.
	includedSessionIDs := make(map[string]bool)
	for sessID, versions := range s.sessionVersions {
		latest, ok := s.sessions[sessID]
		if !ok {
			continue
		}
		if !sessionInvolvesNode(latest, subject) {
			continue
		}
		if !opts.IncludePrivateSessions && latest.PrivacyEnvelope.Visibility == model.VisibilityPrivateLocal {
			continue
		}
		includedSessionIDs[sessID] = true
		for _, v := range versions {
			if !opts.IncludePrivateSessions && v.PrivacyEnvelope.Visibility == model.VisibilityPrivateLocal {
				continue
			}
			bundle.Sessions = append(bundle.Sessions, v)
		}
	}
	sort.Slice(bundle.Sessions, func(i, j int) bool {
		if bundle.Sessions[i].SessionID != bundle.Sessions[j].SessionID {
			return bundle.Sessions[i].SessionID < bundle.Sessions[j].SessionID
		}
		return bundle.Sessions[i].StartedAt.Before(bundle.Sessions[j].StartedAt)
	})

	// Collect topics owned by the subject.
	for _, t := range s.topics {
		if t.OwnerNodeID != subject {
			continue
		}
		if !opts.IncludePrivateTopics && t.Visibility == model.VisibilityPrivateLocal {
			continue
		}
		bundle.Topics = append(bundle.Topics, t)
	}
	sort.Slice(bundle.Topics, func(i, j int) bool { return bundle.Topics[i].TopicID < bundle.Topics[j].TopicID })

	// Collect TrustEdges evaluating the subject or issued by the subject.
	for _, e := range s.trustEdges {
		if e.ToNodeID == subject || e.FromNodeID == subject {
			bundle.TrustEdges = append(bundle.TrustEdges, e)
		}
	}
	sort.Slice(bundle.TrustEdges, func(i, j int) bool { return bundle.TrustEdges[i].EdgeID < bundle.TrustEdges[j].EdgeID })

	// Collect RootProjects founded by, pinned by, or branched by the subject.
	includedProjectIDs := make(map[string]bool)
	for _, p := range s.rootProjects {
		if projectInvolvesNode(p, subject) {
			includedProjectIDs[p.ProjectID] = true
			bundle.RootProjects = append(bundle.RootProjects, p)
		}
	}
	sort.Slice(bundle.RootProjects, func(i, j int) bool { return bundle.RootProjects[i].ProjectID < bundle.RootProjects[j].ProjectID })

	// Collect Challenges filed by subject OR targeting subject's sessions/claims/projects
	// so strangers see BOTH praise and disputes/revisions (Spec §3, §5).
	includedClaimIDs := make(map[string]bool)
	for _, sess := range bundle.Sessions {
		for _, cl := range sess.Claims {
			includedClaimIDs[cl.ID] = true
		}
	}
	includedChallengeIDs := make(map[string]bool)
	for _, ch := range s.challenges {
		if ch.ChallengerNodeID == subject ||
			includedSessionIDs[ch.TargetID] ||
			includedClaimIDs[ch.TargetID] ||
			includedProjectIDs[ch.TargetID] {
			includedChallengeIDs[ch.ChallengeID] = true
			bundle.Challenges = append(bundle.Challenges, ch)
		}
	}
	// Also include counter-challenges targeting any included challenge.
	for _, ch := range s.challenges {
		if !includedChallengeIDs[ch.ChallengeID] && includedChallengeIDs[ch.TargetID] {
			includedChallengeIDs[ch.ChallengeID] = true
			bundle.Challenges = append(bundle.Challenges, ch)
		}
	}
	sort.Slice(bundle.Challenges, func(i, j int) bool { return bundle.Challenges[i].ChallengeID < bundle.Challenges[j].ChallengeID })

	// Collect AttentionGrants involving the subject.
	for _, g := range s.attentionGrants {
		if g.GrantorNodeID == subject || g.GranteeNodeID == subject {
			bundle.AttentionGrants = append(bundle.AttentionGrants, g)
		}
	}
	sort.Slice(bundle.AttentionGrants, func(i, j int) bool { return bundle.AttentionGrants[i].GrantID < bundle.AttentionGrants[j].GrantID })

	digest, err := computeBundleDigest(bundle)
	if err != nil {
		return nil, fmt.Errorf("compute bundle digest: %w", err)
	}
	bundle.ContentDigest = digest
	return bundle, nil
}

// ImportPortableBundle verifies integrity and imports a peer's PortableBundle
// into this node's sovereign local store.
//
// Sovereignty guarantees:
//   - Never overwrites the receiving node's own NodeIdentity.
//   - Never imports TrustEdges claiming FromNodeID == this node (so a stranger
//     cannot forge self-trust; this node's own subjective trust starts at 0.0).
//   - Preserves all disputes, challenges, replies, and revisions.
func (s *NodeStore) ImportPortableBundle(bundle *PortableBundle) (*ImportReport, error) {
	if bundle == nil {
		return nil, errors.New("bundle is nil")
	}
	if bundle.SubjectNodeID == "" {
		return nil, errors.New("bundle requires subject_node_id")
	}
	if bundle.ContentDigest != "" {
		expected, err := computeBundleDigest(bundle)
		if err != nil {
			return nil, fmt.Errorf("verify bundle digest: %w", err)
		}
		if expected != bundle.ContentDigest {
			return nil, fmt.Errorf("bundle content digest mismatch: got %s, expected %s", bundle.ContentDigest, expected)
		}
	}

	report := &ImportReport{
		SubjectNodeID: bundle.SubjectNodeID,
	}

	if bundle.Identity != nil {
		if bundle.Identity.NodeID == s.nodeID {
			report.Notes = append(report.Notes, "skipped identity matching local node_id to preserve self-sovereignty")
		} else {
			if err := s.SaveIdentity(*bundle.Identity); err != nil {
				return report, fmt.Errorf("import identity: %w", err)
			}
			report.ImportedIdentity = true
		}
	}

	for _, sess := range bundle.Sessions {
		if err := s.SaveSession(sess); err != nil {
			return report, fmt.Errorf("import session %s: %w", sess.SessionID, err)
		}
		report.ImportedSessions++
	}

	for _, t := range bundle.Topics {
		if err := s.SaveTopic(t); err != nil {
			return report, fmt.Errorf("import topic %s: %w", t.TopicID, err)
		}
		report.ImportedTopics++
	}

	for _, e := range bundle.TrustEdges {
		if e.FromNodeID == s.nodeID {
			report.SkippedSelfTrustEdges++
			report.Notes = append(report.Notes, fmt.Sprintf("skipped forged/self TrustEdge %s with from_node_id=%s", e.EdgeID, s.nodeID))
			continue
		}
		if err := s.SaveTrustEdge(e); err != nil {
			return report, fmt.Errorf("import trust edge %s: %w", e.EdgeID, err)
		}
		report.ImportedTrustEdges++
	}

	for _, p := range bundle.RootProjects {
		if err := s.SaveRootProject(p); err != nil {
			return report, fmt.Errorf("import root project %s: %w", p.ProjectID, err)
		}
		report.ImportedRootProjects++
	}

	for _, ch := range bundle.Challenges {
		if err := s.SaveChallenge(ch); err != nil {
			return report, fmt.Errorf("import challenge %s: %w", ch.ChallengeID, err)
		}
		report.ImportedChallenges++
	}

	for _, g := range bundle.AttentionGrants {
		if g.GrantorNodeID == s.nodeID {
			report.Notes = append(report.Notes, fmt.Sprintf("skipped self-issued AttentionGrant %s", g.GrantID))
			continue
		}
		if err := s.SaveAttentionGrant(g); err != nil {
			return report, fmt.Errorf("import attention grant %s: %w", g.GrantID, err)
		}
		report.ImportedGrants++
	}

	return report, nil
}

func computeBundleDigest(bundle *PortableBundle) (string, error) {
	cp := *bundle
	cp.ContentDigest = ""
	raw, err := json.Marshal(cp)
	if err != nil {
		return "", err
	}
	sum := sha512.Sum384(raw)
	return hex.EncodeToString(sum[:]), nil
}

func sessionInvolvesNode(sess model.Session, nodeID string) bool {
	if sess.DeclaredNodeID == nodeID {
		return true
	}
	for _, rc := range sess.RoleClaims {
		if rc.NodeID == nodeID {
			return true
		}
	}
	for _, acc := range sess.AcceptanceRecords {
		if acc.AcceptorNodeID == nodeID {
			return true
		}
	}
	return false
}

func projectInvolvesNode(p model.RootProject, nodeID string) bool {
	if p.FounderNodeID == nodeID {
		return true
	}
	for _, pin := range p.PinnedByNodeIDs {
		if pin == nodeID {
			return true
		}
	}
	for _, br := range p.Branches {
		if br.MaintainerNodeID == nodeID {
			return true
		}
	}
	return false
}
