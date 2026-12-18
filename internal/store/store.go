// Package store implements sovereign, per-node local storage for the
// Attention-as-Trust network.
//
// Design invariants (per docs/SPEC_ZH.md §3, §5, §6, §10, §13):
//   - Zero shared central database: each node owns an isolated directory
//     (<baseDir>/<nodeID>/journal.jsonl) or runs in fast in-memory mode when
//     baseDir == "".
//   - Challenges are indexed by TargetID independently of the target author so
//     objections remain discoverable beside any claim/session even if the author
//     refuses to include them.
//   - Sessions retain full version history and idea-lineage indexes
//     (OriginSessionID and ParentSessionID).
//
// Zero external dependencies: uses only the Go standard library.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// ResourceAllocationRecord stores a recorded resource allocation with context
// so nodes can audit what was spent, for whom, and what reusable work was saved.
type ResourceAllocationRecord struct {
	RecordID          string                   `json:"record_id"`
	NodeID            string                   `json:"node_id"`
	GrantID           string                   `json:"grant_id,omitempty"`
	TargetNodeID      string                   `json:"target_node_id,omitempty"`
	TargetSessionID   string                   `json:"target_session_id,omitempty"`
	Purpose           model.AttentionPurpose   `json:"purpose,omitempty"`
	Allocation        model.ResourceAllocation `json:"allocation"`
	OutcomeSummary    string                   `json:"outcome_summary,omitempty"`
	ReusableWorkSaved string                   `json:"reusable_work_saved,omitempty"`
	RecordedAt        time.Time                `json:"recorded_at"`
}

// journalEntry is one line in the append-only JSONL persistence log.
type journalEntry struct {
	Kind      string          `json:"kind"`
	Op        string          `json:"op"` // "put" | "delete" | "reply" | "branch"
	ID        string          `json:"id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data,omitempty"`
}

type replyPayload struct {
	ChallengeID string               `json:"challenge_id"`
	Reply       model.ChallengeReply `json:"reply"`
}

type branchPayload struct {
	ProjectID string              `json:"project_id"`
	Branch    model.ProjectBranch `json:"branch"`
}

// NodeStore is a thread-safe, sovereign per-node local store with in-memory
// indexes and optional append-only JSONL persistence.
type NodeStore struct {
	mu          sync.RWMutex
	nodeID      string
	dir         string
	journalPath string

	identities          map[string]model.NodeIdentity
	sessions            map[string]model.Session
	sessionVersions     map[string][]model.Session
	sessionsByOrigin    map[string][]string
	sessionsByParent    map[string][]string
	topics              map[string]model.Topic
	trustEdges          map[string]model.TrustEdge
	challenges          map[string]model.Challenge
	challengesByTarget  map[string][]string
	rootProjects        map[string]model.RootProject
	branchesByProject   map[string]map[string]model.ProjectBranch
	messages            map[string]model.PropagationMessage
	messagesByOrigin    map[string][]string
	attentionGrants     map[string]model.AttentionGrant
	resourceBudgets     map[string]model.ResourceBudget
	resourceAllocations []ResourceAllocationRecord
}

// NewNodeStore opens or creates an isolated per-node store under
// <baseDir>/<nodeID>/. When baseDir == "", the store operates purely in memory.
func NewNodeStore(baseDir, nodeID string) (*NodeStore, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("nodeID is required")
	}

	s := &NodeStore{
		nodeID:             nodeID,
		identities:         make(map[string]model.NodeIdentity),
		sessions:           make(map[string]model.Session),
		sessionVersions:    make(map[string][]model.Session),
		sessionsByOrigin:   make(map[string][]string),
		sessionsByParent:   make(map[string][]string),
		topics:             make(map[string]model.Topic),
		trustEdges:         make(map[string]model.TrustEdge),
		challenges:         make(map[string]model.Challenge),
		challengesByTarget: make(map[string][]string),
		rootProjects:       make(map[string]model.RootProject),
		branchesByProject:  make(map[string]map[string]model.ProjectBranch),
		messages:           make(map[string]model.PropagationMessage),
		messagesByOrigin:   make(map[string][]string),
		attentionGrants:    make(map[string]model.AttentionGrant),
		resourceBudgets:    make(map[string]model.ResourceBudget),
	}

	if baseDir != "" {
		dir := filepath.Join(baseDir, sanitizeNodeID(nodeID))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create node store dir: %w", err)
		}
		s.dir = dir
		s.journalPath = filepath.Join(dir, "journal.jsonl")
		if err := s.replayJournal(); err != nil {
			return nil, fmt.Errorf("replay journal: %w", err)
		}
	}

	return s, nil
}

// NodeID returns the owning node's identifier.
func (s *NodeStore) NodeID() string {
	return s.nodeID
}

// Dir returns the isolated directory path for this node, or "" in memory mode.
func (s *NodeStore) Dir() string {
	return s.dir
}

// Close is a lifecycle hook; the store does not hold persistent open file
// descriptors between writes, making cleanup safe across platforms.
func (s *NodeStore) Close() error {
	return nil
}

func sanitizeNodeID(nodeID string) string {
	replacer := strings.NewReplacer(
		"/", "_",
		"\\", "_",
		":", "_",
		"*", "_",
		"?", "_",
		"\"", "_",
		"<", "_",
		">", "_",
		"|", "_",
		"..", "_",
	)
	out := replacer.Replace(strings.TrimSpace(nodeID))
	if out == "" {
		return "node"
	}
	return out
}

func (s *NodeStore) appendJournalLocked(kind, op, id string, payload any) error {
	if s.journalPath == "" {
		return nil
	}
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal journal payload: %w", err)
		}
		raw = b
	}
	entry := journalEntry{
		Kind:      kind,
		Op:        op,
		ID:        id,
		Timestamp: time.Now().UTC(),
		Data:      raw,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal journal entry: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(s.journalPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open journal: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write journal: %w", err)
	}
	return nil
}

func (s *NodeStore) replayJournal() error {
	f, err := os.Open(s.journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow up to 16MB per JSONL record for large sessions/bundles.
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var entry journalEntry
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			return fmt.Errorf("journal line %d: %w", lineNum, err)
		}
		if err := s.applyEntryLocked(entry); err != nil {
			return fmt.Errorf("apply journal line %d: %w", lineNum, err)
		}
	}
	return scanner.Err()
}

func (s *NodeStore) applyEntryLocked(entry journalEntry) error {
	switch entry.Kind {
	case "identity":
		var id model.NodeIdentity
		if err := json.Unmarshal(entry.Data, &id); err != nil {
			return err
		}
		s.identities[id.NodeID] = id
	case "session":
		if entry.Op == "delete" {
			s.deleteSessionLocked(entry.ID)
			return nil
		}
		var sess model.Session
		if err := json.Unmarshal(entry.Data, &sess); err != nil {
			return err
		}
		s.putSessionLocked(sess)
	case "topic":
		var t model.Topic
		if err := json.Unmarshal(entry.Data, &t); err != nil {
			return err
		}
		s.topics[t.TopicID] = t
	case "trust_edge":
		var e model.TrustEdge
		if err := json.Unmarshal(entry.Data, &e); err != nil {
			return err
		}
		s.trustEdges[e.EdgeID] = e
	case "challenge":
		if entry.Op == "reply" {
			var rp replyPayload
			if err := json.Unmarshal(entry.Data, &rp); err != nil {
				return err
			}
			s.addChallengeReplyLocked(rp.ChallengeID, rp.Reply)
			return nil
		}
		var c model.Challenge
		if err := json.Unmarshal(entry.Data, &c); err != nil {
			return err
		}
		s.putChallengeLocked(c)
	case "root_project":
		if entry.Op == "delete" {
			delete(s.rootProjects, entry.ID)
			delete(s.branchesByProject, entry.ID)
			return nil
		}
		if entry.Op == "branch" {
			var bp branchPayload
			if err := json.Unmarshal(entry.Data, &bp); err != nil {
				return err
			}
			s.addProjectBranchLocked(bp.ProjectID, bp.Branch)
			return nil
		}
		var p model.RootProject
		if err := json.Unmarshal(entry.Data, &p); err != nil {
			return err
		}
		s.putRootProjectLocked(p)
	case "message":
		if entry.Op == "delete" {
			s.deleteMessageLocked(entry.ID)
			return nil
		}
		var m model.PropagationMessage
		if err := json.Unmarshal(entry.Data, &m); err != nil {
			return err
		}
		s.putMessageLocked(m)
	case "attention_grant":
		var g model.AttentionGrant
		if err := json.Unmarshal(entry.Data, &g); err != nil {
			return err
		}
		s.attentionGrants[g.GrantID] = g
	case "resource_budget":
		var b model.ResourceBudget
		if err := json.Unmarshal(entry.Data, &b); err != nil {
			return err
		}
		s.resourceBudgets[b.NodeID] = b
	case "resource_allocation":
		var rec ResourceAllocationRecord
		if err := json.Unmarshal(entry.Data, &rec); err != nil {
			return err
		}
		s.resourceAllocations = append(s.resourceAllocations, rec)
	}
	return nil
}

// ============================================================================
// Identities
// ============================================================================

// SaveIdentity stores a node's own identity or a known peer's identity.
func (s *NodeStore) SaveIdentity(id model.NodeIdentity) error {
	if id.NodeID == "" {
		return errors.New("identity requires node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("identity", "put", id.NodeID, id); err != nil {
		return err
	}
	s.identities[id.NodeID] = id
	return nil
}

// GetIdentity retrieves a stored identity by nodeID.
func (s *NodeStore) GetIdentity(nodeID string) (model.NodeIdentity, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.identities[nodeID]
	return id, ok
}

// GetSelfIdentity retrieves the owning node's own identity.
func (s *NodeStore) GetSelfIdentity() (model.NodeIdentity, bool) {
	return s.GetIdentity(s.nodeID)
}

// ListIdentities returns all stored identities sorted by NodeID.
func (s *NodeStore) ListIdentities() []model.NodeIdentity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.NodeIdentity, 0, len(s.identities))
	for _, id := range s.identities {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ============================================================================
// Sessions (with version history & lineage)
// ============================================================================

// SaveSession validates and stores a Session, preserving its version history
// and indexing its OriginSessionID and ParentSessionID lineage.
func (s *NodeStore) SaveSession(sess model.Session) error {
	if err := sess.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("session", "put", sess.SessionID, sess); err != nil {
		return err
	}
	s.putSessionLocked(sess)
	return nil
}

func (s *NodeStore) putSessionLocked(sess model.Session) {
	s.sessions[sess.SessionID] = sess

	// Maintain version history: replace if identical VersionHash already exists, else append.
	history := s.sessionVersions[sess.SessionID]
	replaced := false
	if sess.VersionHash != "" {
		for i, existing := range history {
			if existing.VersionHash == sess.VersionHash {
				history[i] = sess
				replaced = true
				break
			}
		}
	}
	if !replaced {
		history = append(history, sess)
	}
	s.sessionVersions[sess.SessionID] = history

	// Index by OriginSessionID and ParentSessionID.
	if sess.OriginSessionID != "" {
		s.sessionsByOrigin[sess.OriginSessionID] = appendUnique(s.sessionsByOrigin[sess.OriginSessionID], sess.SessionID)
	}
	if sess.ParentSessionID != "" {
		s.sessionsByParent[sess.ParentSessionID] = appendUnique(s.sessionsByParent[sess.ParentSessionID], sess.SessionID)
	}
}

func (s *NodeStore) deleteSessionLocked(sessionID string) {
	sess, ok := s.sessions[sessionID]
	if !ok {
		return
	}
	delete(s.sessions, sessionID)
	delete(s.sessionVersions, sessionID)
	if sess.OriginSessionID != "" {
		s.sessionsByOrigin[sess.OriginSessionID] = removeString(s.sessionsByOrigin[sess.OriginSessionID], sessionID)
	}
	if sess.ParentSessionID != "" {
		s.sessionsByParent[sess.ParentSessionID] = removeString(s.sessionsByParent[sess.ParentSessionID], sessionID)
	}
}

// GetSession returns the latest version of a Session by ID.
func (s *NodeStore) GetSession(sessionID string) (model.Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	return sess, ok
}

// GetSessionHistory returns all stored versions of a Session in chronological order.
func (s *NodeStore) GetSessionHistory(sessionID string) []model.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hist := s.sessionVersions[sessionID]
	out := make([]model.Session, len(hist))
	copy(out, hist)
	return out
}

// GetSessionsByOrigin returns all sessions sharing the given OriginSessionID.
func (s *NodeStore) GetSessionsByOrigin(originSessionID string) []model.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.sessionsByOrigin[originSessionID]
	out := make([]model.Session, 0, len(ids))
	for _, id := range ids {
		if sess, ok := s.sessions[id]; ok {
			out = append(out, sess)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// GetChildSessions returns all direct child sessions forked from parentSessionID.
func (s *NodeStore) GetChildSessions(parentSessionID string) []model.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.sessionsByParent[parentSessionID]
	out := make([]model.Session, 0, len(ids))
	for _, id := range ids {
		if sess, ok := s.sessions[id]; ok {
			out = append(out, sess)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// ListSessions returns all latest sessions sorted by StartedAt, then SessionID.
func (s *NodeStore) ListSessions() []model.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out
}

// ============================================================================
// Topics (public & private_local)
// ============================================================================

// SaveTopic stores a public or private-local Topic.
func (s *NodeStore) SaveTopic(t model.Topic) error {
	if t.TopicID == "" || t.OwnerNodeID == "" {
		return errors.New("topic requires topic_id and owner_node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("topic", "put", t.TopicID, t); err != nil {
		return err
	}
	s.topics[t.TopicID] = t
	return nil
}

// GetTopic retrieves a Topic by ID.
func (s *NodeStore) GetTopic(topicID string) (model.Topic, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.topics[topicID]
	return t, ok
}

// ListTopics returns stored topics, optionally excluding private_local topics.
func (s *NodeStore) ListTopics(includePrivate bool) []model.Topic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Topic, 0, len(s.topics))
	for _, t := range s.topics {
		if !includePrivate && t.Visibility == model.VisibilityPrivateLocal {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TopicID < out[j].TopicID })
	return out
}

// ============================================================================
// TrustEdges (subjective, asymmetric, topic-scoped)
// ============================================================================

// SaveTrustEdge validates and stores a TrustEdge.
func (s *NodeStore) SaveTrustEdge(e model.TrustEdge) error {
	if err := e.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("trust_edge", "put", e.EdgeID, e); err != nil {
		return err
	}
	s.trustEdges[e.EdgeID] = e
	return nil
}

// GetTrustEdge retrieves a TrustEdge by EdgeID.
func (s *NodeStore) GetTrustEdge(edgeID string) (model.TrustEdge, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.trustEdges[edgeID]
	return e, ok
}

// GetTrustEdgesFrom returns all TrustEdges originating from fromNodeID.
func (s *NodeStore) GetTrustEdgesFrom(fromNodeID string) []model.TrustEdge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.TrustEdge
	for _, e := range s.trustEdges {
		if e.FromNodeID == fromNodeID {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EdgeID < out[j].EdgeID })
	return out
}

// GetTrustEdgesBetween returns all TrustEdges from fromNodeID to toNodeID.
// If topicScope != "", only edges matching that topicScope are returned.
func (s *NodeStore) GetTrustEdgesBetween(fromNodeID, toNodeID, topicScope string) []model.TrustEdge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.TrustEdge
	for _, e := range s.trustEdges {
		if e.FromNodeID == fromNodeID && e.ToNodeID == toNodeID {
			if topicScope == "" || e.TopicScope == topicScope {
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EdgeID < out[j].EdgeID })
	return out
}

// ListTrustEdges returns all stored TrustEdges sorted by EdgeID.
func (s *NodeStore) ListTrustEdges() []model.TrustEdge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.TrustEdge, 0, len(s.trustEdges))
	for _, e := range s.trustEdges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EdgeID < out[j].EdgeID })
	return out
}

// ============================================================================
// Challenges (indexed by TargetID — always discoverable without author consent)
// ============================================================================

// SaveChallenge validates and stores a Challenge, indexing it by TargetID so
// objections are always discoverable beside any claim, session, root project,
// or prior challenge—even if the original author refuses to include them.
func (s *NodeStore) SaveChallenge(c model.Challenge) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.Status == "" {
		c.Status = model.ChallengeOpen
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = c.CreatedAt
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("challenge", "put", c.ChallengeID, c); err != nil {
		return err
	}
	s.putChallengeLocked(c)
	return nil
}

func (s *NodeStore) putChallengeLocked(c model.Challenge) {
	s.challenges[c.ChallengeID] = c
	s.challengesByTarget[c.TargetID] = appendUnique(s.challengesByTarget[c.TargetID], c.ChallengeID)

	// If this challenge targets another challenge, link it as a counter-challenge.
	if c.TargetKind == "challenge" {
		if parent, ok := s.challenges[c.TargetID]; ok {
			parent.CounterChallenges = appendUnique(parent.CounterChallenges, c.ChallengeID)
			s.challenges[c.TargetID] = parent
		}
	}
}

// AddChallengeReply appends a response, correction, retraction, appeal, or
// independent review to an existing Challenge.
func (s *NodeStore) AddChallengeReply(challengeID string, reply model.ChallengeReply) error {
	if challengeID == "" || reply.ReplyID == "" || reply.AuthorNodeID == "" {
		return errors.New("challenge reply requires challenge_id, reply_id, and author_node_id")
	}
	if reply.CreatedAt.IsZero() {
		reply.CreatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.challenges[challengeID]; !ok {
		return fmt.Errorf("challenge %q not found", challengeID)
	}
	rp := replyPayload{ChallengeID: challengeID, Reply: reply}
	if err := s.appendJournalLocked("challenge", "reply", challengeID, rp); err != nil {
		return err
	}
	s.addChallengeReplyLocked(challengeID, reply)
	return nil
}

func (s *NodeStore) addChallengeReplyLocked(challengeID string, reply model.ChallengeReply) {
	c, ok := s.challenges[challengeID]
	if !ok {
		return
	}
	c.Replies = append(c.Replies, reply)
	if reply.NewStatus != "" {
		c.Status = reply.NewStatus
	}
	if reply.CreatedAt.After(c.UpdatedAt) {
		c.UpdatedAt = reply.CreatedAt
	}
	s.challenges[challengeID] = c
}

// GetChallenge retrieves a Challenge by ID.
func (s *NodeStore) GetChallenge(challengeID string) (model.Challenge, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.challenges[challengeID]
	return c, ok
}

// GetChallengesByTarget returns all Challenges attached to targetID, sorted
// chronologically. This works regardless of whether the target author accepted
// or acknowledged the challenges.
func (s *NodeStore) GetChallengesByTarget(targetID string) []model.Challenge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.challengesByTarget[targetID]
	out := make([]model.Challenge, 0, len(ids))
	for _, id := range ids {
		if c, ok := s.challenges[id]; ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ChallengeID < out[j].ChallengeID
	})
	return out
}

// ListChallenges returns all stored Challenges sorted by CreatedAt, then ID.
func (s *NodeStore) ListChallenges() []model.Challenge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Challenge, 0, len(s.challenges))
	for _, c := range s.challenges {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ChallengeID < out[j].ChallengeID
	})
	return out
}

// ============================================================================
// RootProjects & Independent ProjectBranches
// ============================================================================

// SaveRootProject stores a RootProject and indexes its embedded branches and
// self-challenges so they remain discoverable even if the founder goes offline.
func (s *NodeStore) SaveRootProject(p model.RootProject) error {
	if p.ProjectID == "" || p.OriginSessionID == "" || p.FounderNodeID == "" {
		return errors.New("root project requires project_id, origin_session_id, and founder_node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("root_project", "put", p.ProjectID, p); err != nil {
		return err
	}
	s.putRootProjectLocked(p)
	return nil
}

func (s *NodeStore) putRootProjectLocked(p model.RootProject) {
	if s.branchesByProject[p.ProjectID] == nil {
		s.branchesByProject[p.ProjectID] = make(map[string]model.ProjectBranch)
	}
	for _, b := range p.Branches {
		s.branchesByProject[p.ProjectID][b.BranchID] = b
	}
	// Sync merged branches back into the stored project snapshot.
	p.Branches = s.collectBranchesLocked(p.ProjectID)
	s.rootProjects[p.ProjectID] = p

	// Also index any valid self-challenges so GetChallengesByTarget finds them.
	for _, sc := range p.SelfChallenges {
		if sc.Validate() == nil {
			s.putChallengeLocked(sc)
		}
	}
}

// AddProjectBranch registers or updates an independent ProjectBranch under a
// RootProject without requiring founder availability or approval.
func (s *NodeStore) AddProjectBranch(projectID string, b model.ProjectBranch) error {
	if projectID == "" || b.BranchID == "" || b.MaintainerNodeID == "" {
		return errors.New("project branch requires project_id, branch_id, and maintainer_node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bp := branchPayload{ProjectID: projectID, Branch: b}
	if err := s.appendJournalLocked("root_project", "branch", projectID, bp); err != nil {
		return err
	}
	s.addProjectBranchLocked(projectID, b)
	return nil
}

func (s *NodeStore) addProjectBranchLocked(projectID string, b model.ProjectBranch) {
	if s.branchesByProject[projectID] == nil {
		s.branchesByProject[projectID] = make(map[string]model.ProjectBranch)
	}
	s.branchesByProject[projectID][b.BranchID] = b
	if p, ok := s.rootProjects[projectID]; ok {
		p.Branches = s.collectBranchesLocked(projectID)
		if b.UpdatedAt.After(p.UpdatedAt) {
			p.UpdatedAt = b.UpdatedAt
		}
		s.rootProjects[projectID] = p
	}
}

func (s *NodeStore) collectBranchesLocked(projectID string) []model.ProjectBranch {
	bm := s.branchesByProject[projectID]
	if len(bm) == 0 {
		return nil
	}
	out := make([]model.ProjectBranch, 0, len(bm))
	for _, b := range bm {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BranchID < out[j].BranchID })
	return out
}

// GetRootProject retrieves a RootProject by ProjectID.
func (s *NodeStore) GetRootProject(projectID string) (model.RootProject, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.rootProjects[projectID]
	return p, ok
}

// GetProjectBranches returns all independent branches known for projectID.
func (s *NodeStore) GetProjectBranches(projectID string) []model.ProjectBranch {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.collectBranchesLocked(projectID)
}

// ListRootProjects returns all stored RootProjects sorted by ProjectID.
func (s *NodeStore) ListRootProjects() []model.RootProject {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.RootProject, 0, len(s.rootProjects))
	for _, p := range s.rootProjects {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProjectID < out[j].ProjectID })
	return out
}

// ============================================================================
// PropagationMessages
// ============================================================================

// SaveMessage stores a PropagationMessage and indexes it by OriginMessageID.
func (s *NodeStore) SaveMessage(m model.PropagationMessage) error {
	if m.MessageID == "" || m.SenderNodeID == "" {
		return errors.New("message requires message_id and sender_node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("message", "put", m.MessageID, m); err != nil {
		return err
	}
	s.putMessageLocked(m)
	return nil
}

func (s *NodeStore) putMessageLocked(m model.PropagationMessage) {
	s.messages[m.MessageID] = m
	originID := m.OriginMessageID
	if originID == "" {
		originID = m.MessageID
	}
	s.messagesByOrigin[originID] = appendUnique(s.messagesByOrigin[originID], m.MessageID)
}

func (s *NodeStore) deleteMessageLocked(messageID string) {
	m, ok := s.messages[messageID]
	if !ok {
		return
	}
	delete(s.messages, messageID)
	originID := m.OriginMessageID
	if originID == "" {
		originID = m.MessageID
	}
	s.messagesByOrigin[originID] = removeString(s.messagesByOrigin[originID], messageID)
}

// GetMessage retrieves a PropagationMessage by ID.
func (s *NodeStore) GetMessage(messageID string) (model.PropagationMessage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.messages[messageID]
	return m, ok
}

// GetMessagesByOrigin returns all stored messages sharing an OriginMessageID.
func (s *NodeStore) GetMessagesByOrigin(originMessageID string) []model.PropagationMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.messagesByOrigin[originMessageID]
	out := make([]model.PropagationMessage, 0, len(ids))
	for _, id := range ids {
		if m, ok := s.messages[id]; ok {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// ListMessages returns all stored PropagationMessages sorted by CreatedAt, then ID.
func (s *NodeStore) ListMessages() []model.PropagationMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.PropagationMessage, 0, len(s.messages))
	for _, m := range s.messages {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].MessageID < out[j].MessageID
	})
	return out
}

// ============================================================================
// AttentionGrants, ResourceBudgets & ResourceAllocations
// ============================================================================

// SaveAttentionGrant validates and stores an AttentionGrant.
func (s *NodeStore) SaveAttentionGrant(g model.AttentionGrant) error {
	if err := g.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("attention_grant", "put", g.GrantID, g); err != nil {
		return err
	}
	s.attentionGrants[g.GrantID] = g
	return nil
}

// GetAttentionGrant retrieves an AttentionGrant by GrantID.
func (s *NodeStore) GetAttentionGrant(grantID string) (model.AttentionGrant, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.attentionGrants[grantID]
	return g, ok
}

// ListAttentionGrants returns all stored AttentionGrants sorted by GrantID.
func (s *NodeStore) ListAttentionGrants() []model.AttentionGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.AttentionGrant, 0, len(s.attentionGrants))
	for _, g := range s.attentionGrants {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	return out
}

// GetAttentionGrantsByGrantor returns all grants issued by grantorNodeID.
func (s *NodeStore) GetAttentionGrantsByGrantor(grantorNodeID string) []model.AttentionGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.AttentionGrant
	for _, g := range s.attentionGrants {
		if g.GrantorNodeID == grantorNodeID {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	return out
}

// GetAttentionGrantsByGrantee returns all grants received by granteeNodeID.
func (s *NodeStore) GetAttentionGrantsByGrantee(granteeNodeID string) []model.AttentionGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.AttentionGrant
	for _, g := range s.attentionGrants {
		if g.GranteeNodeID == granteeNodeID {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	return out
}

// SaveResourceBudget stores a node's self-imposed ResourceBudget.
func (s *NodeStore) SaveResourceBudget(b model.ResourceBudget) error {
	if b.NodeID == "" {
		return errors.New("resource budget requires node_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("resource_budget", "put", b.NodeID, b); err != nil {
		return err
	}
	s.resourceBudgets[b.NodeID] = b
	return nil
}

// GetResourceBudget retrieves a node's ResourceBudget.
func (s *NodeStore) GetResourceBudget(nodeID string) (model.ResourceBudget, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.resourceBudgets[nodeID]
	return b, ok
}

// RecordResourceAllocation appends a ResourceAllocationRecord to the node's log.
func (s *NodeStore) RecordResourceAllocation(rec ResourceAllocationRecord) error {
	if rec.RecordID == "" || rec.NodeID == "" {
		return errors.New("resource allocation record requires record_id and node_id")
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendJournalLocked("resource_allocation", "put", rec.RecordID, rec); err != nil {
		return err
	}
	s.resourceAllocations = append(s.resourceAllocations, rec)
	return nil
}

// ListResourceAllocations returns all recorded resource allocations.
func (s *NodeStore) ListResourceAllocations() []ResourceAllocationRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ResourceAllocationRecord, len(s.resourceAllocations))
	copy(out, s.resourceAllocations)
	return out
}

// ============================================================================
// Internal slice helpers
// ============================================================================

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func removeString(slice []string, item string) []string {
	out := slice[:0]
	for _, s := range slice {
		if s != item {
			out = append(out, s)
		}
	}
	return out
}
