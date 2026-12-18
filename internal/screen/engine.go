package screen

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/quota"
)

// Sentinel errors for cluster maintenance operations.
var (
	ErrClusterNotFound = errors.New("screen: cluster not found")
	ErrMessageNotFound = errors.New("screen: message not found in cluster")
)

// Config tunes similarity, contradiction, independence, and leak-detection
// thresholds for a node's local pre-screening Engine.
type Config struct {
	ClusterSimThreshold         float64 // Minimum TF-IDF similarity to match an existing cluster (default 0.30)
	ContradictionSimThreshold   float64 // Minimum raw or core similarity to trigger contradiction check (default 0.25)
	SybilParaphraseSimThreshold float64 // High similarity threshold for low-trust paraphrase suspicion (default 0.75)
	IndependenceThreshold       float64 // Minimum independence score to avoid Sybil dedup (default 0.50)
	DeltaNoveltyThreshold       float64 // Minimum novel-token ratio for non-cue delta append (default 0.35)
	TopicRelevanceThreshold     float64 // Minimum topic similarity to consider on-topic (default 0.12)
	TrustedRecommenderThreshold float64 // Minimum senderTrust for trusted out-of-interest exception (default 0.50)
	PrivateLeakThreshold        float64 // Minimum similarity to a private topic to warn of leak (default 0.22)
}

// DefaultConfig returns sensible default thresholds for bilingual local pre-screening.
func DefaultConfig() Config {
	return Config{
		ClusterSimThreshold:         0.30,
		ContradictionSimThreshold:   0.25,
		SybilParaphraseSimThreshold: 0.75,
		IndependenceThreshold:       0.50,
		DeltaNoveltyThreshold:       0.35,
		TopicRelevanceThreshold:     0.12,
		TrustedRecommenderThreshold: 0.50,
		PrivateLeakThreshold:        0.22,
	}
}

// Cluster groups related messages seen by a node while keeping its
// representative, independent-source count, Sybil duplicates, delta facts,
// and linked contradictions separately inspectable (Spec §13).
type Cluster struct {
	ClusterID              string    `json:"cluster_id"`
	RepresentativeMsgID    string    `json:"representative_msg_id"`
	RepresentativeText     string    `json:"representative_text"`
	MemberMessageIDs       []string  `json:"member_message_ids"`
	SybilDuplicateIDs      []string  `json:"sybil_duplicate_ids,omitempty"`
	DeltaMessageIDs        []string  `json:"delta_message_ids,omitempty"`
	DeltaFacts             []string  `json:"delta_facts,omitempty"`
	ContradictionIDs       []string  `json:"contradiction_ids,omitempty"`
	IndependentSourceCount int       `json:"independent_source_count"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

type storedMessage struct {
	msg         model.PropagationMessage
	text        string
	coreText    string
	polarity    PolarityProfile
	clusterID   string
	senderTrust float64
}

// EngineOption configures a screening Engine.
type EngineOption func(*Engine)

// WithConfig overrides the default screening thresholds.
func WithConfig(cfg Config) EngineOption {
	return func(e *Engine) {
		e.cfg = cfg
	}
}

// WithReceiverBudget attaches a receiver-side daily ingress budget so Screen
// enforces Section 13 Case 6 (budget exceeded / flood protection with newcomer
// exploration slots).
func WithReceiverBudget(rb *quota.ReceiverBudget) EngineOption {
	return func(e *Engine) {
		e.budget = rb
	}
}

// WithClock injects a deterministic clock for testing.
func WithClock(clock func() time.Time) EngineOption {
	return func(e *Engine) {
		if clock != nil {
			e.clock = clock
		}
	}
}

// Engine is a per-node local vector pre-screening engine maintaining separate
// TF-IDF indexes for:
//   - public local Topics,
//   - private local Topics (used locally, never disclosed, plus leak-checked),
//   - previously seen messages/clusters.
type Engine struct {
	mu     sync.RWMutex
	nodeID string
	cfg    Config
	budget *quota.ReceiverBudget
	clock  func() time.Time

	publicTopics      map[string]model.Topic
	privateTopics     map[string]model.Topic
	publicTopicIndex  *VectorIndex
	privateTopicIndex *VectorIndex
	messageIndex      *VectorIndex

	messages   map[string]*storedMessage
	clusters   map[string]*Cluster
	clusterSeq int
}

// NewEngine creates a new local pre-screening Engine for a single node.
func NewEngine(nodeID string, opts ...EngineOption) *Engine {
	e := &Engine{
		nodeID:            nodeID,
		cfg:               DefaultConfig(),
		clock:             func() time.Time { return time.Now().UTC() },
		publicTopics:      make(map[string]model.Topic),
		privateTopics:     make(map[string]model.Topic),
		publicTopicIndex:  NewVectorIndex(),
		privateTopicIndex: NewVectorIndex(),
		messageIndex:      NewVectorIndex(),
		messages:          make(map[string]*storedMessage),
		clusters:          make(map[string]*Cluster),
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// AddTopic registers a public or private-local Topic in the node's local
// interest vector indexes (Spec §11).
func (e *Engine) AddTopic(t model.Topic) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if t.TopicID == "" {
		return
	}
	text := topicText(t)
	if t.Visibility == model.VisibilityPrivateLocal {
		delete(e.publicTopics, t.TopicID)
		e.publicTopicIndex.Remove(t.TopicID)
		e.privateTopics[t.TopicID] = t
		e.privateTopicIndex.Add(t.TopicID, text)
	} else {
		delete(e.privateTopics, t.TopicID)
		e.privateTopicIndex.Remove(t.TopicID)
		e.publicTopics[t.TopicID] = t
		e.publicTopicIndex.Add(t.TopicID, text)
	}
}

// RemoveTopic deletes a Topic from whichever local index holds it.
func (e *Engine) RemoveTopic(topicID string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	delete(e.publicTopics, topicID)
	e.publicTopicIndex.Remove(topicID)
	delete(e.privateTopics, topicID)
	e.privateTopicIndex.Remove(topicID)
}

// CheckPrivateTopicLeak checks whether a planned public recommendation, query,
// or post risks indirectly exposing any of the node's private-local Topics
// (Spec §11).
func (e *Engine) CheckPrivateTopicLeak(publicText string) (leaked bool, matchedTopic string, similarity float64) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if len(e.privateTopics) == 0 || strings.TrimSpace(publicText) == "" {
		return false, "", 0
	}

	var bestSim float64
	var bestTitle string

	// 1. TF-IDF cosine similarity against private topic index.
	hits := e.privateTopicIndex.Search(publicText, 1)
	if len(hits) > 0 {
		bestSim = hits[0].Similarity
		if t, ok := e.privateTopics[hits[0].ID]; ok {
			bestTitle = t.Title
		}
	}

	// 2. Also check direct pairwise similarity & tag overlap against each private
	// topic so even a 1-document private index or short public query is caught.
	pubLower := strings.ToLower(publicText)
	for _, t := range e.privateTopics {
		pw := PairwiseSimilarity(publicText, topicText(t))
		if pw > bestSim {
			bestSim = pw
			bestTitle = t.Title
		}
		for _, tag := range t.Tags {
			tagTrim := strings.TrimSpace(strings.ToLower(tag))
			if len(tagTrim) >= 2 && strings.Contains(pubLower, tagTrim) {
				tagSim := max(bestSim, 0.75)
				if tagSim > bestSim {
					bestSim = tagSim
					bestTitle = t.Title
				}
			}
		}
	}

	if bestSim >= e.cfg.PrivateLeakThreshold {
		return true, bestTitle, bestSim
	}
	return false, "", bestSim
}

// Screen classifies an incoming P2P PropagationMessage before escalating to an
// expensive deep model, separating all 6 Section 13 table cases plus novel
// relevant content:
//  1. Sybil paraphrase flood -> ScreenDedupSybilCluster
//  2. Independent real experiences of same issue -> ScreenClusterIndependent
//  3. New failure case / novel facts on existing topic -> ScreenAppendDelta
//  4. Near-identical text with opposite conclusion -> ScreenPreserveContradiction
//  5. Out-of-interest topic solemnly recommended by trusted peer -> ScreenTrustedException
//  6. Budget exceeded / flood -> ScreenRejectBudgetExceeded (honoring newcomer reserve)
//  7. Novel relevant content -> ScreenAcceptNovel
func (e *Engine) Screen(
	msg model.PropagationMessage,
	senderTrust float64,
	viaTrustedRecommender bool,
	recommendReason string,
) model.ScreenResult {
	start := time.Now()

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.clock().UTC()
	text := messageText(msg)
	coreText := StripPolarityCues(text)
	inPolarity := AnalyzePolarity(text)

	// Step 0: Receiver-side daily ingress budget enforcement (Case 6).
	if e.budget != nil {
		msgBytes := msg.PayloadBytes
		if actual := int64(len(text)); actual > msgBytes {
			msgBytes = actual
		}
		if msgBytes <= 0 {
			msgBytes = 1
		}
		isNewcomer := senderTrust <= 0.0
		// Approximate local pre-screen compute cost (1ms).
		const preScreenSec = 0.001
		if err := e.budget.RecordIngress(msg.SenderNodeID, msgBytes, msgBytes, preScreenSec, isNewcomer); err != nil {
			return model.ScreenResult{
				MessageID:            msg.MessageID,
				Decision:             model.ScreenRejectBudgetExceeded,
				NoveltyScore:         0,
				IndependenceScore:    0,
				SimilarityScore:      0,
				PreScreenCostMs:      elapsedMs(start),
				EscalatedToDeepModel: false,
				Rationale:            fmt.Sprintf("rejected by receiver daily ingress budget: %v", err),
				ScreenedAt:           now,
			}
		}
	}

	// Step 1: Measure relevance to node's public + private local topics.
	topicRel, hasTopics := e.topicRelevanceLocked(msg, text)

	// Step 2: Search previously seen messages for similarity and core-claim match.
	bestMsg, bestRawSim, bestCoreSim := e.findBestMatchLocked(text, coreText)

	// Step 3 (Case 4 — HIGHEST PRIORITY): Contradiction preservation!
	// Near-identical text with opposite conclusion MUST NEVER be merged.
	if bestMsg != nil {
		effectiveSim := max(bestRawSim, bestCoreSim)
		if effectiveSim >= e.cfg.ContradictionSimThreshold && AreOppositePolarity(inPolarity, bestMsg.polarity) {
			newCluster := e.createClusterLocked(msg, text, coreText, inPolarity, senderTrust, now)
			if origCluster, ok := e.clusters[bestMsg.clusterID]; ok {
				origCluster.ContradictionIDs = append(origCluster.ContradictionIDs, msg.MessageID)
				origCluster.UpdatedAt = now
			}
			newCluster.ContradictionIDs = append(newCluster.ContradictionIDs, bestMsg.msg.MessageID)

			rationale := fmt.Sprintf(
				"preserved contradiction against %s (similarity=%.2f, core=%.2f): incoming polarity=%s (neg=%v, pos=%v) opposes existing polarity=%s (neg=%v, pos=%v); merge refused",
				bestMsg.msg.MessageID, bestRawSim, bestCoreSim,
				inPolarity.Polarity, inPolarity.NegativeCues, inPolarity.PositiveCues,
				bestMsg.polarity.Polarity, bestMsg.polarity.NegativeCues, bestMsg.polarity.PositiveCues,
			)
			return model.ScreenResult{
				MessageID:            msg.MessageID,
				Decision:             model.ScreenPreserveContradiction,
				ContradictsID:        bestMsg.msg.MessageID,
				NoveltyScore:         1.0,
				IndependenceScore:    1.0,
				SimilarityScore:      effectiveSim,
				MatchedClusterID:     bestMsg.clusterID,
				MatchedMessageID:     bestMsg.msg.MessageID,
				PreScreenCostMs:      elapsedMs(start),
				EscalatedToDeepModel: true,
				Rationale:            rationale,
				ScreenedAt:           now,
			}
		}
	}

	// Step 4 (Cases 1, 2, 3): Similar existing content classification.
	if bestMsg != nil && bestRawSim >= e.cfg.ClusterSimThreshold {
		cluster := e.clusters[bestMsg.clusterID]
		indepScore, doubts := e.assessIndependenceLocked(msg, cluster, bestRawSim, senderTrust)

		// Case 1: Sybil paraphrase flood / low principal independence.
		if indepScore < e.cfg.IndependenceThreshold {
			e.recordInClusterLocked(cluster, msg, text, coreText, inPolarity, senderTrust, now, false, true, nil)
			return model.ScreenResult{
				MessageID:              msg.MessageID,
				Decision:               model.ScreenDedupSybilCluster,
				NoveltyScore:           max(0, 1.0-bestRawSim),
				IndependenceScore:      indepScore,
				SimilarityScore:        bestRawSim,
				MatchedClusterID:       cluster.ClusterID,
				MatchedMessageID:       bestMsg.msg.MessageID,
				IndependentSourceCount: cluster.IndependentSourceCount,
				IndependenceDoubts:     doubts,
				PreScreenCostMs:        elapsedMs(start),
				EscalatedToDeepModel:   false,
				Rationale:              fmt.Sprintf("deduplicated into cluster %s as low-independence/Sybil paraphrase (sim=%.2f, independence=%.2f); deep model skipped", cluster.ClusterID, bestRawSim, indepScore),
				ScreenedAt:             now,
			}
		}

		// Case 3: New failure case / novel concrete facts on existing topic.
		clusterCombinedText := e.clusterCombinedTextLocked(cluster)
		deltaFacts, novelRatio, hasNewFailureCue := ExtractDeltaFacts(text, clusterCombinedText)
		if len(deltaFacts) > 0 && (hasNewFailureCue || novelRatio >= e.cfg.DeltaNoveltyThreshold) {
			e.recordInClusterLocked(cluster, msg, text, coreText, inPolarity, senderTrust, now, true, false, deltaFacts)
			return model.ScreenResult{
				MessageID:              msg.MessageID,
				Decision:               model.ScreenAppendDelta,
				NoveltyScore:           novelRatio,
				IndependenceScore:      indepScore,
				SimilarityScore:        bestRawSim,
				MatchedClusterID:       cluster.ClusterID,
				MatchedMessageID:       bestMsg.msg.MessageID,
				IndependentSourceCount: cluster.IndependentSourceCount,
				IndependenceDoubts:     doubts,
				DeltaFacts:             deltaFacts,
				PreScreenCostMs:        elapsedMs(start),
				EscalatedToDeepModel:   true,
				Rationale:              fmt.Sprintf("appended %d novel delta fact(s) to cluster %s (sim=%.2f, novel_ratio=%.2f, new_failure_cue=%v)", len(deltaFacts), cluster.ClusterID, bestRawSim, novelRatio, hasNewFailureCue),
				ScreenedAt:             now,
			}
		}

		// Case 2: Independent real experiences of the same issue.
		e.recordInClusterLocked(cluster, msg, text, coreText, inPolarity, senderTrust, now, true, false, nil)
		return model.ScreenResult{
			MessageID:              msg.MessageID,
			Decision:               model.ScreenClusterIndependent,
			NoveltyScore:           max(0, 1.0-bestRawSim),
			IndependenceScore:      indepScore,
			SimilarityScore:        bestRawSim,
			MatchedClusterID:       cluster.ClusterID,
			MatchedMessageID:       bestMsg.msg.MessageID,
			IndependentSourceCount: cluster.IndependentSourceCount,
			IndependenceDoubts:     doubts,
			PreScreenCostMs:        elapsedMs(start),
			EscalatedToDeepModel:   false,
			Rationale:              fmt.Sprintf("clustered independent experience into %s (sim=%.2f, independence=%.2f, independent_sources=%d); reader sees representative once plus scope", cluster.ClusterID, bestRawSim, indepScore, cluster.IndependentSourceCount),
			ScreenedAt:             now,
		}
	}

	// Step 5 (Case 5): Out-of-interest topic solemnly recommended by trusted peer.
	if hasTopics && topicRel < e.cfg.TopicRelevanceThreshold {
		if viaTrustedRecommender && senderTrust >= e.cfg.TrustedRecommenderThreshold {
			newCluster := e.createClusterLocked(msg, text, coreText, inPolarity, senderTrust, now)
			recNode := recommenderNodeID(msg)
			return model.ScreenResult{
				MessageID:              msg.MessageID,
				Decision:               model.ScreenTrustedException,
				NoveltyScore:           max(0, 1.0-bestRawSim),
				IndependenceScore:      1.0,
				SimilarityScore:        bestRawSim,
				MatchedClusterID:       newCluster.ClusterID,
				IndependentSourceCount: 1,
				RecommenderNodeID:      recNode,
				RecommendationReason:   recommendReason,
				PreScreenCostMs:        elapsedMs(start),
				EscalatedToDeepModel:   true,
				Rationale:              fmt.Sprintf("granted one-time trusted-recommender exception for out-of-interest message (topic_rel=%.2f, trust=%.2f, recommender=%s): %s", topicRel, senderTrust, recNode, recommendReason),
				ScreenedAt:             now,
			}
		}

		// Out-of-interest and NOT via trusted recommender: keep recorded at low
		// priority without spending deep-model budget.
		newCluster := e.createClusterLocked(msg, text, coreText, inPolarity, senderTrust, now)
		return model.ScreenResult{
			MessageID:              msg.MessageID,
			Decision:               model.ScreenAcceptNovel,
			NoveltyScore:           max(0, 1.0-bestRawSim),
			IndependenceScore:      1.0,
			SimilarityScore:        bestRawSim,
			MatchedClusterID:       newCluster.ClusterID,
			IndependentSourceCount: 1,
			PreScreenCostMs:        elapsedMs(start),
			EscalatedToDeepModel:   false,
			Rationale:              fmt.Sprintf("outside local topics (topic_rel=%.2f) without trusted recommendation; stored at low priority without deep-model escalation", topicRel),
			ScreenedAt:             now,
		}
	}

	// Step 6 (Case 7): Novel relevant content.
	newCluster := e.createClusterLocked(msg, text, coreText, inPolarity, senderTrust, now)
	return model.ScreenResult{
		MessageID:              msg.MessageID,
		Decision:               model.ScreenAcceptNovel,
		NoveltyScore:           max(0, 1.0-bestRawSim),
		IndependenceScore:      1.0,
		SimilarityScore:        bestRawSim,
		MatchedClusterID:       newCluster.ClusterID,
		IndependentSourceCount: 1,
		PreScreenCostMs:        elapsedMs(start),
		EscalatedToDeepModel:   true,
		Rationale:              fmt.Sprintf("accepted novel relevant message into new cluster %s (topic_rel=%.2f, best_existing_sim=%.2f)", newCluster.ClusterID, topicRel, bestRawSim),
		ScreenedAt:             now,
	}
}

// UnmergeCluster corrects a mistaken merge by splitting msgID out of clusterID
// into its own standalone Cluster, updating representative and counts on the
// original cluster (Spec §13).
func (e *Engine) UnmergeCluster(clusterID, msgID string) (*Cluster, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	cluster, ok := e.clusters[clusterID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrClusterNotFound, clusterID)
	}

	idx := -1
	for i, id := range cluster.MemberMessageIDs {
		if id == msgID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w: %s in %s", ErrMessageNotFound, msgID, clusterID)
	}

	// Remove from member list and auxiliary lists.
	cluster.MemberMessageIDs = append(cluster.MemberMessageIDs[:idx], cluster.MemberMessageIDs[idx+1:]...)
	cluster.SybilDuplicateIDs = removeString(cluster.SybilDuplicateIDs, msgID)
	cluster.DeltaMessageIDs = removeString(cluster.DeltaMessageIDs, msgID)

	now := e.clock().UTC()
	cluster.UpdatedAt = now
	cluster.IndependentSourceCount = e.recomputeIndependentCountLocked(cluster)

	// If the removed message was the representative, promote the next member.
	if cluster.RepresentativeMsgID == msgID {
		if len(cluster.MemberMessageIDs) > 0 {
			nextRep := cluster.MemberMessageIDs[0]
			cluster.RepresentativeMsgID = nextRep
			if sm, ok := e.messages[nextRep]; ok {
				cluster.RepresentativeText = sm.text
			}
		} else {
			cluster.RepresentativeMsgID = ""
			cluster.RepresentativeText = ""
		}
	}

	// Create a new standalone cluster for the unmerged message.
	sm := e.messages[msgID]
	e.clusterSeq++
	newID := fmt.Sprintf("cluster-%s-%d", e.nodeID, e.clusterSeq)
	newCluster := &Cluster{
		ClusterID:              newID,
		RepresentativeMsgID:    msgID,
		RepresentativeText:     sm.text,
		MemberMessageIDs:       []string{msgID},
		IndependentSourceCount: 1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	e.clusters[newID] = newCluster
	sm.clusterID = newID

	cp := cloneCluster(newCluster)
	return &cp, nil
}

// ReplaceRepresentative replaces a cluster's representative summary/message
// with msgID (Spec §13: "替换失去代表性的摘要").
func (e *Engine) ReplaceRepresentative(clusterID, msgID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	cluster, ok := e.clusters[clusterID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrClusterNotFound, clusterID)
	}

	found := false
	for _, id := range cluster.MemberMessageIDs {
		if id == msgID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: %s in %s", ErrMessageNotFound, msgID, clusterID)
	}

	sm, ok := e.messages[msgID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrMessageNotFound, msgID)
	}
	cluster.RepresentativeMsgID = msgID
	cluster.RepresentativeText = sm.text
	cluster.UpdatedAt = e.clock().UTC()
	return nil
}

// GetCluster returns a copy of a Cluster by ID.
func (e *Engine) GetCluster(clusterID string) (Cluster, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	c, ok := e.clusters[clusterID]
	if !ok {
		return Cluster{}, false
	}
	return cloneCluster(c), true
}

// ListClusters returns copies of all clusters currently tracked by the node.
func (e *Engine) ListClusters() []Cluster {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]Cluster, 0, len(e.clusters))
	for _, c := range e.clusters {
		out = append(out, cloneCluster(c))
	}
	return out
}

// --- internal helpers ---

func (e *Engine) topicRelevanceLocked(msg model.PropagationMessage, text string) (float64, bool) {
	if len(e.publicTopics) == 0 && len(e.privateTopics) == 0 {
		return 1.0, false
	}
	if msg.TopicID != "" {
		if _, ok := e.publicTopics[msg.TopicID]; ok {
			return 1.0, true
		}
		if _, ok := e.privateTopics[msg.TopicID]; ok {
			return 1.0, true
		}
	}

	var best float64
	if hits := e.publicTopicIndex.Search(text, 1); len(hits) > 0 && hits[0].Similarity > best {
		best = hits[0].Similarity
	}
	if hits := e.privateTopicIndex.Search(text, 1); len(hits) > 0 && hits[0].Similarity > best {
		best = hits[0].Similarity
	}
	for _, t := range e.publicTopics {
		if pw := PairwiseSimilarity(text, topicText(t)); pw > best {
			best = pw
		}
	}
	for _, t := range e.privateTopics {
		if pw := PairwiseSimilarity(text, topicText(t)); pw > best {
			best = pw
		}
	}
	return best, true
}

func (e *Engine) findBestMatchLocked(text, coreText string) (*storedMessage, float64, float64) {
	if len(e.messages) == 0 {
		return nil, 0, 0
	}

	// Candidate set: top TF-IDF hits plus direct scan for small local stores so
	// core-claim contradictions (whose polarity words differ) are never missed.
	var bestMsg *storedMessage
	var bestRaw, bestCore, bestScore float64

	tfidfScores := make(map[string]float64)
	for _, h := range e.messageIndex.Search(text, 10) {
		tfidfScores[h.ID] = h.Similarity
	}

	for id, sm := range e.messages {
		rawSim := tfidfScores[id]
		pwSim := PairwiseSimilarity(text, sm.text)
		if pwSim > rawSim {
			rawSim = pwSim
		}
		coreSim := PairwiseSimilarity(coreText, sm.coreText)
		score := max(rawSim, coreSim)
		if score > bestScore {
			bestScore = score
			bestRaw = rawSim
			bestCore = coreSim
			bestMsg = sm
		}
	}

	return bestMsg, bestRaw, bestCore
}

func (e *Engine) assessIndependenceLocked(msg model.PropagationMessage, cluster *Cluster, rawSim, senderTrust float64) (float64, []string) {
	score := 1.0
	var doubts []string

	existingSenders := make(map[string]struct{})
	existingOrigins := make(map[string]struct{})
	existingOriginMsgs := make(map[string]struct{})
	existingProvNodes := make(map[string]struct{})

	for _, id := range cluster.MemberMessageIDs {
		sm, ok := e.messages[id]
		if !ok {
			continue
		}
		if sm.msg.SenderNodeID != "" {
			existingSenders[sm.msg.SenderNodeID] = struct{}{}
		}
		if sm.msg.OriginNodeID != "" {
			existingOrigins[sm.msg.OriginNodeID] = struct{}{}
		}
		if sm.msg.OriginMessageID != "" {
			existingOriginMsgs[sm.msg.OriginMessageID] = struct{}{}
		}
		for _, hop := range sm.msg.Provenance {
			if hop.NodeID != "" {
				existingProvNodes[hop.NodeID] = struct{}{}
			}
		}
	}

	if msg.SenderNodeID != "" {
		if _, dup := existingSenders[msg.SenderNodeID]; dup {
			score -= 0.70
			doubts = append(doubts, "same sender node as existing cluster member")
		}
	}
	if msg.OriginNodeID != "" {
		if _, dup := existingOrigins[msg.OriginNodeID]; dup {
			score -= 0.60
			doubts = append(doubts, "same origin node (single-source amplification or paraphrase)")
		}
	}
	if msg.OriginMessageID != "" {
		if _, dup := existingOriginMsgs[msg.OriginMessageID]; dup {
			score -= 0.60
			doubts = append(doubts, "same origin message ID")
		}
	}

	sharedInterest := false
	sharedProvHop := false
	for _, hop := range msg.Provenance {
		if hop.SharedInterestWithTarget {
			sharedInterest = true
		}
		if hop.NodeID != "" {
			if _, ok := existingProvNodes[hop.NodeID]; ok {
				sharedProvHop = true
			}
		}
	}
	if sharedInterest {
		score -= 0.55
		doubts = append(doubts, "provenance flags shared interest with target")
	}
	if sharedProvHop {
		score -= 0.35
		doubts = append(doubts, "shared provenance hop with existing cluster member")
	}

	// Near-identical paraphrase from a zero-trust sender with no new evidence.
	if rawSim >= e.cfg.SybilParaphraseSimThreshold && senderTrust <= 0.0 {
		score -= 0.55
		doubts = append(doubts, "near-identical paraphrase from zero-trust sender")
	}

	if score < 0 {
		score = 0
	}
	return score, doubts
}

func (e *Engine) createClusterLocked(
	msg model.PropagationMessage,
	text, coreText string,
	pol PolarityProfile,
	senderTrust float64,
	now time.Time,
) *Cluster {
	e.clusterSeq++
	cid := fmt.Sprintf("cluster-%s-%d", e.nodeID, e.clusterSeq)
	c := &Cluster{
		ClusterID:              cid,
		RepresentativeMsgID:    msg.MessageID,
		RepresentativeText:     text,
		MemberMessageIDs:       []string{msg.MessageID},
		IndependentSourceCount: 1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	e.clusters[cid] = c
	e.messages[msg.MessageID] = &storedMessage{
		msg:         msg,
		text:        text,
		coreText:    coreText,
		polarity:    pol,
		clusterID:   cid,
		senderTrust: senderTrust,
	}
	e.messageIndex.Add(msg.MessageID, text)
	return c
}

func (e *Engine) recordInClusterLocked(
	cluster *Cluster,
	msg model.PropagationMessage,
	text, coreText string,
	pol PolarityProfile,
	senderTrust float64,
	now time.Time,
	isIndependent bool,
	isSybil bool,
	deltaFacts []string,
) {
	e.messages[msg.MessageID] = &storedMessage{
		msg:         msg,
		text:        text,
		coreText:    coreText,
		polarity:    pol,
		clusterID:   cluster.ClusterID,
		senderTrust: senderTrust,
	}
	e.messageIndex.Add(msg.MessageID, text)

	cluster.MemberMessageIDs = append(cluster.MemberMessageIDs, msg.MessageID)
	if isSybil {
		cluster.SybilDuplicateIDs = append(cluster.SybilDuplicateIDs, msg.MessageID)
	}
	if isIndependent {
		cluster.IndependentSourceCount++
	}
	if len(deltaFacts) > 0 {
		cluster.DeltaMessageIDs = append(cluster.DeltaMessageIDs, msg.MessageID)
		cluster.DeltaFacts = append(cluster.DeltaFacts, deltaFacts...)
	}
	cluster.UpdatedAt = now
}

func (e *Engine) clusterCombinedTextLocked(cluster *Cluster) string {
	var b strings.Builder
	for _, id := range cluster.MemberMessageIDs {
		if sm, ok := e.messages[id]; ok {
			b.WriteString(sm.text)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func (e *Engine) recomputeIndependentCountLocked(cluster *Cluster) int {
	sybilSet := make(map[string]struct{}, len(cluster.SybilDuplicateIDs))
	for _, id := range cluster.SybilDuplicateIDs {
		sybilSet[id] = struct{}{}
	}
	count := 0
	for _, id := range cluster.MemberMessageIDs {
		if _, isSybil := sybilSet[id]; !isSybil {
			count++
		}
	}
	return count
}

func messageText(msg model.PropagationMessage) string {
	if msg.PayloadSummary == "" {
		return msg.PayloadBody
	}
	if msg.PayloadBody == "" {
		return msg.PayloadSummary
	}
	return msg.PayloadSummary + "\n" + msg.PayloadBody
}

func topicText(t model.Topic) string {
	parts := []string{t.Title, t.Description}
	parts = append(parts, t.Tags...)
	return strings.Join(parts, " ")
}

func recommenderNodeID(msg model.PropagationMessage) string {
	for i := len(msg.Provenance) - 1; i >= 0; i-- {
		if msg.Provenance[i].Role == model.ProvenanceRecommender && msg.Provenance[i].NodeID != "" {
			return msg.Provenance[i].NodeID
		}
	}
	return msg.SenderNodeID
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func removeString(slice []string, target string) []string {
	out := slice[:0]
	for _, s := range slice {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func cloneCluster(c *Cluster) Cluster {
	cp := *c
	cp.MemberMessageIDs = append([]string(nil), c.MemberMessageIDs...)
	cp.SybilDuplicateIDs = append([]string(nil), c.SybilDuplicateIDs...)
	cp.DeltaMessageIDs = append([]string(nil), c.DeltaMessageIDs...)
	cp.DeltaFacts = append([]string(nil), c.DeltaFacts...)
	cp.ContradictionIDs = append([]string(nil), c.ContradictionIDs...)
	return cp
}
