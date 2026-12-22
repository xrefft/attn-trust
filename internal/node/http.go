package node

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/trust"
)

// ProtocolVersion is the wire protocol identifier announced on all ATNP P2P HTTP responses.
const ProtocolVersion = "atnp/0.1"

// ProtocolAlgorithms advertises the cryptographic primitives supported by a node.
type ProtocolAlgorithms struct {
	Signing           []string `json:"signing"`
	KEM               []string `json:"kem"`
	Hash              []string `json:"hash"`
	AEAD              []string `json:"aead"`
	PlannedPQCSigning []string `json:"planned_pqc_signing"`
}

// ProtocolDescriptor is returned by GET /p2p/protocol for wire-level discovery.
type ProtocolDescriptor struct {
	Protocol   string             `json:"protocol"`
	NodeID     string             `json:"node_id"`
	Algorithms ProtocolAlgorithms `json:"algorithms"`
	Features   []string           `json:"features"`
	Endpoints  []string           `json:"endpoints"`
}

// Wire envelopes exchanged over real HTTP between sovereign Nodes.

type handshakeRequest struct {
	ChallengeID  string    `json:"challenge_id"`
	Nonce        string    `json:"nonce"`
	ChallengerID string    `json:"challenger_id"`
	IssuedAt     time.Time `json:"issued_at"`
}

type messageEnvelope struct {
	Message        model.PropagationMessage `json:"message"`
	SenderIdentity model.NodeIdentity       `json:"sender_identity"`
}

type challengeEnvelope struct {
	Challenge          model.Challenge    `json:"challenge"`
	ChallengerIdentity model.NodeIdentity `json:"challenger_identity"`
}

type challengesResponse struct {
	Challenges []model.Challenge             `json:"challenges"`
	Identities map[string]model.NodeIdentity `json:"identities,omitempty"`
}

type rootProjectEnvelope struct {
	RootProject     model.RootProject  `json:"root_project"`
	FounderIdentity model.NodeIdentity `json:"founder_identity"`
}

type pullResponse struct {
	Kind        string                        `json:"kind"`
	Session     *model.Session                `json:"session,omitempty"`
	RootProject *model.RootProject            `json:"root_project,omitempty"`
	Challenge   *model.Challenge              `json:"challenge,omitempty"`
	Identities  map[string]model.NodeIdentity `json:"identities,omitempty"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func (n *Node) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/p2p/protocol", n.handleProtocol)
	mux.HandleFunc("/p2p/identity", n.handleIdentity)
	mux.HandleFunc("/p2p/handshake", n.handleHandshake)
	mux.HandleFunc("/p2p/message", n.handleMessage)
	mux.HandleFunc("/p2p/challenge", n.handleChallenge)
	mux.HandleFunc("/p2p/challenges", n.handleChallenges)
	mux.HandleFunc("/p2p/pull", n.handlePull)
	mux.HandleFunc("/p2p/root-project", n.handleRootProject)
	mux.HandleFunc("/p2p/attention-grant", n.handleAttentionGrant)
	mux.HandleFunc("/p2p/snapshot", n.handleSnapshot)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-ATNP-Protocol", ProtocolVersion)
		w.Header().Set("X-ATNP-Node-ID", n.ID())
		mux.ServeHTTP(w, r)
	})
}

func (n *Node) handleProtocol(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, ProtocolDescriptor{
		Protocol: ProtocolVersion,
		NodeID:   n.ID(),
		Algorithms: ProtocolAlgorithms{
			Signing:           []string{"ed25519"},
			KEM:               []string{"ml-kem-768"},
			Hash:              []string{"sha-384"},
			AEAD:              []string{"aes-256-gcm"},
			PlannedPQCSigning: []string{"ml-dsa-65", "slh-dsa"},
		},
		Features: []string{
			"cold_root_delegation",
			"dual_cap_daily_quota",
			"pull_responder_quota",
			"permissionless_challenges",
			"contradiction_preserving_screen",
			"selective_disclosure",
			"portable_reputation_bundle",
		},
		Endpoints: []string{
			"/p2p/protocol",
			"/p2p/identity",
			"/p2p/handshake",
			"/p2p/message",
			"/p2p/challenge",
			"/p2p/challenges",
			"/p2p/pull",
			"/p2p/root-project",
			"/p2p/attention-grant",
			"/p2p/snapshot",
		},
	})
}

func (n *Node) handleIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, n.Identity())
}

func (n *Node) handleHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req handshakeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid handshake request: "+err.Error())
		return
	}
	if req.ChallengeID == "" || req.Nonce == "" {
		writeError(w, http.StatusBadRequest, "handshake requires challenge_id and nonce")
		return
	}
	now := n.now()
	if err := n.nonces.Consume(req.Nonce, now); err != nil {
		writeError(w, http.StatusUnauthorized, "handshake nonce replay rejected: "+err.Error())
		return
	}
	if req.IssuedAt.IsZero() {
		req.IssuedAt = now
	}
	proof, err := crypto.ProveIdentityAt(n.keyRing, req.ChallengerID, req.ChallengeID, req.Nonce, req.IssuedAt, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "prove identity failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, proof)
}

func (n *Node) handleMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var env messageEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeError(w, http.StatusBadRequest, "invalid message envelope: "+err.Error())
		return
	}
	msg := env.Message
	if msg.SenderNodeID == "" {
		writeError(w, http.StatusBadRequest, "message missing sender_node_id")
		return
	}

	// Resolve and verify sender's cryptographic identity.
	candidates := map[string]model.NodeIdentity{}
	if env.SenderIdentity.NodeID != "" {
		candidates[env.SenderIdentity.NodeID] = env.SenderIdentity
	}
	senderIdentity, ok := n.resolveIdentity(msg.SenderNodeID, candidates)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unknown or unverified sender identity")
		return
	}

	ver, err := crypto.VerifyMessage(senderIdentity, msg)
	if err != nil || !ver.Valid {
		writeError(w, http.StatusUnauthorized, "message signature verification failed: "+ver.Reason)
		return
	}

	// Compute local subjective trust for sender on this topic (0.0 if unknown).
	eval := n.trustEngine.EvaluateTrustDetailed(n.ID(), msg.SenderNodeID, msg.TopicID)
	senderTrust := eval.TopicTrustLevel
	viaTrustedRec := (msg.Kind == model.MsgRecommendation || msg.CitationIntent == model.IntentEndorse) && senderTrust >= 0.50

	// Run local vector pre-screener (which also enforces ReceiverBudget).
	res := n.screener.Screen(msg, senderTrust, viaTrustedRec, msg.PayloadSummary)
	if res.Decision == model.ScreenRejectBudgetExceeded {
		writeJSON(w, http.StatusTooManyRequests, res)
		return
	}

	_ = n.store.SaveIdentity(senderIdentity)
	_ = n.store.SaveMessage(msg)
	writeJSON(w, http.StatusOK, res)
}

func (n *Node) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	n.mu.RLock()
	refuse := n.refuseChallenges
	n.mu.RUnlock()
	if refuse {
		writeError(w, http.StatusForbidden, "node policy refuses storing external challenges")
		return
	}

	var env challengeEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeError(w, http.StatusBadRequest, "invalid challenge envelope: "+err.Error())
		return
	}
	ch := env.Challenge
	if err := ch.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid challenge: "+err.Error())
		return
	}

	candidates := map[string]model.NodeIdentity{}
	if env.ChallengerIdentity.NodeID != "" {
		candidates[env.ChallengerIdentity.NodeID] = env.ChallengerIdentity
	}
	challengerIdentity, ok := n.resolveIdentity(ch.ChallengerNodeID, candidates)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unknown or unverified challenger identity")
		return
	}

	ver, err := crypto.VerifyChallenge(challengerIdentity, ch)
	if err != nil || !ver.Valid {
		writeError(w, http.StatusUnauthorized, "challenge signature verification failed: "+ver.Reason)
		return
	}

	// Enforce receiver-side daily ingress budget (honoring newcomer exploration slots).
	raw, _ := json.Marshal(ch)
	eval := n.trustEngine.EvaluateTrustDetailed(n.ID(), ch.ChallengerNodeID, "")
	isNewcomer := eval.TopicTrustLevel == 0.0
	if err := n.ledger.Receiver().RecordIngress(ch.ChallengerNodeID, int64(len(raw)), int64(len(raw)), 0.001, isNewcomer); err != nil {
		writeError(w, http.StatusTooManyRequests, "receiver budget exceeded: "+err.Error())
		return
	}

	_ = n.store.SaveIdentity(challengerIdentity)
	if err := n.store.SaveChallenge(ch); err != nil {
		writeError(w, http.StatusInternalServerError, "save challenge failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stored":       true,
		"challenge_id": ch.ChallengeID,
	})
}

func (n *Node) handleChallenges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	targetID := r.URL.Query().Get("target_id")
	var list []model.Challenge
	if targetID != "" {
		list = n.store.GetChallengesByTarget(targetID)
	} else {
		list = n.store.ListChallenges()
	}

	identities := make(map[string]model.NodeIdentity)
	for _, ch := range list {
		if id, ok := n.store.GetIdentity(ch.ChallengerNodeID); ok {
			identities[ch.ChallengerNodeID] = id
		}
	}
	writeJSON(w, http.StatusOK, challengesResponse{
		Challenges: list,
		Identities: identities,
	})
}

// handlePull serves /p2p/pull?kind=<session|root_project|challenge>&id=<id>&requester=<nodeID>.
// Per Spec §13, serving a pull response MUST deduct from the responder node's
// own unified daily P2P propagation quota!
func (n *Node) handlePull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	kind := r.URL.Query().Get("kind")
	id := r.URL.Query().Get("id")
	requester := r.URL.Query().Get("requester")
	if requester == "" {
		requester = "anonymous-peer"
	}
	if kind == "" || id == "" {
		writeError(w, http.StatusBadRequest, "pull requires kind and id query parameters")
		return
	}

	resp := pullResponse{
		Kind:       kind,
		Identities: make(map[string]model.NodeIdentity),
	}

	var payloadBytes int64
	switch kind {
	case "session":
		sess, ok := n.store.GetSession(id)
		if !ok {
			writeError(w, http.StatusNotFound, "session not found")
			return
		}
		raw, _ := json.Marshal(sess)
		payloadBytes = int64(len(raw))
		resp.Session = &sess
		if authorID, ok := n.store.GetIdentity(sess.DeclaredNodeID); ok {
			resp.Identities[sess.DeclaredNodeID] = authorID
		}
	case "root_project":
		rp, ok := n.store.GetRootProject(id)
		if !ok {
			writeError(w, http.StatusNotFound, "root project not found")
			return
		}
		raw, _ := json.Marshal(rp)
		payloadBytes = int64(len(raw))
		resp.RootProject = &rp
		if founderID, ok := n.store.GetIdentity(rp.FounderNodeID); ok {
			resp.Identities[rp.FounderNodeID] = founderID
		}
	case "challenge":
		ch, ok := n.store.GetChallenge(id)
		if !ok {
			writeError(w, http.StatusNotFound, "challenge not found")
			return
		}
		raw, _ := json.Marshal(ch)
		payloadBytes = int64(len(raw))
		resp.Challenge = &ch
		if chID, ok := n.store.GetIdentity(ch.ChallengerNodeID); ok {
			resp.Identities[ch.ChallengerNodeID] = chID
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported pull kind: "+kind)
		return
	}

	// Spec §13: responder MUST deduct pull response from its own daily P2P quota.
	pullMsg := model.PropagationMessage{
		MessageID:        "pull-" + kind + "-" + id + "-" + shortRandHex(3),
		Kind:             model.MsgPullResponse,
		SenderNodeID:     n.ID(),
		RecipientNodeIDs: []string{requester},
		OriginNodeID:     n.ID(),
		ReferencedIDs:    []string{id},
		PayloadSummary:   "pull response for " + kind + ":" + id,
		PayloadBytes:     payloadBytes,
		IsPullResponse:   true,
		CreatedAt:        n.now(),
	}
	if err := n.ledger.Consume(pullMsg, []string{requester}); err != nil {
		writeError(w, http.StatusTooManyRequests, "responder daily quota exceeded: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (n *Node) handleRootProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var env rootProjectEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeError(w, http.StatusBadRequest, "invalid root project envelope: "+err.Error())
		return
	}
	rp := env.RootProject
	if rp.ProjectID == "" || rp.FounderNodeID == "" {
		writeError(w, http.StatusBadRequest, "root project requires project_id and founder_node_id")
		return
	}

	candidates := map[string]model.NodeIdentity{}
	if env.FounderIdentity.NodeID != "" {
		candidates[env.FounderIdentity.NodeID] = env.FounderIdentity
	}
	founderID, ok := n.resolveIdentity(rp.FounderNodeID, candidates)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unknown or unverified founder identity")
		return
	}

	ver, err := crypto.VerifyRootProjectOrigin(founderID, rp)
	if err != nil || !ver.Valid {
		writeError(w, http.StatusUnauthorized, "root project origin proof invalid: "+ver.Reason)
		return
	}

	raw, _ := json.Marshal(rp)
	eval := n.trustEngine.EvaluateTrustDetailed(n.ID(), rp.FounderNodeID, "")
	isNewcomer := eval.TopicTrustLevel == 0.0
	if err := n.ledger.Receiver().RecordIngress(rp.FounderNodeID, int64(len(raw)), int64(len(raw)), 0.001, isNewcomer); err != nil {
		writeError(w, http.StatusTooManyRequests, "receiver budget exceeded: "+err.Error())
		return
	}

	_ = n.store.SaveIdentity(founderID)
	if err := n.store.SaveRootProject(rp); err != nil {
		writeError(w, http.StatusInternalServerError, "save root project failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pinned":     true,
		"project_id": rp.ProjectID,
	})
}

func (n *Node) handleAttentionGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req trust.GrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attention grant request: "+err.Error())
		return
	}
	req.GrantorNodeID = n.ID()
	grant, err := n.governor.RequestGrant(req)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (n *Node) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, n.DetailedSnapshot())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}
