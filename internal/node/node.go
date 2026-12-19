// Package node implements a sovereign, multi-node P2P HTTP/JSON-RPC mesh for
// the Attention-as-Trust network.
//
// Design invariants (per docs/SPEC_ZH.md §5, §6, §10, §11, §12, §13, §16):
//   - Zero shared central database: every Node owns its own NodeKeyRing,
//     NodeStore, quota.Ledger, screen.Engine, trust.Engine,
//     trust.ResourceGovernor, and real net/http P2P server.
//   - Live cryptographic verification: peers verify Ed25519 challenge-response
//     proofs on connect and verify signatures on every incoming message,
//     challenge, and root project.
//   - Unified daily dual caps: outbound messages, challenges, root-project
//     shares, AND serving /p2p/pull responses all deduct from the sending/
//     responding node's own daily quota ledger.
//   - Zero-trust contestation & founder-less survival: any 0.0-trust newcomer
//     can attach signed challenges discoverable via witness peers even if the
//     original author refuses to store them; forked RootProject branches verify
//     OriginProof and continue operating after founder Shutdown().
//
// Zero external dependencies: uses only the Go standard library.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/quota"
	"github.com/xrefft/attn-trust/internal/screen"
	"github.com/xrefft/attn-trust/internal/store"
	"github.com/xrefft/attn-trust/internal/trust"
)

// Sentinel errors for node lifecycle and P2P operations.
var (
	ErrNodeOffline     = errors.New("node: node is offline")
	ErrPeerNotFound    = errors.New("node: peer not connected")
	ErrQuotaExceeded   = errors.New("node: daily quota exceeded")
	ErrInvalidResponse = errors.New("node: invalid peer response")
)

// Config configures a single sovereign Node instance.
type Config struct {
	Name                     string
	Principal                model.Principal
	BaseDir                  string // "" for fast in-memory store; otherwise isolated per-node dir
	KeyRing                  *crypto.NodeKeyRing // optional deterministic/recovered key ring
	QuotaConfig              model.QuotaConfig
	NewcomerExploreSlots     int
	NewcomerExploreBytes     int64
	TasteProfile             model.TasteProfile
	ScreenConfig             *screen.Config
	ResourceBudget           *model.ResourceBudget
	CapabilityThresholds     trust.CapabilityThresholds
	ListenAddr               string // defaults to "127.0.0.1:0"
	Clock                    func() time.Time
	RefuseExternalChallenges bool // optional policy flag simulating an author refusing to store challenges
}

// PeerInfo describes a connected peer in a Node's local peer directory.
type PeerInfo struct {
	NodeID      string             `json:"node_id"`
	Addr        string             `json:"addr"`
	Identity    model.NodeIdentity `json:"identity"`
	Verified    bool               `json:"verified"`
	ConnectedAt time.Time          `json:"connected_at"`
}

// SendOutcome reports the delivery and local pre-screening result for one peer.
type SendOutcome struct {
	PeerID             string              `json:"peer_id"`
	Delivered          bool                `json:"delivered"`
	ScreenResult       *model.ScreenResult `json:"screen_result,omitempty"`
	Error              string              `json:"error,omitempty"`
	PrivacyLeakWarning string              `json:"privacy_leak_warning,omitempty"`
}

// DetailedNodeSnapshot extends model.NodeSnapshot with rich local state for
// CLI inspection, Web Studio, and /p2p/snapshot responses.
type DetailedNodeSnapshot struct {
	model.NodeSnapshot
	Identity       model.NodeIdentity   `json:"identity"`
	Online         bool                 `json:"online"`
	Addr           string               `json:"addr,omitempty"`
	Peers          []PeerInfo           `json:"peers,omitempty"`
	Sessions       []model.Session      `json:"sessions,omitempty"`
	Challenges     []model.Challenge    `json:"challenges,omitempty"`
	ScreenClusters []screen.Cluster     `json:"screen_clusters,omitempty"`
	RootProjects   []model.RootProject  `json:"root_projects,omitempty"`
	Topics         []model.Topic        `json:"topics,omitempty"`
	Grants         []model.AttentionGrant `json:"grants,omitempty"`
}

// Node is a sovereign participant in the Attention-as-Trust P2P network.
type Node struct {
	mu               sync.RWMutex
	name             string
	principal        model.Principal
	keyRing          *crypto.NodeKeyRing
	store            *store.NodeStore
	ledger           *quota.Ledger
	screener         *screen.Engine
	trustEngine      *trust.Engine
	governor         *trust.ResourceGovernor
	nonces           *crypto.NonceTracker
	peers            map[string]PeerInfo
	listenAddr       string
	listener         net.Listener
	server           *http.Server
	httpClient       *http.Client
	online           bool
	clock            func() time.Time
	refuseChallenges bool
}

// DefaultQuotaConfig returns sensible daily P2P quota defaults for a node.
func DefaultQuotaConfig() model.QuotaConfig {
	return model.QuotaConfig{
		MaxMessages:                 100,
		MaxBytes:                    1 << 20, // 1 MiB
		ReservedForCorrections:      10,
		ReservedBytesForCorrections: 128 << 10, // 128 KiB
		ReceiverMaxIngressMessages:  200,
		ReceiverMaxIngressBytes:     2 << 20, // 2 MiB
		DayBoundaryUTC:              "00:00Z",
	}
}

// NewNode creates a new sovereign Node with its own cryptographic key ring,
// isolated local store, daily dual-cap quota ledger, local pre-screening engine,
// subjective trust engine, and resource governor.
func NewNode(cfg Config) (*Node, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	now := clk().UTC()

	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "node-" + shortRandHex(4)
	}

	principal := cfg.Principal
	if principal.ID == "" {
		principal.ID = "principal:" + sanitizeLabel(name)
	}
	if principal.DisplayName == "" {
		principal.DisplayName = name
	}
	if principal.Kind == "" {
		principal.Kind = model.PrincipalHuman
	}
	if principal.CreatedAt.IsZero() {
		principal.CreatedAt = now
	}

	taste := cfg.TasteProfile
	if taste.Purpose == "" {
		taste.Purpose = "autonomous peer evaluation and collaboration"
	}
	if taste.UpdatedAt.IsZero() {
		taste.UpdatedAt = now
	}

	var (
		kr  *crypto.NodeKeyRing
		err error
	)
	if cfg.KeyRing != nil {
		kr = cfg.KeyRing
	} else {
		kr, err = crypto.GenerateNodeKeyRing(principal.ID, name, taste)
		if err != nil {
			return nil, fmt.Errorf("node: generate key ring: %w", err)
		}
	}
	nodeID := kr.NodeID()

	ns, err := store.NewNodeStore(cfg.BaseDir, nodeID)
	if err != nil {
		return nil, fmt.Errorf("node: open local store: %w", err)
	}
	if err := ns.SaveIdentity(kr.PublicIdentity()); err != nil {
		return nil, fmt.Errorf("node: save self identity: %w", err)
	}

	qCfg := cfg.QuotaConfig
	if qCfg.MaxMessages <= 0 && qCfg.MaxBytes <= 0 {
		qCfg = DefaultQuotaConfig()
	}
	newcomerSlots := cfg.NewcomerExploreSlots
	if newcomerSlots == 0 && qCfg.ReceiverMaxIngressMessages > 0 {
		newcomerSlots = min(5, qCfg.ReceiverMaxIngressMessages/4)
	}
	ledger, err := quota.NewLedger(
		nodeID,
		qCfg,
		quota.WithClock(clk),
		quota.WithNewcomerExploreSlots(newcomerSlots, cfg.NewcomerExploreBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("node: init quota ledger: %w", err)
	}

	screenOpts := []screen.EngineOption{
		screen.WithClock(clk),
		screen.WithReceiverBudget(ledger.Receiver()),
	}
	if cfg.ScreenConfig != nil {
		screenOpts = append(screenOpts, screen.WithConfig(*cfg.ScreenConfig))
	}
	screener := screen.NewEngine(nodeID, screenOpts...)

	trustEng := trust.NewEngine(ns)
	gov := trust.NewResourceGovernor(ns, trustEng, cfg.CapabilityThresholds)

	if cfg.ResourceBudget != nil {
		b := *cfg.ResourceBudget
		b.NodeID = nodeID
		if err := gov.SetBudget(b); err != nil {
			return nil, fmt.Errorf("node: set resource budget: %w", err)
		}
	} else {
		defaultBudget := model.ResourceBudget{
			NodeID: nodeID,
			Limits: model.ResourceAllocation{
				TimeSeconds:    3600,
				Tokens:         1_000_000,
				BandwidthBytes: 10 << 20,
				StorageBytes:   50 << 20,
				CPUSeconds:     600,
				GPUSeconds:     120,
			},
			ExplorationReserveRatio: 0.15,
			UpdatedAt:               now,
		}
		if err := gov.SetBudget(defaultBudget); err != nil {
			return nil, fmt.Errorf("node: set default resource budget: %w", err)
		}
	}

	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}

	n := &Node{
		name:             name,
		principal:        principal,
		keyRing:          kr,
		store:            ns,
		ledger:           ledger,
		screener:         screener,
		trustEngine:      trustEng,
		governor:         gov,
		nonces:           crypto.NewNonceTracker(5 * time.Minute),
		peers:            make(map[string]PeerInfo),
		listenAddr:       listenAddr,
		httpClient:       &http.Client{Timeout: 10 * time.Second},
		clock:            clk,
		refuseChallenges: cfg.RefuseExternalChallenges,
	}
	return n, nil
}

// Start binds the node's TCP listener and begins serving real HTTP P2P endpoints.
func (n *Node) Start() error {
	n.mu.Lock()
	if n.online {
		n.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", n.listenAddr)
	if err != nil {
		n.mu.Unlock()
		return fmt.Errorf("node %s: listen %s: %w", n.name, n.listenAddr, err)
	}
	srv := &http.Server{
		Handler:           n.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	n.listener = ln
	n.server = srv
	n.online = true
	n.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Shutdown stops the node's HTTP server and marks the node offline.
func (n *Node) Shutdown() error {
	n.mu.Lock()
	if !n.online {
		n.mu.Unlock()
		return nil
	}
	n.online = false
	srv := n.server
	ln := n.listener
	n.server = nil
	n.listener = nil
	n.mu.Unlock()

	var firstErr error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if err := n.store.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Addr returns the node's reachable HTTP base URL (e.g. "http://127.0.0.1:54321"),
// or "" if the node is offline.
func (n *Node) Addr() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if !n.online || n.listener == nil {
		return ""
	}
	return "http://" + n.listener.Addr().String()
}

// IsOnline reports whether the node's HTTP P2P server is currently running.
func (n *Node) IsOnline() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.online
}

// ID returns the node's canonical SHA-384 derived NodeID.
func (n *Node) ID() string {
	return n.keyRing.NodeID()
}

// Name returns the node's human-readable label/pseudonym.
func (n *Node) Name() string {
	return n.name
}

// Principal returns the node's accountable Principal metadata.
func (n *Node) Principal() model.Principal {
	return n.principal
}

// Identity returns a copy of the node's public NodeIdentity.
func (n *Node) Identity() model.NodeIdentity {
	return n.keyRing.PublicIdentity()
}

// KeyRing returns the node's sovereign cryptographic key ring.
func (n *Node) KeyRing() *crypto.NodeKeyRing {
	return n.keyRing
}

// Store returns the node's sovereign local NodeStore.
func (n *Node) Store() *store.NodeStore {
	return n.store
}

// Ledger returns the node's daily P2P quota Ledger.
func (n *Node) Ledger() *quota.Ledger {
	return n.ledger
}

// Screener returns the node's local vector pre-screening Engine.
func (n *Node) Screener() *screen.Engine {
	return n.screener
}

// TrustEngine returns the node's subjective local trust Engine.
func (n *Node) TrustEngine() *trust.Engine {
	return n.trustEngine
}

// Governor returns the node's granular attention & resource Governor.
func (n *Node) Governor() *trust.ResourceGovernor {
	return n.governor
}

// SetRefuseChallenges toggles whether this node refuses to store incoming
// external challenges on /p2p/challenge (useful for testing author-refusal
// resilience per Spec §5).
func (n *Node) SetRefuseChallenges(refuse bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.refuseChallenges = refuse
}

// Peers returns a sorted snapshot of connected peers.
func (n *Node) Peers() []PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]PeerInfo, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// GetPeer retrieves a connected peer by NodeID.
func (n *Node) GetPeer(peerID string) (PeerInfo, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	p, ok := n.peers[peerID]
	return p, ok
}

// AddTopic persists a public or private-local Topic and registers it in the
// node's local pre-screening engine.
func (n *Node) AddTopic(t model.Topic) error {
	now := n.now()
	if t.OwnerNodeID == "" {
		t.OwnerNodeID = n.ID()
	}
	if t.TopicID == "" {
		t.TopicID = "topic-" + shortRandHex(6)
	}
	if t.Visibility == "" {
		t.Visibility = model.VisibilityPublic
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now

	if err := n.store.SaveTopic(t); err != nil {
		return err
	}
	n.screener.AddTopic(t)
	return nil
}

// ConnectPeer fetches the remote peer's NodeIdentity from /p2p/identity and
// performs a live Ed25519 challenge-response handshake against /p2p/handshake
// before registering the peer in the local directory.
func (n *Node) ConnectPeer(peerAddr string) (*model.NodeIdentity, error) {
	baseURL := normalizeBaseURL(peerAddr)
	if baseURL == "" {
		return nil, errors.New("node: empty peer address")
	}

	// 1. Fetch peer public identity.
	resp, err := n.httpClient.Get(baseURL + "/p2p/identity")
	if err != nil {
		return nil, fmt.Errorf("node: fetch peer identity from %s: %w", baseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("node: peer identity HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var peerID model.NodeIdentity
	if err := json.NewDecoder(resp.Body).Decode(&peerID); err != nil {
		return nil, fmt.Errorf("node: decode peer identity: %w", err)
	}
	if err := crypto.VerifyRotationChain(peerID, nil); err != nil {
		return nil, fmt.Errorf("node: peer identity rotation chain invalid: %w", err)
	}

	// 2. Live challenge-response handshake (Spec §16).
	nonce, err := crypto.NewChallengeNonce()
	if err != nil {
		return nil, fmt.Errorf("node: generate challenge nonce: %w", err)
	}
	now := n.now()
	hsReq := handshakeRequest{
		ChallengeID:  "hs-" + shortRandHex(6),
		Nonce:        nonce,
		ChallengerID: n.ID(),
		IssuedAt:     now,
	}
	var proof model.ChallengeProof
	if err := n.postJSON(baseURL+"/p2p/handshake", hsReq, &proof); err != nil {
		return nil, fmt.Errorf("node: peer handshake failed: %w", err)
	}
	if err := crypto.VerifyIdentityProof(peerID, proof, nonce, 2*time.Minute, n.now(), n.nonces); err != nil {
		return nil, fmt.Errorf("node: verify peer handshake proof: %w", err)
	}

	// 3. Persist verified identity and register peer.
	if err := n.store.SaveIdentity(peerID); err != nil {
		return nil, fmt.Errorf("node: save peer identity: %w", err)
	}
	n.mu.Lock()
	n.peers[peerID.NodeID] = PeerInfo{
		NodeID:      peerID.NodeID,
		Addr:        baseURL,
		Identity:    peerID,
		Verified:    true,
		ConnectedAt: n.now(),
	}
	n.mu.Unlock()

	return &peerID, nil
}

// PublishSession computes the SHA-384 VersionHash, signs the Session with this
// node's active signing key, and persists it in the local sovereign store.
func (n *Node) PublishSession(s model.Session) (model.Session, error) {
	now := n.now()
	if s.SessionID == "" {
		s.SessionID = "sess-" + shortRandHex(6)
	}
	if s.OriginSessionID == "" {
		s.OriginSessionID = s.SessionID
	}
	if s.DeclaredNodeID == "" {
		s.DeclaredNodeID = n.ID()
	}
	if s.Status == "" {
		s.Status = model.SessionActive
	}
	if s.StartedAt.IsZero() {
		s.StartedAt = now
	}
	if s.PrivacyEnvelope.Visibility == "" {
		s.PrivacyEnvelope.Visibility = model.VisibilityPublic
	}
	if err := s.Validate(); err != nil {
		return model.Session{}, err
	}
	if _, err := crypto.SignSession(n.keyRing, &s); err != nil {
		return model.Session{}, fmt.Errorf("node: sign session: %w", err)
	}
	if err := n.store.SaveSession(s); err != nil {
		return model.Session{}, fmt.Errorf("node: save session: %w", err)
	}
	return s, nil
}

// EstimateSend previews the daily dual-cap quota cost of sending msg to peerIDs.
func (n *Node) EstimateSend(msg model.PropagationMessage, peerIDs []string) model.QuotaEstimate {
	return n.ledger.Estimate(msg, len(peerIDs))
}

// SaveDraft saves an unsent message to the node's local draft queue.
func (n *Node) SaveDraft(msg model.PropagationMessage, reason string, priority int) model.DraftMessage {
	return n.ledger.SaveDraft(msg, reason, priority)
}

// SendMessage signs msg, checks for indirect private-topic leakage, atomically
// consumes the sender's daily dual-cap quota, and delivers the signed message
// over real HTTP POST /p2p/message to each peer in peerIDs.
//
// If the sender's daily quota is exceeded, the message is automatically saved
// as a local draft and a wrapped ErrQuotaExceeded error is returned.
func (n *Node) SendMessage(msg model.PropagationMessage, peerIDs []string) ([]SendOutcome, error) {
	if len(peerIDs) == 0 {
		peerIDs = msg.RecipientNodeIDs
	}
	if len(peerIDs) == 0 {
		return nil, quota.ErrNoRecipients
	}

	now := n.now()
	if msg.MessageID == "" {
		msg.MessageID = "msg-" + shortRandHex(6)
	}
	if msg.Kind == "" {
		msg.Kind = model.MsgOriginal
	}
	msg.SenderNodeID = n.ID()
	if msg.OriginNodeID == "" {
		msg.OriginNodeID = n.ID()
	}
	msg.RecipientNodeIDs = append([]string(nil), peerIDs...)
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = now
	}
	if msg.PayloadBytes <= 0 {
		msg.PayloadBytes = int64(len(msg.PayloadSummary) + len(msg.PayloadBody))
		if msg.PayloadBytes == 0 {
			msg.PayloadBytes = 1
		}
	}

	// Spec §11: check if public text risks indirectly exposing a private_local topic.
	var leakWarning string
	if leaked, matchedTopic, sim := n.screener.CheckPrivateTopicLeak(msg.PayloadSummary + " " + msg.PayloadBody); leaked {
		leakWarning = fmt.Sprintf("possible indirect leak of private_local topic %q (similarity %.2f)", matchedTopic, sim)
	}

	if _, err := crypto.SignMessage(n.keyRing, &msg); err != nil {
		return nil, fmt.Errorf("node: sign message: %w", err)
	}

	// Atomically deduct from sender's unified daily dual cap.
	if err := n.ledger.Consume(msg, peerIDs); err != nil {
		n.ledger.SaveDraft(msg, err.Error(), 0)
		return nil, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
	}

	// Persist outbound message locally for provenance and blast-radius auditing.
	_ = n.store.SaveMessage(msg)

	env := messageEnvelope{
		Message:        msg,
		SenderIdentity: n.Identity(),
	}

	outcomes := make([]SendOutcome, 0, len(peerIDs))
	for _, pid := range peerIDs {
		peer, ok := n.GetPeer(pid)
		if !ok {
			outcomes = append(outcomes, SendOutcome{
				PeerID:             pid,
				Delivered:          false,
				Error:              ErrPeerNotFound.Error(),
				PrivacyLeakWarning: leakWarning,
			})
			continue
		}

		res, statusCode, err := n.postMessage(peer.Addr+"/p2p/message", env)
		if err != nil {
			outcomes = append(outcomes, SendOutcome{
				PeerID:             pid,
				Delivered:          false,
				Error:              err.Error(),
				PrivacyLeakWarning: leakWarning,
			})
			continue
		}

		delivered := statusCode == http.StatusOK && res.Decision != model.ScreenRejectBudgetExceeded
		errStr := ""
		if statusCode == http.StatusTooManyRequests || res.Decision == model.ScreenRejectBudgetExceeded {
			errStr = res.Rationale
		}
		outcomes = append(outcomes, SendOutcome{
			PeerID:             pid,
			Delivered:          delivered,
			ScreenResult:       &res,
			Error:              errStr,
			PrivacyLeakWarning: leakWarning,
		})
	}
	return outcomes, nil
}

// PullSession fetches a Session from a connected peer via GET /p2p/pull.
// Per Spec §13, the responder node deducts this pull response from its own
// daily P2P propagation quota.
func (n *Node) PullSession(peerID, sessionID string) (*model.Session, error) {
	peer, ok := n.GetPeer(peerID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, peerID)
	}
	endpoint := fmt.Sprintf(
		"%s/p2p/pull?kind=session&id=%s&requester=%s",
		peer.Addr,
		url.QueryEscape(sessionID),
		url.QueryEscape(n.ID()),
	)
	resp, err := n.httpClient.Get(endpoint)
	if err != nil {
		return nil, fmt.Errorf("node: pull session from %s: %w", peerID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		var errResp errorResponse
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		return nil, fmt.Errorf("%w: responder %s: %s", ErrQuotaExceeded, peerID, errResp.Error)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("node: pull session HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var pr pullResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return nil, fmt.Errorf("node: decode pull response: %w", err)
	}
	if pr.Session == nil {
		return nil, fmt.Errorf("%w: missing session in pull response", ErrInvalidResponse)
	}

	// Verify session signature when the author identity is known or included.
	if authorID, ok := n.resolveIdentity(pr.Session.DeclaredNodeID, pr.Identities); ok {
		res, err := crypto.VerifySession(authorID, *pr.Session)
		if err != nil || !res.Valid {
			return nil, fmt.Errorf("node: pulled session failed signature verification: %v", err)
		}
		_ = n.store.SaveIdentity(authorID)
	}

	if err := n.store.SaveSession(*pr.Session); err != nil {
		return nil, fmt.Errorf("node: save pulled session: %w", err)
	}
	return pr.Session, nil
}

// SubmitChallenge signs a structured Challenge (allowed for any 0.0-trust
// newcomer without original author permission per Spec §5), saves it locally,
// consumes daily quota (eligible for the protected correction reserve), and
// pushes it to all targetPeerIDs (including witness peers so it remains
// discoverable even if the original author refuses to store it).
func (n *Node) SubmitChallenge(ch model.Challenge, targetPeerIDs []string) (model.Challenge, error) {
	now := n.now()
	if ch.ChallengeID == "" {
		ch.ChallengeID = "ch-" + shortRandHex(6)
	}
	if ch.ChallengerNodeID == "" {
		ch.ChallengerNodeID = n.ID()
	}
	if ch.Status == "" {
		ch.Status = model.ChallengeOpen
	}
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = ch.CreatedAt
	}
	if err := ch.Validate(); err != nil {
		return model.Challenge{}, err
	}
	if _, err := crypto.SignChallenge(n.keyRing, &ch); err != nil {
		return model.Challenge{}, fmt.Errorf("node: sign challenge: %w", err)
	}

	// Deduct daily quota if propagating to peers (challenges can use the
	// protected correction reserve inside the total daily cap).
	if len(targetPeerIDs) > 0 {
		raw, _ := json.Marshal(ch)
		qMsg := model.PropagationMessage{
			MessageID:        "chmsg-" + ch.ChallengeID,
			Kind:             model.MsgChallenge,
			SenderNodeID:     n.ID(),
			RecipientNodeIDs: append([]string(nil), targetPeerIDs...),
			CitationIntent:   model.IntentDispute,
			OriginNodeID:     n.ID(),
			ReferencedIDs:    []string{ch.ChallengeID, ch.TargetID},
			PayloadSummary:   ch.ChallengedPremise,
			PayloadBytes:     int64(len(raw)),
			IsCorrection:     true,
			CreatedAt:        now,
		}
		if err := n.ledger.Consume(qMsg, targetPeerIDs); err != nil {
			n.ledger.SaveDraft(qMsg, err.Error(), 1)
			return model.Challenge{}, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
		}
	}

	if err := n.store.SaveChallenge(ch); err != nil {
		return model.Challenge{}, fmt.Errorf("node: save challenge: %w", err)
	}

	// Best-effort delivery to each target peer (author + witness peers).
	// If the original author refuses (403 Forbidden), witness peers still receive it!
	env := challengeEnvelope{
		Challenge:          ch,
		ChallengerIdentity: n.Identity(),
	}
	for _, pid := range targetPeerIDs {
		peer, ok := n.GetPeer(pid)
		if !ok {
			continue
		}
		var ack map[string]any
		_ = n.postJSON(peer.Addr+"/p2p/challenge", env, &ack)
	}

	return ch, nil
}

// DiscoverChallenges aggregates challenges targeting targetID from both the
// local store and all connected peers (/p2p/challenges?target_id=...),
// deduplicating by ChallengeID and verifying each challenge's Ed25519 signature.
func (n *Node) DiscoverChallenges(targetID string) []model.Challenge {
	found := make(map[string]model.Challenge)
	for _, ch := range n.store.GetChallengesByTarget(targetID) {
		found[ch.ChallengeID] = ch
	}

	for _, peer := range n.Peers() {
		endpoint := fmt.Sprintf("%s/p2p/challenges?target_id=%s", peer.Addr, url.QueryEscape(targetID))
		resp, err := n.httpClient.Get(endpoint)
		if err != nil {
			continue
		}
		var cr challengesResponse
		decErr := json.NewDecoder(resp.Body).Decode(&cr)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			continue
		}
		for _, ch := range cr.Challenges {
			challengerID, ok := n.resolveIdentity(ch.ChallengerNodeID, cr.Identities)
			if !ok {
				continue
			}
			ver, err := crypto.VerifyChallenge(challengerID, ch)
			if err != nil || !ver.Valid {
				continue
			}
			_ = n.store.SaveIdentity(challengerID)
			if existing, exists := found[ch.ChallengeID]; !exists || len(ch.Replies) > len(existing.Replies) || ch.UpdatedAt.After(existing.UpdatedAt) {
				found[ch.ChallengeID] = ch
			}
		}
	}

	out := make([]model.Challenge, 0, len(found))
	for _, ch := range found {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ChallengeID < out[j].ChallengeID
	})
	return out
}

// CreateRootProject signs the immutable OriginProof (Spec §10, §16) and saves
// the RootProject in this node's sovereign store.
func (n *Node) CreateRootProject(rp model.RootProject) (model.RootProject, error) {
	now := n.now()
	if rp.ProjectID == "" {
		rp.ProjectID = "proj-" + shortRandHex(6)
	}
	if rp.FounderNodeID == "" {
		rp.FounderNodeID = n.ID()
	}
	if rp.CreatedAt.IsZero() {
		rp.CreatedAt = now
	}
	if rp.UpdatedAt.IsZero() {
		rp.UpdatedAt = rp.CreatedAt
	}
	if _, err := crypto.SignRootProjectOrigin(n.keyRing, &rp); err != nil {
		return model.RootProject{}, fmt.Errorf("node: sign root project origin: %w", err)
	}
	if err := n.store.SaveRootProject(rp); err != nil {
		return model.RootProject{}, fmt.Errorf("node: save root project: %w", err)
	}
	return rp, nil
}

// ShareRootProject sends a locally stored RootProject (along with its founder's
// public identity) to target peers via POST /p2p/root-project, deducting from
// this node's daily P2P quota.
func (n *Node) ShareRootProject(projectID string, peerIDs []string) error {
	rp, ok := n.store.GetRootProject(projectID)
	if !ok {
		return fmt.Errorf("node: root project %q not found", projectID)
	}
	founderID, ok := n.store.GetIdentity(rp.FounderNodeID)
	if !ok {
		return fmt.Errorf("node: founder identity %q not found locally", rp.FounderNodeID)
	}
	if len(peerIDs) == 0 {
		return quota.ErrNoRecipients
	}

	raw, _ := json.Marshal(rp)
	qMsg := model.PropagationMessage{
		MessageID:        "rpmsg-" + rp.ProjectID + "-" + shortRandHex(3),
		Kind:             model.MsgRootProjectShare,
		SenderNodeID:     n.ID(),
		RecipientNodeIDs: append([]string(nil), peerIDs...),
		OriginNodeID:     rp.FounderNodeID,
		ReferencedIDs:    []string{rp.ProjectID, rp.OriginSessionID},
		PayloadSummary:   rp.Title,
		PayloadBytes:     int64(len(raw)),
		CreatedAt:        n.now(),
	}
	if err := n.ledger.Consume(qMsg, peerIDs); err != nil {
		n.ledger.SaveDraft(qMsg, err.Error(), 0)
		return fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
	}

	env := rootProjectEnvelope{
		RootProject:     rp,
		FounderIdentity: founderID,
	}
	var lastErr error
	for _, pid := range peerIDs {
		peer, ok := n.GetPeer(pid)
		if !ok {
			lastErr = fmt.Errorf("%w: %s", ErrPeerNotFound, pid)
			continue
		}
		var ack map[string]any
		if err := n.postJSON(peer.Addr+"/p2p/root-project", env, &ack); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// VerifyRootProjectOrigin verifies a locally pinned RootProject's OriginProof
// using the stored founder public identity—working completely offline even
// after the founder node has shut down.
func (n *Node) VerifyRootProjectOrigin(projectID string) (crypto.SignatureVerificationResult, error) {
	rp, ok := n.store.GetRootProject(projectID)
	if !ok {
		return crypto.SignatureVerificationResult{}, fmt.Errorf("node: root project %q not found", projectID)
	}
	founderID, ok := n.store.GetIdentity(rp.FounderNodeID)
	if !ok {
		return crypto.SignatureVerificationResult{}, fmt.Errorf("node: founder identity %q not found", rp.FounderNodeID)
	}
	return crypto.VerifyRootProjectOrigin(founderID, rp)
}

// ForkRootProject verifies the local RootProject's OriginProof (when founder
// identity is present) and registers an independent ProjectBranch under this
// node—requiring no founder availability or permission (Spec §10).
func (n *Node) ForkRootProject(projectID string, branch model.ProjectBranch) (model.ProjectBranch, error) {
	rp, ok := n.store.GetRootProject(projectID)
	if !ok {
		return model.ProjectBranch{}, fmt.Errorf("node: root project %q not found locally", projectID)
	}
	if founderID, ok := n.store.GetIdentity(rp.FounderNodeID); ok {
		res, err := crypto.VerifyRootProjectOrigin(founderID, rp)
		if err != nil || !res.Valid {
			return model.ProjectBranch{}, fmt.Errorf("node: root project origin proof invalid: %v", err)
		}
	}

	now := n.now()
	if branch.BranchID == "" {
		branch.BranchID = "branch-" + shortRandHex(6)
	}
	if branch.MaintainerNodeID == "" {
		branch.MaintainerNodeID = n.ID()
	}
	branch.Active = true
	if branch.CreatedAt.IsZero() {
		branch.CreatedAt = now
	}
	branch.UpdatedAt = now

	if err := n.store.AddProjectBranch(projectID, branch); err != nil {
		return model.ProjectBranch{}, fmt.Errorf("node: add project branch: %w", err)
	}
	return branch, nil
}

// EvaluatePeer computes this node's subjective local reputation view of
// targetNodeID on topic (0.0 for unseen peers).
func (n *Node) EvaluatePeer(targetNodeID, topic string) model.NodeReputationView {
	return n.trustEngine.EvaluateTrust(n.ID(), targetNodeID, topic)
}

// GrantAttention evaluates and issues a local AttentionGrant from this node.
func (n *Node) GrantAttention(req trust.GrantRequest) (*model.AttentionGrant, error) {
	if req.GrantorNodeID == "" {
		req.GrantorNodeID = n.ID()
	}
	grant, err := n.governor.RequestGrant(req)
	if err != nil {
		return nil, err
	}
	return &grant, nil
}

// RequestAttention requests a granular AttentionGrant from grantorPeerID over
// real HTTP POST /p2p/attention-grant (or locally if grantorPeerID is self/empty).
func (n *Node) RequestAttention(grantorPeerID string, req trust.GrantRequest) (*model.AttentionGrant, error) {
	if grantorPeerID == "" || grantorPeerID == n.ID() {
		return n.GrantAttention(req)
	}
	peer, ok := n.GetPeer(grantorPeerID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, grantorPeerID)
	}
	req.GrantorNodeID = grantorPeerID
	if req.GranteeNodeID == "" {
		req.GranteeNodeID = n.ID()
	}
	var grant model.AttentionGrant
	if err := n.postJSON(peer.Addr+"/p2p/attention-grant", req, &grant); err != nil {
		return nil, err
	}
	_ = n.store.SaveAttentionGrant(grant)
	return &grant, nil
}

// HandleBetrayal executes the blast-radius re-audit against betrayerNodeID,
// immediately suspending direct/transitive trust edges and non-investigation
// attention grants in this node's sovereign store.
func (n *Node) HandleBetrayal(betrayerNodeID string) trust.BlastRadiusReport {
	report, _ := n.trustEngine.BlastRadius(betrayerNodeID)
	return report
}

// AuditClaim runs an adversarial claim & evidence audit for targetID against
// this node's local store.
func (n *Node) AuditClaim(targetID string) trust.ClaimAuditReport {
	return n.trustEngine.AuditClaim(targetID)
}

// Snapshot returns a concise model.NodeSnapshot of this node's sovereign state.
func (n *Node) Snapshot() model.NodeSnapshot {
	now := n.now()
	budget, _ := n.store.GetResourceBudget(n.ID())
	projects := n.store.ListRootProjects()
	pinned := make([]string, 0, len(projects))
	for _, p := range projects {
		pinned = append(pinned, p.ProjectID)
	}
	challenges := n.store.ListChallenges()
	activeChallenges := 0
	for _, ch := range challenges {
		if ch.Status != model.ChallengeRetracted {
			activeChallenges++
		}
	}
	status := "offline"
	if n.IsOnline() {
		status = "online"
	}
	notes := fmt.Sprintf("status=%s addr=%s peers=%d sessions=%d clusters=%d",
		status, n.Addr(), len(n.Peers()), len(n.store.ListSessions()), len(n.screener.ListClusters()))

	return model.NodeSnapshot{
		NodeID:           n.ID(),
		Label:            n.name,
		CapturedAt:       now,
		TrustEdges:       n.store.GetTrustEdgesFrom(n.ID()),
		QuotaState:       n.ledger.State(),
		ResourceBudget:   budget,
		ReputationView:   n.trustEngine.EvaluateTrust(n.ID(), n.ID(), ""),
		ActiveChallenges: activeChallenges,
		PinnedProjects:   pinned,
		Notes:            notes,
	}
}

// DetailedSnapshot returns the full sovereign inspection view of this node for
// CLI, Web Studio, and /p2p/snapshot.
func (n *Node) DetailedSnapshot() DetailedNodeSnapshot {
	return DetailedNodeSnapshot{
		NodeSnapshot:   n.Snapshot(),
		Identity:       n.Identity(),
		Online:         n.IsOnline(),
		Addr:           n.Addr(),
		Peers:          n.Peers(),
		Sessions:       n.store.ListSessions(),
		Challenges:     n.store.ListChallenges(),
		ScreenClusters: n.screener.ListClusters(),
		RootProjects:   n.store.ListRootProjects(),
		Topics:         n.store.ListTopics(true),
		Grants:         n.store.ListAttentionGrants(),
	}
}

// --- internal helpers ---

func (n *Node) now() time.Time {
	return n.clock().UTC()
}

func (n *Node) resolveIdentity(nodeID string, candidates map[string]model.NodeIdentity) (model.NodeIdentity, bool) {
	if id, ok := n.store.GetIdentity(nodeID); ok {
		return id, true
	}
	if candidates != nil {
		if id, ok := candidates[nodeID]; ok && id.NodeID == nodeID {
			if crypto.VerifyRotationChain(id, nil) == nil {
				return id, true
			}
		}
	}
	return model.NodeIdentity{}, false
}

func (n *Node) postJSON(endpoint string, reqBody any, respOut any) error {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	resp, err := n.httpClient.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp errorResponse
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errResp.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if respOut != nil {
		if err := json.NewDecoder(resp.Body).Decode(respOut); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) postMessage(endpoint string, env messageEnvelope) (model.ScreenResult, int, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return model.ScreenResult{}, 0, err
	}
	resp, err := n.httpClient.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		return model.ScreenResult{}, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return model.ScreenResult{}, resp.StatusCode, err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusTooManyRequests {
		var res model.ScreenResult
		if err := json.Unmarshal(body, &res); err != nil {
			return model.ScreenResult{}, resp.StatusCode, fmt.Errorf("decode screen result: %w", err)
		}
		return res, resp.StatusCode, nil
	}
	var errResp errorResponse
	if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
		return model.ScreenResult{}, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errResp.Error)
	}
	return model.ScreenResult{}, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

func normalizeBaseURL(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}

func shortRandHex(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func sanitizeLabel(s string) string {
	r := strings.NewReplacer(" ", "-", "/", "-", "\\", "-", ":", "-")
	return strings.ToLower(r.Replace(strings.TrimSpace(s)))
}
