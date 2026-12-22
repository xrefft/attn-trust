package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
)

// ConformanceCheck records the result of a single ATNP/0.1 conformance assertion.
type ConformanceCheck struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Passed     bool    `json:"passed"`
	DurationMs float64 `json:"duration_ms"`
	Details    string  `json:"details,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// ConformanceReport summarizes an ATNP/0.1 live-node conformance test run.
type ConformanceReport struct {
	Protocol     string             `json:"protocol"`
	TargetURL    string             `json:"target_url"`
	NodeID       string             `json:"node_id,omitempty"`
	StartedAt    time.Time          `json:"started_at"`
	CompletedAt  time.Time          `json:"completed_at"`
	Passed       bool               `json:"passed"`
	PassedCount  int                `json:"passed_count"`
	FailedCount  int                `json:"failed_count"`
	Checks       []ConformanceCheck `json:"checks"`
	VectorReport *VectorReport      `json:"vector_report,omitempty"`
}

// RunAgainstURL runs the ATNP/0.1 live-node HTTP conformance suite against any
// reachable ATNP/0.1 node (Go, Rust, Python, TypeScript, etc.).
func RunAgainstURL(targetURL string) (*ConformanceReport, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(targetURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("conformance: targetURL is required")
	}

	client := &http.Client{Timeout: 10 * time.Second}
	rep := &ConformanceReport{
		Protocol:  node.ProtocolVersion,
		TargetURL: baseURL,
		StartedAt: time.Now().UTC(),
	}

	runCheck := func(id, name string, fn func() (string, error)) {
		t0 := time.Now()
		details, err := fn()
		dur := float64(time.Since(t0).Microseconds()) / 1000.0
		chk := ConformanceCheck{
			ID:         id,
			Name:       name,
			Passed:     err == nil,
			DurationMs: dur,
			Details:    details,
		}
		if err != nil {
			chk.Error = err.Error()
			rep.FailedCount++
		} else {
			rep.PassedCount++
		}
		rep.Checks = append(rep.Checks, chk)
	}

	var discoveredNodeID string
	var targetIdentity model.NodeIdentity

	// 1. ATNP-0005.1 Protocol Discovery
	runCheck("ATNP-0005.1", "Protocol Discovery (GET /p2p/protocol)", func() (string, error) {
		resp, err := client.Get(baseURL + "/p2p/protocol")
		if err != nil {
			return "", fmt.Errorf("GET /p2p/protocol: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("expected HTTP 200, got %d", resp.StatusCode)
		}
		protoHdr := resp.Header.Get("X-ATNP-Protocol")
		if protoHdr != node.ProtocolVersion {
			return "", fmt.Errorf("expected X-ATNP-Protocol=%q, got %q", node.ProtocolVersion, protoHdr)
		}
		nodeHdr := resp.Header.Get("X-ATNP-Node-ID")
		if nodeHdr == "" {
			return "", fmt.Errorf("missing X-ATNP-Node-ID response header")
		}
		var desc node.ProtocolDescriptor
		if err := json.NewDecoder(resp.Body).Decode(&desc); err != nil {
			return "", fmt.Errorf("decode protocol descriptor: %w", err)
		}
		if desc.Protocol != node.ProtocolVersion {
			return "", fmt.Errorf("descriptor protocol=%q, want %q", desc.Protocol, node.ProtocolVersion)
		}
		if desc.NodeID != nodeHdr {
			return "", fmt.Errorf("descriptor node_id=%q != header X-ATNP-Node-ID=%q", desc.NodeID, nodeHdr)
		}
		if !slices.Contains(desc.Algorithms.Signing, "ed25519") || !slices.Contains(desc.Algorithms.Hash, "sha-384") {
			return "", fmt.Errorf("protocol descriptor missing mandatory ed25519/sha-384 algorithms")
		}
		for _, ep := range []string{"/p2p/protocol", "/p2p/identity", "/p2p/handshake", "/p2p/message", "/p2p/challenge", "/p2p/challenges"} {
			if !slices.Contains(desc.Endpoints, ep) {
				return "", fmt.Errorf("protocol descriptor missing endpoint %s", ep)
			}
		}
		discoveredNodeID = desc.NodeID
		rep.NodeID = desc.NodeID
		return fmt.Sprintf("protocol=%s node_id=%s endpoints=%d features=%d", desc.Protocol, desc.NodeID, len(desc.Endpoints), len(desc.Features)), nil
	})

	// 2. ATNP-0001.1 Public Identity Integrity
	runCheck("ATNP-0001.1", "Public Identity Integrity (GET /p2p/identity)", func() (string, error) {
		resp, err := client.Get(baseURL + "/p2p/identity")
		if err != nil {
			return "", fmt.Errorf("GET /p2p/identity: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("expected HTTP 200, got %d", resp.StatusCode)
		}
		if hdr := resp.Header.Get("X-ATNP-Protocol"); hdr != node.ProtocolVersion {
			return "", fmt.Errorf("expected X-ATNP-Protocol=%q, got %q", node.ProtocolVersion, hdr)
		}
		nodeHdr := resp.Header.Get("X-ATNP-Node-ID")
		rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return "", fmt.Errorf("read identity body: %w", err)
		}
		lowerBody := strings.ToLower(string(rawBody))
		if strings.Contains(lowerBody, `"private_key"`) || strings.Contains(lowerBody, `"mnemonic"`) {
			return "", fmt.Errorf("public identity response MUST NOT expose private_key or mnemonic")
		}
		var id model.NodeIdentity
		if err := json.Unmarshal(rawBody, &id); err != nil {
			return "", fmt.Errorf("decode NodeIdentity: %w", err)
		}
		if id.NodeID == "" {
			return "", fmt.Errorf("identity node_id is empty")
		}
		if nodeHdr != "" && id.NodeID != nodeHdr {
			return "", fmt.Errorf("identity node_id=%q != X-ATNP-Node-ID=%q", id.NodeID, nodeHdr)
		}
		if discoveredNodeID != "" && id.NodeID != discoveredNodeID {
			return "", fmt.Errorf("identity node_id=%q != /p2p/protocol node_id=%q", id.NodeID, discoveredNodeID)
		}
		if err := crypto.VerifyRotationChain(id, nil); err != nil {
			return "", fmt.Errorf("identity rotation chain invalid: %w", err)
		}
		// Verify NodeID matches DeriveNodeID(initial signing public key).
		derivedMatch := false
		for _, k := range id.Keys {
			if k.Purpose != model.KeyPurposeSigning {
				continue
			}
			pubBytes, herr := hex.DecodeString(k.PublicKey)
			if herr == nil && crypto.DeriveNodeID(pubBytes) == id.NodeID {
				derivedMatch = true
				break
			}
		}
		if !derivedMatch {
			return "", fmt.Errorf("identity node_id %s does not match DeriveNodeID(public_key)", id.NodeID)
		}
		targetIdentity = id
		if rep.NodeID == "" {
			rep.NodeID = id.NodeID
		}
		return fmt.Sprintf("node_id=%s active_key=%s keys=%d zero_secret_leak=true", id.NodeID, id.ActiveKeyID, len(id.Keys)), nil
	})

	// 3. ATNP-0002.1 Live Ed25519 Handshake & Anti-Replay
	runCheck("ATNP-0002.1", "Live Ed25519 Handshake & Anti-Replay (POST /p2p/handshake)", func() (string, error) {
		if targetIdentity.NodeID == "" {
			return "", fmt.Errorf("skipped: target identity unavailable")
		}
		nonce, err := crypto.NewChallengeNonce()
		if err != nil {
			return "", err
		}
		now := time.Now().UTC()
		reqPayload := map[string]any{
			"challenge_id":  "hs-conformance-" + nonce[:12],
			"nonce":         nonce,
			"challenger_id": "node:atnp-conformance-harness",
			"issued_at":     now,
		}
		bodyBytes, err := json.Marshal(reqPayload)
		if err != nil {
			return "", err
		}

		// First handshake with fresh nonce MUST succeed with verifiable Ed25519 proof.
		resp1, err := client.Post(baseURL+"/p2p/handshake", "application/json", bytes.NewReader(bodyBytes))
		if err != nil {
			return "", fmt.Errorf("POST /p2p/handshake: %w", err)
		}
		defer resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp1.Body, 4096))
			return "", fmt.Errorf("fresh handshake expected HTTP 200, got %d: %s", resp1.StatusCode, strings.TrimSpace(string(b)))
		}
		var proof model.ChallengeProof
		if err := json.NewDecoder(resp1.Body).Decode(&proof); err != nil {
			return "", fmt.Errorf("decode ChallengeProof: %w", err)
		}
		tracker := crypto.NewNonceTracker(5 * time.Minute)
		if err := crypto.VerifyIdentityProof(targetIdentity, proof, nonce, 2*time.Minute, time.Now().UTC(), tracker); err != nil {
			return "", fmt.Errorf("verify live handshake Ed25519 proof: %w", err)
		}

		// Replaying the exact same nonce MUST be rejected (400 / 401 / 403).
		resp2, err := client.Post(baseURL+"/p2p/handshake", "application/json", bytes.NewReader(bodyBytes))
		if err != nil {
			return "", fmt.Errorf("replay POST /p2p/handshake: %w", err)
		}
		defer resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized && resp2.StatusCode != http.StatusForbidden && resp2.StatusCode != http.StatusBadRequest {
			return "", fmt.Errorf("replayed handshake nonce MUST be rejected (400/401/403), got HTTP %d", resp2.StatusCode)
		}
		return fmt.Sprintf("fresh_ed25519_proof=verified replay_rejected_http=%d", resp2.StatusCode), nil
	})

	// 4. ATNP-0001.2 Tampered Signature Rejection
	runCheck("ATNP-0001.2", "Tampered Signature Rejection (POST /p2p/message)", func() (string, error) {
		senderKR, err := crypto.GenerateNodeKeyRing("principal:conformance-tamper", "conformance-tamper", model.TasteProfile{Purpose: "conformance"})
		if err != nil {
			return "", err
		}
		msg := model.PropagationMessage{
			MessageID:        "msg-conformance-tamper-001",
			Kind:             model.MsgOriginal,
			SenderNodeID:     senderKR.NodeID(),
			RecipientNodeIDs: []string{targetIdentity.NodeID},
			OriginNodeID:     senderKR.NodeID(),
			PayloadSummary:   "Original signed payload summary",
			PayloadBody:      "Original signed payload body",
			PayloadBytes:     64,
			CreatedAt:        time.Now().UTC(),
		}
		if _, err := crypto.SignMessage(senderKR, &msg); err != nil {
			return "", err
		}
		// Tamper with payload AFTER signing.
		msg.PayloadBody = "TAMPERED payload body after Ed25519 signature"

		env := map[string]any{
			"message":         msg,
			"sender_identity": senderKR.PublicIdentity(),
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return "", err
		}
		resp, err := client.Post(baseURL+"/p2p/message", "application/json", bytes.NewReader(raw))
		if err != nil {
			return "", fmt.Errorf("POST /p2p/message: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			return "", fmt.Errorf("tampered message MUST be rejected (400/401/403), got HTTP %d", resp.StatusCode)
		}
		return fmt.Sprintf("tampered_message_rejected_http=%d", resp.StatusCode), nil
	})

	// 5. ATNP-0004.1 Permissionless Zero-Trust Challenge
	runCheck("ATNP-0004.1", "Permissionless Zero-Trust Challenge (POST /p2p/challenge + GET /p2p/challenges)", func() (string, error) {
		strangerKR, err := crypto.GenerateNodeKeyRing("principal:conformance-stranger", "conformance-stranger", model.TasteProfile{Purpose: "zero-trust challenge conformance"})
		if err != nil {
			return "", err
		}
		nonce, err := crypto.NewChallengeNonce()
		if err != nil {
			return "", err
		}
		targetID := "sess-conformance-target-" + nonce[:12]
		now := time.Now().UTC()
		ch := model.Challenge{
			ChallengeID:             "ch-conformance-" + nonce[:12],
			ChallengerNodeID:        strangerKR.NodeID(),
			ChallengerTrustAtFiling: 0.0,
			ReviewSessionID:         "sess-review-" + nonce[:12],
			TargetID:                targetID,
			TargetKind:              "session",
			TargetVersionHash:       "sha384:" + nonce + nonce[:32],
			ChallengedPremise:       "Zero-trust stranger challenge discoverability verification",
			CheckedScope:            "atnp-0004-permissionless-challenge",
			Evidence: []model.EvidenceItem{
				{
					ID:                "ev-conformance-1",
					Kind:              "counterexample",
					Summary:           "Signed counterexample filed by 0.0-trust stranger.",
					IndependentSource: true,
				},
			},
			Status:    model.ChallengeOpen,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if _, err := crypto.SignChallenge(strangerKR, &ch); err != nil {
			return "", err
		}

		env := map[string]any{
			"challenge":           ch,
			"challenger_identity": strangerKR.PublicIdentity(),
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return "", err
		}
		postResp, err := client.Post(baseURL+"/p2p/challenge", "application/json", bytes.NewReader(raw))
		if err != nil {
			return "", fmt.Errorf("POST /p2p/challenge: %w", err)
		}
		defer postResp.Body.Close()
		if postResp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(postResp.Body, 4096))
			return "", fmt.Errorf("zero-trust challenge expected HTTP 200, got %d: %s", postResp.StatusCode, strings.TrimSpace(string(b)))
		}

		// Immediately verify discoverability via GET /p2p/challenges?target_id=...
		getResp, err := client.Get(baseURL + "/p2p/challenges?target_id=" + url.QueryEscape(targetID))
		if err != nil {
			return "", fmt.Errorf("GET /p2p/challenges: %w", err)
		}
		defer getResp.Body.Close()
		if getResp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("GET /p2p/challenges expected HTTP 200, got %d", getResp.StatusCode)
		}
		var listResp struct {
			Challenges []model.Challenge             `json:"challenges"`
			Identities map[string]model.NodeIdentity `json:"identities"`
		}
		if err := json.NewDecoder(getResp.Body).Decode(&listResp); err != nil {
			return "", fmt.Errorf("decode /p2p/challenges response: %w", err)
		}
		found := false
		for _, item := range listResp.Challenges {
			if item.ChallengeID == ch.ChallengeID {
				ver, verr := crypto.VerifyChallenge(strangerKR.PublicIdentity(), item)
				if verr != nil || !ver.Valid {
					return "", fmt.Errorf("discovered challenge failed signature verification: %v (%s)", verr, ver.Reason)
				}
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("submitted challenge %s not found in GET /p2p/challenges?target_id=%s", ch.ChallengeID, targetID)
		}
		return fmt.Sprintf("challenge_id=%s trust_at_filing=0.0 discovered=true signature=verified", ch.ChallengeID), nil
	})

	// 6. ATNP-0002.2 Cold-Root Delegation & Revocation Vectors
	runCheck("ATNP-0002.2", "Cold-Root Delegation & Revocation Chain Invariants", func() (string, error) {
		delVec, err := buildDelegationChainVectors()
		if err != nil {
			return "", err
		}
		if err := crypto.VerifyDelegationSession(delVec.DelegationSession); err != nil {
			return "", fmt.Errorf("VerifyDelegationSession: %w", err)
		}
		if err := crypto.VerifyRevocationSession(delVec.RevocationSession); err != nil {
			return "", fmt.Errorf("VerifyRevocationSession: %w", err)
		}
		for _, tc := range delVec.VerificationCases {
			var revs []model.RevocationSession
			if tc.IncludeRevocation {
				revs = []model.RevocationSession{delVec.RevocationSession}
			}
			res := crypto.VerifyOperationalSignature(nil, tc.OperationalSignature, tc.Scope, delVec.DelegationSession, revs, tc.SignedAt)
			if res.Valid != tc.ExpectedValid || res.HistoricalPreRevocation != tc.ExpectedHistoricalPreRevocation {
				return "", fmt.Errorf("case %s failed: got valid=%v hist=%v, want valid=%v hist=%v",
					tc.Name, res.Valid, res.HistoricalPreRevocation, tc.ExpectedValid, tc.ExpectedHistoricalPreRevocation)
			}
		}
		return fmt.Sprintf("root=%s cases=%d/5 (allowed, forbidden, pre-revocation, post-revocation, post-expiry)",
			delVec.ColdRoot.RootNodeID, len(delVec.VerificationCases)), nil
	})

	rep.CompletedAt = time.Now().UTC()
	rep.Passed = rep.FailedCount == 0 && rep.PassedCount > 0
	if !rep.Passed {
		return rep, fmt.Errorf("ATNP/0.1 conformance failed: %d/%d checks failed", rep.FailedCount, len(rep.Checks))
	}
	return rep, nil
}

// RunSelfConformance boots an ephemeral local ATNP/0.1 sovereign Node, runs
// RunAgainstURL against it, and generates+verifies all deterministic golden
// test vectors in a temporary directory so `attn-trust conformance` works
// out-of-the-box with zero arguments.
func RunSelfConformance() (*ConformanceReport, error) {
	n, err := node.NewNode(node.Config{
		Name:       "atnp-self-conformance",
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		return nil, fmt.Errorf("conformance: init self node: %w", err)
	}
	if err := n.Start(); err != nil {
		return nil, fmt.Errorf("conformance: start self node: %w", err)
	}
	defer func() { _ = n.Shutdown() }()

	rep, runErr := RunAgainstURL(n.Addr())
	if rep == nil {
		return nil, runErr
	}

	// Also verify deterministic golden test vectors end-to-end.
	t0 := time.Now()
	tmpDir, err := os.MkdirTemp("", "atnp-vectors-*")
	var vecErr error
	var vecRep *VectorReport
	if err != nil {
		vecErr = err
	} else {
		defer os.RemoveAll(tmpDir)
		if err := GenerateVectors(tmpDir); err != nil {
			vecErr = err
		} else {
			vecRep, vecErr = VerifyVectors(tmpDir)
		}
	}
	dur := float64(time.Since(t0).Microseconds()) / 1000.0
	chk := ConformanceCheck{
		ID:         "ATNP-VECTORS",
		Name:       "Deterministic Golden Test Vectors (Generate + Verify)",
		Passed:     vecErr == nil,
		DurationMs: dur,
	}
	if vecErr != nil {
		chk.Error = vecErr.Error()
		rep.FailedCount++
	} else {
		chk.Details = fmt.Sprintf("%d/%d vector assertions passed across 4 golden files", vecRep.PassedCount, len(vecRep.Checks))
		rep.PassedCount++
	}
	rep.Checks = append(rep.Checks, chk)
	rep.VectorReport = vecRep
	rep.CompletedAt = time.Now().UTC()
	rep.Passed = rep.FailedCount == 0 && rep.PassedCount > 0

	if !rep.Passed {
		return rep, fmt.Errorf("ATNP/0.1 self-conformance failed: %d/%d checks failed", rep.FailedCount, len(rep.Checks))
	}
	return rep, nil
}
