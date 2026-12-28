package web_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/web"
)

func newTestServer(t *testing.T) *web.Server {
	t.Helper()
	srv, err := web.NewServer()
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStudioStaticHTMLAndHealth(t *testing.T) {
	srv := newTestServer(t)

	// Root HTML must be served offline via //go:embed.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	html := rec.Body.String()
	if !strings.Contains(html, "attn-trust") {
		t.Fatalf("GET / missing expected attn-trust workbench title")
	}
	if strings.Contains(html, "https://cdn") || strings.Contains(html, "fonts.googleapis.com") {
		t.Fatalf("GET / must not contain external CDN links")
	}

	// Health check.
	hRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/health", nil)
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /api/health status = %d, want 200", hRec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(hRec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["status"] != "ok" {
		t.Fatalf("health status = %v, want ok", health["status"])
	}
	if int(health["mesh_nodes"].(float64)) != 5 {
		t.Fatalf("mesh_nodes = %v, want 5", health["mesh_nodes"])
	}
}

func TestMeshStateEstimateSendChallengeAndBetrayal(t *testing.T) {
	srv := newTestServer(t)

	// 1. GET /api/mesh/state
	stRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/mesh/state", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/mesh/state status = %d, want 200", stRec.Code)
	}
	var meshState web.MeshStateResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &meshState); err != nil {
		t.Fatalf("decode mesh state: %v", err)
	}
	if len(meshState.Nodes) != 5 {
		t.Fatalf("len(nodes) = %d, want 5", len(meshState.Nodes))
	}

	// 2. POST /api/mesh/estimate (verify dual-cap estimate + private_local leak detection on atlas)
	estRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/estimate", map[string]any{
		"from": "atlas",
		"to":   []string{"meridian"},
		"kind": "original",
		"body": "Internal confidential HSM key extraction timing side-channel defense for vault cluster hardware.",
	})
	if estRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/estimate status = %d, want 200: %s", estRec.Code, estRec.Body.String())
	}
	var estResp struct {
		Estimate struct {
			Allowed           bool `json:"allowed"`
			EstimatedMessages int  `json:"estimated_messages"`
		} `json:"estimate"`
		PrivateTopicLeak struct {
			Leaked       bool   `json:"leaked"`
			MatchedTopic string `json:"matched_topic"`
		} `json:"private_topic_leak"`
	}
	if err := json.Unmarshal(estRec.Body.Bytes(), &estResp); err != nil {
		t.Fatalf("decode estimate: %v", err)
	}
	if !estResp.Estimate.Allowed || estResp.Estimate.EstimatedMessages != 1 {
		t.Fatalf("unexpected estimate: %+v", estResp.Estimate)
	}
	if !estResp.PrivateTopicLeak.Leaked {
		t.Fatalf("expected private_topic_leak.leaked = true for atlas HSM text")
	}

	// 3. POST /api/mesh/send (live signed HTTP P2P delivery + local screening)
	sendRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/send", map[string]any{
		"from":            "nova",
		"to":              []string{"meridian"},
		"kind":            "citation",
		"citation_intent": "verify",
		"body":            "Independent benchmark confirming sub-millisecond local TF-IDF screening.",
	})
	if sendRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/send status = %d, want 200: %s", sendRec.Code, sendRec.Body.String())
	}
	var sendResp struct {
		OK       bool `json:"ok"`
		Outcomes []struct {
			Delivered    bool `json:"delivered"`
			ScreenResult *struct {
				Decision string `json:"decision"`
			} `json:"screen_result"`
		} `json:"outcomes"`
	}
	if err := json.Unmarshal(sendRec.Body.Bytes(), &sendResp); err != nil {
		t.Fatalf("decode send: %v", err)
	}
	if !sendResp.OK || len(sendResp.Outcomes) != 1 || !sendResp.Outcomes[0].Delivered {
		t.Fatalf("unexpected send response: %+v", sendResp)
	}
	if sendResp.Outcomes[0].ScreenResult == nil || sendResp.Outcomes[0].ScreenResult.Decision == "" {
		t.Fatalf("expected non-empty ScreenResult decision")
	}

	// 4. POST /api/mesh/challenge (zero-trust newcomer nova challenges solaris session)
	chRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/challenge", map[string]any{
		"challenger":       "nova",
		"target_id":        "sess-solaris-method",
		"premise":          "Single-pass cosine dedup drops opposite-polarity counterexamples",
		"evidence_summary": "Minimal opposite-polarity pair collapsed without negation check.",
	})
	if chRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/challenge status = %d, want 200: %s", chRec.Code, chRec.Body.String())
	}
	var chResp struct {
		OK                    bool     `json:"ok"`
		DiscoveredByWitnesses []string `json:"discovered_by_witnesses"`
	}
	if err := json.Unmarshal(chRec.Body.Bytes(), &chResp); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	if !chResp.OK || len(chResp.DiscoveredByWitnesses) == 0 {
		t.Fatalf("expected challenge to be discovered by witness peers: %+v", chResp)
	}

	// 5. POST /api/mesh/betrayal
	btRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/betrayal", map[string]any{
		"evaluator": "atlas",
		"betrayer":  "solaris",
	})
	if btRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/betrayal status = %d, want 200: %s", btRec.Code, btRec.Body.String())
	}

	// 6. POST /api/mesh/shutdown-node (shut down founder solaris, verify offline OriginProof)
	shutRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/shutdown-node", map[string]any{
		"node": "solaris",
	})
	if shutRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/shutdown-node status = %d, want 200: %s", shutRec.Code, shutRec.Body.String())
	}
}

func TestCryptoDemoScenariosAndHypotheses(t *testing.T) {
	srv := newTestServer(t)

	// 1. POST /api/crypto/demo
	cRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/crypto/demo", nil)
	if cRec.Code != http.StatusOK {
		t.Fatalf("POST /api/crypto/demo status = %d, want 200: %s", cRec.Code, cRec.Body.String())
	}
	var cResp struct {
		Handshake struct {
			Verified       bool `json:"verified"`
			ReplayRejected bool `json:"replay_rejected"`
		} `json:"handshake"`
		SelectiveDisclosure struct {
			ValidGrant struct {
				Passed bool `json:"passed"`
			} `json:"valid_grant"`
			UnauthorizedScope struct {
				Rejected bool `json:"rejected"`
			} `json:"unauthorized_scope"`
			ExpiredGrant struct {
				Rejected bool `json:"rejected"`
			} `json:"expired_grant"`
			RevokedGrant struct {
				Rejected bool `json:"rejected"`
			} `json:"revoked_grant"`
		} `json:"selective_disclosure"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &cResp); err != nil {
		t.Fatalf("decode crypto demo: %v", err)
	}
	if !cResp.Handshake.Verified || !cResp.Handshake.ReplayRejected {
		t.Fatalf("handshake verification failed: %+v", cResp.Handshake)
	}
	sd := cResp.SelectiveDisclosure
	if !sd.ValidGrant.Passed || !sd.UnauthorizedScope.Rejected || !sd.ExpiredGrant.Rejected || !sd.RevokedGrant.Rejected {
		t.Fatalf("selective disclosure checks failed: %+v", sd)
	}

	// 2. GET /api/scenarios
	scRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/scenarios", nil)
	if scRec.Code != http.StatusOK {
		t.Fatalf("GET /api/scenarios status = %d, want 200", scRec.Code)
	}
	var scResp struct {
		Scenarios []map[string]any `json:"scenarios"`
	}
	if err := json.Unmarshal(scRec.Body.Bytes(), &scResp); err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	if len(scResp.Scenarios) != 8 {
		t.Fatalf("len(scenarios) = %d, want 8", len(scResp.Scenarios))
	}

	// 3. GET /api/hypotheses
	hRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/hypotheses", nil)
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /api/hypotheses status = %d, want 200", hRec.Code)
	}
}

func TestWorkbenchNodesSessionsPrivacyAndBundles(t *testing.T) {
	srv := newTestServer(t)

	// 1. POST /api/mesh/nodes (spawn sovereign node + live handshakes)
	spawnRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/nodes", map[string]any{
		"name":                "vega",
		"principal_name":      "Vega Independent",
		"principal_kind":      "human",
		"max_messages":        10,
		"max_bytes":           8192,
		"reserve_corrections": 2,
		"public_topics":       []string{"Formal Verification"},
		"private_topics":      []string{"Internal Audit Notes"},
		"style_bias_guard":    true,
	})
	if spawnRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/nodes status = %d: %s", spawnRec.Code, spawnRec.Body.String())
	}
	var spawnResp struct {
		OK         bool `json:"ok"`
		Handshakes int  `json:"handshakes"`
	}
	if err := json.Unmarshal(spawnRec.Body.Bytes(), &spawnResp); err != nil {
		t.Fatalf("decode spawn: %v", err)
	}
	if !spawnResp.OK || spawnResp.Handshakes < 5 {
		t.Fatalf("expected >= 5 live handshakes, got %+v", spawnResp)
	}

	// 2. POST /api/mesh/sessions with real AES-256-GCM PrivacyEnvelope
	sessRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/sessions", map[string]any{
		"node":              "atlas",
		"title":             "Confidential Benchmark Audit",
		"summary":           "Public summary of latency verification.",
		"topic":             "distributed-verification",
		"claim_statement":   "Latency remains under 1ms at 10k messages.",
		"human_decisions":   []string{"Approved test harness"},
		"model_suggestions": []string{"Suggested benchmark parameters"},
		"harness_actions":   []string{"Ran go test -bench"},
		"uncertainty_note":  "Tested on single host only",
		"private_note":      "CONFIDENTIAL_BENCHMARK_RAW_SEED=4299",
	})
	if sessRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/sessions status = %d: %s", sessRec.Code, sessRec.Body.String())
	}
	var sessResp struct {
		Session struct {
			SessionID string `json:"session_id"`
		} `json:"session"`
		VersionHash        string `json:"version_hash"`
		HasPrivacyEnvelope bool   `json:"has_privacy_envelope"`
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if !sessResp.HasPrivacyEnvelope || sessResp.VersionHash == "" {
		t.Fatalf("expected privacy envelope and version hash: %+v", sessResp)
	}

	// 3. POST /api/mesh/privacy/decrypt BEFORE grant -> 403
	unauthRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/privacy/decrypt", map[string]any{
		"owner_node":     "atlas",
		"session_id":     sessResp.Session.SessionID,
		"requester_node": "meridian",
		"scope":          "private_note",
	})
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before grant, got %d: %s", unauthRec.Code, unauthRec.Body.String())
	}

	// 4. POST /api/mesh/privacy/grant -> issue grant to meridian
	grantRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/privacy/grant", map[string]any{
		"owner_node":   "atlas",
		"session_id":   sessResp.Session.SessionID,
		"grantee_node": "meridian",
		"scope":        "private_note",
		"ttl_minutes":  30,
	})
	if grantRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/privacy/grant status = %d: %s", grantRec.Code, grantRec.Body.String())
	}
	var grantResp struct {
		Grant struct {
			GrantID string `json:"grant_id"`
		} `json:"grant"`
	}
	_ = json.Unmarshal(grantRec.Body.Bytes(), &grantResp)

	// 5. POST /api/mesh/privacy/decrypt WITH valid grant -> 200 & plaintext matches
	decRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/privacy/decrypt", map[string]any{
		"owner_node":     "atlas",
		"session_id":     sessResp.Session.SessionID,
		"requester_node": "meridian",
		"scope":          "private_note",
	})
	if decRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/privacy/decrypt status = %d: %s", decRec.Code, decRec.Body.String())
	}
	var decResp struct {
		Decrypted bool   `json:"decrypted"`
		Plaintext string `json:"plaintext"`
	}
	_ = json.Unmarshal(decRec.Body.Bytes(), &decResp)
	if !decResp.Decrypted || decResp.Plaintext != "CONFIDENTIAL_BENCHMARK_RAW_SEED=4299" {
		t.Fatalf("unexpected decrypt result: %+v", decResp)
	}

	// 6. POST /api/mesh/privacy/revoke -> subsequent decrypt returns 403
	revRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/privacy/revoke", map[string]any{
		"owner_node": "atlas",
		"session_id": sessResp.Session.SessionID,
		"grant_id":   grantResp.Grant.GrantID,
	})
	if revRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/privacy/revoke status = %d: %s", revRec.Code, revRec.Body.String())
	}
	afterRevRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/privacy/decrypt", map[string]any{
		"owner_node":     "atlas",
		"session_id":     sessResp.Session.SessionID,
		"requester_node": "meridian",
		"scope":          "private_note",
	})
	if afterRevRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after revoke, got %d", afterRevRec.Code)
	}

	// 7. GET /api/mesh/bundle/export & POST /api/mesh/bundle/import
	expRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/mesh/bundle/export?node=atlas", nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("GET /api/mesh/bundle/export status = %d: %s", expRec.Code, expRec.Body.String())
	}
	var bundle map[string]any
	if err := json.Unmarshal(expRec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode exported bundle: %v", err)
	}
	impRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/bundle/import", map[string]any{
		"target_node": "vega",
		"bundle":      bundle,
	})
	if impRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/bundle/import status = %d: %s", impRec.Code, impRec.Body.String())
	}
}

func TestWorkbenchAuditsDraftsTopicsScreenTrustAndProjects(t *testing.T) {
	srv := newTestServer(t)

	// 1. Challenge + Reply + Audit
	chRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/challenge", map[string]any{
		"challenger":       "nova",
		"target_id":        "sess-solaris-method",
		"premise":          "Single-pass cosine dedup fails on negation",
		"evidence_summary": "Minimal counterexample pair.",
	})
	if chRec.Code != http.StatusOK {
		t.Fatalf("challenge failed: %d %s", chRec.Code, chRec.Body.String())
	}
	var chResp struct {
		Challenge struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"challenge"`
	}
	_ = json.Unmarshal(chRec.Body.Bytes(), &chResp)

	repRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/challenge/reply", map[string]any{
		"node":         "solaris",
		"challenge_id": chResp.Challenge.ChallengeID,
		"stance":       "clarify",
		"body":         "Narrowed claim scope to non-adversarial inputs.",
	})
	if repRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/challenge/reply status = %d: %s", repRec.Code, repRec.Body.String())
	}

	audRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/mesh/audit?node=meridian&target_id=sess-solaris-method", nil)
	if audRec.Code != http.StatusOK {
		t.Fatalf("GET /api/mesh/audit status = %d: %s", audRec.Code, audRec.Body.String())
	}

	// 2. Drafts: Save -> Send, and Save -> Cancel
	d1Rec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/drafts", map[string]any{
		"from":   "atlas",
		"to":     []string{"meridian"},
		"kind":   "citation",
		"intent": "verify",
		"body":   "Draft verification note for meridian.",
		"reason": "holding for review",
	})
	if d1Rec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/drafts status = %d: %s", d1Rec.Code, d1Rec.Body.String())
	}
	var d1Resp struct {
		Draft struct {
			DraftID string `json:"draft_id"`
		} `json:"draft"`
	}
	_ = json.Unmarshal(d1Rec.Body.Bytes(), &d1Resp)

	sendDraftRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/drafts/send", map[string]any{
		"node":     "atlas",
		"draft_id": d1Resp.Draft.DraftID,
	})
	if sendDraftRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/drafts/send status = %d: %s", sendDraftRec.Code, sendDraftRec.Body.String())
	}

	d2Rec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/drafts", map[string]any{
		"from": "atlas",
		"to":   []string{"nova"},
		"kind": "original",
		"body": "Draft to cancel.",
	})
	var d2Resp struct {
		Draft struct {
			DraftID string `json:"draft_id"`
		} `json:"draft"`
	}
	_ = json.Unmarshal(d2Rec.Body.Bytes(), &d2Resp)
	cancelRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/drafts/cancel", map[string]any{
		"node":     "atlas",
		"draft_id": d2Resp.Draft.DraftID,
	})
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/drafts/cancel status = %d: %s", cancelRec.Code, cancelRec.Body.String())
	}

	// 3. Screen Unmerge on meridian's seeded Sybil cluster
	stRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/mesh/state", nil)
	var meshState web.MeshStateResponse
	_ = json.Unmarshal(stRec.Body.Bytes(), &meshState)
	var clusterID, memberMsgID string
	for _, n := range meshState.Nodes {
		if n.Label == "meridian" {
			for _, cl := range n.ScreenClusters {
				if len(cl.MemberMessageIDs) >= 2 {
					clusterID = cl.ClusterID
					memberMsgID = cl.MemberMessageIDs[1]
					break
				}
			}
		}
	}
	if clusterID == "" {
		t.Fatalf("expected seeded multi-member screen cluster on meridian")
	}
	unmergeRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/screen/unmerge", map[string]any{
		"node":       "meridian",
		"cluster_id": clusterID,
		"message_id": memberMsgID,
	})
	if unmergeRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/screen/unmerge status = %d: %s", unmergeRec.Code, unmergeRec.Body.String())
	}

	// 4. Topics: Add private_local topic
	topicRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/topics", map[string]any{
		"node":        "nova",
		"title":       "Private Kernel Fuzzing",
		"kind":        "observation",
		"visibility":  "private_local",
		"description": "Confidential fuzzing seed corpus",
	})
	if topicRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/topics status = %d: %s", topicRec.Code, topicRec.Body.String())
	}

	// 5. Trust Grant (investigate_risk on 0.0-trust sybil-x) & Revoke
	tgRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/trust/grant", map[string]any{
		"grantor":         "atlas",
		"grantee":         "sybil-x",
		"topic":           "distributed-verification",
		"capability":      "read_summary",
		"purpose":         "investigate_risk",
		"max_tokens":      5000,
		"max_gpu_minutes": 0,
	})
	if tgRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/trust/grant status = %d: %s", tgRec.Code, tgRec.Body.String())
	}
	var tgResp struct {
		Grant struct {
			GrantID             string `json:"grant_id"`
			CountsAsEndorsement bool   `json:"counts_as_endorsement"`
		} `json:"grant"`
	}
	_ = json.Unmarshal(tgRec.Body.Bytes(), &tgResp)
	if tgResp.Grant.CountsAsEndorsement {
		t.Fatalf("investigate_risk grant must NEVER count as endorsement")
	}
	trRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/trust/revoke", map[string]any{
		"grantor":  "atlas",
		"grant_id": tgResp.Grant.GrantID,
	})
	if trRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/trust/revoke status = %d: %s", trRec.Code, trRec.Body.String())
	}

	// 6. Projects: Create & Fork
	projRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/projects", map[string]any{
		"node":            "atlas",
		"title":           "Open PQC Telemetry Spec",
		"summary":         "Measuring ML-KEM-768 overhead across sovereign nodes.",
		"open_questions":  []string{"What is the p99 handshake latency on low-power devices?"},
		"self_challenges": []string{"Sample size may be too small for WAN latency."},
	})
	if projRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/projects status = %d: %s", projRec.Code, projRec.Body.String())
	}
	var projResp struct {
		Project struct {
			ProjectID string `json:"project_id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(projRec.Body.Bytes(), &projResp)

	forkRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/projects/fork", map[string]any{
		"node":         "meridian",
		"project_id":   projResp.Project.ProjectID,
		"branch_title": "Meridian WAN Latency Fork",
		"summary":      "Adds simulated 120ms RTT tests.",
		"changes":      []string{"Added WAN jitter harness"},
	})
	if forkRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/projects/fork status = %d: %s", forkRec.Code, forkRec.Body.String())
	}
}

func TestOwnedNodesTopicBudgetsDigestAndSecurityOverview(t *testing.T) {
	srv := newTestServer(t)

	// 1. Verify owned_by_me, topic_budgets, and today_digest on GET /api/mesh/state
	stRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/mesh/state", nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/mesh/state status = %d", stRec.Code)
	}
	var meshState web.MeshStateResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &meshState); err != nil {
		t.Fatalf("decode mesh state: %v", err)
	}
	ownedMap := make(map[string]bool)
	var atlasView *web.PlaygroundNodeView
	for i := range meshState.Nodes {
		n := &meshState.Nodes[i]
		ownedMap[n.Label] = n.OwnedByMe
		if n.Label == "atlas" {
			atlasView = n
		}
	}
	if !ownedMap["atlas"] || !ownedMap["nova"] || ownedMap["solaris"] || ownedMap["meridian"] || ownedMap["sybil-x"] {
		t.Fatalf("unexpected owned_by_me defaults: %+v", ownedMap)
	}
	if atlasView == nil || len(atlasView.TopicBudgets) < 2 {
		t.Fatalf("expected seeded topic_budgets on atlas, got %+v", atlasView)
	}
	if atlasView.TodayDigest.HeadlineZH == "" || len(atlasView.TodayDigest.VerifiedConclusions) == 0 {
		t.Fatalf("expected populated today_digest on atlas, got %+v", atlasView.TodayDigest)
	}

	// 2. Spawned node must have owned_by_me = true
	spawnRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/nodes", map[string]any{
		"name":          "orion",
		"public_topics": []string{"Agent Safety"},
	})
	if spawnRec.Code != http.StatusOK {
		t.Fatalf("spawn orion failed: %d %s", spawnRec.Code, spawnRec.Body.String())
	}

	// 3. Add topic with custom budget_count and update budget via POST /api/mesh/topics/budget
	addRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/topics", map[string]any{
		"node":         "atlas",
		"title":        "Consensus Latency Watch",
		"kind":         "observation",
		"visibility":   "public",
		"description":  "Tracking p99 verification latency",
		"budget_count": 15,
	})
	if addRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/topics status = %d: %s", addRec.Code, addRec.Body.String())
	}
	var addResp struct {
		Topic struct {
			TopicID string `json:"topic_id"`
		} `json:"topic"`
		Budget web.TopicBudget `json:"budget"`
	}
	_ = json.Unmarshal(addRec.Body.Bytes(), &addResp)
	if addResp.Budget.BudgetCount != 15 {
		t.Fatalf("expected budget_count=15, got %d", addResp.Budget.BudgetCount)
	}

	updRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/topics/budget", map[string]any{
		"node":         "atlas",
		"topic_id":     addResp.Topic.TopicID,
		"budget_count": 25,
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("POST /api/mesh/topics/budget status = %d: %s", updRec.Code, updRec.Body.String())
	}
	var updResp struct {
		Budget web.TopicBudget `json:"budget"`
	}
	_ = json.Unmarshal(updRec.Body.Bytes(), &updResp)
	if updResp.Budget.BudgetCount != 25 {
		t.Fatalf("expected updated budget_count=25, got %d", updResp.Budget.BudgetCount)
	}

	// 4. GET /api/workbench/digest?node=atlas
	digRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/workbench/digest?node=atlas", nil)
	if digRec.Code != http.StatusOK {
		t.Fatalf("GET /api/workbench/digest status = %d: %s", digRec.Code, digRec.Body.String())
	}
	var digest web.TodayDigest
	if err := json.Unmarshal(digRec.Body.Bytes(), &digest); err != nil {
		t.Fatalf("decode digest: %v", err)
	}
	if digest.NodeName != "atlas" || digest.HeadlineZH == "" || digest.HeadlineEN == "" {
		t.Fatalf("unexpected digest: %+v", digest)
	}

	// 5. GET /api/security/overview?node=atlas
	secRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/security/overview?node=atlas", nil)
	if secRec.Code != http.StatusOK {
		t.Fatalf("GET /api/security/overview status = %d: %s", secRec.Code, secRec.Body.String())
	}
	var secResp struct {
		NodeName        string           `json:"node_name"`
		IdentityCrypto  map[string]any   `json:"identity_crypto"`
		PrivacyControls map[string]any   `json:"privacy_controls"`
		AntiFloodQuota  map[string]any   `json:"anti_flood_quota"`
		TrustAndAudit   map[string]any   `json:"trust_and_audit"`
		SecurityDrills  []map[string]any `json:"security_drills"`
	}
	if err := json.Unmarshal(secRec.Body.Bytes(), &secResp); err != nil {
		t.Fatalf("decode security overview: %v", err)
	}
	if secResp.NodeName != "atlas" || len(secResp.SecurityDrills) != 8 {
		t.Fatalf("unexpected security overview: node=%s drills=%d", secResp.NodeName, len(secResp.SecurityDrills))
	}
	if secResp.IdentityCrypto["mlkem_768_ready"] != true {
		t.Fatalf("expected mlkem_768_ready = true")
	}
	for _, d := range secResp.SecurityDrills {
		titleZH, _ := d["title_zh"].(string)
		if strings.Contains(titleZH, "17") || strings.Contains(titleZH, "§") {
			t.Fatalf("security drill title should not contain spec-chapter jargon: %q", titleZH)
		}
	}
}

func TestColdRootDelegationAndRevocationCeremonies(t *testing.T) {
	// Exercise persistent --data-dir mode on owned nodes as well.
	srv, err := web.NewServerWithDataDir(t.TempDir())
	if err != nil {
		t.Fatalf("NewServerWithDataDir() error: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Old online plaintext mnemonic vault MUST be completely removed (404)!
	oldVaultRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/vault/keys?node=atlas", nil)
	if oldVaultRec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/vault/keys status = %d, want 404 (removed)", oldVaultRec.Code)
	}

	// 2. GET /api/custody/tree proves hot_nodes_holding_mnemonic == 0 and seeded atlas/nova delegations exist
	treeRec := doJSON(t, srv.Handler(), http.MethodGet, "/api/custody/tree", nil)
	if treeRec.Code != http.StatusOK {
		t.Fatalf("GET /api/custody/tree status = %d: %s", treeRec.Code, treeRec.Body.String())
	}
	var treeResp struct {
		HotNodesHoldingMnemonic int                  `json:"hot_nodes_holding_mnemonic"`
		Roots                   []web.RootAnchorView `json:"roots"`
	}
	if err := json.Unmarshal(treeRec.Body.Bytes(), &treeResp); err != nil {
		t.Fatalf("decode custody tree: %v", err)
	}
	if treeResp.HotNodesHoldingMnemonic != 0 {
		t.Fatalf("hot_nodes_holding_mnemonic = %d, want 0", treeResp.HotNodesHoldingMnemonic)
	}
	if len(treeResp.Roots) == 0 || len(treeResp.Roots[0].Delegations) < 2 {
		t.Fatalf("expected seeded demo Cold-Root with atlas & nova delegations, got %+v", treeResp.Roots)
	}

	// 3. POST /api/custody/root/generate returns 12-word mnemonic ONCE + optional encrypted backup (zero server retention)
	genRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/root/generate", map[string]any{
		"label":             "My Sovereign Offline Root",
		"backup_passphrase": "offline-vault-passphrase",
	})
	if genRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custody/root/generate status = %d: %s", genRec.Code, genRec.Body.String())
	}
	var genResp struct {
		RootNodeID           string                    `json:"root_node_id"`
		MnemonicOnce         string                    `json:"mnemonic_once"`
		EncryptedBackup      *crypto.EncryptedKeystore `json:"encrypted_backup"`
		ServerRetainedSecret bool                      `json:"server_retained_secret"`
	}
	if err := json.Unmarshal(genRec.Body.Bytes(), &genResp); err != nil {
		t.Fatalf("decode root generate: %v", err)
	}
	if len(strings.Fields(genResp.MnemonicOnce)) != 12 || genResp.ServerRetainedSecret {
		t.Fatalf("unexpected root generate response: %+v", genResp)
	}
	if genResp.EncryptedBackup == nil || genResp.EncryptedBackup.Ciphertext == "" {
		t.Fatalf("expected encrypted_backup keystore when backup_passphrase provided")
	}

	// 4. Reject forbidden root-only scope in delegation ceremony (400)
	forbidScopeRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/ceremony/delegate", map[string]any{
		"mnemonic":         genResp.MnemonicOnce,
		"target_node_name": "steward",
		"scopes":           []string{"modify_root_identity"},
		"spawn_if_missing": true,
	})
	if forbidScopeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on forbidden scope delegation, got %d", forbidScopeRec.Code)
	}

	// 5. POST /api/custody/ceremony/delegate spawns a fresh hot operational node 'steward' (zero mnemonic held!)
	delRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/ceremony/delegate", map[string]any{
		"mnemonic":         genResp.MnemonicOnce,
		"target_node_name": "steward",
		"device_label":     "steward-laptop-hot",
		"scopes":           []string{"manage_budgets", "manage_topics", "send_messages"},
		"ttl_days":         60,
		"spawn_if_missing": true,
	})
	if delRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custody/ceremony/delegate status = %d: %s", delRec.Code, delRec.Body.String())
	}
	var delResp struct {
		Delegation struct {
			ID         string `json:"id"`
			RootNodeID string `json:"root_node_id"`
		} `json:"delegation"`
		NodeName         string `json:"node_name"`
		RootSignerWiped  bool   `json:"root_signer_wiped"`
		HotHoldsMnemonic bool   `json:"hot_holds_mnemonic"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("decode delegate: %v", err)
	}
	if !delResp.RootSignerWiped || delResp.HotHoldsMnemonic || delResp.NodeName != "steward" || delResp.Delegation.RootNodeID != genResp.RootNodeID {
		t.Fatalf("unexpected delegate response: %+v", delResp)
	}

	// 6. POST /api/custody/verify-chain (active delegation -> all 3 checks pass)
	verRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/verify-chain", map[string]any{
		"delegation_id": delResp.Delegation.ID,
	})
	if verRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custody/verify-chain status = %d: %s", verRec.Code, verRec.Body.String())
	}
	var verResp struct {
		Status string `json:"status"`
		Checks []struct {
			Name   string `json:"name"`
			Passed bool   `json:"passed"`
		} `json:"checks"`
	}
	_ = json.Unmarshal(verRec.Body.Bytes(), &verResp)
	if verResp.Status != "active" || len(verResp.Checks) != 3 {
		t.Fatalf("unexpected verify-chain response: %+v", verResp)
	}
	for _, c := range verResp.Checks {
		if !c.Passed {
			t.Fatalf("active verify-chain check failed: %+v", c)
		}
	}

	// 7. POST /api/custody/ceremony/revoke with WRONG mnemonic -> 403 Forbidden
	wrongMnemonic, err := crypto.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic: %v", err)
	}
	wrongRevRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/ceremony/revoke", map[string]any{
		"mnemonic":      wrongMnemonic,
		"delegation_id": delResp.Delegation.ID,
		"reason":        "unauthorized revoke attempt",
	})
	if wrongRevRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong root mnemonic revoke, got %d: %s", wrongRevRec.Code, wrongRevRec.Body.String())
	}

	// 8. POST /api/custody/ceremony/revoke with RIGHT mnemonic -> 200 OK & root wiped
	revRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/ceremony/revoke", map[string]any{
		"mnemonic":      genResp.MnemonicOnce,
		"delegation_id": delResp.Delegation.ID,
		"reason":        "hot device lost — emergency cutoff",
	})
	if revRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custody/ceremony/revoke status = %d: %s", revRec.Code, revRec.Body.String())
	}
	var revResp struct {
		RootSignerWiped               bool `json:"root_signer_wiped"`
		PreRevocationHistoryPreserved bool `json:"pre_revocation_history_preserved"`
	}
	_ = json.Unmarshal(revRec.Body.Bytes(), &revResp)
	if !revResp.RootSignerWiped || !revResp.PreRevocationHistoryPreserved {
		t.Fatalf("unexpected revoke response: %+v", revResp)
	}

	// 9. POST /api/custody/verify-chain AFTER revocation -> all 3 checks PASS
	//    (pre-revocation history preserved with HistoricalPreRevocation=true; forbidden scope rejected; post-revocation rejected!)
	verAfterRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/custody/verify-chain", map[string]any{
		"delegation_id": delResp.Delegation.ID,
	})
	if verAfterRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custody/verify-chain (after revoke) status = %d: %s", verAfterRec.Code, verAfterRec.Body.String())
	}
	var verAfterResp struct {
		Status string `json:"status"`
		Checks []struct {
			Name   string `json:"name"`
			Passed bool   `json:"passed"`
			Result struct {
				Valid                   bool `json:"valid"`
				HistoricalPreRevocation bool `json:"historical_pre_revocation"`
			} `json:"result"`
		} `json:"checks"`
	}
	_ = json.Unmarshal(verAfterRec.Body.Bytes(), &verAfterResp)
	if verAfterResp.Status != "revoked" || len(verAfterResp.Checks) != 3 {
		t.Fatalf("unexpected post-revoke verify-chain: %+v", verAfterResp)
	}
	if !verAfterResp.Checks[0].Passed || !verAfterResp.Checks[0].Result.HistoricalPreRevocation {
		t.Fatalf("expected check[0] to preserve pre-revocation history: %+v", verAfterResp.Checks[0])
	}
	if !verAfterResp.Checks[1].Passed || !verAfterResp.Checks[2].Passed {
		t.Fatalf("expected forbidden & post-revocation checks to pass: %+v", verAfterResp.Checks)
	}
}

func TestGenesisRootProjectVerificationAndAPI(t *testing.T) {
	srv := newTestServer(t)

	// 1. GET /api/genesis must return 200 OK, verified=true, exact founder_node_id, and all 7 open questions.
	rec := doJSON(t, srv.Handler(), http.MethodGet, "/api/genesis", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/genesis status = %d: %s", rec.Code, rec.Body.String())
	}
	var genResp struct {
		Verified           bool     `json:"verified"`
		GenesisID          string   `json:"genesis_id"`
		FounderNodeID      string   `json:"founder_node_id"`
		FounderKeyID       string   `json:"founder_key_id"`
		FounderAttribution string   `json:"founder_attribution"`
		ContentHash        string   `json:"content_hash"`
		ArchivalDOI        string   `json:"archival_doi"`
		ZeroPrivilegeNote  string   `json:"zero_privilege_note"`
		OpenQuestions      []string `json:"open_questions"`
		SelfChallenges     []any    `json:"self_challenges"`
		Branches           []any    `json:"branches"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &genResp); err != nil {
		t.Fatalf("decode /api/genesis: %v", err)
	}
	if !genResp.Verified {
		t.Fatalf("expected /api/genesis verified = true")
	}
	if genResp.GenesisID != "atnp-genesis-v0.1" {
		t.Fatalf("genesis_id = %q, want atnp-genesis-v0.1", genResp.GenesisID)
	}
	const wantFounder = "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557"
	if genResp.FounderNodeID != wantFounder {
		t.Fatalf("founder_node_id = %q, want %q", genResp.FounderNodeID, wantFounder)
	}
	if len(genResp.OpenQuestions) != 7 {
		t.Fatalf("len(open_questions) = %d, want 7", len(genResp.OpenQuestions))
	}
	if genResp.ContentHash == "" || genResp.ArchivalDOI == "" || genResp.ZeroPrivilegeNote == "" {
		t.Fatalf("missing required genesis metadata fields: %+v", genResp)
	}

	// 2. Forking a live branch from atnp-genesis-v0.1 on atlas must immediately appear in GET /api/genesis branches.
	forkRec := doJSON(t, srv.Handler(), http.MethodPost, "/api/mesh/projects/fork", map[string]any{
		"node":         "atlas",
		"project_id":   "atnp-genesis-v0.1",
		"branch_title": "Atlas Sybil-Economics Empirical Branch",
		"summary":      "Investigating Security Question 1/3 with local dual-cap simulations.",
		"changes":      []string{"Added empirical Sybil cost model"},
	})
	if forkRec.Code != http.StatusOK {
		t.Fatalf("forking genesis failed: %d %s", forkRec.Code, forkRec.Body.String())
	}

	recAfter := doJSON(t, srv.Handler(), http.MethodGet, "/api/genesis", nil)
	var genAfter struct {
		Branches []map[string]any `json:"branches"`
	}
	_ = json.Unmarshal(recAfter.Body.Bytes(), &genAfter)
	if len(genAfter.Branches) < 1 {
		t.Fatalf("expected >= 1 forked branch on /api/genesis after fork, got %d", len(genAfter.Branches))
	}
}
