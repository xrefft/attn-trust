package web_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	if !strings.Contains(html, "Attention-as-Trust Studio") {
		t.Fatalf("GET / missing expected studio title")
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
