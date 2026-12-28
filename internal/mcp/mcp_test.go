package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/node"
)

func runRPC(t *testing.T, requests ...map[string]any) []rpcResponse {
	t.Helper()
	var inBuf bytes.Buffer
	for _, req := range requests {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	var outBuf bytes.Buffer
	srv := NewServer(&inBuf, &outBuf)
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	var responses []rpcResponse
	for _, line := range strings.Split(strings.TrimSpace(outBuf.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response line %q: %v", line, err)
		}
		responses = append(responses, resp)
	}
	return responses
}

func callToolJSON(t *testing.T, name string, args map[string]any) (ToolCallResult, map[string]any) {
	t.Helper()
	resps := runRPC(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if len(resps) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resps))
	}
	if resps[0].Error != nil {
		t.Fatalf("unexpected RPC error calling %s: %+v", name, resps[0].Error)
	}
	rawResult, err := json.Marshal(resps[0].Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var tcRes ToolCallResult
	if err := json.Unmarshal(rawResult, &tcRes); err != nil {
		t.Fatalf("unmarshal ToolCallResult: %v", err)
	}
	if len(tcRes.Content) == 0 {
		t.Fatalf("expected non-empty content for %s", name)
	}
	var payload map[string]any
	if !tcRes.IsError {
		if err := json.Unmarshal([]byte(tcRes.Content[0].Text), &payload); err != nil {
			t.Fatalf("unmarshal tool %s JSON text: %v\ntext=%s", name, err, tcRes.Content[0].Text)
		}
	}
	return tcRes, payload
}

func TestInitializePingAndToolsList(t *testing.T) {
	resps := runRPC(t,
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2024-11-05"}},
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		map[string]any{"jsonrpc": "2.0", "id": "ping-1", "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
	)

	// notifications/initialized must NOT produce a response -> 3 responses total.
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses (notification must be silent), got %d", len(resps))
	}

	// 1. initialize
	initMap, ok := resps[0].Result.(map[string]any)
	if !ok {
		t.Fatalf("initialize result not object: %T", resps[0].Result)
	}
	if initMap["protocolVersion"] != ProtocolVersion {
		t.Fatalf("protocolVersion = %v, want %s", initMap["protocolVersion"], ProtocolVersion)
	}
	srvInfo := initMap["serverInfo"].(map[string]any)
	if srvInfo["name"] != DefaultServerName {
		t.Fatalf("serverInfo.name = %v, want %s", srvInfo["name"], DefaultServerName)
	}

	// 2. ping
	if string(resps[1].ID) != `"ping-1"` {
		t.Fatalf("ping id = %s, want %q", string(resps[1].ID), `"ping-1"`)
	}
	if resps[1].Error != nil {
		t.Fatalf("ping error: %+v", resps[1].Error)
	}

	// 3. tools/list
	listMap := resps[2].Result.(map[string]any)
	toolsSlice := listMap["tools"].([]any)
	if len(toolsSlice) != 6 {
		t.Fatalf("expected 6 tools, got %d", len(toolsSlice))
	}
	wantNames := map[string]bool{
		"atnp_verify_genesis":    true,
		"atnp_conformance_check": true,
		"atnp_verify_delegation": true,
		"atnp_screen_message":    true,
		"atnp_estimate_quota":    true,
		"atnp_inspect_peer":      true,
	}
	for _, item := range toolsSlice {
		tm := item.(map[string]any)
		name := tm["name"].(string)
		delete(wantNames, name)
	}
	if len(wantNames) != 0 {
		t.Fatalf("missing tools in tools/list: %v", wantNames)
	}
}

func TestRPCErrorHandling(t *testing.T) {
	// Invalid JSON line + unknown method + unknown tool.
	in := strings.NewReader(
		"{bad json\n" +
			`{"jsonrpc":"2.0","id":10,"method":"nonexistent/method"}` + "\n" +
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}` + "\n",
	)
	var out bytes.Buffer
	if err := NewServer(in, &out).Serve(context.Background()); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 error responses, got %d: %s", len(lines), out.String())
	}
	var r0, r1, r2 rpcResponse
	_ = json.Unmarshal([]byte(lines[0]), &r0)
	_ = json.Unmarshal([]byte(lines[1]), &r1)
	_ = json.Unmarshal([]byte(lines[2]), &r2)

	if r0.Error == nil || r0.Error.Code != errCodeParseError {
		t.Fatalf("expected parse error %d, got %+v", errCodeParseError, r0.Error)
	}
	if r1.Error == nil || r1.Error.Code != errCodeMethodNotFound {
		t.Fatalf("expected method not found %d, got %+v", errCodeMethodNotFound, r1.Error)
	}
	if r2.Error == nil || r2.Error.Code != errCodeInvalidParams {
		t.Fatalf("expected invalid params %d, got %+v", errCodeInvalidParams, r2.Error)
	}
}

func TestToolVerifyGenesis(t *testing.T) {
	genesisPath := filepath.Join("..", "..", "protocol", "genesis", "atnp-genesis-v0.1.json")
	tcRes, payload := callToolJSON(t, "atnp_verify_genesis", map[string]any{
		"file": genesisPath,
	})
	if tcRes.IsError {
		t.Fatalf("atnp_verify_genesis failed: %s", tcRes.Content[0].Text)
	}
	if payload["valid"] != true {
		t.Fatalf("expected valid=true, got %+v", payload)
	}
	if payload["origin_proof_valid"] != true {
		t.Fatalf("expected origin_proof_valid=true, got %+v", payload)
	}
	if payload["founder_root_node_id"] != "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557" {
		t.Fatalf("unexpected founder_root_node_id: %v", payload["founder_root_node_id"])
	}
	if int(payload["open_questions_count"].(float64)) != 7 {
		t.Fatalf("expected 7 open questions, got %v", payload["open_questions_count"])
	}

	// Verify tampered genesis is caught.
	raw, err := os.ReadFile(genesisPath)
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	tampered := strings.Replace(string(raw), "Does AI have love?", "Tampered question?", 1)
	tmpFile := filepath.Join(t.TempDir(), "tampered-genesis.json")
	if err := os.WriteFile(tmpFile, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered genesis: %v", err)
	}
	_, tamperedPayload := callToolJSON(t, "atnp_verify_genesis", map[string]any{"file": tmpFile})
	if tamperedPayload["valid"] != false || tamperedPayload["origin_proof_valid"] != false {
		t.Fatalf("expected tampered genesis to fail verification, got %+v", tamperedPayload)
	}
}

func TestToolConformanceCheck(t *testing.T) {
	// Self-conformance when target_url is omitted.
	tcRes, payload := callToolJSON(t, "atnp_conformance_check", map[string]any{})
	if tcRes.IsError {
		t.Fatalf("atnp_conformance_check failed: %s", tcRes.Content[0].Text)
	}
	if payload["passed"] != true {
		t.Fatalf("expected self-conformance passed=true, got %+v", payload)
	}
	if int(payload["passed_count"].(float64)) < 6 {
		t.Fatalf("expected >= 6 passed checks, got %v", payload["passed_count"])
	}
}

func TestToolVerifyDelegation(t *testing.T) {
	_, root, err := crypto.GenerateOfflineRoot()
	if err != nil {
		t.Fatalf("GenerateOfflineRoot: %v", err)
	}
	defer root.Wipe()

	opKR, err := crypto.GenerateNodeKeyRing("principal:op-agent", "op-agent", model.TasteProfile{Purpose: "mcp test"})
	if err != nil {
		t.Fatalf("GenerateNodeKeyRing: %v", err)
	}
	opSignKey, err := opKR.ActiveSigningKey()
	if err != nil {
		t.Fatalf("ActiveSigningKey: %v", err)
	}

	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	del, err := root.IssueDelegationSession(
		opKR.NodeID(),
		opSignKey.KeyID,
		hex.EncodeToString(opSignKey.PublicKey),
		"",
		"test-laptop",
		[]model.DelegationScope{model.ScopePublishSessions, model.ScopeSendMessages},
		24*time.Hour,
		t0,
	)
	if err != nil {
		t.Fatalf("IssueDelegationSession: %v", err)
	}
	rev, err := root.IssueRevocationSession(del, "laptop lost", t0.Add(12*time.Hour))
	if err != nil {
		t.Fatalf("IssueRevocationSession: %v", err)
	}

	// 1. Valid allowed scope before revocation -> valid=true, historical_pre_revocation=true.
	_, res1 := callToolJSON(t, "atnp_verify_delegation", map[string]any{
		"delegation":  del,
		"revocations": []model.RevocationSession{rev},
		"scope":       model.ScopePublishSessions,
		"at_time":     t0.Add(6 * time.Hour).Format(time.RFC3339),
	})
	if res1["valid"] != true || res1["historical_pre_revocation"] != true {
		t.Fatalf("expected valid historical pre-revocation, got %+v", res1)
	}

	// 2. Post-revocation -> valid=false, revoked=true.
	_, res2 := callToolJSON(t, "atnp_verify_delegation", map[string]any{
		"delegation":  del,
		"revocations": []model.RevocationSession{rev},
		"scope":       model.ScopePublishSessions,
		"at_time":     t0.Add(13 * time.Hour).Format(time.RFC3339),
	})
	if res2["valid"] != false || res2["revoked"] != true {
		t.Fatalf("expected revoked=true, got %+v", res2)
	}

	// 3. Forbidden root-only scope -> valid=false, scope_forbidden=true.
	_, res3 := callToolJSON(t, "atnp_verify_delegation", map[string]any{
		"delegation": del,
		"scope":      model.ScopeModifyRootIdentity,
		"at_time":    t0.Add(1 * time.Hour).Format(time.RFC3339),
	})
	if res3["valid"] != false || res3["scope_forbidden"] != true {
		t.Fatalf("expected scope_forbidden=true, got %+v", res3)
	}

	// 4. Post-expiry -> valid=false, within_temporal_window=false.
	_, res4 := callToolJSON(t, "atnp_verify_delegation", map[string]any{
		"delegation": del,
		"scope":      model.ScopePublishSessions,
		"at_time":    t0.Add(25 * time.Hour).Format(time.RFC3339),
	})
	if res4["valid"] != false || res4["within_temporal_window"] != false {
		t.Fatalf("expected outside temporal window, got %+v", res4)
	}
}

func TestToolScreenMessage(t *testing.T) {
	// 1. Novel message without baseline -> accept_novel
	_, r1 := callToolJSON(t, "atnp_screen_message", map[string]any{
		"candidate_text": "Dual-cap daily quotas prevent zero-cost spam floods.",
	})
	cand1 := r1["candidate_result"].(map[string]any)
	if cand1["decision"] != string(model.ScreenAcceptNovel) {
		t.Fatalf("expected accept_novel, got %v", cand1["decision"])
	}

	// 2. Opposite polarity contradiction -> preserve_contradiction
	_, r2 := callToolJSON(t, "atnp_screen_message", map[string]any{
		"baseline_text":  "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
		"candidate_text": "Single-pass cosine deduplication is not safe and fails for preserving unique counterexamples.",
		"sender_trust":   0.0,
	})
	cand2 := r2["candidate_result"].(map[string]any)
	if cand2["decision"] != string(model.ScreenPreserveContradiction) {
		t.Fatalf("expected preserve_contradiction, got %v (rationale: %v)", cand2["decision"], cand2["rationale"])
	}

	// 3. Sybil duplicate from same origin -> dedup_sybil_cluster
	_, r3 := callToolJSON(t, "atnp_screen_message", map[string]any{
		"baseline_messages": []map[string]any{
			{
				"body":           "Attention is trust and daily dual-cap quotas stop low-effort spam.",
				"sender_node_id": "node:sybil-a",
				"origin_node_id": "node:sybil-origin",
				"sender_trust":   0.1,
			},
		},
		"candidate_text":      "Attention is trust and daily dual-cap quotas stop low-effort spam.",
		"candidate_sender_id": "node:sybil-b",
		"candidate_origin_id": "node:sybil-origin",
		"sender_trust":        0.0,
	})
	cand3 := r3["candidate_result"].(map[string]any)
	if cand3["decision"] != string(model.ScreenDedupSybilCluster) {
		t.Fatalf("expected dedup_sybil_cluster, got %v (rationale: %v)", cand3["decision"], cand3["rationale"])
	}
}

func TestToolEstimateQuota(t *testing.T) {
	// General message blocked when only correction reserve remains.
	_, r1 := callToolJSON(t, "atnp_estimate_quota", map[string]any{
		"payload_bytes":                  100,
		"recipient_count":                1,
		"max_messages":                   5,
		"max_bytes":                      2048,
		"reserved_for_corrections":       2,
		"reserved_bytes_for_corrections": 512,
		"already_sent_messages":          3,
		"already_sent_bytes":             300,
		"is_correction":                  false,
	})
	est1 := r1["estimate"].(map[string]any)
	if est1["allowed"] != false {
		t.Fatalf("expected general message blocked by correction reserve, got %+v", est1)
	}
	if int(est1["remaining_correction_messages"].(float64)) != 2 {
		t.Fatalf("expected 2 correction messages remaining, got %v", est1["remaining_correction_messages"])
	}

	// Correction message allowed into protected reserve.
	_, r2 := callToolJSON(t, "atnp_estimate_quota", map[string]any{
		"payload_bytes":                  100,
		"recipient_count":                2,
		"max_messages":                   5,
		"max_bytes":                      2048,
		"reserved_for_corrections":       2,
		"reserved_bytes_for_corrections": 512,
		"already_sent_messages":          3,
		"already_sent_bytes":             300,
		"is_correction":                  true,
	})
	est2 := r2["estimate"].(map[string]any)
	if est2["allowed"] != true {
		t.Fatalf("expected correction message allowed into reserve, got %+v", est2)
	}
	if int(est2["estimated_messages"].(float64)) != 2 || int(est2["estimated_bytes"].(float64)) != 200 {
		t.Fatalf("unexpected estimated cost: %+v", est2)
	}
}

func TestToolInspectPeer(t *testing.T) {
	n, err := node.NewNode(node.Config{
		Name:       "mcp-inspect-target",
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := n.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = n.Shutdown() }()

	tcRes, payload := callToolJSON(t, "atnp_inspect_peer", map[string]any{
		"peer_url": n.Addr(),
	})
	if tcRes.IsError {
		t.Fatalf("atnp_inspect_peer failed: %s", tcRes.Content[0].Text)
	}
	if payload["verified"] != true {
		t.Fatalf("expected verified=true, got %+v", payload)
	}
	if payload["handshake_verified"] != true {
		t.Fatalf("expected handshake_verified=true, got %+v", payload)
	}
	if payload["protocol_header"] != node.ProtocolVersion {
		t.Fatalf("protocol_header = %v, want %s", payload["protocol_header"], node.ProtocolVersion)
	}
	idMap := payload["identity"].(map[string]any)
	if idMap["node_id"] != n.ID() {
		t.Fatalf("identity.node_id = %v, want %s", idMap["node_id"], n.ID())
	}
}
