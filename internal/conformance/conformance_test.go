package conformance

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/xrefft/attn-trust/internal/node"
)

func TestGenerateVectorsDeterministicAndVerify(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	if err := GenerateVectors(dir1); err != nil {
		t.Fatalf("GenerateVectors(dir1): %v", err)
	}
	if err := GenerateVectors(dir2); err != nil {
		t.Fatalf("GenerateVectors(dir2): %v", err)
	}

	files := []string{
		"canonical_and_crypto.json",
		"delegation_chain.json",
		"quota_and_screening.json",
		"portable_bundle.json",
	}
	for _, f := range files {
		b1, err := os.ReadFile(filepath.Join(dir1, f))
		if err != nil {
			t.Fatalf("read dir1/%s: %v", f, err)
		}
		b2, err := os.ReadFile(filepath.Join(dir2, f))
		if err != nil {
			t.Fatalf("read dir2/%s: %v", f, err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("vector file %s is NOT deterministic across runs (len1=%d len2=%d)", f, len(b1), len(b2))
		}
	}

	rep, err := VerifyVectors(dir1)
	if err != nil {
		t.Fatalf("VerifyVectors(dir1) failed: %v (report=%+v)", err, rep)
	}
	if !rep.Passed || rep.FailedCount != 0 {
		t.Fatalf("expected all vector checks to pass, got passed=%d failed=%d", rep.PassedCount, rep.FailedCount)
	}
}

func TestRunSelfConformance(t *testing.T) {
	rep, err := RunSelfConformance()
	if err != nil {
		t.Fatalf("RunSelfConformance failed: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected self-conformance to pass: %+v", rep)
	}
	if rep.FailedCount != 0 || rep.PassedCount < 7 {
		t.Fatalf("unexpected check counts: passed=%d failed=%d", rep.PassedCount, rep.FailedCount)
	}
}

func TestProtocolHeadersOnAllP2PResponses(t *testing.T) {
	n, err := node.NewNode(node.Config{
		Name:       "proto-header-test",
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := n.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = n.Shutdown() }()

	endpoints := []string{
		"/p2p/protocol",
		"/p2p/identity",
		"/p2p/challenges",
		"/p2p/snapshot",
		"/p2p/pull", // 400 error response MUST also carry ATNP headers!
	}
	for _, ep := range endpoints {
		resp, err := http.Get(n.Addr() + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("X-ATNP-Protocol"); got != node.ProtocolVersion {
			t.Errorf("GET %s: X-ATNP-Protocol = %q, want %q", ep, got, node.ProtocolVersion)
		}
		if got := resp.Header.Get("X-ATNP-Node-ID"); got != n.ID() {
			t.Errorf("GET %s: X-ATNP-Node-ID = %q, want %q", ep, got, n.ID())
		}
	}
}
