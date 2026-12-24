package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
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

func TestGenesisRootProjectOfflineVerification(t *testing.T) {
	genesisPath := filepath.Join("..", "..", "protocol", "genesis", "atnp-genesis-v0.1.json")
	raw, err := os.ReadFile(genesisPath)
	if err != nil {
		t.Fatalf("read genesis artifact: %v", err)
	}
	var artifact struct {
		Protocol              string             `json:"protocol"`
		GenesisID             string             `json:"genesis_id"`
		FounderPublicIdentity model.NodeIdentity `json:"founder_public_identity"`
		RootProject           model.RootProject  `json:"root_project"`
	}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		t.Fatalf("unmarshal genesis artifact: %v", err)
	}
	if artifact.Protocol != "atnp/0.1" || artifact.GenesisID != "atnp-genesis-v0.1" {
		t.Fatalf("unexpected genesis header: protocol=%q id=%q", artifact.Protocol, artifact.GenesisID)
	}
	if len(artifact.RootProject.OpenQuestions) != 7 {
		t.Fatalf("expected 7 genesis open questions, got %d", len(artifact.RootProject.OpenQuestions))
	}
	if len(artifact.FounderPublicIdentity.Keys) == 0 {
		t.Fatalf("genesis founder identity has no public keys")
	}
	pubBytes, err := hex.DecodeString(artifact.FounderPublicIdentity.Keys[0].PublicKey)
	if err != nil {
		t.Fatalf("decode founder public key: %v", err)
	}
	if got := crypto.DeriveNodeID(pubBytes); got != artifact.RootProject.FounderNodeID {
		t.Fatalf("founder node_id mismatch: derived=%s got=%s", got, artifact.RootProject.FounderNodeID)
	}
	res, err := crypto.VerifyRootProjectOrigin(artifact.FounderPublicIdentity, artifact.RootProject)
	if err != nil || !res.Valid {
		t.Fatalf("offline genesis OriginProof verification failed: res=%+v err=%v", res, err)
	}
}
