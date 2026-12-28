package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

func BenchmarkEd25519SignVerify(b *testing.B) {
	kr, err := GenerateNodeKeyRing("prin-bench", "bench-ed25519", model.TasteProfile{
		Purpose:        "Benchmark Ed25519 sign and verify",
		StyleBiasGuard: true,
		UpdatedAt:      time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		b.Fatalf("GenerateNodeKeyRing failed: %v", err)
	}
	pubID := kr.PublicIdentity()
	baseMsg := model.PropagationMessage{
		MessageID:        "msg-bench-001",
		Kind:             model.MsgCitation,
		SenderNodeID:     kr.NodeID(),
		RecipientNodeIDs: []string{"node:000000000000000000000000000000000000000000000000"},
		CitationIntent:   model.IntentVerify,
		OriginNodeID:     kr.NodeID(),
		PayloadSummary:   "Verified reproducible benchmark fixture",
		PayloadBody:      "Independent reproduction passed all deterministic checks with zero discrepancies.",
		PayloadBytes:     128,
		CreatedAt:        time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg := baseMsg
		if _, err := SignMessage(kr, &msg); err != nil {
			b.Fatalf("SignMessage failed: %v", err)
		}
		res, err := VerifyMessage(pubID, msg)
		if err != nil || !res.Valid {
			b.Fatalf("VerifyMessage failed: res=%+v err=%v", res, err)
		}
	}
}

func BenchmarkMLKEM768EncapDecap(b *testing.B) {
	kemKP, err := GenerateMLKEM768KeyPair()
	if err != nil {
		b.Fatalf("GenerateMLKEM768KeyPair failed: %v", err)
	}
	encapBytes := kemKP.EncapsulationKey.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ss1, ct, err := EncapsulateMLKEM768(encapBytes)
		if err != nil {
			b.Fatalf("EncapsulateMLKEM768 failed: %v", err)
		}
		ss2, err := DecapsulateMLKEM768(kemKP.DecapsulationKey, ct)
		if err != nil {
			b.Fatalf("DecapsulateMLKEM768 failed: %v", err)
		}
		if !bytes.Equal(ss1, ss2) {
			b.Fatal("ML-KEM-768 shared secret mismatch")
		}
	}
}

func BenchmarkCanonicalHashSHA384(b *testing.B) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sess := model.Session{
		SessionID:       "sess-bench-001",
		OriginSessionID: "sess-bench-001",
		DeclaredNodeID:  "node:b05928bfabe68263a1c27cdcea81daaf81ef11cea1aa5557",
		Title:           "ATNP/0.1 Canonicalization and SHA-384 Content Addressing Benchmark",
		Summary:         "Evaluates deterministic ATNP-JCS serialization and SHA-384 digest throughput over a realistic Session object.",
		Status:          model.SessionCompleted,
		TotalAttempts:   5,
		ShownAttempts:   5,
		StartedAt:       now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, err := CanonicalHash(sess)
		if err != nil || len(h) != len("sha384:")+96 {
			b.Fatalf("CanonicalHash failed: h=%q err=%v", h, err)
		}
	}
}

func BenchmarkAES256GCMSelectiveDisclosure(b *testing.B) {
	alice, err := GenerateNodeKeyRing("prin-alice", "alice-bench", model.TasteProfile{Purpose: "Selective disclosure benchmark"})
	if err != nil {
		b.Fatalf("GenerateNodeKeyRing(alice) failed: %v", err)
	}
	bob, err := GenerateNodeKeyRing("prin-bob", "bob-bench", model.TasteProfile{Purpose: "Selective disclosure verifier"})
	if err != nil {
		b.Fatalf("GenerateNodeKeyRing(bob) failed: %v", err)
	}
	bobKEM, err := bob.ActiveKEMKey()
	if err != nil {
		b.Fatalf("bob.ActiveKEMKey failed: %v", err)
	}
	bobEncapBytes := bobKEM.EncapsulationKey.Bytes()
	alicePub := alice.PublicIdentity()

	secrets := map[string]string{
		"test_logs":     "PASS TestFocusTrap (0.04s) - 12/12 assertions passed",
		"client_code":   "SECRET_PROPRIETARY_IMPLEMENTATION_REDACTED",
		"benchmark_csv": "p50=0.05ms,p99=0.18ms",
	}
	redacted := []string{"client_code"}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	envTemplate, _, err := EncryptPrivatePayload(alice, bobEncapBytes, secrets, redacted, "Client source code redacted.")
	if err != nil {
		b.Fatalf("EncryptPrivatePayload setup failed: %v", err)
	}
	grant, err := IssueDisclosureGrant(alice, &envTemplate, bob.NodeID(), []string{"test_logs", "benchmark_csv"}, "independent_audit", 24*time.Hour, now)
	if err != nil {
		b.Fatalf("IssueDisclosureGrant setup failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, aesKey, err := EncryptPrivatePayload(alice, bobEncapBytes, secrets, redacted, "Client source code redacted.")
		if err != nil {
			b.Fatalf("EncryptPrivatePayload failed: %v", err)
		}
		env.DisclosureGrants = []model.DisclosureGrant{grant}
		disclosed, err := DecryptWithGrant(alicePub, env, grant, bob.NodeID(), []string{"test_logs", "benchmark_csv"}, aesKey, now.Add(time.Minute))
		if err != nil || len(disclosed) != 2 {
			b.Fatalf("DecryptWithGrant failed: len=%d err=%v", len(disclosed), err)
		}
	}
}

func BenchmarkColdRootDelegationVerify(b *testing.B) {
	_, root, err := GenerateOfflineRoot()
	if err != nil {
		b.Fatalf("GenerateOfflineRoot failed: %v", err)
	}
	defer root.Wipe()

	hotKR, err := GenerateNodeKeyRing("prin-hot", "hot-bench", model.TasteProfile{Purpose: "Delegated hot node"})
	if err != nil {
		b.Fatalf("GenerateNodeKeyRing(hot) failed: %v", err)
	}
	hotSignKP, err := hotKR.ActiveSigningKey()
	if err != nil {
		b.Fatalf("hotKR.ActiveSigningKey failed: %v", err)
	}
	hotKEMKP, err := hotKR.ActiveKEMKey()
	if err != nil {
		b.Fatalf("hotKR.ActiveKEMKey failed: %v", err)
	}

	issuedAt := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	del, err := root.IssueDelegationSession(
		hotKR.NodeID(),
		hotSignKP.KeyID,
		hex.EncodeToString(hotSignKP.PublicKey),
		hotKEMKP.KeyID,
		"bench-hot-node",
		model.DefaultAllowedOperationalScopes(),
		24*time.Hour,
		issuedAt,
	)
	if err != nil {
		b.Fatalf("IssueDelegationSession failed: %v", err)
	}

	revAt := issuedAt.Add(6 * time.Hour)
	rev, err := root.IssueRevocationSession(del, "scheduled key rotation", revAt)
	if err != nil {
		b.Fatalf("IssueRevocationSession failed: %v", err)
	}
	revs := []model.RevocationSession{rev}

	signedAt := issuedAt.Add(2 * time.Hour) // pre-revocation historical work
	payloadHash, err := CanonicalHash(map[string]string{"action": "publish_session", "id": "sess-bench-001"})
	if err != nil {
		b.Fatalf("CanonicalHash failed: %v", err)
	}
	opSig, err := hotKR.SignDigestAt(hotSignKP.KeyID, ScopeSession, payloadHash, signedAt)
	if err != nil {
		b.Fatalf("SignDigestAt failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := VerifyOperationalSignature(nil, opSig, model.ScopePublishSessions, del, revs, signedAt)
		if !res.Valid || !res.HistoricalPreRevocation {
			b.Fatalf("VerifyOperationalSignature failed: %+v", res)
		}
	}
}
