package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

func TestColdRootDelegationHotNodeAndStrangerVerification(t *testing.T) {
	mnemonic, root, err := GenerateOfflineRoot()
	if err != nil {
		t.Fatalf("GenerateOfflineRoot failed: %v", err)
	}
	if err := ValidateMnemonic(mnemonic); err != nil {
		t.Fatalf("offline root mnemonic invalid: %v", err)
	}

	// Re-deriving from the same mnemonic produces the exact same RootNodeID and public key.
	rootAgain, err := DeriveRootSignerFromMnemonic(mnemonic, "")
	if err != nil {
		t.Fatalf("DeriveRootSignerFromMnemonic failed: %v", err)
	}
	defer rootAgain.Wipe()
	if rootAgain.RootNodeID != root.RootNodeID || rootAgain.RootPublicKeyHex != root.RootPublicKeyHex {
		t.Fatalf("Cold Root derivation not deterministic: %s != %s", rootAgain.RootNodeID, root.RootNodeID)
	}

	// Spin up an online hot operational node — MUST NOT hold any root mnemonic.
	hotNode := newTestKeyRing(t, "laptop-ops")
	if hotNode.Mnemonic() != "" {
		t.Fatalf("CRITICAL: hot operational node must NOT store root mnemonic, got %q", hotNode.Mnemonic())
	}
	if hotNode.NodeID() == root.RootNodeID {
		t.Fatal("hot operational node ID must be distinct from Cold Root NodeID")
	}

	opSignKP, err := hotNode.ActiveSigningKey()
	if err != nil {
		t.Fatalf("hotNode.ActiveSigningKey failed: %v", err)
	}
	opKEMKP, err := hotNode.ActiveKEMKey()
	if err != nil {
		t.Fatalf("hotNode.ActiveKEMKey failed: %v", err)
	}

	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	del, err := root.IssueDelegationSession(
		hotNode.NodeID(),
		opSignKP.KeyID,
		hex.EncodeToString(opSignKP.PublicKey),
		opKEMKP.KeyID,
		"workstation-01",
		[]model.DelegationScope{model.ScopeSendMessages, model.ScopePublishSessions, model.ScopeManageTopics},
		7*24*time.Hour,
		now,
	)
	if err != nil {
		t.Fatalf("IssueDelegationSession failed: %v", err)
	}
	if err := VerifyDelegationSession(del); err != nil {
		t.Fatalf("VerifyDelegationSession failed: %v", err)
	}

	// Immediately wipe offline root private key from memory after ceremony.
	root.Wipe()
	if !root.IsWiped() {
		t.Fatal("expected root.IsWiped() == true")
	}
	if _, err := root.IssueDelegationSession(
		hotNode.NodeID(), opSignKP.KeyID, hex.EncodeToString(opSignKP.PublicKey), opKEMKP.KeyID,
		"after-wipe", nil, time.Hour, now,
	); !errors.Is(err, ErrRootSignerWiped) {
		t.Fatalf("expected ErrRootSignerWiped after Wipe(), got %v", err)
	}

	// Hot node signs an operational payload (using SignDigestAt).
	signTime := now.Add(2 * time.Hour)
	payloadHash, _ := CanonicalHash(map[string]string{"topic": "pqc-audit", "msg": "verified benchmark"})
	opSig, err := hotNode.SignDigestAt(opSignKP.KeyID, ScopeMessage, payloadHash, signTime)
	if err != nil {
		t.Fatalf("hotNode.SignDigestAt failed: %v", err)
	}

	// Stranger verifies operational signature solely via public DelegationSession (no root secret!).
	res := VerifyOperationalSignature([]byte(payloadHash), opSig, model.ScopeSendMessages, del, nil, signTime)
	if !res.Valid || res.RootNodeID != root.RootNodeID || res.DelegationID != del.ID || res.HistoricalPreRevocation {
		t.Fatalf("stranger chain verification failed: %+v", res)
	}

	// Also test raw digest signing directly with operational Ed25519 key.
	rawDigest := []byte("raw-session-digest-bytes")
	rawSigBytes := ed25519.Sign(ed25519.PrivateKey(opSignKP.PrivateKey), rawDigest)
	rawOpSig := model.Signature{
		SignerNodeID: hotNode.NodeID(),
		KeyID:        opSignKP.KeyID,
		Algorithm:    model.AlgEd25519,
		Scope:        ScopeSession,
		Value:        base64.StdEncoding.EncodeToString(rawSigBytes),
		SignedAt:     signTime,
	}
	rawRes := VerifyOperationalSignature(rawDigest, rawOpSig, model.ScopePublishSessions, del, nil, signTime)
	if !rawRes.Valid {
		t.Fatalf("raw digest operational verification failed: %+v", rawRes)
	}

	// Tampered digest MUST fail verification.
	badRes := VerifyOperationalSignature([]byte("tampered-digest"), rawOpSig, model.ScopePublishSessions, del, nil, signTime)
	if badRes.Valid {
		t.Fatal("expected tampered digest to fail VerifyOperationalSignature")
	}
}

func TestDelegationForbiddenScopesAndExpiration(t *testing.T) {
	_, root, err := GenerateOfflineRoot()
	if err != nil {
		t.Fatalf("GenerateOfflineRoot failed: %v", err)
	}
	defer root.Wipe()

	hotNode := newTestKeyRing(t, "hot-1")
	opKP, _ := hotNode.ActiveSigningKey()
	opPubHex := hex.EncodeToString(opKP.PublicKey)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	// Attempting to issue a delegation with a forbidden root-only scope MUST fail.
	if _, err := root.IssueDelegationSession(
		hotNode.NodeID(), opKP.KeyID, opPubHex, "", "dev",
		[]model.DelegationScope{model.ScopeSendMessages, model.ScopeModifyRootIdentity},
		24*time.Hour, now,
	); !errors.Is(err, ErrForbiddenScope) {
		t.Fatalf("expected ErrForbiddenScope, got %v", err)
	}

	// Issue a valid limited delegation (only ScopeSendMessages).
	del, err := root.IssueDelegationSession(
		hotNode.NodeID(), opKP.KeyID, opPubHex, "", "dev",
		[]model.DelegationScope{model.ScopeSendMessages},
		1*time.Hour, now,
	)
	if err != nil {
		t.Fatalf("IssueDelegationSession failed: %v", err)
	}

	hash, _ := CanonicalHash(map[string]string{"action": "attempt-root-change"})
	sig, err := hotNode.SignDigestAt(opKP.KeyID, ScopeMessage, hash, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("SignDigestAt failed: %v", err)
	}

	// 1. Forbidden scope (ScopeModifyRootIdentity) MUST be rejected even with a valid hot signature.
	resForbidden := VerifyOperationalSignature([]byte(hash), sig, model.ScopeModifyRootIdentity, del, nil, now.Add(10*time.Minute))
	if resForbidden.Valid {
		t.Fatalf("expected forbidden scope to be rejected, got %+v", resForbidden)
	}

	// 2. Unlisted scope (ScopeManageBudgets) MUST be rejected.
	resUnlisted := VerifyOperationalSignature([]byte(hash), sig, model.ScopeManageBudgets, del, nil, now.Add(10*time.Minute))
	if resUnlisted.Valid {
		t.Fatalf("expected ungranted scope to be rejected, got %+v", resUnlisted)
	}

	// 3. Expired delegation MUST be rejected.
	expiredTime := now.Add(2 * time.Hour)
	expiredSig, _ := hotNode.SignDigestAt(opKP.KeyID, ScopeMessage, hash, expiredTime)
	resExpired := VerifyOperationalSignature([]byte(hash), expiredSig, model.ScopeSendMessages, del, nil, expiredTime)
	if resExpired.Valid {
		t.Fatalf("expected expired delegation to be rejected, got %+v", resExpired)
	}

	// 4. Before IssuedAt MUST be rejected.
	earlyTime := now.Add(-1 * time.Minute)
	resEarly := VerifyOperationalSignature([]byte(hash), sig, model.ScopeSendMessages, del, nil, earlyTime)
	if resEarly.Valid {
		t.Fatalf("expected pre-IssuedAt signature to be rejected, got %+v", resEarly)
	}
}

func TestDelegationCompromiseRevocationAndHotNodeReplacement(t *testing.T) {
	mnemonic, root, err := GenerateOfflineRoot()
	if err != nil {
		t.Fatalf("GenerateOfflineRoot failed: %v", err)
	}

	tIssue := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	tWorkBefore := tIssue.Add(1 * time.Hour)
	tRevoke := tIssue.Add(3 * time.Hour)
	tAttackerAfter := tIssue.Add(4 * time.Hour)

	// Old hot node receives DelegationSession #1.
	oldHot := newTestKeyRing(t, "laptop-old")
	oldKP, _ := oldHot.ActiveSigningKey()
	del1, err := root.IssueDelegationSession(
		oldHot.NodeID(), oldKP.KeyID, hex.EncodeToString(oldKP.PublicKey), "", "laptop-old",
		model.DefaultAllowedOperationalScopes(), 30*24*time.Hour, tIssue,
	)
	if err != nil {
		t.Fatalf("IssueDelegationSession(old) failed: %v", err)
	}
	root.Wipe()

	// Legitimate work signed BEFORE compromise/revocation.
	histHash, _ := CanonicalHash(map[string]string{"work": "honest-session-before-theft"})
	histSig, err := oldHot.SignDigestAt(oldKP.KeyID, ScopeSession, histHash, tWorkBefore)
	if err != nil {
		t.Fatalf("SignDigestAt(before) failed: %v", err)
	}

	// Laptop is stolen! Owner brings Cold Root online from mnemonic to issue RevocationSession + new DelegationSession.
	recoveredRoot, err := DeriveRootSignerFromMnemonic(mnemonic, "")
	if err != nil {
		t.Fatalf("DeriveRootSignerFromMnemonic failed: %v", err)
	}
	defer recoveredRoot.Wipe()

	rev, err := recoveredRoot.IssueRevocationSession(del1, "laptop-old stolen; key compromised", tRevoke)
	if err != nil {
		t.Fatalf("IssueRevocationSession failed: %v", err)
	}
	if err := VerifyRevocationSession(rev); err != nil {
		t.Fatalf("VerifyRevocationSession failed: %v", err)
	}

	// 1. Pre-revocation work MUST remain VALID with HistoricalPreRevocation == true.
	histRes := VerifyOperationalSignature([]byte(histHash), histSig, model.ScopePublishSessions, del1, []model.RevocationSession{rev}, tWorkBefore)
	if !histRes.Valid || !histRes.HistoricalPreRevocation {
		t.Fatalf("expected pre-revocation work to remain valid with HistoricalPreRevocation=true, got %+v", histRes)
	}

	// 2. Post-revocation attacker signature using stolen key MUST be REJECTED.
	attackHash, _ := CanonicalHash(map[string]string{"work": "malicious-endorsement"})
	attackSig, _ := oldHot.SignDigestAt(oldKP.KeyID, ScopeSession, attackHash, tAttackerAfter)
	attackRes := VerifyOperationalSignature([]byte(attackHash), attackSig, model.ScopePublishSessions, del1, []model.RevocationSession{rev}, tAttackerAfter)
	if attackRes.Valid {
		t.Fatalf("expected post-revocation attacker signature to be rejected, got %+v", attackRes)
	}

	// 3. Signature at exact EffectiveAt boundary is also rejected (!signedAt.Before(EffectiveAt)).
	boundarySig, _ := oldHot.SignDigestAt(oldKP.KeyID, ScopeSession, attackHash, tRevoke)
	boundaryRes := VerifyOperationalSignature([]byte(attackHash), boundarySig, model.ScopePublishSessions, del1, []model.RevocationSession{rev}, tRevoke)
	if boundaryRes.Valid {
		t.Fatalf("expected signature at exact EffectiveAt to be rejected, got %+v", boundaryRes)
	}

	// 4. New replacement hot node receives fresh DelegationSession under the SAME RootNodeID.
	newHot := newTestKeyRing(t, "laptop-new")
	newKP, _ := newHot.ActiveSigningKey()
	del2, err := recoveredRoot.IssueDelegationSession(
		newHot.NodeID(), newKP.KeyID, hex.EncodeToString(newKP.PublicKey), "", "laptop-new",
		model.DefaultAllowedOperationalScopes(), 30*24*time.Hour, tRevoke.Add(5*time.Minute),
	)
	if err != nil {
		t.Fatalf("IssueDelegationSession(new) failed: %v", err)
	}
	if del2.RootNodeID != del1.RootNodeID {
		t.Fatalf("replacement delegation root_node_id %s != original %s", del2.RootNodeID, del1.RootNodeID)
	}

	newWorkTime := tRevoke.Add(10 * time.Minute)
	newHash, _ := CanonicalHash(map[string]string{"work": "continued-work-on-new-device"})
	newSig, _ := newHot.SignDigestAt(newKP.KeyID, ScopeSession, newHash, newWorkTime)
	newRes := VerifyOperationalSignature([]byte(newHash), newSig, model.ScopePublishSessions, del2, []model.RevocationSession{rev}, newWorkTime)
	if !newRes.Valid || newRes.HistoricalPreRevocation || newRes.RootNodeID != del1.RootNodeID {
		t.Fatalf("expected new hot node delegation to verify cleanly under same RootNodeID, got %+v", newRes)
	}
}

func TestEncryptedRootKeystoreExportImport(t *testing.T) {
	mnemonic, root, err := GenerateOfflineRoot()
	if err != nil {
		t.Fatalf("GenerateOfflineRoot failed: %v", err)
	}
	expectedRootID := root.RootNodeID
	expectedPubHex := root.RootPublicKeyHex
	root.Wipe()

	passphrase := "offline-vault-passphrase-2026!"
	ks, err := ExportEncryptedRootKeystore(mnemonic, expectedRootID, passphrase)
	if err != nil {
		t.Fatalf("ExportEncryptedRootKeystore failed: %v", err)
	}
	if ks.NodeID != expectedRootID || ks.KDFRounds != 100000 {
		t.Fatalf("unexpected root keystore metadata: %+v", ks)
	}

	rawJSON, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if strings.Contains(string(rawJSON), mnemonic) {
		t.Fatal("plaintext root mnemonic leaked into EncryptedKeystore JSON")
	}

	var parsed EncryptedKeystore
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	// Wrong passphrase MUST fail cleanly.
	if _, _, err := ImportEncryptedRootKeystore(&parsed, "wrong-pass"); !errors.Is(err, ErrKeystoreDecryptFailed) {
		t.Fatalf("expected ErrKeystoreDecryptFailed on wrong passphrase, got %v", err)
	}

	// Tampered ciphertext MUST fail cleanly.
	tampered := parsed
	rawCT, _ := base64.StdEncoding.DecodeString(parsed.Ciphertext)
	rawCT[0] ^= 0xFF
	tampered.Ciphertext = base64.StdEncoding.EncodeToString(rawCT)
	if _, _, err := ImportEncryptedRootKeystore(&tampered, passphrase); !errors.Is(err, ErrKeystoreDecryptFailed) {
		t.Fatalf("expected ErrKeystoreDecryptFailed on tampered ciphertext, got %v", err)
	}

	// Valid import recovers exact mnemonic and RootSigner.
	gotMnemonic, gotRoot, err := ImportEncryptedRootKeystore(&parsed, passphrase)
	if err != nil {
		t.Fatalf("ImportEncryptedRootKeystore failed: %v", err)
	}
	defer gotRoot.Wipe()

	if gotMnemonic != mnemonic {
		t.Fatal("recovered root mnemonic mismatch")
	}
	if gotRoot.RootNodeID != expectedRootID || gotRoot.RootPublicKeyHex != expectedPubHex {
		t.Fatalf("recovered RootSigner mismatch: got %s, want %s", gotRoot.RootNodeID, expectedRootID)
	}
}
