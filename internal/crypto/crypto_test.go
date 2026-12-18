package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

func newTestKeyRing(t *testing.T, pseudonym string) *NodeKeyRing {
	t.Helper()
	kr, err := GenerateNodeKeyRing("prin-"+pseudonym, pseudonym, model.TasteProfile{
		Purpose:        "Verify reproducible engineering work",
		StyleBiasGuard: true,
		UpdatedAt:      time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("GenerateNodeKeyRing(%s) failed: %v", pseudonym, err)
	}
	return kr
}

func TestEd25519IdentityAndCanonicalHash(t *testing.T) {
	kr := newTestKeyRing(t, "alice")
	if !strings.HasPrefix(kr.NodeID(), "node:") || len(kr.NodeID()) != len("node:")+48 {
		t.Fatalf("unexpected canonical NodeID format: %q", kr.NodeID())
	}

	kp, err := kr.ActiveSigningKey()
	if err != nil {
		t.Fatalf("ActiveSigningKey failed: %v", err)
	}
	if kp.Algorithm != model.AlgEd25519 || len(kp.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected Ed25519 key metadata: alg=%s publen=%d", kp.Algorithm, len(kp.PublicKey))
	}
	if DeriveNodeID(kp.PublicKey) != kr.NodeID() {
		t.Fatalf("DeriveNodeID mismatch")
	}

	// Deterministic SHA-384 canonical hash regardless of map insertion order.
	m1 := map[string]any{"b": 2, "a": "hello", "nested": map[string]int{"y": 9, "x": 1}}
	m2 := map[string]any{"nested": map[string]int{"x": 1, "y": 9}, "a": "hello", "b": 2}
	h1, err := CanonicalHash(m1)
	if err != nil {
		t.Fatalf("CanonicalHash(m1) failed: %v", err)
	}
	h2, err := CanonicalHash(m2)
	if err != nil {
		t.Fatalf("CanonicalHash(m2) failed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("CanonicalHash not deterministic: %s != %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "sha384:") || len(h1) != len("sha384:")+96 {
		t.Fatalf("unexpected SHA-384 hash format: %q", h1)
	}
}

func TestSignVerifyDomainObjectsAndTamperDetection(t *testing.T) {
	alice := newTestKeyRing(t, "alice")
	bob := newTestKeyRing(t, "bob")
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// 1. Session sign/verify + tamper detection
	sess := model.Session{
		SessionID:       "sess-1",
		OriginSessionID: "sess-1",
		DeclaredNodeID:  alice.NodeID(),
		Title:           "Fix keyboard focus trap",
		Summary:         "Added focus sentinel and regression tests",
		Status:          model.SessionCompleted,
		StartedAt:       now,
	}
	if _, err := SignSession(alice, &sess); err != nil {
		t.Fatalf("SignSession failed: %v", err)
	}
	if !strings.HasPrefix(sess.VersionHash, "sha384:") {
		t.Fatalf("expected sha384 version hash, got %q", sess.VersionHash)
	}
	res, err := VerifySession(alice.PublicIdentity(), sess)
	if err != nil || !res.Valid || res.Suspicious {
		t.Fatalf("VerifySession failed: res=%+v err=%v", res, err)
	}

	// Wrong identity must fail.
	if _, err := VerifySession(bob.PublicIdentity(), sess); err == nil {
		t.Fatal("expected VerifySession with wrong identity to fail")
	}

	// Tampering with session content must be detected.
	tamperedSess := sess
	tamperedSess.Summary = "Claimed 100x speedup without running tests"
	if res, err := VerifySession(alice.PublicIdentity(), tamperedSess); !errors.Is(err, ErrTamperedPayload) || res.Valid {
		t.Fatalf("expected ErrTamperedPayload on tampered session, got res=%+v err=%v", res, err)
	}

	// 2. PropagationMessage sign/verify + tamper detection
	msg := model.PropagationMessage{
		MessageID:        "msg-1",
		Kind:             model.MsgCitation,
		SenderNodeID:     alice.NodeID(),
		RecipientNodeIDs: []string{bob.NodeID()},
		CitationIntent:   model.IntentVerify,
		OriginNodeID:     alice.NodeID(),
		PayloadSummary:   "Reproduced focus trap fix",
		PayloadBody:      "All 12 keyboard navigation tests passed locally.",
		PayloadBytes:     128,
		CreatedAt:        now,
	}
	if _, err := SignMessage(alice, &msg); err != nil {
		t.Fatalf("SignMessage failed: %v", err)
	}
	if res, err := VerifyMessage(alice.PublicIdentity(), msg); err != nil || !res.Valid {
		t.Fatalf("VerifyMessage failed: res=%+v err=%v", res, err)
	}
	tamperedMsg := msg
	tamperedMsg.PayloadBody = "Forged endorsement"
	if _, err := VerifyMessage(alice.PublicIdentity(), tamperedMsg); !errors.Is(err, ErrTamperedPayload) {
		t.Fatalf("expected ErrTamperedPayload on tampered message, got %v", err)
	}

	// 3. Challenge sign/verify + replies do not break original signature + tamper detection
	ch := model.Challenge{
		ChallengeID:             "ch-1",
		ChallengerNodeID:        bob.NodeID(),
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "sess-review-1",
		TargetID:                sess.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       sess.VersionHash,
		CheckedScope:            "Escape key behavior in nested dialogs",
		Evidence: []model.EvidenceItem{
			{ID: "ev-1", Kind: "counterexample", Summary: "Nested dialog still traps Tab", IndependentSource: true},
		},
		Status:    model.ChallengeOpen,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := SignChallenge(bob, &ch); err != nil {
		t.Fatalf("SignChallenge failed: %v", err)
	}
	// Appending replies and updating status must preserve original challenge signature.
	ch.Status = model.ChallengeResponded
	ch.Replies = append(ch.Replies, model.ChallengeReply{
		ReplyID:      "rep-1",
		AuthorNodeID: alice.NodeID(),
		Kind:         "response",
		Body:         "Confirmed; fixing nested dialog focus stack.",
		CreatedAt:    now.Add(10 * time.Minute),
	})
	if res, err := VerifyChallenge(bob.PublicIdentity(), ch); err != nil || !res.Valid {
		t.Fatalf("VerifyChallenge after reply failed: res=%+v err=%v", res, err)
	}
	tamperedCh := ch
	tamperedCh.CheckedScope = "Altered scope"
	if _, err := VerifyChallenge(bob.PublicIdentity(), tamperedCh); !errors.Is(err, ErrTamperedPayload) {
		t.Fatalf("expected ErrTamperedPayload on tampered challenge, got %v", err)
	}

	// 4. RootProject OriginProof sign/verify + branches allowed + origin tamper detected
	proj := model.RootProject{
		ProjectID:       "proj-root-1",
		OriginSessionID: sess.SessionID,
		FounderNodeID:   alice.NodeID(),
		Title:           "Attention-as-Trust Open Research",
		Vision:          "Decentralized evidence-backed trust without global scoreboards",
		CreatedAt:       now,
		UpdatedAt:       now,
		OpenQuestions:   []string{"Can daily dual quotas stop spam without silencing newcomers?"},
	}
	proof, err := SignRootProjectOrigin(alice, &proj)
	if err != nil {
		t.Fatalf("SignRootProjectOrigin failed: %v", err)
	}
	if proof.NoGlobalAuthorityNotice == "" {
		t.Fatal("expected default NoGlobalAuthorityNotice on OriginProof")
	}
	// Independent branches and pins evolve after origin without breaking OriginProof.
	proj.Branches = append(proj.Branches, model.ProjectBranch{
		BranchID:         "branch-bob",
		MaintainerNodeID: bob.NodeID(),
		SessionID:        "sess-bob-1",
		Title:            "Alternative vector pre-screening",
		Active:           true,
		CreatedAt:        now.Add(time.Hour),
	})
	proj.PinnedByNodeIDs = append(proj.PinnedByNodeIDs, bob.NodeID())
	if res, err := VerifyRootProjectOrigin(alice.PublicIdentity(), proj); err != nil || !res.Valid {
		t.Fatalf("VerifyRootProjectOrigin failed: res=%+v err=%v", res, err)
	}
	tamperedProj := proj
	tamperedProj.Vision = "Centralized global leaderboard"
	if _, err := VerifyRootProjectOrigin(alice.PublicIdentity(), tamperedProj); !errors.Is(err, ErrTamperedPayload) {
		t.Fatalf("expected ErrTamperedPayload on tampered root project, got %v", err)
	}
}

func TestMLKEM768RoundTrip(t *testing.T) {
	kp, err := GenerateMLKEM768KeyPair()
	if err != nil {
		t.Fatalf("GenerateMLKEM768KeyPair failed: %v", err)
	}

	senderSecret, ct, err := EncapsulateMLKEM768(kp.EncapsulationKey.Bytes())
	if err != nil {
		t.Fatalf("EncapsulateMLKEM768 failed: %v", err)
	}
	if len(senderSecret) != 32 {
		t.Fatalf("expected 32-byte ML-KEM shared secret, got %d", len(senderSecret))
	}

	receiverSecret, err := DecapsulateMLKEM768(kp.DecapsulationKey, ct)
	if err != nil {
		t.Fatalf("DecapsulateMLKEM768 failed: %v", err)
	}
	if !bytes.Equal(senderSecret, receiverSecret) {
		t.Fatal("ML-KEM-768 shared secrets do not match")
	}

	// Wrong decapsulation key must NOT recover the same shared secret (FIPS 203 implicit rejection).
	otherKP, err := GenerateMLKEM768KeyPair()
	if err != nil {
		t.Fatalf("GenerateMLKEM768KeyPair(other) failed: %v", err)
	}
	wrongSecret, err := DecapsulateMLKEM768(otherKP.DecapsulationKey, ct)
	if err == nil && bytes.Equal(senderSecret, wrongSecret) {
		t.Fatal("wrong ML-KEM-768 key unexpectedly recovered the same shared secret")
	}

	// Tampered ciphertext must NOT recover the same shared secret.
	badCT := append([]byte(nil), ct...)
	badCT[0] ^= 0xFF
	tamperedSecret, err := DecapsulateMLKEM768(kp.DecapsulationKey, badCT)
	if err == nil && bytes.Equal(senderSecret, tamperedSecret) {
		t.Fatal("tampered ML-KEM-768 ciphertext unexpectedly recovered the same shared secret")
	}
}

func TestLiveChallengeResponseAndAntiReplay(t *testing.T) {
	alice := newTestKeyRing(t, "alice")
	bob := newTestKeyRing(t, "bob")

	nonce, err := NewChallengeNonce()
	if err != nil {
		t.Fatalf("NewChallengeNonce failed: %v", err)
	}
	if len(nonce) != 64 {
		t.Fatalf("expected 64-char hex nonce (256 bits), got len %d", len(nonce))
	}

	now := time.Now().UTC()
	proof, err := ProveIdentityAt(alice, bob.NodeID(), "chal-live-1", nonce, now, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("ProveIdentityAt failed: %v", err)
	}

	tracker := NewNonceTracker(5 * time.Minute)
	if err := VerifyIdentityProof(alice.PublicIdentity(), proof, nonce, 2*time.Minute, now.Add(5*time.Second), tracker); err != nil {
		t.Fatalf("VerifyIdentityProof failed on valid proof: %v", err)
	}

	// Replaying the exact same proof/nonce must be rejected.
	if err := VerifyIdentityProof(alice.PublicIdentity(), proof, nonce, 2*time.Minute, now.Add(6*time.Second), tracker); !errors.Is(err, ErrNonceReplayed) {
		t.Fatalf("expected ErrNonceReplayed on replay, got %v", err)
	}

	// Wrong expected nonce must fail.
	if err := VerifyIdentityProof(alice.PublicIdentity(), proof, "different-nonce", 2*time.Minute, now.Add(5*time.Second), nil); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on nonce mismatch, got %v", err)
	}

	// Expired challenge must fail.
	if err := VerifyIdentityProof(alice.PublicIdentity(), proof, nonce, 10*time.Second, now.Add(30*time.Second), nil); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("expected ErrChallengeExpired on stale proof, got %v", err)
	}

	// Wrong identity (impersonation) must fail.
	if err := VerifyIdentityProof(bob.PublicIdentity(), proof, nonce, 2*time.Minute, now.Add(5*time.Second), nil); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on identity mismatch, got %v", err)
	}
}

func TestKeyRotationContinuityAndRevocationBoundary(t *testing.T) {
	alice := newTestKeyRing(t, "alice")
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour) // rotation + cutoff
	t2 := t1.Add(1 * time.Hour) // post-revocation time

	oldKeyID := alice.Identity.ActiveKeyID

	// Historical work signed by old key BEFORE cutoff (t0).
	histHash, _ := CanonicalHash(map[string]string{"work": "historical-pr-1"})
	histSig, err := alice.SignDigestAt(oldKeyID, ScopeSession, histHash, t0)
	if err != nil {
		t.Fatalf("SignDigestAt(t0) failed: %v", err)
	}

	// Rotate to a new Ed25519 key at t1.
	rotEvent, err := RotateKey(alice, model.AlgEd25519, "scheduled key hygiene rotation", t1)
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	if rotEvent.OldKeyID != oldKeyID || rotEvent.NewKeyID == oldKeyID {
		t.Fatalf("unexpected rotation IDs: old=%s new=%s", rotEvent.OldKeyID, rotEvent.NewKeyID)
	}
	if err := VerifyRotationChain(alice.PublicIdentity(), nil); err != nil {
		t.Fatalf("VerifyRotationChain failed: %v", err)
	}

	// New work signed by the rotated key at t2.
	newHash, _ := CanonicalHash(map[string]string{"work": "new-pr-2"})
	newSig, err := alice.SignDigestAt(rotEvent.NewKeyID, ScopeSession, newHash, t2)
	if err != nil {
		t.Fatalf("SignDigestAt(newKey) failed: %v", err)
	}

	// Revoke old key with historyCutoffAt = t1, signed by the new active key.
	if _, err := RevokeKey(alice, oldKeyID, "old device lost", t1.Add(5*time.Minute), t1, rotEvent.NewKeyID); err != nil {
		t.Fatalf("RevokeKey failed: %v", err)
	}

	pubID := alice.PublicIdentity()

	// 1. Pre-revocation historical signature MUST still verify as valid historical work.
	histRes, err := VerifySignatureAtTime(pubID, histSig, nil)
	if err != nil || !histRes.Valid || !histRes.HistoricalValid || histRes.Suspicious {
		t.Fatalf("expected pre-revocation signature to be historically valid, got res=%+v err=%v", histRes, err)
	}
	if histRes.Status != "valid_historical_pre_revocation" {
		t.Fatalf("unexpected historical status: %q", histRes.Status)
	}

	// 2. Post-revocation signature made with the compromised old key at t2 MUST be flagged suspicious & rejected.
	postRevHash, _ := CanonicalHash(map[string]string{"work": "attacker-forged-update"})
	postRevSig, err := alice.SignDigestAt(oldKeyID, ScopeSession, postRevHash, t2)
	if err != nil {
		t.Fatalf("SignDigestAt(post-revocation) failed: %v", err)
	}
	postRes, err := VerifySignatureAtTime(pubID, postRevSig, nil)
	if !errors.Is(err, ErrSignatureAfterCutoff) || postRes.Valid || !postRes.Suspicious {
		t.Fatalf("expected ErrSignatureAfterCutoff and Suspicious=true, got res=%+v err=%v", postRes, err)
	}

	// 3. New key signature at t2 MUST verify as valid_active.
	newRes, err := VerifySignatureAtTime(pubID, newSig, nil)
	if err != nil || !newRes.Valid || newRes.Suspicious || newRes.Status != "valid_active" {
		t.Fatalf("expected new key signature to be valid_active, got res=%+v err=%v", newRes, err)
	}

	// 4. Unlinked rogue key injected directly into identity.Keys without rotation must fail.
	rogueKP, _ := GenerateEd25519KeyPair()
	rogueID := alice.PublicIdentity()
	rogueID.Keys = append(rogueID.Keys, model.KeyRecord{
		KeyID:     rogueKP.KeyID,
		Algorithm: model.AlgEd25519,
		Purpose:   model.KeyPurposeSigning,
		PublicKey: base64.StdEncoding.EncodeToString(rogueKP.PublicKey),
		CreatedAt: t2,
	})
	rawSig := ed25519.Sign(ed25519.PrivateKey(rogueKP.PrivateKey), signingInput(ScopeSession, newHash))
	rogueSig := model.Signature{
		SignerNodeID: rogueID.NodeID,
		KeyID:        rogueKP.KeyID,
		Algorithm:    model.AlgEd25519,
		Scope:        ScopeSession,
		PayloadHash:  newHash,
		Value:        base64.StdEncoding.EncodeToString(rawSig),
		SignedAt:     t2,
	}
	if res, err := VerifySignatureAtTime(rogueID, rogueSig, nil); !errors.Is(err, ErrInvalidRotationChain) || res.Valid || !res.Suspicious {
		t.Fatalf("expected ErrInvalidRotationChain for unlinked key, got res=%+v err=%v", res, err)
	}
}

// testPQCDropInScheme demonstrates Section 16 algorithm-agility by registering
// a drop-in signer for model.AlgMLDSA65 without modifying core identity logic.
type testPQCDropInScheme struct{}

func (testPQCDropInScheme) Algorithm() model.KeyAlgorithm { return model.AlgMLDSA65 }
func (testPQCDropInScheme) GenerateKey() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return []byte(pub), []byte(priv), err
}
func (testPQCDropInScheme) Sign(priv, msg []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(priv), msg), nil
}
func (testPQCDropInScheme) Verify(pub, msg, sig []byte) bool {
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

func TestAlgorithmAgileRegistryDropInPQC(t *testing.T) {
	reg := NewAlgorithmRegistry()
	if !reg.IsRegistered(model.AlgEd25519) {
		t.Fatal("expected ed25519 to be registered by default")
	}
	if reg.IsRegistered(model.AlgMLDSA65) {
		t.Fatal("ml-dsa-65 should not be registered before drop-in")
	}

	kr, err := GenerateNodeKeyRingWithRegistry("prin-pqc", "pqc-node", model.TasteProfile{Purpose: "PQC agility"}, reg)
	if err != nil {
		t.Fatalf("GenerateNodeKeyRingWithRegistry failed: %v", err)
	}

	// Rotating to unregistered ml-dsa-65 fails cleanly with ErrUnsupportedAlgorithm.
	if _, err := RotateKey(kr, model.AlgMLDSA65, "pqc upgrade", time.Now().UTC()); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm, got %v", err)
	}

	// Register drop-in ml-dsa-65 scheme and rotate seamlessly from ed25519 -> ml-dsa-65.
	if err := reg.Register(testPQCDropInScheme{}); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	rot, err := RotateKey(kr, model.AlgMLDSA65, "post-quantum signature upgrade", time.Now().UTC())
	if err != nil {
		t.Fatalf("RotateKey to ml-dsa-65 failed: %v", err)
	}
	if rot.NewAlgorithm != model.AlgMLDSA65 {
		t.Fatalf("expected ml-dsa-65 rotation, got %s", rot.NewAlgorithm)
	}
	if err := VerifyRotationChain(kr.PublicIdentity(), reg); err != nil {
		t.Fatalf("VerifyRotationChain across ed25519 -> ml-dsa-65 failed: %v", err)
	}
}

func TestPrivacyEnvelopeSelectiveDisclosureAES256GCMAndMLKEM(t *testing.T) {
	alice := newTestKeyRing(t, "alice")
	bob := newTestKeyRing(t, "bob")
	charlie := newTestKeyRing(t, "charlie")

	bobKEM, err := bob.ActiveKEMKey()
	if err != nil {
		t.Fatalf("bob.ActiveKEMKey failed: %v", err)
	}

	secrets := map[string]string{
		"test_logs":     "PASS TestFocusTrap (0.04s) - 12/12 assertions passed",
		"client_code":   "SECRET_PROPRIETARY_TRADING_ALGO_DO_NOT_LEAK",
		"client_chat":   "Client NDA contact: jane@secret-corp.example",
		"benchmark_csv": "p50=1.2ms,p99=3.8ms",
	}

	// Encrypt using real ML-KEM-768 encapsulation to Bob + AES-256-GCM.
	env, aesKey, err := EncryptPrivatePayload(
		alice,
		bobKEM.EncapsulationKey.Bytes(),
		secrets,
		[]string{"client_code", "client_chat"},
		"Client source code and NDA chat are withheld; only test_logs and benchmark_csv may be granted.",
	)
	if err != nil {
		t.Fatalf("EncryptPrivatePayload failed: %v", err)
	}
	if env.CipherAlgorithm != model.AlgAES256 || env.KEMAlgorithm != model.AlgMLKEM768 {
		t.Fatalf("unexpected envelope algorithms: cipher=%s kem=%s", env.CipherAlgorithm, env.KEMAlgorithm)
	}
	if strings.Contains(env.EncryptedPayload, "SECRET_PROPRIETARY") {
		t.Fatal("plaintext leaked into encrypted_payload")
	}

	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	grant, err := IssueDisclosureGrant(
		alice,
		&env,
		bob.NodeID(),
		[]string{"test_logs", "benchmark_csv"},
		"Independent verification of accessibility fix",
		1*time.Hour,
		now,
	)
	if err != nil {
		t.Fatalf("IssueDisclosureGrant failed: %v", err)
	}

	// 1. Authorized Bob decrypts via ML-KEM-768 decapsulation + AES-256-GCM; receives ONLY granted scopes.
	disclosed, err := DecryptWithGrantAndKEM(
		alice.PublicIdentity(),
		env,
		grant,
		bob.NodeID(),
		[]string{"test_logs"},
		bobKEM.DecapsulationKey,
		now.Add(15*time.Minute),
	)
	if err != nil {
		t.Fatalf("DecryptWithGrantAndKEM failed: %v", err)
	}
	if disclosed["test_logs"] != secrets["test_logs"] {
		t.Fatalf("unexpected disclosed test_logs: %q", disclosed["test_logs"])
	}
	if _, leaked := disclosed["client_code"]; leaked {
		t.Fatal("ungranted client_code scope was leaked")
	}

	// 2. Requesting an ungranted scope ("client_code") MUST fail with ErrScopeNotAllowed.
	if _, err := DecryptWithGrant(alice.PublicIdentity(), env, grant, bob.NodeID(), []string{"client_code"}, aesKey, now.Add(15*time.Minute)); !errors.Is(err, ErrScopeNotAllowed) {
		t.Fatalf("expected ErrScopeNotAllowed, got %v", err)
	}

	// 3. Unauthorized node (Charlie) presenting Bob's grant MUST fail with ErrGrantDenied.
	if _, err := DecryptWithGrant(alice.PublicIdentity(), env, grant, charlie.NodeID(), []string{"test_logs"}, aesKey, now.Add(15*time.Minute)); !errors.Is(err, ErrGrantDenied) {
		t.Fatalf("expected ErrGrantDenied for charlie, got %v", err)
	}

	// 4. Expired grant MUST fail with ErrGrantExpired.
	if _, err := DecryptWithGrant(alice.PublicIdentity(), env, grant, bob.NodeID(), []string{"test_logs"}, aesKey, now.Add(2*time.Hour)); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expected ErrGrantExpired, got %v", err)
	}

	// 5. Tampered ciphertext MUST fail AES-256-GCM authentication with ErrTamperedPayload.
	tamperedEnv := env
	rawCT, _ := base64.StdEncoding.DecodeString(env.EncryptedPayload)
	rawCT[0] ^= 0xAA
	tamperedEnv.EncryptedPayload = base64.StdEncoding.EncodeToString(rawCT)
	if _, err := DecryptWithGrant(alice.PublicIdentity(), tamperedEnv, grant, bob.NodeID(), []string{"test_logs"}, aesKey, now.Add(15*time.Minute)); !errors.Is(err, ErrTamperedPayload) {
		t.Fatalf("expected ErrTamperedPayload on tampered ciphertext, got %v", err)
	}

	// 6. Revoking the grant on the envelope MUST block even a previously-cached grant copy.
	if err := RevokeDisclosureGrant(&env, grant.GrantID); err != nil {
		t.Fatalf("RevokeDisclosureGrant failed: %v", err)
	}
	if _, err := DecryptWithGrant(alice.PublicIdentity(), env, grant, bob.NodeID(), []string{"test_logs"}, aesKey, now.Add(20*time.Minute)); !errors.Is(err, ErrGrantRevoked) {
		t.Fatalf("expected ErrGrantRevoked after revocation, got %v", err)
	}
}
