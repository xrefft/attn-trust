package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

func TestMnemonicWordlistUniqueness(t *testing.T) {
	if len(mnemonicWordlist) != 256 {
		t.Fatalf("expected 256 words in wordlist, got %d", len(mnemonicWordlist))
	}
	seen := make(map[string]int, len(mnemonicWordlist))
	for i, w := range mnemonicWordlist {
		if w == "" || w != strings.ToLower(strings.TrimSpace(w)) {
			t.Fatalf("invalid wordlist entry at %d: %q", i, w)
		}
		if prev, dup := seen[w]; dup {
			t.Fatalf("duplicate word %q at indices %d and %d", w, prev, i)
		}
		seen[w] = i
	}
}

func TestGenerateAndValidateMnemonic(t *testing.T) {
	phrase, err := GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic failed: %v", err)
	}
	words := strings.Fields(phrase)
	if len(words) != 12 {
		t.Fatalf("expected 12 words, got %d (%q)", len(words), phrase)
	}
	if err := ValidateMnemonic(phrase); err != nil {
		t.Fatalf("ValidateMnemonic failed on generated phrase: %v", err)
	}

	// Whitespace and case normalization must still validate.
	messy := "  " + strings.ToUpper(strings.Join(words, "   \t ")) + "\n"
	if err := ValidateMnemonic(messy); err != nil {
		t.Fatalf("ValidateMnemonic failed on uppercase/whitespace phrase: %v", err)
	}

	// Wrong word count must fail.
	if err := ValidateMnemonic(strings.Join(words[:11], " ")); !errors.Is(err, ErrInvalidMnemonic) {
		t.Fatalf("expected ErrInvalidMnemonic for 11 words, got %v", err)
	}

	// Unknown word must fail.
	badUnknown := append([]string(nil), words...)
	badUnknown[3] = "notawordxyz"
	if err := ValidateMnemonic(strings.Join(badUnknown, " ")); !errors.Is(err, ErrInvalidMnemonic) {
		t.Fatalf("expected ErrInvalidMnemonic for unknown word, got %v", err)
	}

	// Corrupting the checksum word (#12) must fail with ErrInvalidMnemonicChecksum.
	badChecksum := append([]string(nil), words...)
	if badChecksum[11] == mnemonicWordlist[0] {
		badChecksum[11] = mnemonicWordlist[1]
	} else {
		badChecksum[11] = mnemonicWordlist[0]
	}
	if err := ValidateMnemonic(strings.Join(badChecksum, " ")); !errors.Is(err, ErrInvalidMnemonicChecksum) {
		t.Fatalf("expected ErrInvalidMnemonicChecksum for altered word #12, got %v", err)
	}

	// Corrupting an entropy word (#1) must also be caught by checksum (unless collision, test guaranteed mismatch).
	badEntropy := append([]string(nil), words...)
	for _, candidate := range mnemonicWordlist {
		if candidate != words[0] {
			badEntropy[0] = candidate
			if err := ValidateMnemonic(strings.Join(badEntropy, " ")); errors.Is(err, ErrInvalidMnemonicChecksum) {
				break
			}
		}
	}
	if err := ValidateMnemonic(strings.Join(badEntropy, " ")); !errors.Is(err, ErrInvalidMnemonicChecksum) {
		t.Fatalf("expected ErrInvalidMnemonicChecksum for altered entropy word, got %v", err)
	}
}

func TestDeriveNodeKeyRingFromMnemonicDeterministic(t *testing.T) {
	phrase, err := GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic failed: %v", err)
	}

	kr1, err := DeriveNodeKeyRingFromMnemonic(phrase, "")
	if err != nil {
		t.Fatalf("DeriveNodeKeyRingFromMnemonic #1 failed: %v", err)
	}
	kr2, err := DeriveNodeKeyRingFromMnemonic("  "+strings.ToUpper(phrase)+"  ", "")
	if err != nil {
		t.Fatalf("DeriveNodeKeyRingFromMnemonic #2 failed: %v", err)
	}

	if kr1.NodeID() != kr2.NodeID() {
		t.Fatalf("NodeID not deterministic: %s != %s", kr1.NodeID(), kr2.NodeID())
	}

	ed1, _ := kr1.ActiveSigningKey()
	ed2, _ := kr2.ActiveSigningKey()
	if !bytes.Equal(ed1.PublicKey, ed2.PublicKey) || !bytes.Equal(ed1.PrivateKey, ed2.PrivateKey) {
		t.Fatal("Ed25519 keypair not deterministic from mnemonic")
	}

	kem1, _ := kr1.ActiveKEMKey()
	kem2, _ := kr2.ActiveKEMKey()
	if !bytes.Equal(kem1.EncapsulationKey.Bytes(), kem2.EncapsulationKey.Bytes()) {
		t.Fatal("ML-KEM-768 encapsulation key not deterministic from mnemonic")
	}

	// Prove ML-KEM-768 cross-instance decapsulation works with derived keys.
	secretA, ct, err := EncapsulateMLKEM768(kem1.EncapsulationKey.Bytes())
	if err != nil {
		t.Fatalf("EncapsulateMLKEM768 failed: %v", err)
	}
	secretB, err := DecapsulateMLKEM768(kem2.DecapsulationKey, ct)
	if err != nil {
		t.Fatalf("DecapsulateMLKEM768 failed: %v", err)
	}
	if !bytes.Equal(secretA, secretB) {
		t.Fatal("ML-KEM-768 derived decapsulation key failed to recover shared secret")
	}

	// Different passphrase must derive a different NodeID.
	krPass, err := DeriveNodeKeyRingFromMnemonic(phrase, "extra-passphrase")
	if err != nil {
		t.Fatalf("DeriveNodeKeyRingFromMnemonic(passphrase) failed: %v", err)
	}
	if krPass.NodeID() == kr1.NodeID() {
		t.Fatal("different passphrase unexpectedly derived the same NodeID")
	}

	// CRITICAL INVARIANT: Hot operational nodes generated via GenerateNodeKeyRing
	// MUST NOT store a root mnemonic online (Mnemonic() == ""), and PublicIdentity()
	// never leaks any mnemonic.
	fresh, err := GenerateNodeKeyRing("prin-fresh", "fresh-node", model.TasteProfile{Purpose: "test"})
	if err != nil {
		t.Fatalf("GenerateNodeKeyRing failed: %v", err)
	}
	if fresh.Mnemonic() != "" {
		t.Fatalf("hot operational NodeKeyRing must NOT hold a root mnemonic, got %q", fresh.Mnemonic())
	}

	pubJSON, _ := json.Marshal(kr1.PublicIdentity())
	if strings.Contains(string(pubJSON), kr1.Mnemonic()) {
		t.Fatal("mnemonic leaked into PublicIdentity JSON")
	}
}

func TestEncryptedKeystoreExportImportRoundTrip(t *testing.T) {
	phrase, err := GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic failed: %v", err)
	}
	kr, err := DeriveNodeKeyRingFromMnemonicWithProfile(phrase, "", "prin-alice", "alice", model.TasteProfile{Purpose: "backup test"}, defaultRegistry)
	if err != nil {
		t.Fatalf("DeriveNodeKeyRingFromMnemonicWithProfile failed: %v", err)
	}
	oldKeyID := kr.Identity.ActiveKeyID
	t1 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	rot, err := RotateKey(kr, model.AlgEd25519, "backup rotation test", t1)
	if err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	if _, err := RevokeKey(kr, oldKeyID, "retired old key", t1.Add(time.Minute), t1, rot.NewKeyID); err != nil {
		t.Fatalf("RevokeKey failed: %v", err)
	}

	// Empty passphrase must be rejected.
	if _, err := ExportEncryptedKeystore(kr, ""); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("expected ErrEmptyPassphrase, got %v", err)
	}

	passphrase := "correct-horse-battery-staple-2026!"
	ks, err := ExportEncryptedKeystore(kr, passphrase)
	if err != nil {
		t.Fatalf("ExportEncryptedKeystore failed: %v", err)
	}
	if ks.KDFRounds != 100000 || ks.Cipher != string(model.AlgAES256) {
		t.Fatalf("unexpected keystore params: rounds=%d cipher=%s", ks.KDFRounds, ks.Cipher)
	}

	// Ensure portable JSON serialization works and does not leak mnemonic.
	rawJSON, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("json.Marshal(ks) failed: %v", err)
	}
	if strings.Contains(string(rawJSON), kr.Mnemonic()) {
		t.Fatal("plaintext mnemonic leaked into EncryptedKeystore JSON")
	}
	var parsedKS EncryptedKeystore
	if err := json.Unmarshal(rawJSON, &parsedKS); err != nil {
		t.Fatalf("json.Unmarshal(ks) failed: %v", err)
	}

	// Wrong passphrase MUST fail cleanly.
	if _, err := ImportEncryptedKeystore(&parsedKS, "wrong-passphrase"); !errors.Is(err, ErrKeystoreDecryptFailed) {
		t.Fatalf("expected ErrKeystoreDecryptFailed on wrong passphrase, got %v", err)
	}

	// Tampered ciphertext MUST fail cleanly.
	tamperedKS := parsedKS
	rawCT, _ := base64.StdEncoding.DecodeString(parsedKS.Ciphertext)
	rawCT[0] ^= 0x55
	tamperedKS.Ciphertext = base64.StdEncoding.EncodeToString(rawCT)
	if _, err := ImportEncryptedKeystore(&tamperedKS, passphrase); !errors.Is(err, ErrKeystoreDecryptFailed) {
		t.Fatalf("expected ErrKeystoreDecryptFailed on tampered ciphertext, got %v", err)
	}

	// Valid import must restore NodeID, mnemonic, active rotated key, rotations, revocations, and ML-KEM key.
	restored, err := ImportEncryptedKeystore(&parsedKS, passphrase)
	if err != nil {
		t.Fatalf("ImportEncryptedKeystore failed: %v", err)
	}
	if restored.NodeID() != kr.NodeID() {
		t.Fatalf("restored NodeID %s != original %s", restored.NodeID(), kr.NodeID())
	}
	if restored.Mnemonic() != kr.Mnemonic() {
		t.Fatal("restored mnemonic mismatch")
	}
	if len(restored.Identity.Rotations) != 1 || len(restored.Identity.Revocations) != 1 {
		t.Fatalf("expected 1 rotation and 1 revocation, got rot=%d rev=%d", len(restored.Identity.Rotations), len(restored.Identity.Revocations))
	}
	if err := VerifyRotationChain(restored.PublicIdentity(), nil); err != nil {
		t.Fatalf("VerifyRotationChain on restored identity failed: %v", err)
	}

	// Verify restored active rotated key can sign and verify against original public identity.
	hash, _ := CanonicalHash(map[string]string{"check": "post-restore-sign"})
	sig, err := restored.SignDigest(ScopeSession, hash)
	if err != nil {
		t.Fatalf("restored.SignDigest failed: %v", err)
	}
	if res, err := VerifySignatureAtTime(kr.PublicIdentity(), sig, nil); err != nil || !res.Valid {
		t.Fatalf("VerifySignatureAtTime after keystore restore failed: res=%+v err=%v", res, err)
	}
}
