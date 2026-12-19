package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// Sentinel errors for mnemonic recovery phrases and encrypted keystores.
var (
	ErrInvalidMnemonic         = errors.New("crypto: invalid recovery mnemonic")
	ErrInvalidMnemonicChecksum = errors.New("crypto: invalid mnemonic checksum word")
	ErrEmptyPassphrase         = errors.New("crypto: passphrase must not be empty")
	ErrInvalidKeystore         = errors.New("crypto: invalid encrypted keystore")
	ErrKeystoreDecryptFailed   = errors.New("crypto: failed to decrypt keystore (wrong passphrase or corrupted data)")
)

const (
	mnemonicWordCount     = 12
	mnemonicEntropyBytes  = 11
	mnemonicKDFRounds     = 4096
	keystoreKDFRounds     = 100000
	keystoreSaltBytes     = 16
	keystoreFormatVersion = 1
	keystoreKDFName       = "pbkdf2-hmac-sha384"
)

// mnemonicWordlist is a curated 256-word everyday English wordlist with zero
// duplicates and distinct spelling so users can safely transcribe 12-word
// recovery phrases (11 entropy words + 1 SHA-384 checksum word).
var mnemonicWordlist = [256]string{
	"acorn", "actor", "adapt", "agate", "agree", "ahead", "alder", "alert",
	"amber", "among", "ample", "anchor", "angel", "angle", "ankle", "apple",
	"apron", "arena", "armor", "arrow", "aspen", "atlas", "attic", "audio",
	"autumn", "awake", "badge", "baker", "bamboo", "banjo", "barge", "basil",
	"basin", "batch", "beacon", "beaver", "bench", "berry", "bison", "blade",
	"blanket", "blaze", "bloom", "board", "boulder", "branch", "brass", "bread",
	"breeze", "brick", "bridge", "bright", "brook", "brush", "bucket", "bundle",
	"cabin", "cable", "cactus", "camel", "campus", "canal", "candle", "canyon",
	"canvas", "cargo", "carpet", "carrot", "castle", "cedar", "chalk", "charm",
	"cherry", "chest", "chime", "cider", "cinder", "circle", "citrus", "clam",
	"cliff", "cloak", "clock", "cloud", "clover", "coach", "coast", "cobalt",
	"cobra", "cocoa", "comet", "compass", "copper", "coral", "corner", "cotton",
	"crane", "crate", "creek", "crest", "cricket", "crown", "crumb", "crystal",
	"current", "curtain", "dagger", "daisy", "dancer", "dawn", "delta", "desert",
	"dial", "dolphin", "dome", "donkey", "draft", "dragon", "drift", "drum",
	"dune", "eagle", "earth", "echo", "edge", "elder", "ember", "emerald",
	"engine", "epoch", "falcon", "feather", "fennel", "ferry", "field", "fig",
	"finch", "fjord", "flame", "flint", "flock", "flora", "flute", "focus",
	"forest", "forge", "fossil", "fountain", "fox", "frame", "frost", "fruit",
	"galaxy", "garden", "garnet", "gate", "gazelle", "gecko", "geyser", "ginger",
	"glacier", "glade", "glass", "gleam", "globe", "glory", "gold", "goose",
	"grain", "granite", "grape", "gravel", "grove", "guitar", "harbor", "harvest",
	"hawk", "hazel", "hearth", "heather", "helmet", "heron", "hill", "hollow",
	"honey", "horizon", "horn", "humble", "iceberg", "indigo", "ink", "island",
	"ivory", "jacket", "jade", "jasper", "jigsaw", "journal", "journey", "juniper",
	"kayak", "kettle", "key", "kindle", "kite", "knoll", "koala", "ladder",
	"lagoon", "lamp", "lantern", "larch", "lark", "laser", "laurel", "lava",
	"leaf", "lemon", "lens", "leopard", "lichen", "light", "lilac", "linden",
	"linen", "lion", "lizard", "locket", "lodge", "lotus", "lumber", "lunar",
	"lynx", "magnet", "magpie", "maple", "marble", "marsh", "meadow", "melon",
	"mesa", "meteor", "mica", "miller", "mint", "mirror", "mist", "mitten",
	"monarch", "moon", "moss", "moth", "mountain", "mulberry", "mural", "music",
}

var mnemonicWordIndex map[string]byte

func init() {
	mnemonicWordIndex = make(map[string]byte, len(mnemonicWordlist))
	for i, w := range mnemonicWordlist {
		mnemonicWordIndex[w] = byte(i)
	}
}

func mnemonicChecksumByte(entropy []byte) byte {
	h := sha512.New384()
	h.Write([]byte("attn-trust:mnemonic:checksum:v1:"))
	h.Write(entropy)
	sum := h.Sum(nil)
	return sum[0]
}

// GenerateMnemonic generates a cryptographically random 12-word recovery phrase
// consisting of 11 entropy words and 1 SHA-384 checksum word at position 12.
func GenerateMnemonic() (string, error) {
	entropy := make([]byte, mnemonicEntropyBytes)
	if _, err := rand.Read(entropy); err != nil {
		return "", fmt.Errorf("generate mnemonic entropy: %w", err)
	}

	words := make([]string, mnemonicWordCount)
	for i := 0; i < mnemonicEntropyBytes; i++ {
		words[i] = mnemonicWordlist[entropy[i]]
	}
	words[mnemonicWordCount-1] = mnemonicWordlist[mnemonicChecksumByte(entropy)]
	return strings.Join(words, " "), nil
}

func normalizeMnemonicWords(phrase string) ([]string, []byte, error) {
	words := strings.Fields(strings.ToLower(strings.TrimSpace(phrase)))
	if len(words) != mnemonicWordCount {
		return nil, nil, fmt.Errorf("%w: expected %d words, got %d", ErrInvalidMnemonic, mnemonicWordCount, len(words))
	}
	indices := make([]byte, mnemonicWordCount)
	for i, w := range words {
		idx, ok := mnemonicWordIndex[w]
		if !ok {
			return nil, nil, fmt.Errorf("%w: unknown word %q at position %d", ErrInvalidMnemonic, w, i+1)
		}
		indices[i] = idx
	}
	expectedChecksum := mnemonicChecksumByte(indices[:mnemonicEntropyBytes])
	if indices[mnemonicWordCount-1] != expectedChecksum {
		return nil, nil, fmt.Errorf("%w: word #12 does not match SHA-384 checksum", ErrInvalidMnemonicChecksum)
	}
	return words, indices, nil
}

// ValidateMnemonic normalizes whitespace/case, checks that phrase has 12 valid
// words from the wordlist, and verifies the SHA-384 checksum word.
func ValidateMnemonic(phrase string) error {
	_, _, err := normalizeMnemonicWords(phrase)
	return err
}

// pbkdf2HMACSHA384 derives outLen bytes using RFC 2898 PBKDF2 with HMAC-SHA-384.
func pbkdf2HMACSHA384(secret, salt []byte, info string, rounds int, outLen int) []byte {
	const hashLen = sha512.Size384
	numBlocks := (outLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)

	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))

		mac := hmac.New(sha512.New384, secret)
		mac.Write(salt)
		if info != "" {
			mac.Write([]byte(info))
		}
		mac.Write(blockIdx[:])
		u := mac.Sum(nil)

		t := make([]byte, len(u))
		copy(t, u)

		for r := 1; r < rounds; r++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:outLen]
}

// DeriveNodeKeyRingFromMnemonic deterministically derives a full NodeKeyRing
// (Ed25519 signing keypair + NIST FIPS 203 ML-KEM-768 keypair + canonical
// SHA-384 NodeID) from a valid 12-word recovery phrase and optional passphrase.
func DeriveNodeKeyRingFromMnemonic(phrase, passphrase string) (*NodeKeyRing, error) {
	return DeriveNodeKeyRingFromMnemonicWithProfile(
		phrase,
		passphrase,
		"recovered",
		"recovered-node",
		model.TasteProfile{
			Purpose:        "Recovered sovereign node",
			StyleBiasGuard: true,
			UpdatedAt:      time.Now().UTC(),
		},
		defaultRegistry,
	)
}

// DeriveNodeKeyRingFromMnemonicWithProfile is like DeriveNodeKeyRingFromMnemonic
// but lets callers supply identity profile metadata and an AlgorithmRegistry.
func DeriveNodeKeyRingFromMnemonicWithProfile(
	phrase, passphrase, principalID, pseudonym string,
	taste model.TasteProfile,
	registry *AlgorithmRegistry,
) (*NodeKeyRing, error) {
	words, _, err := normalizeMnemonicWords(phrase)
	if err != nil {
		return nil, err
	}
	canonicalPhrase := strings.Join(words, " ")
	reg := resolveRegistry(registry)

	salt := []byte("attn-trust:mnemonic:v1:" + passphrase)
	edSeed := pbkdf2HMACSHA384([]byte(canonicalPhrase), salt, "ed25519-signing-seed-v1", mnemonicKDFRounds, ed25519.SeedSize)
	kemSeed := pbkdf2HMACSHA384([]byte(canonicalPhrase), salt, "ml-kem-768-seed-v1", mnemonicKDFRounds, mlkem.SeedSize)

	privKey := ed25519.NewKeyFromSeed(edSeed)
	pubKey := privKey.Public().(ed25519.PublicKey)

	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		return nil, fmt.Errorf("derive ml-kem-768 decapsulation key: %w", err)
	}
	ek := dk.EncapsulationKey()

	now := time.Now().UTC()
	signKP := &KeyPair{
		KeyID:      DeriveKeyID(model.AlgEd25519, pubKey),
		Algorithm:  model.AlgEd25519,
		Purpose:    model.KeyPurposeSigning,
		PublicKey:  append([]byte(nil), pubKey...),
		PrivateKey: append([]byte(nil), privKey...),
		CreatedAt:  now,
	}
	kemKP := &MLKEMKeyPair{
		KeyID:            DeriveKeyID(model.AlgMLKEM768, ek.Bytes()),
		DecapsulationKey: dk,
		EncapsulationKey: ek,
		CreatedAt:        now,
	}

	nodeID := DeriveNodeID(signKP.PublicKey)
	id := model.NodeIdentity{
		NodeID:         nodeID,
		PrincipalID:    principalID,
		Pseudonym:      pseudonym,
		CreatedAt:      now,
		ActiveKeyID:    signKP.KeyID,
		ActiveKEMKeyID: kemKP.KeyID,
		Keys: []model.KeyRecord{
			{
				KeyID:     signKP.KeyID,
				Algorithm: signKP.Algorithm,
				Purpose:   model.KeyPurposeSigning,
				PublicKey: hex.EncodeToString(signKP.PublicKey),
				CreatedAt: now,
			},
			{
				KeyID:     kemKP.KeyID,
				Algorithm: model.AlgMLKEM768,
				Purpose:   model.KeyPurposeKeyExchange,
				PublicKey: hex.EncodeToString(kemKP.EncapsulationKey.Bytes()),
				CreatedAt: now,
			},
		},
		Taste: taste,
	}

	return &NodeKeyRing{
		Identity: id,
		mnemonic: canonicalPhrase,
		signingKeys: map[string]*KeyPair{
			signKP.KeyID: signKP,
		},
		kemKeys: map[string]*MLKEMKeyPair{
			kemKP.KeyID: kemKP,
		},
		registry: reg,
	}, nil
}

// ============================================================================
// Encrypted Keystore Export / Import (100,000-round SHA-384 KDF + AES-256-GCM)
// ============================================================================

// EncryptedKeystore is a portable, passphrase-protected JSON container for
// backing up and restoring a node's recovery mnemonic, NodeID, key rotations,
// and revocations.
type EncryptedKeystore struct {
	Version    int       `json:"version"`
	NodeID     string    `json:"node_id"`
	KDF        string    `json:"kdf"`
	KDFRounds  int       `json:"kdf_rounds"`
	Salt       string    `json:"salt"`       // base64 (16 bytes)
	Cipher     string    `json:"cipher"`     // aes-256-gcm
	Nonce      string    `json:"nonce"`      // base64 (12 bytes)
	Ciphertext string    `json:"ciphertext"` // base64
	ExportedAt time.Time `json:"exported_at"`
}

type exportedSigningKey struct {
	KeyID      string             `json:"key_id"`
	Algorithm  model.KeyAlgorithm `json:"algorithm"`
	Purpose    model.KeyPurpose   `json:"purpose"`
	PublicKey  string             `json:"public_key"`  // hex
	PrivateKey string             `json:"private_key"` // base64
	CreatedAt  time.Time          `json:"created_at"`
}

type keystorePayload struct {
	Mnemonic       string                   `json:"mnemonic"`
	NodeID         string                   `json:"node_id"`
	PrincipalID    string                   `json:"principal_id,omitempty"`
	Pseudonym      string                   `json:"pseudonym,omitempty"`
	CreatedAt      time.Time                `json:"created_at"`
	ActiveKeyID    string                   `json:"active_key_id"`
	ActiveKEMKeyID string                   `json:"active_kem_key_id,omitempty"`
	Keys           []model.KeyRecord        `json:"keys,omitempty"`
	Rotations      []model.KeyRotationEvent `json:"rotations,omitempty"`
	Revocations    []model.Revocation       `json:"revocations,omitempty"`
	Taste          model.TasteProfile       `json:"taste"`
	PublicTopicIDs []string                 `json:"public_topic_ids,omitempty"`
	ExtraSignKeys  []exportedSigningKey     `json:"extra_signing_keys,omitempty"`
}

func keystoreAAD(version int, nodeID, kdf string, rounds int, cipherAlg string) []byte {
	return []byte(fmt.Sprintf("attn-trust:keystore:v%d|%s|%s|%d|%s", version, nodeID, kdf, rounds, cipherAlg))
}

// ExportEncryptedKeystore encrypts kr's recovery mnemonic, identity metadata,
// rotations, revocations, and rotated signing keys using a random 16-byte salt,
// 100,000-round iterated SHA-384 KDF, and AES-256-GCM.
func ExportEncryptedKeystore(kr *NodeKeyRing, passphrase string) (*EncryptedKeystore, error) {
	if kr == nil {
		return nil, errors.New("crypto: nil node key ring")
	}
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}

	kr.mu.RLock()
	if kr.mnemonic == "" {
		kr.mu.RUnlock()
		return nil, fmt.Errorf("%w: node key ring has no recovery mnemonic", ErrInvalidKeystore)
	}
	var extraKeys []exportedSigningKey
	for _, kp := range kr.signingKeys {
		extraKeys = append(extraKeys, exportedSigningKey{
			KeyID:      kp.KeyID,
			Algorithm:  kp.Algorithm,
			Purpose:    kp.Purpose,
			PublicKey:  hex.EncodeToString(kp.PublicKey),
			PrivateKey: base64.StdEncoding.EncodeToString(kp.PrivateKey),
			CreatedAt:  kp.CreatedAt.UTC(),
		})
	}
	payload := keystorePayload{
		Mnemonic:       kr.mnemonic,
		NodeID:         kr.Identity.NodeID,
		PrincipalID:    kr.Identity.PrincipalID,
		Pseudonym:      kr.Identity.Pseudonym,
		CreatedAt:      kr.Identity.CreatedAt.UTC(),
		ActiveKeyID:    kr.Identity.ActiveKeyID,
		ActiveKEMKeyID: kr.Identity.ActiveKEMKeyID,
		Keys:           append([]model.KeyRecord(nil), kr.Identity.Keys...),
		Rotations:      append([]model.KeyRotationEvent(nil), kr.Identity.Rotations...),
		Revocations:    append([]model.Revocation(nil), kr.Identity.Revocations...),
		Taste:          kr.Identity.Taste,
		PublicTopicIDs: append([]string(nil), kr.Identity.PublicTopicIDs...),
		ExtraSignKeys:  extraKeys,
	}
	kr.mu.RUnlock()

	plaintext, err := CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, keystoreSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate keystore salt: %w", err)
	}

	aesKey := pbkdf2HMACSHA384([]byte(passphrase), salt, "attn-trust:keystore:aes256-v1", keystoreKDFRounds, 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate keystore nonce: %w", err)
	}

	aad := keystoreAAD(keystoreFormatVersion, payload.NodeID, keystoreKDFName, keystoreKDFRounds, string(model.AlgAES256))
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	return &EncryptedKeystore{
		Version:    keystoreFormatVersion,
		NodeID:     payload.NodeID,
		KDF:        keystoreKDFName,
		KDFRounds:  keystoreKDFRounds,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Cipher:     string(model.AlgAES256),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		ExportedAt: time.Now().UTC(),
	}, nil
}

// ImportEncryptedKeystore decrypts ks using passphrase, verifies AES-256-GCM
// integrity, re-derives the deterministic Ed25519 + ML-KEM-768 genesis keys
// from the recovered mnemonic, and restores rotations, revocations, and
// rotated signing keys.
func ImportEncryptedKeystore(ks *EncryptedKeystore, passphrase string) (*NodeKeyRing, error) {
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keystore", ErrInvalidKeystore)
	}
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if ks.Version != keystoreFormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidKeystore, ks.Version)
	}
	if ks.KDF != keystoreKDFName || ks.KDFRounds <= 0 {
		return nil, fmt.Errorf("%w: unsupported kdf %q (%d rounds)", ErrInvalidKeystore, ks.KDF, ks.KDFRounds)
	}
	if ks.Cipher != string(model.AlgAES256) {
		return nil, fmt.Errorf("%w: unsupported cipher %q", ErrInvalidKeystore, ks.Cipher)
	}

	salt, err := base64.StdEncoding.DecodeString(ks.Salt)
	if err != nil || len(salt) != keystoreSaltBytes {
		return nil, fmt.Errorf("%w: invalid salt", ErrInvalidKeystore)
	}
	nonce, err := base64.StdEncoding.DecodeString(ks.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidKeystore)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ks.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidKeystore)
	}

	aesKey := pbkdf2HMACSHA384([]byte(passphrase), salt, "attn-trust:keystore:aes256-v1", ks.KDFRounds, 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce length %d", ErrInvalidKeystore, len(nonce))
	}

	aad := keystoreAAD(ks.Version, ks.NodeID, ks.KDF, ks.KDFRounds, ks.Cipher)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrKeystoreDecryptFailed
	}

	var payload keystorePayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("%w: decode payload: %v", ErrInvalidKeystore, err)
	}

	kr, err := DeriveNodeKeyRingFromMnemonicWithProfile(
		payload.Mnemonic,
		"",
		payload.PrincipalID,
		payload.Pseudonym,
		payload.Taste,
		defaultRegistry,
	)
	if err != nil {
		return nil, err
	}
	if kr.NodeID() != payload.NodeID || kr.NodeID() != ks.NodeID {
		return nil, fmt.Errorf("%w: derived node_id %s does not match keystore node_id %s", ErrInvalidKeystore, kr.NodeID(), ks.NodeID)
	}

	kr.mu.Lock()
	kr.Identity.CreatedAt = payload.CreatedAt.UTC()
	if payload.ActiveKeyID != "" {
		kr.Identity.ActiveKeyID = payload.ActiveKeyID
	}
	if payload.ActiveKEMKeyID != "" {
		kr.Identity.ActiveKEMKeyID = payload.ActiveKEMKeyID
	}
	if len(payload.Keys) > 0 {
		kr.Identity.Keys = payload.Keys
	}
	kr.Identity.Rotations = payload.Rotations
	kr.Identity.Revocations = payload.Revocations
	kr.Identity.PublicTopicIDs = payload.PublicTopicIDs

	for _, ek := range payload.ExtraSignKeys {
		if _, exists := kr.signingKeys[ek.KeyID]; exists {
			continue
		}
		pubBytes, err := hex.DecodeString(ek.PublicKey)
		if err != nil {
			kr.mu.Unlock()
			return nil, fmt.Errorf("%w: invalid exported public key %s", ErrInvalidKeystore, ek.KeyID)
		}
		privBytes, err := base64.StdEncoding.DecodeString(ek.PrivateKey)
		if err != nil {
			kr.mu.Unlock()
			return nil, fmt.Errorf("%w: invalid exported private key %s", ErrInvalidKeystore, ek.KeyID)
		}
		kr.signingKeys[ek.KeyID] = &KeyPair{
			KeyID:      ek.KeyID,
			Algorithm:  ek.Algorithm,
			Purpose:    ek.Purpose,
			PublicKey:  pubBytes,
			PrivateKey: privBytes,
			CreatedAt:  ek.CreatedAt.UTC(),
		}
	}
	kr.mu.Unlock()

	return kr, nil
}
