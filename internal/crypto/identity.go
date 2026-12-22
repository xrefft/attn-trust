// Package crypto provides real standard-library cryptographic primitives for
// Attention-as-Trust node identities, algorithm-agile signing, post-quantum
// ML-KEM-768 key exchange, live challenge-response proofs, key rotation and
// revocation continuity chains, canonical SHA-384 hashing, and AES-256-GCM
// selective disclosure envelopes.
//
// Zero external dependencies: uses only the Go standard library.
package crypto

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// Sentinel errors for cryptographic verification and access control.
var (
	ErrUnsupportedAlgorithm = errors.New("crypto: unsupported algorithm")
	ErrKeyNotFound          = errors.New("crypto: key not found in identity")
	ErrInvalidSignature     = errors.New("crypto: invalid cryptographic signature")
	ErrKeyRevoked           = errors.New("crypto: key has been revoked")
	ErrKeyExpired           = errors.New("crypto: key has expired")
	ErrSignatureAfterCutoff = errors.New("crypto: signature timestamp is after key revocation history cutoff")
	ErrInvalidRotationChain = errors.New("crypto: invalid key rotation continuity chain")
	ErrInvalidChallenge     = errors.New("crypto: invalid challenge proof")
	ErrNonceReplayed        = errors.New("crypto: challenge nonce has already been used")
	ErrChallengeExpired     = errors.New("crypto: challenge proof has expired")
	ErrTamperedPayload      = errors.New("crypto: payload hash mismatch or tampered content")
	ErrGrantDenied          = errors.New("crypto: disclosure grant denied for requester")
	ErrGrantExpired         = errors.New("crypto: disclosure grant has expired")
	ErrGrantRevoked         = errors.New("crypto: disclosure grant has been revoked")
	ErrScopeNotAllowed      = errors.New("crypto: requested scope is not permitted by disclosure grant")
)

// ============================================================================
// 1. Algorithm-Agile Signer/Verifier Registry (Spec §16)
// ============================================================================

// SignerScheme abstracts a digital signature algorithm so Ed25519 works today
// and post-quantum schemes (e.g. ml-dsa-65, slh-dsa) can be registered as
// drop-in upgrades without changing identity, rotation, or envelope logic.
type SignerScheme interface {
	Algorithm() model.KeyAlgorithm
	GenerateKey() (publicKey []byte, privateKey []byte, err error)
	Sign(privateKey []byte, message []byte) ([]byte, error)
	Verify(publicKey []byte, message []byte, sig []byte) bool
}

// ed25519Scheme implements SignerScheme using Go's standard crypto/ed25519.
type ed25519Scheme struct{}

func (ed25519Scheme) Algorithm() model.KeyAlgorithm {
	return model.AlgEd25519
}

func (ed25519Scheme) GenerateKey() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	return []byte(pub), []byte(priv), nil
}

func (ed25519Scheme) Sign(privateKey []byte, message []byte) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length %d", len(privateKey))
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privateKey), message)
	return sig, nil
}

func (ed25519Scheme) Verify(publicKey []byte, message []byte, sig []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, sig)
}

// AlgorithmRegistry holds registered signature schemes keyed by model.KeyAlgorithm.
type AlgorithmRegistry struct {
	mu      sync.RWMutex
	schemes map[model.KeyAlgorithm]SignerScheme
}

// NewAlgorithmRegistry creates a registry pre-populated with Ed25519.
func NewAlgorithmRegistry() *AlgorithmRegistry {
	r := &AlgorithmRegistry{
		schemes: make(map[model.KeyAlgorithm]SignerScheme),
	}
	r.schemes[model.AlgEd25519] = ed25519Scheme{}
	return r
}

var defaultRegistry = NewAlgorithmRegistry()

// DefaultRegistry returns the package-level algorithm registry (pre-populated
// with Ed25519; callers may register additional schemes such as ml-dsa-65 or
// slh-dsa).
func DefaultRegistry() *AlgorithmRegistry {
	return defaultRegistry
}

// Register adds or replaces a SignerScheme in the registry.
func (r *AlgorithmRegistry) Register(scheme SignerScheme) error {
	if scheme == nil {
		return errors.New("crypto: cannot register nil signer scheme")
	}
	alg := scheme.Algorithm()
	if alg == "" {
		return errors.New("crypto: signer scheme has empty algorithm identifier")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.schemes[alg] = scheme
	return nil
}

// Get retrieves the SignerScheme for alg.
func (r *AlgorithmRegistry) Get(alg model.KeyAlgorithm) (SignerScheme, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	scheme, ok := r.schemes[alg]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
	return scheme, nil
}

// IsRegistered reports whether alg is currently registered.
func (r *AlgorithmRegistry) IsRegistered(alg model.KeyAlgorithm) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.schemes[alg]
	return ok
}

// SupportedAlgorithms returns a sorted list of registered signing algorithms.
func (r *AlgorithmRegistry) SupportedAlgorithms() []model.KeyAlgorithm {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]model.KeyAlgorithm, 0, len(r.schemes))
	for alg := range r.schemes {
		out = append(out, alg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func resolveRegistry(registry *AlgorithmRegistry) *AlgorithmRegistry {
	if registry != nil {
		return registry
	}
	return defaultRegistry
}

// ============================================================================
// 2. Canonical Identifiers, Ed25519 & ML-KEM-768 Key Generation
// ============================================================================

// DeriveNodeID derives a canonical NodeID from an initial public key using
// SHA-384 (crypto/sha512.Sum384).
func DeriveNodeID(pubKey []byte) string {
	sum := sha512.Sum384(pubKey)
	return "node:" + hex.EncodeToString(sum[:24])
}

// DeriveKeyID derives a deterministic KeyID from algorithm and public key bytes
// using SHA-384.
func DeriveKeyID(alg model.KeyAlgorithm, pubKey []byte) string {
	h := sha512.New384()
	h.Write([]byte(alg))
	h.Write([]byte(":"))
	h.Write(pubKey)
	sum := h.Sum(nil)
	return "key:" + hex.EncodeToString(sum[:16])
}

// KeyPair holds a signing keypair's public and private bytes.
type KeyPair struct {
	KeyID      string
	Algorithm  model.KeyAlgorithm
	Purpose    model.KeyPurpose
	PublicKey  []byte
	PrivateKey []byte
	CreatedAt  time.Time
}

// MLKEMKeyPair holds a NIST FIPS 203 ML-KEM-768 keypair for post-quantum key
// encapsulation and decapsulation.
type MLKEMKeyPair struct {
	KeyID            string
	DecapsulationKey *mlkem.DecapsulationKey768
	EncapsulationKey *mlkem.EncapsulationKey768
	CreatedAt        time.Time
}

// GenerateEd25519KeyPair generates a new Ed25519 signing keypair.
func GenerateEd25519KeyPair() (*KeyPair, error) {
	return GenerateSigningKeyPair(model.AlgEd25519, defaultRegistry)
}

// GenerateSigningKeyPair generates a signing keypair using the specified
// algorithm from registry.
func GenerateSigningKeyPair(alg model.KeyAlgorithm, registry *AlgorithmRegistry) (*KeyPair, error) {
	reg := resolveRegistry(registry)
	scheme, err := reg.Get(alg)
	if err != nil {
		return nil, err
	}
	pub, priv, err := scheme.GenerateKey()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	return &KeyPair{
		KeyID:      DeriveKeyID(alg, pub),
		Algorithm:  alg,
		Purpose:    model.KeyPurposeSigning,
		PublicKey:  pub,
		PrivateKey: priv,
		CreatedAt:  now,
	}, nil
}

// GenerateMLKEM768KeyPair generates a NIST FIPS 203 ML-KEM-768 keypair using
// Go's standard library crypto/mlkem package.
func GenerateMLKEM768KeyPair() (*MLKEMKeyPair, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ml-kem-768 keypair: %w", err)
	}
	ek := dk.EncapsulationKey()
	now := time.Now().UTC()
	return &MLKEMKeyPair{
		KeyID:            DeriveKeyID(model.AlgMLKEM768, ek.Bytes()),
		DecapsulationKey: dk,
		EncapsulationKey: ek,
		CreatedAt:        now,
	}, nil
}

// EncapsulateMLKEM768 derives a 32-byte shared secret and ciphertext against a
// peer's serialized ML-KEM-768 encapsulation (public) key.
func EncapsulateMLKEM768(encapKeyBytes []byte) (sharedSecret []byte, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse ml-kem-768 encapsulation key: %w", err)
	}
	sharedSecret, ciphertext = ek.Encapsulate()
	return sharedSecret, ciphertext, nil
}

// DecapsulateMLKEM768 recovers the 32-byte shared secret from a ciphertext
// using the holder's ML-KEM-768 decapsulation (private) key.
func DecapsulateMLKEM768(dk *mlkem.DecapsulationKey768, ciphertext []byte) (sharedSecret []byte, err error) {
	if dk == nil {
		return nil, errors.New("crypto: nil ml-kem-768 decapsulation key")
	}
	sharedSecret, err = dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate ml-kem-768 ciphertext: %w", err)
	}
	return sharedSecret, nil
}

// ============================================================================
// 3. NodeKeyRing: Sovereign Node Identity + Private Key Material
// ============================================================================

// NodeKeyRing manages a node's public model.NodeIdentity alongside its private
// signing keys and ML-KEM-768 decapsulation keys.
//
// Security invariant (Cold-Root / Hot-Operational separation):
// Hot operational keyrings created by GenerateNodeKeyRing NEVER hold a root
// recovery mnemonic (mnemonic == ""). Only offline Cold-Root ceremonies
// (GenerateOfflineRoot / DeriveRootSignerFromMnemonic) handle root mnemonics.
type NodeKeyRing struct {
	mu          sync.RWMutex
	Identity    model.NodeIdentity
	mnemonic    string
	signingKeys map[string]*KeyPair
	kemKeys     map[string]*MLKEMKeyPair
	registry    *AlgorithmRegistry
}

// GenerateNodeKeyRing creates a new hot operational node with a fresh Ed25519
// signing keypair, a NIST FIPS 203 ML-KEM-768 post-quantum key-exchange
// keypair, and a canonical SHA-384 NodeID. Hot operational nodes NEVER store
// a root recovery mnemonic.
func GenerateNodeKeyRing(principalID, pseudonym string, taste model.TasteProfile) (*NodeKeyRing, error) {
	return GenerateNodeKeyRingWithRegistry(principalID, pseudonym, taste, defaultRegistry)
}

// GenerateNodeKeyRingWithRegistry creates a new hot operational NodeKeyRing
// bound to a specific AlgorithmRegistry, with no root mnemonic stored online.
func GenerateNodeKeyRingWithRegistry(principalID, pseudonym string, taste model.TasteProfile, registry *AlgorithmRegistry) (*NodeKeyRing, error) {
	reg := resolveRegistry(registry)
	signKP, err := GenerateSigningKeyPair(model.AlgEd25519, reg)
	if err != nil {
		return nil, err
	}
	kemKP, err := GenerateMLKEM768KeyPair()
	if err != nil {
		return nil, err
	}

	now := signKP.CreatedAt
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
				CreatedAt: kemKP.CreatedAt,
			},
		},
		Taste: taste,
	}

	return &NodeKeyRing{
		Identity: id,
		mnemonic: "", // Hot operational nodes MUST NOT hold a root mnemonic.
		signingKeys: map[string]*KeyPair{
			signKP.KeyID: signKP,
		},
		kemKeys: map[string]*MLKEMKeyPair{
			kemKP.KeyID: kemKP,
		},
		registry: reg,
	}, nil
}

// Mnemonic returns the recovery phrase if this keyring was explicitly derived
// via DeriveNodeKeyRingFromMnemonic. Hot operational nodes generated via
// GenerateNodeKeyRing always return "" and never expose secrets in PublicIdentity().
func (kr *NodeKeyRing) Mnemonic() string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.mnemonic
}

// NodeID returns the canonical node identifier.
func (kr *NodeKeyRing) NodeID() string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.Identity.NodeID
}

// PublicIdentity returns a deep-enough snapshot of the node's public identity.
func (kr *NodeKeyRing) PublicIdentity() model.NodeIdentity {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	cp := kr.Identity
	cp.Keys = append([]model.KeyRecord(nil), kr.Identity.Keys...)
	cp.Rotations = append([]model.KeyRotationEvent(nil), kr.Identity.Rotations...)
	cp.Revocations = append([]model.Revocation(nil), kr.Identity.Revocations...)
	cp.PublicTopicIDs = append([]string(nil), kr.Identity.PublicTopicIDs...)
	return cp
}

// ActiveSigningKey returns the node's currently active signing KeyPair.
func (kr *NodeKeyRing) ActiveSigningKey() (*KeyPair, error) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	kp, ok := kr.signingKeys[kr.Identity.ActiveKeyID]
	if !ok {
		return nil, fmt.Errorf("%w: active signing key %s", ErrKeyNotFound, kr.Identity.ActiveKeyID)
	}
	return kp, nil
}

// ActiveKEMKey returns the node's currently active ML-KEM-768 keypair.
func (kr *NodeKeyRing) ActiveKEMKey() (*MLKEMKeyPair, error) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	kp, ok := kr.kemKeys[kr.Identity.ActiveKEMKeyID]
	if !ok {
		return nil, fmt.Errorf("%w: active kem key %s", ErrKeyNotFound, kr.Identity.ActiveKEMKeyID)
	}
	return kp, nil
}

// signingInput constructs a domain-separated byte sequence binding scope and
// payloadHash so signatures from one domain cannot be replayed in another.
func signingInput(scope, payloadHash string) []byte {
	return []byte("attn-trust:sig:v1\nscope:" + scope + "\nhash:" + payloadHash)
}

// SignDigest signs a precomputed payloadHash under the given scope with the
// active signing key at time.Now().UTC().
func (kr *NodeKeyRing) SignDigest(scope, payloadHash string) (model.Signature, error) {
	return kr.SignDigestAt(kr.Identity.ActiveKeyID, scope, payloadHash, time.Now().UTC())
}

// SignDigestAt signs payloadHash under scope using keyID at the specified
// timestamp. Useful for deterministic testing and historical/revocation tests.
func (kr *NodeKeyRing) SignDigestAt(keyID, scope, payloadHash string, signedAt time.Time) (model.Signature, error) {
	kr.mu.RLock()
	kp, ok := kr.signingKeys[keyID]
	nodeID := kr.Identity.NodeID
	reg := kr.registry
	kr.mu.RUnlock()

	if !ok {
		return model.Signature{}, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}
	scheme, err := resolveRegistry(reg).Get(kp.Algorithm)
	if err != nil {
		return model.Signature{}, err
	}
	rawSig, err := scheme.Sign(kp.PrivateKey, signingInput(scope, payloadHash))
	if err != nil {
		return model.Signature{}, err
	}
	return model.Signature{
		SignerNodeID: nodeID,
		KeyID:        kp.KeyID,
		Algorithm:    kp.Algorithm,
		Scope:        scope,
		PayloadHash:  payloadHash,
		Value:        base64.StdEncoding.EncodeToString(rawSig),
		SignedAt:     signedAt.UTC(),
	}, nil
}

// ============================================================================
// 4. Live Challenge-Response Identity Proof (Spec §16)
// ============================================================================

// NewChallengeNonce generates a fresh 256-bit cryptographically random hex nonce.
func NewChallengeNonce() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate challenge nonce: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// NonceTracker prevents replay of previously accepted challenge nonces within
// a bounded freshness window.
type NonceTracker struct {
	mu     sync.Mutex
	maxAge time.Duration
	seen   map[string]time.Time
}

// NewNonceTracker creates a NonceTracker that retains seen nonces for maxAge.
func NewNonceTracker(maxAge time.Duration) *NonceTracker {
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	return &NonceTracker{
		maxAge: maxAge,
		seen:   make(map[string]time.Time),
	}
}

// Consume records nonce as used at now, returning ErrNonceReplayed if it was
// already seen. Expired entries are pruned automatically.
func (t *NonceTracker) Consume(nonce string, now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	for k, ts := range t.seen {
		if now.Sub(ts) > t.maxAge {
			delete(t.seen, k)
		}
	}
	if _, exists := t.seen[nonce]; exists {
		return ErrNonceReplayed
	}
	t.seen[nonce] = now
	return nil
}

type challengeTranscript struct {
	ChallengeID  string             `json:"challenge_id"`
	Nonce        string             `json:"nonce"`
	ChallengerID string             `json:"challenger_id"`
	ResponderID  string             `json:"responder_id"`
	KeyID        string             `json:"key_id"`
	Algorithm    model.KeyAlgorithm `json:"algorithm"`
	IssuedAt     time.Time          `json:"issued_at"`
	SignedAt     time.Time          `json:"signed_at"`
}

// ProveIdentity creates a signed live ChallengeProof demonstrating possession
// of the responder's active private key against a peer-supplied nonce.
func ProveIdentity(kr *NodeKeyRing, challengerID, challengeID, nonce string, issuedAt time.Time) (model.ChallengeProof, error) {
	return ProveIdentityAt(kr, challengerID, challengeID, nonce, issuedAt, time.Now().UTC())
}

// ProveIdentityAt is like ProveIdentity but accepts an explicit signedAt time.
func ProveIdentityAt(kr *NodeKeyRing, challengerID, challengeID, nonce string, issuedAt, signedAt time.Time) (model.ChallengeProof, error) {
	if kr == nil {
		return model.ChallengeProof{}, errors.New("crypto: nil node key ring")
	}
	if nonce == "" || challengeID == "" {
		return model.ChallengeProof{}, fmt.Errorf("%w: challenge_id and nonce are required", ErrInvalidChallenge)
	}
	kp, err := kr.ActiveSigningKey()
	if err != nil {
		return model.ChallengeProof{}, err
	}

	tx := challengeTranscript{
		ChallengeID:  challengeID,
		Nonce:        nonce,
		ChallengerID: challengerID,
		ResponderID:  kr.NodeID(),
		KeyID:        kp.KeyID,
		Algorithm:    kp.Algorithm,
		IssuedAt:     issuedAt.UTC(),
		SignedAt:     signedAt.UTC(),
	}
	hash, err := CanonicalHash(tx)
	if err != nil {
		return model.ChallengeProof{}, err
	}
	sig, err := kr.SignDigestAt(kp.KeyID, "identity_challenge:v1", hash, tx.SignedAt)
	if err != nil {
		return model.ChallengeProof{}, err
	}
	return model.ChallengeProof{
		ChallengeID:  tx.ChallengeID,
		Nonce:        tx.Nonce,
		ChallengerID: tx.ChallengerID,
		ResponderID:  tx.ResponderID,
		KeyID:        tx.KeyID,
		Algorithm:    tx.Algorithm,
		IssuedAt:     tx.IssuedAt,
		SignedAt:     tx.SignedAt,
		Signature:    sig.Value,
	}, nil
}

// VerifyIdentityProof verifies a live ChallengeProof against identity,
// checking nonce match, freshness (maxAge), anti-replay (tracker), key status,
// and cryptographic signature.
func VerifyIdentityProof(
	identity model.NodeIdentity,
	proof model.ChallengeProof,
	expectedNonce string,
	maxAge time.Duration,
	now time.Time,
	tracker *NonceTracker,
) error {
	return VerifyIdentityProofWithRegistry(identity, proof, expectedNonce, maxAge, now, tracker, defaultRegistry)
}

// VerifyIdentityProofWithRegistry verifies a ChallengeProof using a custom
// AlgorithmRegistry.
func VerifyIdentityProofWithRegistry(
	identity model.NodeIdentity,
	proof model.ChallengeProof,
	expectedNonce string,
	maxAge time.Duration,
	now time.Time,
	tracker *NonceTracker,
	registry *AlgorithmRegistry,
) error {
	if expectedNonce == "" || proof.Nonce != expectedNonce {
		return fmt.Errorf("%w: nonce mismatch", ErrInvalidChallenge)
	}
	if proof.ResponderID != identity.NodeID {
		return fmt.Errorf("%w: responder %s does not match identity %s", ErrInvalidChallenge, proof.ResponderID, identity.NodeID)
	}
	if proof.SignedAt.Before(proof.IssuedAt) {
		return fmt.Errorf("%w: signed_at precedes issued_at", ErrInvalidChallenge)
	}
	if proof.IssuedAt.After(now.Add(1 * time.Minute)) {
		return fmt.Errorf("%w: issued_at is in the future", ErrInvalidChallenge)
	}
	if maxAge > 0 && now.Sub(proof.IssuedAt) > maxAge {
		return fmt.Errorf("%w: age %s exceeds max %s", ErrChallengeExpired, now.Sub(proof.IssuedAt), maxAge)
	}

	tx := challengeTranscript{
		ChallengeID:  proof.ChallengeID,
		Nonce:        proof.Nonce,
		ChallengerID: proof.ChallengerID,
		ResponderID:  proof.ResponderID,
		KeyID:        proof.KeyID,
		Algorithm:    proof.Algorithm,
		IssuedAt:     proof.IssuedAt.UTC(),
		SignedAt:     proof.SignedAt.UTC(),
	}
	hash, err := CanonicalHash(tx)
	if err != nil {
		return err
	}

	sig := model.Signature{
		SignerNodeID: proof.ResponderID,
		KeyID:        proof.KeyID,
		Algorithm:    proof.Algorithm,
		Scope:        "identity_challenge:v1",
		PayloadHash:  hash,
		Value:        proof.Signature,
		SignedAt:     proof.SignedAt.UTC(),
	}

	res, err := VerifySignatureAtTime(identity, sig, registry)
	if err != nil {
		return err
	}
	if !res.Valid {
		return fmt.Errorf("%w: %s", ErrInvalidChallenge, res.Reason)
	}

	// Only consume nonce after cryptographic and freshness validation succeed
	// so invalid spoofed probes cannot burn a legitimate peer's nonce.
	if tracker != nil {
		if err := tracker.Consume(proof.Nonce, now); err != nil {
			return err
		}
	}
	return nil
}

// ============================================================================
// 5. Key Rotation & Revocation Continuity Chain (Spec §16)
// ============================================================================

type rotationPayload struct {
	ID           string             `json:"id"`
	NodeID       string             `json:"node_id"`
	OldKeyID     string             `json:"old_key_id"`
	NewKeyID     string             `json:"new_key_id"`
	NewAlgorithm model.KeyAlgorithm `json:"new_algorithm"`
	NewPublicKey string             `json:"new_public_key"`
	Reason       string             `json:"reason"`
	EffectiveAt  time.Time          `json:"effective_at"`
}

type revocationPayload struct {
	ID              string    `json:"id"`
	NodeID          string    `json:"node_id"`
	KeyID           string    `json:"key_id"`
	Reason          string    `json:"reason"`
	RevokedAt       time.Time `json:"revoked_at"`
	HistoryCutoffAt time.Time `json:"history_cutoff_at"`
}

func randomID(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(buf), nil
}

// RotateKey generates a new signing keypair (supporting algorithm upgrades such
// as ed25519 -> ml-dsa-65), dual-signs the KeyRotationEvent with both the old
// key and the new key to prove continuity, and activates the new key on kr.
func RotateKey(kr *NodeKeyRing, newAlg model.KeyAlgorithm, reason string, effectiveAt time.Time) (model.KeyRotationEvent, error) {
	if kr == nil {
		return model.KeyRotationEvent{}, errors.New("crypto: nil node key ring")
	}
	if newAlg == "" {
		newAlg = model.AlgEd25519
	}
	effectiveAt = effectiveAt.UTC()

	kr.mu.Lock()
	oldKeyID := kr.Identity.ActiveKeyID
	oldKP, ok := kr.signingKeys[oldKeyID]
	reg := resolveRegistry(kr.registry)
	nodeID := kr.Identity.NodeID
	kr.mu.Unlock()

	if !ok {
		return model.KeyRotationEvent{}, fmt.Errorf("%w: active key %s", ErrKeyNotFound, oldKeyID)
	}

	newKP, err := GenerateSigningKeyPair(newAlg, reg)
	if err != nil {
		return model.KeyRotationEvent{}, err
	}
	newKP.CreatedAt = effectiveAt

	rotID, err := randomID("rot")
	if err != nil {
		return model.KeyRotationEvent{}, err
	}
	newPubHex := hex.EncodeToString(newKP.PublicKey)

	payload := rotationPayload{
		ID:           rotID,
		NodeID:       nodeID,
		OldKeyID:     oldKP.KeyID,
		NewKeyID:     newKP.KeyID,
		NewAlgorithm: newKP.Algorithm,
		NewPublicKey: newPubHex,
		Reason:       reason,
		EffectiveAt:  effectiveAt,
	}
	payloadHash, err := CanonicalHash(payload)
	if err != nil {
		return model.KeyRotationEvent{}, err
	}

	// Register new key temporarily so SignDigestAt can sign with both old and new.
	kr.mu.Lock()
	kr.signingKeys[newKP.KeyID] = newKP
	kr.mu.Unlock()

	oldSig, err := kr.SignDigestAt(oldKP.KeyID, "key_rotation:old:v1", payloadHash, effectiveAt)
	if err != nil {
		kr.mu.Lock()
		delete(kr.signingKeys, newKP.KeyID)
		kr.mu.Unlock()
		return model.KeyRotationEvent{}, err
	}
	newSig, err := kr.SignDigestAt(newKP.KeyID, "key_rotation:new:v1", payloadHash, effectiveAt)
	if err != nil {
		kr.mu.Lock()
		delete(kr.signingKeys, newKP.KeyID)
		kr.mu.Unlock()
		return model.KeyRotationEvent{}, err
	}

	event := model.KeyRotationEvent{
		ID:              rotID,
		NodeID:          nodeID,
		OldKeyID:        oldKP.KeyID,
		NewKeyID:        newKP.KeyID,
		NewAlgorithm:    newKP.Algorithm,
		NewPublicKey:    newPubHex,
		Reason:          reason,
		EffectiveAt:     effectiveAt,
		OldKeySignature: oldSig,
		NewKeySignature: newSig,
	}

	kr.mu.Lock()
	kr.Identity.Keys = append(kr.Identity.Keys, model.KeyRecord{
		KeyID:     newKP.KeyID,
		Algorithm: newKP.Algorithm,
		Purpose:   model.KeyPurposeSigning,
		PublicKey: newPubHex,
		CreatedAt: effectiveAt,
	})
	kr.Identity.Rotations = append(kr.Identity.Rotations, event)
	kr.Identity.ActiveKeyID = newKP.KeyID
	kr.mu.Unlock()

	return event, nil
}

// RevokeKey revokes keyID on kr, recording a signed model.Revocation with an
// explicit historyCutoffAt timestamp that separates trustworthy pre-revocation
// historical work from suspicious post-revocation signatures.
//
// If signerKeyID is empty, the node's active key is used (falling back to keyID
// itself for self-revocation when revoking the currently active key).
func RevokeKey(kr *NodeKeyRing, keyID, reason string, revokedAt, historyCutoffAt time.Time, signerKeyID string) (model.Revocation, error) {
	if kr == nil {
		return model.Revocation{}, errors.New("crypto: nil node key ring")
	}
	revokedAt = revokedAt.UTC()
	if historyCutoffAt.IsZero() {
		historyCutoffAt = revokedAt
	} else {
		historyCutoffAt = historyCutoffAt.UTC()
	}

	kr.mu.RLock()
	foundIdx := -1
	for i, k := range kr.Identity.Keys {
		if k.KeyID == keyID {
			foundIdx = i
			break
		}
	}
	nodeID := kr.Identity.NodeID
	activeKeyID := kr.Identity.ActiveKeyID
	kr.mu.RUnlock()

	if foundIdx < 0 {
		return model.Revocation{}, fmt.Errorf("%w: %s", ErrKeyNotFound, keyID)
	}

	if signerKeyID == "" {
		signerKeyID = activeKeyID
	}

	revID, err := randomID("rev")
	if err != nil {
		return model.Revocation{}, err
	}

	payload := revocationPayload{
		ID:              revID,
		NodeID:          nodeID,
		KeyID:           keyID,
		Reason:          reason,
		RevokedAt:       revokedAt,
		HistoryCutoffAt: historyCutoffAt,
	}
	payloadHash, err := CanonicalHash(payload)
	if err != nil {
		return model.Revocation{}, err
	}

	sig, err := kr.SignDigestAt(signerKeyID, "key_revocation:v1", payloadHash, revokedAt)
	if err != nil {
		return model.Revocation{}, err
	}

	rev := model.Revocation{
		ID:              revID,
		NodeID:          nodeID,
		KeyID:           keyID,
		Reason:          reason,
		RevokedAt:       revokedAt,
		HistoryCutoffAt: historyCutoffAt,
		Signature:       sig,
	}

	kr.mu.Lock()
	kr.Identity.Keys[foundIdx].Revoked = true
	revCopy := revokedAt
	kr.Identity.Keys[foundIdx].RevokedAt = &revCopy
	kr.Identity.Keys[foundIdx].RevocationReason = reason
	kr.Identity.Revocations = append(kr.Identity.Revocations, rev)
	kr.mu.Unlock()

	return rev, nil
}

// VerifyRotationChain verifies that identity's genesis signing key derives
// identity.NodeID and that every KeyRotationEvent is cryptographically dual-signed
// by both the old and new keys, forming an unbroken continuity chain.
func VerifyRotationChain(identity model.NodeIdentity, registry *AlgorithmRegistry) error {
	reg := resolveRegistry(registry)
	keyByID := make(map[string]model.KeyRecord, len(identity.Keys))
	var firstSigningKey *model.KeyRecord
	for i := range identity.Keys {
		k := identity.Keys[i]
		keyByID[k.KeyID] = k
		if k.Purpose == model.KeyPurposeSigning && firstSigningKey == nil {
			kc := k
			firstSigningKey = &kc
		}
	}
	if firstSigningKey == nil {
		return fmt.Errorf("%w: identity has no signing keys", ErrInvalidRotationChain)
	}

	genesisPub, err := decodePublicKey(firstSigningKey.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: invalid genesis public key: %v", ErrInvalidRotationChain, err)
	}
	if DeriveNodeID(genesisPub) != identity.NodeID {
		return fmt.Errorf("%w: genesis key does not match node_id %s", ErrInvalidRotationChain, identity.NodeID)
	}

	linked := map[string]bool{firstSigningKey.KeyID: true}

	for _, rot := range identity.Rotations {
		if rot.NodeID != identity.NodeID {
			return fmt.Errorf("%w: rotation %s node_id mismatch", ErrInvalidRotationChain, rot.ID)
		}
		oldKey, ok := keyByID[rot.OldKeyID]
		if !ok {
			return fmt.Errorf("%w: rotation %s references unknown old key %s", ErrInvalidRotationChain, rot.ID, rot.OldKeyID)
		}
		if !linked[rot.OldKeyID] {
			return fmt.Errorf("%w: rotation %s old key %s is not linked to genesis", ErrInvalidRotationChain, rot.ID, rot.OldKeyID)
		}
		newKey, ok := keyByID[rot.NewKeyID]
		if !ok {
			return fmt.Errorf("%w: rotation %s references unknown new key %s", ErrInvalidRotationChain, rot.ID, rot.NewKeyID)
		}
		if newKey.PublicKey != rot.NewPublicKey {
			return fmt.Errorf("%w: rotation %s new_public_key mismatch", ErrInvalidRotationChain, rot.ID)
		}

		payload := rotationPayload{
			ID:           rot.ID,
			NodeID:       rot.NodeID,
			OldKeyID:     rot.OldKeyID,
			NewKeyID:     rot.NewKeyID,
			NewAlgorithm: rot.NewAlgorithm,
			NewPublicKey: rot.NewPublicKey,
			Reason:       rot.Reason,
			EffectiveAt:  rot.EffectiveAt.UTC(),
		}
		hash, err := CanonicalHash(payload)
		if err != nil {
			return err
		}

		if err := verifyRawSignature(oldKey, rot.OldKeySignature, "key_rotation:old:v1", hash, reg); err != nil {
			return fmt.Errorf("%w: rotation %s old-key signature failed: %v", ErrInvalidRotationChain, rot.ID, err)
		}
		if err := verifyRawSignature(newKey, rot.NewKeySignature, "key_rotation:new:v1", hash, reg); err != nil {
			return fmt.Errorf("%w: rotation %s new-key signature failed: %v", ErrInvalidRotationChain, rot.ID, err)
		}
		linked[rot.NewKeyID] = true
	}

	return nil
}

// SignatureVerificationResult reports both cryptographic validity and temporal
// trust status across key rotations and revocations (Spec §16).
type SignatureVerificationResult struct {
	Valid           bool   `json:"valid"`
	HistoricalValid bool   `json:"historical_valid"`
	Suspicious      bool   `json:"suspicious"`
	Status          string `json:"status"`
	Reason          string `json:"reason,omitempty"`
}

// VerifySignatureAtTime verifies sig against identity at sig.SignedAt, checking:
//  1. SignerNodeID matches identity.NodeID.
//  2. Rotation continuity chain is intact and sig.KeyID is linked to genesis.
//  3. Cryptographic signature is valid under the registered algorithm.
//  4. Key was not expired at sig.SignedAt.
//  5. If the key was later revoked, signatures at or before HistoryCutoffAt are
//     accepted as valid historical work (HistoricalValid=true), while signatures
//     after HistoryCutoffAt are rejected and flagged as Suspicious=true.
func VerifySignatureAtTime(identity model.NodeIdentity, sig model.Signature, registry *AlgorithmRegistry) (SignatureVerificationResult, error) {
	reg := resolveRegistry(registry)

	if sig.SignerNodeID != identity.NodeID {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_signer_mismatch",
			Reason:     fmt.Sprintf("signature signer %s != identity %s", sig.SignerNodeID, identity.NodeID),
		}, ErrInvalidSignature
	}

	if err := VerifyRotationChain(identity, reg); err != nil {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_broken_rotation_chain",
			Reason:     err.Error(),
		}, err
	}

	// Ensure key belongs to identity and is linked from genesis via rotations.
	var keyRec *model.KeyRecord
	linked := make(map[string]bool)
	for i := range identity.Keys {
		k := identity.Keys[i]
		if k.Purpose == model.KeyPurposeSigning && len(linked) == 0 {
			linked[k.KeyID] = true
		}
		if k.KeyID == sig.KeyID {
			kc := k
			keyRec = &kc
		}
	}
	for _, rot := range identity.Rotations {
		if linked[rot.OldKeyID] {
			linked[rot.NewKeyID] = true
		}
	}

	if keyRec == nil {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_unknown_key",
			Reason:     fmt.Sprintf("key %s not found in identity %s", sig.KeyID, identity.NodeID),
		}, ErrKeyNotFound
	}
	if !linked[keyRec.KeyID] {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_unlinked_key",
			Reason:     fmt.Sprintf("key %s is not linked to identity genesis via rotation chain", sig.KeyID),
		}, ErrInvalidRotationChain
	}

	if err := verifyRawSignature(*keyRec, sig, sig.Scope, sig.PayloadHash, reg); err != nil {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_invalid_signature",
			Reason:     err.Error(),
		}, err
	}

	// Check key expiration at signing time.
	if keyRec.ExpiresAt != nil && sig.SignedAt.After(*keyRec.ExpiresAt) {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_expired_key",
			Reason:     fmt.Sprintf("key %s expired at %s before signature at %s", keyRec.KeyID, keyRec.ExpiresAt.Format(time.RFC3339), sig.SignedAt.Format(time.RFC3339)),
		}, ErrKeyExpired
	}

	// Check revocation records and history cutoff boundary.
	var earliestCutoff *time.Time
	var revocationReason string
	for _, rev := range identity.Revocations {
		if rev.KeyID != keyRec.KeyID {
			continue
		}
		cutoff := rev.HistoryCutoffAt
		if cutoff.IsZero() {
			cutoff = rev.RevokedAt
		}
		if earliestCutoff == nil || cutoff.Before(*earliestCutoff) {
			c := cutoff
			earliestCutoff = &c
			revocationReason = rev.Reason
		}
	}
	if earliestCutoff == nil && keyRec.Revoked && keyRec.RevokedAt != nil {
		c := *keyRec.RevokedAt
		earliestCutoff = &c
		revocationReason = keyRec.RevocationReason
	}

	if earliestCutoff != nil {
		if sig.SignedAt.After(*earliestCutoff) {
			return SignatureVerificationResult{
				Valid:           false,
				HistoricalValid: false,
				Suspicious:      true,
				Status:          "rejected_post_revocation",
				Reason:          fmt.Sprintf("signed at %s after revocation cutoff %s (%s)", sig.SignedAt.UTC().Format(time.RFC3339), earliestCutoff.UTC().Format(time.RFC3339), revocationReason),
			}, ErrSignatureAfterCutoff
		}
		return SignatureVerificationResult{
			Valid:           true,
			HistoricalValid: true,
			Suspicious:      false,
			Status:          "valid_historical_pre_revocation",
			Reason:          fmt.Sprintf("key %s was later revoked (%s), but signature precedes history cutoff %s", keyRec.KeyID, revocationReason, earliestCutoff.UTC().Format(time.RFC3339)),
		}, nil
	}

	return SignatureVerificationResult{
		Valid:           true,
		HistoricalValid: true,
		Suspicious:      false,
		Status:          "valid_active",
	}, nil
}

func verifyRawSignature(keyRec model.KeyRecord, sig model.Signature, expectedScope, expectedHash string, reg *AlgorithmRegistry) error {
	if sig.Algorithm != keyRec.Algorithm {
		return fmt.Errorf("%w: signature algorithm %s != key algorithm %s", ErrInvalidSignature, sig.Algorithm, keyRec.Algorithm)
	}
	if sig.Scope != expectedScope {
		return fmt.Errorf("%w: signature scope %q != expected %q", ErrInvalidSignature, sig.Scope, expectedScope)
	}
	if sig.PayloadHash != expectedHash {
		return fmt.Errorf("%w: payload hash mismatch", ErrTamperedPayload)
	}
	scheme, err := reg.Get(keyRec.Algorithm)
	if err != nil {
		return err
	}
	pubBytes, err := decodePublicKey(keyRec.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: invalid public key encoding: %v", ErrInvalidSignature, err)
	}
	sigBytes, err := decodeSignatureBytes(sig.Value)
	if err != nil {
		return fmt.Errorf("%w: invalid signature encoding: %v", ErrInvalidSignature, err)
	}
	if !scheme.Verify(pubBytes, signingInput(expectedScope, expectedHash), sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

func decodePublicKey(encoded string) ([]byte, error) {
	if b, err := hex.DecodeString(encoded); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(encoded)
}

func decodeSignatureBytes(encoded string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return b, nil
	}
	return hex.DecodeString(encoded)
}
