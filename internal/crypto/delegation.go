package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// Sentinel errors for Cold-Root delegation and revocation sessions.
var (
	ErrRootSignerWiped       = errors.New("crypto: root signer private key has been wiped from memory")
	ErrInvalidDelegation     = errors.New("crypto: invalid delegation session")
	ErrDelegationExpired     = errors.New("crypto: delegation session is expired or not yet active")
	ErrDelegationRevoked     = errors.New("crypto: delegation session has been revoked")
	ErrDelegationScopeDenied = errors.New("crypto: requested scope is not permitted by delegation session")
	ErrForbiddenScope        = errors.New("crypto: root-only forbidden scope cannot be delegated")
	ErrInvalidRevocation     = errors.New("crypto: invalid revocation session")
)

const (
	ScopeDelegationSession = "delegation_session:v1"
	ScopeRevocationSession = "revocation_session:v1"
)

// RootSigner is an ephemeral, offline-only Cold Root signer holding the root
// Ed25519 keypair derived from a 12-word recovery mnemonic. Callers MUST invoke
// Wipe() immediately after completing an offline delegation or revocation
// ceremony so the root private key never lingers in memory.
type RootSigner struct {
	mu               sync.Mutex
	RootNodeID       string
	RootKeyID        string
	RootPublicKey    []byte
	RootPublicKeyHex string
	privateKey       []byte
	wiped            bool
}

// Wipe zeroes the in-memory root private key bytes and marks the signer as
// wiped so it can no longer sign.
func (rs *RootSigner) Wipe() {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.privateKey {
		rs.privateKey[i] = 0
	}
	rs.privateKey = nil
	rs.wiped = true
}

// IsWiped reports whether Wipe() has been called on rs.
func (rs *RootSigner) IsWiped() bool {
	if rs == nil {
		return true
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.wiped
}

// DeriveRootSignerFromMnemonic validates a 12-word recovery mnemonic and
// deterministically derives the offline Cold Root Ed25519 keypair and canonical
// SHA-384 RootNodeID.
func DeriveRootSignerFromMnemonic(phrase, passphrase string) (*RootSigner, error) {
	words, _, err := normalizeMnemonicWords(phrase)
	if err != nil {
		return nil, err
	}
	canonicalPhrase := strings.Join(words, " ")
	salt := []byte("attn-trust:mnemonic:v1:" + passphrase)
	edSeed := pbkdf2HMACSHA384([]byte(canonicalPhrase), salt, "ed25519-signing-seed-v1", mnemonicKDFRounds, ed25519.SeedSize)

	privKey := ed25519.NewKeyFromSeed(edSeed)
	pubKey := privKey.Public().(ed25519.PublicKey)

	// Zero temporary seed buffer immediately.
	for i := range edSeed {
		edSeed[i] = 0
	}

	pubCopy := append([]byte(nil), pubKey...)
	privCopy := append([]byte(nil), privKey...)
	for i := range privKey {
		privKey[i] = 0
	}

	return &RootSigner{
		RootNodeID:       DeriveNodeID(pubCopy),
		RootKeyID:        DeriveKeyID(model.AlgEd25519, pubCopy),
		RootPublicKey:    pubCopy,
		RootPublicKeyHex: hex.EncodeToString(pubCopy),
		privateKey:       privCopy,
	}, nil
}

// DeriveRootSignerFromPhrase deterministically derives an ephemeral offline
// Cold Root Ed25519 signer from any UTF-8 recovery phrase (including non-ASCII
// / CJK word lists) plus optional passphrase. Whitespace is normalized by
// splitting on Unicode whitespace and joining with a single ASCII space so line
// wraps never alter the derived RootNodeID.
func DeriveRootSignerFromPhrase(phrase, passphrase string) (*RootSigner, error) {
	fields := strings.Fields(phrase)
	if len(fields) == 0 {
		return nil, ErrInvalidMnemonic
	}
	canonicalPhrase := strings.Join(fields, " ")
	salt := []byte("attn-trust:phrase:v1:" + passphrase)
	edSeed := pbkdf2HMACSHA384([]byte(canonicalPhrase), salt, "ed25519-signing-seed-v1", mnemonicKDFRounds, ed25519.SeedSize)

	privKey := ed25519.NewKeyFromSeed(edSeed)
	pubKey := privKey.Public().(ed25519.PublicKey)

	for i := range edSeed {
		edSeed[i] = 0
	}
	pubCopy := append([]byte(nil), pubKey...)
	privCopy := append([]byte(nil), privKey...)
	for i := range privKey {
		privKey[i] = 0
	}

	return &RootSigner{
		RootNodeID:       DeriveNodeID(pubCopy),
		RootKeyID:        DeriveKeyID(model.AlgEd25519, pubCopy),
		RootPublicKey:    pubCopy,
		RootPublicKeyHex: hex.EncodeToString(pubCopy),
		privateKey:       privCopy,
	}, nil
}

// PublicIdentity returns a purely public NodeIdentity anchor for this Cold Root
// (never exposing any private key or recovery phrase).
func (rs *RootSigner) PublicIdentity(pseudonym string) model.NodeIdentity {
	now := time.Now().UTC()
	return model.NodeIdentity{
		NodeID:      rs.RootNodeID,
		Pseudonym:   pseudonym,
		ActiveKeyID: rs.RootKeyID,
		Keys: []model.KeyRecord{
			{
				KeyID:     rs.RootKeyID,
				Algorithm: model.AlgEd25519,
				Purpose:   model.KeyPurposeSigning,
				PublicKey: rs.RootPublicKeyHex,
				CreatedAt: now,
			},
		},
		CreatedAt: now,
	}
}

// SignRootProjectOrigin signs a RootProject's OriginProof directly with the
// offline Cold Root key (e.g., for minting a Genesis RootProject #0). The
// resulting OriginProof verifies identically via VerifyRootProjectOrigin.
func (rs *RootSigner) SignRootProjectOrigin(proj *model.RootProject) (model.OriginProof, error) {
	if rs == nil || proj == nil {
		return model.OriginProof{}, errors.New("crypto: nil root signer or root project")
	}
	rs.mu.Lock()
	if rs.wiped || len(rs.privateKey) != ed25519.PrivateKeySize {
		rs.mu.Unlock()
		return model.OriginProof{}, ErrRootSignerWiped
	}
	privCopy := append([]byte(nil), rs.privateKey...)
	rs.mu.Unlock()
	defer func() {
		for i := range privCopy {
			privCopy[i] = 0
		}
	}()

	proj.FounderNodeID = rs.RootNodeID
	createdAt := proj.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
		proj.CreatedAt = createdAt
	}
	contentHash, err := CanonicalHash(rootProjectOriginContent{
		ProjectID:       proj.ProjectID,
		OriginSessionID: proj.OriginSessionID,
		FounderNodeID:   proj.FounderNodeID,
		Title:           proj.Title,
		Vision:          proj.Vision,
		CreatedAt:       createdAt,
		OpenQuestions:   proj.OpenQuestions,
	})
	if err != nil {
		return model.OriginProof{}, err
	}
	notice := proj.OriginProof.NoGlobalAuthorityNotice
	if notice == "" {
		notice = defaultNoGlobalAuthorityNotice
	}
	view := originProofSigningView{
		ProjectID:               proj.ProjectID,
		OriginSessionID:         proj.OriginSessionID,
		FounderNodeID:           proj.FounderNodeID,
		KeyID:                   rs.RootKeyID,
		Algorithm:               model.AlgEd25519,
		ContentHash:             contentHash,
		CreatedAt:               createdAt,
		NoGlobalAuthorityNotice: notice,
	}
	viewHash, err := CanonicalHash(view)
	if err != nil {
		return model.OriginProof{}, err
	}
	sigInput := signingInput(ScopeRootProjectOrigin, viewHash)
	rawSig := ed25519.Sign(ed25519.PrivateKey(privCopy), sigInput)
	sig := model.Signature{
		SignerNodeID: rs.RootNodeID,
		KeyID:        rs.RootKeyID,
		Algorithm:    model.AlgEd25519,
		Scope:        ScopeRootProjectOrigin,
		PayloadHash:  viewHash,
		Value:        base64.StdEncoding.EncodeToString(rawSig),
		SignedAt:     createdAt,
	}
	proof := model.OriginProof{
		ProjectID:               proj.ProjectID,
		OriginSessionID:         proj.OriginSessionID,
		FounderNodeID:           proj.FounderNodeID,
		KeyID:                   rs.RootKeyID,
		Algorithm:               model.AlgEd25519,
		ContentHash:             contentHash,
		CreatedAt:               createdAt,
		Signature:               sig,
		NoGlobalAuthorityNotice: notice,
	}
	proj.OriginProof = proof
	return proof, nil
}

// GenerateOfflineRoot generates a fresh 12-word recovery mnemonic and its
// corresponding ephemeral offline RootSigner for a one-shot root ceremony.
func GenerateOfflineRoot() (mnemonic string, root *RootSigner, err error) {
	phrase, err := GenerateMnemonic()
	if err != nil {
		return "", nil, err
	}
	rs, err := DeriveRootSignerFromMnemonic(phrase, "")
	if err != nil {
		return "", nil, err
	}
	return phrase, rs, nil
}

type delegationSigningView struct {
	ID                    string                  `json:"id"`
	RootNodeID            string                  `json:"root_node_id"`
	RootPublicKey         string                  `json:"root_public_key"`
	OperationalNodeID     string                  `json:"operational_node_id"`
	OperationalKeyID      string                  `json:"operational_key_id"`
	OperationalPublicKey  string                  `json:"operational_public_key"`
	OperationalMLKEMKeyID string                  `json:"operational_mlkem_key_id,omitempty"`
	DeviceLabel           string                  `json:"device_label,omitempty"`
	AllowedScopes         []model.DelegationScope `json:"allowed_scopes"`
	ForbiddenScopes       []model.DelegationScope `json:"forbidden_scopes"`
	IssuedAt              time.Time               `json:"issued_at"`
	ExpiresAt             time.Time               `json:"expires_at"`
}

func delegationViewFromModel(d model.DelegationSession) delegationSigningView {
	return delegationSigningView{
		ID:                    d.ID,
		RootNodeID:            d.RootNodeID,
		RootPublicKey:         d.RootPublicKey,
		OperationalNodeID:     d.OperationalNodeID,
		OperationalKeyID:      d.OperationalKeyID,
		OperationalPublicKey:  d.OperationalPublicKey,
		OperationalMLKEMKeyID: d.OperationalMLKEMKeyID,
		DeviceLabel:           d.DeviceLabel,
		AllowedScopes:         d.AllowedScopes,
		ForbiddenScopes:       d.ForbiddenScopes,
		IssuedAt:              d.IssuedAt.UTC(),
		ExpiresAt:             d.ExpiresAt.UTC(),
	}
}

// IssueDelegationSession signs a time-bounded, scope-limited DelegationSession
// binding a hot operational node's public key to this Cold Root identity.
// Forbidden root-only scopes are automatically enforced and rejected if
// requested in scopes.
func (rs *RootSigner) IssueDelegationSession(
	opNodeID, opKeyID, opPubHex, opMLKEMKeyID, deviceLabel string,
	scopes []model.DelegationScope,
	ttl time.Duration,
	now time.Time,
) (model.DelegationSession, error) {
	if rs == nil {
		return model.DelegationSession{}, ErrRootSignerWiped
	}
	if opNodeID == "" || opKeyID == "" || opPubHex == "" {
		return model.DelegationSession{}, fmt.Errorf("%w: operational node_id, key_id, and public key are required", ErrInvalidDelegation)
	}
	if _, err := hex.DecodeString(opPubHex); err != nil {
		return model.DelegationSession{}, fmt.Errorf("%w: invalid operational public key hex: %v", ErrInvalidDelegation, err)
	}
	if ttl <= 0 {
		return model.DelegationSession{}, fmt.Errorf("%w: delegation ttl must be positive", ErrInvalidDelegation)
	}

	var allowed []model.DelegationScope
	if len(scopes) == 0 {
		allowed = model.DefaultAllowedOperationalScopes()
	} else {
		seen := make(map[model.DelegationScope]bool, len(scopes))
		for _, s := range scopes {
			if model.IsForbiddenDelegationScope(s) {
				return model.DelegationSession{}, fmt.Errorf("%w: %s", ErrForbiddenScope, s)
			}
			if !seen[s] {
				seen[s] = true
				allowed = append(allowed, s)
			}
		}
	}
	forbidden := model.RootOnlyForbiddenScopes()

	delID, err := randomID("del")
	if err != nil {
		return model.DelegationSession{}, err
	}
	issuedAt := now.UTC()
	expiresAt := issuedAt.Add(ttl)

	rs.mu.Lock()
	if rs.wiped || len(rs.privateKey) != ed25519.PrivateKeySize {
		rs.mu.Unlock()
		return model.DelegationSession{}, ErrRootSignerWiped
	}

	d := model.DelegationSession{
		ID:                    delID,
		RootNodeID:            rs.RootNodeID,
		RootPublicKey:         rs.RootPublicKeyHex,
		OperationalNodeID:     opNodeID,
		OperationalKeyID:      opKeyID,
		OperationalPublicKey:  opPubHex,
		OperationalMLKEMKeyID: opMLKEMKeyID,
		DeviceLabel:           deviceLabel,
		AllowedScopes:         allowed,
		ForbiddenScopes:       forbidden,
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
	}

	versionHash, err := CanonicalHash(delegationViewFromModel(d))
	if err != nil {
		rs.mu.Unlock()
		return model.DelegationSession{}, err
	}

	rawSig := ed25519.Sign(ed25519.PrivateKey(rs.privateKey), signingInput(ScopeDelegationSession, versionHash))
	rootNodeID := rs.RootNodeID
	rootKeyID := rs.RootKeyID
	rs.mu.Unlock()

	d.VersionHash = versionHash
	d.RootSignature = model.Signature{
		SignerNodeID: rootNodeID,
		KeyID:        rootKeyID,
		Algorithm:    model.AlgEd25519,
		Scope:        ScopeDelegationSession,
		PayloadHash:  versionHash,
		Value:        base64.StdEncoding.EncodeToString(rawSig),
		SignedAt:     issuedAt,
	}
	return d, nil
}

type revocationSessionSigningView struct {
	ID               string    `json:"id"`
	DelegationID     string    `json:"delegation_id"`
	RootNodeID       string    `json:"root_node_id"`
	RootPublicKey    string    `json:"root_public_key"`
	OperationalKeyID string    `json:"operational_key_id"`
	EffectiveAt      time.Time `json:"effective_at"`
	Reason           string    `json:"reason"`
}

func revocationViewFromModel(r model.RevocationSession) revocationSessionSigningView {
	return revocationSessionSigningView{
		ID:               r.ID,
		DelegationID:     r.DelegationID,
		RootNodeID:       r.RootNodeID,
		RootPublicKey:    r.RootPublicKey,
		OperationalKeyID: r.OperationalKeyID,
		EffectiveAt:      r.EffectiveAt.UTC(),
		Reason:           r.Reason,
	}
}

// IssueRevocationSession signs a Cold-Root RevocationSession that cuts off
// delegation at effectiveAt while leaving pre-revocation historical work valid.
func (rs *RootSigner) IssueRevocationSession(
	delegation model.DelegationSession,
	reason string,
	effectiveAt time.Time,
) (model.RevocationSession, error) {
	if rs == nil {
		return model.RevocationSession{}, ErrRootSignerWiped
	}
	if delegation.ID == "" || delegation.OperationalKeyID == "" {
		return model.RevocationSession{}, fmt.Errorf("%w: delegation id and operational_key_id are required", ErrInvalidRevocation)
	}
	if delegation.RootNodeID != rs.RootNodeID {
		return model.RevocationSession{}, fmt.Errorf("%w: delegation root_node_id %s != signer %s", ErrInvalidRevocation, delegation.RootNodeID, rs.RootNodeID)
	}

	revID, err := randomID("revsess")
	if err != nil {
		return model.RevocationSession{}, err
	}
	eff := effectiveAt.UTC()

	rs.mu.Lock()
	if rs.wiped || len(rs.privateKey) != ed25519.PrivateKeySize {
		rs.mu.Unlock()
		return model.RevocationSession{}, ErrRootSignerWiped
	}

	r := model.RevocationSession{
		ID:               revID,
		DelegationID:     delegation.ID,
		RootNodeID:       rs.RootNodeID,
		RootPublicKey:    rs.RootPublicKeyHex,
		OperationalKeyID: delegation.OperationalKeyID,
		EffectiveAt:      eff,
		Reason:           reason,
	}

	versionHash, err := CanonicalHash(revocationViewFromModel(r))
	if err != nil {
		rs.mu.Unlock()
		return model.RevocationSession{}, err
	}

	rawSig := ed25519.Sign(ed25519.PrivateKey(rs.privateKey), signingInput(ScopeRevocationSession, versionHash))
	rootNodeID := rs.RootNodeID
	rootKeyID := rs.RootKeyID
	rs.mu.Unlock()

	r.VersionHash = versionHash
	r.RootSignature = model.Signature{
		SignerNodeID: rootNodeID,
		KeyID:        rootKeyID,
		Algorithm:    model.AlgEd25519,
		Scope:        ScopeRevocationSession,
		PayloadHash:  versionHash,
		Value:        base64.StdEncoding.EncodeToString(rawSig),
		SignedAt:     eff,
	}
	return r, nil
}

// VerifyDelegationSession verifies that d's RootPublicKey derives d.RootNodeID,
// no forbidden root-only scopes were smuggled into AllowedScopes, the canonical
// SHA-384 VersionHash matches, and RootSignature is a valid Ed25519 signature.
func VerifyDelegationSession(d model.DelegationSession) error {
	if d.ID == "" || d.RootNodeID == "" || d.OperationalNodeID == "" || d.OperationalKeyID == "" {
		return fmt.Errorf("%w: missing required identifiers", ErrInvalidDelegation)
	}
	rootPub, err := hex.DecodeString(d.RootPublicKey)
	if err != nil || len(rootPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid root_public_key", ErrInvalidDelegation)
	}
	if DeriveNodeID(rootPub) != d.RootNodeID {
		return fmt.Errorf("%w: root_public_key does not match root_node_id %s", ErrInvalidDelegation, d.RootNodeID)
	}
	opPub, err := hex.DecodeString(d.OperationalPublicKey)
	if err != nil || len(opPub) == 0 {
		return fmt.Errorf("%w: invalid operational_public_key", ErrInvalidDelegation)
	}
	if !d.ExpiresAt.After(d.IssuedAt) {
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrInvalidDelegation)
	}
	for _, s := range d.AllowedScopes {
		if model.IsForbiddenDelegationScope(s) {
			return fmt.Errorf("%w: forbidden scope %s present in allowed_scopes", ErrForbiddenScope, s)
		}
	}

	expectedHash, err := CanonicalHash(delegationViewFromModel(d))
	if err != nil {
		return err
	}
	if d.VersionHash != expectedHash {
		return fmt.Errorf("%w: version_hash mismatch", ErrTamperedPayload)
	}
	sig := d.RootSignature
	if sig.SignerNodeID != d.RootNodeID || sig.Scope != ScopeDelegationSession || sig.PayloadHash != expectedHash || sig.Algorithm != model.AlgEd25519 {
		return fmt.Errorf("%w: root signature metadata mismatch", ErrInvalidSignature)
	}
	sigBytes, err := decodeSignatureBytes(sig.Value)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid root signature bytes", ErrInvalidSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(rootPub), signingInput(ScopeDelegationSession, expectedHash), sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyRevocationSession verifies that r's RootPublicKey derives r.RootNodeID,
// its canonical SHA-384 VersionHash matches, and RootSignature is valid.
func VerifyRevocationSession(r model.RevocationSession) error {
	if r.ID == "" || r.DelegationID == "" || r.RootNodeID == "" || r.OperationalKeyID == "" {
		return fmt.Errorf("%w: missing required identifiers", ErrInvalidRevocation)
	}
	rootPub, err := hex.DecodeString(r.RootPublicKey)
	if err != nil || len(rootPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid root_public_key", ErrInvalidRevocation)
	}
	if DeriveNodeID(rootPub) != r.RootNodeID {
		return fmt.Errorf("%w: root_public_key does not match root_node_id %s", ErrInvalidRevocation, r.RootNodeID)
	}

	expectedHash, err := CanonicalHash(revocationViewFromModel(r))
	if err != nil {
		return err
	}
	if r.VersionHash != expectedHash {
		return fmt.Errorf("%w: revocation version_hash mismatch", ErrTamperedPayload)
	}
	sig := r.RootSignature
	if sig.SignerNodeID != r.RootNodeID || sig.Scope != ScopeRevocationSession || sig.PayloadHash != expectedHash || sig.Algorithm != model.AlgEd25519 {
		return fmt.Errorf("%w: revocation signature metadata mismatch", ErrInvalidSignature)
	}
	sigBytes, err := decodeSignatureBytes(sig.Value)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid revocation signature bytes", ErrInvalidSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(rootPub), signingInput(ScopeRevocationSession, expectedHash), sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyOperationalSignature verifies an online hot operational signature
// against its Cold-Root DelegationSession and any RevocationSessions at signedAt.
//
// It enforces:
//  1. Valid Cold-Root signature on delegation.
//  2. signedAt within [delegation.IssuedAt, delegation.ExpiresAt].
//  3. Requested scope is NOT forbidden and IS in delegation.AllowedScopes.
//  4. Matching verified revocations:
//     - signedAt < rev.EffectiveAt -> valid historical pre-revocation work (HistoricalPreRevocation=true).
//     - signedAt >= rev.EffectiveAt -> rejected (Valid=false).
//  5. Valid operational cryptographic signature under delegation.OperationalPublicKey.
func VerifyOperationalSignature(
	digest []byte,
	opSig model.Signature,
	scope model.DelegationScope,
	delegation model.DelegationSession,
	revocations []model.RevocationSession,
	signedAt time.Time,
) model.ChainVerificationResult {
	base := model.ChainVerificationResult{
		RootNodeID:       delegation.RootNodeID,
		DelegationID:     delegation.ID,
		OperationalKeyID: delegation.OperationalKeyID,
		RequestedScope:   scope,
	}

	if err := VerifyDelegationSession(delegation); err != nil {
		base.Valid = false
		base.Reason = fmt.Sprintf("delegation verification failed: %v", err)
		return base
	}

	ts := signedAt.UTC()
	if ts.Before(delegation.IssuedAt.UTC()) || ts.After(delegation.ExpiresAt.UTC()) {
		base.Valid = false
		base.Reason = fmt.Sprintf("signed_at %s outside delegation window [%s, %s]", ts.Format(time.RFC3339), delegation.IssuedAt.UTC().Format(time.RFC3339), delegation.ExpiresAt.UTC().Format(time.RFC3339))
		return base
	}

	if model.IsForbiddenDelegationScope(scope) {
		base.Valid = false
		base.Reason = fmt.Sprintf("scope %q is a forbidden root-only scope", scope)
		return base
	}
	for _, f := range delegation.ForbiddenScopes {
		if f == scope {
			base.Valid = false
			base.Reason = fmt.Sprintf("scope %q is explicitly forbidden by delegation", scope)
			return base
		}
	}
	scopeAllowed := false
	for _, a := range delegation.AllowedScopes {
		if a == scope {
			scopeAllowed = true
			break
		}
	}
	if !scopeAllowed {
		base.Valid = false
		base.Reason = fmt.Sprintf("scope %q is not in delegation allowed_scopes", scope)
		return base
	}

	// Evaluate matching cryptographically verified revocations from the same Cold Root.
	var earliestRev *time.Time
	var revReason string
	for _, rev := range revocations {
		if rev.RootNodeID != delegation.RootNodeID {
			continue
		}
		if rev.DelegationID != delegation.ID && rev.OperationalKeyID != delegation.OperationalKeyID {
			continue
		}
		if err := VerifyRevocationSession(rev); err != nil {
			continue // Ignore forged/unverified revocations.
		}
		eff := rev.EffectiveAt.UTC()
		if earliestRev == nil || eff.Before(*earliestRev) {
			t := eff
			earliestRev = &t
			revReason = rev.Reason
		}
	}

	historicalPreRev := false
	if earliestRev != nil {
		if !ts.Before(*earliestRev) {
			base.Valid = false
			base.Reason = fmt.Sprintf("delegation revoked at %s (%s); signature at %s rejected", earliestRev.Format(time.RFC3339), revReason, ts.Format(time.RFC3339))
			return base
		}
		historicalPreRev = true
	}

	// Verify operational signature under delegation.OperationalPublicKey.
	if opSig.KeyID != delegation.OperationalKeyID {
		base.Valid = false
		base.Reason = fmt.Sprintf("operational key_id %s != delegated key_id %s", opSig.KeyID, delegation.OperationalKeyID)
		return base
	}
	if opSig.SignerNodeID != "" && opSig.SignerNodeID != delegation.OperationalNodeID {
		base.Valid = false
		base.Reason = fmt.Sprintf("operational signer %s != delegated node %s", opSig.SignerNodeID, delegation.OperationalNodeID)
		return base
	}

	alg := opSig.Algorithm
	if alg == "" {
		alg = model.AlgEd25519
	}
	scheme, err := defaultRegistry.Get(alg)
	if err != nil {
		base.Valid = false
		base.Reason = fmt.Sprintf("unsupported operational algorithm %s", alg)
		return base
	}
	opPub, err := hex.DecodeString(delegation.OperationalPublicKey)
	if err != nil {
		base.Valid = false
		base.Reason = "invalid operational public key encoding"
		return base
	}
	sigBytes, err := decodeSignatureBytes(opSig.Value)
	if err != nil {
		base.Valid = false
		base.Reason = "invalid operational signature encoding"
		return base
	}

	verified := false
	if len(digest) > 0 && scheme.Verify(opPub, digest, sigBytes) {
		verified = true
	} else if opSig.PayloadHash != "" && (len(digest) == 0 || string(digest) == opSig.PayloadHash) {
		if scheme.Verify(opPub, signingInput(opSig.Scope, opSig.PayloadHash), sigBytes) {
			verified = true
		}
	}
	if !verified {
		base.Valid = false
		base.Reason = "operational cryptographic signature verification failed"
		return base
	}

	base.Valid = true
	base.HistoricalPreRevocation = historicalPreRev
	if historicalPreRev {
		base.Reason = fmt.Sprintf("valid historical work signed before revocation effective_at %s", earliestRev.Format(time.RFC3339))
	} else {
		base.Reason = "valid delegated operational signature"
	}
	return base
}

// ============================================================================
// Offline Cold-Root Encrypted Keystore Export / Import
// ============================================================================

type rootKeystorePayload struct {
	Kind       string `json:"kind"`
	Mnemonic   string `json:"mnemonic"`
	RootNodeID string `json:"root_node_id"`
}

// ExportEncryptedRootKeystore encrypts an offline Cold Root recovery mnemonic
// into a portable AES-256-GCM EncryptedKeystore protected by a random 16-byte
// salt and 100,000-round PBKDF2-HMAC-SHA384 KDF.
func ExportEncryptedRootKeystore(mnemonic, rootNodeID, passphrase string) (*EncryptedKeystore, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	rs, err := DeriveRootSignerFromMnemonic(mnemonic, "")
	if err != nil {
		return nil, err
	}
	defer rs.Wipe()

	if rootNodeID != "" && rootNodeID != rs.RootNodeID {
		return nil, fmt.Errorf("%w: root_node_id %s does not match mnemonic-derived %s", ErrInvalidKeystore, rootNodeID, rs.RootNodeID)
	}
	words, _, err := normalizeMnemonicWords(mnemonic)
	if err != nil {
		return nil, err
	}
	canonicalPhrase := strings.Join(words, " ")

	payload := rootKeystorePayload{
		Kind:       "cold_root",
		Mnemonic:   canonicalPhrase,
		RootNodeID: rs.RootNodeID,
	}
	plaintext, err := CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, keystoreSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate root keystore salt: %w", err)
	}

	aesKey := pbkdf2HMACSHA384([]byte(passphrase), salt, "attn-trust:root-keystore:aes256-v1", keystoreKDFRounds, 32)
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
		return nil, fmt.Errorf("generate root keystore nonce: %w", err)
	}

	aad := keystoreAAD(keystoreFormatVersion, rs.RootNodeID, keystoreKDFName, keystoreKDFRounds, string(model.AlgAES256))
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	return &EncryptedKeystore{
		Version:    keystoreFormatVersion,
		NodeID:     rs.RootNodeID,
		KDF:        keystoreKDFName,
		KDFRounds:  keystoreKDFRounds,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Cipher:     string(model.AlgAES256),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		ExportedAt: time.Now().UTC(),
	}, nil
}

// ImportEncryptedRootKeystore decrypts an offline Cold Root EncryptedKeystore
// with passphrase, verifies AES-256-GCM integrity, and returns the recovered
// 12-word mnemonic and an ephemeral RootSigner (caller must Wipe() after use).
func ImportEncryptedRootKeystore(ks *EncryptedKeystore, passphrase string) (mnemonic string, root *RootSigner, err error) {
	if ks == nil {
		return "", nil, fmt.Errorf("%w: nil keystore", ErrInvalidKeystore)
	}
	if passphrase == "" {
		return "", nil, ErrEmptyPassphrase
	}
	if ks.Version != keystoreFormatVersion {
		return "", nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidKeystore, ks.Version)
	}
	if ks.KDF != keystoreKDFName || ks.KDFRounds <= 0 {
		return "", nil, fmt.Errorf("%w: unsupported kdf %q (%d rounds)", ErrInvalidKeystore, ks.KDF, ks.KDFRounds)
	}
	if ks.Cipher != string(model.AlgAES256) {
		return "", nil, fmt.Errorf("%w: unsupported cipher %q", ErrInvalidKeystore, ks.Cipher)
	}

	salt, err := base64.StdEncoding.DecodeString(ks.Salt)
	if err != nil || len(salt) != keystoreSaltBytes {
		return "", nil, fmt.Errorf("%w: invalid salt", ErrInvalidKeystore)
	}
	nonce, err := base64.StdEncoding.DecodeString(ks.Nonce)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid nonce", ErrInvalidKeystore)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ks.Ciphertext)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidKeystore)
	}

	aesKey := pbkdf2HMACSHA384([]byte(passphrase), salt, "attn-trust:root-keystore:aes256-v1", ks.KDFRounds, 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", nil, fmt.Errorf("%w: invalid nonce length %d", ErrInvalidKeystore, len(nonce))
	}

	aad := keystoreAAD(ks.Version, ks.NodeID, ks.KDF, ks.KDFRounds, ks.Cipher)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", nil, ErrKeystoreDecryptFailed
	}

	var payload rootKeystorePayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return "", nil, fmt.Errorf("%w: decode root payload: %v", ErrInvalidKeystore, err)
	}
	rs, err := DeriveRootSignerFromMnemonic(payload.Mnemonic, "")
	if err != nil {
		return "", nil, err
	}
	if rs.RootNodeID != payload.RootNodeID || rs.RootNodeID != ks.NodeID {
		rs.Wipe()
		return "", nil, fmt.Errorf("%w: derived root_node_id %s != keystore node_id %s", ErrInvalidKeystore, rs.RootNodeID, ks.NodeID)
	}
	return payload.Mnemonic, rs, nil
}
