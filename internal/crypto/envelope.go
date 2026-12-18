package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// ============================================================================
// 1. Canonical JSON & SHA-384 Content Addressing
// ============================================================================

// CanonicalJSON serializes v to deterministic JSON bytes. Go's encoding/json
// deterministically orders struct fields by declaration and sorts map keys
// lexicographically.
func CanonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical json marshal: %w", err)
	}
	return b, nil
}

// CanonicalHash computes a deterministic SHA-384 digest over the canonical JSON
// encoding of v, formatted as "sha384:<hex>".
func CanonicalHash(v any) (string, error) {
	b, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha512.Sum384(b)
	return "sha384:" + hex.EncodeToString(sum[:]), nil
}

// ============================================================================
// 2. Domain Object Signing & Verification
// ============================================================================

const (
	ScopeSession           = "session:v1"
	ScopeMessage           = "propagation_message:v1"
	ScopeChallenge         = "challenge:v1"
	ScopeRootProjectOrigin = "root_project_origin:v1"
	ScopeDisclosureGrant   = "disclosure_grant:v1"
)

func sessionSigningView(s model.Session) model.Session {
	cp := s
	cp.VersionHash = ""
	cp.Signatures = nil
	return cp
}

// SignSession computes the canonical SHA-384 VersionHash of s (excluding
// VersionHash and Signatures), signs it with kr's active signing key, sets
// s.VersionHash, appends the signature to s.Signatures, and returns it.
func SignSession(kr *NodeKeyRing, s *model.Session) (model.Signature, error) {
	if kr == nil || s == nil {
		return model.Signature{}, errors.New("crypto: nil key ring or session")
	}
	hash, err := CanonicalHash(sessionSigningView(*s))
	if err != nil {
		return model.Signature{}, err
	}
	sig, err := kr.SignDigest(ScopeSession, hash)
	if err != nil {
		return model.Signature{}, err
	}
	s.VersionHash = hash
	s.Signatures = append(s.Signatures, sig)
	return sig, nil
}

// VerifySession locates the signature by identity.NodeID in s.Signatures,
// checks for payload tampering against s.VersionHash and the recomputed
// CanonicalHash, and validates the signature against identity's rotation and
// revocation state at signing time.
func VerifySession(identity model.NodeIdentity, s model.Session) (SignatureVerificationResult, error) {
	for i := len(s.Signatures) - 1; i >= 0; i-- {
		if s.Signatures[i].SignerNodeID == identity.NodeID {
			return VerifySessionSignature(identity, s, s.Signatures[i])
		}
	}
	return SignatureVerificationResult{
		Valid:      false,
		Suspicious: true,
		Status:     "rejected_missing_signature",
		Reason:     fmt.Sprintf("no session signature found for node %s", identity.NodeID),
	}, ErrInvalidSignature
}

// VerifySessionSignature verifies an explicit Signature on s against identity.
func VerifySessionSignature(identity model.NodeIdentity, s model.Session, sig model.Signature) (SignatureVerificationResult, error) {
	expectedHash, err := CanonicalHash(sessionSigningView(s))
	if err != nil {
		return SignatureVerificationResult{}, err
	}
	if s.VersionHash != "" && s.VersionHash != expectedHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_session",
			Reason:     fmt.Sprintf("session version_hash %s != computed %s", s.VersionHash, expectedHash),
		}, ErrTamperedPayload
	}
	if sig.PayloadHash != expectedHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_session",
			Reason:     fmt.Sprintf("signature payload_hash %s != computed %s", sig.PayloadHash, expectedHash),
		}, ErrTamperedPayload
	}
	if sig.Scope != ScopeSession {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_scope_mismatch",
			Reason:     fmt.Sprintf("expected scope %q, got %q", ScopeSession, sig.Scope),
		}, ErrInvalidSignature
	}
	return VerifySignatureAtTime(identity, sig, defaultRegistry)
}

func messageSigningView(msg model.PropagationMessage) model.PropagationMessage {
	cp := msg
	cp.Signature = nil
	return cp
}

// SignMessage signs a P2P PropagationMessage with kr's active signing key and
// attaches the signature to msg.Signature.
func SignMessage(kr *NodeKeyRing, msg *model.PropagationMessage) (model.Signature, error) {
	if kr == nil || msg == nil {
		return model.Signature{}, errors.New("crypto: nil key ring or message")
	}
	hash, err := CanonicalHash(messageSigningView(*msg))
	if err != nil {
		return model.Signature{}, err
	}
	sig, err := kr.SignDigest(ScopeMessage, hash)
	if err != nil {
		return model.Signature{}, err
	}
	msg.Signature = &sig
	return sig, nil
}

// VerifyMessage verifies msg.Signature against identity and detects any
// post-signing tampering of the message fields.
func VerifyMessage(identity model.NodeIdentity, msg model.PropagationMessage) (SignatureVerificationResult, error) {
	if msg.Signature == nil {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_missing_signature",
			Reason:     "message has no signature",
		}, ErrInvalidSignature
	}
	expectedHash, err := CanonicalHash(messageSigningView(msg))
	if err != nil {
		return SignatureVerificationResult{}, err
	}
	if msg.Signature.PayloadHash != expectedHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_message",
			Reason:     "message payload hash mismatch",
		}, ErrTamperedPayload
	}
	if msg.Signature.Scope != ScopeMessage {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_scope_mismatch",
			Reason:     fmt.Sprintf("expected scope %q, got %q", ScopeMessage, msg.Signature.Scope),
		}, ErrInvalidSignature
	}
	return VerifySignatureAtTime(identity, *msg.Signature, defaultRegistry)
}

// challengeSigningView excludes mutable thread fields (Replies, CounterChallenges,
// Status, UpdatedAt, Signature) so later replies and status updates do not break
// the challenger's original immutable objection signature (Spec §5).
func challengeSigningView(ch model.Challenge) model.Challenge {
	cp := ch
	cp.Status = ""
	cp.Replies = nil
	cp.CounterChallenges = nil
	cp.UpdatedAt = time.Time{}
	cp.Signature = nil
	return cp
}

// SignChallenge signs a structured Challenge with kr's active signing key and
// attaches the signature to ch.Signature.
func SignChallenge(kr *NodeKeyRing, ch *model.Challenge) (model.Signature, error) {
	if kr == nil || ch == nil {
		return model.Signature{}, errors.New("crypto: nil key ring or challenge")
	}
	hash, err := CanonicalHash(challengeSigningView(*ch))
	if err != nil {
		return model.Signature{}, err
	}
	sig, err := kr.SignDigest(ScopeChallenge, hash)
	if err != nil {
		return model.Signature{}, err
	}
	ch.Signature = &sig
	return sig, nil
}

// VerifyChallenge verifies ch.Signature against identity and detects any
// tampering with the original challenge body or evidence.
func VerifyChallenge(identity model.NodeIdentity, ch model.Challenge) (SignatureVerificationResult, error) {
	if ch.Signature == nil {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_missing_signature",
			Reason:     "challenge has no signature",
		}, ErrInvalidSignature
	}
	expectedHash, err := CanonicalHash(challengeSigningView(ch))
	if err != nil {
		return SignatureVerificationResult{}, err
	}
	if ch.Signature.PayloadHash != expectedHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_challenge",
			Reason:     "challenge payload hash mismatch",
		}, ErrTamperedPayload
	}
	if ch.Signature.Scope != ScopeChallenge {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_scope_mismatch",
			Reason:     fmt.Sprintf("expected scope %q, got %q", ScopeChallenge, ch.Signature.Scope),
		}, ErrInvalidSignature
	}
	return VerifySignatureAtTime(identity, *ch.Signature, defaultRegistry)
}

type rootProjectOriginContent struct {
	ProjectID       string    `json:"project_id"`
	OriginSessionID string    `json:"origin_session_id"`
	FounderNodeID   string    `json:"founder_node_id"`
	Title           string    `json:"title"`
	Vision          string    `json:"vision"`
	CreatedAt       time.Time `json:"created_at"`
	OpenQuestions   []string  `json:"open_questions"`
}

type originProofSigningView struct {
	ProjectID               string             `json:"project_id"`
	OriginSessionID         string             `json:"origin_session_id"`
	FounderNodeID           string             `json:"founder_node_id"`
	KeyID                   string             `json:"key_id"`
	Algorithm               model.KeyAlgorithm `json:"algorithm"`
	ContentHash             string             `json:"content_hash"`
	CreatedAt               time.Time          `json:"created_at"`
	NoGlobalAuthorityNotice string             `json:"no_global_authority_notice,omitempty"`
}

const defaultNoGlobalAuthorityNotice = "Origin proof attests only to initial creation provenance; it grants no global authority, trust mandate, or kill-switch over independent branches."

// SignRootProjectOrigin produces a verifiable model.OriginProof for proj
// (Spec §10, §16), binds it to the project's immutable origin fields, attaches
// it to proj.OriginProof, and returns it.
func SignRootProjectOrigin(kr *NodeKeyRing, proj *model.RootProject) (model.OriginProof, error) {
	if kr == nil || proj == nil {
		return model.OriginProof{}, errors.New("crypto: nil key ring or root project")
	}
	kp, err := kr.ActiveSigningKey()
	if err != nil {
		return model.OriginProof{}, err
	}

	contentHash, err := CanonicalHash(rootProjectOriginContent{
		ProjectID:       proj.ProjectID,
		OriginSessionID: proj.OriginSessionID,
		FounderNodeID:   proj.FounderNodeID,
		Title:           proj.Title,
		Vision:          proj.Vision,
		CreatedAt:       proj.CreatedAt.UTC(),
		OpenQuestions:   proj.OpenQuestions,
	})
	if err != nil {
		return model.OriginProof{}, err
	}

	notice := proj.OriginProof.NoGlobalAuthorityNotice
	if notice == "" {
		notice = defaultNoGlobalAuthorityNotice
	}
	createdAt := proj.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	view := originProofSigningView{
		ProjectID:               proj.ProjectID,
		OriginSessionID:         proj.OriginSessionID,
		FounderNodeID:           proj.FounderNodeID,
		KeyID:                   kp.KeyID,
		Algorithm:               kp.Algorithm,
		ContentHash:             contentHash,
		CreatedAt:               createdAt,
		NoGlobalAuthorityNotice: notice,
	}
	proofHash, err := CanonicalHash(view)
	if err != nil {
		return model.OriginProof{}, err
	}

	sig, err := kr.SignDigest(ScopeRootProjectOrigin, proofHash)
	if err != nil {
		return model.OriginProof{}, err
	}

	proof := model.OriginProof{
		ProjectID:               view.ProjectID,
		OriginSessionID:         view.OriginSessionID,
		FounderNodeID:           view.FounderNodeID,
		KeyID:                   view.KeyID,
		Algorithm:               view.Algorithm,
		ContentHash:             view.ContentHash,
		CreatedAt:               view.CreatedAt,
		Signature:               sig,
		NoGlobalAuthorityNotice: view.NoGlobalAuthorityNotice,
	}
	proj.OriginProof = proof
	return proof, nil
}

// VerifyRootProjectOrigin verifies proj.OriginProof against founderIdentity,
// ensuring the immutable origin fields match ContentHash and the founder's
// signature is valid at signing time.
func VerifyRootProjectOrigin(founderIdentity model.NodeIdentity, proj model.RootProject) (SignatureVerificationResult, error) {
	proof := proj.OriginProof
	if proof.ProjectID != proj.ProjectID || proof.OriginSessionID != proj.OriginSessionID || proof.FounderNodeID != proj.FounderNodeID {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_origin_metadata_mismatch",
			Reason:     "origin proof identifiers do not match root project",
		}, ErrTamperedPayload
	}

	expectedContentHash, err := CanonicalHash(rootProjectOriginContent{
		ProjectID:       proj.ProjectID,
		OriginSessionID: proj.OriginSessionID,
		FounderNodeID:   proj.FounderNodeID,
		Title:           proj.Title,
		Vision:          proj.Vision,
		CreatedAt:       proj.CreatedAt.UTC(),
		OpenQuestions:   proj.OpenQuestions,
	})
	if err != nil {
		return SignatureVerificationResult{}, err
	}
	if proof.ContentHash != expectedContentHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_root_project",
			Reason:     "root project origin content_hash mismatch",
		}, ErrTamperedPayload
	}

	view := originProofSigningView{
		ProjectID:               proof.ProjectID,
		OriginSessionID:         proof.OriginSessionID,
		FounderNodeID:           proof.FounderNodeID,
		KeyID:                   proof.KeyID,
		Algorithm:               proof.Algorithm,
		ContentHash:             proof.ContentHash,
		CreatedAt:               proof.CreatedAt.UTC(),
		NoGlobalAuthorityNotice: proof.NoGlobalAuthorityNotice,
	}
	expectedProofHash, err := CanonicalHash(view)
	if err != nil {
		return SignatureVerificationResult{}, err
	}
	if proof.Signature.PayloadHash != expectedProofHash {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_tampered_origin_proof",
			Reason:     "origin proof signature payload_hash mismatch",
		}, ErrTamperedPayload
	}
	if proof.Signature.Scope != ScopeRootProjectOrigin {
		return SignatureVerificationResult{
			Valid:      false,
			Suspicious: true,
			Status:     "rejected_scope_mismatch",
			Reason:     fmt.Sprintf("expected scope %q, got %q", ScopeRootProjectOrigin, proof.Signature.Scope),
		}, ErrInvalidSignature
	}

	return VerifySignatureAtTime(founderIdentity, proof.Signature, defaultRegistry)
}

// ============================================================================
// 3. PrivacyEnvelope: Real AES-256-GCM + ML-KEM-768 + Selective Disclosure (§8)
// ============================================================================

func privacyEnvelopeAAD(visibility model.Visibility, cipherAlg model.KeyAlgorithm) []byte {
	return []byte(fmt.Sprintf("attn-trust:privacy:v1|%s|%s", visibility, cipherAlg))
}

// EncryptPrivatePayload encrypts scopedSecrets (scope -> secret text) using
// real AES-256-GCM.
//
// If recipientKEMPubKey is provided (non-empty), a 32-byte AES-256 key is
// derived via NIST FIPS 203 ML-KEM-768 encapsulation against recipientKEMPubKey
// and stored in env.KEMCiphertext. Otherwise, if ownerKR has an active ML-KEM
// key, it encapsulates to ownerKR's own ML-KEM-768 key; if neither is supplied,
// a fresh 32-byte random AES-256 key is generated.
//
// Returns the populated model.PrivacyEnvelope and the 32-byte AES-256 key.
func EncryptPrivatePayload(
	ownerKR *NodeKeyRing,
	recipientKEMPubKey []byte,
	scopedSecrets map[string]string,
	redactedFields []string,
	limitationNotice string,
) (model.PrivacyEnvelope, []byte, error) {
	if len(scopedSecrets) == 0 {
		return model.PrivacyEnvelope{}, nil, errors.New("crypto: scopedSecrets cannot be empty")
	}

	var (
		aesKey        []byte
		kemAlg        model.KeyAlgorithm
		kemCiphertext string
		err           error
	)

	if len(recipientKEMPubKey) > 0 {
		var ct []byte
		aesKey, ct, err = EncapsulateMLKEM768(recipientKEMPubKey)
		if err != nil {
			return model.PrivacyEnvelope{}, nil, err
		}
		kemAlg = model.AlgMLKEM768
		kemCiphertext = base64.StdEncoding.EncodeToString(ct)
	} else if ownerKR != nil {
		if kemKP, kerr := ownerKR.ActiveKEMKey(); kerr == nil {
			var ct []byte
			aesKey, ct, err = EncapsulateMLKEM768(kemKP.EncapsulationKey.Bytes())
			if err != nil {
				return model.PrivacyEnvelope{}, nil, err
			}
			kemAlg = model.AlgMLKEM768
			kemCiphertext = base64.StdEncoding.EncodeToString(ct)
		}
	}

	if len(aesKey) == 0 {
		aesKey = make([]byte, 32)
		if _, err := rand.Read(aesKey); err != nil {
			return model.PrivacyEnvelope{}, nil, fmt.Errorf("generate aes-256 key: %w", err)
		}
	}

	plaintext, err := CanonicalJSON(scopedSecrets)
	if err != nil {
		return model.PrivacyEnvelope{}, nil, err
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return model.PrivacyEnvelope{}, nil, fmt.Errorf("init aes-256 cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return model.PrivacyEnvelope{}, nil, fmt.Errorf("init aes-256-gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return model.PrivacyEnvelope{}, nil, fmt.Errorf("generate gcm nonce: %w", err)
	}

	visibility := model.VisibilityRestricted
	aad := privacyEnvelopeAAD(visibility, model.AlgAES256)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	if limitationNotice == "" {
		limitationNotice = "Confidential fields are encrypted; reviewers may only inspect scopes explicitly covered by a valid DisclosureGrant."
	}

	env := model.PrivacyEnvelope{
		Visibility:       visibility,
		CipherAlgorithm:  model.AlgAES256,
		KEMAlgorithm:     kemAlg,
		KEMCiphertext:    kemCiphertext,
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		EncryptedPayload: base64.StdEncoding.EncodeToString(ciphertext),
		RedactedFields:   append([]string(nil), redactedFields...),
		LimitationNotice: limitationNotice,
	}
	return env, aesKey, nil
}

type disclosureGrantSigningView struct {
	GrantID       string     `json:"grant_id"`
	GranteeNodeID string     `json:"grantee_node_id"`
	AllowedScopes []string   `json:"allowed_scopes"`
	Purpose       string     `json:"purpose"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// IssueDisclosureGrant creates a cryptographically signed, scope-bounded,
// time-bounded model.DisclosureGrant and optionally appends it to env.
func IssueDisclosureGrant(
	ownerKR *NodeKeyRing,
	env *model.PrivacyEnvelope,
	granteeNodeID string,
	allowedScopes []string,
	purpose string,
	ttl time.Duration,
	now time.Time,
) (model.DisclosureGrant, error) {
	if ownerKR == nil {
		return model.DisclosureGrant{}, errors.New("crypto: nil owner key ring")
	}
	if granteeNodeID == "" || len(allowedScopes) == 0 {
		return model.DisclosureGrant{}, errors.New("crypto: grantee_node_id and at least one allowed scope are required")
	}
	grantID, err := randomID("grant")
	if err != nil {
		return model.DisclosureGrant{}, err
	}

	issuedAt := now.UTC()
	var expiresAt *time.Time
	if ttl > 0 {
		exp := issuedAt.Add(ttl)
		expiresAt = &exp
	}

	scopesCopy := append([]string(nil), allowedScopes...)
	view := disclosureGrantSigningView{
		GrantID:       grantID,
		GranteeNodeID: granteeNodeID,
		AllowedScopes: scopesCopy,
		Purpose:       purpose,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
	}
	hash, err := CanonicalHash(view)
	if err != nil {
		return model.DisclosureGrant{}, err
	}
	sig, err := ownerKR.SignDigestAt(ownerKR.Identity.ActiveKeyID, ScopeDisclosureGrant, hash, issuedAt)
	if err != nil {
		return model.DisclosureGrant{}, err
	}

	grant := model.DisclosureGrant{
		GrantID:       grantID,
		GranteeNodeID: granteeNodeID,
		AllowedScopes: scopesCopy,
		Purpose:       purpose,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
		Revoked:       false,
		Signature:     &sig,
	}
	if env != nil {
		env.DisclosureGrants = append(env.DisclosureGrants, grant)
	}
	return grant, nil
}

// RevokeDisclosureGrant marks grantID as revoked on env so subsequent
// DecryptWithGrant calls reject it even if the caller holds an older copy.
func RevokeDisclosureGrant(env *model.PrivacyEnvelope, grantID string) error {
	if env == nil {
		return errors.New("crypto: nil privacy envelope")
	}
	for i := range env.DisclosureGrants {
		if env.DisclosureGrants[i].GrantID == grantID {
			env.DisclosureGrants[i].Revoked = true
			return nil
		}
	}
	return fmt.Errorf("%w: grant %s not found", ErrGrantDenied, grantID)
}

// DecryptWithGrant verifies grant's signature, grantee authorization,
// revocation status, expiration, and requested scopes, then decrypts env using
// AES-256-GCM and returns ONLY the permitted scopes.
func DecryptWithGrant(
	ownerIdentity model.NodeIdentity,
	env model.PrivacyEnvelope,
	grant model.DisclosureGrant,
	requesterNodeID string,
	requestedScopes []string,
	aesKey []byte,
	now time.Time,
) (map[string]string, error) {
	if grant.Signature == nil {
		return nil, fmt.Errorf("%w: missing grant signature", ErrInvalidSignature)
	}
	if grant.GranteeNodeID != requesterNodeID {
		return nil, fmt.Errorf("%w: grant is for %s, not %s", ErrGrantDenied, grant.GranteeNodeID, requesterNodeID)
	}
	if grant.Revoked {
		return nil, ErrGrantRevoked
	}
	for _, eg := range env.DisclosureGrants {
		if eg.GrantID == grant.GrantID && eg.Revoked {
			return nil, ErrGrantRevoked
		}
	}
	if grant.ExpiresAt != nil && now.UTC().After(grant.ExpiresAt.UTC()) {
		return nil, fmt.Errorf("%w: expired at %s", ErrGrantExpired, grant.ExpiresAt.UTC().Format(time.RFC3339))
	}

	var expPtr *time.Time
	if grant.ExpiresAt != nil {
		t := grant.ExpiresAt.UTC()
		expPtr = &t
	}
	view := disclosureGrantSigningView{
		GrantID:       grant.GrantID,
		GranteeNodeID: grant.GranteeNodeID,
		AllowedScopes: grant.AllowedScopes,
		Purpose:       grant.Purpose,
		IssuedAt:      grant.IssuedAt.UTC(),
		ExpiresAt:     expPtr,
	}
	expectedHash, err := CanonicalHash(view)
	if err != nil {
		return nil, err
	}
	if grant.Signature.PayloadHash != expectedHash {
		return nil, fmt.Errorf("%w: disclosure grant tampered", ErrTamperedPayload)
	}
	if grant.Signature.Scope != ScopeDisclosureGrant {
		return nil, fmt.Errorf("%w: invalid grant signature scope %q", ErrInvalidSignature, grant.Signature.Scope)
	}
	res, err := VerifySignatureAtTime(ownerIdentity, *grant.Signature, defaultRegistry)
	if err != nil {
		return nil, err
	}
	if !res.Valid {
		return nil, fmt.Errorf("%w: %s", ErrInvalidSignature, res.Reason)
	}

	allowedSet := make(map[string]bool, len(grant.AllowedScopes))
	for _, s := range grant.AllowedScopes {
		allowedSet[s] = true
	}

	scopesToReturn := requestedScopes
	if len(scopesToReturn) == 0 {
		scopesToReturn = grant.AllowedScopes
	} else {
		for _, s := range scopesToReturn {
			if !allowedSet[s] {
				return nil, fmt.Errorf("%w: %q", ErrScopeNotAllowed, s)
			}
		}
	}

	if env.CipherAlgorithm != model.AlgAES256 {
		return nil, fmt.Errorf("%w: cipher %s", ErrUnsupportedAlgorithm, env.CipherAlgorithm)
	}
	if len(aesKey) != 32 {
		return nil, fmt.Errorf("crypto: aes-256-gcm requires 32-byte key, got %d", len(aesKey))
	}

	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid nonce encoding", ErrTamperedPayload)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.EncryptedPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ciphertext encoding", ErrTamperedPayload)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: invalid gcm nonce length %d", ErrTamperedPayload, len(nonce))
	}

	aad := privacyEnvelopeAAD(env.Visibility, env.CipherAlgorithm)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: aes-256-gcm authentication failed: %v", ErrTamperedPayload, err)
	}

	var allSecrets map[string]string
	if err := json.Unmarshal(plaintext, &allSecrets); err != nil {
		return nil, fmt.Errorf("decode decrypted private payload: %w", err)
	}

	disclosed := make(map[string]string, len(scopesToReturn))
	for _, scope := range scopesToReturn {
		if val, ok := allSecrets[scope]; ok {
			disclosed[scope] = val
		}
	}
	return disclosed, nil
}

// DecryptWithGrantAndKEM decapsulates the AES-256 key from env.KEMCiphertext
// using dk (ML-KEM-768) and then enforces grant authorization and AES-256-GCM
// selective disclosure via DecryptWithGrant.
func DecryptWithGrantAndKEM(
	ownerIdentity model.NodeIdentity,
	env model.PrivacyEnvelope,
	grant model.DisclosureGrant,
	requesterNodeID string,
	requestedScopes []string,
	dk *mlkem.DecapsulationKey768,
	now time.Time,
) (map[string]string, error) {
	if env.KEMAlgorithm != model.AlgMLKEM768 || env.KEMCiphertext == "" {
		return nil, fmt.Errorf("%w: privacy envelope does not contain ml-kem-768 ciphertext", ErrUnsupportedAlgorithm)
	}
	ct, err := base64.StdEncoding.DecodeString(env.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid kem_ciphertext encoding", ErrTamperedPayload)
	}
	aesKey, err := DecapsulateMLKEM768(dk, ct)
	if err != nil {
		return nil, err
	}
	return DecryptWithGrant(ownerIdentity, env, grant, requesterNodeID, requestedScopes, aesKey, now)
}
