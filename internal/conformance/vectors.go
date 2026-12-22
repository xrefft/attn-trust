// Package conformance implements the ATNP/0.1 deterministic golden test vector
// generator/verifier and live-node HTTP conformance test suite.
//
// Zero external dependencies: uses only the Go standard library.
package conformance

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/quota"
	"github.com/xrefft/attn-trust/internal/screen"
	"github.com/xrefft/attn-trust/internal/store"
)

const (
	// VectorProtocolVersion identifies the ATNP protocol version of generated vectors.
	VectorProtocolVersion = "atnp/0.1"

	// GoldenColdRootMnemonic is a deterministic, checksum-valid 12-word recovery
	// phrase used exclusively for reproducible ATNP/0.1 golden test vectors.
	// NEVER use this mnemonic for any real identity.
	GoldenColdRootMnemonic = "acorn actor adapt agate agree ahead alder alert amber among ample fjord"
)

var (
	// Fixed deterministic UTC timestamps for byte-identical vector regeneration.
	goldenBaseTime     = time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	goldenActiveTime   = time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC)
	goldenPreRevTime   = time.Date(2026, 1, 19, 12, 0, 0, 0, time.UTC)
	goldenRevokeTime   = time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	goldenExpireTime   = time.Date(2026, 2, 14, 0, 0, 0, 0, time.UTC)
	goldenPostExpTime  = time.Date(2026, 2, 15, 0, 0, 0, 0, time.UTC)
)

// VectorCheckResult records the verification outcome of one vector file or assertion.
type VectorCheckResult struct {
	File    string `json:"file"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Details string `json:"details,omitempty"`
	Error   string `json:"error,omitempty"`
}

// VectorReport summarizes verification of all ATNP/0.1 golden vector files.
type VectorReport struct {
	Protocol    string              `json:"protocol"`
	Dir         string              `json:"dir"`
	Passed      bool                `json:"passed"`
	PassedCount int                 `json:"passed_count"`
	FailedCount int                 `json:"failed_count"`
	Checks      []VectorCheckResult `json:"checks"`
}

// ============================================================================
// Vector File 1: canonical_and_crypto.json
// ============================================================================

type IdentityDerivationVector struct {
	Ed25519SeedHex      string `json:"ed25519_seed_hex"`
	Ed25519PublicKeyHex string `json:"ed25519_public_key_hex"`
	KeyID               string `json:"key_id"`
	NodeID              string `json:"node_id"`
	KeyIDFormula        string `json:"key_id_formula"`
	NodeIDFormula       string `json:"node_id_formula"`
}

type CanonicalObjectVector struct {
	Object        map[string]any `json:"object"`
	CanonicalJSON string         `json:"canonical_json"`
	SHA384Digest  string         `json:"sha384_digest"`
}

type SessionCryptoVector struct {
	Session                  model.Session `json:"session"`
	SigningViewCanonicalJSON string        `json:"signing_view_canonical_json"`
	VersionHash              string        `json:"version_hash"`
	SigningScope             string        `json:"signing_scope"`
	SigningInput             string        `json:"signing_input"`
	SignatureBase64          string        `json:"signature_base64"`
	SignatureHex             string        `json:"signature_hex"`
}

type MessageCryptoVector struct {
	Message                  model.PropagationMessage `json:"message"`
	SigningViewCanonicalJSON string                   `json:"signing_view_canonical_json"`
	PayloadHash              string                   `json:"payload_hash"`
	SigningScope             string                   `json:"signing_scope"`
	SigningInput             string                   `json:"signing_input"`
	SignatureBase64          string                   `json:"signature_base64"`
	SignatureHex             string                   `json:"signature_hex"`
}

type CanonicalAndCryptoVectors struct {
	VectorVersion            string                   `json:"vector_version"`
	GeneratedAt              time.Time                `json:"generated_at"`
	IdentityDerivation       IdentityDerivationVector `json:"identity_derivation"`
	CanonicalJSONObject      CanonicalObjectVector    `json:"canonical_json_object"`
	SessionVector            SessionCryptoVector      `json:"session_vector"`
	PropagationMessageVector MessageCryptoVector      `json:"propagation_message_vector"`
}

// ============================================================================
// Vector File 2: delegation_chain.json
// ============================================================================

type ColdRootVectorInfo struct {
	Mnemonic         string `json:"mnemonic"`
	RootNodeID       string `json:"root_node_id"`
	RootKeyID        string `json:"root_key_id"`
	RootPublicKeyHex string `json:"root_public_key_hex"`
}

type HotOperationalVectorInfo struct {
	Ed25519SeedHex          string `json:"ed25519_seed_hex"`
	OperationalNodeID       string `json:"operational_node_id"`
	OperationalKeyID        string `json:"operational_key_id"`
	OperationalPublicKeyHex string `json:"operational_public_key_hex"`
}

type DelegationVerificationCase struct {
	Name                            string                `json:"name"`
	Description                     string                `json:"description"`
	Scope                           model.DelegationScope `json:"scope"`
	SignedAt                        time.Time             `json:"signed_at"`
	IncludeRevocation               bool                  `json:"include_revocation"`
	PayloadHash                     string                `json:"payload_hash"`
	OperationalSignature            model.Signature       `json:"operational_signature"`
	ExpectedValid                   bool                  `json:"expected_valid"`
	ExpectedHistoricalPreRevocation bool                  `json:"expected_historical_pre_revocation"`
	ExpectedReason                  string                `json:"expected_reason"`
}

type DelegationChainVectors struct {
	VectorVersion                       string                       `json:"vector_version"`
	GeneratedAt                         time.Time                    `json:"generated_at"`
	ColdRoot                            ColdRootVectorInfo           `json:"cold_root"`
	HotOperational                      HotOperationalVectorInfo     `json:"hot_operational"`
	DelegationSession                   model.DelegationSession      `json:"delegation_session"`
	DelegationSigningViewCanonicalJSON  string                       `json:"delegation_signing_view_canonical_json"`
	RevocationSession                   model.RevocationSession      `json:"revocation_session"`
	RevocationSigningViewCanonicalJSON  string                       `json:"revocation_signing_view_canonical_json"`
	VerificationCases                   []DelegationVerificationCase `json:"verification_cases"`
}

// ============================================================================
// Vector File 3: quota_and_screening.json
// ============================================================================

type QuotaCaseVector struct {
	Name                   string                   `json:"name"`
	Description            string                   `json:"description"`
	Message                model.PropagationMessage `json:"message"`
	Recipients             []string                 `json:"recipients"`
	ExpectedAllowed        bool                     `json:"expected_allowed"`
	ExpectedError          string                   `json:"expected_error,omitempty"`
	ExpectedMessagesSent   int                      `json:"expected_messages_sent"`
	ExpectedBytesSent      int64                    `json:"expected_bytes_sent"`
	ExpectedCorrectionMsgs int                      `json:"expected_correction_messages_sent"`
}

type ScreeningCaseVector struct {
	Name                  string                   `json:"name"`
	Language              string                   `json:"language"`
	Description           string                   `json:"description"`
	Message               model.PropagationMessage `json:"message"`
	SenderTrust           float64                  `json:"sender_trust"`
	ViaTrustedRecommender bool                     `json:"via_trusted_recommender"`
	ExpectedDecision      model.ScreenDecision     `json:"expected_decision"`
	ExpectedContradictsID string                   `json:"expected_contradicts_id,omitempty"`
}

type QuotaAndScreeningVectors struct {
	VectorVersion  string                `json:"vector_version"`
	GeneratedAt    time.Time             `json:"generated_at"`
	QuotaConfig    model.QuotaConfig     `json:"quota_config"`
	QuotaCases     []QuotaCaseVector     `json:"quota_cases"`
	ScreeningCases []ScreeningCaseVector `json:"screening_cases"`
}

// ============================================================================
// Vector File 4: portable_bundle.json
// ============================================================================

type PortableBundleVectors struct {
	VectorVersion                 string               `json:"vector_version"`
	GeneratedAt                   time.Time            `json:"generated_at"`
	DigestAlgorithm               string               `json:"digest_algorithm"`
	ExpectedContentDigest         string               `json:"expected_content_digest"`
	ExpectedContentDigestPrefixed string               `json:"expected_content_digest_prefixed"`
	DigestInputCanonicalJSON      string               `json:"digest_input_canonical_json"`
	Bundle                        store.PortableBundle `json:"bundle"`
}

// ============================================================================
// Deterministic Helpers
// ============================================================================

func fixedSeed(offset byte) []byte {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = offset + byte(i)
	}
	return seed
}

func domainSigningInput(scope, payloadHash string) []byte {
	return []byte("attn-trust:sig:v1\nscope:" + scope + "\nhash:" + payloadHash)
}

func deterministicEd25519Sign(priv ed25519.PrivateKey, nodeID, keyID, scope, payloadHash string, signedAt time.Time) (model.Signature, []byte) {
	raw := ed25519.Sign(priv, domainSigningInput(scope, payloadHash))
	return model.Signature{
		SignerNodeID: nodeID,
		KeyID:        keyID,
		Algorithm:    model.AlgEd25519,
		Scope:        scope,
		PayloadHash:  payloadHash,
		Value:        base64.StdEncoding.EncodeToString(raw),
		SignedAt:     signedAt.UTC(),
	}, raw
}

func deterministicIdentity(pub ed25519.PublicKey, principalID, pseudonym string, createdAt time.Time) model.NodeIdentity {
	nodeID := crypto.DeriveNodeID(pub)
	keyID := crypto.DeriveKeyID(model.AlgEd25519, pub)
	return model.NodeIdentity{
		NodeID:      nodeID,
		PrincipalID: principalID,
		Pseudonym:   pseudonym,
		CreatedAt:   createdAt.UTC(),
		ActiveKeyID: keyID,
		Keys: []model.KeyRecord{
			{
				KeyID:     keyID,
				Algorithm: model.AlgEd25519,
				Purpose:   model.KeyPurposeSigning,
				PublicKey: hex.EncodeToString(pub),
				CreatedAt: createdAt.UTC(),
			},
		},
		Taste: model.TasteProfile{
			Purpose:        "ATNP/0.1 deterministic conformance reference node",
			StyleBiasGuard: true,
			UpdatedAt:      createdAt.UTC(),
		},
	}
}

func buildCanonicalAndCryptoVectors() (*CanonicalAndCryptoVectors, error) {
	seed := fixedSeed(0x00)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	pubHex := hex.EncodeToString(pub)
	keyID := crypto.DeriveKeyID(model.AlgEd25519, pub)
	nodeID := crypto.DeriveNodeID(pub)

	// 1. Language-agnostic sorted-key canonical JSON object (identical in Go, Python, JS, Rust).
	canonObj := map[string]any{
		"algorithms": []string{"ed25519", "ml-kem-768", "sha-384", "aes-256-gcm"},
		"nested": map[string]any{
			"alpha": true,
			"beta":  42,
			"gamma": "atnp-v0.1",
		},
		"node_id":   nodeID,
		"protocol":  VectorProtocolVersion,
		"timestamp": goldenBaseTime.Format(time.RFC3339),
	}
	canonObjBytes, err := crypto.CanonicalJSON(canonObj)
	if err != nil {
		return nil, err
	}
	canonObjHash, err := crypto.CanonicalHash(canonObj)
	if err != nil {
		return nil, err
	}

	// 2. Deterministic Session + SHA-384 VersionHash + Ed25519 signature.
	sess := model.Session{
		SessionID:       "sess-atnp-golden-0001",
		OriginSessionID: "sess-atnp-golden-0001",
		TopicID:         "topic-atnp-golden-0001",
		DeclaredNodeID:  nodeID,
		Title:           "ATNP/0.1 Deterministic Conformance Session",
		Summary:         "Verifiable golden session vector with explicit AI attribution and falsifiable claim.",
		Status:          model.SessionCompleted,
		StartedAt:       goldenBaseTime,
		RoleClaims: []model.RoleClaim{
			{
				Role:        model.RoleCommitter,
				PrincipalID: "principal:atnp-golden",
				NodeID:      nodeID,
				Scope:       "full_session",
				DeclaredAt:  goldenBaseTime,
			},
		},
		AIAttribution: model.AIAttribution{
			HumanJudgments:           []string{"Reviewed protocol invariants and signed canonical digest"},
			UncertaintyBounds:        []string{"Applies only to ATNP/0.1 canonical wire profile"},
			IndependentWorkSupported: true,
		},
		Claims: []model.Claim{
			{
				ID:                    "claim-atnp-golden-0001",
				Statement:             "Deterministic SHA-384 canonical hashing produces identical digests across languages.",
				FalsificationCriteria: "Any compliant implementation producing a different SHA-384 hex digest for the same canonical JSON.",
				Status:                model.ClaimAsserted,
				CreatedAt:             goldenBaseTime,
			},
		},
		PrivacyEnvelope: model.PrivacyEnvelope{
			Visibility: model.VisibilityPublic,
		},
	}

	sessView := sess
	sessView.VersionHash = ""
	sessView.Signatures = nil
	sessCanonBytes, err := crypto.CanonicalJSON(sessView)
	if err != nil {
		return nil, err
	}
	sessHash, err := crypto.CanonicalHash(sessView)
	if err != nil {
		return nil, err
	}
	sessSig, sessRawSig := deterministicEd25519Sign(priv, nodeID, keyID, crypto.ScopeSession, sessHash, goldenBaseTime)
	sess.VersionHash = sessHash
	sess.Signatures = []model.Signature{sessSig}

	// Self-verify against crypto.VerifySession.
	id := deterministicIdentity(pub, "principal:atnp-golden", "atnp-golden", goldenBaseTime)
	if res, err := crypto.VerifySession(id, sess); err != nil || !res.Valid {
		return nil, fmt.Errorf("self-verify golden session failed: err=%v res=%+v", err, res)
	}

	// 3. Deterministic PropagationMessage + SHA-384 PayloadHash + Ed25519 signature.
	msg := model.PropagationMessage{
		MessageID:        "msg-atnp-golden-0001",
		Kind:             model.MsgCitation,
		SenderNodeID:     nodeID,
		RecipientNodeIDs: []string{"node:peer-golden-0001"},
		TopicID:          "topic-atnp-golden-0001",
		CitationIntent:   model.IntentVerify,
		OriginNodeID:     nodeID,
		ReferencedIDs:    []string{sess.SessionID},
		PayloadSummary:   "Independent verification of ATNP/0.1 golden session digest.",
		PayloadBody:      "Recomputed SHA-384 canonical hash and verified Ed25519 signature.",
		PayloadBytes:     128,
		CreatedAt:        goldenBaseTime,
	}
	msgView := msg
	msgView.Signature = nil
	msgCanonBytes, err := crypto.CanonicalJSON(msgView)
	if err != nil {
		return nil, err
	}
	msgHash, err := crypto.CanonicalHash(msgView)
	if err != nil {
		return nil, err
	}
	msgSig, msgRawSig := deterministicEd25519Sign(priv, nodeID, keyID, crypto.ScopeMessage, msgHash, goldenBaseTime)
	msg.Signature = &msgSig

	if res, err := crypto.VerifyMessage(id, msg); err != nil || !res.Valid {
		return nil, fmt.Errorf("self-verify golden message failed: err=%v res=%+v", err, res)
	}

	return &CanonicalAndCryptoVectors{
		VectorVersion: VectorProtocolVersion,
		GeneratedAt:   goldenBaseTime,
		IdentityDerivation: IdentityDerivationVector{
			Ed25519SeedHex:      hex.EncodeToString(seed),
			Ed25519PublicKeyHex: pubHex,
			KeyID:               keyID,
			NodeID:              nodeID,
			KeyIDFormula:        "key: + hex(sha384('ed25519:' || pub_key_bytes)[:16])",
			NodeIDFormula:       "node: + hex(sha384(pub_key_bytes)[:24])",
		},
		CanonicalJSONObject: CanonicalObjectVector{
			Object:        canonObj,
			CanonicalJSON: string(canonObjBytes),
			SHA384Digest:  canonObjHash,
		},
		SessionVector: SessionCryptoVector{
			Session:                  sess,
			SigningViewCanonicalJSON: string(sessCanonBytes),
			VersionHash:              sessHash,
			SigningScope:             crypto.ScopeSession,
			SigningInput:             string(domainSigningInput(crypto.ScopeSession, sessHash)),
			SignatureBase64:          sessSig.Value,
			SignatureHex:             hex.EncodeToString(sessRawSig),
		},
		PropagationMessageVector: MessageCryptoVector{
			Message:                  msg,
			SigningViewCanonicalJSON: string(msgCanonBytes),
			PayloadHash:              msgHash,
			SigningScope:             crypto.ScopeMessage,
			SigningInput:             string(domainSigningInput(crypto.ScopeMessage, msgHash)),
			SignatureBase64:          msgSig.Value,
			SignatureHex:             hex.EncodeToString(msgRawSig),
		},
	}, nil
}

type goldenDelegationSigningView struct {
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

type goldenRevocationSigningView struct {
	ID               string    `json:"id"`
	DelegationID     string    `json:"delegation_id"`
	RootNodeID       string    `json:"root_node_id"`
	RootPublicKey    string    `json:"root_public_key"`
	OperationalKeyID string    `json:"operational_key_id"`
	EffectiveAt      time.Time `json:"effective_at"`
	Reason           string    `json:"reason"`
}

func buildDelegationChainVectors() (*DelegationChainVectors, error) {
	// Derive Cold-Root signer deterministically from GoldenColdRootMnemonic.
	rootSigner, err := crypto.DeriveRootSignerFromMnemonic(GoldenColdRootMnemonic, "")
	if err != nil {
		return nil, fmt.Errorf("derive cold root signer: %w", err)
	}
	defer rootSigner.Wipe()

	// Derive matching deterministic Ed25519 key via DeriveNodeKeyRingFromMnemonic so we can
	// sign fixed-ID golden DelegationSession and RevocationSession deterministically.
	rootKR, err := crypto.DeriveNodeKeyRingFromMnemonic(GoldenColdRootMnemonic, "")
	if err != nil {
		return nil, fmt.Errorf("derive cold root keyring: %w", err)
	}
	if rootKR.NodeID() != rootSigner.RootNodeID {
		return nil, fmt.Errorf("root node_id mismatch: %s != %s", rootKR.NodeID(), rootSigner.RootNodeID)
	}

	// Deterministic hot operational keypair (never holds root mnemonic).
	opSeed := fixedSeed(0x10)
	opPriv := ed25519.NewKeyFromSeed(opSeed)
	opPub := opPriv.Public().(ed25519.PublicKey)
	opPubHex := hex.EncodeToString(opPub)
	opNodeID := crypto.DeriveNodeID(opPub)
	opKeyID := crypto.DeriveKeyID(model.AlgEd25519, opPub)

	del := model.DelegationSession{
		ID:                   "del-atnp-golden-0001",
		RootNodeID:           rootSigner.RootNodeID,
		RootPublicKey:        rootSigner.RootPublicKeyHex,
		OperationalNodeID:    opNodeID,
		OperationalKeyID:     opKeyID,
		OperationalPublicKey: opPubHex,
		DeviceLabel:          "hot-ops-workstation-01",
		AllowedScopes:        model.DefaultAllowedOperationalScopes(),
		ForbiddenScopes:      model.RootOnlyForbiddenScopes(),
		IssuedAt:             goldenBaseTime,
		ExpiresAt:            goldenExpireTime,
	}
	delView := goldenDelegationSigningView{
		ID:                    del.ID,
		RootNodeID:            del.RootNodeID,
		RootPublicKey:         del.RootPublicKey,
		OperationalNodeID:     del.OperationalNodeID,
		OperationalKeyID:      del.OperationalKeyID,
		OperationalPublicKey:  del.OperationalPublicKey,
		OperationalMLKEMKeyID: del.OperationalMLKEMKeyID,
		DeviceLabel:           del.DeviceLabel,
		AllowedScopes:         del.AllowedScopes,
		ForbiddenScopes:       del.ForbiddenScopes,
		IssuedAt:              del.IssuedAt.UTC(),
		ExpiresAt:             del.ExpiresAt.UTC(),
	}
	delCanonBytes, err := crypto.CanonicalJSON(delView)
	if err != nil {
		return nil, err
	}
	delHash, err := crypto.CanonicalHash(delView)
	if err != nil {
		return nil, err
	}
	delSig, err := rootKR.SignDigestAt(rootSigner.RootKeyID, crypto.ScopeDelegationSession, delHash, goldenBaseTime)
	if err != nil {
		return nil, err
	}
	del.VersionHash = delHash
	del.RootSignature = delSig

	if err := crypto.VerifyDelegationSession(del); err != nil {
		return nil, fmt.Errorf("self-verify golden delegation session: %w", err)
	}

	// Deterministic Cold-Root RevocationSession effective at goldenRevokeTime.
	rev := model.RevocationSession{
		ID:               "revsess-atnp-golden-0001",
		DelegationID:     del.ID,
		RootNodeID:       rootSigner.RootNodeID,
		RootPublicKey:    rootSigner.RootPublicKeyHex,
		OperationalKeyID: opKeyID,
		EffectiveAt:      goldenRevokeTime,
		Reason:           "hot_device_compromised_rotation_test",
	}
	revView := goldenRevocationSigningView{
		ID:               rev.ID,
		DelegationID:     rev.DelegationID,
		RootNodeID:       rev.RootNodeID,
		RootPublicKey:    rev.RootPublicKey,
		OperationalKeyID: rev.OperationalKeyID,
		EffectiveAt:      rev.EffectiveAt.UTC(),
		Reason:           rev.Reason,
	}
	revCanonBytes, err := crypto.CanonicalJSON(revView)
	if err != nil {
		return nil, err
	}
	revHash, err := crypto.CanonicalHash(revView)
	if err != nil {
		return nil, err
	}
	revSig, err := rootKR.SignDigestAt(rootSigner.RootKeyID, crypto.ScopeRevocationSession, revHash, goldenRevokeTime)
	if err != nil {
		return nil, err
	}
	rev.VersionHash = revHash
	rev.RootSignature = revSig

	if err := crypto.VerifyRevocationSession(rev); err != nil {
		return nil, fmt.Errorf("self-verify golden revocation session: %w", err)
	}

	makeCase := func(name, desc string, scope model.DelegationScope, signedAt time.Time, includeRev bool) (DelegationVerificationCase, error) {
		payloadHash, err := crypto.CanonicalHash(map[string]any{
			"case":      name,
			"scope":     string(scope),
			"signed_at": signedAt.UTC().Format(time.RFC3339),
		})
		if err != nil {
			return DelegationVerificationCase{}, err
		}
		opSig, _ := deterministicEd25519Sign(opPriv, opNodeID, opKeyID, crypto.ScopeSession, payloadHash, signedAt)
		var revs []model.RevocationSession
		if includeRev {
			revs = []model.RevocationSession{rev}
		}
		res := crypto.VerifyOperationalSignature(nil, opSig, scope, del, revs, signedAt)
		return DelegationVerificationCase{
			Name:                            name,
			Description:                     desc,
			Scope:                           scope,
			SignedAt:                        signedAt.UTC(),
			IncludeRevocation:               includeRev,
			PayloadHash:                     payloadHash,
			OperationalSignature:            opSig,
			ExpectedValid:                   res.Valid,
			ExpectedHistoricalPreRevocation: res.HistoricalPreRevocation,
			ExpectedReason:                  res.Reason,
		}, nil
	}

	specs := []struct {
		name, desc string
		scope      model.DelegationScope
		signedAt   time.Time
		includeRev bool
		wantValid  bool
		wantHist   bool
	}{
		{
			name:       "allowed_scope_active",
			desc:       "Allowed operational scope signed within active delegation window without revocation.",
			scope:      model.ScopePublishSessions,
			signedAt:   goldenActiveTime,
			includeRev: false,
			wantValid:  true,
			wantHist:   false,
		},
		{
			name:       "forbidden_root_scope_rejected",
			desc:       "Root-only forbidden scope modify_root_identity MUST be rejected even with valid hot signature.",
			scope:      model.ScopeModifyRootIdentity,
			signedAt:   goldenActiveTime,
			includeRev: false,
			wantValid:  false,
			wantHist:   false,
		},
		{
			name:       "pre_revocation_historical_valid",
			desc:       "Operational signature strictly before revocation effective_at remains valid historical work.",
			scope:      model.ScopePublishSessions,
			signedAt:   goldenPreRevTime,
			includeRev: true,
			wantValid:  true,
			wantHist:   true,
		},
		{
			name:       "post_revocation_rejected",
			desc:       "Operational signature at or after revocation effective_at MUST be rejected.",
			scope:      model.ScopePublishSessions,
			signedAt:   goldenRevokeTime,
			includeRev: true,
			wantValid:  false,
			wantHist:   false,
		},
		{
			name:       "post_expiry_rejected",
			desc:       "Operational signature after delegation expires_at MUST be rejected.",
			scope:      model.ScopePublishSessions,
			signedAt:   goldenPostExpTime,
			includeRev: false,
			wantValid:  false,
			wantHist:   false,
		},
	}

	cases := make([]DelegationVerificationCase, 0, len(specs))
	for _, sp := range specs {
		tc, err := makeCase(sp.name, sp.desc, sp.scope, sp.signedAt, sp.includeRev)
		if err != nil {
			return nil, err
		}
		if tc.ExpectedValid != sp.wantValid || tc.ExpectedHistoricalPreRevocation != sp.wantHist {
			return nil, fmt.Errorf("delegation golden case %s invariant mismatch: got valid=%v hist=%v, want valid=%v hist=%v (reason=%s)",
				sp.name, tc.ExpectedValid, tc.ExpectedHistoricalPreRevocation, sp.wantValid, sp.wantHist, tc.ExpectedReason)
		}
		cases = append(cases, tc)
	}

	return &DelegationChainVectors{
		VectorVersion: VectorProtocolVersion,
		GeneratedAt:   goldenBaseTime,
		ColdRoot: ColdRootVectorInfo{
			Mnemonic:         GoldenColdRootMnemonic,
			RootNodeID:       rootSigner.RootNodeID,
			RootKeyID:        rootSigner.RootKeyID,
			RootPublicKeyHex: rootSigner.RootPublicKeyHex,
		},
		HotOperational: HotOperationalVectorInfo{
			Ed25519SeedHex:          hex.EncodeToString(opSeed),
			OperationalNodeID:       opNodeID,
			OperationalKeyID:        opKeyID,
			OperationalPublicKeyHex: opPubHex,
		},
		DelegationSession:                  del,
		DelegationSigningViewCanonicalJSON: string(delCanonBytes),
		RevocationSession:                  rev,
		RevocationSigningViewCanonicalJSON: string(revCanonBytes),
		VerificationCases:                  cases,
	}, nil
}

func buildQuotaAndScreeningVectors() (*QuotaAndScreeningVectors, error) {
	fixedClock := func() time.Time { return goldenBaseTime }
	cfg := model.QuotaConfig{
		MaxMessages:                 6,
		MaxBytes:                    1000,
		ReservedForCorrections:      2,
		ReservedBytesForCorrections: 250,
		ReceiverMaxIngressMessages:  20,
		ReceiverMaxIngressBytes:     8192,
		DayBoundaryUTC:              "00:00Z",
	}

	ledger, err := quota.NewLedger("node:golden-quota", cfg, quota.WithClock(fixedClock))
	if err != nil {
		return nil, err
	}

	quotaSteps := []struct {
		name, desc string
		msg        model.PropagationMessage
		recipients []string
	}{
		{
			name: "single_message_within_cap",
			desc: "Single general message within both daily message and byte caps.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-1",
				Kind:           model.MsgOriginal,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Initial research note",
				PayloadBytes:   150,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
		{
			name: "multicast_per_recipient",
			desc: "Multicast to 2 recipients deducts 2 messages and 2x bytes from unified daily cap.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-2",
				Kind:           model.MsgRecommendation,
				CitationIntent: model.IntentEndorse,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Multicast peer recommendation",
				PayloadBytes:   120,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1", "node:peer-2"},
		},
		{
			name: "pull_response_deduction",
			desc: "Serving a /p2p/pull response MUST deduct from the responder's own daily cap.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-3",
				Kind:           model.MsgPullResponse,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Pull response payload",
				PayloadBytes:   160,
				IsPullResponse: true,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-3"},
		},
		{
			name: "general_reserve_protected",
			desc: "General message rejected once only the protected correction reserve remains.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-4",
				Kind:           model.MsgOriginal,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Blocked by correction reserve",
				PayloadBytes:   100,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
		{
			name: "correction_uses_reserve",
			desc: "Correction/challenge message is permitted to consume the protected correction reserve.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-5",
				Kind:           model.MsgCorrection,
				CitationIntent: model.IntentDispute,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Correction using reserved bucket",
				PayloadBytes:   150,
				IsCorrection:   true,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
		{
			name: "byte_cap_exceeded",
			desc: "Correction exceeding remaining daily byte cap (700 + 400 > 1000) is rejected.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-6",
				Kind:           model.MsgCorrection,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Oversized correction",
				PayloadBytes:   400,
				IsCorrection:   true,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
		{
			name: "final_correction_fills_message_cap",
			desc: "Final correction fits both remaining message slot (6/6) and byte budget (800/1000).",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-7",
				Kind:           model.MsgCorrection,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Final correction within cap",
				PayloadBytes:   100,
				IsCorrection:   true,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
		{
			name: "message_cap_exhausted",
			desc: "Even a tiny correction is rejected once total daily MaxMessages is exhausted.",
			msg: model.PropagationMessage{
				MessageID:      "q-msg-8",
				Kind:           model.MsgCorrection,
				SenderNodeID:   "node:golden-quota",
				OriginNodeID:   "node:golden-quota",
				PayloadSummary: "Exceeds total daily message cap",
				PayloadBytes:   10,
				IsCorrection:   true,
				CreatedAt:      goldenBaseTime,
			},
			recipients: []string{"node:peer-1"},
		},
	}

	quotaCases := make([]QuotaCaseVector, 0, len(quotaSteps))
	for _, st := range quotaSteps {
		st.msg.RecipientNodeIDs = append([]string(nil), st.recipients...)
		err := ledger.Consume(st.msg, st.recipients)
		state := ledger.State()
		qc := QuotaCaseVector{
			Name:                   st.name,
			Description:            st.desc,
			Message:                st.msg,
			Recipients:             st.recipients,
			ExpectedAllowed:        err == nil,
			ExpectedMessagesSent:   state.MessagesSent,
			ExpectedBytesSent:      state.BytesSent,
			ExpectedCorrectionMsgs: state.CorrectionMessagesSent,
		}
		if err != nil {
			qc.ExpectedError = err.Error()
		}
		quotaCases = append(quotaCases, qc)
	}

	// Bilingual EN + ZH screening test cases executed against a real screen.Engine.
	eng := screen.NewEngine("node:golden-screen", screen.WithClock(fixedClock))
	screenSpecs := []struct {
		name, lang, desc string
		msg              model.PropagationMessage
		trust            float64
		viaTrusted       bool
		wantDecision     model.ScreenDecision
	}{
		{
			name: "en_baseline_novel",
			lang: "en",
			desc: "Novel English claim establishes baseline cluster.",
			msg: model.PropagationMessage{
				MessageID:      "scr-en-1",
				Kind:           model.MsgOriginal,
				SenderNodeID:   "node:author-en",
				OriginNodeID:   "node:origin-en-1",
				PayloadSummary: "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBody:    "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBytes:   92,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.5,
			wantDecision: model.ScreenAcceptNovel,
		},
		{
			name: "en_preserve_contradiction",
			lang: "en",
			desc: "Opposite-polarity English claim MUST be preserved as preserve_contradiction, never merged.",
			msg: model.PropagationMessage{
				MessageID:      "scr-en-2",
				Kind:           model.MsgChallenge,
				CitationIntent: model.IntentDispute,
				SenderNodeID:   "node:challenger-en",
				OriginNodeID:   "node:origin-en-2",
				PayloadSummary: "Single-pass cosine deduplication is not safe and fails for preserving unique counterexamples.",
				PayloadBody:    "Single-pass cosine deduplication is not safe and fails for preserving unique counterexamples.",
				PayloadBytes:   93,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.0,
			wantDecision: model.ScreenPreserveContradiction,
		},
		{
			name: "en_dedup_sybil_cluster",
			lang: "en",
			desc: "Low-trust same-origin near-duplicate is folded as dedup_sybil_cluster.",
			msg: model.PropagationMessage{
				MessageID:      "scr-en-3",
				Kind:           model.MsgForward,
				SenderNodeID:   "node:sybil-en-1",
				OriginNodeID:   "node:origin-en-1",
				PayloadSummary: "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBody:    "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBytes:   92,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.0,
			wantDecision: model.ScreenDedupSybilCluster,
		},
		{
			name: "en_cluster_independent",
			lang: "en",
			desc: "Independent corroboration from distinct origin and trusted peer clusters as cluster_independent.",
			msg: model.PropagationMessage{
				MessageID:      "scr-en-4",
				Kind:           model.MsgCitation,
				CitationIntent: model.IntentVerify,
				SenderNodeID:   "node:verifier-en-1",
				OriginNodeID:   "node:origin-en-independent",
				PayloadSummary: "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBody:    "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples.",
				PayloadBytes:   92,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.8,
			wantDecision: model.ScreenClusterIndependent,
		},
		{
			name: "en_append_delta",
			lang: "en",
			desc: "Related English message supplying new boundary condition/evidence triggers append_delta.",
			msg: model.PropagationMessage{
				MessageID:      "scr-en-5",
				Kind:           model.MsgReply,
				SenderNodeID:   "node:verifier-en-2",
				OriginNodeID:   "node:origin-en-delta",
				PayloadSummary: "Additional benchmark evidence for single-pass cosine deduplication on counterexamples.",
				PayloadBody:    "Single-pass cosine deduplication is safe and reliable for preserving unique counterexamples. Update: benchmark on 50,000 samples measured p99 latency 4.2ms and 0.03% false-merge rate under threshold 0.85.",
				PayloadBytes:   204,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.7,
			wantDecision: model.ScreenAppendDelta,
		},
		{
			name: "zh_baseline_novel",
			lang: "zh",
			desc: "Novel Chinese claim establishes baseline cluster.",
			msg: model.PropagationMessage{
				MessageID:      "scr-zh-1",
				Kind:           model.MsgOriginal,
				SenderNodeID:   "node:author-zh",
				OriginNodeID:   "node:origin-zh-1",
				PayloadSummary: "单次余弦去重算法在分布式节点同步场景下完全安全可靠。",
				PayloadBody:    "单次余弦去重算法在分布式节点同步场景下完全安全可靠。",
				PayloadBytes:   78,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.5,
			wantDecision: model.ScreenAcceptNovel,
		},
		{
			name: "zh_preserve_contradiction",
			lang: "zh",
			desc: "Opposite-polarity Chinese claim MUST be preserved as preserve_contradiction, never merged.",
			msg: model.PropagationMessage{
				MessageID:      "scr-zh-2",
				Kind:           model.MsgChallenge,
				CitationIntent: model.IntentDispute,
				SenderNodeID:   "node:challenger-zh",
				OriginNodeID:   "node:origin-zh-2",
				PayloadSummary: "单次余弦去重算法在分布式节点同步场景下不安全且不可靠，存在反例。",
				PayloadBody:    "单次余弦去重算法在分布式节点同步场景下不安全且不可靠，存在反例。",
				PayloadBytes:   96,
				CreatedAt:      goldenBaseTime,
			},
			trust:        0.0,
			wantDecision: model.ScreenPreserveContradiction,
		},
	}

	screenCases := make([]ScreeningCaseVector, 0, len(screenSpecs))
	for _, sp := range screenSpecs {
		res := eng.Screen(sp.msg, sp.trust, sp.viaTrusted, "")
		if res.Decision != sp.wantDecision {
			return nil, fmt.Errorf("screening golden case %s got %s, want %s (rationale: %s)",
				sp.name, res.Decision, sp.wantDecision, res.Rationale)
		}
		screenCases = append(screenCases, ScreeningCaseVector{
			Name:                  sp.name,
			Language:              sp.lang,
			Description:           sp.desc,
			Message:               sp.msg,
			SenderTrust:           sp.trust,
			ViaTrustedRecommender: sp.viaTrusted,
			ExpectedDecision:      res.Decision,
			ExpectedContradictsID: res.ContradictsID,
		})
	}

	return &QuotaAndScreeningVectors{
		VectorVersion:  VectorProtocolVersion,
		GeneratedAt:    goldenBaseTime,
		QuotaConfig:    cfg,
		QuotaCases:     quotaCases,
		ScreeningCases: screenCases,
	}, nil
}

func buildPortableBundleVectors(canon *CanonicalAndCryptoVectors) (*PortableBundleVectors, error) {
	seed := fixedSeed(0x00)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	id := deterministicIdentity(pub, "principal:atnp-golden", "atnp-golden", goldenBaseTime)

	topic := model.Topic{
		TopicID:           "topic-atnp-golden-0001",
		OwnerNodeID:       id.NodeID,
		Visibility:        model.VisibilityPublic,
		Kind:              model.TopicClaim,
		Title:             "ATNP/0.1 Interoperability Verification",
		Description:       "Public topic for verifying deterministic ATNP/0.1 portable reputation bundles.",
		Tags:              []string{"atnp", "conformance", "interoperability"},
		AcceptingRequests: true,
		CreatedAt:         goldenBaseTime,
		UpdatedAt:         goldenBaseTime,
	}

	// Build a deterministic signed Challenge included in the bundle (proving disputes travel with reputation).
	ch := model.Challenge{
		ChallengeID:             "ch-atnp-golden-0001",
		ChallengerNodeID:        id.NodeID,
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         canon.SessionVector.Session.SessionID,
		TargetID:                canon.SessionVector.Session.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       canon.SessionVector.VersionHash,
		ChallengedPremise:       "Verify that portable reputation bundles preserve challenges alongside completed sessions.",
		CheckedScope:            "canonical_json_and_sha384_bundle_digest",
		Evidence: []model.EvidenceItem{
			{
				ID:                "ev-atnp-golden-0001",
				Kind:              "reproduction",
				Summary:           "Independent recomputation of bundle SHA-384 digest.",
				IndependentSource: true,
			},
		},
		Status:    model.ChallengeOpen,
		CreatedAt: goldenBaseTime,
		UpdatedAt: goldenBaseTime,
	}
	chView := ch
	chView.Status = ""
	chView.Replies = nil
	chView.CounterChallenges = nil
	chView.UpdatedAt = time.Time{}
	chView.Signature = nil
	chHash, err := crypto.CanonicalHash(chView)
	if err != nil {
		return nil, err
	}
	chSig, _ := deterministicEd25519Sign(priv, id.NodeID, id.ActiveKeyID, crypto.ScopeChallenge, chHash, goldenBaseTime)
	ch.Signature = &chSig

	bundle := store.PortableBundle{
		BundleVersion: store.BundleVersion,
		ExportedAt:    goldenBaseTime,
		SubjectNodeID: id.NodeID,
		Identity:      &id,
		Sessions:      []model.Session{canon.SessionVector.Session},
		Topics:        []model.Topic{topic},
		Challenges:    []model.Challenge{ch},
	}

	digestInputBytes, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	sum := sha512.Sum384(digestInputBytes)
	digestHex := hex.EncodeToString(sum[:])
	bundle.ContentDigest = digestHex

	// Self-verify by importing into a fresh stranger store.
	strangerStore, err := store.NewNodeStore("", "node:stranger-verifier")
	if err != nil {
		return nil, err
	}
	defer strangerStore.Close()
	if _, err := strangerStore.ImportPortableBundle(&bundle); err != nil {
		return nil, fmt.Errorf("self-verify portable bundle import: %w", err)
	}

	return &PortableBundleVectors{
		VectorVersion:                 VectorProtocolVersion,
		GeneratedAt:                   goldenBaseTime,
		DigestAlgorithm:               "sha-384",
		ExpectedContentDigest:         digestHex,
		ExpectedContentDigestPrefixed: "sha384:" + digestHex,
		DigestInputCanonicalJSON:      string(digestInputBytes),
		Bundle:                        bundle,
	}, nil
}

func writeIndentedJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// GenerateVectors writes all 4 deterministic ATNP/0.1 golden vector files into outDir.
// Repeated invocations produce byte-identical output.
func GenerateVectors(outDir string) error {
	if strings.TrimSpace(outDir) == "" {
		return errors.New("conformance: outDir is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create vector dir %s: %w", outDir, err)
	}

	canonVec, err := buildCanonicalAndCryptoVectors()
	if err != nil {
		return fmt.Errorf("build canonical_and_crypto vectors: %w", err)
	}
	delVec, err := buildDelegationChainVectors()
	if err != nil {
		return fmt.Errorf("build delegation_chain vectors: %w", err)
	}
	qsVec, err := buildQuotaAndScreeningVectors()
	if err != nil {
		return fmt.Errorf("build quota_and_screening vectors: %w", err)
	}
	bundleVec, err := buildPortableBundleVectors(canonVec)
	if err != nil {
		return fmt.Errorf("build portable_bundle vectors: %w", err)
	}

	files := []struct {
		name string
		data any
	}{
		{"canonical_and_crypto.json", canonVec},
		{"delegation_chain.json", delVec},
		{"quota_and_screening.json", qsVec},
		{"portable_bundle.json", bundleVec},
	}
	for _, f := range files {
		if err := writeIndentedJSON(filepath.Join(outDir, f.name), f.data); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	return nil
}

// VerifyVectors reads and cryptographically/behaviorally verifies all 4 golden
// vector files in dir.
func VerifyVectors(dir string) (*VectorReport, error) {
	rep := &VectorReport{
		Protocol: VectorProtocolVersion,
		Dir:      dir,
	}
	record := func(file, name string, err error, details string) {
		r := VectorCheckResult{
			File:    file,
			Name:    name,
			Passed:  err == nil,
			Details: details,
		}
		if err != nil {
			r.Error = err.Error()
			rep.FailedCount++
		} else {
			rep.PassedCount++
		}
		rep.Checks = append(rep.Checks, r)
	}

	// 1. canonical_and_crypto.json
	{
		const fname = "canonical_and_crypto.json"
		var vec CanonicalAndCryptoVectors
		raw, err := os.ReadFile(filepath.Join(dir, fname))
		if err != nil {
			record(fname, "load", err, "")
		} else if err := json.Unmarshal(raw, &vec); err != nil {
			record(fname, "parse", err, "")
		} else {
			// Verify Ed25519 seed -> pubkey -> KeyID & NodeID.
			seed, derr := hex.DecodeString(vec.IdentityDerivation.Ed25519SeedHex)
			if derr != nil || len(seed) != ed25519.SeedSize {
				record(fname, "identity_derivation", fmt.Errorf("invalid seed hex"), "")
			} else {
				priv := ed25519.NewKeyFromSeed(seed)
				pub := priv.Public().(ed25519.PublicKey)
				pubHex := hex.EncodeToString(pub)
				gotKeyID := crypto.DeriveKeyID(model.AlgEd25519, pub)
				gotNodeID := crypto.DeriveNodeID(pub)
				if pubHex != vec.IdentityDerivation.Ed25519PublicKeyHex ||
					gotKeyID != vec.IdentityDerivation.KeyID ||
					gotNodeID != vec.IdentityDerivation.NodeID {
					record(fname, "identity_derivation", fmt.Errorf("derived identity mismatch"), "")
				} else {
					record(fname, "identity_derivation", nil, fmt.Sprintf("node_id=%s key_id=%s", gotNodeID, gotKeyID))
				}

				// Verify canonical JSON object hash.
				gotCanon, cerr := crypto.CanonicalJSON(vec.CanonicalJSONObject.Object)
				gotHash, herr := crypto.CanonicalHash(vec.CanonicalJSONObject.Object)
				if cerr != nil || herr != nil || string(gotCanon) != vec.CanonicalJSONObject.CanonicalJSON || gotHash != vec.CanonicalJSONObject.SHA384Digest {
					record(fname, "canonical_json_object", fmt.Errorf("canonical json/hash mismatch"), "")
				} else {
					record(fname, "canonical_json_object", nil, gotHash)
				}

				// Verify Session & PropagationMessage signatures.
				id := deterministicIdentity(pub, "principal:atnp-golden", "atnp-golden", vec.GeneratedAt)
				if res, verr := crypto.VerifySession(id, vec.SessionVector.Session); verr != nil || !res.Valid {
					record(fname, "session_signature", fmt.Errorf("session verify failed: %v (%s)", verr, res.Reason), "")
				} else {
					record(fname, "session_signature", nil, vec.SessionVector.VersionHash)
				}
				if res, verr := crypto.VerifyMessage(id, vec.PropagationMessageVector.Message); verr != nil || !res.Valid {
					record(fname, "message_signature", fmt.Errorf("message verify failed: %v (%s)", verr, res.Reason), "")
				} else {
					record(fname, "message_signature", nil, vec.PropagationMessageVector.PayloadHash)
				}
			}
		}
	}

	// 2. delegation_chain.json
	{
		const fname = "delegation_chain.json"
		var vec DelegationChainVectors
		raw, err := os.ReadFile(filepath.Join(dir, fname))
		if err != nil {
			record(fname, "load", err, "")
		} else if err := json.Unmarshal(raw, &vec); err != nil {
			record(fname, "parse", err, "")
		} else {
			rs, rerr := crypto.DeriveRootSignerFromMnemonic(vec.ColdRoot.Mnemonic, "")
			if rerr != nil {
				record(fname, "cold_root_derivation", rerr, "")
			} else {
				defer rs.Wipe()
				if rs.RootNodeID != vec.ColdRoot.RootNodeID || rs.RootPublicKeyHex != vec.ColdRoot.RootPublicKeyHex {
					record(fname, "cold_root_derivation", fmt.Errorf("cold root derivation mismatch"), "")
				} else {
					record(fname, "cold_root_derivation", nil, rs.RootNodeID)
				}
			}
			record(fname, "delegation_session", crypto.VerifyDelegationSession(vec.DelegationSession), vec.DelegationSession.ID)
			record(fname, "revocation_session", crypto.VerifyRevocationSession(vec.RevocationSession), vec.RevocationSession.ID)

			for _, tc := range vec.VerificationCases {
				var revs []model.RevocationSession
				if tc.IncludeRevocation {
					revs = []model.RevocationSession{vec.RevocationSession}
				}
				res := crypto.VerifyOperationalSignature(nil, tc.OperationalSignature, tc.Scope, vec.DelegationSession, revs, tc.SignedAt)
				if res.Valid != tc.ExpectedValid || res.HistoricalPreRevocation != tc.ExpectedHistoricalPreRevocation {
					record(fname, "case:"+tc.Name,
						fmt.Errorf("got valid=%v hist=%v, expected valid=%v hist=%v (%s)",
							res.Valid, res.HistoricalPreRevocation, tc.ExpectedValid, tc.ExpectedHistoricalPreRevocation, res.Reason),
						"")
				} else {
					record(fname, "case:"+tc.Name, nil, res.Reason)
				}
			}
		}
	}

	// 3. quota_and_screening.json
	{
		const fname = "quota_and_screening.json"
		var vec QuotaAndScreeningVectors
		raw, err := os.ReadFile(filepath.Join(dir, fname))
		if err != nil {
			record(fname, "load", err, "")
		} else if err := json.Unmarshal(raw, &vec); err != nil {
			record(fname, "parse", err, "")
		} else {
			clk := func() time.Time { return vec.GeneratedAt }
			ledger, lerr := quota.NewLedger("node:golden-quota", vec.QuotaConfig, quota.WithClock(clk))
			if lerr != nil {
				record(fname, "quota_init", lerr, "")
			} else {
				var qErr error
				for _, qc := range vec.QuotaCases {
					cerr := ledger.Consume(qc.Message, qc.Recipients)
					st := ledger.State()
					if (cerr == nil) != qc.ExpectedAllowed || st.MessagesSent != qc.ExpectedMessagesSent || st.BytesSent != qc.ExpectedBytesSent {
						qErr = fmt.Errorf("quota case %s mismatch: allowed=%v (want %v) msgs=%d (want %d) bytes=%d (want %d)",
							qc.Name, cerr == nil, qc.ExpectedAllowed, st.MessagesSent, qc.ExpectedMessagesSent, st.BytesSent, qc.ExpectedBytesSent)
						break
					}
				}
				record(fname, "quota_dual_cap_cases", qErr, fmt.Sprintf("%d cases verified", len(vec.QuotaCases)))
			}

			eng := screen.NewEngine("node:golden-screen", screen.WithClock(clk))
			var sErr error
			for _, sc := range vec.ScreeningCases {
				res := eng.Screen(sc.Message, sc.SenderTrust, sc.ViaTrustedRecommender, "")
				if res.Decision != sc.ExpectedDecision || res.ContradictsID != sc.ExpectedContradictsID {
					sErr = fmt.Errorf("screening case %s (%s) mismatch: got decision=%s contradicts=%q, want decision=%s contradicts=%q",
						sc.Name, sc.Language, res.Decision, res.ContradictsID, sc.ExpectedDecision, sc.ExpectedContradictsID)
					break
				}
			}
			record(fname, "screening_bilingual_cases", sErr, fmt.Sprintf("%d EN+ZH cases verified", len(vec.ScreeningCases)))
		}
	}

	// 4. portable_bundle.json
	{
		const fname = "portable_bundle.json"
		var vec PortableBundleVectors
		raw, err := os.ReadFile(filepath.Join(dir, fname))
		if err != nil {
			record(fname, "load", err, "")
		} else if err := json.Unmarshal(raw, &vec); err != nil {
			record(fname, "parse", err, "")
		} else {
			sum := sha512.Sum384([]byte(vec.DigestInputCanonicalJSON))
			gotDigest := hex.EncodeToString(sum[:])
			if gotDigest != vec.ExpectedContentDigest || vec.Bundle.ContentDigest != vec.ExpectedContentDigest {
				record(fname, "bundle_digest", fmt.Errorf("digest mismatch: got %s, want %s", gotDigest, vec.ExpectedContentDigest), "")
			} else {
				stranger, serr := store.NewNodeStore("", "node:stranger-verify")
				if serr != nil {
					record(fname, "bundle_import", serr, "")
				} else {
					defer stranger.Close()
					imp, ierr := stranger.ImportPortableBundle(&vec.Bundle)
					if ierr != nil {
						record(fname, "bundle_import", ierr, "")
					} else {
						record(fname, "bundle_integrity_and_import", nil,
							fmt.Sprintf("sha384:%s (sessions=%d challenges=%d)", gotDigest[:16]+"...", imp.ImportedSessions, imp.ImportedChallenges))
					}
				}
			}
		}
	}

	rep.Passed = rep.FailedCount == 0 && rep.PassedCount > 0
	if !rep.Passed {
		return rep, fmt.Errorf("vector verification failed: %d/%d checks failed", rep.FailedCount, len(rep.Checks))
	}
	return rep, nil
}
