package model

import "time"

// ============================================================================
// Cold-Root -> Delegation Session -> Hot Operational Node Custody (Spec §16)
// ============================================================================

// DelegationScope enumerates permissions that an offline Cold Root identity
// may explicitly grant or forbid when delegating authority to a hot operational
// management node.
type DelegationScope string

const (
	// Allowed operational scopes that a Cold Root may grant to a hot node.
	ScopeManageTopics          DelegationScope = "manage_topics"
	ScopeManageBudgets         DelegationScope = "manage_budgets"
	ScopeSendMessages          DelegationScope = "send_messages"
	ScopePublishSessions       DelegationScope = "publish_sessions"
	ScopeGrantLimitedAttention DelegationScope = "grant_limited_attention"
	ScopeSubmitChallenges      DelegationScope = "submit_challenges"

	// Forbidden root-only scopes that a hot operational node may NEVER exercise.
	ScopeModifyRootIdentity       DelegationScope = "modify_root_identity"
	ScopeIssueUnboundedDelegation DelegationScope = "issue_unbounded_delegation"
	ScopeOverrideHardQuotaCap     DelegationScope = "override_hard_quota_cap"
)

// DefaultAllowedOperationalScopes returns the standard set of operational
// scopes granted to a delegated hot management node.
func DefaultAllowedOperationalScopes() []DelegationScope {
	return []DelegationScope{
		ScopeManageTopics,
		ScopeManageBudgets,
		ScopeSendMessages,
		ScopePublishSessions,
		ScopeGrantLimitedAttention,
		ScopeSubmitChallenges,
	}
}

// RootOnlyForbiddenScopes returns the root-only scopes that are unconditionally
// forbidden on every DelegationSession.
func RootOnlyForbiddenScopes() []DelegationScope {
	return []DelegationScope{
		ScopeModifyRootIdentity,
		ScopeIssueUnboundedDelegation,
		ScopeOverrideHardQuotaCap,
	}
}

// IsForbiddenDelegationScope reports whether s is a root-only forbidden scope.
func IsForbiddenDelegationScope(s DelegationScope) bool {
	switch s {
	case ScopeModifyRootIdentity, ScopeIssueUnboundedDelegation, ScopeOverrideHardQuotaCap:
		return true
	default:
		return false
	}
}

// DelegationSession is a Cold-Root-signed, time-bounded, scope-limited
// authorization binding an online hot operational keypair to a Cold Root
// identity without ever exposing the root secret online.
type DelegationSession struct {
	ID                   string            `json:"id"`
	RootNodeID           string            `json:"root_node_id"`
	RootPublicKey        string            `json:"root_public_key"` // hex-encoded Ed25519 public key
	OperationalNodeID    string            `json:"operational_node_id"`
	OperationalKeyID     string            `json:"operational_key_id"`
	OperationalPublicKey string            `json:"operational_public_key"` // hex-encoded Ed25519 public key
	OperationalMLKEMKeyID string           `json:"operational_mlkem_key_id,omitempty"`
	DeviceLabel          string            `json:"device_label,omitempty"`
	AllowedScopes        []DelegationScope `json:"allowed_scopes"`
	ForbiddenScopes      []DelegationScope `json:"forbidden_scopes"`
	IssuedAt             time.Time         `json:"issued_at"`
	ExpiresAt            time.Time         `json:"expires_at"`
	VersionHash          string            `json:"version_hash"` // SHA-384 canonical digest
	RootSignature        Signature         `json:"root_signature"`
}

// RevocationSession is a Cold-Root-signed revocation cutting off a compromised
// or retired DelegationSession at EffectiveAt while preserving verifiable
// pre-revocation historical work.
type RevocationSession struct {
	ID               string    `json:"id"`
	DelegationID     string    `json:"delegation_id"`
	RootNodeID       string    `json:"root_node_id"`
	RootPublicKey    string    `json:"root_public_key"` // hex-encoded Ed25519 public key
	OperationalKeyID string    `json:"operational_key_id"`
	EffectiveAt      time.Time `json:"effective_at"`
	Reason           string    `json:"reason"`
	VersionHash      string    `json:"version_hash"` // SHA-384 canonical digest
	RootSignature    Signature `json:"root_signature"`
}

// ChainVerificationResult reports the outcome of verifying an operational
// signature through its Cold-Root DelegationSession and any RevocationSessions.
type ChainVerificationResult struct {
	Valid                   bool            `json:"valid"`
	RootNodeID              string          `json:"root_node_id,omitempty"`
	DelegationID            string          `json:"delegation_id,omitempty"`
	OperationalKeyID        string          `json:"operational_key_id,omitempty"`
	RequestedScope          DelegationScope `json:"requested_scope,omitempty"`
	HistoricalPreRevocation bool            `json:"historical_pre_revocation,omitempty"`
	Reason                  string          `json:"reason,omitempty"`
}
