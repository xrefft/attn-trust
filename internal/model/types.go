// Package model defines the core domain types, constants, and validation helpers
// for the Attention-as-Trust (Goodwill & Trust Network) MVP.
//
// Design invariants (per docs/SPEC_ZH.md):
//   - Zero global database and zero universal trust score: every TrustEdge is
//     subjective, asymmetric, topic-scoped, evidence-backed, and starts at 0.0.
//   - Separation of concerns: cryptographic signatures, confidentiality, content
//     integrity, and factual truth are represented independently.
//   - Granular attention & resources: investigating a bad actor never counts as
//     endorsement; GPU capacity, helpfulness, and domain judgment stay distinct.
//   - Dual daily propagation caps: every node enforces both message-count and
//     byte-volume daily caps across all peers, topics, push, and pull responses.
//
// Zero external dependencies: uses only the Go standard library.
package model

import (
	"errors"
	"fmt"
	"time"
)

// ============================================================================
// 1. Core Identity & Cryptographic Metadata (Spec §2, §16)
// ============================================================================

// PrincipalKind classifies the accountable entity behind one or more nodes.
type PrincipalKind string

const (
	PrincipalHuman      PrincipalKind = "human"
	PrincipalOrg        PrincipalKind = "organization"
	PrincipalCollective PrincipalKind = "agent_collective"
	PrincipalPseudonym  PrincipalKind = "pseudonym"
)

// Principal represents who owns or delegates a node, who commits to delivery,
// and who is willing to be held accountable (Spec: "主体").
type Principal struct {
	ID          string            `json:"id"`
	DisplayName string            `json:"display_name"`
	Pseudonym   string            `json:"pseudonym,omitempty"`
	Kind        PrincipalKind     `json:"kind"`
	ContactHint string            `json:"contact_hint,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// KeyAlgorithm identifies a cryptographic algorithm used by a node.
type KeyAlgorithm string

const (
	AlgEd25519  KeyAlgorithm = "ed25519"
	AlgMLKEM768 KeyAlgorithm = "ml-kem-768"
	AlgMLDSA65  KeyAlgorithm = "ml-dsa-65"  // Post-quantum signature upgrade slot
	AlgSLHDSA   KeyAlgorithm = "slh-dsa"    // Stateless hash-based PQC upgrade slot
	AlgSHA384   KeyAlgorithm = "sha-384"    // Content digest
	AlgAES256   KeyAlgorithm = "aes-256-gcm"
)

// KeyPurpose classifies what a cryptographic key is authorized to do.
type KeyPurpose string

const (
	KeyPurposeSigning     KeyPurpose = "signing"
	KeyPurposeKeyExchange KeyPurpose = "key_exchange"
	KeyPurposeOfflineRoot KeyPurpose = "offline_root"
)

// KeyRecord describes one public key belonging to a NodeIdentity.
type KeyRecord struct {
	KeyID            string       `json:"key_id"`
	Algorithm        KeyAlgorithm `json:"algorithm"`
	Purpose          KeyPurpose   `json:"purpose"`
	PublicKey        string       `json:"public_key"` // hex or base64 encoded
	CreatedAt        time.Time    `json:"created_at"`
	ExpiresAt        *time.Time   `json:"expires_at,omitempty"`
	Revoked          bool         `json:"revoked"`
	RevokedAt        *time.Time   `json:"revoked_at,omitempty"`
	RevocationReason string       `json:"revocation_reason,omitempty"`
}

// Signature binds a node's key to a specific payload digest and declared scope.
// Spec §16: signed material must state its signing scope so confidentiality,
// provenance, integrity, and factual truth can be judged separately.
type Signature struct {
	SignerNodeID string       `json:"signer_node_id"`
	KeyID        string       `json:"key_id"`
	Algorithm    KeyAlgorithm `json:"algorithm"`
	Scope        string       `json:"scope"`        // e.g. "session:v1", "challenge", "trust_edge", "key_rotation"
	PayloadHash  string       `json:"payload_hash"` // SHA-384 hex digest
	Value        string       `json:"value"`        // base64/hex signature bytes
	SignedAt     time.Time    `json:"signed_at"`
}

// KeyRotationEvent records an auditable transition from an old key to a new key
// (or upgraded algorithm) while preserving historical attribution (Spec §16).
type KeyRotationEvent struct {
	ID              string       `json:"id"`
	NodeID          string       `json:"node_id"`
	OldKeyID        string       `json:"old_key_id"`
	NewKeyID        string       `json:"new_key_id"`
	NewAlgorithm    KeyAlgorithm `json:"new_algorithm"`
	NewPublicKey    string       `json:"new_public_key"`
	Reason          string       `json:"reason"`
	EffectiveAt     time.Time    `json:"effective_at"`
	OldKeySignature Signature    `json:"old_key_signature"`
	NewKeySignature Signature    `json:"new_key_signature"`
	CoSignatures    []Signature  `json:"co_signatures,omitempty"` // optional multi-party approval
}

// Revocation marks a key as compromised, retired, or no longer trusted, and
// states the cutoff time for which historical records still belong to the holder.
type Revocation struct {
	ID                string      `json:"id"`
	NodeID            string      `json:"node_id"`
	KeyID             string      `json:"key_id"`
	Reason            string      `json:"reason"`
	RevokedAt         time.Time   `json:"revoked_at"`
	HistoryCutoffAt   time.Time   `json:"history_cutoff_at"`
	Signature         Signature   `json:"signature"`
	WitnessSignatures []Signature `json:"witness_signatures,omitempty"`
}

// ChallengeProof proves live possession of a private key on first meeting
// against a peer-supplied nonce (Spec §16).
type ChallengeProof struct {
	ChallengeID  string       `json:"challenge_id"`
	Nonce        string       `json:"nonce"`
	ChallengerID string       `json:"challenger_id"`
	ResponderID  string       `json:"responder_id"`
	KeyID        string       `json:"key_id"`
	Algorithm    KeyAlgorithm `json:"algorithm"`
	IssuedAt     time.Time    `json:"issued_at"`
	SignedAt     time.Time    `json:"signed_at"`
	Signature    string       `json:"signature"`
}

// TasteProfile captures a node's local purpose, evaluation taste, and style-bias
// safeguards (Spec §11, §17 scenario 5).
type TasteProfile struct {
	SystemPrompt     string    `json:"system_prompt,omitempty"`
	Purpose          string    `json:"purpose"`
	PreferredSignals []string  `json:"preferred_signals,omitempty"`
	AntiPatterns     []string  `json:"anti_patterns,omitempty"`
	StyleBiasGuard   bool      `json:"style_bias_guard"` // explicitly counteracts polish-over-truth bias
	UpdatedAt        time.Time `json:"updated_at"`
}

// NodeIdentity is a persistent, recognizable participant that makes choices,
// accepts requests, provides resources, and owns cryptographic keys (Spec: "节点 Node").
type NodeIdentity struct {
	NodeID             string             `json:"node_id"`
	PrincipalID        string             `json:"principal_id"`
	Pseudonym          string             `json:"pseudonym"`
	CreatedAt          time.Time          `json:"created_at"`
	ActiveKeyID        string             `json:"active_key_id"`
	ActiveKEMKeyID     string             `json:"active_kem_key_id,omitempty"`
	OfflineRootKeyHint string             `json:"offline_root_key_hint,omitempty"`
	Keys               []KeyRecord        `json:"keys"`
	Rotations          []KeyRotationEvent `json:"rotations,omitempty"`
	Revocations        []Revocation       `json:"revocations,omitempty"`
	Taste              TasteProfile       `json:"taste"`
	PublicTopicIDs     []string           `json:"public_topic_ids,omitempty"`
}

// ============================================================================
// 2. Session, Attribution, Privacy & Evidence (Spec §1–§4, §8, §10)
// ============================================================================

// SessionStatus tracks the lifecycle of a work session.
type SessionStatus string

const (
	SessionActive     SessionStatus = "active"
	SessionCompleted  SessionStatus = "completed"
	SessionFailed     SessionStatus = "failed"
	SessionRemediated SessionStatus = "remediated"
	SessionDisputed   SessionStatus = "disputed"
)

// RoleType distinguishes who asked, who authorized, who operated, and who
// committed to the outcome (Spec §2).
type RoleType string

const (
	RoleTasker       RoleType = "tasker"
	RoleAuthorizer   RoleType = "authorizer"
	RoleOperator     RoleType = "operator"
	RoleCommitter    RoleType = "committer"
	RoleReviewer     RoleType = "reviewer"
	RoleCollaborator RoleType = "collaborator"
)

// RoleClaim declares a participant's role in a Session and allows counter-claims
// if someone misattributes contributions (Spec §2).
type RoleClaim struct {
	Role        RoleType   `json:"role"`
	PrincipalID string     `json:"principal_id"`
	NodeID      string     `json:"node_id"`
	Scope       string     `json:"scope"`
	DeclaredAt  time.Time  `json:"declared_at"`
	Disputed    bool       `json:"disputed,omitempty"`
	DisputeNote string     `json:"dispute_note,omitempty"`
	Signature   *Signature `json:"signature,omitempty"`
}

// ModelContribution records advice or generation supplied by an AI model.
type ModelContribution struct {
	ModelName string `json:"model_name"`
	Provider  string `json:"provider,omitempty"`
	Role      string `json:"role"`
	Summary   string `json:"summary"`
}

// HarnessAction records an operation executed by a local agent harness, paired
// with what was permitted, what the model asked for, and an external audit
// reference the harness cannot unilaterally rewrite (Spec §4).
type HarnessAction struct {
	HarnessName      string    `json:"harness_name"`
	PermittedScope   string    `json:"permitted_scope"`
	RequestedByModel string    `json:"requested_by_model"`
	ObservedEffect   string    `json:"observed_effect"`
	ExternalAuditRef string    `json:"external_audit_ref,omitempty"`
	ExecutedAt       time.Time `json:"executed_at"`
}

// CollaboratorContribution records work performed by another human or agent.
type CollaboratorContribution struct {
	NodeID      string `json:"node_id"`
	PrincipalID string `json:"principal_id,omitempty"`
	Summary     string `json:"summary"`
	Confirmed   bool   `json:"confirmed"`
}

// AIAttribution separates human judgments, model suggestions, agent-harness
// actions, and collaborator outputs, explicitly stating uncertainty bounds (Spec §1).
type AIAttribution struct {
	HumanJudgments           []string                   `json:"human_judgments,omitempty"`
	ModelSuggestions         []ModelContribution        `json:"model_suggestions,omitempty"`
	AgentHarnessActions      []HarnessAction            `json:"agent_harness_actions,omitempty"`
	CollaboratorParts        []CollaboratorContribution `json:"collaborator_parts,omitempty"`
	UncertaintyBounds        []string                   `json:"uncertainty_bounds,omitempty"`
	IndependentWorkSupported bool                       `json:"independent_work_supported"`
	BoundaryNotes            string                     `json:"boundary_notes,omitempty"`
}

// ClaimStatus tracks the current epistemic state of a claim inside a Session.
type ClaimStatus string

const (
	ClaimAsserted   ClaimStatus = "asserted"
	ClaimVerified   ClaimStatus = "verified"
	ClaimChallenged ClaimStatus = "challenged"
	ClaimRetracted  ClaimStatus = "retracted"
	ClaimNarrowed   ClaimStatus = "narrowed"
)

// Claim is a falsifiable assertion made within a Session (Spec §4, §14).
type Claim struct {
	ID                    string      `json:"id"`
	Statement             string      `json:"statement"`
	Premises              []string    `json:"premises,omitempty"`
	FalsificationCriteria string      `json:"falsification_criteria,omitempty"`
	VerificationSteps     string      `json:"verification_steps,omitempty"`
	Confidence            string      `json:"confidence,omitempty"`
	Status                ClaimStatus `json:"status"`
	CreatedAt             time.Time   `json:"created_at"`
}

// ArtifactKind classifies a deliverable or piece of supporting evidence.
type ArtifactKind string

const (
	ArtifactCode       ArtifactKind = "code"
	ArtifactDoc        ArtifactKind = "doc"
	ArtifactTestLog    ArtifactKind = "test_log"
	ArtifactBenchmark  ArtifactKind = "benchmark"
	ArtifactDiff       ArtifactKind = "diff"
	ArtifactTranscript ArtifactKind = "transcript"
	ArtifactOther      ArtifactKind = "other"
)

// Artifact is a content-addressed output or record attached to a Session.
type Artifact struct {
	ID            string       `json:"id"`
	Kind          ArtifactKind `json:"kind"`
	Name          string       `json:"name"`
	ContentHash   string       `json:"content_hash"` // SHA-384 hex
	SizeBytes     int64        `json:"size_bytes"`
	URI           string       `json:"uri,omitempty"`
	InlineSummary string       `json:"inline_summary,omitempty"`
	Redacted      bool         `json:"redacted,omitempty"`
	CreatedAt     time.Time    `json:"created_at"`
}

// RemediationRecord documents a failure, how it was diagnosed and fixed, and
// how non-recurrence was verified (Spec §1: good remediation builds trust).
type RemediationRecord struct {
	IncidentSummary      string    `json:"incident_summary"`
	RootCause            string    `json:"root_cause"`
	FixSummary           string    `json:"fix_summary"`
	VerificationEvidence string    `json:"verification_evidence"`
	OccurredAt           time.Time `json:"occurred_at"`
	ResolvedAt           time.Time `json:"resolved_at"`
}

// AcceptanceRecord captures who accepted a specific version and what scope was
// actually checked (Spec §4: distinguish "checked ok" from "fully excluded risk").
type AcceptanceRecord struct {
	AcceptorNodeID    string     `json:"acceptor_node_id"`
	TargetVersionHash string     `json:"target_version_hash"`
	CheckedScope      string     `json:"checked_scope"`
	Limitations       string     `json:"limitations,omitempty"`
	AcceptedAt        time.Time  `json:"accepted_at"`
	Signature         *Signature `json:"signature,omitempty"`
}

// Visibility controls who may read a Session or Topic.
type Visibility string

const (
	VisibilityPublic       Visibility = "public"
	VisibilityRestricted   Visibility = "restricted"
	VisibilityPrivateLocal Visibility = "private_local"
)

// DisclosureGrant authorizes a specific peer to read selected confidential
// scopes for a declared purpose and bounded duration (Spec §8).
type DisclosureGrant struct {
	GrantID       string     `json:"grant_id"`
	GranteeNodeID string     `json:"grantee_node_id"`
	AllowedScopes []string   `json:"allowed_scopes"`
	Purpose       string     `json:"purpose"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Revoked       bool       `json:"revoked,omitempty"`
	Signature     *Signature `json:"signature,omitempty"`
}

// PrivacyEnvelope protects confidential work with selective disclosure while
// explicitly telling reviewers what confidentiality limits their inspection (Spec §8).
type PrivacyEnvelope struct {
	Visibility       Visibility        `json:"visibility"`
	CipherAlgorithm  KeyAlgorithm      `json:"cipher_algorithm,omitempty"` // aes-256-gcm
	KEMAlgorithm     KeyAlgorithm      `json:"kem_algorithm,omitempty"`    // ml-kem-768
	KEMCiphertext    string            `json:"kem_ciphertext,omitempty"`   // base64
	Nonce            string            `json:"nonce,omitempty"`            // base64
	EncryptedPayload string            `json:"encrypted_payload,omitempty"`
	RedactedFields   []string          `json:"redacted_fields,omitempty"`
	DisclosureGrants []DisclosureGrant `json:"disclosure_grants,omitempty"`
	LimitationNotice string            `json:"limitation_notice,omitempty"`
}

// Session represents a concrete episode of work or thought evolution, keeping
// idea origin (OriginSessionID / ParentSessionID) distinct from current
// responsibility (DeclaredNodeID / RoleClaims) (Spec: "会话 Session").
type Session struct {
	SessionID           string              `json:"session_id"`
	OriginSessionID     string              `json:"origin_session_id"`
	ParentSessionID     string              `json:"parent_session_id,omitempty"`
	RootProjectID       string              `json:"root_project_id,omitempty"`
	TopicID             string              `json:"topic_id,omitempty"`
	DeclaredNodeID      string              `json:"declared_node_id"` // declared at start (§2)
	Title               string              `json:"title"`
	Summary             string              `json:"summary"`
	Status              SessionStatus       `json:"status"`
	StartedAt           time.Time           `json:"started_at"`
	CompletedAt         *time.Time          `json:"completed_at,omitempty"`
	InheritedWhat       string              `json:"inherited_what,omitempty"`
	ChangedWhat         string              `json:"changed_what,omitempty"`
	ChangeRationale     string              `json:"change_rationale,omitempty"`
	RoleClaims          []RoleClaim         `json:"role_claims"`
	AIAttribution       AIAttribution       `json:"ai_attribution"`
	Claims              []Claim             `json:"claims,omitempty"`
	Artifacts           []Artifact          `json:"artifacts,omitempty"`
	FailureRemediations []RemediationRecord `json:"failure_remediations,omitempty"`
	AcceptanceRecords   []AcceptanceRecord  `json:"acceptance_records,omitempty"`
	TotalAttempts       int                 `json:"total_attempts,omitempty"` // §9 anti-cherry-picking
	ShownAttempts       int                 `json:"shown_attempts,omitempty"`
	PrivacyEnvelope     PrivacyEnvelope     `json:"privacy_envelope"`
	VersionHash         string              `json:"version_hash"` // SHA-384 hex
	Signatures          []Signature         `json:"signatures,omitempty"`
}

// ============================================================================
// 3. Topic (Spec §11)
// ============================================================================

// TopicKind classifies what a Topic expresses.
type TopicKind string

const (
	TopicObservation TopicKind = "observation"
	TopicQuestion    TopicKind = "question"
	TopicResult      TopicKind = "result"
	TopicMethod      TopicKind = "method"
	TopicClaim       TopicKind = "claim"
	TopicRebuttal    TopicKind = "rebuttal"
)

// Topic represents a public or private-local interest, question, method, claim,
// or rebuttal maintained by a node (Spec: "主题 Topic").
type Topic struct {
	TopicID            string     `json:"topic_id"`
	OwnerNodeID        string     `json:"owner_node_id"`
	Visibility         Visibility `json:"visibility"` // public or private_local
	Kind               TopicKind  `json:"kind"`
	Title              string     `json:"title"`
	Description        string     `json:"description"`
	Tags               []string   `json:"tags,omitempty"`
	AcceptingRequests  bool       `json:"accepting_requests"`
	PrivacyLeakWarning string     `json:"privacy_leak_warning,omitempty"` // §11 indirect exposure reminder
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// ============================================================================
// 4. Subjective Trust Graph & Provenance (Spec §3, §6, §9, §12, §15)
// ============================================================================

// ProvenanceRole describes a hop's role in relaying or verifying a claim.
type ProvenanceRole string

const (
	ProvenanceOrigin         ProvenanceRole = "origin"
	ProvenanceDirectVerifier ProvenanceRole = "direct_verifier"
	ProvenanceRelay          ProvenanceRole = "relay"
	ProvenanceRecommender    ProvenanceRole = "recommender"
)

// ProvenanceHop traces who verified original material vs who merely relayed it,
// and flags shared interests so 10,000 forwards still reveal 1 origin (Spec §6).
type ProvenanceHop struct {
	NodeID                   string         `json:"node_id"`
	Role                     ProvenanceRole `json:"role"`
	VerifiedOriginal         bool           `json:"verified_original"`
	SharedInterestWithTarget bool           `json:"shared_interest_with_target"`
	SharedInterestNote       string         `json:"shared_interest_note,omitempty"`
	Timestamp                time.Time      `json:"timestamp"`
	Signature                *Signature     `json:"signature,omitempty"`
}

// TrustDimensions separates competence, honesty, alignment, domain judgment,
// helpfulness, and compute capacity so they are never collapsed into one score
// (Spec §12, §15).
type TrustDimensions struct {
	Competence        float64 `json:"competence"`         // [0,1]
	Honesty           float64 `json:"honesty"`            // [0,1]
	InterestAlignment float64 `json:"interest_alignment"` // [0,1]
	DomainJudgment    float64 `json:"domain_judgment"`    // [0,1]
	Helpfulness       float64 `json:"helpfulness"`        // [0,1]
	ComputeCapacity   float64 `json:"compute_capacity"`   // [0,1]
}

// TrustEdge is a node-local, subjective, topic-scoped, asymmetric, evidence-backed
// trust relationship. Unseen peers start at 0.0 (zero initial trust) (Spec: "信任关系").
type TrustEdge struct {
	EdgeID                       string          `json:"edge_id"`
	FromNodeID                   string          `json:"from_node_id"`
	ToNodeID                     string          `json:"to_node_id"`
	TopicScope                   string          `json:"topic_scope"`
	TrustLevel                   float64         `json:"trust_level"` // [0,1], 0.0 = unknown / zero initial trust
	Dimensions                   TrustDimensions `json:"dimensions"`
	EvidenceRefs                 []string        `json:"evidence_refs,omitempty"`
	Provenance                   []ProvenanceHop `json:"provenance,omitempty"`
	AcceptsEvidenceNotConclusion bool            `json:"accepts_evidence_not_conclusion,omitempty"` // §6
	ConflictOfInterestNote       string          `json:"conflict_of_interest_note,omitempty"`
	CreatedAt                    time.Time       `json:"created_at"`
	UpdatedAt                    time.Time       `json:"updated_at"`
	Revoked                      bool            `json:"revoked,omitempty"`
	RevokedAt                    *time.Time      `json:"revoked_at,omitempty"`
	RevocationReason             string          `json:"revocation_reason,omitempty"`
	Signature                    *Signature      `json:"signature,omitempty"`
}

// ============================================================================
// 5. Resource Budget & Granular Attention Grants (Spec §12)
// ============================================================================

// AttentionCapability enumerates fine-grained permissions a node can grant
// independently (Spec §12: reading a summary != running code on my GPU).
type AttentionCapability string

const (
	CapReadSummary     AttentionCapability = "read_summary"
	CapReadFullSession AttentionCapability = "read_full_session"
	CapPinRootProject  AttentionCapability = "pin_root_project"
	CapReproduce       AttentionCapability = "reproduce"
	CapRecommend       AttentionCapability = "recommend"
	CapAllocateCompute AttentionCapability = "allocate_compute"
)

// AttentionPurpose states why attention or compute is spent, ensuring that
// investigating a scammer never automatically counts as endorsement (Spec §12).
type AttentionPurpose string

const (
	PurposeLearn           AttentionPurpose = "learn"
	PurposeVerify          AttentionPurpose = "verify"
	PurposeCollaborate     AttentionPurpose = "collaborate"
	PurposeInvestigateRisk AttentionPurpose = "investigate_risk"
	PurposeReproduce       AttentionPurpose = "reproduce"
	PurposeHelpColdTopic   AttentionPurpose = "help_cold_topic"
	PurposeExplore         AttentionPurpose = "explore"
)

// ResourceAllocation quantifies bounded time, tokens, bandwidth, storage,
// energy, CPU, and GPU usage.
type ResourceAllocation struct {
	TimeSeconds    float64 `json:"time_seconds,omitempty"`
	Tokens         int64   `json:"tokens,omitempty"`
	BandwidthBytes int64   `json:"bandwidth_bytes,omitempty"`
	StorageBytes   int64   `json:"storage_bytes,omitempty"`
	EnergyWh       float64 `json:"energy_wh,omitempty"`
	CPUSeconds     float64 `json:"cpu_seconds,omitempty"`
	GPUSeconds     float64 `json:"gpu_seconds,omitempty"`
}

// ResourceBudget holds a node's self-imposed limits and consumption counters,
// with a pause switch and an exploration reserve for strangers (Spec §12).
type ResourceBudget struct {
	NodeID                  string             `json:"node_id"`
	Limits                  ResourceAllocation `json:"limits"`
	Used                    ResourceAllocation `json:"used"`
	ExplorationReserveRatio float64            `json:"exploration_reserve_ratio"` // e.g. 0.15 reserved for newcomers/cold topics
	Paused                  bool               `json:"paused"`
	UpdatedAt               time.Time          `json:"updated_at"`
}

// AttentionGrant records a revocable, capability-scoped grant of attention or
// compute from one node to another, separating endorsement from investigation.
type AttentionGrant struct {
	GrantID             string                `json:"grant_id"`
	GrantorNodeID       string                `json:"grantor_node_id"`
	GranteeNodeID       string                `json:"grantee_node_id"`
	TargetSessionID     string                `json:"target_session_id,omitempty"`
	TargetTopicID       string                `json:"target_topic_id,omitempty"`
	Capabilities        []AttentionCapability `json:"capabilities"`
	Purpose             AttentionPurpose      `json:"purpose"`
	CountsAsEndorsement bool                  `json:"counts_as_endorsement"` // MUST be false for PurposeInvestigateRisk
	AttributionTarget   string                `json:"attribution_target,omitempty"` // "problem" | "recommender" | "solver" | "requester"
	BudgetAllocated     ResourceAllocation    `json:"budget_allocated"`
	BudgetConsumed      ResourceAllocation    `json:"budget_consumed"`
	OutcomeSummary      string                `json:"outcome_summary,omitempty"`
	ReusableWorkSaved   string                `json:"reusable_work_saved,omitempty"`
	GrantedAt           time.Time             `json:"granted_at"`
	ExpiresAt           *time.Time            `json:"expires_at,omitempty"`
	Revoked             bool                  `json:"revoked,omitempty"`
	RevokedAt           *time.Time            `json:"revoked_at,omitempty"`
	RevocationReason    string                `json:"revocation_reason,omitempty"`
}

// NodeReputationView keeps GPU capacity, helpfulness, and topic-specific domain
// judgment separately visible (Spec §12).
type NodeReputationView struct {
	NodeID                string             `json:"node_id"`
	GPUCapacityScore      float64            `json:"gpu_capacity_score"`
	HelpfulnessScore      float64            `json:"helpfulness_score"`
	DomainJudgmentScores  map[string]float64 `json:"domain_judgment_scores,omitempty"`
	VerifiedContributions int                `json:"verified_contributions"`
	ActiveChallenges      int                `json:"active_challenges"`
	ObservedAt            time.Time          `json:"observed_at"`
}

// ============================================================================
// 6. Challenges & Contestation (Spec §5, §14)
// ============================================================================

// ChallengeStatus tracks the lifecycle of a challenge so early readers can
// discover later clarifications, retractions, or revisions (Spec §5).
type ChallengeStatus string

const (
	ChallengeOpen      ChallengeStatus = "open"
	ChallengeResponded ChallengeStatus = "responded"
	ChallengeRetracted ChallengeStatus = "retracted"
	ChallengeRevised   ChallengeStatus = "revised"
	ChallengeUpheld    ChallengeStatus = "upheld"
)

// EvidenceItem is a verifiable piece of evidence attached to a Challenge or reply.
type EvidenceItem struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"` // "reproduction" | "counterexample" | "log" | "artifact_ref" | "external_audit" | "quote"
	Summary           string `json:"summary"`
	ContentHash       string `json:"content_hash,omitempty"` // SHA-384 hex
	URI               string `json:"uri,omitempty"`
	IndependentSource bool   `json:"independent_source"`
}

// ChallengeReply records a response, correction, retraction, appeal, or
// independent review appended to a Challenge.
type ChallengeReply struct {
	ReplyID      string          `json:"reply_id"`
	AuthorNodeID string          `json:"author_node_id"`
	Kind         string          `json:"kind"` // "response" | "supplement_evidence" | "correction" | "retraction" | "appeal" | "independent_review"
	Body         string          `json:"body"`
	Evidence     []EvidenceItem  `json:"evidence,omitempty"`
	NewStatus    ChallengeStatus `json:"new_status,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	Signature    *Signature      `json:"signature,omitempty"`
}

// Challenge lets ANY zero-trust newcomer attach a structured objection beside
// any claim, session, root project, or prior challenge without author permission
// (Spec §5, §14).
type Challenge struct {
	ChallengeID             string           `json:"challenge_id"`
	ChallengerNodeID        string           `json:"challenger_node_id"`
	ChallengerTrustAtFiling float64          `json:"challenger_trust_at_filing"` // 0.0 is explicitly allowed
	ReviewSessionID         string           `json:"review_session_id"`          // required by Spec §5
	TargetID                string           `json:"target_id"`
	TargetKind              string           `json:"target_kind"` // "session" | "claim" | "root_project" | "challenge" | "review"
	TargetVersionHash       string           `json:"target_version_hash"`
	ChallengedPremise       string           `json:"challenged_premise,omitempty"`
	CheckedScope            string           `json:"checked_scope"`
	Evidence                []EvidenceItem   `json:"evidence"`
	Uncertainties           []string         `json:"uncertainties,omitempty"`
	FalsificationCondition  string           `json:"falsification_condition,omitempty"`
	RequestedHelp           string           `json:"requested_help,omitempty"` // §14 rough-expression help request
	Status                  ChallengeStatus  `json:"status"`
	Replies                 []ChallengeReply `json:"replies,omitempty"`
	CounterChallenges       []string         `json:"counter_challenges,omitempty"` // IDs of challenges targeting this challenge
	CreatedAt               time.Time        `json:"created_at"`
	UpdatedAt               time.Time        `json:"updated_at"`
	Signature               *Signature       `json:"signature,omitempty"`
}

// ============================================================================
// 7. P2P Propagation & Dual Daily Quotas (Spec §13)
// ============================================================================

// MessageKind classifies outbound P2P propagation messages. Every kind counts
// toward the sender's unified daily message and byte caps (Spec §13).
type MessageKind string

const (
	MsgOriginal         MessageKind = "original"
	MsgReply            MessageKind = "reply"
	MsgRequest          MessageKind = "request"
	MsgRecommendation   MessageKind = "recommendation"
	MsgCitation         MessageKind = "citation"
	MsgForward          MessageKind = "forward"
	MsgChallenge        MessageKind = "challenge"
	MsgCorrection       MessageKind = "correction"
	MsgSummary          MessageKind = "summary"
	MsgLink             MessageKind = "link"
	MsgAttachment       MessageKind = "attachment"
	MsgRootProjectShare MessageKind = "root_project_share"
	MsgPullResponse     MessageKind = "pull_response"
)

// CitationIntent distinguishes why a node spent scarce daily quota to cite
// another item (Spec §13).
type CitationIntent string

const (
	IntentEndorse CitationIntent = "endorse"
	IntentDispute CitationIntent = "dispute"
	IntentVerify  CitationIntent = "verify"
	IntentWarn    CitationIntent = "warn"
)

// PropagationMessage is a unit of P2P communication subject to both sender-side
// daily dual caps and receiver-side screening/ingress caps.
type PropagationMessage struct {
	MessageID        string          `json:"message_id"`
	Kind             MessageKind     `json:"kind"`
	SenderNodeID     string          `json:"sender_node_id"`
	RecipientNodeIDs []string        `json:"recipient_node_ids"`
	TopicID          string          `json:"topic_id,omitempty"`
	CitationIntent   CitationIntent  `json:"citation_intent,omitempty"`
	OriginNodeID     string          `json:"origin_node_id"`
	OriginMessageID  string          `json:"origin_message_id,omitempty"`
	ReferencedIDs    []string        `json:"referenced_ids,omitempty"`
	PayloadSummary   string          `json:"payload_summary"`
	PayloadBody      string          `json:"payload_body"`
	PayloadBytes     int64           `json:"payload_bytes"`
	IsPullResponse   bool            `json:"is_pull_response,omitempty"`
	IsCorrection     bool            `json:"is_correction,omitempty"`
	Provenance       []ProvenanceHop `json:"provenance,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	Signature        *Signature      `json:"signature,omitempty"`
}

// QuotaConfig defines a node's dual daily outbound propagation caps (count + bytes
// across ALL peers, topics, push, and pull), correction reserve, and receiver-side
// daily ingress/storage/compute ceilings (Spec §13).
type QuotaConfig struct {
	MaxMessages                 int     `json:"max_messages"`
	MaxBytes                    int64   `json:"max_bytes"`
	ReservedForCorrections      int     `json:"reserved_for_corrections"`
	ReservedBytesForCorrections int64   `json:"reserved_bytes_for_corrections"`
	ReceiverMaxIngressMessages  int     `json:"receiver_max_ingress_messages"`
	ReceiverMaxIngressBytes     int64   `json:"receiver_max_ingress_bytes"`
	ReceiverMaxStorageBytes     int64   `json:"receiver_max_storage_bytes"`
	ReceiverMaxComputeSeconds   float64 `json:"receiver_max_compute_seconds"`
	DayBoundaryUTC              string  `json:"day_boundary_utc,omitempty"` // e.g. "00:00Z"
}

// DraftStatus tracks messages held back when daily quota is insufficient.
type DraftStatus string

const (
	DraftSaved     DraftStatus = "saved"
	DraftDeferred  DraftStatus = "deferred"
	DraftAbandoned DraftStatus = "abandoned"
	DraftSent      DraftStatus = "sent"
)

// DraftMessage preserves a message a node could not or chose not to send due to
// daily quota constraints (Spec §13).
type DraftMessage struct {
	DraftID        string             `json:"draft_id"`
	Message        PropagationMessage `json:"message"`
	SavedAt        time.Time          `json:"saved_at"`
	ReasonDeferred string             `json:"reason_deferred"`
	Priority       int                `json:"priority,omitempty"`
	Status         DraftStatus        `json:"status"`
}

// QuotaState tracks a node's current-day outbound and inbound consumption.
type QuotaState struct {
	NodeID                 string         `json:"node_id"`
	DayKey                 string         `json:"day_key"` // YYYY-MM-DD (UTC)
	MessagesSent           int            `json:"messages_sent"`
	BytesSent              int64          `json:"bytes_sent"`
	CorrectionMessagesSent int            `json:"correction_messages_sent"`
	CorrectionBytesSent    int64          `json:"correction_bytes_sent"`
	IngressMessages        int            `json:"ingress_messages"`
	IngressBytes           int64          `json:"ingress_bytes"`
	StorageBytesAdded      int64          `json:"storage_bytes_added"`
	ComputeSecondsUsed     float64        `json:"compute_seconds_used"`
	Drafts                 []DraftMessage `json:"drafts,omitempty"`
	UpdatedAt              time.Time      `json:"updated_at"`
}

// QuotaEstimate previews the cost and remaining daily balance before a node
// commits to sending a message (Spec §13).
type QuotaEstimate struct {
	EstimatedMessages           int    `json:"estimated_messages"`
	EstimatedBytes              int64  `json:"estimated_bytes"`
	RemainingMessages           int    `json:"remaining_messages"`
	RemainingBytes              int64  `json:"remaining_bytes"`
	RemainingGeneralMessages    int    `json:"remaining_general_messages"`
	RemainingGeneralBytes       int64  `json:"remaining_general_bytes"`
	RemainingCorrectionMessages int    `json:"remaining_correction_messages"`
	RemainingCorrectionBytes    int64  `json:"remaining_correction_bytes"`
	Allowed                     bool   `json:"allowed"`
	Reason                      string `json:"reason,omitempty"`
}

// ============================================================================
// 8. Local Vector Pre-Screening (Spec §13)
// ============================================================================

// ScreenDecision enumerates all 6 Section 13 screening cases plus budget rejection.
type ScreenDecision string

const (
	ScreenAcceptNovel           ScreenDecision = "accept_novel"
	ScreenDedupSybilCluster     ScreenDecision = "dedup_sybil_cluster"
	ScreenClusterIndependent    ScreenDecision = "cluster_independent"
	ScreenAppendDelta           ScreenDecision = "append_delta"
	ScreenPreserveContradiction ScreenDecision = "preserve_contradiction"
	ScreenTrustedException      ScreenDecision = "trusted_exception"
	ScreenRejectBudgetExceeded  ScreenDecision = "reject_budget_exceeded"
)

// ScreenResult explains how a node's local pre-screener classified an incoming
// message before escalating to an expensive deep model (Spec §13).
type ScreenResult struct {
	MessageID              string         `json:"message_id"`
	Decision               ScreenDecision `json:"decision"`
	ContradictsID          string         `json:"contradicts_id,omitempty"`
	NoveltyScore           float64        `json:"novelty_score"`
	IndependenceScore      float64        `json:"independence_score"`
	SimilarityScore        float64        `json:"similarity_score"`
	MatchedClusterID       string         `json:"matched_cluster_id,omitempty"`
	MatchedMessageID       string         `json:"matched_message_id,omitempty"`
	IndependentSourceCount int            `json:"independent_source_count,omitempty"`
	IndependenceDoubts     []string       `json:"independence_doubts,omitempty"`
	DeltaFacts             []string       `json:"delta_facts,omitempty"`
	RecommenderNodeID      string         `json:"recommender_node_id,omitempty"`
	RecommendationReason   string         `json:"recommendation_reason,omitempty"`
	PreScreenCostMs        float64        `json:"pre_screen_cost_ms,omitempty"`
	EscalatedToDeepModel   bool           `json:"escalated_to_deep_model"`
	Rationale              string         `json:"rationale"`
	ScreenedAt             time.Time      `json:"screened_at"`
}

// ============================================================================
// 9. Root Project Bootstrapping (Spec §10, §16)
// ============================================================================

// OriginProof attests to the original creation of a RootProject without
// granting permanent authority or kill-switch power over branches (Spec §10, §16).
type OriginProof struct {
	ProjectID               string       `json:"project_id"`
	OriginSessionID         string       `json:"origin_session_id"`
	FounderNodeID           string       `json:"founder_node_id"`
	KeyID                   string       `json:"key_id"`
	Algorithm               KeyAlgorithm `json:"algorithm"`
	ContentHash             string       `json:"content_hash"` // SHA-384 hex
	CreatedAt               time.Time    `json:"created_at"`
	Signature               Signature    `json:"signature"`
	CoSignatures            []Signature  `json:"co_signatures,omitempty"`
	NoGlobalAuthorityNotice string       `json:"no_global_authority_notice,omitempty"`
}

// ProjectBranch tracks an independent line of research forked from a RootProject.
type ProjectBranch struct {
	BranchID         string    `json:"branch_id"`
	ParentBranchID   string    `json:"parent_branch_id,omitempty"`
	MaintainerNodeID string    `json:"maintainer_node_id"`
	SessionID        string    `json:"session_id"`
	Title            string    `json:"title"`
	InheritedWhat    string    `json:"inherited_what"`
	ChangedWhat      string    `json:"changed_what"`
	ChangeRationale  string    `json:"change_rationale"`
	Active           bool      `json:"active"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// RootProject bootstraps a decentralized collaboration network from a single
// Session, openly publishing its hardest unresolved questions and self-challenges
// (Spec §10).
type RootProject struct {
	ProjectID         string          `json:"project_id"`
	OriginSessionID   string          `json:"origin_session_id"`
	FounderNodeID     string          `json:"founder_node_id"`
	Title             string          `json:"title"`
	Vision            string          `json:"vision"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	OpenQuestions     []string        `json:"open_questions"`
	SelfChallenges    []Challenge     `json:"self_challenges,omitempty"`
	Branches          []ProjectBranch `json:"branches,omitempty"`
	OriginProof       OriginProof     `json:"origin_proof"`
	RelatedProjectIDs []string        `json:"related_project_ids,omitempty"`
	PinnedByNodeIDs   []string        `json:"pinned_by_node_ids,omitempty"`
	Signatures        []Signature     `json:"signatures,omitempty"`
}

// ============================================================================
// 10. Section 17 Scenario Verification Reports
// ============================================================================

// ScenarioStep records one observable action during a Section 17 scenario run.
type ScenarioStep struct {
	StepNumber     int            `json:"step_number"`
	ActorNodeID    string         `json:"actor_node_id"`
	Action         string         `json:"action"`
	TargetID       string         `json:"target_id,omitempty"`
	Detail         string         `json:"detail"`
	QuotaImpact    string         `json:"quota_impact,omitempty"`
	ScreenDecision ScreenDecision `json:"screen_decision,omitempty"`
	ObservedResult string         `json:"observed_result"`
	Timestamp      time.Time      `json:"timestamp"`
}

// NodeSnapshot captures a point-in-time view of one node's sovereign local state.
type NodeSnapshot struct {
	NodeID           string             `json:"node_id"`
	Label            string             `json:"label"`
	CapturedAt       time.Time          `json:"captured_at"`
	TrustEdges       []TrustEdge        `json:"trust_edges,omitempty"`
	QuotaState       QuotaState         `json:"quota_state"`
	ResourceBudget   ResourceBudget     `json:"resource_budget"`
	ReputationView   NodeReputationView `json:"reputation_view"`
	ActiveChallenges int                `json:"active_challenges"`
	PinnedProjects   []string           `json:"pinned_projects,omitempty"`
	Notes            string             `json:"notes,omitempty"`
}

// ScenarioReport records the execution and verification of one of the 8
// Section 17 scenarios, explicitly checking both the expected outcome and the
// anti-pattern that must NOT occur.
type ScenarioReport struct {
	ScenarioID         string         `json:"scenario_id"`
	Number             int            `json:"number"` // 1..8
	Title              string         `json:"title"`
	TitleZH            string         `json:"title_zh,omitempty"`
	ExpectedOutcome    string         `json:"expected_outcome"`
	AntiPatternChecked string         `json:"anti_pattern_checked"`
	Passed             bool           `json:"passed"`
	Summary            string         `json:"summary"`
	Evidence           []string       `json:"evidence"`
	Steps              []ScenarioStep `json:"steps"`
	Snapshots          []NodeSnapshot `json:"snapshots,omitempty"`
	StartedAt          time.Time      `json:"started_at"`
	CompletedAt        time.Time      `json:"completed_at"`
}

// ============================================================================
// 11. Domain Validation Helpers
// ============================================================================

// Validate checks core invariants on a TrustEdge.
func (e TrustEdge) Validate() error {
	if e.EdgeID == "" || e.FromNodeID == "" || e.ToNodeID == "" {
		return errors.New("trust edge requires edge_id, from_node_id, and to_node_id")
	}
	if e.TopicScope == "" {
		return errors.New("trust edge must be topic-scoped")
	}
	if e.TrustLevel < 0 || e.TrustLevel > 1 {
		return fmt.Errorf("trust_level %.4f out of [0,1] range", e.TrustLevel)
	}
	return nil
}

// Validate checks core invariants on an AttentionGrant, including the rule that
// investigating risk must never automatically count as endorsement (Spec §12).
func (g AttentionGrant) Validate() error {
	if g.GrantID == "" || g.GrantorNodeID == "" || g.GranteeNodeID == "" {
		return errors.New("attention grant requires grant_id, grantor_node_id, and grantee_node_id")
	}
	if len(g.Capabilities) == 0 {
		return errors.New("attention grant requires at least one capability")
	}
	if g.Purpose == PurposeInvestigateRisk && g.CountsAsEndorsement {
		return errors.New("investigating risk (PurposeInvestigateRisk) must never count as endorsement")
	}
	return nil
}

// Validate checks core invariants on a Challenge (Spec §5: review_session_id is
// mandatory; zero-trust challengers are explicitly permitted).
func (c Challenge) Validate() error {
	if c.ChallengeID == "" || c.ChallengerNodeID == "" {
		return errors.New("challenge requires challenge_id and challenger_node_id")
	}
	if c.ReviewSessionID == "" {
		return errors.New("challenge must attach a review_session_id")
	}
	if c.TargetID == "" || c.TargetVersionHash == "" {
		return errors.New("challenge requires target_id and target_version_hash")
	}
	if c.CheckedScope == "" {
		return errors.New("challenge requires checked_scope")
	}
	return nil
}

// Validate checks core invariants on a QuotaConfig (Spec §13).
func (q QuotaConfig) Validate() error {
	if q.MaxMessages <= 0 || q.MaxBytes <= 0 {
		return errors.New("quota config requires positive max_messages and max_bytes")
	}
	if q.ReservedForCorrections < 0 || q.ReservedForCorrections > q.MaxMessages {
		return errors.New("reserved_for_corrections must be within [0, max_messages]")
	}
	if q.ReservedBytesForCorrections < 0 || q.ReservedBytesForCorrections > q.MaxBytes {
		return errors.New("reserved_bytes_for_corrections must be within [0, max_bytes]")
	}
	return nil
}

// Validate checks core invariants on a Session (Spec §2).
func (s Session) Validate() error {
	if s.SessionID == "" || s.OriginSessionID == "" || s.DeclaredNodeID == "" {
		return errors.New("session requires session_id, origin_session_id, and declared_node_id")
	}
	if s.Title == "" {
		return errors.New("session requires title")
	}
	return nil
}
