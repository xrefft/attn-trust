package trust

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/store"
)

// CapabilityThresholds defines the minimum local topic trust required by a node
// before granting each fine-grained AttentionCapability (Spec §12: reading a
// summary != running code on my GPU).
type CapabilityThresholds map[model.AttentionCapability]float64

// DefaultCapabilityThresholds returns conservative per-capability thresholds
// where 0.0-trust newcomers can still have summaries read, while compute
// allocation requires strong established trust.
func DefaultCapabilityThresholds() CapabilityThresholds {
	return CapabilityThresholds{
		model.CapReadSummary:     0.0,
		model.CapReadFullSession: 0.15,
		model.CapPinRootProject:  0.25,
		model.CapReproduce:       0.35,
		model.CapRecommend:       0.50,
		model.CapAllocateCompute: 0.70,
	}
}

// GrantRequest specifies a node's proposed allocation of attention or compute
// to a peer for a specific purpose and bounded budget.
type GrantRequest struct {
	GrantID             string                      `json:"grant_id"`
	GrantorNodeID       string                      `json:"grantor_node_id"`
	GranteeNodeID       string                      `json:"grantee_node_id"`
	TopicScope          string                      `json:"topic_scope"`
	TargetSessionID     string                      `json:"target_session_id,omitempty"`
	TargetTopicID       string                      `json:"target_topic_id,omitempty"`
	Capabilities        []model.AttentionCapability `json:"capabilities"`
	Purpose             model.AttentionPurpose      `json:"purpose"`
	CountsAsEndorsement bool                        `json:"counts_as_endorsement"`
	AttributionTarget   string                      `json:"attribution_target,omitempty"`
	Budget              model.ResourceAllocation    `json:"budget"`
	ExpiresAt           *time.Time                  `json:"expires_at,omitempty"`
}

// ResourceGovernor enforces per-node granular attention thresholds, hard
// resource caps, exploration reserves, instant pause/revoke, and the strict
// invariant that investigating risk NEVER counts as endorsement (Spec §12).
type ResourceGovernor struct {
	mu         sync.Mutex
	store      *store.NodeStore
	engine     *Engine
	thresholds CapabilityThresholds
}

// NewResourceGovernor creates a ResourceGovernor backed by a sovereign
// NodeStore and local trust Engine. If thresholds is nil, defaults are used.
func NewResourceGovernor(s *store.NodeStore, engine *Engine, thresholds CapabilityThresholds) *ResourceGovernor {
	t := DefaultCapabilityThresholds()
	for k, v := range thresholds {
		t[k] = clamp01(v)
	}
	return &ResourceGovernor{
		store:      s,
		engine:     engine,
		thresholds: t,
	}
}

// SetThreshold updates the minimum topic trust threshold for a capability.
func (g *ResourceGovernor) SetThreshold(cap model.AttentionCapability, minTrust float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.thresholds[cap] = clamp01(minTrust)
}

// Threshold returns the configured minimum trust threshold for a capability.
func (g *ResourceGovernor) Threshold(cap model.AttentionCapability) float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.thresholds[cap]
}

// SetBudget sets or replaces a node's self-imposed ResourceBudget limits.
func (g *ResourceGovernor) SetBudget(budget model.ResourceBudget) error {
	if budget.NodeID == "" {
		return errors.New("budget requires node_id")
	}
	if budget.ExplorationReserveRatio < 0 || budget.ExplorationReserveRatio > 1 {
		return errors.New("exploration_reserve_ratio must be within [0,1]")
	}
	if budget.UpdatedAt.IsZero() {
		budget.UpdatedAt = time.Now().UTC()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.store.SaveResourceBudget(budget)
}

// Pause immediately pauses all future resource grants and consumption for nodeID.
func (g *ResourceGovernor) Pause(nodeID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.store.GetResourceBudget(nodeID)
	if !ok {
		b = model.ResourceBudget{NodeID: nodeID}
	}
	b.Paused = true
	b.UpdatedAt = time.Now().UTC()
	return g.store.SaveResourceBudget(b)
}

// Resume unpauses resource grants and consumption for nodeID.
func (g *ResourceGovernor) Resume(nodeID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.store.GetResourceBudget(nodeID)
	if !ok {
		return fmt.Errorf("no resource budget found for node %q", nodeID)
	}
	b.Paused = false
	b.UpdatedAt = time.Now().UTC()
	return g.store.SaveResourceBudget(b)
}

// RevokeGrant immediately revokes an active AttentionGrant so no further
// resources can be consumed under it.
func (g *ResourceGovernor) RevokeGrant(grantID, reason string) (model.AttentionGrant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	grant, ok := g.store.GetAttentionGrant(grantID)
	if !ok {
		return model.AttentionGrant{}, fmt.Errorf("attention grant %q not found", grantID)
	}
	now := time.Now().UTC()
	grant.Revoked = true
	grant.RevokedAt = &now
	grant.RevocationReason = reason
	if err := g.store.SaveAttentionGrant(grant); err != nil {
		return model.AttentionGrant{}, err
	}
	return grant, nil
}

// RequestGrant evaluates capability thresholds, hard resource caps, pause
// state, and purpose invariants, returning a persisted AttentionGrant if
// permitted.
//
// Critical invariant (Spec §12):
//   - Purpose == PurposeInvestigateRisk (or "investigate") MUST have
//     CountsAsEndorsement == false and NEVER increases trust.
//   - Investigating a scammer/risk is permitted for inspection capabilities
//     (read_summary, read_full_session, reproduce) even at 0.0 trust, but still
//     cannot bypass hard budget caps or allocate_compute without trust.
func (g *ResourceGovernor) RequestGrant(req GrantRequest) (model.AttentionGrant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.store == nil || g.engine == nil {
		return model.AttentionGrant{}, errors.New("resource governor requires store and engine")
	}
	if req.GrantorNodeID == "" || req.GranteeNodeID == "" {
		return model.AttentionGrant{}, errors.New("grantor_node_id and grantee_node_id are required")
	}
	if len(req.Capabilities) == 0 {
		return model.AttentionGrant{}, errors.New("at least one capability is required")
	}

	// Normalize "investigate" alias to PurposeInvestigateRisk and enforce
	// non-endorsement invariant strictly.
	purpose := req.Purpose
	if purpose == "investigate" {
		purpose = model.PurposeInvestigateRisk
	}
	if purpose == model.PurposeInvestigateRisk && req.CountsAsEndorsement {
		return model.AttentionGrant{}, errors.New("investigating risk (PurposeInvestigateRisk) must never count as endorsement")
	}

	budget, hasBudget := g.store.GetResourceBudget(req.GrantorNodeID)
	if hasBudget && budget.Paused {
		return model.AttentionGrant{}, fmt.Errorf("resource budget for node %q is paused", req.GrantorNodeID)
	}

	// Evaluate local subjective trust for the grantee on the requested topic.
	eval := g.engine.EvaluateTrustDetailed(req.GrantorNodeID, req.GranteeNodeID, req.TopicScope)
	effectiveTrust := eval.TopicTrustLevel

	// Check capability thresholds.
	isExploration := (purpose == model.PurposeExplore || purpose == model.PurposeHelpColdTopic || purpose == model.PurposeVerify) &&
		hasBudget && budget.ExplorationReserveRatio > 0
	isInvestigation := purpose == model.PurposeInvestigateRisk

	for _, cap := range req.Capabilities {
		minTrust := g.thresholds[cap]
		if effectiveTrust >= minTrust {
			continue
		}
		// Investigation allows reading/reproducing a suspicious peer's claims
		// without trusting them—but NEVER grants recommend or allocate_compute!
		if isInvestigation && (cap == model.CapReadSummary || cap == model.CapReadFullSession || cap == model.CapReproduce) {
			continue
		}
		// Exploration reserve allows bounded inspection of 0.0-trust newcomers
		// or cold topics, except compute allocation and endorsement/recommend.
		if isExploration && cap != model.CapAllocateCompute && cap != model.CapRecommend {
			if err := checkFitsExplorationReserve(budget, req.Budget); err == nil {
				continue
			}
		}
		return model.AttentionGrant{}, fmt.Errorf(
			"capability %q requires topic trust >= %.2f, but %q has %.2f on topic %q",
			cap, minTrust, req.GranteeNodeID, effectiveTrust, req.TopicScope,
		)
	}

	// Enforce hard budget caps against remaining budget.
	if hasBudget {
		if err := checkWithinRemaining(budget.Limits, budget.Used, req.Budget); err != nil {
			return model.AttentionGrant{}, err
		}
	}

	now := time.Now().UTC()
	grantID := req.GrantID
	if grantID == "" {
		grantID = fmt.Sprintf("grant-%s-%s-%d", req.GrantorNodeID, req.GranteeNodeID, now.UnixNano())
	}

	grant := model.AttentionGrant{
		GrantID:             grantID,
		GrantorNodeID:       req.GrantorNodeID,
		GranteeNodeID:       req.GranteeNodeID,
		TargetSessionID:     req.TargetSessionID,
		TargetTopicID:       req.TargetTopicID,
		Capabilities:        append([]model.AttentionCapability(nil), req.Capabilities...),
		Purpose:             purpose,
		CountsAsEndorsement: req.CountsAsEndorsement && purpose != model.PurposeInvestigateRisk,
		AttributionTarget:   req.AttributionTarget,
		BudgetAllocated:     req.Budget,
		GrantedAt:           now,
		ExpiresAt:           req.ExpiresAt,
	}

	if err := g.store.SaveAttentionGrant(grant); err != nil {
		return model.AttentionGrant{}, err
	}
	return grant, nil
}

// Consume records resource usage against an active AttentionGrant and the
// grantor's ResourceBudget, enforcing both per-grant and node-wide hard caps
// as well as pause, revocation, and expiration checks.
func (g *ResourceGovernor) Consume(grantID string, usage model.ResourceAllocation, outcomeSummary, reusableWorkSaved string) (model.AttentionGrant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	grant, ok := g.store.GetAttentionGrant(grantID)
	if !ok {
		return model.AttentionGrant{}, fmt.Errorf("attention grant %q not found", grantID)
	}
	if grant.Revoked {
		return model.AttentionGrant{}, fmt.Errorf("attention grant %q is revoked: %s", grantID, grant.RevocationReason)
	}
	now := time.Now().UTC()
	if grant.ExpiresAt != nil && now.After(*grant.ExpiresAt) {
		return model.AttentionGrant{}, fmt.Errorf("attention grant %q has expired", grantID)
	}

	budget, hasBudget := g.store.GetResourceBudget(grant.GrantorNodeID)
	if hasBudget && budget.Paused {
		return model.AttentionGrant{}, fmt.Errorf("resource budget for node %q is paused", grant.GrantorNodeID)
	}

	// Enforce per-grant allocated cap.
	if err := checkWithinRemaining(grant.BudgetAllocated, grant.BudgetConsumed, usage); err != nil {
		return model.AttentionGrant{}, fmt.Errorf("grant %q cap exceeded: %w", grantID, err)
	}

	// Enforce node-wide budget cap.
	if hasBudget {
		if err := checkWithinRemaining(budget.Limits, budget.Used, usage); err != nil {
			return model.AttentionGrant{}, fmt.Errorf("node %q budget exceeded: %w", grant.GrantorNodeID, err)
		}
		budget.Used = addAllocation(budget.Used, usage)
		budget.UpdatedAt = now
		if err := g.store.SaveResourceBudget(budget); err != nil {
			return model.AttentionGrant{}, err
		}
	}

	grant.BudgetConsumed = addAllocation(grant.BudgetConsumed, usage)
	if outcomeSummary != "" {
		grant.OutcomeSummary = outcomeSummary
	}
	if reusableWorkSaved != "" {
		grant.ReusableWorkSaved = reusableWorkSaved
	}
	if err := g.store.SaveAttentionGrant(grant); err != nil {
		return model.AttentionGrant{}, err
	}

	rec := store.ResourceAllocationRecord{
		RecordID:          fmt.Sprintf("alloc-%s-%d", grantID, now.UnixNano()),
		NodeID:            grant.GrantorNodeID,
		GrantID:           grantID,
		TargetNodeID:      grant.GranteeNodeID,
		TargetSessionID:   grant.TargetSessionID,
		Purpose:           grant.Purpose,
		Allocation:        usage,
		OutcomeSummary:    outcomeSummary,
		ReusableWorkSaved: reusableWorkSaved,
		RecordedAt:        now,
	}
	_ = g.store.RecordResourceAllocation(rec)

	return grant, nil
}

func checkWithinRemaining(limit, used, req model.ResourceAllocation) error {
	if limit.TimeSeconds > 0 && used.TimeSeconds+req.TimeSeconds > limit.TimeSeconds {
		return fmt.Errorf("time_seconds %.2f + %.2f exceeds limit %.2f", used.TimeSeconds, req.TimeSeconds, limit.TimeSeconds)
	}
	if limit.Tokens > 0 && used.Tokens+req.Tokens > limit.Tokens {
		return fmt.Errorf("tokens %d + %d exceeds limit %d", used.Tokens, req.Tokens, limit.Tokens)
	}
	if limit.BandwidthBytes > 0 && used.BandwidthBytes+req.BandwidthBytes > limit.BandwidthBytes {
		return fmt.Errorf("bandwidth_bytes %d + %d exceeds limit %d", used.BandwidthBytes, req.BandwidthBytes, limit.BandwidthBytes)
	}
	if limit.StorageBytes > 0 && used.StorageBytes+req.StorageBytes > limit.StorageBytes {
		return fmt.Errorf("storage_bytes %d + %d exceeds limit %d", used.StorageBytes, req.StorageBytes, limit.StorageBytes)
	}
	if limit.EnergyWh > 0 && used.EnergyWh+req.EnergyWh > limit.EnergyWh {
		return fmt.Errorf("energy_wh %.2f + %.2f exceeds limit %.2f", used.EnergyWh, req.EnergyWh, limit.EnergyWh)
	}
	if limit.CPUSeconds > 0 && used.CPUSeconds+req.CPUSeconds > limit.CPUSeconds {
		return fmt.Errorf("cpu_seconds %.2f + %.2f exceeds limit %.2f", used.CPUSeconds, req.CPUSeconds, limit.CPUSeconds)
	}
	if limit.GPUSeconds > 0 && used.GPUSeconds+req.GPUSeconds > limit.GPUSeconds {
		return fmt.Errorf("gpu_seconds %.2f + %.2f exceeds limit %.2f", used.GPUSeconds, req.GPUSeconds, limit.GPUSeconds)
	}
	// If a requested resource is non-zero while its limit is explicitly 0 on a
	// non-zero budget, deny GPU/compute leakage when GPU limit is 0.
	if req.GPUSeconds > 0 && limit.GPUSeconds == 0 {
		return errors.New("gpu_seconds requested but limit is 0")
	}
	return nil
}

func checkFitsExplorationReserve(budget model.ResourceBudget, req model.ResourceAllocation) error {
	ratio := budget.ExplorationReserveRatio
	reserve := model.ResourceAllocation{
		TimeSeconds:    budget.Limits.TimeSeconds * ratio,
		Tokens:         int64(float64(budget.Limits.Tokens) * ratio),
		BandwidthBytes: int64(float64(budget.Limits.BandwidthBytes) * ratio),
		StorageBytes:   int64(float64(budget.Limits.StorageBytes) * ratio),
		EnergyWh:       budget.Limits.EnergyWh * ratio,
		CPUSeconds:     budget.Limits.CPUSeconds * ratio,
		GPUSeconds:     budget.Limits.GPUSeconds * ratio,
	}
	return checkWithinRemaining(reserve, model.ResourceAllocation{}, req)
}

func addAllocation(a, b model.ResourceAllocation) model.ResourceAllocation {
	return model.ResourceAllocation{
		TimeSeconds:    a.TimeSeconds + b.TimeSeconds,
		Tokens:         a.Tokens + b.Tokens,
		BandwidthBytes: a.BandwidthBytes + b.BandwidthBytes,
		StorageBytes:   a.StorageBytes + b.StorageBytes,
		EnergyWh:       a.EnergyWh + b.EnergyWh,
		CPUSeconds:     a.CPUSeconds + b.CPUSeconds,
		GPUSeconds:     a.GPUSeconds + b.GPUSeconds,
	}
}
