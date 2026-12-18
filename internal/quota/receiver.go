package quota

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// ReceiverBudgetState is a point-in-time snapshot of receiver-side daily caps.
type ReceiverBudgetState struct {
	NodeID                   string    `json:"node_id"`
	DayKey                   string    `json:"day_key"`
	IngressMessages          int       `json:"ingress_messages"`
	IngressBytes             int64     `json:"ingress_bytes"`
	StorageBytesAdded        int64     `json:"storage_bytes_added"`
	ComputeSecondsUsed       float64   `json:"compute_seconds_used"`
	NewcomerSlotsTotal       int       `json:"newcomer_slots_total"`
	NewcomerSlotsUsed        int       `json:"newcomer_slots_used"`
	NewcomerSlotsRemaining   int       `json:"newcomer_slots_remaining"`
	NewcomerBytesTotal       int64     `json:"newcomer_bytes_total"`
	NewcomerBytesUsed        int64     `json:"newcomer_bytes_used"`
	NewcomerBytesRemaining   int64     `json:"newcomer_bytes_remaining"`
	RejectedIngressCount     int       `json:"rejected_ingress_count"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// ReceiverOption configures a ReceiverBudget.
type ReceiverOption func(*ReceiverBudget)

// WithReceiverClock injects a deterministic clock for ReceiverBudget rollover tests.
func WithReceiverClock(clock func() time.Time) ReceiverOption {
	return func(r *ReceiverBudget) {
		if clock != nil {
			r.clock = clock
		}
	}
}

// WithMaxNewcomerSlotsPerPeer caps how many newcomer reserve slots a single
// stranger peer can consume in one day, preventing one Sybil account from
// draining the entire newcomer exploration pool. Default is 2 (or 0 = unlimited).
func WithMaxNewcomerSlotsPerPeer(maxPerPeer int) ReceiverOption {
	return func(r *ReceiverBudget) {
		r.maxNewcomerSlotsPerPeer = maxPerPeer
	}
}

// ReceiverBudget enforces receiver-side daily ingress message, byte, storage,
// and compute ceilings to defend against non-compliant or Sybil peers, while
// maintaining a dedicated NewcomerExploreSlots reserve so legitimate strangers
// still get a chance to be seen even under heavy traffic (Spec §13).
type ReceiverBudget struct {
	mu                      sync.RWMutex
	nodeID                  string
	cfg                     model.QuotaConfig
	boundaryMins            int
	clock                   func() time.Time
	newcomerSlots           int
	newcomerBytes           int64
	maxNewcomerSlotsPerPeer int

	dayKey               string
	ingressMessages      int
	ingressBytes         int64
	storageBytesAdded    int64
	computeSecondsUsed   float64
	newcomerSlotsUsed    int
	newcomerBytesUsed    int64
	newcomerPerPeerCount map[string]int
	rejectedIngressCount int
	updatedAt            time.Time
}

// NewReceiverBudget creates a receiver-side daily ingress budget.
// A zero value in cfg.ReceiverMax* means that specific dimension is unlimited.
func NewReceiverBudget(nodeID string, cfg model.QuotaConfig, newcomerSlots int, newcomerBytes int64, opts ...ReceiverOption) (*ReceiverBudget, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("quota: receiver node_id is required")
	}
	if newcomerSlots < 0 {
		return nil, errors.New("quota: newcomer_explore_slots must be non-negative")
	}
	if newcomerBytes < 0 {
		return nil, errors.New("quota: newcomer_reserve_bytes must be non-negative")
	}
	if cfg.ReceiverMaxIngressMessages > 0 && newcomerSlots > cfg.ReceiverMaxIngressMessages {
		return nil, errors.New("quota: newcomer_explore_slots cannot exceed receiver_max_ingress_messages")
	}
	if cfg.ReceiverMaxIngressBytes > 0 && newcomerBytes > cfg.ReceiverMaxIngressBytes {
		return nil, errors.New("quota: newcomer_reserve_bytes cannot exceed receiver_max_ingress_bytes")
	}
	boundaryMins, err := parseDayBoundaryUTC(cfg.DayBoundaryUTC)
	if err != nil {
		return nil, err
	}

	rb := &ReceiverBudget{
		nodeID:                  nodeID,
		cfg:                     cfg,
		boundaryMins:            boundaryMins,
		clock:                   func() time.Time { return time.Now().UTC() },
		newcomerSlots:           newcomerSlots,
		newcomerBytes:           newcomerBytes,
		maxNewcomerSlotsPerPeer: 2,
		newcomerPerPeerCount:    make(map[string]int),
	}
	for _, opt := range opts {
		opt(rb)
	}

	now := rb.clock().UTC()
	rb.dayKey = computeDayKey(now, rb.boundaryMins)
	rb.updatedAt = now
	return rb, nil
}

// CanAccept previews whether an incoming message from senderID fits within the
// receiver's daily ingress, storage, and compute caps without mutating state.
func (r *ReceiverBudget) CanAccept(senderID string, msgBytes, storageBytes int64, computeSec float64, isNewcomer bool) (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rolloverLocked()

	err := r.checkLocked(senderID, msgBytes, storageBytes, computeSec, isNewcomer)
	if err != nil {
		return false, err.Error()
	}
	return true, "accepted within receiver daily budget"
}

// RecordIngress atomically checks and deducts receiver-side ingress message,
// byte, storage, and compute consumption. If any cap would be exceeded, no
// budget is consumed (only RejectedIngressCount increments) and an error is returned.
func (r *ReceiverBudget) RecordIngress(senderID string, msgBytes, storageBytes int64, computeSec float64, isNewcomer bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rolloverLocked()

	if msgBytes < 0 {
		msgBytes = 0
	}
	if storageBytes < 0 {
		storageBytes = 0
	}
	if computeSec < 0 {
		computeSec = 0
	}

	if err := r.checkLocked(senderID, msgBytes, storageBytes, computeSec, isNewcomer); err != nil {
		r.rejectedIngressCount++
		r.updatedAt = r.clock().UTC()
		return err
	}

	r.ingressMessages++
	r.ingressBytes += msgBytes
	r.storageBytesAdded += storageBytes
	r.computeSecondsUsed += computeSec

	if isNewcomer {
		if r.newcomerSlotsUsed < r.newcomerSlots {
			r.newcomerSlotsUsed++
		}
		if r.newcomerBytesUsed < r.newcomerBytes {
			r.newcomerBytesUsed += msgBytes
			if r.newcomerBytesUsed > r.newcomerBytes {
				r.newcomerBytesUsed = r.newcomerBytes
			}
		}
		if senderID != "" {
			r.newcomerPerPeerCount[senderID]++
		}
	}

	r.updatedAt = r.clock().UTC()
	return nil
}

// RemainingNewcomerSlots returns how many dedicated newcomer exploration slots
// remain unused today.
func (r *ReceiverBudget) RemainingNewcomerSlots() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rolloverLocked()

	rem := max(0, r.newcomerSlots-r.newcomerSlotsUsed)
	if r.cfg.ReceiverMaxIngressMessages > 0 {
		totalRem := max(0, r.cfg.ReceiverMaxIngressMessages-r.ingressMessages)
		if totalRem < rem {
			rem = totalRem
		}
	}
	return rem
}

// State returns a snapshot of the receiver's daily budget state.
func (r *ReceiverBudget) State() ReceiverBudgetState {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rolloverLocked()

	remSlots := max(0, r.newcomerSlots-r.newcomerSlotsUsed)
	if r.cfg.ReceiverMaxIngressMessages > 0 {
		totalRem := max(0, r.cfg.ReceiverMaxIngressMessages-r.ingressMessages)
		if totalRem < remSlots {
			remSlots = totalRem
		}
	}
	remBytes := max(int64(0), r.newcomerBytes-r.newcomerBytesUsed)
	if r.cfg.ReceiverMaxIngressBytes > 0 {
		totalRemBytes := max(int64(0), r.cfg.ReceiverMaxIngressBytes-r.ingressBytes)
		if totalRemBytes < remBytes {
			remBytes = totalRemBytes
		}
	}

	return ReceiverBudgetState{
		NodeID:                 r.nodeID,
		DayKey:                 r.dayKey,
		IngressMessages:        r.ingressMessages,
		IngressBytes:           r.ingressBytes,
		StorageBytesAdded:      r.storageBytesAdded,
		ComputeSecondsUsed:     r.computeSecondsUsed,
		NewcomerSlotsTotal:     r.newcomerSlots,
		NewcomerSlotsUsed:      r.newcomerSlotsUsed,
		NewcomerSlotsRemaining: remSlots,
		NewcomerBytesTotal:     r.newcomerBytes,
		NewcomerBytesUsed:      r.newcomerBytesUsed,
		NewcomerBytesRemaining: remBytes,
		RejectedIngressCount:   r.rejectedIngressCount,
		UpdatedAt:              r.updatedAt,
	}
}

func (r *ReceiverBudget) rolloverLocked() {
	now := r.clock().UTC()
	dk := computeDayKey(now, r.boundaryMins)
	if dk == r.dayKey {
		return
	}
	r.dayKey = dk
	r.ingressMessages = 0
	r.ingressBytes = 0
	r.storageBytesAdded = 0
	r.computeSecondsUsed = 0
	r.newcomerSlotsUsed = 0
	r.newcomerBytesUsed = 0
	r.newcomerPerPeerCount = make(map[string]int)
	r.rejectedIngressCount = 0
	r.updatedAt = now
}

func (r *ReceiverBudget) checkLocked(senderID string, msgBytes, storageBytes int64, computeSec float64, isNewcomer bool) error {
	// 1. Hard total ceilings (apply to everyone, including newcomers).
	if r.cfg.ReceiverMaxIngressMessages > 0 && r.ingressMessages+1 > r.cfg.ReceiverMaxIngressMessages {
		return fmt.Errorf("%w: %d/%d", ErrReceiverMessagesExceeded, r.ingressMessages, r.cfg.ReceiverMaxIngressMessages)
	}
	if r.cfg.ReceiverMaxIngressBytes > 0 && r.ingressBytes+msgBytes > r.cfg.ReceiverMaxIngressBytes {
		return fmt.Errorf("%w: need %d, remaining %d", ErrReceiverBytesExceeded, msgBytes, r.cfg.ReceiverMaxIngressBytes-r.ingressBytes)
	}
	if r.cfg.ReceiverMaxStorageBytes > 0 && r.storageBytesAdded+storageBytes > r.cfg.ReceiverMaxStorageBytes {
		return fmt.Errorf("%w: need %d, remaining %d", ErrReceiverStorageExceeded, storageBytes, r.cfg.ReceiverMaxStorageBytes-r.storageBytesAdded)
	}
	if r.cfg.ReceiverMaxComputeSeconds > 0 && r.computeSecondsUsed+computeSec > r.cfg.ReceiverMaxComputeSeconds {
		return fmt.Errorf("%w: need %.4fs, remaining %.4fs", ErrReceiverComputeExceeded, computeSec, r.cfg.ReceiverMaxComputeSeconds-r.computeSecondsUsed)
	}

	// 2. Protect newcomer exploration reserve from non-newcomer traffic.
	if !isNewcomer {
		if r.cfg.ReceiverMaxIngressMessages > 0 && r.newcomerSlots > 0 {
			protectedSlots := max(0, r.newcomerSlots-r.newcomerSlotsUsed)
			generalRem := max(0, (r.cfg.ReceiverMaxIngressMessages-r.ingressMessages)-protectedSlots)
			if generalRem < 1 {
				return fmt.Errorf("%w: remaining %d slots reserved for newcomer exploration", ErrReceiverMessagesExceeded, protectedSlots)
			}
		}
		if r.cfg.ReceiverMaxIngressBytes > 0 && r.newcomerBytes > 0 {
			protectedBytes := max(int64(0), r.newcomerBytes-r.newcomerBytesUsed)
			generalRemBytes := max(int64(0), (r.cfg.ReceiverMaxIngressBytes-r.ingressBytes)-protectedBytes)
			if msgBytes > generalRemBytes {
				return fmt.Errorf("%w: remaining %d bytes reserved for newcomer exploration", ErrReceiverBytesExceeded, protectedBytes)
			}
		}
		return nil
	}

	// 3. Anti-Sybil guard for newcomers: if general slots are exhausted and this
	// newcomer is drawing from the dedicated exploration reserve, cap per-peer slots.
	if r.maxNewcomerSlotsPerPeer > 0 && senderID != "" && r.newcomerSlots > 0 {
		usingReserve := false
		if r.cfg.ReceiverMaxIngressMessages > 0 {
			protectedSlots := max(0, r.newcomerSlots-r.newcomerSlotsUsed)
			generalRem := max(0, (r.cfg.ReceiverMaxIngressMessages-r.ingressMessages)-protectedSlots)
			if generalRem < 1 {
				usingReserve = true
			}
		}
		if usingReserve && r.newcomerPerPeerCount[senderID] >= r.maxNewcomerSlotsPerPeer {
			return fmt.Errorf("%w: peer %s already used %d/%d newcomer slots", ErrNewcomerPerPeerCapReached, senderID, r.newcomerPerPeerCount[senderID], r.maxNewcomerSlotsPerPeer)
		}
	}

	return nil
}
