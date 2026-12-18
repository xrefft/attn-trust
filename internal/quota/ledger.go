// Package quota implements hard dual-cap daily P2P propagation quotas and
// receiver-side ingress budgets per docs/SPEC_ZH.md Section 13.
//
// Core invariants:
//   - Every node enforces BOTH MaxMessages and MaxBytes simultaneously across
//     ALL peers, connections, topics, and message kinds (including links,
//     quotes, forwards, root-project shares, and serving pull requests).
//   - No loopholes: switching peers, sending a link/quote instead of full text,
//     batching/multicast (each peer delivery counts actual bytes & message
//     count), splitting, or receiver deduplication NEVER refunds or bypasses
//     the sender's daily cap.
//   - ReservedForCorrections / ReservedBytesForCorrections carve out protected
//     space inside (never above) the total daily cap for challenges and
//     corrections.
//   - All CitationIntents (endorse, dispute, verify, warn) consume quota and
//     are accounted separately by trust meaning.
//   - Zero external dependencies (pure Go standard library).
package quota

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

// Sentinel errors returned by Ledger and ReceiverBudget operations.
var (
	ErrNoRecipients              = errors.New("quota: at least one recipient is required")
	ErrMessageCapExceeded        = errors.New("quota: daily message cap exceeded")
	ErrByteCapExceeded           = errors.New("quota: daily byte cap exceeded")
	ErrGeneralReserveProtected   = errors.New("quota: remaining daily quota is reserved for corrections and challenges")
	ErrDraftNotFound             = errors.New("quota: draft not found")
	ErrDraftAlreadyFinalized     = errors.New("quota: draft is already sent or abandoned")
	ErrReceiverMessagesExceeded  = errors.New("quota: receiver daily ingress message cap exceeded")
	ErrReceiverBytesExceeded     = errors.New("quota: receiver daily ingress byte cap exceeded")
	ErrReceiverStorageExceeded   = errors.New("quota: receiver daily storage cap exceeded")
	ErrReceiverComputeExceeded   = errors.New("quota: receiver daily compute cap exceeded")
	ErrNewcomerPerPeerCapReached = errors.New("quota: newcomer per-peer exploration cap reached")
)

// IntentStats summarizes daily quota consumption for a CitationIntent or MessageKind.
type IntentStats struct {
	Deliveries int      `json:"deliveries"`
	Bytes      int64    `json:"bytes"`
	MessageIDs []string `json:"message_ids,omitempty"`
}

// SendRecord records one atomic outbound propagation event for auditability.
type SendRecord struct {
	MessageID      string               `json:"message_id"`
	Kind           model.MessageKind    `json:"kind"`
	CitationIntent model.CitationIntent `json:"citation_intent,omitempty"`
	RecipientCount int                  `json:"recipient_count"`
	RecipientIDs   []string             `json:"recipient_ids"`
	BytesCharged   int64                `json:"bytes_charged"`
	IsPullResponse bool                 `json:"is_pull_response,omitempty"`
	IsCorrection   bool                 `json:"is_correction,omitempty"`
	SentAt         time.Time            `json:"sent_at"`
}

// Option configures a Ledger instance.
type Option func(*Ledger)

// WithClock sets an injectable clock for deterministic testing of daily rollover.
func WithClock(clock func() time.Time) Option {
	return func(l *Ledger) {
		if clock != nil {
			l.clock = clock
		}
	}
}

// WithNewcomerExploreSlots configures the attached ReceiverBudget's dedicated
// newcomer exploration reserve (message slots and optional byte reserve).
func WithNewcomerExploreSlots(slots int, reserveBytes int64) Option {
	return func(l *Ledger) {
		l.newcomerSlots = slots
		l.newcomerBytes = reserveBytes
	}
}

// Ledger enforces a single node's hard daily outbound dual cap (messages + bytes)
// across all peers, topics, push, and pull responses, manages drafts when quota
// is exhausted, tracks citation intents, and embeds a ReceiverBudget for ingress.
type Ledger struct {
	mu            sync.RWMutex
	nodeID        string
	cfg           model.QuotaConfig
	boundaryMins  int
	clock         func() time.Time
	newcomerSlots int
	newcomerBytes int64
	receiver      *ReceiverBudget

	dayKey                 string
	messagesSent           int
	bytesSent              int64
	correctionMessagesSent int
	correctionBytesSent    int64
	draftSeq               int
	drafts                 []model.DraftMessage
	citationStats          map[model.CitationIntent]*IntentStats
	kindStats              map[model.MessageKind]*IntentStats
	history                []SendRecord
	updatedAt              time.Time
}

// NewLedger creates a new per-node daily quota Ledger.
func NewLedger(nodeID string, cfg model.QuotaConfig, opts ...Option) (*Ledger, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("quota: node_id is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	boundaryMins, err := parseDayBoundaryUTC(cfg.DayBoundaryUTC)
	if err != nil {
		return nil, err
	}

	l := &Ledger{
		nodeID:        nodeID,
		cfg:           cfg,
		boundaryMins:  boundaryMins,
		clock:         func() time.Time { return time.Now().UTC() },
		citationStats: make(map[model.CitationIntent]*IntentStats),
		kindStats:     make(map[model.MessageKind]*IntentStats),
	}
	for _, opt := range opts {
		opt(l)
	}

	now := l.clock().UTC()
	l.dayKey = computeDayKey(now, l.boundaryMins)
	l.updatedAt = now

	rb, err := NewReceiverBudget(nodeID, cfg, l.newcomerSlots, l.newcomerBytes, WithReceiverClock(l.clock))
	if err != nil {
		return nil, err
	}
	l.receiver = rb
	return l, nil
}

// Receiver returns the node's attached ReceiverBudget for ingress defense.
func (l *Ledger) Receiver() *ReceiverBudget {
	return l.receiver
}

// Estimate previews the message and byte cost of sending msg to recipientCount
// peers, returning remaining total/general/correction balances and whether the
// send would be allowed under the current daily quota.
func (l *Ledger) Estimate(msg model.PropagationMessage, recipientCount int) model.QuotaEstimate {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	return l.estimateLocked(msg, recipientCount)
}

// Consume atomically deducts outbound message count and bytes for delivering
// msg to each peer in recipientIDs. If either daily cap (or the protected
// correction reserve for non-correction messages) would be exceeded, no quota
// is deducted and an error is returned.
//
// There is intentionally NO refund mechanism: receiver deduplication, failed
// persuasion, or switching peers never restores consumed daily quota.
func (l *Ledger) Consume(msg model.PropagationMessage, recipientIDs []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	recipients := recipientIDs
	if len(recipients) == 0 {
		recipients = msg.RecipientNodeIDs
	}
	if len(recipients) == 0 {
		return ErrNoRecipients
	}

	est := l.estimateLocked(msg, len(recipients))
	if !est.Allowed {
		return l.classifyRejectionLocked(msg, est.EstimatedMessages, est.EstimatedBytes)
	}

	now := l.clock().UTC()
	isCorr := isCorrectionEligible(msg)

	l.messagesSent += est.EstimatedMessages
	l.bytesSent += est.EstimatedBytes
	if isCorr {
		l.correctionMessagesSent += est.EstimatedMessages
		l.correctionBytesSent += est.EstimatedBytes
	}

	kind := effectiveMessageKind(msg)
	ks := l.kindStats[kind]
	if ks == nil {
		ks = &IntentStats{}
		l.kindStats[kind] = ks
	}
	ks.Deliveries += est.EstimatedMessages
	ks.Bytes += est.EstimatedBytes
	if msg.MessageID != "" {
		ks.MessageIDs = append(ks.MessageIDs, msg.MessageID)
	}

	if msg.CitationIntent != "" {
		cs := l.citationStats[msg.CitationIntent]
		if cs == nil {
			cs = &IntentStats{}
			l.citationStats[msg.CitationIntent] = cs
		}
		cs.Deliveries += est.EstimatedMessages
		cs.Bytes += est.EstimatedBytes
		if msg.MessageID != "" {
			cs.MessageIDs = append(cs.MessageIDs, msg.MessageID)
		}
	}

	recCopy := make([]string, len(recipients))
	copy(recCopy, recipients)
	l.history = append(l.history, SendRecord{
		MessageID:      msg.MessageID,
		Kind:           kind,
		CitationIntent: msg.CitationIntent,
		RecipientCount: len(recipients),
		RecipientIDs:   recCopy,
		BytesCharged:   est.EstimatedBytes,
		IsPullResponse: msg.IsPullResponse || kind == model.MsgPullResponse,
		IsCorrection:   isCorr,
		SentAt:         now,
	})
	l.updatedAt = now
	return nil
}

// SaveDraft saves a message as a local draft when daily quota is exhausted or
// when the node chooses to hold it for later evaluation.
func (l *Ledger) SaveDraft(msg model.PropagationMessage, reason string, priority int) model.DraftMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	now := l.clock().UTC()
	l.draftSeq++
	draft := model.DraftMessage{
		DraftID:        fmt.Sprintf("draft-%s-%d", l.nodeID, l.draftSeq),
		Message:        msg,
		SavedAt:        now,
		ReasonDeferred: reason,
		Priority:       priority,
		Status:         model.DraftSaved,
	}
	l.drafts = append(l.drafts, draft)
	l.updatedAt = now
	return draft
}

// DeferDraft marks a saved draft as explicitly deferred to a later time/day.
func (l *Ledger) DeferDraft(draftID, reason string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	for i := range l.drafts {
		if l.drafts[i].DraftID == draftID {
			if l.drafts[i].Status == model.DraftSent || l.drafts[i].Status == model.DraftAbandoned {
				return ErrDraftAlreadyFinalized
			}
			l.drafts[i].Status = model.DraftDeferred
			if reason != "" {
				l.drafts[i].ReasonDeferred = reason
			}
			l.updatedAt = l.clock().UTC()
			return nil
		}
	}
	return ErrDraftNotFound
}

// CancelDraft abandons a saved or deferred draft so it is no longer pending.
func (l *Ledger) CancelDraft(draftID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	for i := range l.drafts {
		if l.drafts[i].DraftID == draftID {
			if l.drafts[i].Status == model.DraftSent {
				return ErrDraftAlreadyFinalized
			}
			l.drafts[i].Status = model.DraftAbandoned
			l.updatedAt = l.clock().UTC()
			return nil
		}
	}
	return ErrDraftNotFound
}

// SendDraft attempts to consume daily quota for a saved/deferred draft and
// marks it DraftSent upon success.
func (l *Ledger) SendDraft(draftID string, recipientIDs []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	idx := -1
	for i := range l.drafts {
		if l.drafts[i].DraftID == draftID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrDraftNotFound
	}
	if l.drafts[idx].Status == model.DraftSent || l.drafts[idx].Status == model.DraftAbandoned {
		return ErrDraftAlreadyFinalized
	}

	msg := l.drafts[idx].Message
	recipients := recipientIDs
	if len(recipients) == 0 {
		recipients = msg.RecipientNodeIDs
	}
	if len(recipients) == 0 {
		return ErrNoRecipients
	}

	est := l.estimateLocked(msg, len(recipients))
	if !est.Allowed {
		return l.classifyRejectionLocked(msg, est.EstimatedMessages, est.EstimatedBytes)
	}

	now := l.clock().UTC()
	isCorr := isCorrectionEligible(msg)
	l.messagesSent += est.EstimatedMessages
	l.bytesSent += est.EstimatedBytes
	if isCorr {
		l.correctionMessagesSent += est.EstimatedMessages
		l.correctionBytesSent += est.EstimatedBytes
	}

	kind := effectiveMessageKind(msg)
	ks := l.kindStats[kind]
	if ks == nil {
		ks = &IntentStats{}
		l.kindStats[kind] = ks
	}
	ks.Deliveries += est.EstimatedMessages
	ks.Bytes += est.EstimatedBytes
	if msg.MessageID != "" {
		ks.MessageIDs = append(ks.MessageIDs, msg.MessageID)
	}

	if msg.CitationIntent != "" {
		cs := l.citationStats[msg.CitationIntent]
		if cs == nil {
			cs = &IntentStats{}
			l.citationStats[msg.CitationIntent] = cs
		}
		cs.Deliveries += est.EstimatedMessages
		cs.Bytes += est.EstimatedBytes
		if msg.MessageID != "" {
			cs.MessageIDs = append(cs.MessageIDs, msg.MessageID)
		}
	}

	l.drafts[idx].Status = model.DraftSent
	l.updatedAt = now
	return nil
}

// ListDrafts returns all currently active (saved or deferred) drafts.
func (l *Ledger) ListDrafts() []model.DraftMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	out := make([]model.DraftMessage, 0, len(l.drafts))
	for _, d := range l.drafts {
		if d.Status == model.DraftSaved || d.Status == model.DraftDeferred {
			out = append(out, d)
		}
	}
	return out
}

// AllDrafts returns all drafts including sent and abandoned ones.
func (l *Ledger) AllDrafts() []model.DraftMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	out := make([]model.DraftMessage, len(l.drafts))
	copy(out, l.drafts)
	return out
}

// GetDraft retrieves a single draft by ID regardless of status.
func (l *Ledger) GetDraft(draftID string) (model.DraftMessage, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	for _, d := range l.drafts {
		if d.DraftID == draftID {
			return d, true
		}
	}
	return model.DraftMessage{}, false
}

// State returns a snapshot of the node's current-day QuotaState (combining
// outbound counters, drafts, and receiver-side ingress counters).
func (l *Ledger) State() model.QuotaState {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	rbState := l.receiver.State()
	draftsCopy := make([]model.DraftMessage, len(l.drafts))
	copy(draftsCopy, l.drafts)

	return model.QuotaState{
		NodeID:                 l.nodeID,
		DayKey:                 l.dayKey,
		MessagesSent:           l.messagesSent,
		BytesSent:              l.bytesSent,
		CorrectionMessagesSent: l.correctionMessagesSent,
		CorrectionBytesSent:    l.correctionBytesSent,
		IngressMessages:        rbState.IngressMessages,
		IngressBytes:           rbState.IngressBytes,
		StorageBytesAdded:      rbState.StorageBytesAdded,
		ComputeSecondsUsed:     rbState.ComputeSecondsUsed,
		Drafts:                 draftsCopy,
		UpdatedAt:              l.updatedAt,
	}
}

// CitationStats returns a copy of current-day quota usage broken down by
// CitationIntent (endorse, dispute, verify, warn).
func (l *Ledger) CitationStats() map[model.CitationIntent]IntentStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	out := make(map[model.CitationIntent]IntentStats, len(l.citationStats))
	for k, v := range l.citationStats {
		ids := make([]string, len(v.MessageIDs))
		copy(ids, v.MessageIDs)
		out[k] = IntentStats{
			Deliveries: v.Deliveries,
			Bytes:      v.Bytes,
			MessageIDs: ids,
		}
	}
	return out
}

// KindStats returns a copy of current-day quota usage broken down by MessageKind.
func (l *Ledger) KindStats() map[model.MessageKind]IntentStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	out := make(map[model.MessageKind]IntentStats, len(l.kindStats))
	for k, v := range l.kindStats {
		ids := make([]string, len(v.MessageIDs))
		copy(ids, v.MessageIDs)
		out[k] = IntentStats{
			Deliveries: v.Deliveries,
			Bytes:      v.Bytes,
			MessageIDs: ids,
		}
	}
	return out
}

// History returns a copy of current-day outbound send records.
func (l *Ledger) History() []SendRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rolloverLocked()

	out := make([]SendRecord, len(l.history))
	copy(out, l.history)
	return out
}

// --- internal helpers ---

func (l *Ledger) rolloverLocked() {
	now := l.clock().UTC()
	dk := computeDayKey(now, l.boundaryMins)
	if dk == l.dayKey {
		return
	}
	l.dayKey = dk
	l.messagesSent = 0
	l.bytesSent = 0
	l.correctionMessagesSent = 0
	l.correctionBytesSent = 0
	l.citationStats = make(map[model.CitationIntent]*IntentStats)
	l.kindStats = make(map[model.MessageKind]*IntentStats)
	l.history = nil
	l.updatedAt = now
}

func (l *Ledger) remainingLocked() (remTotalMsgs int, remTotalBytes int64, remGenMsgs int, remGenBytes int64, remCorrMsgs int, remCorrBytes int64) {
	remTotalMsgs = max(0, l.cfg.MaxMessages-l.messagesSent)
	remTotalBytes = max(int64(0), l.cfg.MaxBytes-l.bytesSent)

	protectedCorrMsgs := max(0, l.cfg.ReservedForCorrections-l.correctionMessagesSent)
	protectedCorrBytes := max(int64(0), l.cfg.ReservedBytesForCorrections-l.correctionBytesSent)

	remCorrMsgs = min(remTotalMsgs, protectedCorrMsgs)
	remCorrBytes = min(remTotalBytes, protectedCorrBytes)

	remGenMsgs = max(0, remTotalMsgs-remCorrMsgs)
	remGenBytes = max(int64(0), remTotalBytes-remCorrBytes)
	return
}

func (l *Ledger) estimateLocked(msg model.PropagationMessage, recipientCount int) model.QuotaEstimate {
	remTotalMsgs, remTotalBytes, remGenMsgs, remGenBytes, remCorrMsgs, remCorrBytes := l.remainingLocked()

	if recipientCount <= 0 {
		return model.QuotaEstimate{
			RemainingMessages:           remTotalMsgs,
			RemainingBytes:              remTotalBytes,
			RemainingGeneralMessages:    remGenMsgs,
			RemainingGeneralBytes:       remGenBytes,
			RemainingCorrectionMessages: remCorrMsgs,
			RemainingCorrectionBytes:    remCorrBytes,
			Allowed:                     false,
			Reason:                      "recipient count must be at least 1",
		}
	}

	perDeliveryBytes := effectivePayloadBytes(msg)
	estMsgs := recipientCount
	estBytes := perDeliveryBytes * int64(recipientCount)

	isCorr := isCorrectionEligible(msg)

	est := model.QuotaEstimate{
		EstimatedMessages:           estMsgs,
		EstimatedBytes:              estBytes,
		RemainingMessages:           remTotalMsgs,
		RemainingBytes:              remTotalBytes,
		RemainingGeneralMessages:    remGenMsgs,
		RemainingGeneralBytes:       remGenBytes,
		RemainingCorrectionMessages: remCorrMsgs,
		RemainingCorrectionBytes:    remCorrBytes,
	}

	if estMsgs > remTotalMsgs {
		est.Allowed = false
		est.Reason = fmt.Sprintf("exceeds daily message cap: need %d, total remaining %d", estMsgs, remTotalMsgs)
		return est
	}
	if estBytes > remTotalBytes {
		est.Allowed = false
		est.Reason = fmt.Sprintf("exceeds daily byte cap: need %d bytes, total remaining %d bytes", estBytes, remTotalBytes)
		return est
	}

	if !isCorr {
		if estMsgs > remGenMsgs {
			est.Allowed = false
			est.Reason = fmt.Sprintf("exceeds general daily message budget (need %d, general remaining %d; %d reserved for corrections/challenges)", estMsgs, remGenMsgs, remCorrMsgs)
			return est
		}
		if estBytes > remGenBytes {
			est.Allowed = false
			est.Reason = fmt.Sprintf("exceeds general daily byte budget (need %d bytes, general remaining %d bytes; %d bytes reserved for corrections/challenges)", estBytes, remGenBytes, remCorrBytes)
			return est
		}
		est.Allowed = true
		est.Reason = "fits within general daily quota"
		return est
	}

	est.Allowed = true
	if estMsgs > remGenMsgs || estBytes > remGenBytes {
		est.Reason = "allowed via correction/challenge reserve bucket (within total daily cap)"
	} else {
		est.Reason = "correction/challenge fits within daily quota"
	}
	return est
}

func (l *Ledger) classifyRejectionLocked(msg model.PropagationMessage, estMsgs int, estBytes int64) error {
	remTotalMsgs, remTotalBytes, remGenMsgs, remGenBytes, _, _ := l.remainingLocked()
	if estMsgs > remTotalMsgs {
		return fmt.Errorf("%w: need %d messages, remaining %d", ErrMessageCapExceeded, estMsgs, remTotalMsgs)
	}
	if estBytes > remTotalBytes {
		return fmt.Errorf("%w: need %d bytes, remaining %d", ErrByteCapExceeded, estBytes, remTotalBytes)
	}
	if !isCorrectionEligible(msg) && (estMsgs > remGenMsgs || estBytes > remGenBytes) {
		return fmt.Errorf("%w: general remaining %d msgs / %d bytes", ErrGeneralReserveProtected, remGenMsgs, remGenBytes)
	}
	return ErrMessageCapExceeded
}

// effectivePayloadBytes returns the actual wire byte cost of one delivery.
// It prevents senders from under-reporting PayloadBytes below the actual text
// length and ensures even metadata-only links/quotes cost at least 1 byte.
func effectivePayloadBytes(msg model.PropagationMessage) int64 {
	actualText := int64(len(msg.PayloadBody) + len(msg.PayloadSummary))
	n := msg.PayloadBytes
	if actualText > n {
		n = actualText
	}
	if n <= 0 {
		// Even a bare link/citation carries framing/reference bytes.
		refBytes := int64(len(msg.MessageID) + len(msg.OriginMessageID))
		for _, r := range msg.ReferencedIDs {
			refBytes += int64(len(r))
		}
		if refBytes > 0 {
			return refBytes
		}
		return 1
	}
	return n
}

func isCorrectionEligible(msg model.PropagationMessage) bool {
	return msg.IsCorrection || msg.Kind == model.MsgCorrection || msg.Kind == model.MsgChallenge
}

func effectiveMessageKind(msg model.PropagationMessage) model.MessageKind {
	if msg.IsPullResponse && msg.Kind == "" {
		return model.MsgPullResponse
	}
	if msg.Kind == "" {
		return model.MsgOriginal
	}
	return msg.Kind
}

func parseDayBoundaryUTC(spec string) (int, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0, nil
	}
	s = strings.TrimSuffix(strings.ToUpper(s), "Z")
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("quota: invalid day_boundary_utc %q (expected HH:MMZ)", spec)
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, fmt.Errorf("quota: invalid hour in day_boundary_utc %q", spec)
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, fmt.Errorf("quota: invalid minute in day_boundary_utc %q", spec)
	}
	return h*60 + m, nil
}

func computeDayKey(nowUTC time.Time, boundaryMins int) string {
	shifted := nowUTC.Add(-time.Duration(boundaryMins) * time.Minute)
	return shifted.Format("2006-01-02")
}
