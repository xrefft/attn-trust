package quota

import (
	"errors"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
)

func baseQuotaConfig() model.QuotaConfig {
	return model.QuotaConfig{
		MaxMessages:                 5,
		MaxBytes:                    1000,
		ReservedForCorrections:      1,
		ReservedBytesForCorrections: 200,
		ReceiverMaxIngressMessages:  5,
		ReceiverMaxIngressBytes:     1000,
		ReceiverMaxStorageBytes:     2000,
		ReceiverMaxComputeSeconds:   10.0,
		DayBoundaryUTC:              "00:00Z",
	}
}

func TestDualCapEnforcementAndAtomicity(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ledger, err := NewLedger("node-a", baseQuotaConfig(), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}

	// General budget is 4 messages / 800 bytes (1 msg / 200 bytes reserved for corrections).
	msg1 := model.PropagationMessage{
		MessageID:    "m1",
		Kind:         model.MsgOriginal,
		SenderNodeID: "node-a",
		PayloadBytes: 500,
	}
	est := ledger.Estimate(msg1, 1)
	if !est.Allowed || est.EstimatedMessages != 1 || est.EstimatedBytes != 500 {
		t.Fatalf("unexpected estimate for msg1: %+v", est)
	}
	if est.RemainingGeneralMessages != 4 || est.RemainingGeneralBytes != 800 {
		t.Fatalf("unexpected general remaining: %+v", est)
	}
	if est.RemainingCorrectionMessages != 1 || est.RemainingCorrectionBytes != 200 {
		t.Fatalf("unexpected correction remaining: %+v", est)
	}

	if err := ledger.Consume(msg1, []string{"peer-1"}); err != nil {
		t.Fatalf("Consume msg1 failed: %v", err)
	}

	// Next general message needs 400 bytes, but only 300 general bytes remain -> must reject atomically.
	msg2 := model.PropagationMessage{
		MessageID:    "m2",
		Kind:         model.MsgLink, // switching to link must NOT bypass byte cap
		SenderNodeID: "node-a",
		PayloadBytes: 400,
	}
	est2 := ledger.Estimate(msg2, 1)
	if est2.Allowed {
		t.Fatalf("expected msg2 to be disallowed (exceeds general byte reserve), got %+v", est2)
	}
	if err := ledger.Consume(msg2, []string{"peer-2"}); !errors.Is(err, ErrGeneralReserveProtected) {
		t.Fatalf("expected ErrGeneralReserveProtected, got %v", err)
	}

	// Verify atomicity: state must still show only msg1 consumed.
	st := ledger.State()
	if st.MessagesSent != 1 || st.BytesSent != 500 {
		t.Fatalf("state mutated on rejected consume: %+v", st)
	}

	// Huge message exceeding total byte cap must fail with ErrByteCapExceeded.
	huge := model.PropagationMessage{
		MessageID:    "m-huge",
		Kind:         model.MsgCorrection,
		IsCorrection: true,
		PayloadBytes: 600, // 500 + 600 = 1100 > 1000
	}
	if err := ledger.Consume(huge, []string{"peer-1"}); !errors.Is(err, ErrByteCapExceeded) {
		t.Fatalf("expected ErrByteCapExceeded, got %v", err)
	}
}

func TestNoLoopholes_SwitchPeersKindsMulticastAndPullResponse(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cfg := model.QuotaConfig{
		MaxMessages: 4,
		MaxBytes:    400,
	}
	ledger, err := NewLedger("node-a", cfg, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}

	// 1. Multicast to 3 peers MUST count as 3 messages and 3 * 50 = 150 bytes.
	multicast := model.PropagationMessage{
		MessageID:    "mc-1",
		Kind:         model.MsgForward,
		SenderNodeID: "node-a",
		PayloadBytes: 50,
	}
	est := ledger.Estimate(multicast, 3)
	if !est.Allowed || est.EstimatedMessages != 3 || est.EstimatedBytes != 150 {
		t.Fatalf("multicast estimate wrong: %+v", est)
	}
	if err := ledger.Consume(multicast, []string{"peer-1", "peer-2", "peer-3"}); err != nil {
		t.Fatalf("multicast consume failed: %v", err)
	}

	// 2. Trying to multicast to 2 more peers must fail (3 + 2 > 4).
	if err := ledger.Consume(multicast, []string{"peer-4", "peer-5"}); !errors.Is(err, ErrMessageCapExceeded) {
		t.Fatalf("expected ErrMessageCapExceeded for multicast overflow, got %v", err)
	}

	// 3. Serving a pull request MUST consume the last remaining slot (4/4).
	pullResp := model.PropagationMessage{
		MessageID:      "pull-1",
		Kind:           model.MsgPullResponse,
		IsPullResponse: true,
		SenderNodeID:   "node-a",
		PayloadBody:    "original session artifact payload", // 33 bytes
		PayloadBytes:   10,                                  // under-reported! actual len(33) must win
	}
	if err := ledger.Consume(pullResp, []string{"peer-9"}); err != nil {
		t.Fatalf("pull response consume failed: %v", err)
	}
	st := ledger.State()
	if st.MessagesSent != 4 || st.BytesSent != 150+33 {
		t.Fatalf("expected 4 msgs and 183 bytes (actual payload length), got %d msgs / %d bytes", st.MessagesSent, st.BytesSent)
	}

	// 4. Switching peer, topic, or message kind to a tiny link MUST still be rejected.
	linkAttempt := model.PropagationMessage{
		MessageID:     "link-1",
		Kind:          model.MsgLink,
		TopicID:       "brand-new-topic",
		ReferencedIDs: []string{"orig-1"},
		PayloadBytes:  1,
	}
	if err := ledger.Consume(linkAttempt, []string{"completely-new-peer"}); !errors.Is(err, ErrMessageCapExceeded) {
		t.Fatalf("expected ErrMessageCapExceeded when switching peer/kind, got %v", err)
	}
}

func TestCorrectionReserveBucketInsideTotalCap(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := model.QuotaConfig{
		MaxMessages:                 3,
		MaxBytes:                    300,
		ReservedForCorrections:      1,
		ReservedBytesForCorrections: 100,
	}
	ledger, err := NewLedger("node-a", cfg, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}

	// Send 2 general messages (exhausts general budget: 2/2).
	for i := 0; i < 2; i++ {
		err := ledger.Consume(model.PropagationMessage{
			MessageID:    "gen-" + string(rune('1'+i)),
			Kind:         model.MsgOriginal,
			PayloadBytes: 80,
		}, []string{"peer-1"})
		if err != nil {
			t.Fatalf("general send %d failed: %v", i, err)
		}
	}

	// 3rd general message must be rejected to protect correction reserve.
	if err := ledger.Consume(model.PropagationMessage{
		MessageID:    "gen-3",
		Kind:         model.MsgRecommendation,
		PayloadBytes: 50,
	}, []string{"peer-2"}); !errors.Is(err, ErrGeneralReserveProtected) {
		t.Fatalf("expected ErrGeneralReserveProtected, got %v", err)
	}

	// A challenge/correction message CAN use the reserved slot.
	corr := model.PropagationMessage{
		MessageID:    "corr-1",
		Kind:         model.MsgChallenge,
		PayloadBytes: 100,
	}
	est := ledger.Estimate(corr, 1)
	if !est.Allowed {
		t.Fatalf("expected correction to be allowed via reserve, got %+v", est)
	}
	if err := ledger.Consume(corr, []string{"peer-2"}); err != nil {
		t.Fatalf("correction consume failed: %v", err)
	}

	// A 2nd correction MUST STILL be rejected because total daily cap (3) is reached!
	if err := ledger.Consume(model.PropagationMessage{
		MessageID:    "corr-2",
		Kind:         model.MsgCorrection,
		IsCorrection: true,
		PayloadBytes: 10,
	}, []string{"peer-3"}); !errors.Is(err, ErrMessageCapExceeded) {
		t.Fatalf("expected ErrMessageCapExceeded beyond total cap, got %v", err)
	}
}

func TestCitationIntentAccounting(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := model.QuotaConfig{MaxMessages: 10, MaxBytes: 2000}
	ledger, err := NewLedger("node-a", cfg, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}

	intents := []model.CitationIntent{
		model.IntentEndorse,
		model.IntentDispute,
		model.IntentVerify,
		model.IntentWarn,
	}
	for i, intent := range intents {
		err := ledger.Consume(model.PropagationMessage{
			MessageID:      "cite-" + string(intent),
			Kind:           model.MsgCitation,
			CitationIntent: intent,
			PayloadBytes:   int64(100 * (i + 1)),
		}, []string{"peer-1"})
		if err != nil {
			t.Fatalf("consume intent %s failed: %v", intent, err)
		}
	}

	st := ledger.State()
	if st.MessagesSent != 4 || st.BytesSent != 1000 {
		t.Fatalf("all 4 citation intents must consume quota; got %d msgs / %d bytes", st.MessagesSent, st.BytesSent)
	}

	stats := ledger.CitationStats()
	if len(stats) != 4 {
		t.Fatalf("expected 4 distinct citation intents tracked, got %d", len(stats))
	}
	if stats[model.IntentWarn].Bytes != 400 || stats[model.IntentEndorse].Deliveries != 1 {
		t.Fatalf("unexpected citation stats: %+v", stats)
	}
}

func TestDraftLifecycleAndDailyRollover(t *testing.T) {
	current := time.Date(2026, 12, 18, 23, 50, 0, 0, time.UTC)
	cfg := model.QuotaConfig{
		MaxMessages:    1,
		MaxBytes:       100,
		DayBoundaryUTC: "00:00Z",
	}
	ledger, err := NewLedger("node-a", cfg, WithClock(func() time.Time { return current }))
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}

	// Exhaust day 1 quota.
	if err := ledger.Consume(model.PropagationMessage{
		MessageID:    "day1-1",
		Kind:         model.MsgOriginal,
		PayloadBytes: 80,
	}, []string{"peer-1"}); err != nil {
		t.Fatalf("day1 consume failed: %v", err)
	}

	// Save two drafts when quota is exhausted.
	d1 := ledger.SaveDraft(model.PropagationMessage{
		MessageID:        "day1-draft-1",
		Kind:             model.MsgOriginal,
		RecipientNodeIDs: []string{"peer-2"},
		PayloadBytes:     60,
	}, "daily quota exhausted", 10)
	d2 := ledger.SaveDraft(model.PropagationMessage{
		MessageID:    "day1-draft-2",
		Kind:         model.MsgForward,
		PayloadBytes: 40,
	}, "low priority", 1)

	if err := ledger.DeferDraft(d1.DraftID, "wait for UTC rollover"); err != nil {
		t.Fatalf("DeferDraft failed: %v", err)
	}
	if err := ledger.CancelDraft(d2.DraftID); err != nil {
		t.Fatalf("CancelDraft failed: %v", err)
	}

	active := ledger.ListDrafts()
	if len(active) != 1 || active[0].DraftID != d1.DraftID || active[0].Status != model.DraftDeferred {
		t.Fatalf("expected 1 active deferred draft, got %+v", active)
	}
	gotD2, ok := ledger.GetDraft(d2.DraftID)
	if !ok || gotD2.Status != model.DraftAbandoned {
		t.Fatalf("expected d2 abandoned, got %+v (ok=%v)", gotD2, ok)
	}

	// Advance clock across midnight UTC -> daily counters reset, drafts preserved!
	current = current.Add(15 * time.Minute) // 2026-12-19 00:05 UTC
	st := ledger.State()
	if st.DayKey != "2026-12-19" || st.MessagesSent != 0 || st.BytesSent != 0 {
		t.Fatalf("expected daily rollover reset, got %+v", st)
	}

	// Send deferred draft on day 2.
	if err := ledger.SendDraft(d1.DraftID, nil); err != nil {
		t.Fatalf("SendDraft after rollover failed: %v", err)
	}
	if len(ledger.ListDrafts()) != 0 {
		t.Fatalf("expected 0 active drafts after sending d1")
	}
	if st2 := ledger.State(); st2.MessagesSent != 1 || st2.BytesSent != 60 {
		t.Fatalf("expected day 2 state to reflect sent draft, got %+v", st2)
	}
}

func TestReceiverBudgetAndNewcomerExploreSlots(t *testing.T) {
	current := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cfg := model.QuotaConfig{
		MaxMessages:                10,
		MaxBytes:                   1000,
		ReceiverMaxIngressMessages: 5,
		ReceiverMaxIngressBytes:    500,
		ReceiverMaxStorageBytes:    1000,
		ReceiverMaxComputeSeconds:  5.0,
	}
	// Reserve 2 of 5 ingress slots (and 200 bytes) for newcomers.
	rb, err := NewReceiverBudget("node-b", cfg, 2, 200,
		WithReceiverClock(func() time.Time { return current }),
		WithMaxNewcomerSlotsPerPeer(1),
	)
	if err != nil {
		t.Fatalf("NewReceiverBudget failed: %v", err)
	}

	// Non-newcomer (known/flood) peers can use 3 general slots (5 - 2 = 3).
	for i := 0; i < 3; i++ {
		if err := rb.RecordIngress("flood-peer", 80, 80, 0.5, false); err != nil {
			t.Fatalf("general ingress %d failed: %v", i, err)
		}
	}

	// 4th non-newcomer message MUST be rejected because 2 slots are reserved for newcomers.
	if err := rb.RecordIngress("flood-peer", 80, 80, 0.5, false); !errors.Is(err, ErrReceiverMessagesExceeded) {
		t.Fatalf("expected non-newcomer rejection to protect newcomer reserve, got %v", err)
	}

	// Legitimate newcomer #1 IS admitted through the newcomer reserve!
	if err := rb.RecordIngress("stranger-1", 90, 90, 0.5, true); err != nil {
		t.Fatalf("expected stranger-1 admitted via newcomer slot, got %v", err)
	}

	// Same stranger-1 trying to hog a 2nd newcomer reserve slot is blocked by per-peer cap!
	if err := rb.RecordIngress("stranger-1", 90, 90, 0.5, true); !errors.Is(err, ErrNewcomerPerPeerCapReached) {
		t.Fatalf("expected ErrNewcomerPerPeerCapReached for repeat stranger, got %v", err)
	}

	// Distinct stranger-2 IS admitted into the 2nd newcomer reserve slot!
	if err := rb.RecordIngress("stranger-2", 90, 90, 0.5, true); err != nil {
		t.Fatalf("expected stranger-2 admitted via 2nd newcomer slot, got %v", err)
	}

	if rem := rb.RemainingNewcomerSlots(); rem != 0 {
		t.Fatalf("expected 0 remaining newcomer slots, got %d", rem)
	}

	// Daily rollover resets receiver budget.
	current = current.Add(24 * time.Hour)
	if rem := rb.RemainingNewcomerSlots(); rem != 2 {
		t.Fatalf("expected 2 newcomer slots after rollover, got %d", rem)
	}
}
