package store_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/store"
)

func TestNodeStore_IsolationAndJSONLReplay(t *testing.T) {
	baseDir := t.TempDir()

	alice, err := store.NewNodeStore(baseDir, "node-alice")
	if err != nil {
		t.Fatalf("NewNodeStore alice: %v", err)
	}
	bob, err := store.NewNodeStore(baseDir, "node-bob")
	if err != nil {
		t.Fatalf("NewNodeStore bob: %v", err)
	}

	if alice.Dir() == bob.Dir() {
		t.Fatalf("expected isolated per-node dirs, got identical %q", alice.Dir())
	}

	now := time.Now().UTC().Truncate(time.Second)
	if err := alice.SaveIdentity(model.NodeIdentity{
		NodeID:      "node-alice",
		PrincipalID: "principal-alice",
		Pseudonym:   "Alice",
		CreatedAt:   now,
		ActiveKeyID: "key-alice-1",
	}); err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}

	// Save two versions of a session and a child session.
	s1v1 := model.Session{
		SessionID:       "sess-1",
		OriginSessionID: "sess-1",
		DeclaredNodeID:  "node-alice",
		Title:           "Frontend Accessibility Fix",
		Summary:         "v1 draft",
		Status:          model.SessionActive,
		StartedAt:       now,
		VersionHash:     "hash-v1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	}
	s1v2 := s1v1
	s1v2.Summary = "v2 completed with remediation"
	s1v2.Status = model.SessionCompleted
	s1v2.VersionHash = "hash-v2"

	child := model.Session{
		SessionID:       "sess-2",
		OriginSessionID: "sess-1",
		ParentSessionID: "sess-1",
		DeclaredNodeID:  "node-carol",
		Title:           "Forked Accessibility Extension",
		Status:          model.SessionActive,
		StartedAt:       now.Add(time.Minute),
		VersionHash:     "hash-child-v1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	}

	for _, s := range []model.Session{s1v1, s1v2, child} {
		if err := alice.SaveSession(s); err != nil {
			t.Fatalf("SaveSession %s: %v", s.SessionID, err)
		}
	}

	// Bob's sovereign store must NOT see Alice's data.
	if _, ok := bob.GetSession("sess-1"); ok {
		t.Fatal("bob's isolated store unexpectedly contained alice's session")
	}

	// Verify journal file exists under <baseDir>/node-alice/journal.jsonl.
	journalPath := filepath.Join(baseDir, "node-alice", "journal.jsonl")
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("expected journal at %s: %v", journalPath, err)
	}

	// Reopen Alice's store from disk and verify full replay.
	aliceReopened, err := store.NewNodeStore(baseDir, "node-alice")
	if err != nil {
		t.Fatalf("reopen alice: %v", err)
	}

	id, ok := aliceReopened.GetSelfIdentity()
	if !ok || id.Pseudonym != "Alice" {
		t.Fatalf("replayed identity mismatch: %+v, ok=%v", id, ok)
	}
	gotLatest, ok := aliceReopened.GetSession("sess-1")
	if !ok || gotLatest.VersionHash != "hash-v2" {
		t.Fatalf("replayed latest session mismatch: %+v", gotLatest)
	}
	hist := aliceReopened.GetSessionHistory("sess-1")
	if len(hist) != 2 || hist[0].VersionHash != "hash-v1" || hist[1].VersionHash != "hash-v2" {
		t.Fatalf("expected 2 session versions, got %d", len(hist))
	}
	byOrigin := aliceReopened.GetSessionsByOrigin("sess-1")
	if len(byOrigin) != 2 {
		t.Fatalf("expected 2 sessions by origin sess-1, got %d", len(byOrigin))
	}
	children := aliceReopened.GetChildSessions("sess-1")
	if len(children) != 1 || children[0].SessionID != "sess-2" {
		t.Fatalf("expected 1 child session sess-2, got %+v", children)
	}
}

func TestNodeStore_ChallengeDiscoverableWithoutAuthorConsent(t *testing.T) {
	s, err := store.NewNodeStore("", "node-reviewer")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	now := time.Now().UTC()

	// Famous author publishes a session and does NOT acknowledge any challenge.
	famousSess := model.Session{
		SessionID:       "sess-famous-demo",
		OriginSessionID: "sess-famous-demo",
		DeclaredNodeID:  "node-famous",
		Title:           "Claimed 10x Speedup",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "sha384-famous-v1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	}
	if err := s.SaveSession(famousSess); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	// Zero-trust newcomer attaches a challenge directly against sess-famous-demo.
	ch := model.Challenge{
		ChallengeID:             "ch-newcomer-1",
		ChallengerNodeID:        "node-newcomer",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "sess-review-newcomer",
		TargetID:                "sess-famous-demo",
		TargetKind:              "session",
		TargetVersionHash:       "sha384-famous-v1",
		ChallengedPremise:       "Benchmark excluded cold-start compilation",
		CheckedScope:            "Re-ran benchmark on clean container",
		Evidence: []model.EvidenceItem{{
			ID:                "ev-1",
			Kind:              "counterexample",
			Summary:           "Cold start is 1.1x, not 10x",
			IndependentSource: true,
		}},
		Status:    model.ChallengeOpen,
		CreatedAt: now.Add(time.Minute),
	}
	if err := s.SaveChallenge(ch); err != nil {
		t.Fatalf("SaveChallenge: %v", err)
	}

	// Another node files a counter-challenge targeting ch-newcomer-1.
	counter := model.Challenge{
		ChallengeID:             "ch-counter-1",
		ChallengerNodeID:        "node-third-party",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "sess-review-third",
		TargetID:                "ch-newcomer-1",
		TargetKind:              "challenge",
		TargetVersionHash:       "sha384-ch-1",
		ChallengedPremise:       "Warm-cache regime still shows 4x",
		CheckedScope:            "Warm cache benchmark",
		Status:                  model.ChallengeOpen,
		CreatedAt:               now.Add(2 * time.Minute),
	}
	if err := s.SaveChallenge(counter); err != nil {
		t.Fatalf("SaveChallenge counter: %v", err)
	}

	// Add a reply updating status to revised.
	if err := s.AddChallengeReply("ch-newcomer-1", model.ChallengeReply{
		ReplyID:      "rep-1",
		AuthorNodeID: "node-newcomer",
		Kind:         "correction",
		Body:         "Narrowed objection to cold-start path only",
		NewStatus:    model.ChallengeRevised,
		CreatedAt:    now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatalf("AddChallengeReply: %v", err)
	}

	// Verify discoverability beside sess-famous-demo without author consent.
	found := s.GetChallengesByTarget("sess-famous-demo")
	if len(found) != 1 || found[0].ChallengeID != "ch-newcomer-1" {
		t.Fatalf("expected challenge discoverable by TargetID, got %+v", found)
	}
	if found[0].Status != model.ChallengeRevised {
		t.Fatalf("expected status revised, got %s", found[0].Status)
	}
	if len(found[0].Replies) != 1 {
		t.Fatalf("expected 1 reply, got %d", len(found[0].Replies))
	}
	if len(found[0].CounterChallenges) != 1 || found[0].CounterChallenges[0] != "ch-counter-1" {
		t.Fatalf("expected counter-challenge linked, got %+v", found[0].CounterChallenges)
	}
}

func TestNodeStore_PortableBundleExportImportAndSovereignty(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Alice builds up work history, evaluations, a dispute, and a private topic.
	alice, err := store.NewNodeStore("", "node-alice")
	if err != nil {
		t.Fatalf("NewNodeStore alice: %v", err)
	}
	_ = alice.SaveIdentity(model.NodeIdentity{
		NodeID:      "node-alice",
		PrincipalID: "p-alice",
		Pseudonym:   "AliceDev",
		CreatedAt:   now,
		ActiveKeyID: "k-alice-1",
	})
	_ = alice.SaveSession(model.Session{
		SessionID:       "sess-alice-pub",
		OriginSessionID: "sess-alice-pub",
		DeclaredNodeID:  "node-alice",
		Title:           "Public Accessible UI",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-pub-1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	})
	_ = alice.SaveSession(model.Session{
		SessionID:       "sess-alice-priv",
		OriginSessionID: "sess-alice-priv",
		DeclaredNodeID:  "node-alice",
		Title:           "Private Client Work",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-priv-1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPrivateLocal},
	})
	_ = alice.SaveTopic(model.Topic{
		TopicID:     "topic-a11y",
		OwnerNodeID: "node-alice",
		Visibility:  model.VisibilityPublic,
		Kind:        model.TopicMethod,
		Title:       "Accessibility",
	})
	_ = alice.SaveTopic(model.Topic{
		TopicID:     "topic-secret",
		OwnerNodeID: "node-alice",
		Visibility:  model.VisibilityPrivateLocal,
		Kind:        model.TopicQuestion,
		Title:       "Private Research",
	})
	// Evaluation from Carol about Alice, plus a forged edge pretending to be from Stranger!
	_ = alice.SaveTrustEdge(model.TrustEdge{
		EdgeID:     "edge-carol-alice",
		FromNodeID: "node-carol",
		ToNodeID:   "node-alice",
		TopicScope: "frontend-a11y",
		TrustLevel: 0.85,
		CreatedAt:  now,
	})
	_ = alice.SaveTrustEdge(model.TrustEdge{
		EdgeID:     "edge-forged-stranger",
		FromNodeID: "node-stranger",
		ToNodeID:   "node-alice",
		TopicScope: "frontend-a11y",
		TrustLevel: 0.99,
		CreatedAt:  now,
	})
	// Dispute against Alice's session — MUST be carried in the portable bundle!
	_ = alice.SaveChallenge(model.Challenge{
		ChallengeID:       "ch-dispute-alice",
		ChallengerNodeID:  "node-critic",
		ReviewSessionID:   "sess-critic-review",
		TargetID:          "sess-alice-pub",
		TargetKind:        "session",
		TargetVersionHash: "vh-pub-1",
		CheckedScope:      "Keyboard focus trap check",
		Status:            model.ChallengeResponded,
		CreatedAt:         now.Add(time.Minute),
	})

	bundle, err := alice.ExportPortableBundle(store.ExportOptions{})
	if err != nil {
		t.Fatalf("ExportPortableBundle: %v", err)
	}
	if bundle.ContentDigest == "" {
		t.Fatal("expected non-empty SHA-384 ContentDigest")
	}
	if len(bundle.Sessions) != 1 || bundle.Sessions[0].SessionID != "sess-alice-pub" {
		t.Fatalf("expected only public session exported by default, got %+v", bundle.Sessions)
	}
	if len(bundle.Topics) != 1 || bundle.Topics[0].TopicID != "topic-a11y" {
		t.Fatalf("expected only public topic exported by default, got %+v", bundle.Topics)
	}
	if len(bundle.Challenges) != 1 || bundle.Challenges[0].ChallengeID != "ch-dispute-alice" {
		t.Fatalf("expected dispute challenge exported, got %+v", bundle.Challenges)
	}

	// Tamper detection: modifying bundle after export must fail import.
	tampered := *bundle
	tampered.SubjectNodeID = "node-impostor"
	stranger, err := store.NewNodeStore("", "node-stranger")
	if err != nil {
		t.Fatalf("NewNodeStore stranger: %v", err)
	}
	if _, err := stranger.ImportPortableBundle(&tampered); err == nil {
		t.Fatal("expected tamper error on modified bundle, got nil")
	}

	// Clean import into Stranger's sovereign store.
	report, err := stranger.ImportPortableBundle(bundle)
	if err != nil {
		t.Fatalf("ImportPortableBundle: %v", err)
	}
	if !report.ImportedIdentity || report.ImportedSessions != 1 || report.ImportedChallenges != 1 {
		t.Fatalf("unexpected import report: %+v", report)
	}
	// Sovereignty invariant: Stranger MUST skip any TrustEdge claiming FromNodeID == "node-stranger"!
	if report.SkippedSelfTrustEdges != 1 {
		t.Fatalf("expected 1 skipped self-trust edge, got %d", report.SkippedSelfTrustEdges)
	}
	if edges := stranger.GetTrustEdgesBetween("node-stranger", "node-alice", ""); len(edges) != 0 {
		t.Fatalf("stranger's own trust toward alice must remain empty (0.0), got %+v", edges)
	}
	// Stranger CAN see Carol's evaluation and Critic's challenge!
	if edges := stranger.GetTrustEdgesBetween("node-carol", "node-alice", ""); len(edges) != 1 {
		t.Fatalf("expected carol's evaluation imported, got %d", len(edges))
	}
	if chs := stranger.GetChallengesByTarget("sess-alice-pub"); len(chs) != 1 {
		t.Fatalf("expected dispute challenge imported and indexed, got %d", len(chs))
	}
}

func TestNodeStore_PruneLocalCopiesWarnsUniqueMaterials(t *testing.T) {
	baseDir := t.TempDir()
	s, err := store.NewNodeStore(baseDir, "node-solo")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	now := time.Now().UTC()

	// Unique session (authored locally, no external replicas).
	_ = s.SaveSession(model.Session{
		SessionID:       "sess-unique",
		OriginSessionID: "sess-unique",
		DeclaredNodeID:  "node-solo",
		Title:           "Unreplicated Local Work",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-u1",
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	})
	// Replicated session (accepted by an external peer).
	_ = s.SaveSession(model.Session{
		SessionID:       "sess-replicated",
		OriginSessionID: "sess-replicated",
		DeclaredNodeID:  "node-solo",
		Title:           "Externally Accepted Work",
		Status:          model.SessionCompleted,
		StartedAt:       now,
		VersionHash:     "vh-r1",
		AcceptanceRecords: []model.AcceptanceRecord{{
			AcceptorNodeID:    "node-peer",
			TargetVersionHash: "vh-r1",
			CheckedScope:      "full",
			AcceptedAt:        now,
		}},
		PrivacyEnvelope: model.PrivacyEnvelope{Visibility: model.VisibilityPublic},
	})
	// Unique root project (only pinned by node-solo).
	_ = s.SaveRootProject(model.RootProject{
		ProjectID:       "proj-unique",
		OriginSessionID: "sess-unique",
		FounderNodeID:   "node-solo",
		Title:           "Solo Root Project",
		PinnedByNodeIDs: []string{"node-solo"},
	})

	warnings := s.CheckUniqueMaterials()
	if len(warnings) < 2 {
		t.Fatalf("expected >=2 unique material warnings, got %+v", warnings)
	}

	// Non-forced prune deletes replicated session, skips unique ones with warnings.
	res, err := s.PruneLocalCopies(store.PruneOptions{
		SessionIDs: []string{"sess-unique", "sess-replicated"},
		ProjectIDs: []string{"proj-unique"},
		Force:      false,
	})
	if err != nil {
		t.Fatalf("PruneLocalCopies: %v", err)
	}
	if len(res.PrunedSessions) != 1 || res.PrunedSessions[0] != "sess-replicated" {
		t.Fatalf("expected only sess-replicated pruned, got %+v", res.PrunedSessions)
	}
	if len(res.SkippedUnique) != 2 || len(res.Warnings) != 2 {
		t.Fatalf("expected 2 skipped unique items with warnings, got skipped=%v warnings=%v", res.SkippedUnique, res.Warnings)
	}
	if _, ok := s.GetSession("sess-unique"); !ok {
		t.Fatal("sess-unique should have been preserved when Force=false")
	}

	// Reopen from disk and confirm sess-replicated tombstone persisted!
	reopened, err := store.NewNodeStore(baseDir, "node-solo")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, ok := reopened.GetSession("sess-replicated"); ok {
		t.Fatal("sess-replicated should remain deleted after journal replay")
	}
	if _, ok := reopened.GetSession("sess-unique"); !ok {
		t.Fatal("sess-unique should still exist after journal replay")
	}
}

func TestNodeStore_ConcurrentSafety(t *testing.T) {
	s, err := store.NewNodeStore("", "node-concurrent")
	if err != nil {
		t.Fatalf("NewNodeStore: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "sess-c-" + string(rune('a'+idx))
			_ = s.SaveSession(model.Session{
				SessionID:       id,
				OriginSessionID: id,
				DeclaredNodeID:  "node-concurrent",
				Title:           "Concurrent",
				Status:          model.SessionActive,
				StartedAt:       time.Now().UTC(),
				VersionHash:     "vh-" + id,
			})
			_ = s.ListSessions()
		}(i)
	}
	wg.Wait()
	if len(s.ListSessions()) != 20 {
		t.Fatalf("expected 20 sessions, got %d", len(s.ListSessions()))
	}
}
