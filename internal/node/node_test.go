package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/trust"
)

// 1. Live Ed25519 challenge-response handshake between two real HTTP nodes,
//    plus rejection of tampered/unsigned P2P messages.
func TestLiveEd25519HandshakeAndSignatureEnforcement(t *testing.T) {
	mesh := NewMesh("")
	defer mesh.Close()

	alice, err := mesh.SpawnNode(Config{Name: "alice"})
	if err != nil {
		t.Fatalf("spawn alice: %v", err)
	}
	bob, err := mesh.SpawnNode(Config{Name: "bob"})
	if err != nil {
		t.Fatalf("spawn bob: %v", err)
	}

	if !alice.IsOnline() || !bob.IsOnline() {
		t.Fatalf("expected both nodes online")
	}
	if alice.Addr() == "" || bob.Addr() == "" || alice.Addr() == bob.Addr() {
		t.Fatalf("expected distinct listening HTTP addresses, got alice=%q bob=%q", alice.Addr(), bob.Addr())
	}

	// Live challenge-response handshake over real HTTP.
	bobID, err := alice.ConnectPeer(bob.Addr())
	if err != nil {
		t.Fatalf("alice ConnectPeer(bob): %v", err)
	}
	if bobID.NodeID != bob.ID() {
		t.Fatalf("expected bob ID %s, got %s", bob.ID(), bobID.NodeID)
	}
	peerInfo, ok := alice.GetPeer(bob.ID())
	if !ok || !peerInfo.Verified {
		t.Fatalf("expected verified peer entry for bob, got ok=%v verified=%v", ok, peerInfo.Verified)
	}

	// Verify /p2p/snapshot over real HTTP returns DetailedNodeSnapshot.
	resp, err := http.Get(bob.Addr() + "/p2p/snapshot")
	if err != nil {
		t.Fatalf("GET /p2p/snapshot: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /p2p/snapshot, got %d", resp.StatusCode)
	}
	var snap DetailedNodeSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snap.NodeID != bob.ID() || !snap.Online {
		t.Fatalf("unexpected snapshot: node_id=%s online=%v", snap.NodeID, snap.Online)
	}

	// Verify tampered message is rejected with 401 Unauthorized on /p2p/message.
	tampered := messageEnvelope{
		Message: model.PropagationMessage{
			MessageID:        "msg-tampered",
			Kind:             model.MsgOriginal,
			SenderNodeID:     alice.ID(),
			RecipientNodeIDs: []string{bob.ID()},
			OriginNodeID:     alice.ID(),
			PayloadSummary:   "forged summary",
			PayloadBody:      "forged body without valid signature",
			PayloadBytes:     64,
			CreatedAt:        time.Now().UTC(),
		},
		SenderIdentity: alice.Identity(),
	}
	raw, _ := json.Marshal(tampered)
	badResp, err := http.Post(bob.Addr()+"/p2p/message", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST tampered /p2p/message: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned/tampered message, got %d", badResp.StatusCode)
	}
}

// 2. Sender dual-cap quota enforcement over real HTTP (messages + bytes + draft
//    saving on overflow) AND responder quota deduction on /p2p/pull (Spec §13).
func TestSenderDualCapAndPullResponderQuota(t *testing.T) {
	mesh := NewMesh("")
	defer mesh.Close()

	// Alice has tight daily cap: max 3 messages, 1 reserved for corrections
	// -> at most 2 general messages, and max 4096 bytes total.
	alice, err := mesh.SpawnNode(Config{
		Name: "alice",
		QuotaConfig: model.QuotaConfig{
			MaxMessages:                 3,
			MaxBytes:                    4096,
			ReservedForCorrections:      1,
			ReservedBytesForCorrections: 512,
			ReceiverMaxIngressMessages:  50,
			ReceiverMaxIngressBytes:     65536,
		},
	})
	if err != nil {
		t.Fatalf("spawn alice: %v", err)
	}

	// Bob has tight daily cap of 1 message so we can prove /p2p/pull deducts
	// from Bob's own daily quota and rejects a 2nd pull with 429!
	bob, err := mesh.SpawnNode(Config{
		Name: "bob",
		QuotaConfig: model.QuotaConfig{
			MaxMessages:                 1,
			MaxBytes:                    8192,
			ReservedForCorrections:      0,
			ReservedBytesForCorrections: 0,
			ReceiverMaxIngressMessages:  50,
			ReceiverMaxIngressBytes:     65536,
		},
	})
	if err != nil {
		t.Fatalf("spawn bob: %v", err)
	}

	if err := mesh.Connect(alice, bob); err != nil {
		t.Fatalf("connect alice<->bob: %v", err)
	}

	// Add a private_local topic on Alice to verify leak warning detection.
	if err := alice.AddTopic(model.Topic{
		TopicID:     "priv-zero-day",
		Visibility:  model.VisibilityPrivateLocal,
		Kind:        model.TopicObservation,
		Title:       "Internal kernel memory leak exploit draft",
		Description: "Confidential audit notes",
		Tags:        []string{"kernel-leak-secret"},
	}); err != nil {
		t.Fatalf("add private topic: %v", err)
	}

	// Send 1st general message (includes private tag -> leak warning surfaced).
	msg1 := model.PropagationMessage{
		MessageID:      "m1",
		Kind:           model.MsgOriginal,
		TopicID:        "topic-systems",
		PayloadSummary: "Benchmarking kernel-leak-secret mitigation",
		PayloadBody:    "Initial experimental report on lock-free ring buffers.",
	}
	est := alice.EstimateSend(msg1, []string{bob.ID()})
	if !est.Allowed || est.EstimatedMessages != 1 {
		t.Fatalf("expected msg1 estimate allowed, got %+v", est)
	}
	outcomes1, err := alice.SendMessage(msg1, []string{bob.ID()})
	if err != nil {
		t.Fatalf("SendMessage m1: %v", err)
	}
	if len(outcomes1) != 1 || !outcomes1[0].Delivered || outcomes1[0].ScreenResult == nil {
		t.Fatalf("expected delivered outcome with screen result, got %+v", outcomes1)
	}
	if outcomes1[0].PrivacyLeakWarning == "" {
		t.Fatalf("expected private topic leak warning on msg1")
	}

	// Send 2nd general message (consumes last general slot).
	msg2 := model.PropagationMessage{
		MessageID:      "m2",
		Kind:           model.MsgOriginal,
		TopicID:        "topic-compilers",
		PayloadSummary: "SSA register allocation note",
		PayloadBody:    "Comparing linear scan vs graph coloring on ARM64.",
	}
	if _, err := alice.SendMessage(msg2, []string{bob.ID()}); err != nil {
		t.Fatalf("SendMessage m2: %v", err)
	}

	// Send 3rd general message -> MUST fail (last slot reserved for corrections)
	// and automatically save as a local draft!
	msg3 := model.PropagationMessage{
		MessageID:      "m3-overflow",
		Kind:           model.MsgOriginal,
		TopicID:        "topic-extra",
		PayloadSummary: "Third general message",
		PayloadBody:    "Should be blocked by correction reserve and saved as draft.",
	}
	if _, err := alice.SendMessage(msg3, []string{bob.ID()}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on 3rd general message, got %v", err)
	}
	drafts := alice.Ledger().ListDrafts()
	if len(drafts) != 1 || drafts[0].Message.MessageID != "m3-overflow" {
		t.Fatalf("expected overflow message saved as draft, got %+v", drafts)
	}

	// Now test /p2p/pull responder quota deduction (Spec §13)!
	sess, err := bob.PublishSession(model.Session{
		SessionID: "bob-sess-1",
		Title:     "Distributed consensus latency study",
		Summary:   "Measured tail latency across 3 regions.",
		Status:    model.SessionCompleted,
	})
	if err != nil {
		t.Fatalf("bob PublishSession: %v", err)
	}
	if sess.VersionHash == "" || !strings.HasPrefix(sess.VersionHash, "sha384:") {
		t.Fatalf("expected sha384 VersionHash, got %q", sess.VersionHash)
	}

	bobBefore := bob.Ledger().State()
	if bobBefore.MessagesSent != 0 {
		t.Fatalf("expected bob MessagesSent=0 before pull, got %d", bobBefore.MessagesSent)
	}

	// 1st pull succeeds and deducts 1 message + wire bytes from Bob's own quota!
	pulled, err := alice.PullSession(bob.ID(), "bob-sess-1")
	if err != nil {
		t.Fatalf("alice PullSession 1st time: %v", err)
	}
	if pulled.SessionID != "bob-sess-1" || pulled.VersionHash != sess.VersionHash {
		t.Fatalf("pulled session mismatch: %+v", pulled)
	}

	bobAfter := bob.Ledger().State()
	if bobAfter.MessagesSent != 1 || bobAfter.BytesSent <= 0 {
		t.Fatalf("expected bob responder quota deducted (MessagesSent=1, BytesSent>0), got %+v", bobAfter)
	}

	// 2nd pull MUST be rejected by Bob with 429 / ErrQuotaExceeded because Bob's
	// daily cap of 1 message is now exhausted!
	if _, err := alice.PullSession(bob.ID(), "bob-sess-1"); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on 2nd pull when responder quota exhausted, got %v", err)
	}
}

// 3. Zero-trust newcomer (0.0 trust) submits a signed Challenge; original author
//    refuses to store it (403 Forbidden), yet witness peers store it and a third
//    reader discovers and signature-verifies it via DiscoverChallenges!
func TestZeroTrustChallengeDiscoverableViaWitnesses(t *testing.T) {
	mesh := NewMesh("")
	defer mesh.Close()

	author, err := mesh.SpawnNode(Config{
		Name:                     "author",
		RefuseExternalChallenges: true, // author refuses to store external challenges!
	})
	if err != nil {
		t.Fatalf("spawn author: %v", err)
	}
	witness, err := mesh.SpawnNode(Config{Name: "witness"})
	if err != nil {
		t.Fatalf("spawn witness: %v", err)
	}
	newcomer, err := mesh.SpawnNode(Config{Name: "zero-trust-newcomer"})
	if err != nil {
		t.Fatalf("spawn newcomer: %v", err)
	}
	reader, err := mesh.SpawnNode(Config{Name: "reader"})
	if err != nil {
		t.Fatalf("spawn reader: %v", err)
	}

	if err := mesh.ConnectAll(); err != nil {
		t.Fatalf("ConnectAll: %v", err)
	}

	// Author publishes a session with a bold claim.
	sess, err := author.PublishSession(model.Session{
		SessionID: "sess-bold-claim",
		Title:     "10x faster matrix multiplication",
		Summary:   "Claims 10x speedup on all sparse workloads.",
		Status:    model.SessionCompleted,
		Claims: []model.Claim{{
			ID:        "claim-10x",
			Statement: "Our kernel achieves 10x speedup across all sparse densities.",
			Status:    model.ClaimAsserted,
			CreatedAt: time.Now().UTC(),
		}},
	})
	if err != nil {
		t.Fatalf("author PublishSession: %v", err)
	}

	// Confirm newcomer has 0.0 trust from everyone (zero initial trust).
	rep := reader.EvaluatePeer(newcomer.ID(), "topic-perf")
	if rep.DomainJudgmentScores["topic-perf"] != 0.0 {
		t.Fatalf("expected 0.0 initial trust for newcomer, got %+v", rep)
	}

	// Newcomer submits a signed challenge (with mandatory ReviewSessionID)
	// targeting both the author (who refuses) and the witness peer.
	ch, err := newcomer.SubmitChallenge(model.Challenge{
		ChallengeID:             "ch-counterexample-1",
		ChallengerTrustAtFiling: 0.0,
		ReviewSessionID:         "rev-sess-newcomer-1",
		TargetID:                sess.SessionID,
		TargetKind:              "session",
		TargetVersionHash:       sess.VersionHash,
		ChallengedPremise:       "Speedup collapses to 0.7x when density exceeds 15%",
		CheckedScope:            "Benchmarked densities 1%, 5%, 15%, 30% on RTX 4090",
		Evidence: []model.EvidenceItem{{
			ID:                "ev-bench-1",
			Kind:              "counterexample",
			Summary:           "Reproducible benchmark log showing 0.7x regression at 20% density",
			IndependentSource: true,
		}},
	}, []string{author.ID(), witness.ID()})
	if err != nil {
		t.Fatalf("newcomer SubmitChallenge: %v", err)
	}
	if ch.Signature == nil {
		t.Fatalf("expected signed challenge")
	}

	// Verify author actually refused to store it locally.
	if got := author.Store().GetChallengesByTarget(sess.SessionID); len(got) != 0 {
		t.Fatalf("expected author to have 0 stored challenges (refused), got %d", len(got))
	}

	// Verify witness stored it.
	if got := witness.Store().GetChallengesByTarget(sess.SessionID); len(got) != 1 {
		t.Fatalf("expected witness to store 1 challenge, got %d", len(got))
	}

	// Reader (even if newcomer goes offline!) discovers and verifies the challenge
	// via witness peers!
	if err := newcomer.Shutdown(); err != nil {
		t.Fatalf("newcomer shutdown: %v", err)
	}

	discovered := reader.DiscoverChallenges(sess.SessionID)
	if len(discovered) != 1 {
		t.Fatalf("expected reader to discover 1 verified challenge via witness, got %d", len(discovered))
	}
	if discovered[0].ChallengeID != "ch-counterexample-1" {
		t.Fatalf("unexpected discovered challenge ID: %s", discovered[0].ChallengeID)
	}
	if discovered[0].ChallengerTrustAtFiling != 0.0 {
		t.Fatalf("expected 0.0 trust preserved, got %.2f", discovered[0].ChallengerTrustAtFiling)
	}
}

// 4. Founder creates RootProject with signed OriginProof, shares to two
//    independent researchers, then founder calls Shutdown(). Both branches
//    verify OriginProof offline, fork independent ProjectBranches, and continue
//    research & cross-citation without founder!
func TestRootProjectSurvivesFounderShutdown(t *testing.T) {
	mesh := NewMesh("")
	defer mesh.Close()

	founder, err := mesh.SpawnNode(Config{Name: "founder"})
	if err != nil {
		t.Fatalf("spawn founder: %v", err)
	}
	branchA, err := mesh.SpawnNode(Config{Name: "researcher-a"})
	if err != nil {
		t.Fatalf("spawn researcher-a: %v", err)
	}
	branchB, err := mesh.SpawnNode(Config{Name: "researcher-b"})
	if err != nil {
		t.Fatalf("spawn researcher-b: %v", err)
	}

	if err := mesh.ConnectAll(); err != nil {
		t.Fatalf("ConnectAll: %v", err)
	}

	originSess, err := founder.PublishSession(model.Session{
		SessionID: "origin-sess-1",
		Title:     "Open verification protocol bootstrap",
		Summary:   "Initial design and open unsolved questions.",
		Status:    model.SessionCompleted,
	})
	if err != nil {
		t.Fatalf("founder PublishSession: %v", err)
	}

	rp, err := founder.CreateRootProject(model.RootProject{
		ProjectID:       "root-open-verify",
		OriginSessionID: originSess.SessionID,
		Title:           "Open Verification Protocol",
		Vision:          "Decentralized, founder-independent scientific verification",
		OpenQuestions: []string{
			"How to detect correlated foundation-model blind spots?",
			"How to sustain cold-topic verification without token gaming?",
		},
	})
	if err != nil {
		t.Fatalf("founder CreateRootProject: %v", err)
	}
	if rp.OriginProof.Signature.Value == "" {
		t.Fatalf("expected signed OriginProof")
	}

	// Share root project to both independent researchers before founder vanishes.
	if err := founder.ShareRootProject(rp.ProjectID, []string{branchA.ID(), branchB.ID()}); err != nil {
		t.Fatalf("founder ShareRootProject: %v", err)
	}

	// Founder shuts down permanently!
	founderAddr := founder.Addr()
	if err := founder.Shutdown(); err != nil {
		t.Fatalf("founder Shutdown: %v", err)
	}
	if founder.IsOnline() {
		t.Fatalf("expected founder offline after Shutdown")
	}
	if _, err := http.Get(founderAddr + "/p2p/identity"); err == nil {
		t.Fatalf("expected founder HTTP endpoint unreachable after Shutdown")
	}

	// Both independent researchers verify OriginProof completely offline from founder.
	for _, n := range []*Node{branchA, branchB} {
		ver, err := n.VerifyRootProjectOrigin(rp.ProjectID)
		if err != nil || !ver.Valid {
			t.Fatalf("%s VerifyRootProjectOrigin failed after founder shutdown: ver=%+v err=%v", n.Name(), ver, err)
		}
	}

	// Both fork independent branches and publish sessions without founder permission.
	sessA, err := branchA.PublishSession(model.Session{
		SessionID:       "sess-branch-a",
		OriginSessionID: originSess.SessionID,
		RootProjectID:   rp.ProjectID,
		Title:           "Branch A: Multi-model adversarial cross-check",
		Summary:         "Tests heterogeneous model ensembles against style bias.",
		Status:          model.SessionCompleted,
	})
	if err != nil {
		t.Fatalf("branchA PublishSession: %v", err)
	}
	bA, err := branchA.ForkRootProject(rp.ProjectID, model.ProjectBranch{
		BranchID:        "branch-a-hetero",
		SessionID:       sessA.SessionID,
		Title:           "Heterogeneous Ensemble Branch",
		InheritedWhat:   "Open questions & adversarial audit schema",
		ChangedWhat:     "Added cross-family model ensembles",
		ChangeRationale: "Mitigate homogeneous model blind spots",
	})
	if err != nil {
		t.Fatalf("branchA ForkRootProject: %v", err)
	}

	sessB, err := branchB.PublishSession(model.Session{
		SessionID:       "sess-branch-b",
		OriginSessionID: originSess.SessionID,
		RootProjectID:   rp.ProjectID,
		Title:           "Branch B: Cold-topic exploration reserve",
		Summary:         "Evaluates 15% newcomer reserve under Sybil load.",
		Status:          model.SessionCompleted,
	})
	if err != nil {
		t.Fatalf("branchB PublishSession: %v", err)
	}
	bB, err := branchB.ForkRootProject(rp.ProjectID, model.ProjectBranch{
		BranchID:        "branch-b-reserve",
		SessionID:       sessB.SessionID,
		Title:           "Cold-Topic Reserve Branch",
		InheritedWhat:   "Root vision & receiver ingress defense",
		ChangedWhat:     "Added per-peer newcomer slot cap",
		ChangeRationale: "Prevent single Sybil draining exploration reserve",
	})
	if err != nil {
		t.Fatalf("branchB ForkRootProject: %v", err)
	}

	if bA.MaintainerNodeID != branchA.ID() || bB.MaintainerNodeID != branchB.ID() {
		t.Fatalf("unexpected branch maintainers: A=%s B=%s", bA.MaintainerNodeID, bB.MaintainerNodeID)
	}

	// Branch A cites Branch B's work over real HTTP while founder remains offline.
	outcomes, err := branchA.SendMessage(model.PropagationMessage{
		MessageID:      "cite-b-from-a",
		Kind:           model.MsgCitation,
		CitationIntent: model.IntentVerify,
		ReferencedIDs:  []string{bB.BranchID, sessB.SessionID},
		PayloadSummary: "Cross-citing Branch B exploration reserve results",
		PayloadBody:    "Branch A independently verified Branch B's per-peer cap behavior.",
	}, []string{branchB.ID()})
	if err != nil {
		t.Fatalf("branchA cite branchB: %v", err)
	}
	if len(outcomes) != 1 || !outcomes[0].Delivered {
		t.Fatalf("expected citation delivered between independent branches, got %+v", outcomes)
	}
}

// 5. Trust betrayal triggers HandleBetrayal blast-radius suspension of direct &
//    transitive trust edges and non-investigation attention grants while
//    preserving investigation grants.
func TestTrustBetrayalBlastRadius(t *testing.T) {
	mesh := NewMesh("")
	defer mesh.Close()

	alice, err := mesh.SpawnNode(Config{Name: "alice"})
	if err != nil {
		t.Fatalf("spawn alice: %v", err)
	}
	betrayer, err := mesh.SpawnNode(Config{Name: "betrayer"})
	if err != nil {
		t.Fatalf("spawn betrayer: %v", err)
	}
	recommended, err := mesh.SpawnNode(Config{Name: "recommended-peer"})
	if err != nil {
		t.Fatalf("spawn recommended: %v", err)
	}

	if err := mesh.ConnectAll(); err != nil {
		t.Fatalf("ConnectAll: %v", err)
	}

	// Alice establishes high trust in betrayer on "security".
	if _, err := alice.TrustEngine().RecordFirstTrust(alice.ID(), betrayer.ID(), "security", trust.ContributionEvidence{
		EdgeID:            "edge-alice-betrayer",
		SessionID:         "sess-prior-good-work",
		VerifiedDirectly:  true,
		InitialTrustLevel: 0.85,
		Dimensions: model.TrustDimensions{
			Competence:        0.85,
			Honesty:           0.85,
			InterestAlignment: 0.80,
			DomainJudgment:    0.85,
			Helpfulness:       0.80,
			ComputeCapacity:   0.60,
		},
	}); err != nil {
		t.Fatalf("RecordFirstTrust betrayer: %v", err)
	}

	// Alice also holds a transitive trust edge to recommended-peer relying on
	// betrayer's provenance hop.
	if _, err := alice.TrustEngine().RecordFirstTrust(alice.ID(), recommended.ID(), "security", trust.ContributionEvidence{
		EdgeID:            "edge-alice-recommended",
		SessionID:         "sess-rec-1",
		VerifiedDirectly:  false,
		InitialTrustLevel: 0.55,
		Dimensions: model.TrustDimensions{
			Competence:     0.60,
			Honesty:        0.60,
			DomainJudgment: 0.55,
		},
		Provenance: []model.ProvenanceHop{
			{NodeID: recommended.ID(), Role: model.ProvenanceOrigin, VerifiedOriginal: true, Timestamp: time.Now().UTC()},
			{NodeID: betrayer.ID(), Role: model.ProvenanceRecommender, VerifiedOriginal: false, Timestamp: time.Now().UTC()},
		},
	}); err != nil {
		t.Fatalf("RecordFirstTrust recommended: %v", err)
	}

	// Betrayer requests an active compute/collaboration AttentionGrant over real HTTP.
	collabGrant, err := betrayer.RequestAttention(alice.ID(), trust.GrantRequest{
		GrantID:             "grant-betrayer-collab",
		TopicScope:          "security",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession, model.CapAllocateCompute},
		Purpose:             model.PurposeCollaborate,
		CountsAsEndorsement: true,
		Budget:              model.ResourceAllocation{GPUSeconds: 10, Tokens: 1000},
	})
	if err != nil {
		t.Fatalf("betrayer RequestAttention: %v", err)
	}
	if collabGrant.Revoked {
		t.Fatalf("expected collabGrant active before betrayal")
	}

	// Alice also opens an investigation grant to inspect betrayer's suspicious activity
	// (must NEVER count as endorsement and must NOT be suspended by HandleBetrayal).
	invGrant, err := alice.GrantAttention(trust.GrantRequest{
		GrantID:             "grant-investigate-betrayer",
		GranteeNodeID:       betrayer.ID(),
		TopicScope:          "security",
		Capabilities:        []model.AttentionCapability{model.CapReadFullSession},
		Purpose:             model.PurposeInvestigateRisk,
		CountsAsEndorsement: false,
		Budget:              model.ResourceAllocation{Tokens: 500},
	})
	if err != nil {
		t.Fatalf("alice GrantAttention investigate: %v", err)
	}

	// Betrayal detected -> Alice runs HandleBetrayal!
	report := alice.HandleBetrayal(betrayer.ID())
	if report.BetrayerNodeID != betrayer.ID() {
		t.Fatalf("unexpected betrayer ID in report: %s", report.BetrayerNodeID)
	}
	if len(report.SuspendedTrustEdges) != 2 {
		t.Fatalf("expected 2 suspended trust edges (direct + transitive), got %v", report.SuspendedTrustEdges)
	}
	if len(report.SuspendedAttentionGrants) != 1 || report.SuspendedAttentionGrants[0] != collabGrant.GrantID {
		t.Fatalf("expected only collab grant suspended, got %v", report.SuspendedAttentionGrants)
	}
	if len(report.ReAuditItems) == 0 {
		t.Fatalf("expected actionable ReAuditItems in blast-radius report")
	}

	// Verify trust in betrayer immediately dropped back to 0.0 and investigation
	// grant remains active.
	afterEval := alice.EvaluatePeer(betrayer.ID(), "security")
	if afterEval.DomainJudgmentScores["security"] != 0.0 {
		t.Fatalf("expected betrayer trust suspended to 0.0, got %+v", afterEval)
	}
	storedInv, ok := alice.Store().GetAttentionGrant(invGrant.GrantID)
	if !ok || storedInv.Revoked {
		t.Fatalf("expected investigation grant preserved (not revoked), got ok=%v revoked=%v", ok, storedInv.Revoked)
	}
}
