package screen

import (
	"strings"
	"testing"
	"time"

	"github.com/xrefft/attn-trust/internal/model"
	"github.com/xrefft/attn-trust/internal/quota"
)

func TestBilingualTokenizerAndVectorIndex(t *testing.T) {
	idx := NewVectorIndex()
	idx.Add("en-1", "Distributed cache invalidation fails under network partition")
	idx.Add("zh-1", "分布式缓存一致性方案在网络分区场景下存在失效风险")
	idx.Add("zh-2", "低视力用户在移动端表单中的高对比度无障碍操作困难")

	hitsZH := idx.Search("网络分区导致分布式缓存失效", 2)
	if len(hitsZH) == 0 || hitsZH[0].ID != "zh-1" {
		t.Fatalf("expected zh-1 top match for Chinese cache query, got %+v", hitsZH)
	}

	hitsEN := idx.Search("network partition cache invalidation", 2)
	if len(hitsEN) == 0 || hitsEN[0].ID != "en-1" {
		t.Fatalf("expected en-1 top match for English cache query, got %+v", hitsEN)
	}
}

func TestPolarityAnalyzerBilingual(t *testing.T) {
	posEN := AnalyzePolarity("Method X is safe, reliable, and works accurately in production.")
	negEN := AnalyzePolarity("Method X is unsafe and fails in production; counterexample proves it broken.")
	negatedPosEN := AnalyzePolarity("Method X is not safe and does not work in production.")

	if posEN.Polarity != PolarityPositive {
		t.Fatalf("expected positive EN, got %+v", posEN)
	}
	if negEN.Polarity != PolarityNegative || !AreOppositePolarity(posEN, negEN) {
		t.Fatalf("expected opposite EN polarity, got pos=%+v neg=%+v", posEN, negEN)
	}
	if negatedPosEN.Polarity != PolarityNegative || !AreOppositePolarity(posEN, negatedPosEN) {
		t.Fatalf("expected negated positive EN ('not safe') to be negative, got %+v", negatedPosEN)
	}

	posZH := AnalyzePolarity("方法X在分布式场景下安全可靠且有效，无风险。")
	negZH := AnalyzePolarity("方法X在分布式场景下不安全且失效，存在反例和风险，结论不成立。")
	if posZH.Polarity != PolarityPositive {
		t.Fatalf("expected positive ZH, got %+v", posZH)
	}
	if negZH.Polarity != PolarityNegative || !AreOppositePolarity(posZH, negZH) {
		t.Fatalf("expected opposite ZH polarity, got pos=%+v neg=%+v", posZH, negZH)
	}
}

func TestScreenAllSection13Cases(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	t.Run("Case7_NovelRelevant_And_Case4_PreserveContradiction_EN_and_ZH", func(t *testing.T) {
		eng := NewEngine("node-verifier", WithClock(func() time.Time { return now }))
		eng.AddTopic(model.Topic{
			TopicID:     "t-cache",
			Visibility:  model.VisibilityPublic,
			Title:       "Distributed Cache Consensus",
			Description: "distributed cache algorithms, safety, and failure modes 分布式缓存安全",
		})

		// Case 7: Novel relevant claim (English)
		origEN := model.PropagationMessage{
			MessageID:      "msg-en-orig",
			SenderNodeID:   "authority-1",
			OriginNodeID:   "authority-1",
			PayloadSummary: "Algorithm Alpha is safe and works reliably for distributed cache consensus.",
			PayloadBody:    "Our benchmarks show Algorithm Alpha is valid and stable under concurrent writes.",
		}
		res1 := eng.Screen(origEN, 0.9, false, "")
		if res1.Decision != model.ScreenAcceptNovel || !res1.EscalatedToDeepModel {
			t.Fatalf("expected ScreenAcceptNovel, got %+v", res1)
		}

		// Case 4 (English): Near-identical text with opposite conclusion MUST NEVER be merged!
		contraEN := model.PropagationMessage{
			MessageID:      "msg-en-contra",
			SenderNodeID:   "newcomer-1",
			OriginNodeID:   "newcomer-1",
			PayloadSummary: "Algorithm Alpha is unsafe and fails for distributed cache consensus.",
			PayloadBody:    "Counterexample: Algorithm Alpha is broken and invalid under concurrent writes.",
		}
		resContraEN := eng.Screen(contraEN, 0.0, false, "")
		if resContraEN.Decision != model.ScreenPreserveContradiction {
			t.Fatalf("expected ScreenPreserveContradiction (EN), got %+v", resContraEN)
		}
		if resContraEN.ContradictsID != "msg-en-orig" {
			t.Fatalf("expected ContradictsID=msg-en-orig, got %q", resContraEN.ContradictsID)
		}
		if !resContraEN.EscalatedToDeepModel || !strings.Contains(resContraEN.Rationale, "merge refused") {
			t.Fatalf("expected escalation and explicit diff rationale, got %+v", resContraEN)
		}
		// Ensure it was NOT merged into the original cluster.
		origCluster, ok := eng.GetCluster(res1.MatchedClusterID)
		if !ok {
			t.Fatalf("original cluster missing")
		}
		for _, memberID := range origCluster.MemberMessageIDs {
			if memberID == "msg-en-contra" {
				t.Fatalf("contradiction MUST NOT be merged into original cluster members")
			}
		}

		// Case 4 (Chinese): Near-identical Chinese text with opposite conclusion!
		origZH := model.PropagationMessage{
			MessageID:      "msg-zh-orig",
			SenderNodeID:   "authority-zh",
			OriginNodeID:   "authority-zh",
			PayloadSummary: "分片锁方案Beta在分布式缓存高并发写入下安全可靠且有效。",
			PayloadBody:    "测试表明分片锁方案Beta无风险，能够稳定通过所有一致性检查。",
		}
		resZH1 := eng.Screen(origZH, 0.85, false, "")
		if resZH1.Decision != model.ScreenAcceptNovel {
			t.Fatalf("expected ScreenAcceptNovel (ZH), got %+v", resZH1)
		}

		contraZH := model.PropagationMessage{
			MessageID:      "msg-zh-contra",
			SenderNodeID:   "newcomer-zh",
			OriginNodeID:   "newcomer-zh",
			PayloadSummary: "分片锁方案Beta在分布式缓存高并发写入下不安全且失效。",
			PayloadBody:    "反例表明分片锁方案Beta结论不成立，存在严重错误与数据损坏风险。",
		}
		resContraZH := eng.Screen(contraZH, 0.0, false, "")
		if resContraZH.Decision != model.ScreenPreserveContradiction || resContraZH.ContradictsID != "msg-zh-orig" {
			t.Fatalf("expected ScreenPreserveContradiction (ZH) against msg-zh-orig, got %+v", resContraZH)
		}
	})

	t.Run("Case1_SybilFlood_Case2_IndependentCluster_Case3_AppendDelta", func(t *testing.T) {
		eng := NewEngine("node-reader", WithClock(func() time.Time { return now }))

		base := model.PropagationMessage{
			MessageID:      "m-base",
			SenderNodeID:   "alice",
			OriginNodeID:   "alice",
			PayloadSummary: "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
			PayloadBody:    "Users report difficulty locating the submit button in bright sunlight on mobile checkout forms.",
		}
		r0 := eng.Screen(base, 0.6, false, "")
		if r0.Decision != model.ScreenAcceptNovel {
			t.Fatalf("expected ScreenAcceptNovel, got %+v", r0)
		}

		// Case 1: Sybil paraphrase flood (same origin / shared interest) -> dedup_sybil_cluster
		sybil := model.PropagationMessage{
			MessageID:       "m-sybil-1",
			SenderNodeID:    "sybil-bot-42",
			OriginNodeID:    "alice", // same single origin!
			OriginMessageID: "m-base",
			PayloadSummary:  "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
			PayloadBody:     "Difficulty locating the submit button on mobile checkout forms in sunlight.",
			Provenance: []model.ProvenanceHop{
				{NodeID: "sybil-bot-42", Role: model.ProvenanceRelay, SharedInterestWithTarget: true},
			},
		}
		rSybil := eng.Screen(sybil, 0.0, false, "")
		if rSybil.Decision != model.ScreenDedupSybilCluster {
			t.Fatalf("expected ScreenDedupSybilCluster, got %+v", rSybil)
		}
		if rSybil.EscalatedToDeepModel {
			t.Fatalf("Sybil duplicate should NOT escalate to deep model")
		}
		if rSybil.IndependentSourceCount != 1 {
			t.Fatalf("Sybil duplicate must NOT increment IndependentSourceCount; got %d", rSybil.IndependentSourceCount)
		}

		// Case 2: Independent real experience from a distinct principal -> cluster_independent
		indep := model.PropagationMessage{
			MessageID:      "m-indep-bob",
			SenderNodeID:   "bob",
			OriginNodeID:   "bob",
			PayloadSummary: "Low-vision users struggle with low-contrast buttons on mobile checkout forms.",
			PayloadBody:    "Our clinic also saw patients struggle locating the submit button on mobile checkout forms.",
		}
		rIndep := eng.Screen(indep, 0.5, false, "")
		if rIndep.Decision != model.ScreenClusterIndependent {
			t.Fatalf("expected ScreenClusterIndependent, got %+v", rIndep)
		}
		if rIndep.IndependentSourceCount != 2 {
			t.Fatalf("expected IndependentSourceCount=2, got %d", rIndep.IndependentSourceCount)
		}

		// Case 3: New failure case / concrete novel facts on existing topic -> append_delta
		delta := model.PropagationMessage{
			MessageID:      "m-delta-carol",
			SenderNodeID:   "carol",
			OriginNodeID:   "carol",
			PayloadSummary: "Mobile checkout forms low-contrast buttons also trigger screen-reader crash.",
			PayloadBody:    "New failure case: VoiceOver on iOS 18.2 hits error 502 and crash when zoomed to 400%.",
		}
		rDelta := eng.Screen(delta, 0.4, false, "")
		if rDelta.Decision != model.ScreenAppendDelta {
			t.Fatalf("expected ScreenAppendDelta, got %+v", rDelta)
		}
		if len(rDelta.DeltaFacts) == 0 || !rDelta.EscalatedToDeepModel {
			t.Fatalf("expected non-empty DeltaFacts and deep-model escalation, got %+v", rDelta)
		}
	})

	t.Run("Case5_TrustedRecommenderException", func(t *testing.T) {
		eng := NewEngine("node-frontend", WithClock(func() time.Time { return now }))
		eng.AddTopic(model.Topic{
			TopicID:     "t-ui",
			Visibility:  model.VisibilityPublic,
			Title:       "Frontend Accessibility",
			Description: "CSS contrast, ARIA landmarks, keyboard navigation",
		})

		outOfInterest := model.PropagationMessage{
			MessageID:      "m-quantum",
			SenderNodeID:   "trusted-mentor",
			OriginNodeID:   "researcher-q",
			PayloadSummary: "Post-quantum ML-KEM lattice key exchange parameter audit",
			PayloadBody:    "Side-channel timing audit of ML-KEM-768 polynomial multiplication in embedded firmware.",
		}

		// Without trusted recommender: NOT granted trusted exception, NOT escalated.
		rUntrusted := eng.Screen(outOfInterest, 0.0, false, "")
		if rUntrusted.Decision == model.ScreenTrustedException || rUntrusted.EscalatedToDeepModel {
			t.Fatalf("untrusted out-of-interest message should not get trusted exception or escalation: %+v", rUntrusted)
		}

		// With solemn recommendation from trusted peer: granted ScreenTrustedException!
		outOfInterest2 := outOfInterest
		outOfInterest2.MessageID = "m-quantum-2"
		outOfInterest2.PayloadSummary = "Zero-knowledge SNARK circuit soundness flaw in Groth16 verifier"
		outOfInterest2.PayloadBody = "Under-constrained witness allows forged proofs in Groth16 pairing checks."
		reason := "Directly affects the crypto library your frontend wallet depends on"
		rTrusted := eng.Screen(outOfInterest2, 0.85, true, reason)
		if rTrusted.Decision != model.ScreenTrustedException {
			t.Fatalf("expected ScreenTrustedException, got %+v", rTrusted)
		}
		if rTrusted.RecommendationReason != reason || !rTrusted.EscalatedToDeepModel {
			t.Fatalf("expected recommendation reason and escalation, got %+v", rTrusted)
		}
	})

	t.Run("Case6_BudgetExceededWithNewcomerReserve", func(t *testing.T) {
		cfg := model.QuotaConfig{
			MaxMessages:                10,
			MaxBytes:                   10000,
			ReceiverMaxIngressMessages: 3,
			ReceiverMaxIngressBytes:    10000,
		}
		// 2 general ingress slots + 1 newcomer reserve slot.
		rb, err := quota.NewReceiverBudget("node-guarded", cfg, 1, 2000, quota.WithReceiverClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewReceiverBudget failed: %v", err)
		}
		eng := NewEngine("node-guarded", WithReceiverBudget(rb), WithClock(func() time.Time { return now }))

		// Flood with 2 trusted/known peer messages -> exhausts general slots.
		for i := 0; i < 2; i++ {
			res := eng.Screen(model.PropagationMessage{
				MessageID:    "known-" + string(rune('1'+i)),
				SenderNodeID: "known-peer",
				PayloadBody:  "Regular update number " + string(rune('1'+i)) + " on distributed systems.",
				PayloadBytes: 100,
			}, 0.7, false, "")
			if res.Decision == model.ScreenRejectBudgetExceeded {
				t.Fatalf("known message %d unexpectedly rejected: %+v", i, res)
			}
		}

		// 3rd message from known peer MUST be rejected to preserve newcomer slot.
		rReject := eng.Screen(model.PropagationMessage{
			MessageID:    "known-3",
			SenderNodeID: "known-peer",
			PayloadBody:  "Third flood message from known peer.",
			PayloadBytes: 100,
		}, 0.7, false, "")
		if rReject.Decision != model.ScreenRejectBudgetExceeded {
			t.Fatalf("expected ScreenRejectBudgetExceeded for 3rd known message, got %+v", rReject)
		}

		// Zero-trust newcomer (senderTrust == 0.0) STILL gets admitted via newcomer reserve!
		rNewcomer := eng.Screen(model.PropagationMessage{
			MessageID:    "newcomer-warning",
			SenderNodeID: "brand-new-stranger",
			OriginNodeID: "brand-new-stranger",
			PayloadBody:  "Critical security advisory from first-time newcomer.",
			PayloadBytes: 100,
		}, 0.0, false, "")
		if rNewcomer.Decision == model.ScreenRejectBudgetExceeded {
			t.Fatalf("expected newcomer to be admitted via reserve slot, got %+v", rNewcomer)
		}
	})
}

func TestUnmergeClusterAndReplaceRepresentative(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	eng := NewEngine("node-c", WithClock(func() time.Time { return now }))

	r1 := eng.Screen(model.PropagationMessage{
		MessageID:    "m1",
		SenderNodeID: "alice",
		OriginNodeID: "alice",
		PayloadBody:  "Frontend form accessibility contrast issue on mobile checkout screens.",
	}, 0.5, false, "")
	r2 := eng.Screen(model.PropagationMessage{
		MessageID:    "m2",
		SenderNodeID: "bob",
		OriginNodeID: "bob",
		PayloadBody:  "Mobile checkout screens also show frontend form accessibility contrast issue.",
	}, 0.5, false, "")
	if r2.MatchedClusterID != r1.MatchedClusterID {
		t.Fatalf("expected m2 clustered with m1; r1=%+v r2=%+v", r1, r2)
	}

	// Replace representative from m1 to m2.
	if err := eng.ReplaceRepresentative(r1.MatchedClusterID, "m2"); err != nil {
		t.Fatalf("ReplaceRepresentative failed: %v", err)
	}
	c, ok := eng.GetCluster(r1.MatchedClusterID)
	if !ok || c.RepresentativeMsgID != "m2" {
		t.Fatalf("expected representative m2, got %+v", c)
	}

	// Unmerge m2 out of the cluster -> creates new standalone cluster and restores m1 as rep.
	newCluster, err := eng.UnmergeCluster(r1.MatchedClusterID, "m2")
	if err != nil {
		t.Fatalf("UnmergeCluster failed: %v", err)
	}
	if newCluster.RepresentativeMsgID != "m2" || len(newCluster.MemberMessageIDs) != 1 {
		t.Fatalf("unexpected unmerged cluster: %+v", newCluster)
	}
	origAfter, _ := eng.GetCluster(r1.MatchedClusterID)
	if origAfter.RepresentativeMsgID != "m1" || origAfter.IndependentSourceCount != 1 {
		t.Fatalf("expected original cluster restored to m1 with count 1, got %+v", origAfter)
	}
}

func TestCheckPrivateTopicLeak(t *testing.T) {
	eng := NewEngine("node-priv")
	eng.AddTopic(model.Topic{
		TopicID:     "pub-frontend",
		Visibility:  model.VisibilityPublic,
		Title:       "前端开发",
		Description: "React TypeScript 组件架构与性能优化",
		Tags:        []string{"frontend", "react"},
	})
	eng.AddTopic(model.Topic{
		TopicID:     "priv-low-vision",
		Visibility:  model.VisibilityPrivateLocal,
		Title:       "低视力用户的操作困难",
		Description: "研究低视力群体在屏幕阅读器和高对比度模式下的操作障碍 low-vision accessibility",
		Tags:        []string{"低视力", "low-vision", "屏幕阅读器"},
	})

	// 1. Public query that risks leaking the private Chinese topic.
	leakedZH, matchedZH, simZH := eng.CheckPrivateTopicLeak("推荐几个针对低视力用户的屏幕阅读器测试工具")
	if !leakedZH || matchedZH != "低视力用户的操作困难" || simZH <= 0 {
		t.Fatalf("expected Chinese private topic leak warning, got leaked=%v matched=%q sim=%.3f", leakedZH, matchedZH, simZH)
	}

	// 2. Public query that risks leaking the private English topic.
	leakedEN, matchedEN, simEN := eng.CheckPrivateTopicLeak("Can anyone recommend low-vision accessibility benchmarks?")
	if !leakedEN || matchedEN != "低视力用户的操作困难" || simEN <= 0 {
		t.Fatalf("expected English private topic leak warning, got leaked=%v matched=%q sim=%.3f", leakedEN, matchedEN, simEN)
	}

	// 3. Unrelated public query must NOT trigger a leak warning.
	leakedNone, _, _ := eng.CheckPrivateTopicLeak("React TypeScript build pipeline performance optimization")
	if leakedNone {
		t.Fatalf("expected no private topic leak for unrelated public query")
	}
}
