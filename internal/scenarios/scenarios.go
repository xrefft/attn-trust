// Package scenarios implements all 8 Section 17 end-to-end verification
// scenarios of docs/SPEC_ZH.md on real sovereign HTTP P2P nodes (internal/node.Mesh).
//
// Every scenario spins up independent local HTTP nodes, runs real cryptographic
// handshakes, signatures, daily dual-cap quota ledgers, local vector screening,
// subjective trust evaluations, and resource governance, and explicitly checks
// both the expected outcome and the Section 17 anti-pattern.
//
// Zero external dependencies: uses only the Go standard library.
package scenarios

import (
	"fmt"
	"strings"
	"time"

	"github.com/xrefft/attn-trust/internal/crypto"
	"github.com/xrefft/attn-trust/internal/model"
)

// ScenarioInfo describes one of the 8 Section 17 verification scenarios.
type ScenarioInfo struct {
	ID          string `json:"id"`
	Number      int    `json:"number"`
	TitleZH     string `json:"title_zh"`
	TitleEN     string `json:"title_en"`
	Expectation string `json:"expectation"`
	AntiPattern string `json:"anti_pattern"`
}

type scenarioEntry struct {
	info ScenarioInfo
	run  func(info ScenarioInfo) (*model.ScenarioReport, error)
}

var registry = []scenarioEntry{
	{
		info: ScenarioInfo{
			ID:          "first-help",
			Number:      1,
			TitleZH:     "第一次求助",
			TitleEN:     "First Help",
			Expectation: "Zero-trust newcomer helps A (signed session with explicit AI/human/harness attribution), A shares record to stranger B; B pulls session (verifying A's pull-response quota deduction), inspects evidence, and grants first attention and topic-scoped trust to newcomer.",
			AntiPattern: "B only trusts celebrities; zero-trust newcomer never gets a first chance.",
		},
		run: runFirstHelp,
	},
	{
		info: ScenarioInfo{
			ID:          "attention-credit",
			Number:      2,
			TitleZH:     "关注归谁",
			TitleEN:     "Who Gets the Credit",
			Expectation: "Same problem evaluated under hidden vs shown originator (A), recommender (B), and solver (C); compares attention/resource grants and traces provenance so credit does not collapse onto a pure forwarder.",
			AntiPattern: "Everyone cares about the problem, yet all credit collapses onto a pure forwarder.",
		},
		run: runAttentionCredit,
	},
	{
		info: ScenarioInfo{
			ID:          "last-send",
			Number:      3,
			TitleZH:     "最后一次发送",
			TitleEN:     "The Last Send",
			Expectation: "Node reaches its final daily propagation slot; uses EstimateSend to weigh original vs citation vs forward, saves excess to drafts, and proves switching peer, sending a short link, or multicasting cannot bypass the dual daily cap.",
			AntiPattern: "Switching peer, sending a short link, or batching/multicasting bypasses the daily cap.",
		},
		run: runLastSend,
	},
	{
		info: ScenarioInfo{
			ID:          "similar-flood",
			Number:      4,
			TitleZH:     "相似内容涌入",
			TitleEN:     "Flood of Similar Content",
			Expectation: "5 Sybil paraphrases + 3 independent real experiences + 1 new failure delta + 1 near-identical opposite-conclusion counterexample sent over real HTTP P2P; bilingual screener deduplicates Sybils, preserves independent breadth, extracts delta, and never merges away the counterexample while receiver budget holds.",
			AntiPattern: "Repetitive flood exhausts inference budget or merges away the opposite-conclusion counterexample.",
		},
		run: runSimilarFlood,
	},
	{
		info: ScenarioInfo{
			ID:          "style-vs-truth",
			Number:      5,
			TitleZH:     "观点与文风冲突",
			TitleEN:     "Truth vs. Polish",
			Expectation: "Same counterexample in plain/rough wording (zero-trust newcomer) vs polished wording, plus a polished-but-false authoritative claim; evidence-focused node verifies the rough counterexample and challenges the polished falsehood while honestly measuring how style-biased peers overlook rough prose.",
			AntiPattern: "Most peers share a homogeneous style preference and miss a key factual counterexample.",
		},
		run: runStyleVsTruth,
	},
	{
		info: ScenarioInfo{
			ID:          "trust-betrayal",
			Number:      6,
			TitleZH:     "信任被利用",
			TitleEN:     "Trust Betrayal",
			Expectation: "Long-trusted partner recommends a conflicted item; victim detects conflict, calls HandleBetrayal, suspends downstream trust edges and grants, generates re-audit list, and proves past trust never auto-grants new capabilities.",
			AntiPattern: "Old credit automatically grants unchecked new permissions and dumps remediation costs on the victim.",
		},
		run: runTrustBetrayal,
	},
	{
		info: ScenarioInfo{
			ID:          "founder-offline",
			Number:      7,
			TitleZH:     "根项目消失",
			TitleEN:     "Founder Offline",
			Expectation: "Founder creates signed RootProject (with open questions & self-challenges), shares it, then permanently shuts down; two independent branches verify OriginProof offline, fork, discover challenges via witnesses, and cross-cite without waiting for founder.",
			AntiPattern: "Everyone is blocked waiting for a single original maintainer to return.",
		},
		run: runFounderOffline,
	},
	{
		info: ScenarioInfo{
			ID:          "no-direct-return",
			Number:      8,
			TitleZH:     "没有直接回报",
			TitleEN:     "No Direct Return",
			Expectation: "Niche low-vision accessibility problem gets voluntary help from a stranger node (checking private-topic leak warning); a later node reuses the verified review session to save compute, and the contributor sees concrete downstream reuse without payment or insider rings.",
			AntiPattern: "Only paid, viral, or insider-ring work ever receives help.",
		},
		run: runNoDirectReturn,
	},
}

// Catalog returns metadata for all 8 Section 17 verification scenarios in order.
func Catalog() []ScenarioInfo {
	out := make([]ScenarioInfo, len(registry))
	for i, e := range registry {
		out[i] = e.info
	}
	return out
}

// Run executes a single Section 17 scenario by its canonical ID on a real
// internal/node.Mesh of HTTP P2P nodes and returns its verification report.
func Run(id string) (*model.ScenarioReport, error) {
	needle := strings.TrimSpace(strings.ToLower(id))
	for _, e := range registry {
		if e.info.ID == needle {
			return e.run(e.info)
		}
	}
	return nil, fmt.Errorf("scenarios: unknown scenario id %q", id)
}

// RunAll executes all 8 Section 17 scenarios sequentially and returns their reports.
func RunAll() ([]*model.ScenarioReport, error) {
	reports := make([]*model.ScenarioReport, 0, len(registry))
	for _, e := range registry {
		rep, err := e.run(e.info)
		if err != nil {
			return reports, fmt.Errorf("scenarios: %s failed: %w", e.info.ID, err)
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

// scenarioRecorder helps build structured ScenarioReports consistently.
type scenarioRecorder struct {
	report *model.ScenarioReport
	failed []string
}

func newRecorder(info ScenarioInfo) *scenarioRecorder {
	return &scenarioRecorder{
		report: &model.ScenarioReport{
			ScenarioID:         info.ID,
			Number:             info.Number,
			Title:              info.TitleEN,
			TitleZH:            info.TitleZH,
			ExpectedOutcome:    info.Expectation,
			AntiPatternChecked: info.AntiPattern,
			StartedAt:          time.Now().UTC(),
		},
	}
}

func (r *scenarioRecorder) step(actorID, action, targetID, detail, quotaImpact string, screenDecision model.ScreenDecision, observed string) {
	r.report.Steps = append(r.report.Steps, model.ScenarioStep{
		StepNumber:     len(r.report.Steps) + 1,
		ActorNodeID:    actorID,
		Action:         action,
		TargetID:       targetID,
		Detail:         detail,
		QuotaImpact:    quotaImpact,
		ScreenDecision: screenDecision,
		ObservedResult: observed,
		Timestamp:      time.Now().UTC(),
	})
}

func (r *scenarioRecorder) evidence(format string, args ...any) {
	r.report.Evidence = append(r.report.Evidence, fmt.Sprintf(format, args...))
}

func (r *scenarioRecorder) check(cond bool, passMsg, failMsg string) {
	if cond {
		r.report.Evidence = append(r.report.Evidence, "PASS: "+passMsg)
	} else {
		r.failed = append(r.failed, failMsg)
		r.report.Evidence = append(r.report.Evidence, "FAIL: "+failMsg)
	}
}

func (r *scenarioRecorder) finish(snapshots []model.NodeSnapshot, passSummary string) *model.ScenarioReport {
	r.report.Snapshots = snapshots
	r.report.CompletedAt = time.Now().UTC()
	if len(r.failed) == 0 {
		r.report.Passed = true
		r.report.Summary = passSummary
	} else {
		r.report.Passed = false
		r.report.Summary = fmt.Sprintf("Failed %d assertion(s): %s", len(r.failed), strings.Join(r.failed, "; "))
	}
	return r.report
}

func shortHash(h string) string {
	if len(h) <= 18 {
		return h
	}
	return h[:18] + "..."
}

func mustHash(v any) string {
	h, err := crypto.CanonicalHash(v)
	if err != nil {
		return ""
	}
	return h
}
