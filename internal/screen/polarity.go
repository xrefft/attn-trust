package screen

import (
	"sort"
	"strings"
	"unicode"
)

// Polarity classifies the directional conclusion of a claim.
type Polarity string

const (
	PolarityPositive Polarity = "positive"
	PolarityNegative Polarity = "negative"
	PolarityNeutral  Polarity = "neutral"
)

// PolarityProfile summarizes detected English and Chinese polarity/negation cues.
type PolarityProfile struct {
	Polarity      Polarity `json:"polarity"`
	PositiveCues  []string `json:"positive_cues,omitempty"`
	NegativeCues  []string `json:"negative_cues,omitempty"`
	HasRefutation bool     `json:"has_refutation"`
}

// English negation words that invert a following positive word (e.g. "not safe").
var enNegators = map[string]struct{}{
	"not": {}, "no": {}, "never": {}, "cannot": {}, "can't": {}, "cant": {},
	"won't": {}, "wont": {}, "doesn't": {}, "doesnt": {}, "don't": {}, "dont": {},
	"isn't": {}, "isnt": {}, "aren't": {}, "arent": {}, "wasn't": {}, "wasnt": {},
	"without": {}, "neither": {}, "nor": {}, "hardly": {}, "barely": {},
}

// English negative / failure / refutation cues.
var enNegativeCues = map[string]struct{}{
	"fail": {}, "fails": {}, "failed": {}, "failing": {}, "failure": {}, "failures": {},
	"false": {}, "broken": {}, "unsafe": {}, "invalid": {}, "wrong": {}, "incorrect": {},
	"unreliable": {}, "harmful": {}, "risk": {}, "risky": {}, "danger": {}, "dangerous": {},
	"vulnerable": {}, "vulnerability": {}, "flaw": {}, "flawed": {}, "bug": {}, "buggy": {},
	"crash": {}, "crashes": {}, "crashed": {}, "corrupt": {}, "corrupted": {}, "corruption": {},
	"refute": {}, "refuted": {}, "refutes": {}, "disprove": {}, "disproved": {},
	"counterexample": {}, "contradict": {}, "contradicts": {}, "contradiction": {},
	"however": {}, "reject": {}, "rejected": {}, "insecure": {}, "ineffective": {},
	"leak": {}, "leaks": {}, "leaking": {}, "fails_to": {}, "dispute": {}, "disputed": {},
}

// English refutation-specific cues (strong indicator of counter-claim).
var enRefutationCues = map[string]struct{}{
	"counterexample": {}, "refute": {}, "refuted": {}, "refutes": {},
	"disprove": {}, "disproved": {}, "contradict": {}, "contradicts": {},
	"false": {}, "however": {}, "not": {}, "fail": {}, "fails": {}, "failed": {},
	"unsafe": {}, "broken": {}, "invalid": {}, "wrong": {},
}

// English positive / affirmative cues.
var enPositiveCues = map[string]struct{}{
	"safe": {}, "works": {}, "working": {}, "valid": {}, "true": {}, "correct": {},
	"reliable": {}, "reliably": {}, "secure": {}, "verified": {}, "proven": {},
	"succeed": {}, "succeeds": {}, "succeeded": {}, "success": {}, "passes": {}, "passed": {},
	"effective": {}, "recommended": {}, "sound": {}, "accurate": {}, "robust": {},
	"optimal": {}, "stable": {}, "harmless": {}, "trustworthy": {}, "works_well": {},
}

// Chinese cues ordered longest-first so negated phrases (e.g. "不安全", "无风险")
// are matched and masked before shorter substrings ("安全", "风险").
type zhCue struct {
	phrase     string
	positive   bool
	refutation bool
}

var zhCues = []zhCue{
	// Longer positive exceptions (double negation / absence of risk)
	{phrase: "无风险", positive: true},
	{phrase: "没有风险", positive: true},
	{phrase: "没有问题", positive: true},
	{phrase: "没有缺陷", positive: true},
	{phrase: "正常工作", positive: true},
	{phrase: "完全安全", positive: true},
	{phrase: "安全可靠", positive: true},
	{phrase: "已验证", positive: true},
	// Longer negative / refutation phrases
	{phrase: "相反结论", positive: false, refutation: true},
	{phrase: "存在漏洞", positive: false, refutation: true},
	{phrase: "存在风险", positive: false, refutation: true},
	{phrase: "存在缺陷", positive: false, refutation: true},
	{phrase: "不成立", positive: false, refutation: true},
	{phrase: "不安全", positive: false, refutation: true},
	{phrase: "不可靠", positive: false, refutation: true},
	{phrase: "不准确", positive: false, refutation: true},
	{phrase: "不推荐", positive: false, refutation: true},
	{phrase: "不工作", positive: false, refutation: true},
	{phrase: "不可用", positive: false, refutation: true},
	{phrase: "不稳定", positive: false, refutation: true},
	{phrase: "不正确", positive: false, refutation: true},
	{phrase: "不可行", positive: false, refutation: true},
	{phrase: "失效", positive: false, refutation: true},
	{phrase: "错误", positive: false, refutation: true},
	{phrase: "反例", positive: false, refutation: true},
	{phrase: "无法", positive: false, refutation: true},
	{phrase: "相反", positive: false, refutation: true},
	{phrase: "风险", positive: false, refutation: true},
	{phrase: "失败", positive: false, refutation: true},
	{phrase: "无效", positive: false, refutation: true},
	{phrase: "漏洞", positive: false, refutation: true},
	{phrase: "崩溃", positive: false, refutation: true},
	{phrase: "虚假", positive: false, refutation: true},
	{phrase: "推翻", positive: false, refutation: true},
	{phrase: "证伪", positive: false, refutation: true},
	{phrase: "否定", positive: false, refutation: true},
	{phrase: "不能", positive: false, refutation: true},
	{phrase: "不行", positive: false, refutation: true},
	{phrase: "并非", positive: false, refutation: true},
	{phrase: "不是", positive: false, refutation: true},
	{phrase: "有害", positive: false, refutation: true},
	{phrase: "缺陷", positive: false, refutation: true},
	{phrase: "危险", positive: false, refutation: true},
	{phrase: "报错", positive: false, refutation: true},
	{phrase: "然而", positive: false, refutation: true},
	// Positive Chinese phrases
	{phrase: "有效", positive: true},
	{phrase: "成立", positive: true},
	{phrase: "安全", positive: true},
	{phrase: "可靠", positive: true},
	{phrase: "正确", positive: true},
	{phrase: "成功", positive: true},
	{phrase: "通过", positive: true},
	{phrase: "可行", positive: true},
	{phrase: "推荐", positive: true},
	{phrase: "稳定", positive: true},
	{phrase: "准确", positive: true},
}

// Failure / new-case cues used by ExtractDeltaFacts to recognize when an
// incoming message adds a concrete new failure case or reproduction detail.
var deltaFailureCues = []string{
	"crash", "oom", "timeout", "deadlock", "regression", "overflow",
	"edge case", "edge-case", "reproduction", "reproduce", "race condition",
	"memory leak", "panic", "exception", "stack trace", "latency spike",
	"failure case", "fails when", "error", "502", "500", "404", "segfault",
	"崩溃", "超时", "死锁", "内存溢出", "失败案例", "新案例", "边界条件",
	"复现", "报错", "异常", "竞态", "回归", "闪退", "触发",
}

// AnalyzePolarity inspects English and Chinese text to determine its claim
// polarity (positive, negative, or neutral) and the exact cues that triggered it.
func AnalyzePolarity(text string) PolarityProfile {
	posSet := make(map[string]struct{})
	negSet := make(map[string]struct{})
	hasRefutation := false

	// 1. Scan Chinese cues longest-first, masking matched regions to prevent
	// "不安全" from also triggering "安全" or "无风险" from triggering "风险".
	masked := text
	for _, c := range zhCues {
		if strings.Contains(masked, c.phrase) {
			if c.positive {
				posSet[c.phrase] = struct{}{}
			} else {
				negSet[c.phrase] = struct{}{}
				if c.refutation {
					hasRefutation = true
				}
			}
			masked = strings.ReplaceAll(masked, c.phrase, " ")
		}
	}

	// 2. Scan English word sequence with local negation-window awareness.
	words := extractEnglishWords(strings.ToLower(text))
	negWindow := 0
	for _, w := range words {
		if _, isNeg := enNegators[w]; isNeg {
			negSet[w] = struct{}{}
			if _, isRef := enRefutationCues[w]; isRef {
				hasRefutation = true
			}
			negWindow = 3 // negator flips positive cues within next 3 words
			continue
		}

		if _, isNegCue := enNegativeCues[w]; isNegCue {
			if negWindow > 0 && (w == "risk" || w == "failure" || w == "flaw" || w == "bug" || w == "crash") {
				// Double negation like "no risk" or "without failure" -> positive!
				posSet["no_"+w] = struct{}{}
				delete(negSet, "no")
				delete(negSet, "without")
			} else {
				negSet[w] = struct{}{}
				if _, isRef := enRefutationCues[w]; isRef {
					hasRefutation = true
				}
			}
			if negWindow > 0 {
				negWindow--
			}
			continue
		}

		if _, isPosCue := enPositiveCues[w]; isPosCue {
			if negWindow > 0 {
				// Negated positive (e.g. "not safe", "does not work") -> negative!
				negSet["not_"+w] = struct{}{}
				hasRefutation = true
			} else {
				posSet[w] = struct{}{}
			}
			if negWindow > 0 {
				negWindow--
			}
			continue
		}

		if negWindow > 0 {
			negWindow--
		}
	}

	posList := sortedKeys(posSet)
	negList := sortedKeys(negSet)

	pol := PolarityNeutral
	switch {
	case len(negList) > len(posList):
		pol = PolarityNegative
	case len(posList) > len(negList):
		pol = PolarityPositive
	case len(negList) > 0 && hasRefutation:
		// Tie-break toward negative when explicit refutation/counterexample is present.
		pol = PolarityNegative
	}

	return PolarityProfile{
		Polarity:      pol,
		PositiveCues:  posList,
		NegativeCues:  negList,
		HasRefutation: hasRefutation,
	}
}

// AreOppositePolarity returns true when two claims express opposing conclusions
// and therefore MUST NOT be merged into the same cluster (Spec §13 Case 4).
func AreOppositePolarity(a, b PolarityProfile) bool {
	if (a.Polarity == PolarityPositive && b.Polarity == PolarityNegative) ||
		(a.Polarity == PolarityNegative && b.Polarity == PolarityPositive) {
		return true
	}
	// Also guard when one is neutral/factual and the other explicitly refutes it.
	if a.Polarity == PolarityNeutral && b.Polarity == PolarityNegative && b.HasRefutation && len(b.NegativeCues) >= 2 {
		return true
	}
	if b.Polarity == PolarityNeutral && a.Polarity == PolarityNegative && a.HasRefutation && len(a.NegativeCues) >= 2 {
		return true
	}
	return false
}

// StripPolarityCues removes polarity and negation words/phrases from text so
// two opposing statements about the exact same subject still show high core
// topic similarity.
func StripPolarityCues(text string) string {
	s := text
	for _, c := range zhCues {
		s = strings.ReplaceAll(s, c.phrase, " ")
	}
	words := strings.Fields(s)
	kept := make([]string, 0, len(words))
	for _, w := range words {
		clean := strings.TrimFunc(strings.ToLower(w), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '\''
		})
		if _, ok := enNegators[clean]; ok {
			continue
		}
		if _, ok := enNegativeCues[clean]; ok {
			continue
		}
		if _, ok := enPositiveCues[clean]; ok {
			continue
		}
		kept = append(kept, w)
	}
	return strings.Join(kept, " ")
}

// ExtractDeltaFacts identifies concrete new facts, failure cases, or numeric
// evidence present in incomingText that are absent from existingClusterText.
// Returns the extracted delta snippets, the novel token ratio [0,1], and
// whether a new failure/reproduction cue was introduced.
func ExtractDeltaFacts(incomingText, existingClusterText string) (facts []string, novelRatio float64, hasNewFailureCue bool) {
	existingTokens := make(map[string]struct{})
	for _, tok := range Tokenize(existingClusterText) {
		existingTokens[tok] = struct{}{}
	}

	inTokens := Tokenize(incomingText)
	if len(inTokens) == 0 {
		return nil, 0, false
	}

	novelCount := 0
	novelNumericOrCode := make([]string, 0)
	seenNovel := make(map[string]struct{})
	for _, tok := range inTokens {
		if _, ok := existingTokens[tok]; !ok {
			novelCount++
			if containsDigit(tok) {
				if _, dup := seenNovel[tok]; !dup {
					seenNovel[tok] = struct{}{}
					novelNumericOrCode = append(novelNumericOrCode, tok)
				}
			}
		}
	}
	novelRatio = float64(novelCount) / float64(len(inTokens))

	inLower := strings.ToLower(incomingText)
	exLower := strings.ToLower(existingClusterText)
	matchedCues := make([]string, 0)
	for _, cue := range deltaFailureCues {
		if strings.Contains(inLower, cue) && !strings.Contains(exLower, cue) {
			hasNewFailureCue = true
			matchedCues = append(matchedCues, cue)
		}
	}

	// Split incoming text into clauses/sentences and surface those containing
	// genuinely new information.
	clauses := splitClauses(incomingText)
	for _, cl := range clauses {
		clTokens := Tokenize(cl)
		if len(clTokens) == 0 {
			continue
		}
		clNovel := 0
		for _, tok := range clTokens {
			if _, ok := existingTokens[tok]; !ok {
				clNovel++
			}
		}
		clRatio := float64(clNovel) / float64(len(clTokens))
		clLower := strings.ToLower(cl)
		clHasCue := false
		for _, cue := range matchedCues {
			if strings.Contains(clLower, cue) {
				clHasCue = true
				break
			}
		}
		if clHasCue || clRatio >= 0.45 {
			facts = append(facts, strings.TrimSpace(cl))
		}
	}

	if len(facts) == 0 && (hasNewFailureCue || len(novelNumericOrCode) > 0) {
		facts = append(facts, strings.TrimSpace(incomingText))
	}
	return facts, novelRatio, hasNewFailureCue
}

func extractEnglishWords(lower string) []string {
	runes := []rune(lower)
	var words []string
	i := 0
	for i < len(runes) {
		if isWordRune(runes[i]) {
			start := i
			for i < len(runes) {
				if isWordRune(runes[i]) {
					i++
					continue
				}
				if runes[i] == '\'' && i+1 < len(runes) && isWordRune(runes[i+1]) {
					i++
					continue
				}
				break
			}
			words = append(words, string(runes[start:i]))
			continue
		}
		i++
	}
	return words
}

func splitClauses(text string) []string {
	seps := func(r rune) bool {
		switch r {
		case '.', '!', '?', ';', '\n', '。', '！', '？', '；':
			return true
		default:
			return false
		}
	}
	raw := strings.FieldsFunc(text, seps)
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func containsDigit(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
