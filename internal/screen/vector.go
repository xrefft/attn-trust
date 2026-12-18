// Package screen implements a local per-node bilingual (English + Chinese)
// vector pre-screening engine using pure Go TF-IDF cosine similarity, claim
// polarity/negation analysis, principal-independence clustering, and private
// topic leak detection (per docs/SPEC_ZH.md Sections 11 and 13).
//
// Zero external dependencies and zero external LLM/API calls required.
package screen

import (
	"math"
	"sort"
	"strings"
	"unicode"
)

// englishStopwords excludes pure grammatical glue words while deliberately
// PRESERVING all negation, contrast, and polarity words (not, no, never,
// however, but, fail, false, unsafe, etc.).
var englishStopwords = map[string]struct{}{
	"a": {}, "an": {}, "the": {}, "and": {}, "or": {}, "of": {}, "to": {},
	"in": {}, "for": {}, "on": {}, "with": {}, "that": {}, "this": {},
	"is": {}, "are": {}, "was": {}, "were": {}, "be": {}, "been": {},
	"being": {}, "it": {}, "its": {}, "as": {}, "at": {}, "by": {},
	"from": {}, "about": {}, "into": {}, "over": {}, "after": {},
	"under": {}, "we": {}, "they": {}, "he": {}, "she": {}, "you": {},
	"i": {}, "our": {}, "their": {}, "your": {}, "my": {}, "has": {},
	"have": {}, "had": {}, "do": {}, "does": {}, "did": {}, "will": {},
	"would": {}, "should": {}, "could": {}, "can": {}, "may": {},
	"might": {}, "also": {}, "very": {}, "just": {}, "than": {}, "then": {},
	"so": {}, "if": {}, "when": {}, "where": {}, "which": {}, "who": {},
	"what": {}, "there": {}, "here": {}, "these": {}, "those": {},
}

// chineseStopRunes excludes high-frequency grammatical particles while
// deliberately PRESERVING all negation and polarity characters (不, 没, 无,
// 非, 未, 否, 反, 错, 失, 败, 危, 险, 假, 误).
var chineseStopRunes = map[rune]struct{}{
	'的': {}, '了': {}, '在': {}, '是': {}, '和': {}, '与': {}, '也': {},
	'就': {}, '都': {}, '而': {}, '及': {}, '着': {}, '之': {}, '把': {},
	'被': {}, '将': {}, '对': {}, '从': {}, '为': {}, '以': {}, '这': {},
	'那': {}, '个': {}, '一': {}, '有': {}, '中': {}, '上': {}, '下': {},
	'且': {}, '但': {}, '又': {}, '并': {}, '很': {}, '更': {}, '于': {},
}

// Tokenize performs bilingual English + Chinese tokenization:
//   - Latin/alphanumeric words are lowercased and stopword-filtered (keeping
//     negation/polarity terms and numeric/version identifiers intact).
//   - Contiguous CJK (Han) runs emit both filtered character unigrams and
//     adjacent character bigrams for accurate Chinese phrase matching.
func Tokenize(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}

	runes := []rune(text)
	tokens := make([]string, 0, len(runes)/2)

	i := 0
	for i < len(runes) {
		r := runes[i]

		// 1. CJK Han run -> unigrams + bigrams.
		if unicode.Is(unicode.Han, r) {
			start := i
			for i < len(runes) && unicode.Is(unicode.Han, runes[i]) {
				i++
			}
			hanRun := runes[start:i]
			for idx, hr := range hanRun {
				if _, stop := chineseStopRunes[hr]; !stop {
					tokens = append(tokens, string(hr))
				}
				if idx+1 < len(hanRun) {
					tokens = append(tokens, string(hanRun[idx:idx+2]))
				}
			}
			continue
		}

		// 2. Latin / alphanumeric run (preserving internal apostrophes like "can't"
		// and version dots like "v2.1" when surrounded by letters/digits).
		if isWordRune(r) {
			start := i
			for i < len(runes) {
				cur := runes[i]
				if isWordRune(cur) {
					i++
					continue
				}
				if (cur == '\'' || cur == '.' || cur == '-') && i+1 < len(runes) && isWordRune(runes[i+1]) {
					i++
					continue
				}
				break
			}
			word := strings.ToLower(string(runes[start:i]))
			if len(word) == 0 {
				continue
			}
			if _, stop := englishStopwords[word]; !stop {
				tokens = append(tokens, word)
				// Also emit sub-parts for hyphenated terms like "low-vision" -> "low", "vision"
				if strings.ContainsRune(word, '-') {
					for _, part := range strings.Split(word, "-") {
						if part != "" {
							if _, pStop := englishStopwords[part]; !pStop {
								tokens = append(tokens, part)
							}
						}
					}
				}
			}
			continue
		}

		i++
	}

	return tokens
}

func isWordRune(r rune) bool {
	return (unicode.IsLetter(r) && !unicode.Is(unicode.Han, r)) || unicode.IsDigit(r)
}

// VectorMatch represents one ranked similarity hit from a VectorIndex search.
type VectorMatch struct {
	ID         string  `json:"id"`
	Similarity float64 `json:"similarity"`
}

type indexedDoc struct {
	id   string
	text string
	tf   map[string]float64
}

// VectorIndex is a pure-Go local TF-IDF vector index supporting bilingual
// English + Chinese cosine similarity search.
type VectorIndex struct {
	docs map[string]*indexedDoc
	df   map[string]int
}

// NewVectorIndex creates an empty local TF-IDF VectorIndex.
func NewVectorIndex() *VectorIndex {
	return &VectorIndex{
		docs: make(map[string]*indexedDoc),
		df:   make(map[string]int),
	}
}

// Len returns the number of documents currently indexed.
func (idx *VectorIndex) Len() int {
	return len(idx.docs)
}

// Add inserts or replaces a document in the TF-IDF index.
func (idx *VectorIndex) Add(id, text string) {
	if id == "" {
		return
	}
	if _, exists := idx.docs[id]; exists {
		idx.Remove(id)
	}
	tokens := Tokenize(text)
	tf := termFrequency(tokens)
	idx.docs[id] = &indexedDoc{
		id:   id,
		text: text,
		tf:   tf,
	}
	for term := range tf {
		idx.df[term]++
	}
}

// Remove deletes a document from the TF-IDF index.
func (idx *VectorIndex) Remove(id string) {
	doc, exists := idx.docs[id]
	if !exists {
		return
	}
	for term := range doc.tf {
		idx.df[term]--
		if idx.df[term] <= 0 {
			delete(idx.df, term)
		}
	}
	delete(idx.docs, id)
}

// Search returns up to topK documents ranked by TF-IDF cosine similarity to query.
func (idx *VectorIndex) Search(query string, topK int) []VectorMatch {
	if len(idx.docs) == 0 || topK <= 0 {
		return nil
	}
	qTokens := Tokenize(query)
	if len(qTokens) == 0 {
		return nil
	}
	qTF := termFrequency(qTokens)
	qVec := idx.tfidfVector(qTF)

	matches := make([]VectorMatch, 0, len(idx.docs))
	for _, doc := range idx.docs {
		dVec := idx.tfidfVector(doc.tf)
		sim := cosineSimilarity(qVec, dVec)
		if sim > 0 {
			matches = append(matches, VectorMatch{
				ID:         doc.id,
				Similarity: sim,
			})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Similarity == matches[j].Similarity {
			return matches[i].ID < matches[j].ID
		}
		return matches[i].Similarity > matches[j].Similarity
	})

	if len(matches) > topK {
		matches = matches[:topK]
	}
	return matches
}

// PairwiseSimilarity computes direct token cosine similarity between two texts
// independent of corpus document frequency (useful for core-claim comparison).
func PairwiseSimilarity(textA, textB string) float64 {
	tokA := Tokenize(textA)
	tokB := Tokenize(textB)
	if len(tokA) == 0 || len(tokB) == 0 {
		return 0
	}
	return cosineSimilarity(termFrequency(tokA), termFrequency(tokB))
}

func (idx *VectorIndex) tfidfVector(tf map[string]float64) map[string]float64 {
	n := float64(len(idx.docs))
	vec := make(map[string]float64, len(tf))
	for term, freq := range tf {
		df := float64(idx.df[term])
		// Smoothed IDF so small or single-document indexes still have positive weights.
		idf := math.Log((1.0+n)/(1.0+df)) + 1.0
		vec[term] = freq * idf
	}
	return vec
}

func termFrequency(tokens []string) map[string]float64 {
	tf := make(map[string]float64, len(tokens))
	if len(tokens) == 0 {
		return tf
	}
	inv := 1.0 / float64(len(tokens))
	for _, tok := range tokens {
		tf[tok] += inv
	}
	return tf
}

func cosineSimilarity(a, b map[string]float64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	var dot, normA, normB float64
	for k, va := range a {
		normA += va * va
		if vb, ok := b[k]; ok {
			dot += va * vb
		}
	}
	for _, vb := range b {
		normB += vb * vb
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	sim := dot / (math.Sqrt(normA) * math.Sqrt(normB))
	if sim > 1.0 {
		sim = 1.0
	}
	if sim < 0.0 {
		sim = 0.0
	}
	return sim
}
