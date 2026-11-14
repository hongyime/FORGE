package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"forge/config"
	actool "forge/internal/norma/tool"
)

// corpus_search: read-only retrieval over the distilled reference corpus.
//
// The corpus is the extracted text of references/ (see scripts/build-corpus-index):
// extract/index/bm25.json holds the document table + inverted index and
// extract/<text_file> holds the text every posting points at. This tool scores a
// query with the same BM25 formula the builder documents, then returns a bounded
// set of snippets with provenance (source / section / score). Nothing here writes
// files, touches the network, or shells out.
//
// allow: SIZE_OK - Wave6/T16 specifies exactly two new files and verifies that
// `git status` lists only them, so the index format, tokenizer, retrieval, and
// tool wrapper share this one file instead of splitting into corpus_index.go.

const (
	corpusIndexSchema = 1
	corpusKDefault    = 5
	corpusKMax        = 20
	corpusSnippetLead = 120 // characters kept before the first hit
	corpusSnippetTail = 280 // characters kept after the first hit
	corpusSnippetMax  = 400 // hard cap on a snippet, in characters
	corpusPayloadMax  = 8192
	corpusTextMax     = 1 << 20 // per-document read cap; snippets only need the head
)

var (
	errCorpusQueryRequired    = errors.New("query is required")
	errCorpusIndexUnavailable = errors.New("corpus index is unavailable")
	errCorpusIndexInvalid     = errors.New("corpus index is invalid")
)

// Test hooks: the suite points the loader at a fixture. Empty means "resolve
// from FORGE_CORPUS_INDEX_DIR / config.BaseDir()" as usual.
var (
	corpusIndexDirOverride string
	corpusTextRootOverride string
)

// corpusIndex mirrors extract/index/bm25.json (schema 1).
type corpusIndex struct {
	Schema int `json:"schema"`
	Params struct {
		K1 float64 `json:"k1"`
		B  float64 `json:"b"`
	} `json:"params"`
	Stats struct {
		AvgDL float64 `json:"avgdl"`
	} `json:"stats"`
	Docs  []corpusDoc           `json:"docs"`
	Terms map[string]corpusTerm `json:"terms"`
}

type corpusDoc struct {
	ID       int    `json:"id"`
	File     string `json:"file"`
	TextFile string `json:"text_file"`
	Len      int    `json:"len"`
}

type corpusTerm struct {
	IDF      float64  `json:"idf"`
	Postings [][2]int `json:"postings"`
}

// corpusHit is one ranked document with its provenance.
type corpusHit struct {
	DocID   int     `json:"doc_id"`
	Source  string  `json:"source"`
	Section string  `json:"section"`
	Score   float64 `json:"score"`
	Chars   int     `json:"chars"`
	Snippet string  `json:"snippet"`
}

// corpusSearchResponse is the whole tool payload; it is kept under
// corpusPayloadMax bytes by boundCorpusResponse.
type corpusSearchResponse struct {
	Query     string      `json:"query"`
	K         int         `json:"k"`
	Matched   int         `json:"matched"`
	Truncated bool        `json:"truncated,omitempty"`
	Results   []corpusHit `json:"results"`
}

func corpusIndexDir() string {
	if corpusIndexDirOverride != "" {
		return corpusIndexDirOverride
	}
	if d := strings.TrimSpace(os.Getenv("FORGE_CORPUS_INDEX_DIR")); d != "" {
		return d
	}
	return filepath.Join(config.BaseDir(), "extract", "index")
}

// corpusTextRoot is where "<text_file>" is relative to: the corpus root that
// contains the index directory.
func corpusTextRoot(indexDir string) string {
	if corpusTextRootOverride != "" {
		return corpusTextRootOverride
	}
	if d := strings.TrimSpace(os.Getenv("FORGE_CORPUS_TEXT_DIR")); d != "" {
		return d
	}
	return filepath.Dir(indexDir)
}

var (
	corpusIndexOnce sync.Once
	corpusIndexVal  *corpusIndex
	corpusIndexErr  error
)

// resetCorpusIndexCache drops the memoised index (tests only).
func resetCorpusIndexCache() {
	corpusIndexOnce = sync.Once{}
	corpusIndexVal, corpusIndexErr = nil, nil
}

// loadCorpusIndex parses the index at most once per resolved directory. Failures
// are memoised too and always surface as a user-safe sentinel: the underlying
// os error names an absolute path, so it is logged, never returned.
func loadCorpusIndex() (*corpusIndex, error) {
	corpusIndexOnce.Do(func() {
		corpusIndexVal, corpusIndexErr = readCorpusIndex(corpusIndexDir())
	})
	return corpusIndexVal, corpusIndexErr
}

func readCorpusIndex(dir string) (*corpusIndex, error) {
	path := filepath.Join(dir, "bm25.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[corpus-search] index unavailable: %v", err)
		return nil, errCorpusIndexUnavailable
	}
	var idx corpusIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		log.Printf("[corpus-search] index unreadable: %v", err)
		return nil, errCorpusIndexInvalid
	}
	if err := idx.validate(); err != nil {
		log.Printf("[corpus-search] index invalid: %v", err)
		return nil, errCorpusIndexInvalid
	}
	return &idx, nil
}

// validate rejects anything that could make scoring or snippet lookup index out
// of bounds, so a corrupt file can never turn into a panic.
func (idx *corpusIndex) validate() error {
	if idx.Schema != corpusIndexSchema {
		return fmt.Errorf("schema %d", idx.Schema)
	}
	if len(idx.Docs) == 0 || len(idx.Terms) == 0 {
		return errors.New("empty document or term table")
	}
	if idx.Stats.AvgDL <= 0 || idx.Params.K1 <= 0 || idx.Params.B < 0 || idx.Params.B > 1 {
		return errors.New("bad bm25 parameters")
	}
	for i, d := range idx.Docs {
		if d.ID != i || d.TextFile == "" || d.File == "" || d.Len < 0 {
			return fmt.Errorf("bad document %d", i)
		}
	}
	for term, entry := range idx.Terms {
		if entry.IDF < 0 || len(entry.Postings) == 0 {
			return fmt.Errorf("bad term %q", term)
		}
		for _, p := range entry.Postings {
			if p[0] < 0 || p[0] >= len(idx.Docs) || p[1] < 1 {
				return fmt.Errorf("bad posting for %q", term)
			}
		}
	}
	return nil
}

// corpusTokens applies the schema-1 tokenizer exactly: lowercase, latin/digit
// runs of length >= 2, every CJK bigram (single character for a 1-rune run).
// The CJK classes match build_index.py's TOKEN_RE.
func corpusTokens(text string) []string {
	runes := []rune(strings.ToLower(text))
	var out []string
	for i := 0; i < len(runes); {
		r := runes[i]
		if isCorpusWord(r) {
			j := i
			for j < len(runes) && isCorpusWord(runes[j]) {
				j++
			}
			if j-i >= 2 {
				out = append(out, string(runes[i:j]))
			}
			i = j
			continue
		}
		if isCorpusCJK(r) {
			j := i
			for j < len(runes) && isCorpusCJK(runes[j]) {
				j++
			}
			if j-i == 1 {
				out = append(out, string(runes[i]))
			} else {
				for k := i; k < j-1; k++ {
					out = append(out, string(runes[k:k+2]))
				}
			}
			i = j
			continue
		}
		i++
	}
	return out
}

func isCorpusWord(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func isCorpusCJK(r rune) bool {
	switch {
	case r >= 0x3040 && r <= 0x30ff, // Hiragana + Katakana
		r >= 0x3400 && r <= 0x4dbf,   // CJK Unified Ideographs Extension A
		r >= 0x4e00 && r <= 0x9fff,   // CJK Unified Ideographs
		r >= 0xf900 && r <= 0xfaff,   // CJK Compatibility Ideographs
		r >= 0xac00 && r <= 0xd7af,   // Hangul syllables
		r >= 0x20000 && r <= 0x2fa1f: // CJK Unified Ideographs Extension B..F
		return true
	}
	return false
}

// corpusQueryTerms tokenises a query and dedupes: BM25 sums over distinct terms.
func corpusQueryTerms(query string) [][]rune {
	seen := make(map[string]bool, 8)
	var out [][]rune
	for _, term := range corpusTokens(query) {
		if seen[term] {
			continue
		}
		seen[term] = true
		out = append(out, []rune(term))
	}
	return out
}

func clampCorpusK(k int) int {
	if k < 1 {
		return 1
	}
	if k > corpusKMax {
		return corpusKMax
	}
	return k
}

// corpusSearch scores the corpus and returns at most k bounded hits.
func corpusSearch(query string, k int) (corpusSearchResponse, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return corpusSearchResponse{}, errCorpusQueryRequired
	}
	k = clampCorpusK(k)
	idx, err := loadCorpusIndex()
	if err != nil {
		return corpusSearchResponse{}, err
	}
	resp := corpusSearchResponse{Query: q, K: k, Results: []corpusHit{}}
	terms := corpusQueryTerms(q)
	if len(terms) == 0 {
		return boundCorpusResponse(resp), nil
	}

	avgdl := idx.Stats.AvgDL
	k1, b := idx.Params.K1, idx.Params.B
	scores := make(map[int]float64, 64)
	for _, term := range terms {
		entry, ok := idx.Terms[string(term)]
		if !ok {
			continue
		}
		for _, p := range entry.Postings {
			tf := float64(p[1])
			dl := float64(idx.Docs[p[0]].Len)
			scores[p[0]] += entry.IDF * tf * (k1 + 1) / (tf + k1*(1-b+b*dl/avgdl))
		}
	}
	if len(scores) == 0 {
		return boundCorpusResponse(resp), nil
	}
	resp.Matched = len(scores)

	ranked := make([]int, 0, len(scores))
	for id := range scores {
		ranked = append(ranked, id)
	}
	sort.Slice(ranked, func(i, j int) bool {
		si, sj := scores[ranked[i]], scores[ranked[j]]
		if si != sj {
			return si > sj
		}
		return ranked[i] < ranked[j] // deterministic tie-break
	})
	if len(ranked) > k {
		ranked = ranked[:k]
	}

	textRoot := corpusTextRoot(corpusIndexDir())
	for _, id := range ranked {
		doc := idx.Docs[id]
		snippet, section, ok := corpusDocSnippet(textRoot, doc, terms)
		if !ok {
			continue // unreadable text: no verifiable snippet, so no hit
		}
		resp.Results = append(resp.Results, corpusHit{
			DocID:   id,
			Source:  "references/" + filepath.ToSlash(doc.File),
			Section: section,
			Score:   math.Round(scores[id]*1000) / 1000,
			Chars:   utf8.RuneCountInString(snippet),
			Snippet: snippet,
		})
	}
	return boundCorpusResponse(resp), nil
}

// boundCorpusResponse enforces the payload cap by dropping the lowest-scoring
// hits, then shrinking the last snippet. One match is always preserved.
func boundCorpusResponse(resp corpusSearchResponse) corpusSearchResponse {
	if n, ok := corpusPayloadLen(resp); ok && n <= corpusPayloadMax {
		return resp
	}
	resp.Truncated = true
	for len(resp.Results) > 1 {
		resp.Results = resp.Results[:len(resp.Results)-1]
		if n, ok := corpusPayloadLen(resp); ok && n <= corpusPayloadMax {
			return resp
		}
	}
	for len(resp.Results) == 1 {
		h := &resp.Results[0]
		runes := []rune(h.Snippet)
		if len(runes) <= 1 {
			break
		}
		h.Snippet = strings.TrimSpace(string(runes[:len(runes)*3/4]))
		h.Chars = utf8.RuneCountInString(h.Snippet)
		if n, ok := corpusPayloadLen(resp); ok && n <= corpusPayloadMax {
			return resp
		}
	}
	return resp
}

func corpusPayloadLen(v any) (int, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return 0, false
	}
	return len(b), true
}

func corpusDocSnippet(textRoot string, doc corpusDoc, terms [][]rune) (string, string, bool) {
	raw, ok := corpusReadText(textRoot, doc.TextFile)
	if !ok {
		return "", "", false
	}
	snippet, section := corpusSnippet(raw, terms)
	return snippet, section, true
}

func corpusReadText(root, textFile string) (string, bool) {
	rel := filepath.FromSlash(textFile)
	if !filepath.IsLocal(rel) {
		return "", false
	}
	f, err := os.Open(filepath.Join(root, rel))
	if err != nil {
		return "", false
	}
	defer f.Close() //nolint:errcheck // read-only handle
	b, err := io.ReadAll(io.LimitReader(f, corpusTextMax))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// corpusSnippet windows the first occurrence of any query term and resolves the
// nearest preceding Markdown heading inside that window.
func corpusSnippet(raw string, terms [][]rune) (string, string) {
	runes := []rune(raw)
	lower := string(lowerRunes(runes))
	hit := -1
	for _, term := range terms {
		off := strings.Index(lower, string(term))
		if off < 0 {
			continue
		}
		pos := utf8.RuneCountInString(lower[:off])
		if hit < 0 || pos < hit {
			hit = pos
		}
	}
	if hit < 0 {
		hit = 0 // text changed since the index was built; still show the head
	}
	start := hit - corpusSnippetLead
	if start < 0 {
		start = 0
	}
	end := start + corpusSnippetMax
	if end > len(runes) {
		end = len(runes)
	}
	snippet := corpusCapRunes(corpusCollapse(runes[start:end]), corpusSnippetMax)
	return snippet, corpusSection(runes, hit)
}

// lowerRunes lowercases rune-by-rune, keeping a 1:1 rune mapping so byte offsets
// found in the lowered string convert back to positions in the original.
func lowerRunes(runes []rune) []rune {
	out := make([]rune, len(runes))
	for i, r := range runes {
		out[i] = unicode.ToLower(r)
	}
	return out
}

func corpusCollapse(runes []rune) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range runes {
		if unicode.IsSpace(r) {
			pendingSpace = true
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func corpusCapRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

// corpusSection returns the title of the Markdown heading the hit sits under: the
// hit's own line when that line is a heading, else the nearest preceding heading
// line. "document" means the window has none.
func corpusSection(runes []rune, hit int) string {
	lineStart := 0
	for i := hit - 1; i >= 0; i-- {
		if runes[i] == '\n' {
			lineStart = i + 1
			break
		}
	}
	lineEnd := hit
	for lineEnd < len(runes) && runes[lineEnd] != '\n' {
		lineEnd++
	}
	if title := corpusHeading(string(runes[lineStart:lineEnd])); title != "" {
		return title
	}
	lines := strings.Split(string(runes[:lineStart]), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if title := corpusHeading(lines[i]); title != "" {
			return title
		}
	}
	return "document"
}

// corpusHeading extracts the title from an ATX heading line ("# Title"), or ""
// when the line is not a heading ("#hashtag", "#######", body text).
func corpusHeading(line string) string {
	line = strings.TrimSpace(line)
	level := 0
	for level < len(line) && level < 6 && line[level] == '#' {
		level++
	}
	if level == 0 {
		return ""
	}
	rest := line[level:]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return ""
	}
	return strings.TrimSpace(rest)
}

// corpusSearchTool is the CoreTool wrapper. Read-only: it serves local files and
// never writes, fetches, or spawns a process.
func corpusSearchTool() actool.CoreTool {
	return roTool("corpus_search",
		"Search the local distilled reference corpus under references/ (technical articles, reports, and manuals). Return bounded relevant excerpts with source (references/...), section (nearest Markdown heading in the excerpt, or document), and score. Read-only: no network access, file writes, or command execution. Use for background material and commands on injection, bypasses, evasion, and reconnaissance. Queries may be in English or Chinese; k is the result count (1-20, default 5).",
		objSchema(map[string]any{
			"query": strParam("Search terms, in English or Chinese; for example, SQL injection, WAF bypass, or nmap."),
			"k":     map[string]any{"type": "integer", "minimum": 1, "maximum": 20, "description": "Number of results; defaults to 5 and is capped at 20."},
		}, "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Query string `json:"query"`
				K     *int   `json:"k"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Result{}, fmt.Errorf("invalid arguments: %w", err)
			}
			k := corpusKDefault
			if args.K != nil {
				k = *args.K
			}
			resp, err := corpusSearch(args.Query, k)
			if err != nil {
				return actool.Result{}, err
			}
			return jsonResult(resp)
		})
}
