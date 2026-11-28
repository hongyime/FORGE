package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// corpusFixtureDoc is one hermetic document: a corpus-relative source path plus
// its extracted text. The text file is stored as <file>.txt.
type corpusFixtureDoc struct {
	file string
	text string
}

// useCorpusFixture writes a fixture index + text tree in t.TempDir() and points
// the loader at it for the duration of the test.
func useCorpusFixture(t *testing.T, docs []corpusFixtureDoc) {
	t.Helper()
	indexDir, textRoot := writeCorpusFixture(t, docs)
	corpusIndexDirOverride = indexDir
	corpusTextRootOverride = textRoot
	resetCorpusIndexCache()
	t.Cleanup(func() {
		corpusIndexDirOverride = ""
		corpusTextRootOverride = ""
		resetCorpusIndexCache()
	})
}

// writeCorpusFixture builds bm25.json with the documented schema (explicit map
// keys, not a round-trip of the loader's struct) plus the text files it points
// at. The postings come from the production tokenizer, so the fixture and the
// real index agree on term extraction.
func writeCorpusFixture(t *testing.T, docs []corpusFixtureDoc) (indexDir, textRoot string) {
	t.Helper()
	textRoot = t.TempDir()
	lengths := make([]int, len(docs))
	tfs := make([]map[string]int, len(docs))
	for i, doc := range docs {
		path := filepath.Join(textRoot, filepath.FromSlash(doc.file)+".txt")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir fixture: %v", err)
		}
		if err := os.WriteFile(path, []byte(doc.text), 0o644); err != nil {
			t.Fatalf("write fixture text: %v", err)
		}
		tokens := corpusTokens(doc.text)
		tfs[i] = make(map[string]int, len(tokens))
		for _, tok := range tokens {
			tfs[i][tok]++
		}
		lengths[i] = len(tokens)
	}

	df := make(map[string]int)
	for _, tf := range tfs {
		for tok := range tf {
			df[tok]++
		}
	}
	terms := make(map[string]any, len(df))
	postings := 0
	for tok, freq := range df {
		rows := make([]any, 0, freq)
		for i, tf := range tfs {
			if n, ok := tf[tok]; ok {
				rows = append(rows, []int{i, n})
				postings += n
			}
		}
		idf := math.Log(1 + (float64(len(docs))-float64(freq)+0.5)/(float64(freq)+0.5))
		terms[tok] = map[string]any{"idf": math.Round(idf*1e6) / 1e6, "postings": rows}
	}

	total := 0
	docRows := make([]any, len(docs))
	for i, doc := range docs {
		total += lengths[i]
		docRows[i] = map[string]any{
			"file":      doc.file,
			"id":        i,
			"len":       lengths[i],
			"text_file": doc.file + ".txt",
		}
	}
	index := map[string]any{
		"docs":   docRows,
		"params": map[string]any{"b": 0.75, "k1": 1.2, "min_df": 1},
		"schema": 1,
		"stats": map[string]any{
			"avgdl":    float64(total) / float64(len(docs)),
			"docs":     len(docs),
			"postings": postings,
			"terms":    len(terms),
		},
		"terms": terms,
	}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatalf("marshal fixture index: %v", err)
	}
	indexDir = filepath.Join(textRoot, "index")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatalf("mkdir fixture index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(indexDir, "bm25.json"), raw, 0o644); err != nil {
		t.Fatalf("write fixture index: %v", err)
	}
	return indexDir, textRoot
}

func TestCorpusSearchTokenizesLikeIndex(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"sql\u6CE8\u5165", []string{"sql", "\u6CE8\u5165"}},
		{"waf bypass", []string{"waf", "bypass"}},
		{"\u514D\u6740\u6280\u672F", []string{"\u514D\u6740", "\u6740\u6280", "\u6280\u672F"}},
		{"\u514D", []string{"\u514D"}},
		{"SQL WAF nMap", []string{"sql", "waf", "nmap"}},
		{"a b nmap", []string{"nmap"}},
	}
	for _, tc := range cases {
		got := corpusTokens(tc.in)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("corpusTokens(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCorpusSearchReturnsRankedSnippets(t *testing.T) {
	useCorpusFixture(t, []corpusFixtureDoc{
		{file: "02/sql.md", text: "## SQL \u6CE8\u5165\n\u8FD9\u91CC\u8BB2 sql\u6CE8\u5165 \u7684\u68C0\u6D4B\u4E0E\u5229\u7528,waf bypass \u4E5F\u662F\u76F8\u5173\u8BDD\u9898.\n\u66F4\u591A\u5185\u5BB9."},
		{file: "03/evasion.md", text: "## \u514D\u6740\n\u514D\u6740\u6280\u672F\u6982\u89C8\u4E0E\u52A0\u8F7D\u5668\u8BBE\u8BA1."},
		{file: "04/recon.md", text: "# \u4FA6\u5BDF\nnmap \u626B\u63CF\u4E0E\u7AEF\u53E3\u53D1\u73B0."},
	})

	resp, err := corpusSearch("sql\u6CE8\u5165", 3)
	if err != nil {
		t.Fatalf("corpusSearch: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("got %d hits, want 1: %+v", len(resp.Results), resp.Results)
	}
	top := resp.Results[0]
	if top.Source != "references/02/sql.md" {
		t.Errorf("top source = %q, want references/02/sql.md", top.Source)
	}
	if !strings.HasPrefix(top.Source, "references/") {
		t.Errorf("source lacks references/ prefix: %q", top.Source)
	}
	if top.Section != "SQL \u6CE8\u5165" {
		t.Errorf("section = %q, want %q", top.Section, "SQL \u6CE8\u5165")
	}
	if !strings.Contains(strings.ToLower(top.Snippet), "sql") {
		t.Errorf("snippet does not contain a query term: %q", top.Snippet)
	}
	if n := utf8.RuneCountInString(top.Snippet); n > corpusSnippetMax || n != top.Chars {
		t.Errorf("snippet chars = %d (reported %d), want <= %d and consistent", n, top.Chars, corpusSnippetMax)
	}
	if top.Chars == 0 || top.Score <= 0 {
		t.Errorf("empty provenance: chars=%d score=%v", top.Chars, top.Score)
	}
	if math.Abs(top.Score*1000-math.Round(top.Score*1000)) > 1e-9 {
		t.Errorf("score %v is not rounded to 3 decimals", top.Score)
	}
}

func TestCorpusSearchSectionFallsBackToDocument(t *testing.T) {
	useCorpusFixture(t, []corpusFixtureDoc{
		{file: "05/plain.md", text: "\u524D\u8A00\u6BB5\u843D\u63D0\u5230 nmap \u7528\u6CD5.\n## \u540E\u7F6E\u6807\u9898\n\u6B63\u6587."},
	})
	resp, err := corpusSearch("nmap", 1)
	if err != nil {
		t.Fatalf("corpusSearch: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("got %d hits, want 1", len(resp.Results))
	}
	if got := resp.Results[0].Section; got != "document" {
		t.Errorf("section = %q, want %q", got, "document")
	}
}

func TestCorpusSearchClampsK(t *testing.T) {
	docs := make([]corpusFixtureDoc, 0, 6)
	for i := 0; i < 6; i++ {
		docs = append(docs, corpusFixtureDoc{
			file: "02/shared" + string(rune('a'+i)) + ".md",
			text: "## \u5171\u4EAB\ncommon token \u7528\u4E8E\u6392\u5E8F\u7684\u516C\u5171\u8BCD.",
		})
	}
	useCorpusFixture(t, docs)

	resp, err := corpusSearch("common", 999)
	if err != nil {
		t.Fatalf("corpusSearch: %v", err)
	}
	if resp.K != corpusKMax {
		t.Errorf("k echo = %d, want %d", resp.K, corpusKMax)
	}
	if len(resp.Results) > corpusKMax {
		t.Errorf("got %d hits, want <= %d", len(resp.Results), corpusKMax)
	}

	resp, err = corpusSearch("common", 0)
	if err != nil {
		t.Fatalf("corpusSearch: %v", err)
	}
	if resp.K != 1 || len(resp.Results) != 1 {
		t.Errorf("k=0 -> K=%d hits=%d, want 1/1", resp.K, len(resp.Results))
	}

	tool := corpusSearchTool()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"query":"common"}`), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var omitted corpusSearchResponse
	if err := json.Unmarshal([]byte(res.Flatten()), &omitted); err != nil {
		t.Fatalf("decode tool payload: %v", err)
	}
	if omitted.K != corpusKDefault || len(omitted.Results) != corpusKDefault {
		t.Errorf("omitted k -> K=%d hits=%d, want %d/%d", omitted.K, len(omitted.Results), corpusKDefault, corpusKDefault)
	}
}

func TestCorpusSearchRejectsEmptyQuery(t *testing.T) {
	useCorpusFixture(t, []corpusFixtureDoc{{file: "02/x.md", text: "## X\nhello world \u5185\u5BB9."}})
	for _, q := range []string{"", "   ", "\t\n "} {
		_, err := corpusSearch(q, 5)
		if !errors.Is(err, errCorpusQueryRequired) {
			t.Errorf("corpusSearch(%q) err = %v, want %v", q, err, errCorpusQueryRequired)
		}
		if err != nil && err.Error() != "query is required" {
			t.Errorf("error text = %q, want %q", err.Error(), "query is required")
		}
	}
}

func TestCorpusSearchMissingIndexIsSafe(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-index")
	corpusIndexDirOverride = missing
	corpusTextRootOverride = t.TempDir()
	resetCorpusIndexCache()
	t.Cleanup(func() {
		corpusIndexDirOverride = ""
		corpusTextRootOverride = ""
		resetCorpusIndexCache()
	})

	_, err := corpusSearch("nmap", 5)
	if !errors.Is(err, errCorpusIndexUnavailable) {
		t.Fatalf("err = %v, want %v", err, errCorpusIndexUnavailable)
	}
	if strings.Contains(err.Error(), missing) || strings.Contains(err.Error(), t.TempDir()) {
		t.Errorf("error leaks a local path: %q", err.Error())
	}
}

func TestCorpusSearchCorruptIndexIsSafe(t *testing.T) {
	root := t.TempDir()
	indexDir := filepath.Join(root, "index")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(indexDir, "bm25.json"), []byte(`{"schema":1,"docs":[],"terms":{}}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	corpusIndexDirOverride = indexDir
	corpusTextRootOverride = root
	resetCorpusIndexCache()
	t.Cleanup(func() {
		corpusIndexDirOverride = ""
		corpusTextRootOverride = ""
		resetCorpusIndexCache()
	})

	_, err := corpusSearch("nmap", 5)
	if !errors.Is(err, errCorpusIndexInvalid) {
		t.Fatalf("err = %v, want %v", err, errCorpusIndexInvalid)
	}
	if strings.Contains(err.Error(), root) {
		t.Errorf("error leaks a local path: %q", err.Error())
	}
}

func TestCorpusSearchResponseStaysBounded(t *testing.T) {
	docs := make([]corpusFixtureDoc, 0, 40)
	for i := 0; i < 40; i++ {
		docs = append(docs, corpusFixtureDoc{
			file: "02/long" + string(rune('a'+i%26)) + "-" + string(rune('0'+i%10)) + ".md",
			text: "## \u7AE0\u8282\n" + strings.Repeat("payload \u8F7D\u8377 alpha beta gamma delta epsilon ", 40),
		})
	}
	useCorpusFixture(t, docs)

	resp, err := corpusSearch("payload", corpusKMax)
	if err != nil {
		t.Fatalf("corpusSearch: %v", err)
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(payload) > corpusPayloadMax {
		t.Errorf("payload = %d bytes, want <= %d", len(payload), corpusPayloadMax)
	}
	if len(resp.Results) == 0 {
		t.Fatal("bound dropped every hit")
	}
	if !resp.Truncated {
		t.Errorf("Truncated = false for a %d-byte unbounded payload", len(payload))
	}
	if resp.Matched != 40 {
		t.Errorf("matched = %d, want 40", resp.Matched)
	}
}

func TestCorpusSearchEnvIndexDir(t *testing.T) {
	indexDir, textRoot := writeCorpusFixture(t, []corpusFixtureDoc{
		{file: "02/env.md", text: "## \u73AF\u5883\nnmap \u4E0E masscan \u7684\u5DEE\u5F02."},
	})
	corpusIndexDirOverride = ""
	corpusTextRootOverride = ""
	t.Setenv("FORGE_CORPUS_INDEX_DIR", indexDir)
	resetCorpusIndexCache()
	t.Cleanup(func() {
		corpusIndexDirOverride = ""
		corpusTextRootOverride = ""
		resetCorpusIndexCache()
	})

	resp, err := corpusSearch("nmap", 1)
	if err != nil {
		t.Fatalf("corpusSearch via FORGE_CORPUS_INDEX_DIR: %v", err)
	}
	if len(resp.Results) != 1 || resp.Results[0].Source != "references/02/env.md" {
		t.Fatalf("env-resolved index returned %+v, want references/02/env.md", resp.Results)
	}
	if resp.Results[0].Section != "\u73AF\u5883" {
		t.Errorf("section = %q, want \u73AF\u5883 (text root %s)", resp.Results[0].Section, textRoot)
	}
}

func TestCorpusSearchToolContract(t *testing.T) {
	tool := corpusSearchTool()
	if tool.Name() != "corpus_search" {
		t.Errorf("name = %q, want corpus_search", tool.Name())
	}
	if !tool.IsReadOnly(nil) {
		t.Error("tool is not advertised read-only")
	}
	if !tool.IsConcurrencySafe(nil) {
		t.Error("tool is not advertised concurrency-safe")
	}
	checkEnglish := func(label, value string) {
		t.Helper()
		for _, r := range value {
			if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hangul, r) {
				t.Errorf("%s contains non-English text: %q", label, value)
				return
			}
		}
	}
	checkEnglish("description", tool.Description())
	schema := tool.InputSchema()
	if schema["type"] != "object" {
		t.Errorf("schema type = %v, want object", schema["type"])
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["query"]; !ok {
		t.Error("schema has no query property")
	}
	if _, ok := props["k"]; !ok {
		t.Error("schema has no k property")
	}
	for name, prop := range props {
		if fields, ok := prop.(map[string]any); ok {
			if desc, ok := fields["description"].(string); ok {
				checkEnglish(name+" description", desc)
			}
		}
	}
	required, _ := schema["required"].([]any)
	if len(required) != 1 || required[0] != "query" {
		t.Errorf("required = %v, want [query]", required)
	}

	// Invalid JSON and empty queries surface as errors, not silent hits.
	if _, err := tool.Call(context.Background(), json.RawMessage(`{`), nil); err == nil {
		t.Error("invalid JSON returned nil error")
	}
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"query":"  "}`), nil); !errors.Is(err, errCorpusQueryRequired) {
		t.Errorf("empty query err = %v, want %v", err, errCorpusQueryRequired)
	}
}
