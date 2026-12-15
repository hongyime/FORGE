package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "forge/internal/norma/tool"
	"forge/server/banner"
)

func stubBannerCorpus(t *testing.T, fn func(string, int) (corpusSearchResponse, error)) {
	t.Helper()
	prev := bannerCorpusSearch
	bannerCorpusSearch = fn
	t.Cleanup(func() { bannerCorpusSearch = prev })
}

func TestBannerCVEToolReadsFileAndWritesCandidates(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "banner.txt"), []byte("Apache/2.4.49"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "CVE-2021-41773"}}}, nil
	})
	in, _ := json.Marshal(map[string]any{
		"banner_file":     "banner.txt",
		"candidates_file": "candidates.txt",
	})
	res, err := bannerCVETool().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out bannerCVEResult
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Banner != (banner.ParsedBanner{Product: "apache", Version: "2.4.49"}) {
		t.Fatalf("banner = %+v", out.Banner)
	}
	if len(out.Candidates) != 1 || out.Candidates[0] != "cves/2021/CVE-2021-41773.yaml" {
		t.Fatalf("candidates = %v", out.Candidates)
	}
	body, err := os.ReadFile(filepath.Join(dir, "candidates.txt"))
	if err != nil {
		t.Fatalf("candidates file: %v", err)
	}
	if strings.TrimSpace(string(body)) != "cves/2021/CVE-2021-41773.yaml" {
		t.Fatalf("candidates file = %q", body)
	}
}
