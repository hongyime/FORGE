package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "forge/internal/norma/tool"
)

func TestParseServiceBannerFixtures(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want parsedBanner
	}{
		{"openssh", "Starting Nmap 7.94\n22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.4 (Ubuntu Linux; protocol 2.0)", parsedBanner{"openssh", "8.9p1"}},
		{"openssh_versionless", "22/tcp open ssh OpenSSH", parsedBanner{"openssh", ""}},
		{"apache", "80/tcp open http Apache httpd 2.4.49 ((Unix) OpenSSL/1.1.1k)", parsedBanner{"apache", "2.4.49"}},
		{"apache_traffic_server", "80/tcp open http-proxy Apache Traffic Server", parsedBanner{"apache", ""}},
		{"nginx", "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n", parsedBanner{"nginx", "1.18.0"}},
		{"nginx_versionless", "80/tcp open http nginx", parsedBanner{"nginx", ""}},
		{"nginx_header", "Server: nginx\r\n", parsedBanner{"nginx", ""}},
		{"mysql", "3306/tcp open mysql MySQL 5.7.32-0ubuntu0.18.04.1", parsedBanner{"mysql", "5.7.32-0ubuntu0.18.04.1"}},
		{"mysql_versionless", "3306/tcp open mysql MySQL", parsedBanner{"mysql", ""}},
		{"unknown", "service noise that names no product", parsedBanner{}},
		{"garbage", "\x00\x01 not a banner at all", parsedBanner{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseServiceBanner(tc.raw)
			t.Logf("parseServiceBanner(%q) => product=%q version=%q", tc.raw, got.Product, got.Version)
			if got != tc.want {
				t.Fatalf("parseServiceBanner(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseServiceBannerCapsInput(t *testing.T) {
	// The product sits past the read cap; parsing must not scan unbounded text.
	raw := strings.Repeat("x", bannerMaxBytes) + " OpenSSH_9.9"
	if got := parseServiceBanner(raw); got != (parsedBanner{}) {
		t.Fatalf("banner past cap parsed as %+v, want empty", got)
	}
}

func stubBannerCorpus(t *testing.T, fn func(string, int) (corpusSearchResponse, error)) {
	t.Helper()
	prev := bannerCorpusSearch
	bannerCorpusSearch = fn
	t.Cleanup(func() { bannerCorpusSearch = prev })
}

func TestBannerCandidatesQueryAndCorpusFailure(t *testing.T) {
	var gotQuery string
	var gotK int
	stubBannerCorpus(t, func(q string, k int) (corpusSearchResponse, error) {
		gotQuery, gotK = q, k
		return corpusSearchResponse{Results: []corpusHit{
			{Source: "references/02/a.md", Section: "Apache", Snippet: "Apache 2.4.49 is CVE-2021-41773 and CVE-2021-42013."},
			{Source: "references/04/b.md", Section: "dup", Snippet: "again CVE-2021-41773"},
			{Source: "references/04/c.md", Section: "more", Snippet: "also CVE-2019-0211"},
		}}, nil
	})
	got, query, available := bannerCandidates(parsedBanner{Product: "apache", Version: "2.4.49"}, bannerCorpusK)
	if !available {
		t.Fatal("corpus_available = false, want true")
	}
	if gotQuery != "apache 2.4.49 cve exploit" {
		t.Fatalf("query = %q, want %q", gotQuery, "apache 2.4.49 cve exploit")
	}
	if gotK != bannerCorpusK {
		t.Fatalf("k = %d, want %d", gotK, bannerCorpusK)
	}
	want := []string{"cves/2019/CVE-2019-0211.yaml", "cves/2021/CVE-2021-41773.yaml", "cves/2021/CVE-2021-42013.yaml"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("candidates = %v, want %v (sorted, deduplicated)", got, want)
	}
	if query != gotQuery {
		t.Fatalf("returned query = %q, want %q", query, gotQuery)
	}

	// A corpus failure degrades to no candidates instead of panicking.
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{}, errCorpusIndexUnavailable
	})
	got, _, available = bannerCandidates(parsedBanner{Product: "apache", Version: "2.4.49"}, bannerCorpusK)
	t.Logf("corpus-unavailable degradation: corpus_available=%v candidates=%v", available, got)
	if available || len(got) != 0 {
		t.Fatalf("degraded result = %v available=%v, want no candidates and available=false", got, available)
	}

	// An unknown banner is a clean "no candidates", never a corpus call.
	called := false
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		called = true
		return corpusSearchResponse{}, nil
	})
	if got, _, available = bannerCandidates(parsedBanner{}, bannerCorpusK); called || !available || len(got) != 0 {
		t.Fatalf("unknown banner = %v called=%v available=%v, want no call and no candidates", got, called, available)
	}
}

func TestBannerCVEAppliesCandidateCap(t *testing.T) {
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		resp := corpusSearchResponse{}
		// More distinct, valid CVE ids than the cap allows.
		ids := []string{
			"CVE-2017-1000001", "CVE-2017-1000002", "CVE-2017-1000003", "CVE-2017-1000004",
			"CVE-2017-1000005", "CVE-2017-1000006", "CVE-2017-1000007", "CVE-2017-1000008",
			"CVE-2017-1000009", "CVE-2017-1000010", "CVE-2017-1000011", "CVE-2017-1000012",
		}
		for _, id := range ids {
			resp.Results = append(resp.Results, corpusHit{Snippet: id})
		}
		return resp, nil
	})
	got, _, _ := bannerCandidates(parsedBanner{Product: "apache", Version: "1"}, bannerCorpusK)
	if len(got) != bannerMaxCandidates {
		t.Fatalf("candidates = %d, want cap %d", len(got), bannerMaxCandidates)
	}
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
	if out.Banner != (parsedBanner{Product: "apache", Version: "2.4.49"}) {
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

func TestVersionedNonWebBannerMatchesCVE(t *testing.T) {
	// Tests that a versioned non-web service banner (e.g. MySQL or OpenSSH)
	// correctly maps to CVE candidates.
	cases := []struct {
		name    string
		banner  string
		want    parsedBanner
		cveText string
		wantCVE string
	}{
		{
			name:    "mysql_versioned",
			banner:  "3306/tcp open mysql MySQL 5.7.32-0ubuntu0.18.04.1",
			want:    parsedBanner{Product: "mysql", Version: "5.7.32-0ubuntu0.18.04.1"},
			cveText: "MySQL 5.7 vulnerabilities include CVE-2021-2166 and CVE-2020-3331 remote exploit.",
			wantCVE: "cves/2020/CVE-2020-3331.yaml",
		},
		{
			name:    "openssh_versioned",
			banner:  "22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.4",
			want:    parsedBanner{Product: "openssh", Version: "8.9p1"},
			cveText: "OpenSSH 8.9p1 advisory mentions CVE-2023-38408 PKCS#11 provider vulnerability.",
			wantCVE: "cves/2023/CVE-2023-38408.yaml",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := parseServiceBanner(tc.banner)
			if parsed != tc.want {
				t.Fatalf("parseServiceBanner(%q) = %+v, want %+v", tc.banner, parsed, tc.want)
			}

			stubBannerCorpus(t, func(query string, k int) (corpusSearchResponse, error) {
				return corpusSearchResponse{
					Results: []corpusHit{
						{Source: "references/02/test.md", Section: "Advisory", Snippet: tc.cveText},
					},
				}, nil
			})

			candidates, query, available := bannerCandidates(parsed, bannerCorpusK)
			if !available {
				t.Fatal("corpus not available")
			}
			if len(candidates) == 0 {
				t.Fatalf("banner %q query %q produced 0 candidates", tc.banner, query)
			}
			found := false
			for _, c := range candidates {
				if c == tc.wantCVE {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("candidates = %v, want %s", candidates, tc.wantCVE)
			}
		})
	}
}
