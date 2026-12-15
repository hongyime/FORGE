package banner

import (
	"errors"
	"strings"
	"testing"
)

func TestParseServiceBannerFixtures(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want ParsedBanner
	}{
		{"openssh", "Starting Nmap 7.94\n22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.4 (Ubuntu Linux; protocol 2.0)", ParsedBanner{"openssh", "8.9p1"}},
		{"openssh_versionless", "22/tcp open ssh OpenSSH", ParsedBanner{"openssh", ""}},
		{"apache", "80/tcp open http Apache httpd 2.4.49 ((Unix) OpenSSL/1.1.1k)", ParsedBanner{"apache", "2.4.49"}},
		{"apache_traffic_server", "80/tcp open http-proxy Apache Traffic Server", ParsedBanner{"apache", ""}},
		{"nginx", "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n", ParsedBanner{"nginx", "1.18.0"}},
		{"nginx_versionless", "80/tcp open http nginx", ParsedBanner{"nginx", ""}},
		{"nginx_header", "Server: nginx\r\n", ParsedBanner{"nginx", ""}},
		{"mysql", "3306/tcp open mysql MySQL 5.7.32-0ubuntu0.18.04.1", ParsedBanner{"mysql", "5.7.32-0ubuntu0.18.04.1"}},
		{"mysql_versionless", "3306/tcp open mysql MySQL", ParsedBanner{"mysql", ""}},
		{"unknown", "service noise that names no product", ParsedBanner{}},
		{"garbage", "\x00\x01 not a banner at all", ParsedBanner{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseServiceBanner(tc.raw)
			t.Logf("ParseServiceBanner(%q) => product=%q version=%q", tc.raw, got.Product, got.Version)
			if got != tc.want {
				t.Fatalf("ParseServiceBanner(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseServiceBannerCapsInput(t *testing.T) {
	// The product sits past the read cap; parsing must not scan unbounded text.
	raw := strings.Repeat("x", maxBytes) + " OpenSSH_9.9"
	if got := ParseServiceBanner(raw); got != (ParsedBanner{}) {
		t.Fatalf("banner past cap parsed as %+v, want empty", got)
	}
}

func stubSearch(t *testing.T, fn SearchFunc) {
	t.Helper()
	prev := Search
	Search = fn
	t.Cleanup(func() { Search = prev })
}

func TestCandidatesQueryAndCorpusFailure(t *testing.T) {
	var gotQuery string
	var gotK int
	stubSearch(t, func(q string, k int) ([]Hit, error) {
		gotQuery, gotK = q, k
		return []Hit{
			{Source: "references/02/a.md", Section: "Apache", Snippet: "Apache 2.4.49 is CVE-2021-41773 and CVE-2021-42013."},
			{Source: "references/04/b.md", Section: "dup", Snippet: "again CVE-2021-41773"},
			{Source: "references/04/c.md", Section: "more", Snippet: "also CVE-2019-0211"},
		}, nil
	})
	got, query, available := Candidates(ParsedBanner{Product: "apache", Version: "2.4.49"}, 8)
	if !available {
		t.Fatal("corpus_available = false, want true")
	}
	if gotQuery != "apache 2.4.49 cve exploit" {
		t.Fatalf("query = %q, want %q", gotQuery, "apache 2.4.49 cve exploit")
	}
	if gotK != 8 {
		t.Fatalf("k = %d, want 8", gotK)
	}
	want := []string{"cves/2019/CVE-2019-0211.yaml", "cves/2021/CVE-2021-41773.yaml", "cves/2021/CVE-2021-42013.yaml"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("candidates = %v, want %v (sorted, deduplicated)", got, want)
	}
	if query != gotQuery {
		t.Fatalf("returned query = %q, want %q", query, gotQuery)
	}

	// A corpus failure degrades to no candidates instead of panicking.
	stubSearch(t, func(string, int) ([]Hit, error) {
		return nil, errors.New("corpus unavailable")
	})
	got, _, available = Candidates(ParsedBanner{Product: "apache", Version: "2.4.49"}, 8)
	t.Logf("corpus-unavailable degradation: corpus_available=%v candidates=%v", available, got)
	if available || len(got) != 0 {
		t.Fatalf("degraded result = %v available=%v, want no candidates and available=false", got, available)
	}

	// An unknown banner is a clean "no candidates", never a corpus call.
	called := false
	stubSearch(t, func(string, int) ([]Hit, error) {
		called = true
		return nil, nil
	})
	if got, _, available = Candidates(ParsedBanner{}, 8); called || !available || len(got) != 0 {
		t.Fatalf("unknown banner = %v called=%v available=%v, want no call and no candidates", got, called, available)
	}
}

func TestCandidatesCap(t *testing.T) {
	stubSearch(t, func(string, int) ([]Hit, error) {
		var hits []Hit
		ids := []string{
			"CVE-2017-1000001", "CVE-2017-1000002", "CVE-2017-1000003", "CVE-2017-1000004",
			"CVE-2017-1000005", "CVE-2017-1000006", "CVE-2017-1000007", "CVE-2017-1000008",
			"CVE-2017-1000009", "CVE-2017-1000010", "CVE-2017-1000011", "CVE-2017-1000012",
		}
		for _, id := range ids {
			hits = append(hits, Hit{Snippet: id})
		}
		return hits, nil
	})
	got, _, _ := Candidates(ParsedBanner{Product: "apache", Version: "1"}, 8)
	if len(got) != maxCandidates {
		t.Fatalf("candidates = %d, want cap %d", len(got), maxCandidates)
	}
}

func TestVersionedNonWebBannerMatchesCVE(t *testing.T) {
	// Tests that a versioned non-web service banner (e.g. MySQL or OpenSSH)
	// correctly maps to CVE candidates.
	cases := []struct {
		name    string
		banner  string
		want    ParsedBanner
		cveText string
		wantCVE string
	}{
		{
			name:    "mysql_versioned",
			banner:  "3306/tcp open mysql MySQL 5.7.32-0ubuntu0.18.04.1",
			want:    ParsedBanner{Product: "mysql", Version: "5.7.32-0ubuntu0.18.04.1"},
			cveText: "MySQL 5.7 vulnerabilities include CVE-2021-2166 and CVE-2020-3331 remote exploit.",
			wantCVE: "cves/2020/CVE-2020-3331.yaml",
		},
		{
			name:    "openssh_versioned",
			banner:  "22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.4",
			want:    ParsedBanner{Product: "openssh", Version: "8.9p1"},
			cveText: "OpenSSH 8.9p1 advisory mentions CVE-2023-38408 PKCS#11 provider vulnerability.",
			wantCVE: "cves/2023/CVE-2023-38408.yaml",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := ParseServiceBanner(tc.banner)
			if parsed != tc.want {
				t.Fatalf("ParseServiceBanner(%q) = %+v, want %+v", tc.banner, parsed, tc.want)
			}

			stubSearch(t, func(query string, k int) ([]Hit, error) {
				return []Hit{
					{Source: "references/02/test.md", Section: "Advisory", Snippet: tc.cveText},
				}, nil
			})

			candidates, query, available := Candidates(parsed, 8)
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
