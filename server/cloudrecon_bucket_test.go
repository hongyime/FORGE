package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestBucketCandidateNames(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		max     int
		want    []string
		notWant []string
	}{
		{"registrable domain", "acme.com", 6, []string{"acme", "acme-com", "acme.com"}, nil},
		{"www subdomain", "www.acme.com", 6, []string{"acme", "www-acme"}, nil},
		{"second-level suffix", "shop.acme.co.uk", 6, []string{"acme", "acme.co.uk", "shop-acme"}, []string{"co"}},
		{"wildcard prefix", "*.assets.acme.com", 6, []string{"assets-acme"}, nil},
		{"capped", "www.acme.com", 2, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := bucketCandidateNames(tc.host, tc.max)
			if tc.max > 0 && len(got) > tc.max {
				t.Fatalf("candidates = %v, want at most %d", got, tc.max)
			}
			for _, want := range tc.want {
				if !contains(got, want) {
					t.Errorf("candidates = %v, want %q", got, want)
				}
			}
			for _, bad := range tc.notWant {
				if contains(got, bad) {
					t.Errorf("candidates = %v, must not contain %q", got, bad)
				}
			}
			for _, name := range got {
				if !bucketNamePattern.MatchString(name) || len(name) > bucketNameMaxLen {
					t.Errorf("candidate %q is not a valid bucket name", name)
				}
			}
		})
	}
	if got := bucketCandidateNames("www.acme.com", 2); len(got) != 2 {
		t.Errorf("capped candidates = %v, want exactly 2", got)
	}
	if got := bucketCandidateNames("", 6); got != nil {
		t.Errorf("empty host candidates = %v, want nil", got)
	}
}

func TestSanitizeBucketName(t *testing.T) {
	cases := map[string]string{
		"ACME_Corp": "acme-corp",
		"acme.com":  "acme.com",
		"-.acme":    "acme",
		"ab":        "",
		"a b c":     "a-b-c",
		"--":        "",
	}
	for in, want := range cases {
		if got := sanitizeBucketName(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func bucketTestServer(t *testing.T, lastUA *atomic.Value, landed *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lastUA != nil {
			lastUA.Store(r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/s3/pub", "/gcs/pub":
			_, _ = w.Write([]byte(`<ListBucketResult><Name>pub</Name></ListBucketResult>`))
		case "/s3/priv", "/gcs/priv":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case "/s3/missing", "/gcs/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchBucket</Code></Error>`))
		case "/s3/site":
			_, _ = w.Write([]byte(`<html>hello</html>`))
		case "/gcs/site":
			w.WriteHeader(http.StatusForbidden)
		case "/s3/boom":
			w.WriteHeader(http.StatusInternalServerError)
		case "/s3/redir":
			http.Redirect(w, r, "/landed", http.StatusFound)
		case "/landed":
			landed.Add(1)
			_, _ = w.Write([]byte(`<ListBucketResult/>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeBucketClassifiesResponses(t *testing.T) {
	var lastUA atomic.Value
	var landed atomic.Int32
	srv := bucketTestServer(t, &lastUA, &landed)
	endpoints := bucketProbeEndpoints{S3: srv.URL + "/s3/%s", GCS: srv.URL + "/gcs/%s"}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	cases := []struct {
		bucket  string
		wantS3  string
		wantGCS string
	}{
		{"pub", "public-list", "public-list"},
		{"priv", "private", "private"},
		{"missing", "not-found", "not-found"},
		{"site", "public", "private"},
		{"boom", "error", "not-found"},
		{"redir", "error", "not-found"},
	}
	for _, tc := range cases {
		t.Run(tc.bucket, func(t *testing.T) {
			results := probeBucket(context.Background(), client, endpoints, tc.bucket)
			if len(results) != 2 {
				t.Fatalf("results = %+v, want one per provider", results)
			}
			if results[0].Verdict != tc.wantS3 {
				t.Errorf("s3 verdict = %q (%+v), want %q", results[0].Verdict, results[0], tc.wantS3)
			}
			if results[1].Verdict != tc.wantGCS {
				t.Errorf("gcs verdict = %q (%+v), want %q", results[1].Verdict, results[1], tc.wantGCS)
			}
		})
	}
	if landed.Load() != 0 {
		t.Error("a redirect was followed; bucket probes must not follow redirects")
	}
	if ua, _ := lastUA.Load().(string); ua != cloudReconUserAgent {
		t.Errorf("user agent = %q, want the browser-grade cloud recon UA", ua)
	}
}

func TestProbeBucketRejectsUnsafeNames(t *testing.T) {
	srv := bucketTestServer(t, nil, &atomic.Int32{})
	endpoints := bucketProbeEndpoints{S3: srv.URL + "/s3/%s", GCS: srv.URL + "/gcs/%s"}
	if got := probeBucket(context.Background(), srv.Client(), endpoints, "../etc/passwd"); got != nil {
		t.Fatalf("probe of an unsafe name = %+v, want nil", got)
	}
}
