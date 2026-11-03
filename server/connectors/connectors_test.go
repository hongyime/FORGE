package connectors

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"forge/config"
)

func testEnv() config.Env {
	return config.Env{WebTimeoutSeconds: 5, WebMaxBytes: 1 << 20, WebUserAgent: "forge-test/1.0"}
}

func fastClient(env config.Env) *httpClient {
	hc := newHTTPClient(env)
	for k := range hc.gaps {
		hc.gaps[k] = 0
	}
	return hc
}

func serve(t *testing.T, fn http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	return srv
}

func TestCRTShLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("q"); got != "%.example.com" {
			t.Errorf("q = %q, want %%.example.com", got)
		}
		if got := r.URL.Query().Get("output"); got != "json" {
			t.Errorf("output = %q, want json", got)
		}
		if got := r.Header.Get("User-Agent"); got != "forge-test/1.0" {
			t.Errorf("User-Agent = %q", got)
		}
		_, _ = io.WriteString(w, `[{"name_value":"www.Example.com\napi.example.com"},{"name_value":"www.example.com"}]`)
	})
	env := testEnv()
	env.CRTShBaseURL = srv.URL
	c := newCRTSh(env, fastClient(env))

	res, err := c.Lookup(context.Background(), "Example.com.")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Source != "crtsh" || res.Target != "example.com" {
		t.Fatalf("result meta = %q/%q", res.Source, res.Target)
	}
	got := strings.Join(res.Values, ",")
	if want := "www.example.com,api.example.com"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestWaybackLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdx/search/cdx" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("url"); got != "example.com/*" {
			t.Errorf("url = %q", got)
		}
		if got := r.URL.Query().Get("limit"); got != "500" {
			t.Errorf("limit = %q", got)
		}
		_, _ = io.WriteString(w, `[["original"],["http://example.com/a"],["http://example.com/b"],["http://example.com/a"]]`)
	})
	env := testEnv()
	env.WaybackBaseURL = srv.URL
	c := newWayback(env, fastClient(env))

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	got := strings.Join(res.Values, ",")
	if want := "http://example.com/a,http://example.com/b"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestWaybackEmptyBody(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {})
	env := testEnv()
	env.WaybackBaseURL = srv.URL
	c := newWayback(env, fastClient(env))

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if len(res.Values) != 0 {
		t.Fatalf("values = %v, want none", res.Values)
	}
}

func TestCommonCrawlLookup(t *testing.T) {
	var collInfoCalls atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collinfo.json":
			collInfoCalls.Add(1)
			_, _ = io.WriteString(w, `[{"id":"CC-MAIN-2025-30"},{"id":"CC-MAIN-2025-21"}]`)
		case "/CC-MAIN-2025-30-index":
			if got := r.URL.Query().Get("url"); got != "example.com/*" {
				t.Errorf("url = %q", got)
			}
			_, _ = io.WriteString(w, "{\"url\":\"http://example.com/a\"}\n{\"url\":\"http://example.com/b\"}\n")
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	})
	env := testEnv()
	env.CommonCrawlBaseURL = srv.URL
	c := newCommonCrawl(env, fastClient(env))

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	got := strings.Join(res.Values, ",")
	if want := "http://example.com/a,http://example.com/b"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
	if _, err := c.Lookup(context.Background(), "example.com"); err != nil {
		t.Fatalf("second Lookup: %v", err)
	}
	if n := collInfoCalls.Load(); n != 1 {
		t.Fatalf("collinfo calls = %d, want 1 (cached)", n)
	}
}

func TestCommonCrawlCollectionDiscoveryFailure(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	env := testEnv()
	env.CommonCrawlBaseURL = srv.URL
	c := newCommonCrawl(env, fastClient(env))

	if _, err := c.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrCollectionIDRequired) {
		t.Fatalf("err = %v, want ErrCollectionIDRequired", err)
	}
}

func TestURLScanLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/search/" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("q"); got != "domain:example.com" {
			t.Errorf("q = %q", got)
		}
		if got := r.Header.Get("API-Key"); got != "secret" {
			t.Errorf("API-Key = %q", got)
		}
		_, _ = io.WriteString(w, `{"results":[
			{"page":{"url":"https://example.com/a"},"task":{"url":"https://example.com/a"}},
			{"page":{"url":""},"task":{"url":"https://example.com/b"}}]}`)
	})
	env := testEnv()
	env.URLScanAPIKey = "secret"
	c := newURLScan(env, fastClient(env))
	c.base = srv.URL

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	got := strings.Join(res.Values, ",")
	if want := "https://example.com/a,https://example.com/b"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestURLScanNotConfigured(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("network call made for an unconfigured connector")
	})
	env := testEnv()
	c := newURLScan(env, fastClient(env))
	c.base = srv.URL

	if _, err := c.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
}

func TestGitHubLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search/repositories" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("q"); got != "acme" {
			t.Errorf("q = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer token123" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{"items":[
			{"full_name":"acme/widget","description":"Widget service"},
			{"full_name":"acme/plain","description":""},
			{"full_name":"","description":"ignored"}]}`)
	})
	env := testEnv()
	env.GitHubToken = "token123"
	c := newGitHub(env, fastClient(env))
	c.base = srv.URL

	res, err := c.Lookup(context.Background(), "acme")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	got := strings.Join(res.Values, ",")
	if want := "acme/widget - Widget service,acme/plain"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestGitHubOmitsAuthorizationWithoutToken(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want empty", got)
		}
		_, _ = io.WriteString(w, `{"items":[]}`)
	})
	env := testEnv()
	c := newGitHub(env, fastClient(env))
	c.base = srv.URL

	if _, err := c.Lookup(context.Background(), "acme"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
}

// fixtures wires every connector against one test server. Keyed connectors are
// configured; the Common Crawl collection is pre-seeded so no collinfo call is
// needed unless a test wants one.
func fixtures(t *testing.T, env config.Env, baseURL string) []Connector {
	t.Helper()
	env.CRTShBaseURL = baseURL
	env.WaybackBaseURL = baseURL
	env.CommonCrawlBaseURL = baseURL
	env.URLScanAPIKey = "secret"
	hc := fastClient(env)
	cc := newCommonCrawl(env, hc)
	cc.collection = "CC-MAIN-2025-30"
	us := newURLScan(env, hc)
	us.base = baseURL
	gh := newGitHub(env, hc)
	gh.base = baseURL
	return []Connector{newCRTSh(env, hc), newWayback(env, hc), cc, us, gh}
}

func TestNonOKStatus(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	for _, c := range fixtures(t, testEnv(), srv.URL) {
		t.Run(c.Name(), func(t *testing.T) {
			_, err := c.Lookup(context.Background(), "example.com")
			var se *statusError
			if !errors.As(err, &se) || se.Code != http.StatusServiceUnavailable {
				t.Fatalf("err = %v, want status 503", err)
			}
		})
	}
}

func TestMalformedJSON(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "this is not json")
	})
	for _, c := range fixtures(t, testEnv(), srv.URL) {
		t.Run(c.Name(), func(t *testing.T) {
			_, err := c.Lookup(context.Background(), "example.com")
			if err == nil || !strings.Contains(err.Error(), "malformed response") {
				t.Fatalf("err = %v, want malformed response", err)
			}
		})
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 512))
	})
	env := testEnv()
	env.WebMaxBytes = 64
	for _, c := range fixtures(t, env, srv.URL) {
		t.Run(c.Name(), func(t *testing.T) {
			_, err := c.Lookup(context.Background(), "example.com")
			if !errors.Is(err, errResponseTooLarge) {
				t.Fatalf("err = %v, want errResponseTooLarge", err)
			}
		})
	}
}

func TestOfflineStrictBlocksEveryConnector(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	})
	env := testEnv()
	env.OfflineStrict = true
	env.CRTShBaseURL = srv.URL
	env.WaybackBaseURL = srv.URL
	env.CommonCrawlBaseURL = srv.URL
	env.URLScanAPIKey = "secret"

	reg := NewRegistry(env)
	for _, c := range reg.Connectors() {
		t.Run(c.Name(), func(t *testing.T) {
			if _, err := c.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrOfflineStrict) {
				t.Fatalf("err = %v, want ErrOfflineStrict", err)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("network hits = %d, want 0", n)
	}
}

func TestRegistry(t *testing.T) {
	env := testEnv()
	reg := NewRegistry(env)

	want := []string{"crtsh", "wayback", "commoncrawl", "urlscan", "github", "gitlab", "shodan", "fofa"}
	if got := strings.Join(reg.Names(), ","); got != strings.Join(want, ",") {
		t.Fatalf("names = %q, want %q", got, strings.Join(want, ","))
	}
	us, ok := reg.Get("urlscan")
	if !ok {
		t.Fatal("urlscan missing from registry")
	}
	if us.Configured() {
		t.Fatal("urlscan reported configured without a key")
	}
	if !us.RequiresKey() {
		t.Fatal("urlscan must report RequiresKey")
	}

	env.URLScanAPIKey = "secret"
	if !NewRegistry(env).Connectors()[3].Configured() {
		t.Fatal("urlscan did not report configured with a key")
	}
}

func TestGitLabLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v4/projects" {
			t.Errorf("path = %q", r.URL.Path)
		}
		q := r.URL.Query()
		if got := q.Get("search"); got != "acme" {
			t.Errorf("search = %q", got)
		}
		if got := q.Get("per_page"); got != "30" {
			t.Errorf("per_page = %q", got)
		}
		if got := q.Get("order_by"); got != "last_activity_at" {
			t.Errorf("order_by = %q", got)
		}
		if got := q.Get("sort"); got != "desc" {
			t.Errorf("sort = %q", got)
		}
		if got := r.Header.Get("PRIVATE-TOKEN"); got != "" {
			t.Errorf("PRIVATE-TOKEN = %q, want empty", got)
		}
		_, _ = io.WriteString(w, `[
			{"path_with_namespace":"acme/widget","description":"Widget service","web_url":"https://gitlab.com/acme/widget"},
			{"path_with_namespace":"acme/plain","description":"","web_url":"https://gitlab.com/acme/plain"},
			{"path_with_namespace":"","description":"ignored","web_url":""}]`)
	})
	env := testEnv()
	c := newGitLab(env, fastClient(env))
	c.base = srv.URL

	res, err := c.Lookup(context.Background(), "acme")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Source != "gitlab" || res.Target != "acme" {
		t.Fatalf("result meta = %q/%q", res.Source, res.Target)
	}
	got := strings.Join(res.Values, ",")
	if want := "acme/widget - Widget service,acme/plain"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestGitLabSendsPrivateToken(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("PRIVATE-TOKEN"); got != "glpat-token" {
			t.Errorf("PRIVATE-TOKEN = %q, want glpat-token", got)
		}
		_, _ = io.WriteString(w, `[]`)
	})
	env := testEnv()
	env.GitLabToken = "glpat-token"
	c := newGitLab(env, fastClient(env))
	c.base = srv.URL

	if _, err := c.Lookup(context.Background(), "acme"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
}

func TestGitLabMalformedJSON(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "this is not json")
	})
	env := testEnv()
	c := newGitLab(env, fastClient(env))
	c.base = srv.URL

	_, err := c.Lookup(context.Background(), "acme")
	if err == nil || !strings.Contains(err.Error(), "malformed response") {
		t.Fatalf("err = %v, want malformed response", err)
	}
}

func TestShodanNotConfigured(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("network call made for an unconfigured connector")
	})
	env := testEnv()
	c := newShodan(env, fastClient(env))
	c.base = srv.URL

	if _, err := c.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
}

func TestShodanDomainLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/domain/example.com" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("key"); got != "shodan-key" {
			t.Errorf("key = %q", got)
		}
		_, _ = io.WriteString(w, `{"subdomains":["www","api","www"],"more":true}`)
	})
	env := testEnv()
	env.ShodanAPIKey = "shodan-key"
	c := newShodan(env, fastClient(env))
	c.base = srv.URL

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Source != "shodan" || res.Target != "example.com" {
		t.Fatalf("result meta = %q/%q", res.Source, res.Target)
	}
	got := strings.Join(res.Values, ",")
	if got != "www,api" {
		t.Fatalf("values = %q, want www,api (pagination flag must not become a value)", got)
	}
}

func TestShodanHostLookup(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/1.2.3.4" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"org":"Acme","isp":"Acme ISP",
			"hostnames":["host.example.com"],
			"data":[{"port":80},{"port":443}]}`)
	})
	env := testEnv()
	env.ShodanAPIKey = "shodan-key"
	c := newShodan(env, fastClient(env))
	c.base = srv.URL

	res, err := c.Lookup(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Target != "1.2.3.4" {
		t.Fatalf("target = %q", res.Target)
	}
	got := strings.Join(res.Values, ",")
	if want := "1.2.3.4:80,1.2.3.4:443,Acme,Acme ISP,host.example.com"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
}

func TestShodanStatusError(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	env := testEnv()
	env.ShodanAPIKey = "shodan-key"
	c := newShodan(env, fastClient(env))
	c.base = srv.URL

	_, err := c.Lookup(context.Background(), "example.com")
	var se *statusError
	if !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
		t.Fatalf("err = %v, want status 401", err)
	}
}

func TestShodanTransportErrorHidesKey(t *testing.T) {
	const key = "shodan-SECRET-key"
	env := testEnv()
	env.ShodanAPIKey = key
	c := newShodan(env, fastClient(env))
	c.base = "http://127.0.0.1:1"

	_, err := c.Lookup(context.Background(), "example.com")
	if err == nil {
		t.Fatal("err = nil, want transport failure")
	}
	if strings.Contains(err.Error(), key) {
		t.Fatalf("error leaked the API key: %v", err)
	}
	if err.Error() != "shodan: request failed" {
		t.Fatalf("err = %q, want generic transport error", err.Error())
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":            "example.com",
		"  example.com  ":         "example.com",
		"https://example.com/a/b": "example.com",
		"":                        "",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
