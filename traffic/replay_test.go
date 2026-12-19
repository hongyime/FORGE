package traffic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplayCapturedSafeFlowThroughRecordingProxy(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetReplayAuthorizer(func(context.Context, string) error { return nil })
	go func() { _ = tr.Start() }()
	waitForProxy(t, tr.ProxyAddr())
	var hits atomic.Int32
	virtualHost := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if r.Header.Get("X-Replay-Marker") != "captured" {
			t.Errorf("replay lost captured header: %q", r.Header.Get("X-Replay-Marker"))
		}
		if r.Host != virtualHost {
			t.Errorf("request host=%q, want captured virtual host", r.Host)
		}
		if n == 1 && r.Header.Get("X-HTTP-Method-Override") != "" {
			t.Errorf("replay retained method override %q", r.Header.Get("X-HTTP-Method-Override"))
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "retested")
	}))
	defer target.Close()
	u, err := url.Parse(target.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	virtualHost = "localhost:" + u.Port()
	tr.record(&capFlow{Method: http.MethodGet, URL: u, Proto: "HTTP/1.1", HostOverride: virtualHost,
		ReqHeader: http.Header{"X-Replay-Marker": {"captured"}, "X-HTTP-Method-Override": {"DELETE"}},
		Status:    http.StatusOK, RespHeader: http.Header{}})
	rows, err := tr.Search("", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("captured rows=%d err=%v", len(rows), err)
	}
	out, err := tr.Replay(context.Background(), rows[0].ID)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if out.Status != http.StatusOK || out.RespLen != len("retested") || out.Method != http.MethodGet {
		t.Fatalf("replay result=%+v", out)
	}
	if hits.Load() != 1 {
		t.Fatalf("target hits=%d, want one replay", hits.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rows, err = tr.Search("", 0, 10)
		if err == nil && len(rows) == 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("replay was not persisted into the flow index: rows=%d err=%v", len(rows), err)
}

func TestReplayRefusesCapturedWrite(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetReplayAuthorizer(func(context.Context, string) error { return nil })
	tr.record(newFlow("write.example", http.MethodPost, "/change", []byte("x"), nil))
	err := func() error {
		_, err := tr.Replay(context.Background(), onlyExchangeID(t, tr))
		return err
	}()
	if err == nil || !strings.Contains(err.Error(), "refuses unsafe method POST") {
		t.Fatalf("Replay(write) error=%v", err)
	}
}

func TestReplayBoundsResponseAndReportsTruncation(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetReplayAuthorizer(func(context.Context, string) error { return nil })
	go func() { _ = tr.Start() }()
	waitForProxy(t, tr.ProxyAddr())
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), replayMaxBody+1))
	}))
	defer target.Close()
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr.record(&capFlow{Method: http.MethodGet, URL: u, Proto: "HTTP/1.1", ReqHeader: http.Header{}, Status: http.StatusOK, RespHeader: http.Header{}})
	rows, err := tr.Search("", 0, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("captured rows=%d err=%v", len(rows), err)
	}
	out, err := tr.Replay(context.Background(), rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Truncated || out.RespLen != replayMaxBody {
		t.Fatalf("replay result=%+v, want %d-byte truncation", out, replayMaxBody)
	}
	if out.SHA256 == "" {
		t.Fatal("replay did not return bounded response hash")
	}
}

func TestReplayRequiresAuthorizer(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("scope.example", http.MethodGet, "/", nil, nil))
	_, err := tr.Replay(context.Background(), onlyExchangeID(t, tr))
	if err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("Replay without authorizer error=%v", err)
	}
}

func TestReplayRefusesBodyCredentialsHostEscapeAndPassthrough(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetReplayAuthorizer(func(_ context.Context, target string) error {
		if target == "blocked.example" {
			return errors.New("outside scope")
		}
		return nil
	})
	for _, tc := range []struct {
		name string
		flow *capFlow
		pass bool
		want string
	}{
		{"body", newFlow("body.example", http.MethodGet, "/", []byte("body"), nil), false, "requests with a body"},
		{"credential", &capFlow{Method: http.MethodGet, URL: mustURL(t, "http://credential.example/"), Proto: "HTTP/1.1", ReqHeader: http.Header{"Authorization": {"Bearer ignored"}}, Status: 200, RespHeader: http.Header{}}, false, "credential-bearing"},
		{"proxy credential", &capFlow{Method: http.MethodGet, URL: mustURL(t, "http://credential.example/"), Proto: "HTTP/1.1", ReqHeader: http.Header{"Proxy-Authorization": {"Basic ignored"}}, Status: 200, RespHeader: http.Header{}}, false, "credential-bearing"},
		{"api key", &capFlow{Method: http.MethodGet, URL: mustURL(t, "http://credential.example/"), Proto: "HTTP/1.1", ReqHeader: http.Header{"X-Goog-Api-Key": {"ignored"}}, Status: 200, RespHeader: http.Header{}}, false, "credential-bearing"},
		{"URL credential", &capFlow{Method: http.MethodGet, URL: mustURL(t, "http://user:pass@credential.example/?access_token=ignored"), Proto: "HTTP/1.1", ReqHeader: http.Header{}, Status: 200, RespHeader: http.Header{}}, false, "credential-bearing URL"},
		{"host escape", &capFlow{Method: http.MethodGet, URL: mustURL(t, "http://allowed.example/"), Proto: "HTTP/1.1", HostOverride: "blocked.example", ReqHeader: http.Header{}, Status: 200, RespHeader: http.Header{}}, false, "host not authorized"},
		{"passthrough", newFlow("passthrough.example", http.MethodGet, "/", nil, nil), true, "passthrough host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr.record(tc.flow)
			if tc.pass {
				tr.pass.Store("passthrough.example", struct{}{})
				defer tr.pass.Delete("passthrough.example")
			}
			_, err := tr.Replay(context.Background(), onlyExchangeID(t, tr))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Replay error=%v, want %q", err, tc.want)
			}
			if _, err := tr.db.Exec(`DELETE FROM exchanges`); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
