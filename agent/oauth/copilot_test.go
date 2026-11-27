package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func copilotBundle(source string) []byte {
	b, _ := json.Marshal(map[string]any{"githubToken": source})
	return b
}

func TestCopilotMintsCachesAndStreams(t *testing.T) {
	const source, bearer = "github-source-secret", "copilot-bearer-secret"
	var mints int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/copilot_internal/v2/token":
			mints++
			if got := r.Header.Get("Authorization"); got != "Bearer "+source {
				t.Fatalf("mint authorization=%q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": bearer, "expires_at": time.Now().Add(time.Hour).Unix()})
		case "/chat/completions":
			if got := r.Header.Get("Authorization"); got != "Bearer "+bearer {
				t.Fatalf("chat authorization=%q", got)
			}
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"copilot ok\"}}]}\n\ndata: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n"))
		}
	}))
	defer srv.Close()
	p, err := NewCopilot(CopilotConfig{Model: "gpt-test", MintURL: srv.URL + "/copilot_internal/v2/token", APIBase: srv.URL, Store: &memoryBundleStore{raw: copilotBundle(source)}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := collectOAuthStream(p, context.Background())
		if err != nil || got != "copilot ok" {
			t.Fatalf("stream=%q err=%v", got, err)
		}
	}
	if mints != 1 || strings.Contains(p.String(), source) || strings.Contains(p.String(), bearer) {
		t.Fatalf("mints/string=%d/%s", mints, p.String())
	}
}

func TestCopilot401CancellationTimeoutAndMalformedRequireRelogin(t *testing.T) {
	t.Run("one replay", func(t *testing.T) {
		var mints, calls int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/copilot_internal/v2/token" {
				mints++
				_ = json.NewEncoder(w).Encode(map[string]any{"token": "bearer", "expires_at": time.Now().Add(time.Hour).Unix()})
				return
			}
			calls++
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		p, _ := NewCopilot(CopilotConfig{MintURL: srv.URL + "/copilot_internal/v2/token", APIBase: srv.URL, Store: &memoryBundleStore{raw: copilotBundle("source")}})
		_, err := collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || calls != 2 || mints != 2 {
			t.Fatalf("err/calls/mints=%v/%d/%d", err, calls, mints)
		}
	})
	t.Run("malformed mint and canceled chat", func(t *testing.T) {
		malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not-json")) }))
		defer malformed.Close()
		p, _ := NewCopilot(CopilotConfig{MintURL: malformed.URL, Store: &memoryBundleStore{raw: copilotBundle("source-secret")}})
		_, err := collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || strings.Contains(err.Error(), "source-secret") {
			t.Fatalf("malformed=%v", err)
		}

		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond) }))
		defer slow.Close()
		p, _ = NewCopilot(CopilotConfig{APIBase: slow.URL, Store: &memoryBundleStore{raw: []byte(`{"copilotToken":"cached","expiresAt":0}`)}, HTTPClient: &http.Client{Timeout: 15 * time.Millisecond}})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = collectOAuthStream(p, ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel=%v", err)
		}
		_, err = collectOAuthStream(p, context.Background())
		if err == nil || errors.Is(err, ErrReLoginRequired) {
			t.Fatalf("timeout=%v", err)
		}
	})
}
