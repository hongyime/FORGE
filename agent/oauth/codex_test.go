package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func codexBundle(access, refresh, id string) []byte {
	b, _ := json.Marshal(map[string]any{"auth_mode": "chatgpt", "tokens": map[string]any{
		"access_token": access, "refresh_token": refresh, "id_token": id,
	}})
	return b
}

func unexpiredJWT() string {
	payload, _ := json.Marshal(map[string]int64{"exp": time.Now().Add(time.Hour).Unix()})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestCodexAuthJSONRefreshAndStream(t *testing.T) {
	const token = "new-access-token"
	var refreshes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			refreshes++
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "id_token": "new-id"})
		case "/backend-api/codex/responses":
			if got := r.Header.Get("Authorization"); got != "Bearer "+token {
				t.Fatalf("authorization=%q", got)
			}
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"done\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n"))
		}
	}))
	defer srv.Close()
	store := &memoryBundleStore{raw: codexBundle("bad.token.value", "refresh", "id")}
	p, err := NewCodex(CodexConfig{Model: "gpt-test", APIBase: srv.URL + "/backend-api/codex", TokenURL: srv.URL + "/oauth/token", Store: store})
	if err != nil {
		t.Fatal(err)
	}
	got, err := collectOAuthStream(p, context.Background())
	if err != nil || got != "done" || refreshes != 1 || store.saves != 1 {
		t.Fatalf("stream=%q err=%v refreshes=%d saves=%d", got, err, refreshes, store.saves)
	}
}

func TestCodex401MalformedCancellationAndNoFallback(t *testing.T) {
	t.Run("401 replays once", func(t *testing.T) {
		var calls int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/oauth/token" {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "new", "id_token": "id"})
				return
			}
			calls++
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		p, _ := NewCodex(CodexConfig{APIBase: srv.URL, TokenURL: srv.URL + "/oauth/token", Store: &memoryBundleStore{raw: codexBundle("bad.token.value", "refresh", "id")}})
		_, err := collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || calls != 2 {
			t.Fatalf("err/calls=%v/%d", err, calls)
		}
	})
	t.Run("malformed auth json", func(t *testing.T) {
		p, err := NewCodex(CodexConfig{Store: &memoryBundleStore{raw: []byte(`{"tokens":{"access_token":"only"}}`)}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("cancellation and timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond) }))
		defer srv.Close()
		p, _ := NewCodex(CodexConfig{APIBase: srv.URL, Store: &memoryBundleStore{raw: codexBundle(unexpiredJWT(), "refresh", "id")}, HTTPClient: &http.Client{Timeout: 15 * time.Millisecond}})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := collectOAuthStream(p, ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel=%v", err)
		}
		_, err = collectOAuthStream(p, context.Background())
		if err == nil || strings.Contains(err.Error(), "header.payload.signature") {
			t.Fatalf("timeout=%v", err)
		}
	})
}
