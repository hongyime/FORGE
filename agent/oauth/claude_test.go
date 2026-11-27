package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/internal/norma/llm"
)

type memoryBundleStore struct {
	mu    sync.Mutex
	raw   []byte
	saves int
}

func (s *memoryBundleStore) Load() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.raw...), nil
}

func (s *memoryBundleStore) Save(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw = append(s.raw[:0], raw...)
	s.saves++
	return nil
}

func claudeBundle(access, refresh string, expiresAt int64) []byte {
	b, _ := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": access, "refreshToken": refresh, "expiresAt": expiresAt,
	}})
	return b
}

func collectOAuthStream(p llm.Provider, ctx context.Context) (string, error) {
	var text strings.Builder
	for ev, err := range p.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
		}
	}
	return text.String(), nil
}

func TestClaudeRefreshStreamsAndMasksSecrets(t *testing.T) {
	const secret = "sk-ant-oat01-secret-never-return"
	var refreshes int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			refreshes++
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": secret, "refresh_token": "next-refresh", "expires_in": 3600})
		case "/v1/messages":
			if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
				t.Fatalf("authorization = %q", got)
			}
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer upstream.Close()

	store := &memoryBundleStore{raw: claudeBundle("expired", "refresh", time.Now().Add(-time.Minute).Unix())}
	p, err := NewClaude(ClaudeConfig{Model: "claude-test", APIBase: upstream.URL, TokenURL: upstream.URL + "/token", Store: store})
	if err != nil {
		t.Fatal(err)
	}
	got, err := collectOAuthStream(p, context.Background())
	if err != nil || got != "ok" {
		t.Fatalf("stream = %q, %v", got, err)
	}
	if refreshes != 1 || store.saves != 1 {
		t.Fatalf("refreshes/saves = %d/%d, want 1/1", refreshes, store.saves)
	}
	if raw, _ := store.Load(); !strings.Contains(string(raw), secret) {
		t.Fatal("refresh was not persisted")
	}
	if strings.Contains(p.String(), secret) {
		t.Fatal("provider String leaked token")
	}
}

func TestClaude401CancellationTimeoutAndMalformedFailuresRequireRelogin(t *testing.T) {
	t.Run("single replay", func(t *testing.T) {
		var calls, refreshes int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				refreshes++
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "sk-ant-oat01-new", "expires_in": 3600})
				return
			}
			calls++
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		p, err := NewClaude(ClaudeConfig{APIBase: srv.URL, TokenURL: srv.URL + "/token", Store: &memoryBundleStore{raw: claudeBundle("sk-ant-oat01-old", "refresh", time.Now().Add(time.Hour).Unix())}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || calls != 2 || refreshes != 1 {
			t.Fatalf("err/calls/refreshes = %v/%d/%d", err, calls, refreshes)
		}
	})
	t.Run("malformed refresh", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not-json")) }))
		defer srv.Close()
		p, _ := NewClaude(ClaudeConfig{TokenURL: srv.URL, Store: &memoryBundleStore{raw: claudeBundle("expired", "refresh", time.Now().Add(-time.Hour).Unix())}})
		_, err := collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || strings.Contains(err.Error(), "refresh") {
			t.Fatalf("malformed refresh error = %v", err)
		}
	})
	t.Run("cancellation and timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond) }))
		defer srv.Close()
		store := &memoryBundleStore{raw: claudeBundle("sk-ant-oat01-ok", "", 0)}
		p, _ := NewClaude(ClaudeConfig{APIBase: srv.URL, Store: store, HTTPClient: &http.Client{Timeout: 15 * time.Millisecond}})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := collectOAuthStream(p, ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel = %v", err)
		}
		_, err = collectOAuthStream(p, context.Background())
		if err == nil || errors.Is(err, ErrReLoginRequired) {
			t.Fatalf("timeout = %v", err)
		}
	})
}
