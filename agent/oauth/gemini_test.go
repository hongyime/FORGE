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

	"forge/internal/norma/llm"
)

func geminiBundle(access, refresh string, expiresAt int64) []byte {
	b, _ := json.Marshal(map[string]any{"accessToken": access, "refreshToken": refresh, "expiresAt": expiresAt, "clientId": "fixture-client"})
	return b
}

func TestGeminiRefreshStreamsAndMasksSecrets(t *testing.T) {
	const bearer = "gemini-access-secret"
	var refreshes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			refreshes++
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": bearer, "expires_in": 3600})
		case "/v1beta/models/gemini-test:streamGenerateContent":
			if got := r.Header.Get("Authorization"); got != "Bearer "+bearer {
				t.Fatalf("authorization=%q", got)
			}
			w.Header().Set("content-type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"gemini ok\"}]},\"finishReason\":\"STOP\"}]}\n\n"))
		}
	}))
	defer srv.Close()
	p, err := NewGemini(GeminiConfig{Model: "gemini-test", APIBase: srv.URL, TokenURL: srv.URL + "/token", Store: &memoryBundleStore{raw: geminiBundle("expired", "refresh", time.Now().Add(-time.Hour).Unix())}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := collectOAuthStream(p, context.Background())
	if err != nil || got != "gemini ok" || refreshes != 1 {
		t.Fatalf("stream=%q err=%v refreshes=%d", got, err, refreshes)
	}
	if strings.Contains(p.String(), bearer) {
		t.Fatal("provider String leaked token")
	}
}

func TestGemini401CancellationTimeoutAndMalformedRequireRelogin(t *testing.T) {
	t.Run("one replay", func(t *testing.T) {
		var calls, refreshes int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				refreshes++
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "new", "expires_in": 3600})
				return
			}
			calls++
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		p, _ := NewGemini(GeminiConfig{APIBase: srv.URL, TokenURL: srv.URL + "/token", Store: &memoryBundleStore{raw: geminiBundle("ready", "refresh", 0)}})
		_, err := collectOAuthStream(p, context.Background())
		if !errors.Is(err, ErrReLoginRequired) || calls != 2 || refreshes != 1 {
			t.Fatalf("err/calls/refreshes=%v/%d/%d", err, calls, refreshes)
		}
	})
	t.Run("malformed and canceled", func(t *testing.T) {
		malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not-json")) }))
		defer malformed.Close()
		broken, _ := NewGemini(GeminiConfig{APIBase: malformed.URL, Store: &memoryBundleStore{raw: geminiBundle("access-secret", "", 0)}})
		_, _, _, err := broken.Complete(context.Background(), llm.CompletionRequest{})
		if err == nil || strings.Contains(err.Error(), "access-secret") {
			t.Fatalf("malformed=%v", err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond) }))
		defer srv.Close()
		p, _ := NewGemini(GeminiConfig{APIBase: srv.URL, Store: &memoryBundleStore{raw: geminiBundle("ready", "", 0)}, HTTPClient: &http.Client{Timeout: 15 * time.Millisecond}})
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
