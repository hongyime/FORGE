package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeUsesTenTokenProviderShapes(t *testing.T) {
	for _, tc := range []struct {
		name, provider, path, field string
	}{
		{"anthropic", "anthropic", "/v1/messages", "max_tokens"},
		{"responses", "openai-responses", "/responses", "max_output_tokens"},
		{"gemini", "gemini", "/v1beta/models/test-model:generateContent", "maxOutputTokens"},
		{"openai", "openai", "/chat/completions", "max_tokens"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != tc.path {
					t.Fatalf("request = %s %s", r.Method, r.URL.Path)
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if tc.provider == "gemini" {
					got := body["generationConfig"].(map[string]any)[tc.field]
					if got != float64(10) {
						t.Fatalf("%s = %v, want 10", tc.field, got)
					}
				} else if got := body[tc.field]; got != float64(10) {
					t.Fatalf("%s = %v, want 10", tc.field, got)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()

			result := Probe(context.Background(), ProbeConfig{Provider: tc.provider, BaseURL: srv.URL, Model: "test-model", APIKey: "test-key"})
			if !result.Healthy || result.Status != http.StatusNoContent || result.Detail != "" {
				t.Fatalf("result = %+v", result)
			}
		})
	}
}

func TestProbeReplaysOAuth401OnceAndMasksSecrets(t *testing.T) {
	const oldToken = "old-access-secret"
	const newToken = "new-access-secret"
	const refresh = "refresh-secret"
	var calls, refreshes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			refreshes++
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": newToken, "expires_in": 3600})
		case "/v1/messages":
			calls++
			if calls == 1 {
				if r.Header.Get("Authorization") != "Bearer "+oldToken {
					t.Fatalf("first authorization = %q", r.Header.Get("Authorization"))
				}
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+newToken {
				t.Fatalf("replay authorization = %q", r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	result := Probe(context.Background(), ProbeConfig{Provider: "claude", BaseURL: srv.URL, TokenURL: srv.URL + "/token", Model: "claude-test", Store: &memoryBundleStore{raw: claudeBundle(oldToken, refresh, time.Now().Add(time.Hour).Unix())}})
	if !result.Healthy || calls != 2 || refreshes != 1 {
		t.Fatalf("result/calls/refreshes = %+v/%d/%d", result, calls, refreshes)
	}
	if strings.Contains(result.Detail, oldToken) || strings.Contains(result.Detail, newToken) || strings.Contains(result.Detail, refresh) {
		t.Fatalf("probe detail leaked a secret: %q", result.Detail)
	}
}

func TestProbeRejectsNon2xxWithoutLeakingOrExceedingDetailLimit(t *testing.T) {
	const secret = "Bearer secret-token-must-not-leak"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(secret + " " + strings.Repeat("x", 400)))
	}))
	defer srv.Close()
	result := Probe(context.Background(), ProbeConfig{Provider: "openai", BaseURL: srv.URL, Model: "test", APIKey: "api-key-must-not-leak"})
	if result.Healthy || result.Status != http.StatusInternalServerError || len(result.Detail) > 200 {
		t.Fatalf("result = %+v", result)
	}
	if strings.Contains(result.Detail, "secret-token") || strings.Contains(result.Detail, "api-key") || strings.Contains(result.Detail, "Bearer") {
		t.Fatalf("secret leaked in detail: %q", result.Detail)
	}
}

func TestProbeUsesExplicitProxyAndHonorsCancellationAndTimeout(t *testing.T) {
	proxyCalls := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyCalls++; w.WriteHeader(http.StatusOK) }))
	defer proxy.Close()
	result := Probe(context.Background(), ProbeConfig{Provider: "openai", BaseURL: "http://unreachable.invalid", Model: "test", APIKey: "secret", Proxy: proxy.URL})
	if !result.Healthy || proxyCalls != 1 {
		t.Fatalf("proxy result/calls = %+v/%d", result, proxyCalls)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(100 * time.Millisecond) }))
	defer slow.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []ProbeConfig{
		{Provider: "openai", BaseURL: slow.URL, Model: "test", APIKey: "secret", Timeout: 15 * time.Millisecond},
		{Provider: "openai", BaseURL: slow.URL, Model: "test", APIKey: "secret"},
	} {
		if tc.Timeout == 0 {
			tcContext := ctx
			result = Probe(tcContext, tc)
		} else {
			result = Probe(context.Background(), tc)
		}
		if result.Healthy || result.Status != 0 || result.Detail == "" || strings.Contains(result.Detail, "secret") {
			t.Fatalf("failed probe = %+v", result)
		}
	}
}
