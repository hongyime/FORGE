package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPKCEAndStateShape(t *testing.T) {
	a, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewPKCE()
	if a.Verifier == b.Verifier {
		t.Fatal("PKCE verifier reused")
	}
	if len(a.Verifier) != 43 || len(a.Challenge) != 43 {
		t.Fatalf("verifier/challenge lengths = %d/%d, want 43/43", len(a.Verifier), len(a.Challenge))
	}
	state, _ := NewLoginState()
	if !reCodexState.MatchString(state) {
		t.Fatalf("state %q does not match the callback contract", state)
	}
}

func TestCodexAuthorizeURL(t *testing.T) {
	pkce, _ := NewPKCE()
	state, _ := NewLoginState()
	redirect := "http://127.0.0.1:1455/auth/callback"
	raw, err := CodexAuthorizeURL(pkce.Challenge, state, redirect, "dynamic_agent_client")
	if err != nil {
		t.Fatalf("authorize url: %v", err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "auth.openai.com" || u.Path != "/api/accounts/authorize" {
		t.Fatalf("wrong endpoint: %s", raw)
	}
	q := u.Query()
	for key, want := range map[string]string{
		"response_type": "code", "client_id": "dynamic_agent_client", "redirect_uri": redirect,
		"code_challenge": pkce.Challenge, "code_challenge_method": "S256", "state": state, "scope": CodexScope,
	} {
		if got := q.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}

	for _, tc := range []struct{ name, challenge, state, redirect, client string }{
		{"short challenge", "abc", state, redirect, "dynamic_agent_client"},
		{"bad state", pkce.Challenge, "short", redirect, "dynamic_agent_client"},
		{"bad redirect", pkce.Challenge, state, "http://evil.example/cb", "dynamic_agent_client"},
		{"bad client", pkce.Challenge, state, redirect, "not-a-client"},
	} {
		if _, err := CodexAuthorizeURL(tc.challenge, tc.state, tc.redirect, tc.client); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}
}

func TestExchangeCodexCode(t *testing.T) {
	const access, id, refresh = "fixture-access", "fixture-id", "fixture-refresh"
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		gotForm = r.PostForm
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "id_token": id, "refresh_token": refresh})
	}))
	defer srv.Close()

	tok, err := ExchangeCodexCode(context.Background(), srv.Client(), srv.URL+"/oauth/token", "the-code", "the-verifier", "http://127.0.0.1:1455/auth/callback", "dynamic_agent_client")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if tok.AccessToken != access || tok.IDToken != id || tok.RefreshToken != refresh {
		t.Fatalf("token = %+v", tok)
	}
	for key, want := range map[string]string{
		"grant_type": "authorization_code", "code": "the-code", "code_verifier": "the-verifier",
		"redirect_uri": "http://127.0.0.1:1455/auth/callback", "client_id": "dynamic_agent_client",
	} {
		if got := gotForm.Get(key); got != want {
			t.Errorf("form %s = %q, want %q", key, got, want)
		}
	}
	bundle, err := CodexAuthBundle(tok)
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if err := ValidateCodexAuthJSON(bundle); err != nil {
		t.Fatalf("bundle does not validate: %v", err)
	}
}

func TestClaudeAuthorizeURL(t *testing.T) {
	pkce, _ := NewPKCE()
	state, _ := NewLoginState()
	raw, err := ClaudeAuthorizeURL("fixture-client", pkce.Challenge, state)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "claude.com" || u.Path != "/cai/oauth/authorize" {
		t.Fatalf("wrong endpoint: %s", raw)
	}
	q := u.Query()
	for key, want := range map[string]string{
		"client_id": "fixture-client", "response_type": "code", "redirect_uri": ClaudeLoginRedirect,
		"scope": ClaudeLoginScope, "code_challenge": pkce.Challenge, "code_challenge_method": "S256", "state": state,
	} {
		if got := q.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if _, err := ClaudeAuthorizeURL("", pkce.Challenge, state); err == nil {
		t.Error("empty client id accepted")
	}
	if _, err := ClaudeAuthorizeURL("fixture-client", "short", state); err == nil {
		t.Error("short challenge accepted")
	}
}

func TestFetchClaudeClientID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"client_id":"fixture-metadata-client"}`))
	}))
	defer srv.Close()
	got, err := FetchClaudeClientID(context.Background(), srv.Client(), srv.URL)
	if err != nil || got != "fixture-metadata-client" {
		t.Fatalf("got %q, %v", got, err)
	}
	srv.Close()
	if _, err := FetchClaudeClientID(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("expected an error for an unreachable metadata endpoint")
	}
}

func TestExchangeClaudeCode(t *testing.T) {
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		if ct := r.Header.Get("content-type"); ct != "application/json" {
			t.Errorf("content-type = %q", ct)
		}
		_, _ = w.Write([]byte(`{"access_token":"fixture-access","refresh_token":"fixture-refresh","expires_in":600}`))
	}))
	defer srv.Close()
	tok, err := ExchangeClaudeCode(context.Background(), srv.Client(), srv.URL+"/token", "the-code", "the-verifier", "fixture-client")
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "fixture-access" || tok.RefreshToken != "fixture-refresh" || tok.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("token = %+v", tok)
	}
	for k, want := range map[string]string{
		"grant_type": "authorization_code", "code": "the-code", "client_id": "fixture-client",
		"code_verifier": "the-verifier", "redirect_uri": ClaudeLoginRedirect,
	} {
		if body[k] != want {
			t.Errorf("%s = %q, want %q", k, body[k], want)
		}
	}
	bundle, err := ClaudeAuthBundle(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateClaudeBundle(bundle); err != nil {
		t.Fatalf("bundle invalid: %v", err)
	}
}

func TestExchangeCodexCodeErrorsDoNotLeakBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","detail":"sk-should-never-appear"}`))
	}))
	defer srv.Close()
	_, err := ExchangeCodexCode(context.Background(), srv.Client(), srv.URL+"/oauth/token", "c", "v", "http://127.0.0.1:1455/auth/callback", "dynamic_agent_client")
	if err == nil {
		t.Fatal("expected an error on 401")
	}
	if strings.Contains(err.Error(), "sk-should-never-appear") {
		t.Fatalf("error leaked the response body: %v", err)
	}
}
