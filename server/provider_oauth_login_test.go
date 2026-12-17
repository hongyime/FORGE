package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"forge/agent/oauth"
)

func oauthJSONRequest(t *testing.T, h http.Handler, tok, method, path string, body any, cookie string) (int, []byte, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: oauthSessionCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var issued string
	for _, c := range rec.Result().Cookies() {
		if c.Name == oauthSessionCookie {
			issued = c.Value
		}
	}
	return rec.Code, rec.Body.Bytes(), issued
}

func TestOAuthLoginStateBoundToSessionAndSingleUse(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	old := codexExchange
	codexExchange = func(context.Context, *http.Client, string, string, string, string, string) (oauth.CodexToken, error) {
		return oauth.CodexToken{AccessToken: "fixture-access", IDToken: "fixture-id", RefreshToken: "fixture-refresh"}, nil
	}
	t.Cleanup(func() { codexExchange = old })

	code, body, cookie := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/codex/login", map[string]any{}, "")
	if code != http.StatusOK || cookie == "" {
		t.Fatalf("login code/cookie = %d/%q body=%s", code, cookie, body)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM oauth_login_states WHERE session_nonce=$1`, cookie) })
	var start struct {
		AuthorizeURL string `json:"authorize_url"`
		State        string `json:"state"`
	}
	if err := json.Unmarshal(body, &start); err != nil || start.State == "" {
		t.Fatalf("login body = %s err=%v", body, err)
	}
	if !strings.HasPrefix(start.AuthorizeURL, oauth.CodexAuthorizeBase) {
		t.Fatalf("authorize_url = %q", start.AuthorizeURL)
	}

	complete := map[string]any{
		"name": uniqueProfileName("pkce-codex"), "model": fmt.Sprintf("gpt-test-%d", time.Now().UnixNano()),
		"state": start.State, "code": "auth-code",
	}
	if code, _, _ := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/codex/complete", complete, ""); code != http.StatusBadRequest {
		t.Fatalf("complete without session cookie = %d, want 400", code)
	}

	code, body, _ = oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/codex/complete", complete, cookie)
	if code != http.StatusOK {
		t.Fatalf("complete = %d body=%s", code, body)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID <= 0 {
		t.Fatalf("created = %s err=%v", body, err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(created.ID) })

	if code, _, _ := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/codex/complete", complete, cookie); code != http.StatusBadRequest {
		t.Fatalf("reused state = %d, want 400", code)
	}
}

func TestOAuthLoginClaudeFlow(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	oldID, oldExch := claudeClientIDFetch, claudeExchange
	claudeClientIDFetch = func(context.Context, *http.Client, string) (string, error) { return "fixture-claude-client", nil }
	claudeExchange = func(context.Context, *http.Client, string, string, string, string) (oauth.ClaudeToken, error) {
		return oauth.ClaudeToken{AccessToken: "fixture-access", RefreshToken: "fixture-refresh", ExpiresAt: time.Now().Add(time.Hour).Unix()}, nil
	}
	t.Cleanup(func() { claudeClientIDFetch, claudeExchange = oldID, oldExch })

	code, body, cookie := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/login", map[string]any{}, "")
	if code != http.StatusOK || cookie == "" {
		t.Fatalf("login code/cookie = %d/%q body=%s", code, cookie, body)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM oauth_login_states WHERE session_nonce=$1`, cookie) })
	var start struct {
		AuthorizeURL string `json:"authorize_url"`
		State        string `json:"state"`
	}
	if err := json.Unmarshal(body, &start); err != nil || start.State == "" {
		t.Fatalf("login body = %s err=%v", body, err)
	}
	if !strings.HasPrefix(start.AuthorizeURL, oauth.ClaudeAuthorizeBase) {
		t.Fatalf("authorize_url = %q", start.AuthorizeURL)
	}

	complete := map[string]any{
		"name": uniqueProfileName("pkce-claude"), "model": fmt.Sprintf("claude-test-%d", time.Now().UnixNano()),
		"state": start.State, "code": "auth-code",
	}
	code, body, _ = oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/complete", complete, cookie)
	if code != http.StatusOK {
		t.Fatalf("complete = %d body=%s", code, body)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID <= 0 {
		t.Fatalf("created = %s err=%v", body, err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(created.ID) })

	if code, _, _ := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/complete", complete, cookie); code != http.StatusBadRequest {
		t.Fatalf("reused state = %d, want 400", code)
	}
}

func TestOAuthLoginUnsupportedProvider(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	if code, _, _ := oauthJSONRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/gemini/login", map[string]any{}, ""); code != http.StatusNotFound {
		t.Fatalf("gemini login = %d, want 404", code)
	}
}
