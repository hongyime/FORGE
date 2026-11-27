package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

func TestOAuthEnrollmentStatusVerifyAndRevokeNeverExposeBundle(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	const secret = "refresh-secret-must-not-leak"
	for _, flow := range []string{"browser-pkce", "device-code"} {
		code, body := credsRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/enroll", map[string]any{
			"name": uniqueProfileName("oauth-claude"), "model": "claude-test-" + flow, "flow": flow,
			"token_bundle": map[string]any{"claudeAiOauth": map[string]any{"accessToken": "sk-ant-oat01-fixture", "refreshToken": secret, "expiresAt": 0}},
		})
		if code != http.StatusOK || bytes.Contains(body, []byte(secret)) {
			t.Fatalf("%s enroll code/body=%d/%s", flow, code, body)
		}
		var created struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(body, &created); err != nil || created.ID <= 0 {
			t.Fatalf("created=%s err=%v", body, err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(created.ID) })
		for _, action := range []string{"status", "verify", "revoke"} {
			code, body = credsRequest(t, h, tok, http.MethodPost, "/api/llm/profiles/"+fmt.Sprint(created.ID)+"/oauth/"+action, nil)
			if code != http.StatusOK || bytes.Contains(body, []byte(secret)) {
				t.Fatalf("%s %s code/body=%d/%s", flow, action, code, body)
			}
		}
	}
}

func TestOAuthProfileResolutionFailsClosed(t *testing.T) {
	m, s, _, _ := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniqueProfileName("oauth-blocked"), Kind: "oauth", Format: "anthropic", Model: "claude-expired", CredentialSourceRef: "claude", CredentialVerificationState: "expired"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
	p, _, ok := s.providerForProfile(id)
	if !ok {
		t.Fatal("oauth relogin provider must remain selected rather than fall back")
	}
	_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
	if !errors.Is(err, db.ErrOAuthReLoginRequired) {
		t.Fatalf("expired OAuth profile fell through instead of requiring login: %v", err)
	}
}

func TestUnsupportedOAuthAdapterFailsClosed(t *testing.T) {
	_, err := (&Server{}).oauthProviderForProfile(&db.LLMProfile{ID: 1, Kind: "oauth", CredentialSourceRef: "kiro-cli", CredentialVerificationState: "ready"})
	if !errors.Is(err, db.ErrOAuthReLoginRequired) {
		t.Fatalf("unsupported direct OAuth adapter error = %v", err)
	}
}

func TestGeminiAndCopilotEnrollmentMasksBundles(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	for _, tc := range []struct {
		provider, model, secret string
		bundle                  map[string]any
	}{
		{"gemini", "gemini-oauth-test", "gemini-refresh-secret", map[string]any{"accessToken": "gemini-access", "refreshToken": "gemini-refresh-secret", "expiresAt": 0}},
		{"copilot", "copilot-oauth-test", "github-source-secret", map[string]any{"githubToken": "github-source-secret"}},
	} {
		code, body := credsRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/"+tc.provider+"/enroll", map[string]any{"name": uniqueProfileName(tc.provider), "model": tc.model, "flow": "import", "token_bundle": tc.bundle})
		if code != http.StatusOK || bytes.Contains(body, []byte(tc.secret)) {
			t.Fatalf("%s enrollment=%d/%s", tc.provider, code, body)
		}
		var out struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.ID == 0 {
			t.Fatalf("%s result=%s err=%v", tc.provider, body, err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(out.ID) })
	}
}
