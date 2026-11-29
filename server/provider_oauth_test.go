package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

func TestOAuthEnrollmentStatusVerifyAndRevokeNeverExposeBundle(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("probe path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	const secret = "refresh-secret-must-not-leak"
	for _, flow := range []string{"browser-pkce", "device-code"} {
		code, body := credsRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/enroll", map[string]any{
			"name": uniqueProfileName("oauth-claude"), "model": "claude-test-" + flow, "base_url": upstream.URL, "flow": flow,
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
	for _, adapter := range []string{"opencode", "pi", "agy", "kiro-cli"} {
		t.Run(adapter, func(t *testing.T) {
			_, err := (&Server{}).oauthProviderForProfile(&db.LLMProfile{ID: 1, Kind: "oauth", CredentialSourceRef: adapter, CredentialVerificationState: "ready"})
			if !errors.Is(err, db.ErrOAuthReLoginRequired) {
				t.Fatalf("unsupported direct OAuth adapter error = %v", err)
			}
		})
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

func TestOAuthVerifyAndTaskPreflightUseLiveProbeWithoutFallback(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	const token = "oauth-access-secret"
	const responseSecret = "Bearer response-secret-must-not-leak"
	var healthyCalls, paidCalls int
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		healthyCalls++
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("verify path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Fatalf("verify auth = %q", got)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["max_tokens"] != float64(10) {
			t.Fatalf("verify max_tokens = %v", body["max_tokens"])
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()

	code, body := credsRequest(t, h, tok, http.MethodPost, "/api/llm/oauth/claude/enroll", map[string]any{
		"name": uniqueProfileName("oauth-live"), "model": "claude-test", "base_url": healthy.URL, "flow": "import",
		"token_bundle": map[string]any{"claudeAiOauth": map[string]any{"accessToken": token}},
	})
	if code != http.StatusOK {
		t.Fatalf("enroll = %d: %s", code, body)
	}
	var enrolled struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &enrolled); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(enrolled.ID) })
	code, body = credsRequest(t, h, tok, http.MethodPost, "/api/llm/profiles/"+fmt.Sprint(enrolled.ID)+"/oauth/verify", nil)
	if code != http.StatusOK || healthyCalls != 1 || bytes.Contains(body, []byte(token)) {
		t.Fatalf("verify = %d calls=%d body=%s", code, healthyCalls, body)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(responseSecret))
	}))
	defer unhealthy.Close()
	oauthID, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniqueProfileName("oauth-preflight"), Kind: "oauth", Format: "anthropic", Model: "claude-test", BaseURL: unhealthy.URL, CredentialSourceRef: "claude", CredentialVerificationState: "ready"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(oauthID) })
	bundle, _ := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{"accessToken": token}})
	if err := m.pg.SaveOAuthTokenBundle(oauthID, string(bundle), s.vault().seal); err != nil {
		t.Fatal(err)
	}
	paid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { paidCalls++; w.WriteHeader(http.StatusOK) }))
	defer paid.Close()
	paidID, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniqueProfileName("paid-fallback"), Format: "openai", Model: "paid", BaseURL: paid.URL, APIKey: "paid-api-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(paidID) })
	task, err := m.CreateTaskWithOptions("probe task", "must not fall back", db.TaskCreateOptions{LLMProfileIDs: []int64{oauthID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	err = s.preflightTaskLLM(context.Background(), task)
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), responseSecret) || paidCalls != 0 {
		t.Fatalf("preflight err/paid calls = %v/%d", err, paidCalls)
	}
	profile, err := m.pg.ProfileByID(oauthID)
	if err != nil || profile.CredentialVerificationState == "ready" {
		t.Fatalf("unhealthy OAuth profile stayed dispatchable: %+v, %v", profile, err)
	}
	if _, err := m.pg.Exec(`UPDATE llm_profiles SET credential_verification_state='ready' WHERE id=$1`, oauthID); err != nil {
		t.Fatal(err)
	}
	started := false
	s.legacyEngineStart = func(*Task) { started = true }
	s.startAdmittedTask(task, "bootstrap")
	if started || !task.lifecycleSnapshot().Queued || paidCalls != 0 {
		t.Fatalf("unhealthy preflight dispatched/fell back: started=%v queued=%v paid=%d", started, task.lifecycleSnapshot().Queued, paidCalls)
	}
}
