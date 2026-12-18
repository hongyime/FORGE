package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

// TestDirectAPIKeyProfileDispatchesWithoutKeyring proves the keyring-free
// Antigravity/Gemini path: an ordinary OpenAI-compatible HTTP profile with a
// sealed API key dispatches with that bearer and never echoes the key.
func TestDirectAPIKeyProfileDispatchesWithoutKeyring(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	const secret = "sk-direct-secret"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Fatalf("dispatch path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Fatalf("dispatch auth = %q", got)
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"direct-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniqueProfileName("direct-gemini"), Format: "openai", Model: "google/gemini-test", BaseURL: upstream.URL, APIKey: secret, Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
	s.invalidateProfileAgents()

	prov, _, ok := s.providerForProfile(id)
	if !ok {
		t.Fatal("direct API-key profile did not build a provider")
	}
	msg, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err != nil || msg.Text() != "direct-ok" {
		t.Fatalf("complete = %q, %v", msg.Text(), err)
	}

	code, body := credsRequest(t, h, tok, http.MethodGet, "/api/llm/profiles", nil)
	if code != http.StatusOK {
		t.Fatalf("profiles = %d %s", code, body)
	}
	if bytes.Contains(body, []byte(secret)) {
		t.Fatalf("profiles response leaked the API key: %s", body)
	}
}
