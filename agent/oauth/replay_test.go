package oauth

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// secretShapes are the patterns a committed fixture must never match. The list
// covers the credential prefixes the direct adapters exchange (Anthropic,
// OpenAI JWT, GitHub, Google, Slack, AWS) plus real email addresses.
var secretShapes = []*regexp.Regexp{
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|ghr|ghs)_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`AIza[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`xox[abpsr]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`AKIA[A-Z0-9]{16}`),
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

// sanitizeFrame replaces anything shaped like a real credential with a stable
// placeholder. Recording runs through it before anything touches disk.
func sanitizeFrame(frame []byte) []byte {
	out := string(frame)
	for i, re := range secretShapes {
		out = re.ReplaceAllString(out, fmt.Sprintf("<REDACTED:%d>", i))
	}
	return []byte(out)
}

func loadFixture(t *testing.T, provider, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", provider, name))
	if err != nil {
		t.Fatalf("read fixture %s/%s: %v", provider, name, err)
	}
	return raw
}

func fixtureContentType(body []byte) string {
	if strings.Contains(string(body), "data: ") || strings.Contains(string(body), "event: ") {
		return "text/event-stream"
	}
	return "application/json"
}

// replayServer serves fixture bodies by request path. When
// FORGE_OAUTH_RECORD_DIR is set it also writes every served exchange there,
// sanitized, so an operator can refresh fixtures from a live run and review the
// output before committing it.
func replayServer(t *testing.T, routes map[string][]byte) *httptest.Server {
	t.Helper()
	recordDir := os.Getenv("FORGE_OAUTH_RECORD_DIR")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			t.Errorf("replay: unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("content-type", fixtureContentType(body))
		_, _ = w.Write(body)
		if recordDir == "" {
			return
		}
		name := strings.Trim(strings.ReplaceAll(r.URL.Path, "/", "_"), "_")
		if err := os.MkdirAll(recordDir, 0o700); err != nil {
			t.Errorf("record: %v", err)
			return
		}
		if err := os.WriteFile(filepath.Join(recordDir, name), sanitizeFrame(body), 0o600); err != nil {
			t.Errorf("record write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReplayFixturesDriveDirectAdapters(t *testing.T) {
	t.Run("claude", func(t *testing.T) {
		srv := replayServer(t, map[string][]byte{"/v1/messages": loadFixture(t, "claude", "messages.sse")})
		p, err := NewClaude(ClaudeConfig{Model: "claude-test", APIBase: srv.URL, TokenURL: srv.URL + "/token",
			Store: &memoryBundleStore{raw: claudeBundle("fixture-access", "fixture-refresh", time.Now().Add(time.Hour).Unix())}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := collectOAuthStream(p, context.Background()); err != nil || got != "ok" {
			t.Fatalf("stream=%q err=%v", got, err)
		}
	})

	t.Run("codex", func(t *testing.T) {
		srv := replayServer(t, map[string][]byte{"/backend-api/codex/responses": loadFixture(t, "codex", "responses.sse")})
		p, err := NewCodex(CodexConfig{Model: "gpt-test", APIBase: srv.URL + "/backend-api/codex", TokenURL: srv.URL + "/oauth/token",
			Store: &memoryBundleStore{raw: codexBundle(unexpiredJWT(), "refresh", unexpiredJWT())}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := collectOAuthStream(p, context.Background()); err != nil || got != "done" {
			t.Fatalf("stream=%q err=%v", got, err)
		}
	})

	t.Run("gemini", func(t *testing.T) {
		srv := replayServer(t, map[string][]byte{"/v1beta/models/gemini-test:streamGenerateContent": loadFixture(t, "gemini", "stream.sse")})
		p, err := NewGemini(GeminiConfig{Model: "gemini-test", APIBase: srv.URL, TokenURL: srv.URL + "/token",
			Store: &memoryBundleStore{raw: geminiBundle("fixture-access", "fixture-refresh", time.Now().Add(time.Hour).Unix())}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := collectOAuthStream(p, context.Background()); err != nil || got != "gemini ok" {
			t.Fatalf("stream=%q err=%v", got, err)
		}
	})

	t.Run("copilot", func(t *testing.T) {
		srv := replayServer(t, map[string][]byte{
			"/copilot_internal/v2/token": loadFixture(t, "copilot", "mint.json"),
			"/chat/completions":          loadFixture(t, "copilot", "chat.sse"),
		})
		p, err := NewCopilot(CopilotConfig{Model: "gpt-test", MintURL: srv.URL + "/copilot_internal/v2/token", APIBase: srv.URL,
			Store: &memoryBundleStore{raw: copilotBundle("fixture-github-token")}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := collectOAuthStream(p, context.Background()); err != nil || got != "copilot ok" {
			t.Fatalf("stream=%q err=%v", got, err)
		}
	})
}

func TestReplayFixturesAreSanitized(t *testing.T) {
	err := filepath.WalkDir("testdata", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, re := range secretShapes {
			if loc := re.Find(raw); loc != nil {
				t.Errorf("%s contains a real-looking secret: %q", path, loc)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk testdata: %v", err)
	}
}

func TestSanitizeFrameRedacts(t *testing.T) {
	in := []byte(`{"token":"sk-ant-oat01-realish","email":"person@example.com","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"}`)
	out := string(sanitizeFrame(in))
	for _, leak := range []string{"sk-ant-oat01-realish", "person@example.com", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(out, leak) {
			t.Fatalf("sanitized frame still contains %q: %s", leak, out)
		}
	}
}
