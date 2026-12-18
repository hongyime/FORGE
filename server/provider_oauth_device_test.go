package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/agent/oauth"
)

// deviceTestProvider installs a fake RFC 8628 provider for the duration of a
// test; poll controls what the token endpoint answers.
func deviceTestProvider(t *testing.T, poll *string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		switch r.URL.Path {
		case "/device":
			if r.PostForm.Get("client_id") != "client-1" {
				t.Fatalf("device form = %v", r.PostForm)
			}
			_, _ = w.Write([]byte(`{"device_code":"device-code-secret","user_code":"BCDF-GHJK","verification_uri":"https://example.test/device","expires_in":600,"interval":2}`))
		case "/token":
			if r.PostForm.Get("device_code") != "device-code-secret" || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
				t.Fatalf("token form = %v", r.PostForm)
			}
			switch *poll {
			case "pending":
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			case "slow_down":
				_, _ = w.Write([]byte(`{"error":"slow_down"}`))
			case "expired":
				_, _ = w.Write([]byte(`{"error":"expired_token"}`))
			case "denied":
				_, _ = w.Write([]byte(`{"error":"access_denied"}`))
			default:
				_, _ = w.Write([]byte(`{"access_token":"device-access-secret","refresh_token":"device-refresh-secret","expires_in":3600}`))
			}
		default:
			t.Fatalf("unexpected upstream path %q", r.URL.Path)
		}
	}))
	t.Cleanup(upstream.Close)
	saved := deviceAuthProviders
	t.Cleanup(func() { deviceAuthProviders = saved })
	deviceAuthProviders = map[string]deviceAuthProvider{
		"claude": {
			DeviceAuthURL: upstream.URL + "/device", TokenURL: upstream.URL + "/token", ClientID: "client-1", Scope: "openid",
			Bundle: func(tok oauth.DeviceToken) ([]byte, error) {
				return oauth.ClaudeAuthBundle(oauth.ClaudeToken{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, ExpiresAt: 0})
			},
		},
	}
}

func deviceRequest(t *testing.T, h http.Handler, tok, path string, body any, cookie string) (int, []byte, string) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+tok)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: oauthSessionCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	next := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == oauthSessionCookie {
			next = c.Value
		}
	}
	return rec.Code, rec.Body.Bytes(), next
}

func TestOAuthDeviceFlowStatesAndCancel(t *testing.T) {
	poll := "pending"
	deviceTestProvider(t, &poll)
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })

	start := func() (string, string) {
		code, body, cookie := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/start", map[string]any{}, "")
		if code != http.StatusOK || cookie == "" {
			t.Fatalf("start = %d %s (cookie %q)", code, body, cookie)
		}
		var out struct {
			State           string `json:"state"`
			UserCode        string `json:"user_code"`
			VerificationURI string `json:"verification_uri"`
			Interval        int    `json:"interval"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.State == "" || out.UserCode != "BCDF-GHJK" || out.VerificationURI == "" || out.Interval != 2 {
			t.Fatalf("start body = %s err=%v", body, err)
		}
		if bytes.Contains(body, []byte("device-code-secret")) {
			t.Fatalf("start leaked the device code: %s", body)
		}
		return out.State, cookie
	}

	state, cookie := start()
	if code, _, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, "other-session"); code != http.StatusBadRequest {
		t.Fatalf("wrong session poll = %d", code)
	}
	if code, _, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, ""); code != http.StatusBadRequest {
		t.Fatalf("missing cookie poll = %d", code)
	}
	for _, tc := range []struct{ poll, want string }{{"pending", "pending"}, {"slow_down", "slow_down"}} {
		poll = tc.poll
		code, body, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, cookie)
		if code != http.StatusOK || !strings.Contains(string(body), `"status":"`+tc.want+`"`) {
			t.Fatalf("%s poll = %d %s", tc.poll, code, body)
		}
	}

	poll = "denied"
	code, body, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, cookie)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"denied"`) {
		t.Fatalf("denied poll = %d %s", code, body)
	}
	if code, _, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, cookie); code != http.StatusBadRequest {
		t.Fatalf("poll after denial = %d, want the state to be gone", code)
	}

	state, cookie = start()
	poll = "expired"
	if code, body, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, cookie); code != http.StatusOK || !strings.Contains(string(body), `"status":"expired"`) {
		t.Fatalf("expired poll = %d %s", code, body)
	}

	state, cookie = start()
	if code, body, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/cancel", map[string]any{"state": state}, cookie); code != http.StatusOK || !strings.Contains(string(body), `"status":"cancelled"`) {
		t.Fatalf("cancel = %d %s", code, body)
	}
	if code, _, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": state}, cookie); code != http.StatusBadRequest {
		t.Fatalf("poll after cancel = %d", code)
	}

	state, cookie = start()
	if code, body, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/complete", map[string]any{"state": state, "code": "x"}, cookie); code != http.StatusBadRequest || !strings.Contains(string(body), "device poll endpoint") {
		t.Fatalf("complete on a device state = %d %s", code, body)
	}
}

func TestOAuthDeviceFlowSuccessEnrollsMaskedProfile(t *testing.T) {
	poll := "success"
	deviceTestProvider(t, &poll)
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })

	code, body, cookie := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/start", map[string]any{}, "")
	if code != http.StatusOK {
		t.Fatalf("start = %d %s", code, body)
	}
	var started struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &started); err != nil {
		t.Fatal(err)
	}
	code, body, _ = deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{
		"state": started.State, "name": uniqueProfileName("device-claude"), "model": "claude-device-test",
	}, cookie)
	if code != http.StatusOK || !strings.Contains(string(body), `"state":"ready"`) {
		t.Fatalf("success poll = %d %s", code, body)
	}
	for _, secret := range []string{"device-access-secret", "device-refresh-secret", "device-code-secret"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("poll leaked %q: %s", secret, body)
		}
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID <= 0 {
		t.Fatalf("created = %s err=%v", body, err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(created.ID) })
	if code, _, _ := deviceRequest(t, h, tok, "/api/llm/oauth/claude/device/poll", map[string]any{"state": started.State, "name": "x", "model": "y"}, cookie); code != http.StatusBadRequest {
		t.Fatalf("poll after success = %d, want the state to be consumed", code)
	}
}

func TestOAuthDeviceStartUnsupportedProvider(t *testing.T) {
	m, _, h, tok := newCredsTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	code, body, _ := deviceRequest(t, h, tok, fmt.Sprintf("/api/llm/oauth/%s/device/start", "kiro-cli"), map[string]any{}, "")
	if code != http.StatusNotFound || !strings.Contains(string(body), "not supported") {
		t.Fatalf("unsupported provider = %d %s", code, body)
	}
}
