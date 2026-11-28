package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"forge/db"
)

// These integration tests cover local-only first-run setup, password changes,
// token invalidation, login throttling, and environment initialization.

type authTestRig struct {
	t *testing.T
	s *Server
	h http.Handler
}

func newAuthTestRig(t *testing.T) *authTestRig {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	clear := func() { _, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, authPassKey) }
	clear()
	t.Cleanup(clear)
	t.Setenv(adminPasswordEnv, "")

	s := &Server{m: &Manager{pg: d}, jwtKey: []byte(strings.Repeat("s", 32))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return &authTestRig{t: t, s: s, h: s.requireAuth(mux)}
}

func (r *authTestRig) do(method, path, token string, body map[string]any) (int, map[string]any) {
	return r.doFrom("127.0.0.1:40000", method, path, token, body)
}

func (r *authTestRig) doFrom(remoteAddr, method, path, token string, body map[string]any) (int, map[string]any) {
	r.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (r *authTestRig) expect(code int, got int, body map[string]any, wantErr string) {
	r.t.Helper()
	if got != code {
		r.t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 %d (body=%v)", got, code, body)
	}
	if wantErr != "" {
		if msg, _ := body["error"].(string); msg != wantErr {
			r.t.Fatalf("\uC624\uB958 \uBB38\uAD6C = %q, \uAE30\uB300 %q", msg, wantErr)
		}
	}
}

func TestAuthInitFirstRequestWinsDB(t *testing.T) {
	rig := newAuthTestRig(t)
	s := rig.s
	s.bootstrapAuth()
	if h, _ := s.cachedPassHash(); h != "" {
		t.Fatal("\uBE48 DB \uC5D0\uC11C\uB294 \uBE44\uBC00\uBC88\uD638\uAC00 \uC5C6\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	code, body := rig.do(http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if body["initialized"] != false {
		t.Fatalf("\uCD08\uAE30\uD654 \uC804 status \uAC00 \uB2E4\uB985\uB2C8\uB2E4: %v", body)
	}
	if _, has := body["setup_token_required"]; has {
		t.Fatalf("status \uC751\uB2F5\uC5D0 \uC81C\uAC70\uB41C setup_token_required \uAC00 \uB0A8\uC544 \uC788\uC2B5\uB2C8\uB2E4: %v", body)
	}

	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "attacker-set-password-123!"})
	rig.expect(200, code, body, "")
	tok1, _ := body["token"].(string)
	if tok1 == "" {
		t.Fatal("\uCD08\uAE30\uD654 \uC131\uACF5 \uC2DC \uD1A0\uD070\uC774 \uC788\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	code, body = rig.do(http.MethodGet, "/api/ping", tok1, nil)
	rig.expect(200, code, body, "")
	code, body = rig.do(http.MethodGet, "/api/ping", "", nil)
	rig.expect(401, code, body, authErrUnauthorized)
	code, body = rig.do(http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if body["initialized"] != true {
		t.Fatalf("\uCD08\uAE30\uD654 \uB4A4 status \uAC00 \uB2E4\uB985\uB2C8\uB2E4: %v", body)
	}

	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "second-pass-123"})
	rig.expect(403, code, body, authErrPasswordAlreadySet)

	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "wrong-pass-123"})
	rig.expect(401, code, body, authErrBadCredential)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "admin", "password": "attacker-set-password-123!"})
	rig.expect(401, code, body, authErrBadCredential)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "attacker-set-password-123!"})
	rig.expect(200, code, body, "")
	tok2, _ := body["token"].(string)
	code, body = rig.do(http.MethodGet, "/api/ping", tok2, nil)
	rig.expect(200, code, body, "")

	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "nope-nope-123", "new_password": "changed-pass-123"})
	rig.expect(401, code, body, authErrCurrentPasswordWrong)
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "attacker-set-password-123!", "new_password": "short"})
	rig.expect(400, code, body, authErrPasswordTooShort)
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "attacker-set-password-123!", "new_password": "changed-pass-123"})
	rig.expect(200, code, body, "")
	tok3, _ := body["token"].(string)
	if tok3 == "" {
		t.Fatal("\uBE44\uBC00\uBC88\uD638 \uBCC0\uACBD \uC751\uB2F5\uC5D0 \uC0C8 \uD1A0\uD070\uC774 \uC788\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	for _, old := range []string{tok1, tok2} {
		code, body = rig.do(http.MethodGet, "/api/ping", old, nil)
		rig.expect(401, code, body, authErrTokenInvalid)
	}
	code, body = rig.do(http.MethodGet, "/api/ping", tok3, nil)
	rig.expect(200, code, body, "")
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "changed-pass-123", "new_password": "another-pass-123"})
	rig.expect(401, code, body, authErrUnauthorized)

	resetHash, err := bcrypt.GenerateFromPassword([]byte("reset-pass-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting(authPassKey, string(resetHash)); err != nil {
		t.Fatal(err)
	}
	code, body = rig.do(http.MethodGet, "/api/ping", tok3, nil)
	rig.expect(200, code, body, "")
	prevTTL := passHashCacheTTL
	passHashCacheTTL = 0
	t.Cleanup(func() { passHashCacheTTL = prevTTL })
	code, body = rig.do(http.MethodGet, "/api/ping", tok3, nil)
	rig.expect(401, code, body, authErrTokenInvalid)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "changed-pass-123"})
	rig.expect(401, code, body, authErrBadCredential)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "reset-pass-123"})
	rig.expect(200, code, body, "")
	tok4, _ := body["token"].(string)
	code, body = rig.do(http.MethodGet, "/api/ping", tok4, nil)
	rig.expect(200, code, body, "")
}

func TestAuthInitRejectsRemoteCallerDB(t *testing.T) {
	rig := newAuthTestRig(t)
	code, body := rig.doFrom("198.51.100.7:40000", http.MethodPost, "/api/auth/init", "", map[string]any{"password": "attacker-set-password-123!"})
	rig.expect(http.StatusForbidden, code, body, authErrSetupLocalOnly)
	if h, err := rig.s.reloadPassHash(); err != nil || h != "" {
		t.Fatalf("remote initialization must not write a password: hash=%q err=%v", h, err)
	}
}

// authStatus must not tell a remote caller whether the first-run claim window is
// open; only loopback callers get the initialized flag.
func TestAuthStatusOnlyRevealsSetupStateToLoopbackDB(t *testing.T) {
	rig := newAuthTestRig(t)
	s := rig.s
	s.bootstrapAuth()

	code, body := rig.doFrom("127.0.0.1:40000", http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if _, ok := body["initialized"]; !ok {
		t.Fatalf("loopback status must report initialized: %v", body)
	}

	code, body = rig.doFrom("198.51.100.7:40000", http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(503, code, body, authErrDataSourceUnavailable)
	if _, ok := body["initialized"]; ok {
		t.Fatalf("remote status must not report initialized: %v", body)
	}

	t.Setenv(trustDockerGatewayEnv, "1")
	previousGateway := dockerGatewayIP
	dockerGatewayIP = func() netip.Addr { return netip.MustParseAddr("172.18.0.1") }
	t.Cleanup(func() { dockerGatewayIP = previousGateway })
	code, body = rig.doFrom("172.18.0.1:40000", http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if _, ok := body["initialized"]; !ok {
		t.Fatalf("trusted Docker gateway status must report initialized: %v", body)
	}
}

func TestAuthInitRejectsInvalidPasswordsBeforeFirstWriteDB(t *testing.T) {
	rig := newAuthTestRig(t)
	for _, tc := range []struct {
		name     string
		password string
		wantErr  string
	}{
		{name: "empty", password: "", wantErr: authErrPasswordEmpty},
		{name: "short", password: "short", wantErr: authErrPasswordTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": tc.password})
			rig.expect(http.StatusBadRequest, code, body, tc.wantErr)
		})
	}
	if h, err := rig.s.reloadPassHash(); err != nil || h != "" {
		t.Fatalf("invalid initialization must not write a password: hash=%q err=%v", h, err)
	}
}

func TestAuthInitConcurrentOnlyOneSucceedsDB(t *testing.T) {
	rig := newAuthTestRig(t)
	type result struct {
		code int
		body map[string]any
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup
	// Two local origins racing to initialize must produce exactly one success.
	sendInit := func(origin, password string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, body := rig.doFrom(origin, http.MethodPost, "/api/auth/init", "", map[string]any{"password": password})
			results <- result{code: code, body: body}
		}()
	}
	sendInit("127.0.0.1:40000", "first-local-pass-123")
	sendInit("[::1]:40000", "second-local-pass-456")
	close(start)
	wg.Wait()
	close(results)

	counts := map[int]int{}
	for got := range results {
		counts[got.code]++
		if got.code == http.StatusOK {
			if token, _ := got.body["token"].(string); token == "" {
				t.Fatalf("\uC131\uACF5 \uC751\uB2F5\uC5D0 token \uC774 \uC5C6\uC2B5\uB2C8\uB2E4: %v", got.body)
			}
		} else {
			rig.expect(http.StatusForbidden, got.code, got.body, authErrPasswordAlreadySet)
		}
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusForbidden] != 1 {
		t.Fatalf("\uB3D9\uC2DC \uCD08\uAE30\uD654 \uACB0\uACFC = %v, \uC131\uACF5 1\uD68C\uC640 \uAC70\uBD80 1\uD68C\uB97C \uAE30\uB300\uD588\uC2B5\uB2C8\uB2E4", counts)
	}
}

func TestAuthLoginThrottledDB(t *testing.T) {
	rig := newAuthTestRig(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("operator-pass-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.s.m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	rig.s.bootstrapAuth()
	for i := 0; i < authFreeFailures; i++ {
		code, body := rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "brute-force-attempt"})
		rig.expect(401, code, body, authErrBadCredential)
	}
	code, body := rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "operator-pass-123"})
	rig.expect(429, code, body, authErrTooManyAttempts)
	if _, has := body["token"]; has {
		t.Fatal("\uB0C9\uAC01 \uC911\uC5D0\uB294 \uC62C\uBC14\uB978 \uBE44\uBC00\uBC88\uD638\uB77C\uB3C4 \uD1A0\uD070\uC744 \uC8FC\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
	resetReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	resetReq.RemoteAddr = "127.0.0.1:40000" // clientKey \u7528 TCP peer;\u987B\u4E0E rig.do \u7684\u9ED8\u8BA4\u6765\u6E90\u4E00\u81F4,\u5426\u5219 reset \u6E05\u9519 key
	rig.s.limiter().reset(clientKey(resetReq))
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "operator-pass-123"})
	rig.expect(200, code, body, "")
}

func TestAuthBootstrapAdminPasswordEnvDB(t *testing.T) {
	rig := newAuthTestRig(t)
	t.Setenv(adminPasswordEnv, "env-admin-pass-123")
	rig.s.bootstrapAuth()
	code, body := rig.do(http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if body["initialized"] != true {
		t.Fatalf("\uD658\uACBD \uBCC0\uC218\uB85C \uCD08\uAE30\uD654\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4: %v", body)
	}
	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "attacker-set-password-123!"})
	rig.expect(403, code, body, authErrPasswordAlreadySet)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "env-admin-pass-123"})
	rig.expect(200, code, body, "")
	tok, _ := body["token"].(string)
	code, body = rig.do(http.MethodGet, "/api/ping", tok, nil)
	rig.expect(200, code, body, "")

	_, _ = rig.s.m.pg.Exec(`DELETE FROM settings WHERE key = $1`, authPassKey)
	t.Setenv(adminPasswordEnv, "short")
	s2 := &Server{m: rig.s.m, jwtKey: rig.s.jwtKey}
	s2.bootstrapAuth()
	if h, _ := s2.cachedPassHash(); h != "" {
		t.Fatal("8\uC790 \uBBF8\uB9CC \uD658\uACBD \uBCC0\uC218 \uBE44\uBC00\uBC88\uD638\uB294 \uBB34\uC2DC\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	initRig := &authTestRig{t: t, s: s2}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/init", s2.authInit)
	initRig.h = s2.requireAuth(mux)
	code, body = initRig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "manual-admin-pass-123"})
	initRig.expect(200, code, body, "")
}
