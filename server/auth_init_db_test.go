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
		r.t.Fatalf("상태 코드 = %d, 기대 %d (body=%v)", got, code, body)
	}
	if wantErr != "" {
		if msg, _ := body["error"].(string); msg != wantErr {
			r.t.Fatalf("오류 문구 = %q, 기대 %q", msg, wantErr)
		}
	}
}

func TestAuthInitFirstRequestWinsDB(t *testing.T) {
	rig := newAuthTestRig(t)
	s := rig.s
	s.bootstrapAuth()
	if h, _ := s.cachedPassHash(); h != "" {
		t.Fatal("빈 DB 에서는 비밀번호가 없어야 합니다")
	}
	code, body := rig.do(http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if body["initialized"] != false {
		t.Fatalf("초기화 전 status 가 다릅니다: %v", body)
	}
	if _, has := body["setup_token_required"]; has {
		t.Fatalf("status 응답에 제거된 setup_token_required 가 남아 있습니다: %v", body)
	}

	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "attacker-set-password-123!"})
	rig.expect(200, code, body, "")
	tok1, _ := body["token"].(string)
	if tok1 == "" {
		t.Fatal("초기화 성공 시 토큰이 있어야 합니다")
	}
	code, body = rig.do(http.MethodGet, "/api/ping", tok1, nil)
	rig.expect(200, code, body, "")
	code, body = rig.do(http.MethodGet, "/api/ping", "", nil)
	rig.expect(401, code, body, authErrUnauthorized)
	code, body = rig.do(http.MethodGet, "/api/auth/status", "", nil)
	rig.expect(200, code, body, "")
	if body["initialized"] != true {
		t.Fatalf("초기화 뒤 status 가 다릅니다: %v", body)
	}

	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "second-pass-123"})
	rig.expect(403, code, body, authErrPasswordAlreadySet)

	// 로그인: 사용자 이름.비밀번호 모두 맞아야 한다.
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "wrong-pass-123"})
	rig.expect(401, code, body, authErrBadCredential)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "admin", "password": "attacker-set-password-123!"})
	rig.expect(401, code, body, authErrBadCredential)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "attacker-set-password-123!"})
	rig.expect(200, code, body, "")
	tok2, _ := body["token"].(string)
	code, body = rig.do(http.MethodGet, "/api/ping", tok2, nil)
	rig.expect(200, code, body, "")

	// 비밀번호 변경: 이전 토큰은 모두 죽고, 응답의 새 토큰만 살아 있다.
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "nope-nope-123", "new_password": "changed-pass-123"})
	rig.expect(401, code, body, authErrCurrentPasswordWrong)
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "attacker-set-password-123!", "new_password": "short"})
	rig.expect(400, code, body, authErrPasswordTooShort)
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "attacker-set-password-123!", "new_password": "changed-pass-123"})
	rig.expect(200, code, body, "")
	tok3, _ := body["token"].(string)
	if tok3 == "" {
		t.Fatal("비밀번호 변경 응답에 새 토큰이 있어야 합니다")
	}
	for _, old := range []string{tok1, tok2} {
		code, body = rig.do(http.MethodGet, "/api/ping", old, nil)
		rig.expect(401, code, body, authErrTokenInvalid)
	}
	code, body = rig.do(http.MethodGet, "/api/ping", tok3, nil)
	rig.expect(200, code, body, "")
	code, body = rig.do(http.MethodPost, "/api/auth/change-password", tok1, map[string]any{"old_password": "changed-pass-123", "new_password": "another-pass-123"})
	rig.expect(401, code, body, authErrUnauthorized)

	// reset-password.sh 처럼 프로세스 밖에서 해시를 바꿔도 재시작 없이 기존 토큰이 죽고
	// 새 비밀번호로 로그인된다. 캐시 만료 창(passHashCacheTTL) 안에서는 직전 토큰이
	// 아직 통과하고, 창이 지나면(여기서는 0 으로 줄여 즉시) 거부되어야 한다.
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
				t.Fatalf("성공 응답에 token 이 없습니다: %v", got.body)
			}
		} else {
			rig.expect(http.StatusForbidden, got.code, got.body, authErrPasswordAlreadySet)
		}
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusForbidden] != 1 {
		t.Fatalf("동시 초기화 결과 = %v, 성공 1회와 거부 1회를 기대했습니다", counts)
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
		t.Fatal("냉각 중에는 올바른 비밀번호라도 토큰을 주면 안 됩니다")
	}
	resetReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	resetReq.RemoteAddr = "127.0.0.1:40000" // clientKey 用 TCP peer;须与 rig.do 的默认来源一致,否则 reset 清错 key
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
		t.Fatalf("환경 변수로 초기화되어야 합니다: %v", body)
	}
	code, body = rig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "attacker-set-password-123!"})
	rig.expect(403, code, body, authErrPasswordAlreadySet)
	code, body = rig.do(http.MethodPost, "/api/auth/login", "", map[string]any{"username": "FORGE", "password": "env-admin-pass-123"})
	rig.expect(200, code, body, "")
	tok, _ := body["token"].(string)
	code, body = rig.do(http.MethodGet, "/api/ping", tok, nil)
	rig.expect(200, code, body, "")

	// 너무 짧은 환경 변수 값은 무시되고 /setup 초기화 경로가 남는다.
	_, _ = rig.s.m.pg.Exec(`DELETE FROM settings WHERE key = $1`, authPassKey)
	t.Setenv(adminPasswordEnv, "short")
	s2 := &Server{m: rig.s.m, jwtKey: rig.s.jwtKey}
	s2.bootstrapAuth()
	if h, _ := s2.cachedPassHash(); h != "" {
		t.Fatal("8자 미만 환경 변수 비밀번호는 무시되어야 합니다")
	}
	initRig := &authTestRig{t: t, s: s2}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/init", s2.authInit)
	initRig.h = s2.requireAuth(mux)
	code, body = initRig.do(http.MethodPost, "/api/auth/init", "", map[string]any{"password": "manual-admin-pass-123"})
	initRig.expect(200, code, body, "")
}
