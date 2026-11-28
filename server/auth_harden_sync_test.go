package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d, 503 \uC744 \uAE30\uB300\uD588\uC2B5\uB2C8\uB2E4 (\uC77D\uAE30 \uC2E4\uD328\uB97C \uBBF8\uCD08\uAE30\uD654\uB85C \uBCF4\uBA74 \uC0AC\uC6A9\uC790\uAC00 /setup \uC73C\uB85C \uAC00\uC11C \uBE44\uBC00\uBC88\uD638\uB97C \uB36E\uC5B4\uC501\uB2C8\uB2E4); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("\uC77D\uAE30 \uC2E4\uD328 \uC2DC initialized \uB97C \uB2F5\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4: %v", *payload.Initialized)
	}
}

// A remote caller must not learn whether the first-run claim window is open; the
// response is the generic data-source error, not initialized:false.
func TestAuthStatusHidesSetupStateFromRemoteCallers(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/auth/status", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	s.authStatus(w, r)

	if w.Code != 503 {
		t.Fatalf("status=%d, want 503; body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool  `json:"initialized"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("bad body: %v (%s)", err, w.Body.String())
	}
	if payload.Initialized != nil {
		t.Fatalf("remote caller must not receive initialized: %v", *payload.Initialized)
	}
	if payload.Error != authErrDataSourceUnavailable {
		t.Fatalf("error=%q, want generic data-source error", payload.Error)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	r := httptest.NewRequest("POST", "/api/auth/init", body)
	r.RemoteAddr = "127.0.0.1:40000"
	s.authInit(w, r)

	if w.Code != 503 {
		t.Fatalf("status=%d, 503 \uC744 \uAE30\uB300\uD588\uC2B5\uB2C8\uB2E4 (\uC77D\uAE30 \uC2E4\uD328 \uC2DC \uD1B5\uACFC\uC2DC\uD0A4\uBA74 \uC778\uC99D\uB418\uC9C0 \uC54A\uC740 \uC694\uCCAD\uC774 \uAE30\uC874 \uBE44\uBC00\uBC88\uD638\uB97C \uB36E\uC5B4\uC501\uB2C8\uB2E4); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("\uC77D\uAE30 \uC2E4\uD328 \uC2DC token \uC744 \uBC1C\uAE09\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4: %s", w.Body.String())
	}
}

func TestAuthInitRejectsTooLongPasswordDB(t *testing.T) {
	rig := newAuthTestRig(t)
	code, body := rig.do("POST", "/api/auth/init", "", map[string]any{
		"password": strings.Repeat("a", 73),
	})
	rig.expect(400, code, body, authErrPasswordTooLong)
}

func TestVerifyTokenFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m, jwtKey: []byte(strings.Repeat("s", 32))}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if s.verifyToken(tok) {
		t.Fatal("\uBE44\uBC00\uBC88\uD638 \uC0C1\uD0DC\uB97C \uC77D\uC744 \uC218 \uC5C6\uB294 \uB3D9\uC548\uC5D0\uB294 \uC5B4\uB5A4 \uD1A0\uD070\uB3C4 \uD1B5\uACFC\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
}

func TestBootstrapAuthSkipsFirstRunWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(adminPasswordEnv, "env-admin-pass-123")

	s := &Server{m: m}
	s.bootstrapAuth()
	s.authMu.Lock()
	loaded := s.passHashLoaded
	s.authMu.Unlock()
	if loaded {
		t.Fatal("\uC77D\uAE30 \uC2E4\uD328\uB97C \"\uBE44\uBC00\uBC88\uD638 \uC5C6\uC74C\"\uC73C\uB85C \uCE90\uC2DC\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
}

func TestBootstrapAdminPasswordEnvDoesNotOverwriteDB(t *testing.T) {
	rig := newAuthTestRig(t)
	t.Setenv(adminPasswordEnv, "first-admin-pass-123")
	rig.s.bootstrapAuth()
	first, err := rig.s.reloadPassHash()
	if err != nil || first == "" {
		t.Fatalf("\uCCAB \uC778\uC2A4\uD134\uC2A4\uAC00 \uBE44\uBC00\uBC88\uD638\uB97C \uCD08\uAE30\uD654\uD574\uC57C \uD569\uB2C8\uB2E4 (err=%v)", err)
	}

	inserted, err := rig.s.m.pg.InsertSettingIfAbsent(authPassKey, "second-hash")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("\uC774\uBBF8 \uC788\uB294 \uBE44\uBC00\uBC88\uD638 \uC704\uC5D0 insert \uAC00 \uC131\uACF5\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
	t.Setenv(adminPasswordEnv, "second-admin-pass-456")
	s2 := &Server{m: rig.s.m, jwtKey: rig.s.jwtKey}
	s2.bootstrapAuth()
	if got, _ := s2.reloadPassHash(); got != first {
		t.Fatal("\uB450 \uBC88\uC9F8 \uC778\uC2A4\uD134\uC2A4\uAC00 \uAE30\uC874 \uBE44\uBC00\uBC88\uD638\uB97C \uB36E\uC5B4\uC37C\uC2B5\uB2C8\uB2E4")
	}
}

func TestBootstrapAdminPasswordEnvRejectsOverBcryptLimitDB(t *testing.T) {
	rig := newAuthTestRig(t)
	t.Setenv(adminPasswordEnv, strings.Repeat("a", 73))
	rig.s.bootstrapAuth()
	if h, _ := rig.s.reloadPassHash(); h != "" {
		t.Fatal("72\uBC14\uC774\uD2B8\uB97C \uB118\uB294 \uD658\uACBD \uBCC0\uC218 \uBE44\uBC00\uBC88\uD638\uB294 \uBB34\uC2DC\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	code, body := rig.do("POST", "/api/auth/init", "", map[string]any{"password": "manual-admin-pass-123"})
	if code != 200 {
		t.Fatalf("\uC798\uBABB\uB41C \uD658\uACBD \uBCC0\uC218 \uAC12\uC744 \uBB34\uC2DC\uD55C \uB4A4 \uB85C\uCEEC \uC124\uC815\uC774 \uAC00\uB2A5\uD574\uC57C \uD569\uB2C8\uB2E4: status=%d body=%v", code, body)
	}
}
