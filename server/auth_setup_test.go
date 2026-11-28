package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSetAuthCookieIsHTTPOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://forge.example/api/auth/login", nil)
	setAuthCookie(rec, req, "jwt")
	for _, c := range rec.Result().Cookies() {
		if c.Name != authCookieName {
			continue
		}
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
			t.Fatalf("auth cookie = %+v, want Secure HttpOnly SameSite=Lax at /", c)
		}
		return
	}
	t.Fatal("auth response did not set forge_token cookie")
}

func TestSigningKeyBoundToPasswordHash(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("k", 32))}
	if !bytes.Equal(s.signingKey(""), s.jwtKey) {
		t.Fatal("\uBE44\uBC00\uBC88\uD638\uAC00 \uC5C6\uC744 \uB54C\uB294 \uD30C\uC77C \uD0A4\uB97C \uADF8\uB300\uB85C \uC368\uC57C \uD569\uB2C8\uB2E4(DB \uC5C6\uB294 \uD14C\uC2A4\uD2B8 \uD638\uD658)")
	}
	tok, err := signJWT(s.signingKey("hash-A"))
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(tok, s.signingKey("hash-A")) {
		t.Fatal("\uAC19\uC740 \uD574\uC2DC\uB85C \uD30C\uC0DD\uD55C \uD0A4\uB85C\uB294 \uAC80\uC99D\uC774 \uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	if verifyJWT(tok, s.signingKey("hash-B")) {
		t.Fatal("\uBE44\uBC00\uBC88\uD638(\uD574\uC2DC)\uAC00 \uBC14\uB00C\uBA74 \uC774\uC804 \uD1A0\uD070\uC740 \uBB34\uD6A8\uAC00 \uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	if verifyJWT(tok, s.signingKey("")) {
		t.Fatal("\uD574\uC2DC \uD30C\uC0DD \uD0A4\uB85C \uC11C\uBA85\uD55C \uD1A0\uD070\uC774 \uC6D0\uBCF8 \uD0A4\uB85C \uAC80\uC99D\uB418\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
}

func TestVerifyTokenInvalidatedByPasswordChange(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("v", 32))}
	s.setPassHash("hash-A")
	tok, err := signJWT(s.signingKey("hash-A"))
	if err != nil {
		t.Fatal(err)
	}
	if !s.verifyToken(tok) {
		t.Fatal("\uD604\uC7AC \uD574\uC2DC\uB85C \uC11C\uBA85\uD55C \uD1A0\uD070\uC740 \uD1B5\uACFC\uD574\uC57C \uD569\uB2C8\uB2E4")
	}
	s.setPassHash("hash-B")
	if s.verifyToken(tok) {
		t.Fatal("\uBE44\uBC00\uBC88\uD638 \uBCC0\uACBD \uB4A4\uC5D0\uB3C4 \uC774\uC804 \uD1A0\uD070\uC774 \uD1B5\uACFC\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
	if s.verifyToken("") {
		t.Fatal("\uBE48 \uD1A0\uD070\uC740 \uD1B5\uACFC\uD558\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
}

func TestAuthLimiterCooldown(t *testing.T) {
	l := newAuthLimiter()
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	const key = "203.0.113.9"

	for i := 0; i < authFreeFailures; i++ {
		if !l.allow(key) {
			t.Fatalf("%d\uBC88\uC9F8 \uC2E4\uD328 \uC804\uC5D0\uB294 \uD5C8\uC6A9\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4", i+1)
		}
		l.fail(key)
	}
	if l.allow(key) {
		t.Fatalf("%d\uD68C \uC2E4\uD328 \uB4A4\uC5D0\uB294 \uB0C9\uAC01 \uC2DC\uAC04 \uB3D9\uC548 \uCC28\uB2E8\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4", authFreeFailures)
	}
	now = now.Add(authCooldownBase + time.Second)
	if !l.allow(key) {
		t.Fatal("\uCCAB \uB0C9\uAC01 \uC2DC\uAC04\uC774 \uC9C0\uB098\uBA74 \uB2E4\uC2DC \uD5C8\uC6A9\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	l.fail(key)
	now = now.Add(authCooldownBase + time.Second)
	if l.allow(key) {
		t.Fatal("\uCD94\uAC00 \uC2E4\uD328\uB9C8\uB2E4 \uB0C9\uAC01 \uC2DC\uAC04\uC774 \uBC30\uB85C \uB298\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	now = now.Add(authCooldownBase)
	if !l.allow(key) {
		t.Fatal("\uB450 \uBC30 \uB0C9\uAC01 \uC2DC\uAC04\uC774 \uC9C0\uB098\uBA74 \uD5C8\uC6A9\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	l.reset(key)
	l.fail(key)
	if !l.allow(key) {
		t.Fatal("\uC131\uACF5\uC73C\uB85C \uCD08\uAE30\uD654\uD55C \uB4A4 \uD55C \uBC88 \uC2E4\uD328\uB294 \uC790\uC720 \uD5C8\uC6A9 \uBC94\uC704\uC785\uB2C8\uB2E4")
	}
	for i := 0; i < 20; i++ {
		l.fail(key)
	}
	if got := l.clients[key].until.Sub(now); got > authCooldownMax {
		t.Fatalf("\uB0C9\uAC01 \uC2DC\uAC04 \uC0C1\uD55C \uCD08\uACFC: %v > %v", got, authCooldownMax)
	}
	now = now.Add(authFailureWindow + time.Second)
	if !l.allow(key) {
		t.Fatal("\uC2E4\uD328 \uAE30\uB85D \uCC3D\uC774 \uC9C0\uB098\uBA74 \uAE30\uB85D\uC774 \uC9C0\uC6CC\uC838 \uD5C8\uC6A9\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	if l.allow("198.51.100.1") != true {
		t.Fatal("\uB2E4\uB978 \uD074\uB77C\uC774\uC5B8\uD2B8\uB294 \uC601\uD5A5\uC744 \uBC1B\uC9C0 \uC54A\uC544\uC57C \uD569\uB2C8\uB2E4")
	}
}

func TestCORSAllowlist(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := corsWith(map[string]bool{"http://localhost:5173": true}, ok)

	call := func(method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/auth/init", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	if rec := call(http.MethodPost, ""); rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("Origin \uD5E4\uB354\uAC00 \uC5C6\uB294(\uB3D9\uC77C \uCD9C\uCC98) \uC694\uCCAD\uC5D0\uB294 CORS \uD5E4\uB354\uB97C \uBD99\uC774\uC9C0 \uC54A\uC544\uC57C \uD569\uB2C8\uB2E4")
	}
	rec := call(http.MethodPost, "https://evil.example")
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("\uD5C8\uC6A9 \uBAA9\uB85D\uC5D0 \uC5C6\uB294 \uCD9C\uCC98\uC5D0 Access-Control-Allow-Origin \uC744 \uC8FC\uBA74 \uC548 \uB429\uB2C8\uB2E4")
	}
	if rec.Header().Get("Vary") != "Origin" {
		t.Fatal("\uCD9C\uCC98\uBCC4\uB85C \uC751\uB2F5\uC774 \uB2EC\uB77C\uC9C0\uBBC0\uB85C Vary: Origin \uC774 \uC788\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	if rec := call(http.MethodOptions, "https://evil.example"); rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("\uD5C8\uC6A9\uB418\uC9C0 \uC54A\uC740 \uCD9C\uCC98\uC758 \uC0AC\uC804 \uC694\uCCAD: code=%d ACAO=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	rec = call(http.MethodPost, "http://LOCALHOST:5173")
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://LOCALHOST:5173" {
		t.Fatalf("\uD5C8\uC6A9\uB41C \uCD9C\uCC98\uB294 \uB300\uC18C\uBB38\uC790 \uBB34\uC2DC\uB85C \uADF8\uB300\uB85C \uB418\uB3CC\uB824\uC57C \uD569\uB2C8\uB2E4: %q", got)
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatal("\uD5C8\uC6A9\uB41C \uCD9C\uCC98\uC5D0\uB294 Authorization \uD5E4\uB354 \uC0AC\uC6A9\uC744 \uD5C8\uC6A9\uD574\uC57C \uD569\uB2C8\uB2E4")
	}

	wild := corsWith(map[string]bool{"*": true}, ok)
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.Header.Set("Origin", "https://anything.example")
	w := httptest.NewRecorder()
	wild.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("wildcard CORS must not allow an arbitrary origin")
	}
}

func TestCORSAllowedOriginsEnv(t *testing.T) {
	t.Setenv(corsOriginsEnv, "")
	got := corsAllowedOrigins()
	for _, o := range defaultCORSOrigins {
		if !got[o] {
			t.Fatalf("\uAE30\uBCF8 \uD5C8\uC6A9 \uBAA9\uB85D\uC5D0 %s \uAC00 \uC5C6\uC2B5\uB2C8\uB2E4", o)
		}
	}
	t.Setenv(corsOriginsEnv, " https://UI.example.com , http://10.0.0.2:5173,, ")
	got = corsAllowedOrigins()
	if !got["https://ui.example.com"] || !got["http://10.0.0.2:5173"] || len(got) != 2 {
		t.Fatalf("\uD658\uACBD \uBCC0\uC218 \uBAA9\uB85D \uD30C\uC2F1 \uACB0\uACFC\uAC00 \uB2E4\uB985\uB2C8\uB2E4: %v", got)
	}
	if got["http://localhost:5173"] {
		t.Fatal("\uD658\uACBD \uBCC0\uC218\uB97C \uC8FC\uBA74 \uAE30\uBCF8\uAC12\uC740 \uB354 \uC774\uC0C1 \uD3EC\uD568\uB418\uC9C0 \uC54A\uC544\uC57C \uD569\uB2C8\uB2E4")
	}
	t.Setenv(corsOriginsEnv, "*")
	if got := corsAllowedOrigins(); len(got) != 0 {
		t.Fatalf("wildcard CORS must be rejected: %v", got)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		":8787":           false,
		"0.0.0.0:8787":    false,
		"[::]:8787":       false,
		"10.0.0.5:8787":   false,
		"127.0.0.1:8787":  true,
		"127.0.0.1":       true,
		"localhost:8787":  true,
		"[::1]:8787":      true,
		"192.168.0.10:80": false,
	}
	for addr, want := range cases {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, \uAE30\uB300 %v", addr, got, want)
		}
	}
}

func TestValidatePlaintextHTTPBind(t *testing.T) {
	t.Setenv(insecureHTTPEnv, "")
	if err := ValidatePlaintextHTTPBind("127.0.0.1:8787"); err != nil {
		t.Fatalf("loopback bind rejected: %v", err)
	}
	if err := ValidatePlaintextHTTPBind("0.0.0.0:8787"); err == nil || !strings.Contains(err.Error(), insecureHTTPEnv) {
		t.Fatalf("public plaintext bind error = %v, want override guidance", err)
	}
	t.Setenv(insecureHTTPEnv, "1")
	if err := ValidatePlaintextHTTPBind(":8787"); err != nil {
		t.Fatalf("explicit development override rejected: %v", err)
	}
}

func TestClientKeyUsesForwardedForOnlyFromTrustedProxy(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8")
	if got := clientKey(r); got != "198.51.100.7" {
		t.Fatalf("untrusted peer must not control the limiter key: %q", got)
	}
	t.Setenv(trustedProxyCIDRsEnv, "198.51.100.0/24")
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if got := clientKey(r); got != "203.0.113.9" {
		t.Fatalf("trusted proxy client key = %q, want rightmost client", got)
	}
	r.Header.Set("X-Forwarded-For", "forged, 203.0.113.9")
	if got := clientKey(r); got != "198.51.100.7" {
		t.Fatalf("malformed forwarded address must fall back to proxy peer: %q", got)
	}
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if id := clientLogID(r); !strings.Contains(id, "198.51.100.7:40000") || !strings.Contains(id, "1.2.3.4") {
		t.Fatalf("\uB85C\uADF8 \uC2DD\uBCC4\uC790\uC5D0\uB294 \uB450 \uAC12\uC774 \uBAA8\uB450 \uC788\uC5B4\uC57C \uD569\uB2C8\uB2E4: %q", id)
	}
}

func TestAuthStatusCallerTrustsOnlyDockerGateway(t *testing.T) {
	t.Setenv(trustDockerGatewayEnv, "1")
	previous := dockerGatewayIP
	dockerGatewayIP = func() netip.Addr { return netip.MustParseAddr("172.18.0.1") }
	t.Cleanup(func() { dockerGatewayIP = previous })
	if !authStatusCallerIsLocal("172.18.0.1:40000") {
		t.Fatal("Docker gateway must be trusted when enabled")
	}
	if authStatusCallerIsLocal("192.168.1.9:40000") {
		t.Fatal("private LAN peer must not be trusted as a Docker gateway")
	}
}
