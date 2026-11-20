package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCLIDiscoveryGETRejectsModelTurnOptions(t *testing.T) {
	s := &Server{}
	for _, target := range []string{"/api/system/cli/discover?deep=2", "/api/system/cli/discover?probe=1"} {
		rec := httptest.NewRecorder()
		s.pgCliDiscover(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want %d", target, rec.Code, http.StatusBadRequest)
		}
	}
}

func TestCLIModelProbeRequiresSameOriginOrBearer(t *testing.T) {
	s := &Server{}
	for _, origin := range []string{"https://evil.example", "http://forge.example"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://forge.example/api/system/cli/discover/probe", nil)
		req.Host = "forge.example"
		req.Header.Set("Origin", origin)
		s.pgCliDiscoverProbe(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("origin %q probe = %d, want %d", origin, rec.Code, http.StatusForbidden)
		}
	}

	t.Setenv(trustedProxyCIDRsEnv, "192.0.2.1")
	req := httptest.NewRequest(http.MethodPost, "http://forge.example/api/system/cli/discover/probe", nil)
	req.RemoteAddr = "192.0.2.1:443"
	req.Header.Set("Origin", "https://forge.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	if !sameOriginOrBearer(req) {
		t.Fatal("trusted TLS terminator must preserve the external HTTPS origin")
	}
}
