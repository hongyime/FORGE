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
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://forge.example/api/system/cli/discover/probe", nil)
	req.Host = "forge.example"
	req.Header.Set("Origin", "https://evil.example")
	s.pgCliDiscoverProbe(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin probe = %d, want %d", rec.Code, http.StatusForbidden)
	}
}
