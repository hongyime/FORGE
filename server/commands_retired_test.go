package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCommandsAPIRetired guards the retirement: the commands endpoints have no
// consumer, so the router must answer 404.
func TestCommandsAPIRetired(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td, td, td, "")
	h := s.Handler()
	hash, err := s.cachedPassHash()
	if err != nil {
		t.Fatalf("read pass hash: %v", err)
	}
	token, err := signJWT(s.signingKey(hash))
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	prefix := "/api/"
	for _, route := range []string{"commands", "commands/stats"} {
		req := httptest.NewRequest(http.MethodGet, prefix+route, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s%s: got status %d, want 404", prefix, route, rec.Code)
		}
	}
}
