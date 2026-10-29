package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"forge/server/tunnel"
)

// The tunnel route is mounted on the same auth'd mux as every other /api
// route: no token means 401, and a valid token reaches the (disabled) handler
// without an upgrade. ?token= is not accepted here because it is not an SSE
// route.
func TestTunnelRouteRequiresAuth(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("t", 32))}
	h := s.requireAuth(tunnel.New(tunnel.DefaultConfig(), nil)) // disabled on purpose

	do := func(mutate func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodGet, "/api/tunnel/ws", nil)
		if mutate != nil {
			mutate(r)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	if got := do(nil); got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated tunnel = %d, want 401", got)
	}

	tok, err := signJWT(s.signingKey(""))
	if err != nil {
		t.Fatal(err)
	}
	if got := do(func(r *http.Request) {
		r.URL.RawQuery = "token=" + tok
	}); got != http.StatusUnauthorized {
		t.Fatalf("tunnel ?token= = %d, want 401 (header only)", got)
	}
	if got := do(func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tok)
	}); got != http.StatusNotFound {
		t.Fatalf("authenticated disabled tunnel = %d, want 404 without upgrade", got)
	}
}
