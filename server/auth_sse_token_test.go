package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A JWT in the query string leaks through browser history and proxy logs, so
// EventSource routes authenticate through the HttpOnly cookie instead.
func TestRequireAuthRejectsTokenQueryOnSSERoutes(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("q", 32))}
	tok, err := signJWT(s.signingKey(""))
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := s.requireAuth(next)

	do := func(path string, mutate func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if mutate != nil {
			mutate(r)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	queryToken := func(r *http.Request) {
		q := r.URL.Query()
		q.Set("token", tok)
		r.URL.RawQuery = q.Encode()
	}
	header := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
	cookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "forge_token", Value: tok}) }

	if got := do("/api/tasks?token="+tok, nil); got != http.StatusUnauthorized {
		t.Errorf("non-SSE route with ?token= = %d, want 401", got)
	}
	for _, p := range []string{
		"/api/logs/stream",
		"/api/exploration/activity/stream",
		"/api/side-questions/abc123/events",
	} {
		if got := do(p, queryToken); got != http.StatusUnauthorized {
			t.Errorf("SSE route %s with ?token= = %d, want 401", p, got)
		}
	}
	if got := do("/api/tasks", header); got != http.StatusOK {
		t.Errorf("header auth = %d, want 200", got)
	}
	if got := do("/api/tasks", cookie); got != http.StatusOK {
		t.Errorf("cookie auth = %d, want 200", got)
	}
	for _, p := range []string{
		"/api/side-questions/events",
		"/api/side-questions/a/b/events",
		"/api/tasks/abc/events",
	} {
		if got := do(p+"?token="+tok, nil); got != http.StatusUnauthorized {
			t.Errorf("%s with ?token= = %d, want 401", p, got)
		}
	}
}
