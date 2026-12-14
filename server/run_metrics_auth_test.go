package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Tokenless local metrics (operator decision): GET /api/system/run-metrics
// serves bounded aggregates only and is reachable without a JWT, while the
// per-run timeline and any non-GET metrics call stay authenticated.
func TestRunMetricsTokenlessGetExempt(t *testing.T) {
	s := &Server{}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/system/run-metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET run-metrics without token = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/run_abc123/timeline", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET timeline without token = %d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/system/run-metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST run-metrics without token = %d, want 401", rec.Code)
	}
}
