package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubHealthPinger struct{ err error }

func (p stubHealthPinger) PingContext(context.Context) error { return p.err }

func TestHealthDBReachable(t *testing.T) {
	s := &Server{healthDB: stubHealthPinger{}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)

	s.health(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("body = %q, want ok=true", body)
	}
}

func TestHealthDBUnreachable(t *testing.T) {
	s := &Server{healthDB: stubHealthPinger{err: errors.New("down")}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)

	s.health(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"ok":false`) {
		t.Fatalf("body = %q, want ok=false", body)
	}
	if !strings.Contains(body, `"db":"unreachable"`) {
		t.Fatalf("body = %q, want db=unreachable", body)
	}
}

// TestHealthOmitsOutcomeFieldsThroughMux proves Requirement 3.5: a healthy
// GET /api/health with no bearer, through the real mux, keeps the liveness
// fields and omits every outcome key that lives only on /api/stats.
func TestHealthOmitsOutcomeFieldsThroughMux(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil) // no bearer
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/health without bearer = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`"ok":true`, `"service":"forge"`, `"version"`, `"logs"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("health body missing liveness field %s: %s", want, body)
		}
	}
	for _, forbidden := range []string{"tasks_by_status", "terminal_success", "created_older_than_15m", "admission_source", "decision_source", "verifier_state"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("health body leaked outcome field %q: %s", forbidden, body)
		}
	}
}

func TestHealthNoDB(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)

	s.health(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("body = %q, want ok=true", body)
	}
}
