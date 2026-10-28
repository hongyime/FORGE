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
