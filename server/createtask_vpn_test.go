package server

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

// The VPN gate is the first thing createTask does, before any DB access, so it
// is testable with a bare Server. These tests only exercise the gate; they do
// not assert the post-gate task-creation path (which needs a DB).

func TestCreateTaskBlockedWhenVPNDownAndCheckEnabled(t *testing.T) {
	if _, err := exec.LookPath("nordvpn"); err == nil {
		t.Skip("nordvpn present on host; cannot assert the disconnected path deterministically")
	}
	t.Setenv("FORGE_SKIP_VPN_CHECK", "")
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"x","goal":"scan"}`))
	s.createTask(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (VPN gate should block)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "FORGE_SKIP_VPN_CHECK=1") {
		t.Fatalf("403 body should name the bypass env var, got: %s", rec.Body.String())
	}
}

func TestCreateTaskPassesGateWhenSkipSet(t *testing.T) {
	t.Setenv("FORGE_SKIP_VPN_CHECK", "1")
	s := &Server{}
	rec := httptest.NewRecorder()
	// Empty body: once past the gate, decode fails with 400. A 400 (not 403)
	// proves the VPN gate did not block.
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(""))
	s.createTask(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("status = 403, want the gate to be bypassed when FORGE_SKIP_VPN_CHECK=1")
	}
}
