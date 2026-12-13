package server

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureBootLog swaps the process logger for the duration of fn. These tests
// are sequential (no t.Parallel), so the swap is isolated to this test.
func captureBootLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	fn()
	return buf.String()
}

func TestBootVPNProbeConnected(t *testing.T) {
	s := &Server{vpnStatusFn: func() (string, error) { return "Connected", nil }}
	out := captureBootLog(t, func() { s.logBootVPNStatus() })
	if !strings.Contains(out, "[vpn] boot probe: connected") {
		t.Fatalf("boot log = %q, want connected", out)
	}
	if strings.Contains(out, "unavailable") {
		t.Fatalf("boot log = %q, must not report unavailable", out)
	}
}

func TestBootVPNProbeUnavailableSanitized(t *testing.T) {
	s := &Server{vpnStatusFn: func() (string, error) {
		return "", errors.New("VPN is not connected (nordvpn status shows: SECRET-HOSTNAME-42)")
	}}
	out := captureBootLog(t, func() { s.logBootVPNStatus() })
	if !strings.Contains(out, "[vpn] boot probe: unavailable") {
		t.Fatalf("boot log = %q, want unavailable", out)
	}
	if !strings.Contains(out, "disconnected") {
		t.Fatalf("boot log = %q, want sanitized reason disconnected", out)
	}
	if strings.Contains(out, "SECRET-HOSTNAME-42") {
		t.Fatalf("boot log leaked raw probe output: %q", out)
	}
}

func TestBootVPNProbeFailureSanitized(t *testing.T) {
	s := &Server{vpnStatusFn: func() (string, error) {
		return "", errors.New("nordvpn status failed: exec: SECRET-PATH-99")
	}}
	out := captureBootLog(t, func() { s.logBootVPNStatus() })
	if !strings.Contains(out, "[vpn] boot probe: unavailable") {
		t.Fatalf("boot log = %q, want unavailable", out)
	}
	if !strings.Contains(out, "probe_failed") {
		t.Fatalf("boot log = %q, want sanitized reason probe_failed", out)
	}
	if strings.Contains(out, "SECRET-PATH-99") {
		t.Fatalf("boot log leaked raw probe output: %q", out)
	}
}

// TestBootVPNProbeDoesNotChangeHealth proves the boot probe is observability
// only: /api/health stays liveness-only with no VPN field.
func TestBootVPNProbeDoesNotChangeHealth(t *testing.T) {
	s := &Server{vpnStatusFn: func() (string, error) {
		return "", errors.New("VPN is not connected (nordvpn status shows: SECRET)")
	}}
	s.logBootVPNStatus()

	rec := httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `"ok":true`) {
		t.Fatalf("health body = %q, want ok=true", body)
	}
	for _, forbidden := range []string{"vpn", "connected", "unavailable", "disconnected", "probe_failed", "SECRET"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(forbidden)) {
			t.Fatalf("health body leaked boot-probe field %q: %s", forbidden, body)
		}
	}
}
