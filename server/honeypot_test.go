package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

func hasReason(v HoneypotVerdict, substr string) bool {
	for _, r := range v.Reasons {
		if strings.Contains(r, substr) {
			return true
		}
	}
	return false
}

func TestCowrieSSHFingerprintFlags(t *testing.T) {
	v := AssessService(ServiceObservation{
		Host:    "198.51.100.10",
		Service: "ssh",
		Banner:  "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",
	})
	if !v.Suspect || !hasReason(v, "Cowrie/Kippo SSH fingerprint") {
		t.Fatalf("Cowrie default banner verdict = %+v, want flagged", v)
	}
}

func TestHoneypotOverPermissiveServiceFlags(t *testing.T) {
	v := AssessService(ServiceObservation{
		Host:              "198.51.100.11",
		Service:           "ftp",
		Banner:            "220 ProFTPD 1.3.5 Server",
		Latency:           40 * time.Millisecond,
		AnonymousAccess:   true,
		WritableAnonymous: true,
	})
	if !v.Suspect || !hasReason(v, "anonymous write") {
		t.Fatalf("permissive FTP verdict = %+v, want flagged", v)
	}
}

func TestHoneypotTooFastHandshakeFlags(t *testing.T) {
	v := AssessService(ServiceObservation{
		Host:    "198.51.100.12",
		Service: "ssh",
		Banner:  "SSH-2.0-OpenSSH_9.6",
		Latency: 300 * time.Microsecond,
	})
	if !v.Suspect || !hasReason(v, "too-fast") {
		t.Fatalf("sub-ms SSH handshake verdict = %+v, want flagged", v)
	}
}

func TestHoneypotImplausibleVersionFlags(t *testing.T) {
	v := AssessService(ServiceObservation{
		Host:      "198.51.100.13",
		Service:   "http",
		Banner:    "nginx/9999.0",
		Latency:   25 * time.Millisecond,
		OpenPorts: 4,
	})
	if !hasReason(v, "implausible service version") {
		t.Fatalf("implausible nginx version not reported: %+v", v)
	}
}

func TestHoneypotRealServiceIsNotFlagged(t *testing.T) {
	v := AssessService(ServiceObservation{
		Host:      "app.example.com",
		Service:   "https",
		Banner:    "nginx/1.25.3",
		Latency:   45 * time.Millisecond,
		OpenPorts: 3,
	})
	if v.Suspect {
		t.Fatalf("ordinary HTTPS service flagged: %+v", v)
	}
}

func TestTooCleanEnvironmentFlags(t *testing.T) {
	v := AssessEnvironment(EnvironmentObservation{
		HostsScanned:      8,
		HostsWithFindings: 0,
		PortsScanned:      40,
		OpenPorts:         6,
		Services:          6,
		DistinctVersions:  1,
	})
	if !v.Suspect {
		t.Fatalf("too-clean environment not flagged: %+v", v)
	}
	if !hasReason(v, "too clean") || !hasReason(v, "uniform service versions") {
		t.Fatalf("too-clean reasons missing: %+v", v.Reasons)
	}
}

func TestHoneypotEverythingOpenFlags(t *testing.T) {
	v := AssessEnvironment(EnvironmentObservation{PortsScanned: 200, OpenPorts: 200})
	if !v.Suspect || !hasReason(v, "every scanned port is open") {
		t.Fatalf("all-ports-open environment verdict = %+v", v)
	}
}

func TestPrecheckReputationDefaultsToNoop(t *testing.T) {
	v := PrecheckReputation(context.Background(), nil, "203.0.113.5")
	if v.Suspect {
		t.Fatalf("nil source flagged: %+v", v)
	}
	if v := PrecheckReputation(context.Background(), NoopReputation{}, "203.0.113.5"); v.Suspect {
		t.Fatalf("no-op source flagged: %+v", v)
	}
}

func TestPrecheckReputationUsesPassiveFeed(t *testing.T) {
	src := StaticReputation{
		"203.0.113.9": {Listed: true, Source: "local-blocklist", Score: 90, Reasons: []string{"known scanner"}},
	}
	v := PrecheckReputation(context.Background(), src, "203.0.113.9")
	if !v.Suspect || !hasReason(v, "local-blocklist") {
		t.Fatalf("listed IP verdict = %+v, want flagged", v)
	}
}
