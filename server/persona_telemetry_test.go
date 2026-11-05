package server

import "testing"

// TestPersonaTelemetryRecord asserts the ledger row carries the persona
// identity, a stable UA fingerprint, and an honest-empty JA3 until TLS
// impersonation lands (L4-1 acceptance). No secrets in the record.
func TestPersonaTelemetryRecord(t *testing.T) {
	p := PersonaByIndex(0)
	rec := personaTelemetryRecord(0, p)
	if rec.PersonaIndex != 0 {
		t.Fatalf("persona index = %d", rec.PersonaIndex)
	}
	if rec.TLSTarget != string(p.TLSTarget) {
		t.Fatalf("tls target = %q, want %q", rec.TLSTarget, p.TLSTarget)
	}
	if rec.UserAgent != p.UserAgent {
		t.Fatalf("ua = %q", rec.UserAgent)
	}
	if rec.UAFingerprint == "" || len(rec.UAFingerprint) != 16 {
		t.Fatalf("ua fingerprint not a 16-char hash: %q", rec.UAFingerprint)
	}
	if rec.JA3 != "" {
		t.Fatalf("JA3 must be empty (honest) until L2 impersonation lands, got %q", rec.JA3)
	}
	if rec.At == 0 {
		t.Fatal("timestamp not set")
	}
}

// TestUAFingerprintStable asserts the UA fingerprint is deterministic and
// different UAs differ.
func TestUAFingerprintStable(t *testing.T) {
	a := uaFingerprint("Mozilla/5.0 X")
	if a != uaFingerprint("Mozilla/5.0 X") {
		t.Fatal("fingerprint not stable")
	}
	if a == uaFingerprint("Mozilla/5.0 Y") {
		t.Fatal("different UAs collided")
	}
}

// TestPersonaTelemetryDistinctAcrossPersonas asserts rotation is observable:
// each curated persona produces a distinct fingerprint row.
func TestPersonaTelemetryDistinctAcrossPersonas(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < PersonaCount(); i++ {
		rec := personaTelemetryRecord(i, PersonaByIndex(i))
		if seen[rec.UAFingerprint] {
			t.Fatalf("persona %d shares a UA fingerprint with an earlier persona", i)
		}
		seen[rec.UAFingerprint] = true
	}
}
