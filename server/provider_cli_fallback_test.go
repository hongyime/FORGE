package server

import (
	"testing"

	"forge/agent/cli"
	"forge/db"
)

func cliFallbackTestManager(t *testing.T) *Manager {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	clear := func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingCLIFallbackSuppressed, settingCLIAutoFallback)
	}
	clear()
	t.Cleanup(clear)
	return &Manager{pg: d}
}

func TestCLIFallbackSuppressRoundTrip(t *testing.T) {
	m := cliFallbackTestManager(t)

	// Default: auto-fallback on, nothing suppressed.
	if !m.CLIAutoFallbackEnabled() {
		t.Fatal("CLIAutoFallbackEnabled should default to true")
	}
	if len(m.cliFallbackSuppressed()) != 0 {
		t.Fatal("suppressed set should start empty")
	}

	// Disable (suppress) two adapters; idempotent on repeat.
	m.suppressCLIFallback("codex")
	m.suppressCLIFallback("agy")
	m.suppressCLIFallback("codex") // idempotent
	sup := m.cliFallbackSuppressed()
	if !sup["codex"] || !sup["agy"] || len(sup) != 2 {
		t.Fatalf("suppressed set = %v, want {codex, agy}", sup)
	}

	// Re-enable codex clears only codex.
	m.unsuppressCLIFallback("codex")
	sup = m.cliFallbackSuppressed()
	if sup["codex"] || !sup["agy"] || len(sup) != 1 {
		t.Fatalf("after unsuppress codex, set = %v, want {agy}", sup)
	}

	// Unsuppress of an absent adapter is a no-op.
	m.unsuppressCLIFallback("not-there")
	if len(m.cliFallbackSuppressed()) != 1 {
		t.Fatal("unsuppress of absent adapter should not change the set")
	}

	// Blank adapter names are ignored on both sides.
	m.suppressCLIFallback("")
	if len(m.cliFallbackSuppressed()) != 1 {
		t.Fatal("blank suppress should be a no-op")
	}
}

func TestKiroCLIStaysEligibleAsHostCLI(t *testing.T) {
	spec, ok := cli.LookupAdapter("kiro-cli")
	if !ok || spec.Bin != "kiro-cli" {
		t.Fatalf("kiro-cli host adapter = %+v, found=%v", spec, ok)
	}
	p := &db.LLMProfile{Kind: "cli", CLIAdapter: "kiro-cli", CredentialVerificationState: "ready"}
	if !profileDispatchEligible(p) {
		t.Fatal("verified kiro-cli profile must remain eligible for host-CLI dispatch")
	}
	if _, err := (&Server{}).oauthProviderForProfile(&db.LLMProfile{Kind: "oauth", CredentialSourceRef: "kiro-cli", CredentialVerificationState: "ready"}); err != db.ErrOAuthReLoginRequired {
		t.Fatalf("kiro-cli direct OAuth must fail closed, got %v", err)
	}
}
