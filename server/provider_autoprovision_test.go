package server

import (
	"context"
	"testing"

	"forge/agent/cli"
	"forge/db"
)

func hostCLITestServer(t *testing.T) (*Manager, *Server) {
	t.Helper()
	// Boot-time host CLI sync would re-create profiles this fixture deletes
	// (on hosts with CLIs installed), racing the test's own profile setup.
	t.Setenv("FORGE_AUTO_PROVISION", "0")
	m, err := NewManager(t.TempDir(), "")
	if err != nil || m.pg == nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingHostCLISelection)
	t.Cleanup(func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
		_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingHostCLISelection)
	})
	td := t.TempDir()
	return m, New(context.Background(), m, td, td, td, "")
}

func readyCLI(adapter string) cli.Discovery {
	return cli.Discovery{Name: adapter, Path: "/bin/true", KnownAdapter: true, Supported: true, Present: true, Ready: true, CredentialSourceRef: "test-src", AccountHint: "account"}
}

func TestHostCLISyncSelectsPreferredReadyCLI(t *testing.T) {
	m, s := hostCLITestServer(t)
	s.syncHostCLIProfiles([]cli.Discovery{readyCLI("agy"), readyCLI("codex")})
	active, err := m.pg.ActiveProfile()
	if err != nil || active == nil || active.CLIAdapter != "codex" {
		t.Fatalf("active profile = %+v, %v; want ready codex", active, err)
	}
	if active.CredentialVerificationState != "ready" {
		t.Fatalf("codex state = %q, want ready", active.CredentialVerificationState)
	}
}

func TestHostCLISyncPreservesManualSelectionAndInconclusiveState(t *testing.T) {
	m, s := hostCLITestServer(t)
	codexID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "codex", Kind: "cli", CLIAdapter: "codex", CLIExePath: "/bin/true", Model: "default", Streaming: true, CredentialSourceRef: "test-src", CredentialVerificationState: "ready"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetActiveProfileAndSetting(codexID, settingHostCLISelection, "manual"); err != nil {
		t.Fatal(err)
	}
	s.syncHostCLIProfiles([]cli.Discovery{{Name: "codex", KnownAdapter: true, Supported: true, Present: true}})
	p, _ := m.pg.ProfileByID(codexID)
	if p.CredentialVerificationState != "ready" {
		t.Fatalf("inconclusive probe changed state to %q", p.CredentialVerificationState)
	}
	s.syncHostCLIProfiles([]cli.Discovery{{Name: "codex", KnownAdapter: true, Supported: true, Present: true, SignedOut: true}, readyCLI("claude")})
	active, _ := m.pg.ActiveProfile()
	if active == nil || active.ID != codexID {
		t.Fatalf("manual selection moved to %+v", active)
	}
	p, _ = m.pg.ProfileByID(codexID)
	if p.CredentialVerificationState != "failed" {
		t.Fatalf("signed-out state = %q, want failed", p.CredentialVerificationState)
	}
}

func TestAutoVerifyBootCLIDoesNotCreateModelVerificationAttempt(t *testing.T) {
	m, s := hostCLITestServer(t)
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "codex", Kind: "cli", CLIAdapter: "codex", Model: "default", Streaming: true, CredentialSourceRef: "test-src", CredentialVerificationState: "unverified"})
	if err != nil {
		t.Fatal(err)
	}
	s.AutoVerifyBootCLI(context.Background())
	attempt, err := m.pg.LatestCLIAttemptForProfile(id)
	if err != nil || attempt != nil {
		t.Fatalf("boot sync created a model verification attempt: %+v, %v", attempt, err)
	}
}
