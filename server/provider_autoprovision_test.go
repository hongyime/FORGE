package server

import (
	"context"
	"testing"
)

func TestAutoProvisionStatusReason(t *testing.T) {
	tests := []struct {
		name      string
		disabled  bool
		hasEnvKey bool
		profiles  int
		want      autoProvisionStatus
	}{
		{
			name:      "disabled wins over env key and profiles",
			disabled:  true,
			hasEnvKey: true,
			profiles:  3,
			want:      autoProvisionStatus{Skipped: true, Reason: "disabled", ProfileCount: 3},
		},
		{
			name:      "environment key skips before profiles",
			hasEnvKey: true,
			profiles:  2,
			want:      autoProvisionStatus{Skipped: true, Reason: "env_key", ProfileCount: 2},
		},
		{
			name:     "existing profiles skip",
			profiles: 1,
			want:     autoProvisionStatus{Skipped: true, Reason: "profiles_exist", ProfileCount: 1},
		},
		{
			name: "nothing configured stays eligible",
			want: autoProvisionStatus{ProfileCount: 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := autoProvisionInfo(tc.disabled, tc.hasEnvKey, tc.profiles)
			if got != tc.want {
				t.Fatalf("autoProvisionInfo() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAutoProvisionDiscoversWorkingCLI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping auto provision test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping auto provision test")
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New(ctx, m, td, td, td, "")
	s.AutoProvisionProviders()

	active, err := m.pg.ActiveProfile()
	if err != nil {
		t.Fatalf("ActiveProfile failed: %v", err)
	}
	if active == nil {
		t.Log("no local working CLI discovered on host; auto-provision remained idle")
		return
	}
	defer func() {
		_ = m.pg.DeleteProfile(active.ID)
	}()

	if active.Kind != "cli" {
		t.Fatalf("expected auto-provisioned profile kind=cli, got %s", active.Kind)
	}
	if active.CredentialVerificationState != "ready" {
		t.Fatalf("expected verification state ready, got %s", active.CredentialVerificationState)
	}
	if active.CredentialVerifiedAt == nil {
		t.Fatal("expected credential_verified_at to be set")
	}
	if active.CredentialSourceRef == "" || active.CredentialSourceRef == "unbound" {
		t.Fatalf("expected bound credential_source_ref, got %s", active.CredentialSourceRef)
	}

	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("expected loadLLMConfig to succeed with auto-provisioned active profile")
	}
	if cfg.CLIAdapter != active.CLIAdapter {
		t.Fatalf("loaded config adapter mismatch: %s != %s", cfg.CLIAdapter, active.CLIAdapter)
	}
}

func TestEnrollReadyCLIFallbacksAllWorkingCLIs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping fallback enroll test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping fallback enroll test")
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New(ctx, m, td, td, td, "")
	s.EnrollReadyCLIFallbacks()

	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	if len(profiles) == 0 {
		t.Log("no local working CLIs discovered on host; 0 profiles enrolled")
		return
	}
	t.Cleanup(func() {
		for _, p := range profiles {
			_ = m.pg.DeleteProfile(p.ID)
		}
	})

	hasDefault := false
	for _, p := range profiles {
		if p.Kind != "cli" {
			continue
		}
		if p.CredentialVerificationState != "ready" {
			t.Errorf("profile %s (%s) verification state = %s, want ready", p.Name, p.CLIAdapter, p.CredentialVerificationState)
		}
		if p.CredentialSourceRef == "" || p.CredentialSourceRef == "unbound" {
			t.Errorf("profile %s (%s) credential_source_ref = %s, want bound source", p.Name, p.CLIAdapter, p.CredentialSourceRef)
		}
		if p.CredentialAccountHint == "" {
			t.Errorf("profile %s (%s) has empty account hint", p.Name, p.CLIAdapter)
		}
		if p.IsDefault {
			hasDefault = true
		}
		t.Logf("Enrolled CLI profile: id=%d name=%s adapter=%s source_ref=%s hint=%s is_default=%v",
			p.ID, p.Name, p.CLIAdapter, p.CredentialSourceRef, p.CredentialAccountHint, p.IsDefault)
	}
	if !hasDefault {
		t.Error("expected at least one enrolled profile to be activated as default")
	}

	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("expected loadLLMConfig to succeed after EnrollReadyCLIFallbacks")
	}
	t.Logf("Engine loaded LLM config: provider=%s model=%s adapter=%s", cfg.Provider(), cfg.Model, cfg.CLIAdapter)
}
