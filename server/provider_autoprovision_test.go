package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"forge/agent/cli"
	"forge/db"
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
		t.Skipf("database unavailable (%v) -- skipping auto provision test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable -- skipping auto provision test")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	}
	cleanup()
	t.Cleanup(cleanup)
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New(ctx, m, td, td, td, "")
	s.AutoProvisionProviders()

	// Finding 1: Startup auto-provision MUST NOT activate a profile without explicit Verify gate.
	active, err := m.pg.ActiveProfile()
	if err != nil {
		t.Fatalf("ActiveProfile failed: %v", err)
	}
	if active != nil {
		t.Fatalf("expected active profile to be nil before explicit verification, got %s (%d)", active.Name, active.ID)
	}

	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	if len(profiles) == 0 {
		t.Log("no local working CLI discovered on host; auto-provision remained idle")
		return
	}

	var target *db.LLMProfile
	for _, p := range profiles {
		if p.Kind == "cli" {
			target = p
			break
		}
	}
	if target == nil {
		t.Fatal("no CLI profile enrolled")
	}

	// Verify profile was enrolled as unverified
	if target.CredentialVerificationState != "unverified" {
		t.Fatalf("expected verification state unverified, got %s", target.CredentialVerificationState)
	}
	if target.CredentialVerifiedAt != nil {
		t.Fatal("expected credential_verified_at to be nil before verify")
	}
	if target.CredentialSourceRef == "" || target.CredentialSourceRef == "unbound" {
		t.Fatalf("expected bound credential_source_ref, got %s", target.CredentialSourceRef)
	}

	// Engine must remain idle
	if _, ok := s.loadLLMConfig(); ok {
		t.Fatal("expected loadLLMConfig to fail before explicit verify gate")
	}

	// Explicit Verify gate (bounded model turn)
	if err := s.VerifyProfile(ctx, target.ID); err != nil {
		t.Fatalf("explicit VerifyProfile failed: %v", err)
	}

	attempt, err := m.pg.LatestCLIAttemptForProfile(target.ID)
	if err != nil || attempt == nil {
		t.Fatalf("failed to reload latest CLI attempt: %v", err)
	}
	if attempt.Result != "success" {
		t.Fatalf("expected attempt result 'success', got %q", attempt.Result)
	}
	if attempt.AccountHint != cli.MaskAccountHint(target.CredentialAccountHint) {
		t.Fatalf("expected attempt masked hint %q, got %q", cli.MaskAccountHint(target.CredentialAccountHint), attempt.AccountHint)
	}
	if attempt.Ts.IsZero() {
		t.Fatal("expected non-zero timestamp on attempt record")
	}

	verified, err := m.pg.ProfileByID(target.ID)
	if err != nil || verified == nil {
		t.Fatalf("failed to reload profile: %v", err)
	}
	if verified.CredentialVerificationState != "ready" {
		t.Fatalf("expected verification state ready after verify, got %s", verified.CredentialVerificationState)
	}
	if verified.CredentialVerifiedAt == nil {
		t.Fatal("expected credential_verified_at to be set after verify")
	}

	// Now activate the verified profile
	if err := m.pg.SetActiveProfile(verified.ID); err != nil {
		t.Fatalf("SetActiveProfile failed: %v", err)
	}
	s.reapplyActiveProfile()

	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("expected loadLLMConfig to succeed with verified active profile")
	}
	if cfg.CLIAdapter != verified.CLIAdapter {
		t.Fatalf("loaded config adapter mismatch: %s != %s", cfg.CLIAdapter, verified.CLIAdapter)
	}
}

func TestEnrollReadyCLIFallbacksAllWorkingCLIs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) -- skipping fallback enroll test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable -- skipping fallback enroll test")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	}
	cleanup()
	t.Cleanup(cleanup)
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

	hasDefault := false
	for _, p := range profiles {
		if p.Kind != "cli" {
			continue
		}
		if p.CredentialVerificationState != "unverified" {
			t.Errorf("profile %s (%s) verification state = %s, want unverified", p.Name, p.CLIAdapter, p.CredentialVerificationState)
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
	if hasDefault {
		t.Error("expected fallback enroll to not activate default profile before explicit verify")
	}

	if _, ok := s.loadLLMConfig(); ok {
		t.Fatal("expected loadLLMConfig to fail: engine must stay idle without verified profile")
	}
}

func TestAutoVerifyBootCLISkipsWhenDisabled(t *testing.T) {
	t.Setenv("FORGE_AUTO_PROVISION", "0")
	s := &Server{engine: &Engine{}}
	s.AutoVerifyBootCLI(context.Background())
	if s.engine.Ready() {
		t.Fatal("engine unexpectedly became ready when auto provision is disabled")
	}
}

func TestAutoVerifyBootCLIActivatesExistingReady(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	}
	cleanup()
	t.Cleanup(cleanup)

	now := time.Now().UTC()
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "cli-codex",
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       "test-hint",
		CredentialVerificationState: "ready",
		CredentialVerifiedAt:        &now,
	})
	if err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, "worker")
	s.AutoVerifyBootCLI(context.Background())

	active, err := m.pg.ActiveProfile()
	if err != nil || active == nil {
		t.Fatalf("expected active profile to be set, err=%v active=%v", err, active)
	}
	if active.ID != id {
		t.Fatalf("expected active profile ID %d, got %d", id, active.ID)
	}
}

func TestAutoVerifyBootCLIFailsClosedAndOneAttempt(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	}
	cleanup()
	t.Cleanup(cleanup)

	// Enroll an unverified profile with a nonexistent exe path so verification fails
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "cli-codex-failing",
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		CLIExePath:                  "/nonexistent/bin/codex",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       "user@example.com",
		CredentialVerificationState: "unverified",
	})
	if err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, "worker")
	s.AutoVerifyBootCLI(context.Background())

	// Engine must remain idle
	if s.engine.Ready() {
		t.Fatal("engine unexpectedly became ready on failed verification")
	}
	active, _ := m.pg.ActiveProfile()
	if active != nil {
		t.Fatalf("expected no active profile on failed verification, got %v", active)
	}

	// State should have updated to failed in DB
	prof, err := m.pg.ProfileByID(id)
	if err != nil || prof == nil {
		t.Fatalf("ProfileByID failed: %v", err)
	}
	if prof.CredentialVerificationState != "failed" {
		t.Fatalf("expected verification state 'failed', got %q", prof.CredentialVerificationState)
	}

	// Second attempt must be a no-op due to sync.Once (no retry loop)
	if _, err := m.pg.Exec("UPDATE llm_profiles SET credential_verification_state = 'unverified' WHERE id = $1", id); err != nil {
		t.Fatalf("failed to reset verification state: %v", err)
	}
	s.AutoVerifyBootCLI(context.Background())
	prof2, _ := m.pg.ProfileByID(id)
	if prof2.CredentialVerificationState != "unverified" {
		t.Fatalf("expected sync.Once to prevent second verification attempt, state changed to %q", prof2.CredentialVerificationState)
	}
}

func TestAutoVerifyBootCLIVerifiesAllEnrolledProfiles(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
		_, _ = m.pg.Exec("DELETE FROM cli_attempts")
	}
	cleanup()
	t.Cleanup(cleanup)

	now := time.Now().UTC()
	codexID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "auto-cli-codex",
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       "codex@example.com",
		CredentialVerificationState: "ready",
		CredentialVerifiedAt:        &now,
	})
	if err != nil {
		t.Fatalf("SaveProfile codex failed: %v", err)
	}
	if err := m.pg.SetActiveProfile(codexID); err != nil {
		t.Fatalf("SetActiveProfile codex failed: %v", err)
	}

	agyID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "cli-agy",
		Kind:                        "cli",
		CLIAdapter:                  "agy",
		CLIExePath:                  "/nonexistent/bin/agy",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       "agy@example.com",
		CredentialVerificationState: "unverified",
	})
	if err != nil {
		t.Fatalf("SaveProfile agy failed: %v", err)
	}

	copilotID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "cli-copilot",
		Kind:                        "cli",
		CLIAdapter:                  "copilot",
		CLIExePath:                  "/nonexistent/bin/copilot",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       "copilot@example.com",
		CredentialVerificationState: "unverified",
	})
	if err != nil {
		t.Fatalf("SaveProfile copilot failed: %v", err)
	}

	td := t.TempDir()
	fakeCLI := filepath.Join(td, "fake-cli")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'fake-cli 1.0.0'; else echo ok; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec("UPDATE llm_profiles SET cli_exe_path = $1, credential_source_ref = CASE cli_adapter WHEN 'agy' THEN 'agy-enrollment' ELSE 'copilot-main' END WHERE id IN ($2, $3)", fakeCLI, agyID, copilotID); err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), m, td, td, td, "worker")
	s.AutoVerifyBootCLI(context.Background())

	// Codex must remain the active dispatcher
	active, err := m.pg.ActiveProfile()
	if err != nil || active == nil {
		t.Fatalf("expected active profile to be set, err=%v active=%v", err, active)
	}
	if active.ID != codexID {
		t.Fatalf("expected active profile ID %d (codex), got %d (%s)", codexID, active.ID, active.Name)
	}

	// agy must have been verified (state updated from unverified, attempt recorded)
	agyProf, err := m.pg.ProfileByID(agyID)
	if err != nil || agyProf == nil {
		t.Fatalf("ProfileByID agy failed: %v", err)
	}
	if agyProf.CredentialVerificationState != "ready" {
		t.Fatalf("expected agy verification state 'ready', got %q", agyProf.CredentialVerificationState)
	}
	agyAttempt, err := m.pg.LatestCLIAttemptForProfile(agyID)
	if err != nil || agyAttempt == nil {
		t.Fatalf("expected CLI attempt recorded for agy, got err=%v attempt=%v", err, agyAttempt)
	}

	// copilot must have been verified (state updated from unverified, attempt recorded)
	copilotProf, err := m.pg.ProfileByID(copilotID)
	if err != nil || copilotProf == nil {
		t.Fatalf("ProfileByID copilot failed: %v", err)
	}
	if copilotProf.CredentialVerificationState != "ready" {
		t.Fatalf("expected copilot verification state 'ready', got %q", copilotProf.CredentialVerificationState)
	}
	copilotAttempt, err := m.pg.LatestCLIAttemptForProfile(copilotID)
	if err != nil || copilotAttempt == nil {
		t.Fatalf("expected CLI attempt recorded for copilot, got err=%v attempt=%v", err, copilotAttempt)
	}
}

func TestAutoVerifySuccessAuditRecord(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable")
	}
	defer m.Close()
	cleanup := func() {
		_, _ = m.pg.Exec("DELETE FROM llm_profiles")
	}
	cleanup()
	t.Cleanup(cleanup)

	rawHint := "auditor@example.com"
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:                        "cli-codex-audit",
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		CLIExePath:                  "/bin/true",
		Model:                       "default",
		Streaming:                   true,
		CredentialSource:            "cli_login",
		CredentialSourceRef:         "test-src",
		CredentialAccountHint:       rawHint,
		CredentialVerificationState: "unverified",
	})
	if err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}

	p, err := m.pg.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID failed: %v", err)
	}

	attempt := cliVerificationAttempt(p, 120*time.Millisecond, nil)
	if err := m.pg.InsertCLIAttempt(attempt); err != nil {
		t.Fatalf("InsertCLIAttempt failed: %v", err)
	}

	latest, err := m.pg.LatestCLIAttemptForProfile(id)
	if err != nil || latest == nil {
		t.Fatalf("LatestCLIAttemptForProfile failed: %v", err)
	}
	if latest.Result != "success" {
		t.Fatalf("expected outcome 'success', got %q", latest.Result)
	}
	if latest.ErrorClass != "" {
		t.Fatalf("expected empty error_class on success, got %q", latest.ErrorClass)
	}
	expectedMasked := cli.MaskAccountHint(rawHint)
	if latest.AccountHint != expectedMasked {
		t.Fatalf("expected masked hint %q, got %q", expectedMasked, latest.AccountHint)
	}
	if latest.Ts.IsZero() {
		t.Fatal("expected non-zero timestamp on attempt record")
	}
}
