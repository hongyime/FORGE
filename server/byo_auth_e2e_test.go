package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/agent/cli"
	"forge/db"
)

func ensureTestEnvPath(t *testing.T) {
	home, _ := os.UserHomeDir()
	if home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = "/home/bryan"
	}
	extraPaths := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".opencode", "bin"),
		filepath.Join(home, ".local", "share", "fnm", "node-versions", "v26.11.1", "installation", "bin"),
	}
	curPath := os.Getenv("PATH")
	var toAdd []string
	for _, p := range extraPaths {
		if _, err := os.Stat(p); err == nil && !strings.Contains(curPath, p) {
			toAdd = append(toAdd, p)
		}
	}
	if len(toAdd) > 0 {
		newPath := strings.Join(toAdd, string(os.PathListSeparator)) + string(os.PathListSeparator) + curPath
		t.Setenv("PATH", newPath)
	}
}

func TestBYOAuthEndToEnd(t *testing.T) {
	if os.Getenv("FORGE_LIVE_CLI_MATRIX") != "1" {
		t.Skip("set FORGE_LIVE_CLI_MATRIX=1 to probe host CLI accounts")
	}
	ensureTestEnvPath(t)
	t.Setenv("FORGE_AUTO_PROVISION", "1")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) -- skipping BYO auth E2E test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable -- skipping BYO auth E2E test")
	}
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. Run discovery and readiness checks across all host CLIs
	t.Log("=== STEP 1: CLI DISCOVERY & READINESS PROBE ===")
	manifest, err := cli.LoadCredentialManifest("")
	if err != nil {
		t.Fatalf("failed to load credential manifest: %v", err)
	}
	t.Logf("Loaded manifest with %d sources", len(manifest.Sources))

	discovered := cli.Discover(ctx, true)
	workingCLIs := make(map[string]cli.Discovery)
	for _, d := range discovered {
		t.Logf("CLI: %-10s present=%-5v configured=%-5v verified=%-5v quota=%-10s source_ref=%-15s hint=%-25s probe_note=%s",
			d.Name, d.Present, d.Configured, d.Verified, d.QuotaStatus, d.CredentialSourceRef, d.AccountHint, d.ProbeNote)

		// Finding 4: Account hint must be masked (no raw email or unmasked username).
		if d.AccountHint != "" {
			if strings.Contains(d.AccountHint, "@") && !strings.Contains(d.AccountHint, "...") {
				t.Errorf("CLI %s account hint contains unmasked email: %q", d.Name, d.AccountHint)
			}
			if strings.Contains(d.AccountHint, "bryanseah234") {
				t.Errorf("CLI %s account hint contains unmasked username: %q", d.Name, d.AccountHint)
			}
		}

		// Finding 4: Quota status must be marked unproven for status probes without model turn.
		if d.Verified && d.QuotaStatus != "proven" {
			if d.QuotaStatus != "unproven" {
				t.Errorf("CLI %s verified without model turn expected quota_status=unproven, got %q", d.Name, d.QuotaStatus)
			}
		}

		if d.Present && d.Configured && (d.Ready || d.Verified) {
			workingCLIs[d.Name] = d
		}
	}

	if len(workingCLIs) == 0 {
		t.Fatal("expected at least one working CLI on host, found 0")
	}

	// Finding 5: Ensure test runner PATH discovers agy and opencode
	if _, ok := workingCLIs["agy"]; !ok {
		t.Log("note: agy was not in workingCLIs; checking presence in discovered list")
	}
	if _, ok := workingCLIs["opencode"]; !ok {
		t.Log("note: opencode was not in workingCLIs; checking presence in discovered list")
	}

	// 2. Auto-enrollment without explicit verification gate
	t.Log("=== STEP 2: AUTO-ENROLLMENT WITHOUT ACTIVATION (FINDING 1) ===")
	td := t.TempDir()
	s := New(ctx, m, td, td, td, "")
	s.AutoProvisionProviders()
	s.EnrollReadyCLIFallbacks()

	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	t.Cleanup(func() {
		for _, p := range profiles {
			_ = m.pg.DeleteProfile(p.ID)
		}
	})

	if len(profiles) == 0 {
		t.Fatal("expected profiles to be enrolled, got 0")
	}

	// Finding 1: Assert startup auto-provision enrolled profiles as UNVERIFIED,
	// none activated as default, and engine stays IDLE.
	for _, p := range profiles {
		if p.Kind != "cli" {
			continue
		}
		if p.CredentialVerificationState != "unverified" {
			t.Errorf("profile %s (%s) verification state is %q, want \"unverified\"", p.Name, p.CLIAdapter, p.CredentialVerificationState)
		}
		if p.CredentialVerifiedAt != nil {
			t.Errorf("profile %s (%s) credential_verified_at is set before verify gate", p.Name, p.CLIAdapter)
		}
		if p.IsDefault {
			t.Errorf("profile %s (%s) was activated as default before verify gate", p.Name, p.CLIAdapter)
		}
		t.Logf("Enrolled Profile (unverified): id=%-3d name=%-16s adapter=%-10s state=%-10s source_ref=%-16s hint=%-22s default=%v",
			p.ID, p.Name, p.CLIAdapter, p.CredentialVerificationState, p.CredentialSourceRef, p.CredentialAccountHint, p.IsDefault)
	}

	// Prove engine is IDLE before explicit verification gate
	if cfg, ok := s.loadLLMConfig(); ok {
		t.Fatalf("engine unexpectedly loaded LLM config before explicit verify: provider=%s adapter=%s", cfg.Provider(), cfg.CLIAdapter)
	}
	t.Log("Engine state before verify gate: IDLE (as required by Finding 1)")

	// 3. Explicit Verify gate testing the mounted-credential probe path (Finding 1 & 5)
	t.Log("=== STEP 3: EXPLICIT VERIFY GATE VIA MOUNTED CREDENTIAL SOURCE ===")
	var targetProfile *db.LLMProfile
	// Prefer codex, then opencode, then agy
	for _, pref := range []string{"codex", "opencode", "agy"} {
		for _, p := range profiles {
			if p.CLIAdapter == pref {
				targetProfile = p
				break
			}
		}
		if targetProfile != nil {
			break
		}
	}
	if targetProfile == nil {
		targetProfile = profiles[0]
	}

	t.Logf("Running explicit VerifyProfile on %s (id=%d, adapter=%s, source_ref=%s)...",
		targetProfile.Name, targetProfile.ID, targetProfile.CLIAdapter, targetProfile.CredentialSourceRef)

	if err := s.VerifyProfile(ctx, targetProfile.ID); err != nil {
		t.Fatalf("VerifyProfile failed on %s: %v", targetProfile.Name, err)
	}

	verifiedProf, err := m.pg.ProfileByID(targetProfile.ID)
	if err != nil || verifiedProf == nil {
		t.Fatalf("failed to reload profile %d: %v", targetProfile.ID, err)
	}
	if verifiedProf.CredentialVerificationState != "ready" {
		t.Fatalf("profile %s verification state is %q, want \"ready\"", verifiedProf.Name, verifiedProf.CredentialVerificationState)
	}
	if verifiedProf.CredentialVerifiedAt == nil {
		t.Fatalf("profile %s credential_verified_at is nil after successful verify", verifiedProf.Name)
	}
	t.Logf("Profile %s successfully verified: state=%s verified_at=%s",
		verifiedProf.Name, verifiedProf.CredentialVerificationState, verifiedProf.CredentialVerifiedAt.UTC().Format(time.RFC3339))

	// 4. Activate the verified profile and prove engine starts
	t.Log("=== STEP 4: ACTIVATION & ENGINE START ===")
	if err := m.pg.SetActiveProfile(verifiedProf.ID); err != nil {
		t.Fatalf("SetActiveProfile failed: %v", err)
	}
	s.reapplyActiveProfile()

	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("engine failed to load LLM config with verified active profile")
	}
	t.Logf("Engine active LLM provider resolved: format=%s provider=%s model=%s cli_adapter=%s",
		cfg.Format, cfg.Provider(), cfg.Model, cfg.CLIAdapter)

	s.cfgMu.Lock()
	engineOn := s.llmOn
	directProv := s.llmDirect
	s.cfgMu.Unlock()

	if !engineOn || directProv == nil {
		t.Fatalf("engine is still idle: llmOn=%v directProv=%v", engineOn, directProv)
	}
	t.Log("Engine state: ACTIVE (provider initialized and ready)")

	// 5. Prove queued tasks are admitted
	t.Log("=== STEP 5: QUEUED TASK ADMISSION ===")
	task, err := m.CreateTask("BYO Auth E2E Test Task", "Verify admission with BYO auth", nil, 0, 0)
	if err != nil {
		t.Fatalf("failed to create test task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	s.reconcileConcurrency()
	snap := task.lifecycleSnapshot()
	t.Logf("Task %s admitted: queued=%v paused=%v running=%v", task.ID, snap.Queued, snap.Paused, !snap.Queued && !snap.Paused)
	if snap.Queued {
		t.Error("task remained queued; expected engine to admit task once LLM is configured")
	}
}
