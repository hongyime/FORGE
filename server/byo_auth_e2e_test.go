package server

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"forge/agent/cli"
	"forge/internal/norma/llm"
)

func TestBYOAuthEndToEnd(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping BYO auth E2E test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping BYO auth E2E test")
	}
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
		t.Logf("CLI: %-10s present=%-5v configured=%-5v verified=%-5v source_ref=%-15s hint=%-25s probe_note=%s",
			d.Name, d.Present, d.Configured, d.Verified, d.CredentialSourceRef, d.AccountHint, d.ProbeNote)
		if d.Present && d.Configured && (d.Ready || d.Verified) {
			workingCLIs[d.Name] = d
		}
	}

	if len(workingCLIs) == 0 {
		t.Fatal("expected at least one working CLI on host, found 0")
	}

	// 2. Bounded read-only model probe per working CLI
	t.Log("=== STEP 2: BOUNDED READ-ONLY MODEL PROBES ===")
	if _, ok := workingCLIs["codex"]; ok {
		t.Run("Probe-Codex", func(t *testing.T) {
			prov, err := cli.New(cli.Options{
				Adapter: "codex",
				Model:   "default",
			})
			if err != nil {
				t.Fatalf("failed to create codex provider: %v", err)
			}
			msg, reason, usage, err := prov.Complete(ctx, llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("Reply with the single word OK.")},
			})
			if err != nil {
				t.Fatalf("codex model turn failed: %v", err)
			}
			t.Logf("Codex turn verified: stop_reason=%s response=%q prompt_tokens=%d completion_tokens=%d",
				reason, strings.TrimSpace(msg.Text()), usage.InputTokens, usage.OutputTokens)
			if !strings.Contains(strings.ToUpper(msg.Text()), "OK") {
				t.Fatalf("expected response to contain OK, got %q", msg.Text())
			}
		})
	}

	if _, ok := workingCLIs["agy"]; ok && strings.TrimSpace(os.Getenv(cli.AgyBrokerSocketEnv)) != "" {
		t.Run("Probe-AgY", func(t *testing.T) {
			prov, err := cli.NewText(cli.Options{
				Adapter: "agy",
				Model:   "default",
			})
			if err != nil {
				t.Fatalf("failed to create agy provider: %v", err)
			}
			msg, reason, _, err := prov.Complete(ctx, llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("Reply with the single word OK.")},
			})
			if err != nil {
				t.Fatalf("agy broker turn failed: %v", err)
			}
			t.Logf("AgY turn verified: stop_reason=%s response=%q", reason, strings.TrimSpace(msg.Text()))
			if !strings.Contains(strings.ToUpper(msg.Text()), "OK") {
				t.Fatalf("expected response to contain OK, got %q", msg.Text())
			}
		})
	}

	if _, ok := workingCLIs["opencode"]; ok {
		t.Run("Probe-OpenCode", func(t *testing.T) {
			prov, err := cli.NewText(cli.Options{
				Adapter: "opencode",
				Model:   "opencode/glm-5.3-flash-free",
			})
			if err != nil {
				t.Fatalf("failed to create opencode provider: %v", err)
			}
			msg, reason, _, err := prov.Complete(ctx, llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("Reply with the single word OK.")},
			})
			if err != nil {
				t.Fatalf("opencode turn failed: %v", err)
			}
			t.Logf("OpenCode turn verified: stop_reason=%s response=%q", reason, strings.TrimSpace(msg.Text()))
			if !strings.Contains(strings.ToUpper(msg.Text()), "OK") {
				t.Fatalf("expected response to contain OK, got %q", msg.Text())
			}
		})
	}

	// 3. Register profiles and verify default selection
	t.Log("=== STEP 3: PROFILE REGISTRATION & DEFAULT SELECTION ===")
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

	var defaultProfile *string
	for _, p := range profiles {
		if p.Kind != "cli" {
			continue
		}
		var verifiedTimeStr string
		if p.CredentialVerifiedAt != nil {
			verifiedTimeStr = p.CredentialVerifiedAt.UTC().Format(time.RFC3339)
		}
		t.Logf("Registered Profile: id=%-3d name=%-16s adapter=%-10s state=%-7s verified_at=%-20s source_ref=%-16s hint=%-22s default=%v",
			p.ID, p.Name, p.CLIAdapter, p.CredentialVerificationState, verifiedTimeStr, p.CredentialSourceRef, p.CredentialAccountHint, p.IsDefault)

		if p.IsDefault {
			name := p.Name
			defaultProfile = &name
		}
		if p.CredentialVerificationState != "ready" {
			t.Errorf("profile %s verification state is %s, want ready", p.Name, p.CredentialVerificationState)
		}
		if p.CredentialSourceRef == "" || p.CredentialSourceRef == "unbound" {
			t.Errorf("profile %s has invalid source ref %s", p.Name, p.CredentialSourceRef)
		}
	}

	if defaultProfile == nil {
		t.Fatal("no profile was activated as default")
	}
	t.Logf("Selected default profile: %s", *defaultProfile)

	// 4. Prove engine is no longer idle and provider resolves
	t.Log("=== STEP 4: ENGINE PROVIDER RESOLUTION ===")
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("engine failed to load LLM config: provider did not resolve")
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
	t.Log("Engine state: ACTIVE (no longer idle, provider initialized)")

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
