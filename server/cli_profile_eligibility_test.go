package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"forge/db"
)

func saveCLIProfileForEligibilityTest(t *testing.T, pg *db.DB, state string) int64 {
	t.Helper()
	ref := "codex-main"
	if state == "unbound" {
		ref = "unbound"
	}
	id, err := pg.SaveProfile(&db.LLMProfile{
		Name:                        uniqueProfileName("cli-eligibility-" + state),
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		Model:                       "eligibility-" + state,
		Streaming:                   true,
		CredentialSourceRef:         ref,
		CredentialVerificationState: state,
	})
	if err != nil {
		t.Fatal(err)
	}
	if state == "failed" {
		if err := pg.UpdateLLMCredentialVerification(id, "failed", "auth"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		if err := pg.DeleteProfile(id); err != nil {
			t.Errorf("delete CLI profile %d: %v", id, err)
		}
	})
	return id
}

func TestActivateCLIProfileRejectsIneligibleDispatch(t *testing.T) {
	t.Setenv("FORGE_AUTO_PROVISION", "0")
	m, s, h, tok := newCredsTestServer(t)
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	activeID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: uniqueProfileName("active-http"), Format: "anthropic", Model: "claude-test", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, activeID)
		if err := m.pg.DeleteProfile(activeID); err != nil {
			t.Errorf("delete active profile %d: %v", activeID, err)
		}
	})
	if err := m.pg.SetActiveProfile(activeID); err != nil {
		t.Fatal(err)
	}
	s.reapplyActiveProfile()

	ineligibleID := saveCLIProfileForEligibilityTest(t, m.pg, "failed")
	code, body := credsRequest(t, h, tok, http.MethodPost, "/api/llm/profiles/active", map[string]any{"id": ineligibleID})
	if code != http.StatusConflict {
		t.Fatalf("activate failed CLI profile = %d: %s", code, body)
	}
	active, err := m.pg.ActiveProfile()
	if err != nil || active == nil || active.ID != activeID {
		t.Fatalf("active profile after rejected activation = %+v, err=%v; want %d", active, err, activeID)
	}
	s.cfgMu.Lock()
	loadedName, loaded := s.llmProf, s.llmOn
	s.cfgMu.Unlock()
	if !loaded || loadedName != active.Name {
		t.Fatalf("running provider = %q (configured=%v), want unchanged active profile %q", loadedName, loaded, active.Name)
	}
}

func TestCLIProfilePinsRequireEligibleDispatch(t *testing.T) {
	t.Setenv("FORGE_AUTO_PROVISION", "0")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	td := t.TempDir()
	s := New(ctx, m, td, td, td, "")
	s.cfgMu.Lock()
	s.chatAgent = nil
	s.cfgMu.Unlock()

	for _, state := range []string{"failed", "unbound", "unverified"} {
		t.Run(state, func(t *testing.T) {
			id := saveCLIProfileForEligibilityTest(t, m.pg, state)
			if _, ok := s.loadProfileConfig(id); ok {
				t.Fatalf("%s CLI profile loaded without an explicit override", state)
			}

			if err := m.pg.SetAgentLLMProfile("worker", &id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("worker", nil) })
			if _, _, ok := s.agentBindingProvider("worker"); ok {
				t.Fatalf("agent binding dispatched %s CLI profile", state)
			}

			task, err := m.CreateTaskWithOptions("CLI eligibility "+state, "must not dispatch", db.TaskCreateOptions{LLMProfileIDs: []int64{id}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
			runtime := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "planner"}
			if _, err := runtime.current(); err == nil {
				t.Fatalf("task pin dispatched %s CLI profile", state)
			}

			if s.resolveChatAgent(&db.Conversation{AgentKey: "cli-eligibility-conversation", LLMProfileID: &id}) != nil {
				t.Fatalf("conversation pin dispatched %s CLI profile", state)
			}
		})
	}

	id := saveCLIProfileForEligibilityTest(t, m.pg, "unverified")
	if err := m.pg.SetLLMAllowUnverifiedDispatch(id, true); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(t.TempDir(), "codex")
	if err := os.WriteFile(cli, []byte("#!/bin/sh\necho codex-test\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE llm_profiles SET cli_exe_path=$1 WHERE id=$2`, cli, id); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.loadProfileConfig(id); !ok {
		t.Fatal("explicit allow_unverified_dispatch did not permit the unverified CLI profile")
	}
	if _, _, ok := s.providerForProfile(id); !ok {
		t.Fatal("explicit allow_unverified_dispatch did not permit provider resolution")
	}
}

func TestLoadLLMConfigAllowsReadyCLIProfile(t *testing.T) {
	t.Setenv("FORGE_AUTO_PROVISION", "0")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	td := t.TempDir()
	s := New(ctx, m, td, td, td, "")

	id := saveCLIProfileForEligibilityTest(t, m.pg, "ready")
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	if cfg, ok := s.loadLLMConfig(); !ok || cfg.Kind != "cli" || cfg.APIKey != "" {
		t.Fatalf("ready CLI active profile = %+v, loaded=%v; want loaded CLI without an API key", cfg, ok)
	}
}
