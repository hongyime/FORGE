package server

import (
	"context"
	"net/http"
	"testing"

	"forge/db"
)

func saveCLIProfileForEligibilityTest(t *testing.T, pg *db.DB, state string) int64 {
	t.Helper()
	ref := "test-source"
	if state == "unbound" {
		ref = "unbound"
	}
	id, err := pg.SaveProfile(&db.LLMProfile{
		Name:                        uniqueProfileName("cli-eligibility-" + state),
		Kind:                        "cli",
		CLIAdapter:                  "codex",
		Model:                       "default",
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
		_ = pg.DeleteProfile(id)
	})
	return id
}

func TestActivateCLIProfileRejectsIneligibleDispatch(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	defer m.Close()

	activeID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: uniqueProfileName("active-http"), Format: "anthropic", Model: "claude-test", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, activeID)
		_ = m.pg.DeleteProfile(activeID)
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
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	defer m.Close()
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
	if _, ok := s.loadProfileConfig(id); !ok {
		t.Fatal("explicit allow_unverified_dispatch did not permit the unverified CLI profile")
	}
	if _, _, ok := s.providerForProfile(id); !ok {
		t.Fatal("explicit allow_unverified_dispatch did not permit provider resolution")
	}
}
