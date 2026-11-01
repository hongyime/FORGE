package server

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"forge/agent/recipes"
)

func typedCleanupFixture(t *testing.T) (*Server, *Task, int64, *typedEnumToolCalls, func()) {
	t.Helper()
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	seedTypedPostFootholdFact(t, task)
	pack := typedPostPackFixture(t, typedPostCleanupSkill, `id: cleanup-test
notes: "Terminal cleanup fixture."
match:
  goal_type: [post]
  prior_state: [cleanup-pending]
vars:
  - cleanup_undo_script
steps:
  - tool: bash
    params:
      command: 'echo cleanup={host}'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedPostCleanupSkill {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "cleanup=ok" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}
	s.m.AddTerminalHook(s.typedCleanupTerminalHook)
	return s, task, taskID, calls, cleanup
}

func waitCleanupOutcome(t *testing.T, m *Manager, taskID int64) string {
	t.Helper()
	key := typedCleanupDoneKey(taskID)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		value, err := m.PG().GetSchedState(key)
		if err != nil {
			t.Fatal(err)
		}
		if value != "" && value != "running" {
			return value
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("cleanup did not finish for task %d (key %s)", taskID, key)
	return ""
}

func TestTypedPostCleanupRunsOnTermination(t *testing.T) {
	s, task, taskID, calls, cleanup := typedCleanupFixture(t)
	defer cleanup()

	won, err := s.m.SetTaskStatusGuarded(task.ID, "done")
	if err != nil || !won {
		t.Fatalf("terminal status won=%v err=%v", won, err)
	}
	if outcome := waitCleanupOutcome(t, s.m, taskID); outcome != "completed" {
		t.Fatalf("cleanup outcome = %q, want completed", outcome)
	}
	bash, _ := calls.snapshot()
	if len(bash) != 1 || !strings.Contains(bash[0], "cleanup=example.com") {
		t.Fatalf("cleanup bash calls = %v, want the cleanup recipe once", bash)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "cleanup" && strings.Contains(a.Summary, "completed") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("cleanup activity row missing: %+v", acts)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
}

func TestTypedPostCleanupIdempotent(t *testing.T) {
	s, task, taskID, calls, cleanup := typedCleanupFixture(t)
	defer cleanup()

	if won, err := s.m.SetTaskStatusGuarded(task.ID, "done"); err != nil || !won {
		t.Fatalf("terminal status won=%v err=%v", won, err)
	}
	if outcome := waitCleanupOutcome(t, s.m, taskID); outcome != "completed" {
		t.Fatalf("first cleanup outcome = %q, want completed", outcome)
	}
	s.runTypedCleanupAsync(task, "domain", taskID, "done")
	bash, _ := calls.snapshot()
	if len(bash) != 1 {
		t.Fatalf("cleanup bash calls = %v, want exactly one after a second request", bash)
	}
}

func TestTypedPostCleanupSkippedWithoutFoothold(t *testing.T) {
	s, _, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	calls := &typedEnumToolCalls{out: func(string) string { return "cleanup=ok" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}
	s.m.AddTerminalHook(s.typedCleanupTerminalHook)

	s.typedCleanupTerminalHook(taskID, "done")
	if value, err := s.m.PG().GetSchedState(typedCleanupDoneKey(taskID)); err != nil || value != "" {
		t.Fatalf("cleanup key = %q err=%v, want no cleanup claim", value, err)
	}
	bash, _ := calls.snapshot()
	if len(bash) != 0 {
		t.Fatalf("foothold-free terminal ran cleanup: %v", bash)
	}
}
