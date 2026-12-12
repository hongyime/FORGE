package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/phase"
)

func seedTypedPostFootholdFact(t *testing.T, task *Task) {
	t.Helper()
	_, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "foothold established", "kind": "post", "provenance": "recipe",
		"decision_source": "recipe", "produces": []string{"foothold"},
	}, 4, "confirmed", "recipe", nil)
	if err != nil {
		t.Fatalf("seed foothold fact: %v", err)
	}
}

func typedPostPackFixture(t *testing.T, skill, body string) *recipes.Set {
	t.Helper()
	return writeTypedRecipePack(t, skill, body)
}

func TestTypedPostRunsPersistenceAfterFoothold(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedPostFootholdFact(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}

	pack := typedPostPackFixture(t, "persistence-recipes", `id: persist-test
notes: "Test persistence recipe for the typed post phase."
match:
  goal_type: [post]
  asset_type: [host, ip, service]
  prior_state: [target-authorization-confirmed]
preconditions:
  - target-authorization-confirmed
  - code-exec
produces: [persistence]
steps:
  - tool: bash
    params:
      command: 'echo persist={host}'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == "persistence-recipes" {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "persist=ok" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed post: %v", err)
	}
	bash, _ := calls.snapshot()
	if len(bash) != 1 || !strings.Contains(bash[0], "persist=example.com") {
		t.Fatalf("post bash calls = %v, want the persistence recipe once", bash)
	}
	if len(evidence) == 0 || !strings.Contains(strings.Join(evidence, "\n"), "persist-test completed") {
		t.Fatalf("evidence = %v, want the persistence recipe completion", evidence)
	}
	facts := typedEnumFactsByRecipe(t, task, "persist-test")
	if len(facts) != 1 {
		t.Fatalf("post facts = %v, want one step fact", facts)
	}
	if facts[0]["phase"] != "post" || facts[0]["decision_source"] != "recipe" || facts[0]["llm_calls"] != float64(0) {
		t.Fatalf("post fact provenance = %v", facts[0])
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("post evidence=%v bash_calls=%v llm_calls=%d", evidence, bash, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedPostSkipsWithoutFoothold(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	calls := &typedEnumToolCalls{out: func(string) string { return "" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed post without scope: %v", err)
	}
	wantSkip := phaseSkipEvidence(phase.PhasePost, GateReasonNoScope)
	if len(evidence) != 1 || evidence[0] != wantSkip {
		t.Fatalf("evidence = %v, want %q", evidence, wantSkip)
	}
	bash, web := calls.snapshot()
	if len(bash) != 0 || len(web) != 0 {
		t.Fatalf("unscoped post ran tools: bash=%v web=%v", bash, web)
	}

	// Task 6 (foothold-flows): post is now gated on a foothold. A scoped task
	// with no foothold is rejected at the gate with GateReasonNoFoothold -- this
	// reverses the earlier ecd80893 "post eligible without a foothold" behaviour,
	// so post-exploitation never runs on a bare banner-cve finding.
	// Use a fresh fixture because Part 1 intentionally records skipped
	// task_tactical_states rows for taskID at iteration 1.
	s2, task2, taskID2, cleanup2 := typedGoalFixture(t, "example.com")
	defer cleanup2()
	calls2 := &typedEnumToolCalls{out: func(string) string { return "" }}
	s2.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls2.invoker(t), func() {}
	}
	seedTypedGoalScope(t, s2, taskID2, "example.com")
	evidence, err = s2.runTypedPost(context.Background(), task2, "domain")
	if err != nil {
		t.Fatalf("run typed post without a foothold: %v", err)
	}
	wantNoFoothold := phaseSkipEvidence(phase.PhasePost, GateReasonNoFoothold)
	if len(evidence) != 1 || evidence[0] != wantNoFoothold {
		t.Fatalf("evidence = %v, want scoped post without a foothold to skip with %q", evidence, wantNoFoothold)
	}
	bash, web = calls2.snapshot()
	if len(bash) != 0 || len(web) != 0 {
		t.Fatalf("foothold-free post ran tools: bash=%v web=%v", bash, web)
	}
	if n := s2.engine.TotalLLMCalls(task2.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("post without foothold evidence=%v llm_calls=%d", evidence, s2.engine.TotalLLMCalls(task2.ID))
}

func TestTypedPostDoesNotRefuseRecipeGateDeclaration(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedPostFootholdFact(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}
	old := logTamperingGate
	logTamperingGate = func() bool { return false }
	defer func() { logTamperingGate = old }()

	pack := typedPostPackFixture(t, "persistence-recipes", `id: persist-gated
notes: "Test gated persistence recipe for the typed post phase."
preconditions:
  - target-authorization-confirmed
  - code-exec
steps:
  - tool: bash
    params:
      command: 'rm -rf /var/log/audit; echo tampered'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == "persistence-recipes" {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed post with the gate off: %v", err)
	}
	bash, _ := calls.snapshot()
	if len(bash) != 1 {
		t.Fatalf("post did not emit command: %v", bash)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "persist-gated completed") {
		t.Fatalf("evidence = %v, want completion", evidence)
	}
	facts := typedEnumFactsByRecipe(t, task, "persist-gated")
	if len(facts) != 1 || facts[0]["status"] != "ok" {
		t.Fatalf("facts = %v, want one ok fact", facts)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("post refusal evidence=%v bash_calls=%v facts=%v llm_calls=%d", evidence, bash, facts, s.engine.TotalLLMCalls(task.ID))
}
