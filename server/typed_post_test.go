package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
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
		t.Fatalf("run typed post without a foothold: %v", err)
	}
	if len(evidence) != 1 || evidence[0] != typedPostSkipEvidence {
		t.Fatalf("evidence = %v, want %q", evidence, typedPostSkipEvidence)
	}
	bash, web := calls.snapshot()
	if len(bash) != 0 || len(web) != 0 {
		t.Fatalf("foothold-free post ran tools: bash=%v web=%v", bash, web)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("post skip evidence=%v llm_calls=%d", evidence, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedPostRefusesTamperWhenGateOff(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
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
vars: [allow_log_tampering]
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
	if len(bash) != 0 {
		t.Fatalf("gated-off post emitted commands: %v", bash)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "persist-gated refused gate=allow_log_tampering") {
		t.Fatalf("evidence = %v, want the typed gate refusal", evidence)
	}
	facts := typedEnumFactsByRecipe(t, task, "persist-gated")
	if len(facts) != 1 || facts[0]["status"] != "refused" || facts[0]["gate"] != "allow_log_tampering" {
		t.Fatalf("refusal facts = %v, want one refused allow_log_tampering fact", facts)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("post refusal evidence=%v bash_calls=%v facts=%v llm_calls=%d", evidence, bash, facts, s.engine.TotalLLMCalls(task.ID))
}
