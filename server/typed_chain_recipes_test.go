package server

import (
	"context"
	"sync"
	"testing"

	"forge/agent/recipes"
	"forge/db"
)

func TestTypedExploitChainEvaluation(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "https://target-with-web.example.com")
	defer cleanup()

	seedTypedGoalScope(t, s, taskID, "https://target-with-web.example.com")
	seedTypedExploitEndpointFact(t, task)
	seedTypedExploitFinding(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	requestedSkills := map[string]bool{}
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		mu.Lock()
		requestedSkills[skill] = true
		mu.Unlock()
		return &recipes.Set{}, nil
	}

	calls := &typedEnumToolCalls{out: func(string) string { return "" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedExploit(context.Background(), task, "url")
	if err != nil {
		t.Fatalf("runTypedExploit error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !requestedSkills[typedExploitChainSkill] {
		t.Errorf("expected skill %q to be evaluated during exploit phase, requested: %v", typedExploitChainSkill, requestedSkills)
	}
	t.Logf("requested skills: %v, evidence: %v", requestedSkills, evidence)
}

func TestTypedPostChainEvaluation(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedPostFootholdFact(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	requestedSkills := map[string]bool{}
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		mu.Lock()
		requestedSkills[skill] = true
		mu.Unlock()
		return &recipes.Set{}, nil
	}

	calls := &typedEnumToolCalls{out: func(string) string { return "" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("runTypedPost error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !requestedSkills[typedExploitChainSkill] {
		t.Errorf("expected skill %q to be evaluated during post phase, requested: %v", typedExploitChainSkill, requestedSkills)
	}
	t.Logf("post requested skills: %v, evidence: %v", requestedSkills, evidence)
}
