package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"forge/agent"
	"forge/config"
	"forge/db"
)

type recordedBudgetDecision struct {
	DecisionSource string `json:"decision_source"`
	Budget         int    `json:"budget"`
	LLMCalls       int64  `json:"llm_calls"`
	Reason         string `json:"reason"`
}

func budgetDecisions(t *testing.T, task *Task) []recordedBudgetDecision {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	var out []recordedBudgetDecision
	for _, a := range acts {
		var d recordedBudgetDecision
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &d) != nil {
			continue
		}
		if d.DecisionSource == "budget" {
			out = append(out, d)
		}
	}
	return out
}

func intentHasRule(n *db.Node, ruleID string) bool {
	var p struct {
		RuleID string `json:"rule_id"`
	}
	return json.Unmarshal(n.Payload, &p) == nil && p.RuleID == ruleID
}

// budgetTestEngine wires the T21 planner seam and a fixed budget for one test.
func budgetTestEngine(t *testing.T, m *Manager, budget int) (*Engine, func() int) {
	t.Helper()
	e := NewEngine(m)
	if e.ruleSet == nil {
		t.Fatal("NewEngine did not load the seeded rule directory")
	}
	plannerCalls := 0
	e.llmBudgetFn = func() int { return budget }
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}
	return e, func() int { return plannerCalls }
}

// TestEngineLLMBudgetCapOneBlocksSecondPlannerRound proves the exact cap:
// budget=1 permits exactly one planner call. The next round records
// decision_source=budget with the stop reason while the deterministic rule
// layer still runs in that same round.
func TestEngineLLMBudgetCapOneBlocksSecondPlannerRound(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"budget-cap1.example.test")
	e, plannerCalls := budgetTestEngine(t, m, 1)

	// Round 1: a trigger defers the rule layer so the planner branch is reached.
	task.NotifyGoal([]string{"enumerate the web service"})
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	if got := plannerCalls(); got != 1 {
		t.Fatalf("round 1 planner_calls=%d, want 1", got)
	}
	if got := e.TotalLLMCalls(task.ID); got != 1 {
		t.Fatalf("round 1 llm_calls=%d, want 1", got)
	}
	if got := e.LLMBudgetLimit(); got != 1 {
		t.Fatalf("budget limit=%d, want 1", got)
	}
	if got := e.LLMBudgetUsed(task.ID); got != 1 {
		t.Fatalf("budget used=%d, want 1", got)
	}

	// Round 2: cap reached; planner blocked, deterministic rule still queues.
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	if got := plannerCalls(); got != 1 {
		t.Fatalf("round 2 planner_calls=%d, want 1 (budget must block the planner)", got)
	}
	if got := e.TotalLLMCalls(task.ID); got != 1 {
		t.Fatalf("round 2 llm_calls=%d, want 1", got)
	}
	if !e.LLMBudgetExhausted(task.ID) {
		t.Fatal("budget should be exhausted at 1/1 calls")
	}
	decisions := budgetDecisions(t, task)
	if len(decisions) != 1 {
		t.Fatalf("budget decisions=%d, want 1", len(decisions))
	}
	d := decisions[0]
	if d.Budget != 1 || d.LLMCalls != 1 || d.Reason != budgetExhaustedReason {
		t.Fatalf("budget decision=%+v, want budget=1 llm_calls=1 reason=%q", d, budgetExhaustedReason)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 || !intentHasRule(intents[0], "web-service-enumeration") {
		t.Fatalf("deterministic intents=%d, want one web-service-enumeration intent", len(intents))
	}

	// Round 3: still bounded -- one budget record per blocked round, no extra
	// planner call, and the applied rule is not queued twice.
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	if got := plannerCalls(); got != 1 {
		t.Fatalf("round 3 planner_calls=%d, want 1", got)
	}
	if got := e.TotalLLMCalls(task.ID); got != 1 {
		t.Fatalf("round 3 llm_calls=%d, want 1", got)
	}
	if got := len(budgetDecisions(t, task)); got != 2 {
		t.Fatalf("budget decisions after 3 rounds=%d, want 2 (one per blocked round)", got)
	}
	intentsAfter, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intentsAfter) != 1 {
		t.Fatalf("intents after 3 rounds=%d, want 1 (no duplicate deterministic work)", len(intentsAfter))
	}
	t.Logf("cap=1: rounds=3 planner_calls=%d llm_calls=%d second_round=%s budget_decision{budget=%d llm_calls=%d reason=%q} budget_decisions=%d intents=%d",
		plannerCalls(), e.TotalLLMCalls(task.ID), d.DecisionSource, d.Budget, d.LLMCalls, d.Reason,
		len(budgetDecisions(t, task)), len(intentsAfter))
}

// TestEngineLLMBudgetZeroBlocksPlannerButRuleStillRuns proves budget=0 makes no
// LLM call at all while the deterministic rule layer still emits its intent.
func TestEngineLLMBudgetZeroBlocksPlannerButRuleStillRuns(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"budget-zero.example.test")
	e, plannerCalls := budgetTestEngine(t, m, 0)

	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if got := plannerCalls(); got != 0 {
		t.Fatalf("planner_calls=%d, want 0 (budget=0)", got)
	}
	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}
	if !e.LLMBudgetExhausted(task.ID) {
		t.Fatal("budget=0 should be exhausted before any call")
	}
	decisions := budgetDecisions(t, task)
	if len(decisions) != 1 {
		t.Fatalf("budget decisions=%d, want 1", len(decisions))
	}
	d := decisions[0]
	if d.Budget != 0 || d.LLMCalls != 0 || d.Reason != budgetExhaustedReason {
		t.Fatalf("budget decision=%+v, want budget=0 llm_calls=0 reason=%q", d, budgetExhaustedReason)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 || !intentHasRule(intents[0], "web-service-enumeration") {
		t.Fatalf("deterministic intents=%d, want one web-service-enumeration intent", len(intents))
	}
	t.Logf("cap=0: rounds=1 planner_calls=%d llm_calls=%d deterministic_intents=%d reason=%s",
		plannerCalls(), e.TotalLLMCalls(task.ID), len(intents), d.Reason)
}

// TestEngineLLMBudgetDefaultUnlimited proves the documented default (-1) keeps
// the pre-budget behaviour: the planner runs every round and no block records.
func TestEngineLLMBudgetDefaultUnlimited(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	t.Setenv("FORGE_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	task := ruleTestTask(t, m, "Exploit the login form with SQL injection", "")

	e := NewEngine(m)
	plannerCalls := 0
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}

	for round := 1; round <= 2; round++ {
		e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	}

	if plannerCalls != 2 {
		t.Fatalf("planner_calls=%d, want 2", plannerCalls)
	}
	if got := e.TotalLLMCalls(task.ID); got != 2 {
		t.Fatalf("llm_calls=%d, want 2", got)
	}
	if got := e.LLMBudgetLimit(); got != config.DefaultLLMBudgetPerTask {
		t.Fatalf("budget limit=%d, want default %d", got, config.DefaultLLMBudgetPerTask)
	}
	if e.LLMBudgetExhausted(task.ID) {
		t.Fatal("default budget must be unlimited")
	}
	if got := len(budgetDecisions(t, task)); got != 0 {
		t.Fatalf("budget decisions=%d, want 0 under the default", got)
	}
	t.Logf("default: planner_calls=%d llm_calls=%d budget=%d",
		plannerCalls, e.TotalLLMCalls(task.ID), e.LLMBudgetLimit())
}
