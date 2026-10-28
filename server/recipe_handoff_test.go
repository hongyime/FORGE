package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
)

const handoffRecipeYAML = `id: fixture-handoff
match:
  goal_type: recon
  asset_type: service
notes: "Handoff fixture for {host}"
steps:
  - tool: bash
    params: {command: 'echo step1 {host}'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
  - tool: bash
    params: {objective: 'decide next move for {host}'}
    needs_llm: true
    timeout_seconds: 1
    continue_on_error: false
  - tool: bash
    params: {command: 'echo never'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`

func TestRecipeEngineNeedsLLMHandsOffOnce(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	writeServerRecipe(t, handoffRecipeYAML)

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"recipe-handoff.example.test")
	fake := &fakeRecipeInvoker{}
	e := recipeTestEngine(t, m, fake)
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if len(fake.calls) != 1 {
		t.Fatalf("invoker calls=%d, want only the pre-handoff step", len(fake.calls))
	}
	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("handoff round llm_calls=%d, want 0", got)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("handoff intents=%d, want exactly 1", len(intents))
	}
	var payload struct {
		DecisionSource string `json:"decision_source"`
		RuleID         string `json:"rule_id"`
		RecipeID       string `json:"recipe_id"`
		Handoff        bool   `json:"handoff"`
		HandoffReason  string `json:"handoff_reason"`
	}
	if err := json.Unmarshal(intents[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Handoff || payload.RecipeID != "fixture-handoff" || payload.RuleID != "fixture-skill-rule" {
		t.Fatalf("handoff payload=%+v", payload)
	}
	if payload.DecisionSource != "rule" || !strings.Contains(payload.HandoffReason, "decide next move") {
		t.Fatalf("decision_source=%q reason=%q", payload.DecisionSource, payload.HandoffReason)
	}
	decision, meta := findRecipeDecision(t, task)
	if meta["recipe_status"] != "handoff" || decision.NodeID == nil || *decision.NodeID != intents[0].ID {
		t.Fatalf("decision=%+v meta=%v intent=%d", decision, meta, intents[0].ID)
	}
	t.Logf("calls=%d intents=%d recipe_id=%v handoff=%v llm_calls=%d", len(fake.calls), len(intents),
		meta["recipe_id"], payload.Handoff, e.TotalLLMCalls(task.ID))
}
