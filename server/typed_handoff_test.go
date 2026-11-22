package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

const typedReconHandoffRecipeYAML = `id: ip-recon
match:
  goal_type: [recon, enum]
  asset_type: ip
notes: "Typed recon handoff fixture for {ip}"
steps:
  - tool: ptr_correlate
    params:
      ip: "{ip}"
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: local
  - tool: bash
    params:
      objective: 'decide next move for {ip}'
    needs_llm: true
    timeout_seconds: 1
    continue_on_error: false
`

func typedReconHandoffSet(t *testing.T) *recipes.Set {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, typedReconSkill, "recipes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip-recon.yaml"), []byte(typedReconHandoffRecipeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := recipes.LoadSkill(root, typedReconSkill)
	if err != nil {
		t.Fatalf("load handoff recipe set: %v", err)
	}
	return set
}

func typedHandoffIntents(t *testing.T, task *Task) []*db.Node {
	t.Helper()
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatalf("list intents: %v", err)
	}
	var handoffs []*db.Node
	for _, n := range intents {
		var payload struct {
			Handoff bool `json:"handoff"`
		}
		if n != nil && json.Unmarshal(n.Payload, &payload) == nil && payload.Handoff {
			handoffs = append(handoffs, n)
		}
	}
	return handoffs
}

func TestTypedLadderExhaustedDoesNotStartPlanner(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.90")
	defer cleanup()
	s.plannerAvailableFn = func(*Task) bool { return true }

	runner := &recordingPhaseRunner{}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	calls := runner.firstCalls()
	if len(calls) != 7 || calls[len(calls)-1] != phase.PhaseReport {
		t.Fatalf("runner calls = %v, want one scope..report pass", calls)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("planner started; the candidate queue is the loop closure")
	}
	if got := typedHandoffIntents(t, task); len(got) != 0 {
		t.Fatalf("handoff intents=%d, want 0", len(got))
	}
	if status := s.m.TaskStatus(task.ID); status != "done" {
		t.Fatalf("status=%s, want done", status)
	}
	iterations, err := s.m.PG().ListLadderIterations(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(iterations) != 1 || iterations[0].Outcome != "exhausted" {
		t.Fatalf("iterations=%+v, want one exhausted row", iterations)
	}
	terminals := typedTerminalDecisions(t, task)
	if len(terminals) != 1 || terminals[0]["reason"] != ladderCampaignExhaustedReason {
		t.Fatalf("terminal decisions=%v, want %q", terminals, ladderCampaignExhaustedReason)
	}
}

func TestTypedLadderHandoffSkipsPlannerWithoutBudget(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "198.51.100.90")
	defer cleanup()
	s.engine.llmBudgetFn = func() int { return 0 }

	runner := &recordingPhaseRunner{}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	if calls := runner.firstCalls(); len(calls) != 7 {
		t.Fatalf("runner calls = %v, want the deterministic ladder", calls)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("planner started while the campaign queue was empty")
	}
	if got := typedHandoffIntents(t, task); len(got) != 0 {
		t.Fatalf("handoff intents=%d, want 0", len(got))
	}
	if status := s.m.TaskStatus(task.ID); status != "done" {
		t.Fatalf("status=%s, want done", status)
	}
	terminals := typedTerminalDecisions(t, task)
	if len(terminals) != 1 || terminals[0]["reason"] != ladderCampaignExhaustedReason {
		t.Fatalf("terminal decisions=%v, want %q", terminals, ladderCampaignExhaustedReason)
	}
	decisions := budgetDecisions(t, task)
	if len(decisions) != 1 || decisions[0].Budget != 0 || decisions[0].Reason != budgetExhaustedReason {
		t.Fatalf("budget decisions=%+v, want one budget=0 record", decisions)
	}
	iterations, err := s.m.PG().ListLadderIterations(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(iterations) != 1 || iterations[0].Outcome != "exhausted" {
		t.Fatalf("iterations=%+v", iterations)
	}
}

func TestTypedReconHandoffEnqueuesPlannerIntent(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "192.0.2.90")
	defer cleanup()

	s.engine.recipeSetFn = func(string) (*recipes.Set, error) { return typedReconHandoffSet(t), nil }
	fake := &fakeRecipeInvoker{}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fake, func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("typed recon handoff must not fail the phase: %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("invoker calls=%d, want only the pre-handoff step", len(fake.calls))
	}
	if got := s.engine.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}

	intents := typedHandoffIntents(t, task)
	if len(intents) != 1 {
		t.Fatalf("handoff intents=%d, want exactly 1", len(intents))
	}
	var payload struct {
		DecisionSource string `json:"decision_source"`
		RecipeID       string `json:"recipe_id"`
		Phase          string `json:"phase"`
		HandoffReason  string `json:"handoff_reason"`
	}
	if err := json.Unmarshal(intents[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.DecisionSource != "recipe" || payload.RecipeID != "ip-recon" || payload.Phase != "recon" ||
		!strings.Contains(payload.HandoffReason, "decide next move") {
		t.Fatalf("handoff payload = %+v", payload)
	}
	decision, meta := findRecipeDecision(t, task)
	if meta["recipe_status"] != "handoff" || meta["handoff"] != true {
		t.Fatalf("decision meta = %v", meta)
	}
	if decision.NodeID == nil || *decision.NodeID != intents[0].ID {
		t.Fatalf("decision node = %v, want handoff intent #%d", decision.NodeID, intents[0].ID)
	}
	t.Logf("evidence=%v calls=%d intents=%d decision=%s llm_calls=%d",
		evidence, len(fake.calls), len(intents), decision.Summary, s.engine.TotalLLMCalls(task.ID))
}
