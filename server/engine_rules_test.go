package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"forge/agent"
	"forge/db"
)

// ruleTestTask creates a task plus (optionally) one task-scoped HTTP service
// asset, mirroring what launchTask's seed does for a real target.
func ruleTestTask(t *testing.T, m *Manager, goal, host string) *Task {
	t.Helper()
	task, err := m.CreateTask("rule layer fixture", goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true})
	})
	if host == "" {
		return task
	}
	taskID := mustTaskID(t, task.ID)
	if _, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://" + host, TaskID: taskID,
	}); err != nil {
		t.Fatalf("seed service asset: %v", err)
	}
	return task
}

func findDecision(t *testing.T, task *Task) db.Activity {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	for _, a := range acts {
		var meta struct {
			DecisionSource string `json:"decision_source"`
			RuleID         string `json:"rule_id"`
		}
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta.DecisionSource != "" {
			a.Metadata, _ = json.Marshal(meta)
			return a
		}
	}
	t.Fatal("no decision activity recorded")
	return db.Activity{}
}

// completeOpenIntents marks every open/running intent done so the next
// planner round can reach the next deterministic rule (rules fire once each).
func completeOpenIntents(t *testing.T, task *Task) {
	t.Helper()
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, intent := range intents {
		if intent.State == "open" || intent.State == "running" {
			if err := task.Store.SetIntentState(intent.ID, "done"); err != nil {
				t.Fatal(err)
			}
			task.NotifyDone(intent.ID)
		}
	}
}

// TestEngineRuleLayerMatchesWithoutLLMCall proves the matched path: the seeded
// rule creates a frontier intent through the planner's admission path, records
// decision_source=rule + rule_id, and never starts an LLM call.
func TestEngineRuleLayerMatchesWithoutLLMCall(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		fmt.Sprintf("rule-match-%s.example.test", "fixture"))
	e := NewEngine(m)
	if e.ruleSet == nil {
		t.Fatal("NewEngine did not load the seeded rule directory")
	}
	planner := &agent.Planner{} // non-nil loop prerequisite; must not be called
	e.runPlannerRound(context.Background(), task, planner, "edge")

	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("matched path llm_calls=%d, want 0", got)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("intents=%d, want exactly 1 deterministic intent", len(intents))
	}
	intent := intents[0]
	var payload struct {
		Summary        string `json:"summary"`
		DecisionSource string `json:"decision_source"`
		RuleID         string `json:"rule_id"`
		Action         struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"action"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		t.Fatalf("intent payload: %v", err)
	}
	if payload.DecisionSource != "rule" || payload.RuleID != "web-service-enumeration" {
		t.Fatalf("intent decision=%q rule_id=%q, want rule/web-service-enumeration",
			payload.DecisionSource, payload.RuleID)
	}
	if intent.Origin != "rule" || intent.State != "open" {
		t.Fatalf("intent origin=%q state=%q, want rule/open", intent.Origin, intent.State)
	}
	if payload.Action.Kind != "tool" || payload.Action.Name != "WebFetch" {
		t.Fatalf("intent action=%+v, want tool/WebFetch", payload.Action)
	}

	decision := findDecision(t, task)
	var meta struct {
		DecisionSource string `json:"decision_source"`
		RuleID         string `json:"rule_id"`
	}
	if err := json.Unmarshal(decision.Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.DecisionSource != "rule" || meta.RuleID != "web-service-enumeration" {
		t.Fatalf("activity decision=%q rule_id=%q", meta.DecisionSource, meta.RuleID)
	}
	if decision.NodeID == nil || *decision.NodeID != intent.ID {
		t.Fatalf("decision activity node_id=%v, want intent #%d", decision.NodeID, intent.ID)
	}
	t.Logf("matched: decision_source=%s rule_id=%s intent=%d llm_calls=%d",
		meta.DecisionSource, meta.RuleID, intent.ID, e.TotalLLMCalls(task.ID))
}

func TestEngineRuleLayerRunsWhenPlannerUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		fmt.Sprintf("no-planner-%s.example.test", "fixture"))
	e := NewEngine(m)
	e.runPlannerRound(context.Background(), task, nil, "edge")

	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("intents=%d, want deterministic route to run without planner", len(intents))
	}
}

// TestEngineRuleLayerMissFallsThroughToPlanner proves the unmatched path: the
// planner seam is invoked exactly once and the LLM counter increments.
func TestEngineRuleLayerMissFallsThroughToPlanner(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Exploit the login form with SQL injection", "")
	e := NewEngine(m)
	plannerCalls := 0
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if plannerCalls != 1 {
		t.Fatalf("planner_calls=%d, want 1", plannerCalls)
	}
	if got := e.TotalLLMCalls(task.ID); got != 1 {
		t.Fatalf("unmatched path llm_calls=%d, want 1", got)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("unmatched path created %d intents, want 0", len(intents))
	}
	decision := findDecision(t, task)
	var meta struct {
		DecisionSource string `json:"decision_source"`
		RuleID         string `json:"rule_id"`
	}
	if err := json.Unmarshal(decision.Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.DecisionSource != "llm" || meta.RuleID != "" {
		t.Fatalf("activity decision=%q rule_id=%q, want llm/empty", meta.DecisionSource, meta.RuleID)
	}
	t.Logf("unmatched: decision_source=%s planner_calls=%d llm_calls=%d",
		meta.DecisionSource, plannerCalls, e.TotalLLMCalls(task.ID))
}

// TestStatsDecisionSourceCounts proves Requirement 5.4 over HTTP: a fixture with
// one rule activity and one recipe activity returns decision_source rule=1 and
// recipe=1 on the authenticated GET /api/stats payload.
func TestStatsDecisionSourceCounts(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	task, err := s.m.CreateTask("decision source fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
	// Deterministic slate: exactly one rule and one recipe decision activity.
	if _, err := pg.Exec(`DELETE FROM activity`); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"rule", "recipe"} {
		if _, err := pg.Exec(`INSERT INTO activity(exploration_id, metadata) VALUES($1, jsonb_build_object('decision_source',$2::text))`, task.ExpID, src); err != nil {
			t.Fatal(err)
		}
	}
	w := request("GET", "/api/stats", "")
	if w.Code != 200 {
		t.Fatalf("GET /api/stats = %d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		DecisionSource map[string]int `json:"decision_source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.DecisionSource["rule"] != 1 || out.DecisionSource["recipe"] != 1 {
		t.Fatalf("decision_source = %v, want rule=1 recipe=1", out.DecisionSource)
	}
}

// TestRulesDirEnvOverride pins the test/packaging override used by startup.
func TestRulesDirEnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(rulesDirEnv, dir)
	if got := rulesDir(); got != dir {
		t.Fatalf("rulesDir()=%q, want %q", got, dir)
	}
}
