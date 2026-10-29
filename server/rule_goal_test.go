package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"forge/agent"
	"forge/agent/rules"
	"forge/db"
)

func goalRuleSet(t *testing.T, body string) *rules.Set {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "goal.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := rules.LoadDir(dir)
	if err != nil {
		t.Fatalf("load goal rule: %v", err)
	}
	return set
}

func goalPayload(t *testing.T, n *db.Node) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(n.Payload, &out); err != nil {
		t.Fatalf("goal payload: %v", err)
	}
	return out
}

// TestRuleGoalProposalMintsGoalNode proves the deterministic rule layer can mint
// an open goal (not only an intent) and stamps decision_source=rule on it.
func TestRuleGoalProposalMintsGoalNode(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		fmt.Sprintf("goal-rule-%d.example.test", os.Getpid()))
	e := NewEngine(m)
	e.SetRuleSet(goalRuleSet(t, `id: test-finding-goal
match: {asset_type: service}
action:
  goal: Verify the exploitability of the confirmed finding
priority: 80
`))
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("goal rule llm_calls=%d, want 0", got)
	}
	goals, err := task.Store.ListByKind(db.KindGoal, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 {
		t.Fatalf("goals=%d, want exactly 1 minted goal", len(goals))
	}
	payload := goalPayload(t, goals[0])
	if payload["decision_source"] != "rule" || payload["rule_id"] != "test-finding-goal" {
		t.Fatalf("goal payload=%v, want decision_source=rule rule_id=test-finding-goal", payload)
	}
	if goals[0].State != "open" {
		t.Fatalf("goal state=%q, want open", goals[0].State)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("goal rule created %d intents, want 0", len(intents))
	}
}

// TestRuleGoalProposalFiresOncePerTask proves the goal rule does not mint a
// duplicate goal on the next idle round (it falls through to the planner).
func TestRuleGoalProposalFiresOncePerTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Recon", fmt.Sprintf("goal-once-%d.example.test", os.Getpid()))
	e := NewEngine(m)
	e.SetRuleSet(goalRuleSet(t, `id: test-once-goal
match: {asset_type: service}
action: {goal: Verify the finding}
priority: 80
`))
	plannerCalls := 0
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	e.drainTaskWake(task)
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "heartbeat")

	goals, err := task.Store.ListByKind(db.KindGoal, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 {
		t.Fatalf("goals=%d, want 1 (rule must fire once)", len(goals))
	}
	if plannerCalls != 1 {
		t.Fatalf("planner_calls=%d, want 1 after the rule becomes a no-op", plannerCalls)
	}
}

// TestPredefinedGoalTaskUnchanged pins the goal-lock path: a task created with a
// predefined goal keeps exactly that goal and still reaches the planner.
func TestPredefinedGoalTaskUnchanged(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task := ruleTestTask(t, m, "Exploit the login form with SQL injection", "")
	if _, err := task.Store.AddGoal(map[string]any{"text": "Obtain administrative access"}, "system"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	plannerCalls := 0
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	goals, err := task.Store.ListByKind(db.KindGoal, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 || goalPayload(t, goals[0])["text"] != "Obtain administrative access" {
		t.Fatalf("predefined goal changed: %+v", goals)
	}
	open, err := task.Store.HasOpenGoal()
	if err != nil || !open {
		t.Fatalf("predefined goal no longer open: open=%v err=%v", open, err)
	}
	if plannerCalls != 1 {
		t.Fatalf("planner_calls=%d, want 1", plannerCalls)
	}
}

func (e *Engine) drainTaskWake(t *Task) {
	select {
	case <-t.notify:
	default:
	}
}
