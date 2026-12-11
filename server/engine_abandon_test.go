package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

func findPlannerTool(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, t := range tools {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

func waitForTaskStatus(t *testing.T, m *Manager, taskID string, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if m.TaskStatus(taskID) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("task %s status=%q, want %q within %v", taskID, m.TaskStatus(taskID), want, timeout)
}

// TestEngineSettlement_AllGoalsAbandoned proves that when all goals of a task
// are abandoned, the task wakes and settles to done via the goalless engine path.
func TestEngineSettlement_AllGoalsAbandoned(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("all-goals-abandoned", "primary goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	goal1, err := task.Store.AddGoal(map[string]any{"text": "primary goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	goal2, err := task.Store.AddGoal(map[string]any{"text": "secondary goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	// Add a supporting fact node
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "Host unreachable; all ports filtered"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goal1); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goal2); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	e.debounce = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Run(ctx, task)

	tsx := agent.NewToolSet(task.Store, "planner")
	tsx.SetNotify(task.Notify)
	abandonTool := findPlannerTool(tsx.PlannerTools(), "abandon_goal")
	if abandonTool == nil {
		t.Fatal("abandon_goal tool missing")
	}

	// Abandon goal 1: goal 2 is still open, task must remain running
	res, err := abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"Port filtered","evidence_ids":[%d]}`, goal1, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("abandon goal 1 failed: %+v, err=%v", res, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := m.TaskStatus(task.ID); got != "running" {
		t.Fatalf("after abandoning 1 of 2 goals: status=%q, want running", got)
	}

	// Abandon goal 2: all goals now abandoned, task must settle to done
	res, err = abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"Host completely down","evidence_ids":[%d]}`, goal2, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("abandon goal 2 failed: %+v, err=%v", res, err)
	}

	waitForTaskStatus(t, m, task.ID, "done", 5*time.Second)
}

// TestEngineSettlement_MixedMetAndAbandoned proves that when a task has a mix of
// met and abandoned goals (none remaining in open state), the task settles to done.
func TestEngineSettlement_MixedMetAndAbandoned(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("mixed-met-abandoned", "achieved goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	goal1, err := task.Store.AddGoal(map[string]any{"text": "achieved goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	goal2, err := task.Store.AddGoal(map[string]any{"text": "unachievable goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "Evidence fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goal1); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goal2); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	e.debounce = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Run(ctx, task)

	tsx := agent.NewToolSet(task.Store, "planner")
	tsx.SetNotify(task.Notify)
	proveTool := findPlannerTool(tsx.PlannerTools(), "prove_goal")
	abandonTool := findPlannerTool(tsx.PlannerTools(), "abandon_goal")
	if proveTool == nil || abandonTool == nil {
		t.Fatal("planner tools missing")
	}

	// Prove goal 1 as met
	res, err := proveTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"Verified via fact"}`, goal1, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("prove_goal failed: %+v, err=%v", res, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := m.TaskStatus(task.ID); got != "running" {
		t.Fatalf("after proving 1 of 2 goals: status=%q, want running", got)
	}

	// Abandon goal 2
	res, err = abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"Cannot reach secondary service","evidence_ids":[%d]}`, goal2, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("abandon_goal failed: %+v, err=%v", res, err)
	}

	// All goals are now resolved (one met, one abandoned). Must settle to done.
	waitForTaskStatus(t, m, task.ID, "done", 5*time.Second)
}

// TestEngineSettlement_ActiveIntentsDrainFirst proves that when all goals are abandoned,
// but active intents are still running, the task remains running until active intents
// drain to done before settling to done.
func TestEngineSettlement_ActiveIntentsDrainFirst(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("active-intents-drain", "goal to abandon", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	goalID, err := task.Store.AddGoal(map[string]any{"text": "goal to abandon"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "Evidence fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goalID); err != nil {
		t.Fatal(err)
	}

	// Add an active running intent
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "long running investigation"}, 100, nil, "human")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := task.Store.ClaimIntent(intentID, "work#manual")
	if err != nil || !claimed {
		t.Fatalf("claim intent failed: claimed=%v, err=%v", claimed, err)
	}

	e := NewEngine(m)
	e.debounce = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Run(ctx, task)

	tsx := agent.NewToolSet(task.Store, "planner")
	tsx.SetNotify(task.Notify)
	abandonTool := findPlannerTool(tsx.PlannerTools(), "abandon_goal")
	if abandonTool == nil {
		t.Fatal("abandon_goal tool missing")
	}

	// Abandon the only goal
	res, err := abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"Unreachable target","evidence_ids":[%d]}`, goalID, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("abandon_goal failed: %+v, err=%v", res, err)
	}

	// Intent is still running. Task MUST NOT settle to done yet!
	time.Sleep(100 * time.Millisecond)
	if got := m.TaskStatus(task.ID); got != "running" {
		t.Fatalf("task settled prematurely while intent is active: status=%q, want running", got)
	}

	// Now complete the running intent
	if err := task.Store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	task.Notify()

	// Now that active intents drained, the task must settle to done
	waitForTaskStatus(t, m, task.ID, "done", 5*time.Second)
}

// TestEngineSettlement_LeakedTaskShape reproduces the shape of the leaked unit-test tasks
// (unreachable free-text goal, no target, no evidence) and verifies:
//  1. Calling abandon_goal with no evidence is strictly rejected (no unaudited give-up).
//  2. Once an intent records an unreachable/negative fact, abandon_goal with that fact ID
//     succeeds and settles the task to done.
func TestEngineSettlement_LeakedTaskShape(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	// Exact shape as TestExplorationDirectSourceReadView: free-text goal, nil targets
	task, err := m.CreateTask("current", "current goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	goalID, err := task.Store.AddGoal(map[string]any{"text": "current goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	goals, err := task.Store.ListByKind(db.KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals count=%d, want 1", len(goals))
	}

	e := NewEngine(m)
	e.debounce = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Run(ctx, task)

	tsx := agent.NewToolSet(task.Store, "planner")
	tsx.SetNotify(task.Notify)
	abandonTool := findPlannerTool(tsx.PlannerTools(), "abandon_goal")
	if abandonTool == nil {
		t.Fatal("abandon_goal tool missing")
	}

	// 1. Without evidence, abandon_goal MUST be rejected (never an unaudited give-up switch)
	res, err := abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"no target"}`, goalID)), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "evidence_ids is required") {
		t.Fatalf("abandon_goal without evidence should fail, got: %+v, err=%v", res, err)
	}

	// 2. An intent runs and records a negative observation / unreachable fact
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "verify target reachability"}, 100, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "No target in scope; exploration impossible"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(factID, db.RelProves, goalID); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	// 3. Now abandon_goal with the recorded fact evidence
	res, err = abandonTool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"reason":"Task has no targets and scope cannot be explored","evidence_ids":[%d]}`, goalID, factID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("abandon_goal with fact evidence failed: %+v, err=%v", res, err)
	}

	// 4. Task settles to done
	waitForTaskStatus(t, m, task.ID, "done", 5*time.Second)
}
