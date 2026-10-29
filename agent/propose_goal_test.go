package agent

import (
	"context"
	"encoding/json"
	"testing"

	"forge/db"
	actool "forge/internal/norma/tool"
)

func findPlannerTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("planner tool %q not registered", name)
	return nil
}

func callToolJSON(t *testing.T, tool actool.CoreTool, input string) map[string]any {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode %s: %v raw=%s", tool.Name(), err, res.Flatten())
	}
	return out
}

// TestProposeGoalMintsGoalNode proves the planner tool creates an open goal with
// a decision_source=planner audit stamp and records the proposal in activity.
func TestProposeGoalMintsGoalNode(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("propose goal", "recon", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	tool := findPlannerTool(t, ts.PlannerTools(), "propose_goal")
	out := callToolJSON(t, tool, `{"text":"Cover the untested API endpoints","reason":"coverage gap on /api"}`)
	ids, _ := out["ids"].([]any)
	if len(ids) != 1 || ids[0].(float64) == 0 {
		t.Fatalf("propose_goal ids=%v, want one created goal", out["ids"])
	}

	goals, err := ts.ts.ListByKind(db.KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 {
		t.Fatalf("goals=%d, want 1", len(goals))
	}
	var payload map[string]any
	if err := json.Unmarshal(goals[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["decision_source"] != "planner" || payload["text"] != "Cover the untested API endpoints" {
		t.Fatalf("goal payload=%v", payload)
	}

	acts, _, err := ts.ts.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind == "goal_proposed" && a.NodeID != nil && *a.NodeID == goals[0].ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("no goal_proposed activity for goal #%d", goals[0].ID)
	}

	// Duplicate text is skipped, not minted again.
	out = callToolJSON(t, tool, `{"text":"Cover the untested API endpoints"}`)
	ids, _ = out["ids"].([]any)
	if len(ids) != 1 || ids[0].(float64) != 0 {
		t.Fatalf("duplicate proposal ids=%v, want 0", out["ids"])
	}
	goals, _ = ts.ts.ListByKind(db.KindGoal, 10)
	if len(goals) != 1 {
		t.Fatalf("duplicate proposal created goals=%d, want 1", len(goals))
	}
}
