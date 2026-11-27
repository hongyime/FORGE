package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/db"
	actool "forge/internal/norma/tool"
)

func findTool(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, t := range tools {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

func TestAbandonGoalToolValidations(t *testing.T) {
	d, err := db.Open(db.TestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("test-abandon-task", "test goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "abandon-goal.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "Achieve root RCE"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	intentID, err := store.AddIntent(map[string]any{"summary": "probe host"}, 100, nil, "human")
	if err != nil {
		t.Fatal(err)
	}

	// Fact with full provenance and summary
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "Host is unreachable: connection refused", "detail": "5 connection timeouts on port 443"}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Link fact to intent (yields) and goal (derived_from/proves)
	if err := store.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	if err := store.Link(factID, db.RelProves, goalID); err != nil {
		t.Fatal(err)
	}

	// Valid finding with non-empty evidence/PoC text and summary
	findingRec, err := store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "info",
		Name:          "Recon Finding",
		Severity:      "low",
		Summary:       "WAF blocks all traffic",
		Evidence:      "HTTP 403 Forbidden with Cloudflare block page on all endpoints",
		Worker:        "worker-1",
		AssetIDs:      []int64{assetID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Link finding to goal
	if err := store.Link(findingRec.NodeID, db.RelProves, goalID); err != nil {
		t.Fatal(err)
	}

	woken := 0
	ts := NewToolSet(store, "planner")
	ts.SetNotify(func() {
		woken++
	})
	tool := findTool(ts.PlannerTools(), "abandon_goal")
	if tool == nil {
		t.Fatal("abandon_goal tool not found in PlannerTools")
	}

	ctx := context.Background()

	// 1. Missing goal_id
	res, err := tool.Call(ctx, json.RawMessage(`{"reason":"unreachable","evidence_ids":[`+jsonID(factID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "goal_id is required") {
		t.Fatalf("missing goal_id want error, got: %+v, err=%v", res, err)
	}

	// 2. Missing reason (unaudited give up switch rejected)
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"","evidence_ids":[`+jsonID(factID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "reason is required") {
		t.Fatalf("missing reason want error, got: %+v, err=%v", res, err)
	}

	// 3. Missing evidence_ids
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"giving up"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "evidence_ids is required") {
		t.Fatalf("missing evidence_ids want error, got: %+v, err=%v", res, err)
	}

	// 4. Empty evidence_ids array
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"giving up","evidence_ids":[]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "evidence_ids is required") {
		t.Fatalf("empty evidence_ids want error, got: %+v, err=%v", res, err)
	}

	// 5. Singular evidence_id is strictly REJECTED (no shortcut)
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"giving up","evidence_id":`+jsonID(factID)+`}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "evidence_id is rejected") {
		t.Fatalf("singular evidence_id should be rejected, got: %+v, err=%v", res, err)
	}

	// 6. Evidence ID is not a fact or finding (e.g. an intent ID)
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"giving up","evidence_ids":[`+jsonID(intentID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "must be a fact or finding node") {
		t.Fatalf("intent evidence want error, got: %+v, err=%v", res, err)
	}

	// 7. Non-existent evidence ID
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"giving up","evidence_ids":[99999999]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "belonging to this task") {
		t.Fatalf("non-existent evidence want error, got: %+v, err=%v", res, err)
	}

	// 8. Non-existent goal ID
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":99999999,"reason":"unreachable","evidence_ids":[`+jsonID(factID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "goal_id must be a goal node") {
		t.Fatalf("non-existent goal want error, got: %+v, err=%v", res, err)
	}

	// 9. Fabricated / minimal finding (no PoC/evidence text) is REJECTED
	minimalFindingID, err := store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "info",
		"name":      "minimal",
		"summary":   "minimal finding",
		"evidence":  "", // empty evidence / PoC
	}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Link(minimalFindingID, db.RelProves, goalID)
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"fabricated finding","evidence_ids":[`+jsonID(minimalFindingID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "fabricated or minimal findings are rejected") {
		t.Fatalf("fabricated/minimal finding should be rejected, got: %+v, err=%v", res, err)
	}

	// 10. Unlinked evidence is REJECTED
	unlinkedFactID, err := store.AddNode(db.KindFact, map[string]any{
		"summary": "Unrelated fact on different host",
		"detail":  "Port 22 open on 192.168.1.1",
	}, 0, "confirmed", "worker-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"unlinked fact","evidence_ids":[`+jsonID(unlinkedFactID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "not linked to goal") {
		t.Fatalf("unlinked evidence should be rejected, got: %+v, err=%v", res, err)
	}

	// 11. Valid call with goal-linked confirmed fact evidence
	woken = 0
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"Host unreachable after exhaustive TCP/ICMP probes","evidence_ids":[`+jsonID(factID)+`]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("valid abandon_goal failed: %+v, err=%v", res, err)
	}
	if woken != 1 {
		t.Fatalf("woken=%d, want 1 after abandon_goal", woken)
	}

	// Verify goal state in DB
	node, err := store.GetNode(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "abandoned" {
		t.Fatalf("node state=%q, want abandoned", node.State)
	}

	// Verify payload contains audited reason and evidence IDs
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["abandon_reason"] != "Host unreachable after exhaustive TCP/ICMP probes" {
		t.Fatalf("abandon_reason=%v", payload["abandon_reason"])
	}

	// Verify activity was appended atomically
	acts, _, err := store.ActivityList(nil, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundActivity := false
	for _, act := range acts {
		if act.Kind == "goal_abandoned" && act.NodeID != nil && *act.NodeID == goalID {
			foundActivity = true
			if !strings.Contains(act.Summary, "Host unreachable") {
				t.Fatalf("activity summary=%q", act.Summary)
			}
			break
		}
	}
	if !foundActivity {
		t.Fatal("goal_abandoned activity not found in activity trail")
	}

	// 12. Abandoning an already abandoned goal must fail
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goalID)+`,"reason":"redundant","evidence_ids":[`+jsonID(factID)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "only open goals can be abandoned") {
		t.Fatalf("abandoning already abandoned goal want error, got: %+v, err=%v", res, err)
	}

	// 13. Valid call with goal-linked confirmed finding node via evidence_ids array
	goal2, err := store.AddGoal(map[string]any{"text": "Extract customer database"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(findingRec.NodeID, db.RelProves, goal2); err != nil {
		t.Fatal(err)
	}
	woken = 0
	res, err = tool.Call(ctx, json.RawMessage(`{"goal_id":`+jsonID(goal2)+`,"reason":"WAF blocks all traffic preventing injection","evidence_ids":[`+jsonID(findingRec.NodeID)+`]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("valid evidence_ids array abandon_goal failed: %+v, err=%v", res, err)
	}
	if woken != 1 {
		t.Fatalf("woken=%d, want 1", woken)
	}
	node2, err := store.GetNode(goal2)
	if err != nil || node2.State != "abandoned" {
		t.Fatalf("node2 state=%v, err=%v", node2, err)
	}
}

func jsonID(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}
