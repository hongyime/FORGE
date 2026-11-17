package db

import (
	"encoding/json"
	"testing"
)

func TestExplorationAbandonGoal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test_abandon", "test abandon goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "unreachable target", "scope": "test"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	factID, err := es.AddNode("fact", map[string]any{"summary": "host unreachable: 5 connection timeouts"}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	open, err := es.HasOpenGoal()
	if err != nil || !open {
		t.Fatalf("expected HasOpenGoal=true initially, got open=%v, err=%v", open, err)
	}

	reason := "target unreachable: 5 connection timeouts confirmed"
	evidenceIDs := []int64{factID}
	if err := es.AbandonGoal(goalID, reason, evidenceIDs); err != nil {
		t.Fatalf("AbandonGoal: %v", err)
	}

	node, err := es.GetNode(goalID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.State != "abandoned" {
		t.Fatalf("node.State = %q, want %q", node.State, "abandoned")
	}

	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["abandon_reason"] != reason {
		t.Errorf("abandon_reason = %v, want %q", payload["abandon_reason"], reason)
	}
	if payload["abandoned_at"] == nil || payload["abandoned_at"] == "" {
		t.Errorf("abandoned_at missing from payload")
	}

	open, err = es.HasOpenGoal()
	if err != nil || open {
		t.Fatalf("expected HasOpenGoal=false after abandon, got open=%v, err=%v", open, err)
	}

	// Reject abandoning an already abandoned goal
	if err := es.AbandonGoal(goalID, "abandon again", evidenceIDs); err == nil {
		t.Fatalf("expected error when abandoning already abandoned goal, got nil")
	}

	// Reject non-existent goal
	if err := es.AbandonGoal(99999999, "not found", evidenceIDs); err == nil {
		t.Fatalf("expected error for non-existent goal, got nil")
	}
}
