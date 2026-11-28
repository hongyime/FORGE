package db

import (
	"encoding/json"
	"testing"
)

func TestExplorationAbandonGoal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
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

func TestExplorationAbandonGoal_AuditFailureRollback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test_fail_audit", "test fail audit")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "goal to fail"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := es.AddNode("fact", map[string]any{"summary": "fact evidence"}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Add a temporary constraint on activity to simulate an audit insertion failure
	const failKey = "FORCE_AUDIT_INSERT_FAILURE"
	_, err = d.Exec(`ALTER TABLE activity ADD CONSTRAINT test_audit_fail CHECK (summary NOT LIKE '%` + failKey + `%' )`)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`ALTER TABLE activity DROP CONSTRAINT IF EXISTS test_audit_fail`)

	// Attempt abandonment with a reason that triggers the constraint violation on activity insert
	err = es.AbandonGoal(goalID, failKey, []int64{factID})
	if err == nil {
		t.Fatalf("expected AbandonGoal to fail due to activity insert failure, got nil")
	}

	// Verify that the goal remains in 'open' state (fail-closed atomic rollback)
	node, err := es.GetNode(goalID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.State != "open" {
		t.Fatalf("goal state = %q, want %q (should remain open after audit failure)", node.State, "open")
	}
}

func TestExplorationAbandonGoal_UpdatePayloadPreservesAbandonment(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test_edit_preserved", "test edit preserved")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "initial goal text", "vulnclass": "sqli"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := es.AddNode("fact", map[string]any{"summary": "host down"}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	reason := "target permanently unreachable"
	evidenceIDs := []int64{factID}
	if err := es.AbandonGoal(goalID, reason, evidenceIDs); err != nil {
		t.Fatalf("AbandonGoal: %v", err)
	}

	// Now edit the goal text and vulnclass via UpdateGoalPayload (which server/goals_api.go calls)
	newText := "edited goal text after abandonment"
	newVulnClass := "rce"
	if err := es.UpdateGoalPayload(goalID, newText, newVulnClass); err != nil {
		t.Fatalf("UpdateGoalPayload: %v", err)
	}

	node, err := es.GetNode(goalID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.State != "abandoned" {
		t.Fatalf("goal state = %q, want %q", node.State, "abandoned")
	}

	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["text"] != newText {
		t.Errorf("text = %v, want %q", payload["text"], newText)
	}
	if payload["vulnclass"] != newVulnClass {
		t.Errorf("vulnclass = %v, want %q", payload["vulnclass"], newVulnClass)
	}
	if payload["abandon_reason"] != reason {
		t.Errorf("abandon_reason = %v, want %q (must be preserved)", payload["abandon_reason"], reason)
	}
	if payload["abandoned_at"] == nil || payload["abandoned_at"] == "" {
		t.Errorf("abandoned_at missing from payload (must be preserved)")
	}
	evIDs, ok := payload["abandon_evidence_ids"].([]any)
	if !ok || len(evIDs) != 1 || int64(evIDs[0].(float64)) != factID {
		t.Errorf("abandon_evidence_ids = %v, want [%d] (must be preserved)", payload["abandon_evidence_ids"], factID)
	}
}
