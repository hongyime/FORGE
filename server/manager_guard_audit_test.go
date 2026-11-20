package server

import (
	"context"
	"strconv"
	"testing"
)

func TestTaskFromPGRestoresPersistedGuardAudit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("guard audit persistence", "restore audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	task.Guard.Hooks().PreToolUse(context.Background(), "Bash", []byte(`{"command":"id"}`))

	var saved int
	if err := m.PG().QueryRow(`SELECT count(*) FROM guard_audit_records WHERE task_id=$1`, taskID).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved != 1 {
		t.Fatalf("persisted guard audit count = %d, want 1", saved)
	}
	pt, err := m.PG().GetTask(taskID)
	if err != nil || pt == nil {
		t.Fatalf("reload task: %v, %#v", err, pt)
	}
	reloaded := taskFromPG(pt, m.PG().Exploration(pt.ExplorationID), m.interceptor, m.PG())
	audit := reloaded.Guard.Audit()
	if len(audit) != 1 || audit[0].Tool != "Bash" || audit[0].Action != "allow" || audit[0].Command != "id" {
		t.Fatalf("restored guard audit = %#v", audit)
	}
}
