package server

import (
	"testing"

	"forge/db"
)

// TestObjectiveSatisfiedWaitsForOpenIntents proves the stop condition does not
// truncate an engagement: a met objective still stops only once the frontier is
// empty.
func TestObjectiveSatisfiedWaitsForOpenIntents(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("objective test", "objective test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })

	taskID := mustTaskID(t, task.ID)
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: "objective-open-intent.example", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddFinding(taskID, 0, "XSS", "covered", db.SeverityHigh, "s", "e", "w", []int64{assetID}); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	if met, _ := e.objectiveSatisfied(task); !met {
		t.Fatal("objective met with an empty frontier should stop the task")
	}

	if _, err := task.Store.AddIntent(map[string]any{"goal": "queued work"}, 1, nil, "test"); err != nil {
		t.Fatal(err)
	}
	if met, _ := e.objectiveSatisfied(task); met {
		t.Fatal("objective met with an open intent must not stop the task")
	}
}
