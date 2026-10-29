package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
)

// TestOutOfListIntentFlowsNormally is the boundary regression: the operator
// target list is an auditable record, not an approval gate. An intent whose
// target was never added to the feed is admitted and claimed untouched.
func TestOutOfListIntentFlowsNormally(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	feed := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(feed, []byte(feedHeader+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(feedEnv, feed)

	task, err := m.CreateTask("boundary fixture", "recon the estate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })

	const outOfList = "outside-the-list.example.test"
	if _, err := agent.EnqueueIntent(agent.IntentRequest{
		Store:   task.Store,
		TaskID:  mustTaskID(t, task.ID),
		Summary: "Probe " + outOfList + " for exposed services",
		Extra:   map[string]any{"target": outOfList},
		Origin:  "human",
	}); err != nil {
		t.Fatalf("out-of-list intent rejected at admission: %v", err)
	}

	e := NewEngine(m)
	claimed := e.claimNext(task, "worker-boundary")
	if claimed == nil {
		t.Fatal("out-of-list intent was not claimable")
	}
	stored, err := task.Store.GetNode(claimed.ID)
	if err != nil || stored == nil || stored.State != "running" {
		t.Fatalf("claimed intent state=%v err=%v, want running", stored, err)
	}
	raw, err := os.ReadFile(feed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), outOfList) {
		t.Fatalf("claim rewrote the target list:\n%s", raw)
	}
}
