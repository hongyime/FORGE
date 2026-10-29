package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"forge/agent"
	"forge/db"
	"forge/internal/norma/llm"
)

// idleWorkerFixture starts one workerLoop parked on the task wake channel.
func idleWorkerFixture(t *testing.T) (*Engine, *Task, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("worker wake fixture", "Read referenced records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	worker := agent.NewWorker(retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}}, "test", m.dir, nil, 10000, 1)
	worker.SetNonStreaming(func() bool { return true })
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, worker })
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		e.workerLoop(ctx, task, "work#1")
	}()
	time.Sleep(150 * time.Millisecond) // first empty claim, then parked
	return e, task, cancel, stopped
}

// TestWorkerLoopParksUntilWoken proves a parked worker claims an intent pushed
// after the wake, well below the old 800ms polling floor.
func TestWorkerLoopParksUntilWoken(t *testing.T) {
	e, task, cancel, stopped := idleWorkerFixture(t)
	iid, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "Read referenced records only"}, 1, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.wakeWorkers(task.ID)
	var state string
	for time.Since(start) < 2*time.Second {
		n, gerr := task.Store.GetNode(iid)
		if gerr == nil && n != nil {
			state = n.State
		}
		if state != "" && state != "open" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if state == "" || state == "open" {
		t.Fatalf("parked worker did not claim after wake: state=%q", state)
	}
	if elapsed := time.Since(start); elapsed >= 800*time.Millisecond {
		t.Fatalf("claim took %v after wake, want below the 800ms poll floor", elapsed)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("worker loop did not exit on cancel")
	}
}

// TestWorkerLoopExitsPromptlyWhenParked proves cancel wakes the park immediately
// instead of waiting out the fallback tick.
func TestWorkerLoopExitsPromptlyWhenParked(t *testing.T) {
	_, _, cancel, stopped := idleWorkerFixture(t)
	start := time.Now()
	cancel()
	select {
	case <-stopped:
		if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
			t.Fatalf("parked loop took %v to exit on cancel", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("parked worker loop did not exit on cancel")
	}
}

// TestIntentAdmissionNotifies proves the admission path emits the task wake when
// a notify callback is wired (planner-loop reaction to human/orchestrator intents).
func TestIntentAdmissionNotifies(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("intent admission fixture", "Read referenced records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	tsx := agent.NewToolSet(task.Store, "orchestrator")
	notified := make(chan struct{}, 1)
	tsx.SetNotify(func() {
		select {
		case notified <- struct{}{}:
		default:
		}
	})
	for _, tool := range tsx.PlannerTools() {
		if tool.Name() != "add_intent" {
			continue
		}
		if _, err := tool.Call(context.Background(), json.RawMessage(`{"summary":"Read referenced records only"}`), nil); err != nil {
			t.Fatalf("add_intent: %v", err)
		}
	}
	select {
	case <-notified:
	case <-time.After(time.Second):
		t.Fatal("intent admission did not emit the notify callback")
	}
}
