package server

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"forge/server/autopilot"
	"forge/server/phase"
)

// resumeRecordingRunner drives the deterministic ladder with a recording runner.
// On recon it queues a handoff intent, so the restart path can prove the dedupe
// keeps exactly one intent.
type resumeRecordingRunner struct {
	s       *Server
	t       *Task
	mu      sync.Mutex
	calls   []phase.Phase
	handoff bool
}

func (r *resumeRecordingRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, p)
	r.mu.Unlock()
	if p == phase.PhaseRecon && r.handoff {
		if _, _, err := r.s.enqueueTypedHandoff(r.t, "resume-fixture", "recon", "resume fixture handoff", 1, nil); err != nil {
			return nil, err
		}
	}
	return []string{p.String()}, nil
}

func (r *resumeRecordingRunner) snapshot() []phase.Phase {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]phase.Phase(nil), r.calls...)
}

// resumeReportRunner records the resumed phases and executes the real report
// phase so the artifact is produced by the production runner.
type resumeReportRunner struct {
	s     *Server
	t     *Task
	mu    sync.Mutex
	calls []phase.Phase
}

func (r *resumeReportRunner) RunPhase(ctx context.Context, taskID int64, p phase.Phase) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, p)
	r.mu.Unlock()
	if p == phase.PhaseReport {
		return r.s.runTypedReport(ctx, r.t, "ip")
	}
	return []string{p.String()}, nil
}

func (r *resumeReportRunner) snapshot() []phase.Phase {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]phase.Phase(nil), r.calls...)
}

func TestTypedLadderResumesAtPersistedPhaseAcrossServerInstances(t *testing.T) {
	first, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := first.CreateTask("typed resume fixture", "203.0.113.77", nil, 0, 0)
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	defer func() {
		_, _ = first.PG().Exec(`DELETE FROM task_phases WHERE task_id = $1`, taskID)
		_, _ = first.PG().Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, taskID)
		_, _ = first.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = first.Close()
	}()

	firstServer := &Server{m: first, engine: NewEngine(first), ctx: context.Background()}
	firstRunner := &resumeRecordingRunner{s: firstServer, t: task, handoff: true}
	firstServer.phaseRunnerFn = func(*Task, string) autopilot.Runner { return firstRunner }
	firstServer.phaseLoopOpts = autopilot.Options{
		MaxCycles: 2, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}
	firstServer.startTaskEngine(task)
	firstServer.engine.StopTask(task.ID)

	rows, err := first.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Phase != phase.PhaseScope || rows[1].Phase != phase.PhaseRecon {
		t.Fatalf("after first run rows = %#v, want scope+recon done and enumerate pending", rows)
	}
	for _, row := range rows {
		if row.Status != phase.Done {
			t.Fatalf("first run row %s status = %s, want done", row.Phase, row.Status)
		}
	}

	// Restart: a brand-new manager/server over the same PostgreSQL database.
	second, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("second manager: %v", err)
	}
	defer second.Close()
	second.LoadExisting()
	var resumed *Task
	for _, loaded := range second.List() {
		if loaded.ID == task.ID {
			resumed = loaded
		}
	}
	if resumed == nil {
		t.Fatal("task was not reloaded from PostgreSQL after restart")
	}

	secondServer := &Server{m: second, engine: NewEngine(second), ctx: context.Background()}
	secondRunner := &resumeReportRunner{s: secondServer, t: resumed}
	secondServer.phaseRunnerFn = func(*Task, string) autopilot.Runner { return secondRunner }
	secondServer.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}
	secondServer.startTaskEngine(resumed)
	defer secondServer.engine.StopTask(resumed.ID)

	calls := secondRunner.snapshot()
	if len(calls) == 0 || calls[0] != phase.PhaseEnumerate {
		t.Fatalf("resumed runner calls = %v, want to start at enumerate", calls)
	}
	for _, p := range calls {
		if p == phase.PhaseScope || p == phase.PhaseRecon {
			t.Fatalf("resume re-ran completed phase %s: %v", p, calls)
		}
	}
	if len(calls) != 5 {
		t.Fatalf("resumed runner calls = %v, want enumerate..report (5 phases)", calls)
	}

	rows, err = second.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("after resume rows = %d, want 7", len(rows))
	}
	for i, row := range rows {
		if row.Phase != phase.Phase(i) || row.Status != phase.Done {
			t.Fatalf("resumed row %d = %s/%s, want %s/done", i, row.Phase, row.Status, phase.Phase(i))
		}
	}
	reportPath := filepath.Join(second.dir, "tasks", resumed.ID, "report.md")
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatalf("report artifact missing after resume: %v", err)
	}
	intents := typedHandoffIntents(t, resumed)
	if len(intents) != 1 {
		t.Fatalf("handoff intents after resume = %d, want the single deduped intent", len(intents))
	}
	if n := secondServer.engine.TotalLLMCalls(resumed.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("first_phases=%v resumed_calls=%v rows=%d report=%s intents=%d llm_calls=%d",
		[]string{"scope", "recon"}, calls, len(rows), reportPath, len(intents), secondServer.engine.TotalLLMCalls(resumed.ID))
}

func TestPlannerResumeRestoresLoopsAcrossServerInstances(t *testing.T) {
	first, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := first.CreateTask("planner resume fixture", "Recon and enumerate the authorized target", nil, 0, 0)
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	defer func() {
		_, _ = first.PG().Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, taskID)
		_, _ = first.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = first.Close()
	}()

	second, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("second manager: %v", err)
	}
	defer second.Close()
	second.LoadExisting()
	var resumed *Task
	for _, loaded := range second.List() {
		if loaded.ID == task.ID {
			resumed = loaded
		}
	}
	if resumed == nil {
		t.Fatal("free-text task was not reloaded from PostgreSQL after restart")
	}

	secondServer := &Server{m: second, engine: NewEngine(second), ctx: context.Background()}
	// The restart path sends free-text goals to engine.Run; the typed ladder is
	// not applicable and must not create phase rows.
	if secondServer.launchTypedGoalLadder(resumed) {
		t.Fatal("free-text goal took the typed ladder on resume")
	}
	secondServer.engine.Run(secondServer.ctx, resumed)
	defer secondServer.engine.StopTask(resumed.ID)

	if !secondServer.engine.Started(resumed.ID) {
		t.Fatal("planner/worker loops were not restored after restart")
	}
	secondServer.engine.runtimeMu.Lock()
	runtime := secondServer.engine.runtimes[resumed.ID]
	secondServer.engine.runtimeMu.Unlock()
	if runtime == nil {
		t.Fatal("restored task runtime is missing")
	}
	if status := secondServer.m.TaskStatus(resumed.ID); status == "done" || status == "failed" || status == "timeout" {
		t.Fatalf("status = %q, want a non-terminal task with live loops", status)
	}
	rows, err := second.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("free-text resume created %d phase rows, want 0", len(rows))
	}
	t.Logf("started=%v runtime=%v status=%q phase_rows=%d", secondServer.engine.Started(resumed.ID), runtime != nil, secondServer.m.TaskStatus(resumed.ID), len(rows))
}
