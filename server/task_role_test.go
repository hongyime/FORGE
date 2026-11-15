package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"forge/server/distributed"
)

// A worker/control node must not restart every persisted task at boot: only the
// standalone role owns local task execution.
func TestWorkerRoleDoesNotRestoreTaskRuntimes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("worker restore gate", "must not run locally", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// TestMain disables engine restore suite-wide; clear it for this test so the
	// role gate is what suppresses the restore.
	t.Setenv(testDisableEngineRestoreEnv, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), "worker")
	if _, started := s.engine.started.Load(task.ID); started {
		t.Fatalf("worker node restored task %s into a local engine loop", task.ID)
	}
}

func TestWorkerAndControlRolesDoNotAdmitQueuedTasks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("queued role gate", "must stay queued off standalone", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"worker", "control"} {
		s := newAdmissionTestServer(m, nil)
		s.role = role
		s.reconcileConcurrency()
		if !task.Queued {
			t.Fatalf("role %s dequeued task %s locally", role, task.ID)
		}
		if _, started := s.engine.started.Load(task.ID); started {
			t.Fatalf("role %s started an engine loop for queued task %s", role, task.ID)
		}
	}

	// The standalone role keeps the historical admission behavior.
	s := newAdmissionTestServer(m, nil)
	s.role = "standalone"
	s.reconcileConcurrency()
	if task.Queued {
		t.Fatalf("standalone node did not admit queued task %s", task.ID)
	}
}

// The standalone role keeps the historical boot behavior: every non-terminal,
// non-queued task gets its runtimes restored.
func TestStandaloneRoleRestoresTaskRuntimes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("standalone restore", "still runs locally", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	t.Setenv(testDisableEngineRestoreEnv, "")
	t.Setenv("FORGE_NO_FEED", "1")
	t.Setenv("FORGE_NO_INGEST", "1")
	// A cancelled root context observes the synchronous engine.Run and lets the
	// restored loops exit immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), "standalone")
	if _, started := s.engine.started.Load(task.ID); !started {
		t.Fatalf("standalone node did not restore task %s", task.ID)
	}
}

func TestStandaloneRestoreQueuesExcessTasks(t *testing.T) {
	t.Setenv(testDisableEngineRestoreEnv, "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	var tasks []*Task
	for range 3 {
		task, err := m.CreateTask("restore queue", "resume one task at a time", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task)
	}
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, task := range tasks {
			_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		}
	}()
	owned := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		owned[task.ID] = true
		if err := m.ApplyTaskAdmission(task.ID, task.Status, "running", false, "", false); err != nil {
			t.Fatalf("admit fixture task %s: %v", task.ID, err)
		}
	}
	existingTasks, err := m.pg.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	for _, existing := range existingTasks {
		id := strconv.FormatInt(existing.ID, 10)
		if !owned[id] && !isTerminalStatus(existing.Status) {
			if err := m.SetTaskStatus(id, "done"); err != nil {
				t.Fatalf("finish unrelated task %s: %v", id, err)
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, role: "standalone"}
	defer func() {
		for _, task := range tasks {
			s.engine.StopTask(task.ID)
		}
	}()
	s.restoreTaskRuntimes()

	started, queued := 0, 0
	for _, task := range tasks {
		if s.engine.Started(task.ID) {
			started++
		}
		if task.lifecycleSnapshot().Queued {
			queued++
		}
	}
	if started != 1 || queued != 2 {
		t.Fatalf("started=%d queued=%d, want 1 started and 2 queued", started, queued)
	}
}

// A control node must hand every local start to the shared queue: never claim a
// task owner and never start planner/worker loops.
func TestControlRoleDoesNotLaunchCreatedTask(t *testing.T) {
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"control create","goal":"goal"}`))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	jobs := spy.jobList(t)
	if len(jobs) != 1 || jobs[0].Mode != distributed.ModeBootstrap {
		t.Fatalf("jobs = %+v, want exactly one bootstrap job", jobs)
	}
	id := jobs[0].ID
	t.Cleanup(func() { cleanupTasks(t, m, []int64{id}) })
	if _, started := s.engine.started.Load(strconv.FormatInt(id, 10)); started {
		t.Fatalf("control node started an engine loop for task %d", id)
	}
	if owner := taskOwner(t, m, id); owner != "" {
		t.Fatalf("control node claimed owner = %q, want no owner", owner)
	}
}

func TestControlRoleEnqueuesResumeInsteadOfRunning(t *testing.T) {
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	task, err := m.CreateTask("control resume", "never run locally", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupTasks(t, m, []int64{id}) })

	if _, err := s.applyTaskControlWithCause(task, "pause", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyTaskControlWithCause(task, "resume", nil); err != nil {
		t.Fatal(err)
	}

	jobs := spy.jobList(t)
	if len(jobs) != 1 || jobs[0].Mode != distributed.ModeResume {
		t.Fatalf("jobs = %+v, want exactly one resume job", jobs)
	}
	if _, started := s.engine.started.Load(task.ID); started {
		t.Fatalf("control node started an engine loop for task %s", task.ID)
	}
	if owner := taskOwner(t, m, id); owner != "" {
		t.Fatalf("control node claimed owner = %q, want no owner", owner)
	}
}
