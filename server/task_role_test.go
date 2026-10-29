package server

import (
	"context"
	"testing"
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
