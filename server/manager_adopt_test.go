package server

import (
	"context"
	"strconv"
	"testing"

	"forge/server/distributed"
)

func TestAdoptTaskLoadsAndStartsEngine(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), "worker")

	tk, err := m.pg.CreateTask("adopt resume", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(strconv.FormatInt(tk.ID, 10), DeleteTaskOptions{}) })
	if _, ok := m.Task(strconv.FormatInt(tk.ID, 10)); ok {
		t.Fatal("task already in memory before adoption")
	}

	if err := m.AdoptTask(ctx, tk.ID, distributed.ModeResume); err != nil {
		t.Fatalf("AdoptTask: %v", err)
	}
	id := strconv.FormatInt(tk.ID, 10)
	if _, ok := m.Task(id); !ok {
		t.Fatal("adopted task is not registered in memory")
	}
	if !s.engine.Started(id) {
		t.Fatal("adopted task engine was not started")
	}
	if got := taskOwner(t, m, tk.ID); got != distributed.NodeToken() {
		t.Fatalf("owner = %q, want %q", got, distributed.NodeToken())
	}
}

func TestAdoptTaskCanceledLeavesNoRegistration(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), "worker")

	tk, err := m.pg.CreateTask("adopt canceled", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(strconv.FormatInt(tk.ID, 10), DeleteTaskOptions{}) })

	canceled, stop := context.WithCancel(ctx)
	stop()
	if err := m.AdoptTask(canceled, tk.ID, distributed.ModeBootstrap); err == nil {
		t.Fatal("AdoptTask succeeded with a canceled context")
	}
	id := strconv.FormatInt(tk.ID, 10)
	if _, ok := m.Task(id); ok {
		t.Fatal("canceled adoption left a half-registered task")
	}
	if s.engine.Started(id) {
		t.Fatal("canceled adoption started the engine")
	}
}
