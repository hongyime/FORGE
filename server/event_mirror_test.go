package server

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/server/autopilot"
	"forge/server/phase"
)

func TestEventMirrorFlushesBatchAgeAndTerminalWithoutBlockingWrites(t *testing.T) {
	t.Setenv("FORGE_EVENT_MIRROR_BATCH_SIZE", "2")
	t.Setenv("FORGE_EVENT_MIRROR_MAX_AGE_SECONDS", "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	task, err := m.CreateTask("mirror", "mirror events", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID := mustTaskID(t, task.ID)
	mirror := m.eventMirror
	// Drain any shared-database backlog first, then assert counter deltas:
	// absolute counters depend on what earlier tests left in the database.
	if err := mirror.Poll(); err != nil {
		t.Fatal(err)
	}
	base := m.EventMirrorSnapshot()
	start := time.Now()
	if err := m.pg.Append(autopilot.Event{TaskID: taskID, Cycle: 1, Phase: phase.PhaseScope, Action: "advance", Detail: "one", OK: true}); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("event write blocked on mirror")
	}
	if err := m.pg.Append(autopilot.Event{TaskID: taskID, Cycle: 2, Phase: phase.PhaseRecon, Action: "advance", Detail: "two", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := mirror.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := m.EventMirrorSnapshot(); got.BatchDrains-base.BatchDrains != 1 || got.EventsMirrored-base.EventsMirrored != 2 {
		t.Fatalf("batch counters = %+v (base %+v)", got, base)
	}
	if err := m.pg.Append(autopilot.Event{TaskID: taskID, Cycle: 3, Phase: phase.PhaseVuln, Action: "advance", Detail: "three", OK: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if err := mirror.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := m.EventMirrorSnapshot(); got.AgeDrains-base.AgeDrains != 1 {
		t.Fatalf("age counters = %+v (base %+v)", got, base)
	}
	if err := m.pg.Append(autopilot.Event{TaskID: taskID, Cycle: 4, Phase: phase.PhaseReport, Action: "complete", Detail: "four", OK: true}); err != nil {
		t.Fatal(err)
	}
	if won, err := m.SetTaskStatusGuarded(task.ID, "done"); err != nil || !won {
		t.Fatalf("terminal transition = %v, %v", won, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.EventMirrorSnapshot().TerminalDrains-base.TerminalDrains != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := m.EventMirrorSnapshot(); got.TerminalDrains-base.TerminalDrains != 1 {
		t.Fatalf("terminal counters = %+v (base %+v)", got, base)
	}
	path := eventMirrorPath(m.dir, task.ID)
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var lines []string
	s := bufio.NewScanner(file)
	for s.Scan() {
		lines = append(lines, s.Text())
	}
	if err := s.Err(); err != nil || len(lines) != 4 || !strings.Contains(lines[0], "one") || !strings.Contains(lines[3], "four") {
		t.Fatalf("jsonl lines = %v, %v", lines, err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "tasks", task.ID, "events.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestEventMirrorRestartReplaysWithoutDuplicateLinesAndArchiveRetainsFile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	task, err := m.CreateTask("mirror restart", "mirror events", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID := mustTaskID(t, task.ID)
	if err := m.pg.Append(autopilot.Event{TaskID: taskID, Cycle: 1, Phase: phase.PhaseScope, Action: "advance", Detail: "first", OK: true}); err != nil {
		t.Fatal(err)
	}
	first := newEventMirror(m.pg, m.dir, 16, time.Hour)
	if err := first.Drain(taskID); err != nil {
		t.Fatal(err)
	}
	second := newEventMirror(m.pg, m.dir, 16, time.Hour)
	if err := second.Drain(taskID); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(eventMirrorPath(m.dir, task.ID))
	if err != nil || strings.Count(string(body), "first") != 1 {
		t.Fatalf("restart mirror = %q, %v", body, err)
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := stageTaskArchiveFiles(m.dir, archive.ID, task.ID, task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.rollback()
	if _, err := os.Stat(filepath.Join(stage.payload, "files", "tasks", task.ID, "events.jsonl")); err != nil {
		t.Fatalf("archive did not retain mirror: %v", err)
	}
}
