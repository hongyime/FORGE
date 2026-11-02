package workstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendAndReplayJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ulw-execute", "ledger.jsonl")

	events := []Event{
		{Task: "1", Event: "dispatch"},
		{Task: "1", Event: "task-completed"},
		{Task: "2", Event: "task-completed"},
		{Task: "1", Event: "attempt-failed", Note: "flaky"},
	}
	for _, ev := range events {
		if err := AppendEvent(path, ev); err != nil {
			t.Fatal(err)
		}
	}

	last, completed, skipped, err := ReplayFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 {
		t.Fatalf("skipped = %d, want 0", skipped)
	}
	if got := last["1"].Event; got != "attempt-failed" {
		t.Fatalf("last event for 1 = %q, want attempt-failed", got)
	}
	if got := last["1"].Note; got != "flaky" {
		t.Fatalf("note = %q", got)
	}
	if completed["1"] {
		t.Fatal("task 1 must not be completed after a later failure")
	}
	if !completed["2"] {
		t.Fatal("task 2 must be completed")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Fatal("ledger is empty")
	}
}

func TestReplaySkipsMalformedLines(t *testing.T) {
	input := strings.Join([]string{
		`{"task":"1","event":"task-completed"}`,
		`{"task":"2","event":"disp`,
		`{"event":"no-task"}`,
		``,
		`{"task":"3","event":"completed"}`,
	}, "\n")

	last, completed, skipped, err := Replay(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 {
		t.Fatalf("skipped = %d, want 2", skipped)
	}
	if len(last) != 2 {
		t.Fatalf("last = %+v, want two tasks", last)
	}
	if !completed["1"] || !completed["3"] {
		t.Fatalf("completed = %+v, want 1 and 3", completed)
	}
}

func TestAppendEventRequiresFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := AppendEvent(path, Event{Event: "done"}); err == nil {
		t.Fatal("missing task accepted")
	}
	if err := AppendEvent(path, Event{Task: "1"}); err == nil {
		t.Fatal("missing event accepted")
	}
}

func TestJournalRotationAndReplayAcrossFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")

	if err := AppendEventLimit(path, Event{Task: "1", Event: "task-completed"}, 10); err != nil {
		t.Fatal(err)
	}
	if err := AppendEventLimit(path, Event{Task: "2", Event: "task-completed"}, 10); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated ledger missing: %v", err)
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rotated), `"task":"1"`) {
		t.Fatalf("rotated ledger should hold task 1:\n%s", rotated)
	}
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(live), `"task":"2"`) {
		t.Fatalf("live ledger should hold task 2:\n%s", live)
	}

	f, err := os.OpenFile(path+".1", os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{not json\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	last, completed, skipped, err := ReplayFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1", skipped)
	}
	if !completed["1"] || !completed["2"] {
		t.Fatalf("completed = %+v, want 1 and 2", completed)
	}
	if last["1"].TS.IsZero() || last["2"].TS.IsZero() {
		t.Fatalf("last = %+v, want timestamps", last)
	}
	if got := last["1"].TS.Location().String(); got != "UTC" {
		t.Fatalf("timestamp location = %q, want UTC", got)
	}
}
