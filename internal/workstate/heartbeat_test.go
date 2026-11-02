package workstate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteHeartbeatAtomicAndStale(t *testing.T) {
	dir := t.TempDir()
	ts := time.Now().Add(-10 * time.Minute).UTC()
	hb := Heartbeat{
		Session:   "ses_test",
		Task:      "2",
		Phase:     "implement",
		Head:      "abc1234",
		PID:       4242,
		UpdatedAt: ts,
	}
	path, err := WriteHeartbeat(dir, hb)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "ses_test.json"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("dir has %d entries, want only the heartbeat", len(entries))
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Heartbeat
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Session != hb.Session || got.Task != hb.Task || got.Phase != hb.Phase || got.Head != hb.Head || got.PID != hb.PID {
		t.Fatalf("round-trip = %+v", got)
	}
	if !got.UpdatedAt.Equal(ts) {
		t.Fatalf("updated_at = %v, want %v", got.UpdatedAt, ts)
	}

	stale, err := StaleAt(dir, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 1 || stale[0].Session != "ses_test" {
		t.Fatalf("stale = %+v, want one ses_test", stale)
	}

	fresh, err := StaleAt(dir, ts.Add(time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 0 {
		t.Fatalf("fresh stale = %+v, want none", fresh)
	}
}

func TestWriteHeartbeatRejectsPathSessions(t *testing.T) {
	for _, session := range []string{"", "..", "a/b", `a\b`} {
		if _, err := WriteHeartbeat(t.TempDir(), Heartbeat{Session: session}); err == nil {
			t.Fatalf("session %q accepted, want error", session)
		}
	}
}

func TestStaleMissingDir(t *testing.T) {
	stale, err := Stale(filepath.Join(t.TempDir(), "missing"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 0 {
		t.Fatalf("stale = %+v, want none", stale)
	}
}
