package db

import (
	"hash/fnv"
	"reflect"
	"strings"
	"testing"

	"forge/server/phase"
)

func phaseStoreTestTask(t *testing.T, d *DB) int64 {
	t.Helper()
	h := fnv.New32a()
	_, _ = h.Write([]byte(t.Name()))
	taskID := int64(800000000 + h.Sum32()%100000000)
	wipeTaskPhases(t, d, taskID)
	t.Cleanup(func() { d.Close() })
	t.Cleanup(func() { wipeTaskPhases(t, d, taskID) })
	return taskID
}

func wipeTaskPhases(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM task_phases WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup task_phases: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM task_event_outbox WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup task event outbox: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM task_event_mirror_checkpoints WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup task event checkpoint: %v", err)
	}
}

func TestPhaseStoreUpsertIdempotent(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := phaseStoreTestTask(t, d)

	first := &phase.Record{
		TaskID: taskID, Phase: phase.PhaseRecon, Status: phase.Done,
		Attempts: 1, BlockedReason: "", Evidence: []string{"a"},
	}
	if err := d.Upsert(first); err != nil {
		t.Fatal(err)
	}
	second := &phase.Record{
		TaskID: taskID, Phase: phase.PhaseRecon, Status: phase.Done,
		Attempts: 2, BlockedReason: "", Evidence: []string{"a", "b"},
	}
	if err := d.Upsert(second); err != nil {
		t.Fatal(err)
	}

	rows, err := d.Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row after duplicate upsert, got %d", len(rows))
	}
	got := rows[0]
	if got.Phase != phase.PhaseRecon || got.Status != phase.Done {
		t.Fatalf("row = %s/%s, want recon/done", got.Phase, got.Status)
	}
	if got.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", got.Attempts)
	}
	if !reflect.DeepEqual(got.Evidence, []string{"a", "b"}) {
		t.Fatalf("evidence = %#v", got.Evidence)
	}
}

func TestPhaseStoreLoadOrdering(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := phaseStoreTestTask(t, d)

	for _, p := range []phase.Phase{phase.PhaseVuln, phase.PhaseScope, phase.PhaseRecon} {
		if err := d.Upsert(&phase.Record{
			TaskID: taskID, Phase: p, Status: phase.Done, Evidence: []string{p.String()},
		}); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := d.Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(rows))
	}
	want := []phase.Phase{phase.PhaseScope, phase.PhaseRecon, phase.PhaseVuln}
	for i, p := range want {
		if rows[i].Phase != p {
			t.Fatalf("row %d phase = %s, want %s", i, rows[i].Phase, p)
		}
	}
}

func TestPhaseStoreRoundTripsBlocked(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := phaseStoreTestTask(t, d)

	if err := d.Upsert(&phase.Record{
		TaskID: taskID, Phase: phase.PhaseExploit, Status: phase.Blocked,
		Attempts: 1, BlockedReason: "awaiting authorization", Evidence: []string{"candidate"},
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := d.Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	got := rows[0]
	if got.Status != phase.Blocked || got.BlockedReason != "awaiting authorization" {
		t.Fatalf("row = %s/%q, want blocked reason preserved", got.Status, got.BlockedReason)
	}
	if !reflect.DeepEqual(got.Evidence, []string{"candidate"}) {
		t.Fatalf("evidence = %#v", got.Evidence)
	}
}

func TestPhaseStoreUpsertCreatesRedactedTransactionalOutboxEvent(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := phaseStoreTestTask(t, d)
	if err := d.Upsert(&phase.Record{TaskID: taskID, Phase: phase.PhaseRecon, Status: phase.Done, Evidence: []string{"Authorization: Bearer secret-token-value"}}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListTaskEventOutbox(taskID, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("outbox = %#v, %v", events, err)
	}
	if events[0].Kind != "phase" || string(events[0].Payload) == "" || string(events[0].Payload) == "Authorization: Bearer secret-token-value" || containsSecret(string(events[0].Payload)) {
		t.Fatalf("unsafe phase outbox event: %#v", events[0])
	}
}

func containsSecret(s string) bool { return strings.Contains(s, "secret-token-value") }
