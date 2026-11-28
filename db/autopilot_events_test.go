package db

import (
	"hash/fnv"
	"reflect"
	"strings"
	"testing"
	"time"

	"forge/server/autopilot"
	"forge/server/phase"
)

func autopilotEventsTestTask(t *testing.T, d *DB) int64 {
	t.Helper()
	h := fnv.New32a()
	_, _ = h.Write([]byte(t.Name()))
	taskID := int64(900000000 + h.Sum32()%100000000)
	wipeAutopilotEvents(t, d, taskID)
	t.Cleanup(func() { d.Close() })
	t.Cleanup(func() { wipeAutopilotEvents(t, d, taskID) })
	return taskID
}

func TestAutopilotAppendCreatesRedactedTransactionalOutboxEvent(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := autopilotEventsTestTask(t, d)
	if err := d.Append(autopilot.Event{TaskID: taskID, Cycle: 1, Phase: phase.PhaseRecon, Action: "advance", Detail: "api_key=super-secret-value", OK: true}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListTaskEventOutbox(taskID, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("outbox = %#v, %v", events, err)
	}
	if events[0].Kind != "autopilot" || strings.Contains(string(events[0].Payload), "super-secret-value") {
		t.Fatalf("unsafe autopilot outbox event: %#v", events[0])
	}
}

func wipeAutopilotEvents(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup autopilot_events: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM task_event_outbox WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup task event outbox: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM task_event_mirror_checkpoints WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup task event checkpoint: %v", err)
	}
}

func TestAutopilotEventsAppendListOrdering(t *testing.T) {
	d, _, _ := testSetup(t)
	taskID := autopilotEventsTestTask(t, d)

	base := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	inputs := []autopilot.Event{
		{At: base, TaskID: taskID, Cycle: 1, Phase: phase.PhaseScope, Action: "advance", Detail: "e1", OK: true},
		{At: base.Add(time.Second), TaskID: taskID, Cycle: 2, Phase: phase.PhaseRecon, Action: "phase_failed", Detail: "boom", OK: false},
		{At: base.Add(2 * time.Second), TaskID: taskID, Cycle: 3, Phase: phase.PhaseRecon, Action: "blocked", Detail: "circuit breaker", OK: false},
	}
	for _, ev := range inputs {
		if err := d.Append(ev); err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.List(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(inputs) {
		t.Fatalf("events = %d, want %d", len(got), len(inputs))
	}
	for i := range inputs {
		if got[i].Action != inputs[i].Action || got[i].Cycle != inputs[i].Cycle ||
			got[i].Phase != inputs[i].Phase || got[i].Detail != inputs[i].Detail ||
			got[i].OK != inputs[i].OK || !got[i].At.Equal(inputs[i].At) {
			t.Fatalf("event %d = %#v, want %#v", i, got[i], inputs[i])
		}
	}

	limited, err := d.List(taskID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 {
		t.Fatalf("limited events = %d, want 2", len(limited))
	}
	wantActions := []string{"phase_failed", "blocked"}
	gotActions := []string{limited[0].Action, limited[1].Action}
	if !reflect.DeepEqual(gotActions, wantActions) {
		t.Fatalf("limited actions = %v, want %v (most recent, chronological)", gotActions, wantActions)
	}
}
