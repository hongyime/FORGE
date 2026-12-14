package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"forge/db"
)

func TestRunMetricsCardinalityConstant(t *testing.T) {
	m := newRunMetricsStore()
	before := len(m.Snapshot())
	for i := 0; i < 1000; i++ {
		m.Inc(fmt.Sprintf("run_terminal:run_%d", i))
		m.Inc(fmt.Sprintf("sync_outcome:https://synthetic-%d.example", i))
		m.Inc("phase_terminal:target-" + fmt.Sprint(i))
	}
	snap := m.Snapshot()
	if len(snap) != before {
		t.Fatalf("series count grew: %d -> %d", before, len(snap))
	}
	for k := range snap {
		for i := 0; i < 1000; i += 499 {
			if strings.Contains(k, fmt.Sprint(i)) && strings.Contains(k, "run_") {
				t.Fatalf("high-cardinality key leaked: %s", k)
			}
		}
	}
	m.Inc("planner_reserved")
	if m.Snapshot()["planner_reserved"] != 1 {
		t.Fatal("allowlisted counter not incremented")
	}
}

func TestComputeDenominatorsExact(t *testing.T) {
	sync := db.OutcomeCounts{Counts: map[string]int64{"promoted": 6, "no_op": 2, "quarantined": 1, "failed": 1, "skipped": 3, "validated": 4}, Total: 17}
	phase := db.OutcomeCounts{Counts: map[string]int64{"completed": 8, "blocked": 1, "failed": 1, "running": 2}, Total: 12}
	r := computeDenominators(sync, phase)
	if r.SyncSuccess != 8 || r.SyncFailures != 2 || r.SyncSkipped != 3 {
		t.Fatalf("sync = %+v", r)
	}
	if r.SyncRate == nil || *r.SyncRate < 0.799 || *r.SyncRate > 0.801 {
		t.Fatalf("sync rate = %v, want 0.8", r.SyncRate)
	}
	if r.PhaseCompleted != 8 || r.PhaseIncomplete != 2 {
		t.Fatalf("phase = %+v", r)
	}
	if r.PhaseRate == nil || *r.PhaseRate < 0.799 || *r.PhaseRate > 0.801 {
		t.Fatalf("phase rate = %v, want 0.8", r.PhaseRate)
	}
	if r.Status != "ok" {
		t.Fatalf("status = %q, want ok", r.Status)
	}

	empty := computeDenominators(db.OutcomeCounts{}, db.OutcomeCounts{})
	if empty.Status != "unknown" || empty.SyncRate != nil || empty.PhaseRate != nil {
		t.Fatalf("empty window must stay unknown: %+v", empty)
	}
}

func ev(typ db.RunEventType) db.RunEvent { return db.RunEvent{Type: typ} }

func TestValidateRunCompleteness(t *testing.T) {
	syncOK := []db.RunEvent{ev(db.RunEventStarted), ev(db.RunEventSyncClaimed), ev(db.RunEventBundlePromoted), ev(db.RunEventTerminal)}
	if ok, missing := ValidateRunCompleteness("sync", syncOK); !ok {
		t.Fatalf("sync complete flagged missing %v", missing)
	}
	if ok, missing := ValidateRunCompleteness("sync", []db.RunEvent{ev(db.RunEventStarted), ev(db.RunEventTerminal)}); ok || len(missing) == 0 {
		t.Fatalf("sync missing claimed not flagged: %v", missing)
	}
	ladderOK := []db.RunEvent{ev(db.RunEventStarted), ev(db.RunEventPhaseEntered), ev(db.RunEventPhaseTerminal), ev(db.RunEventReportTerminal), ev(db.RunEventTerminal)}
	if ok, missing := ValidateRunCompleteness("ladder", ladderOK); !ok {
		t.Fatalf("ladder complete flagged missing %v", missing)
	}
	if ok, _ := ValidateRunCompleteness("ladder", []db.RunEvent{ev(db.RunEventStarted), ev(db.RunEventPhaseEntered), ev(db.RunEventTerminal)}); ok {
		t.Fatal("ladder without phase_terminal/report_terminal counted healthy")
	}
	ftOK := []db.RunEvent{ev(db.RunEventStarted), ev(db.RunEventRuleDecided), ev(db.RunEventTerminal)}
	if ok, missing := ValidateRunCompleteness("free_text", ftOK); !ok {
		t.Fatalf("free_text complete flagged missing %v", missing)
	}
	dup := append(append([]db.RunEvent{}, syncOK...), ev(db.RunEventTerminal))
	if ok, missing := ValidateRunCompleteness("sync", dup); ok {
		t.Fatalf("duplicate terminal counted healthy: %v", missing)
	}
	if ok, _ := ValidateRunCompleteness("sync", nil); ok {
		t.Fatal("empty timeline counted healthy")
	}
}

func TestObservationTemplateFields(t *testing.T) {
	raw, err := os.ReadFile("../.omo/qa/run-contract/observation-template.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"window_start", "window_end", "build_sha", "inside_compose_network_probe_command", "sample_interval_s", "expected_jobs", "environmental_exclusions", "sync_success", "phase_completed", "unknown"} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("observation template missing field %q", field)
		}
	}
}
