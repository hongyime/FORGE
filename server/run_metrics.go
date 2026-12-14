package server

import (
	"strings"
	"sync"

	"forge/db"
)

// runMetricsStore is the bounded in-process metrics set (O2). Keys are a
// fixed allowlist built at construction; unknown keys (which is where raw
// run IDs, targets, or error text would land) are dropped, so cardinality
// stays constant no matter what values callers pass.
type runMetricsStore struct {
	mu       sync.Mutex
	counters map[string]int64
}

func newRunMetricsStore() *runMetricsStore {
	m := &runMetricsStore{counters: map[string]int64{}}
	for _, o := range []string{"succeeded", "failed", "promoted", "no_op", "quarantined", "skipped", "cancelled", "planner_disabled", "completed", "blocked", "expired"} {
		m.counters["run_terminal:"+o] = 0
	}
	for _, o := range []string{"claimed", "fetched", "validated", "promoted", "no_op", "quarantined", "failed", "skipped"} {
		m.counters["sync_outcome:"+o] = 0
	}
	for _, s := range []string{"completed", "skipped", "blocked", "failed", "cancelled", "expired"} {
		m.counters["phase_terminal:"+s] = 0
	}
	for _, d := range []string{"matched", "denied", "miss"} {
		m.counters["rule_disposition:"+d] = 0
	}
	for _, k := range []string{"planner_reserved", "planner_settled", "planner_disabled", "telemetry_degraded"} {
		m.counters[k] = 0
	}
	return m
}

var globalRunMetrics = newRunMetricsStore()

// incRunMetric increments one allowlisted counter; unknown keys are ignored.
func incRunMetric(key string) {
	globalRunMetrics.Inc(key)
}

func (m *runMetricsStore) Inc(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.counters[key]; ok {
		m.counters[key]++
	}
}

func (m *runMetricsStore) Snapshot() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.counters))
	for k, v := range m.counters {
		out[k] = v
	}
	return out
}

// denominatorReport is the honest P1/P2 reliability math (O2): every rate
// carries its window, counts, and an explicit unknown status when the
// window has no terminal evidence. Missing data is never a percentage.
type denominatorReport struct {
	WindowStart     string           `json:"window_start"`
	WindowEnd       string           `json:"window_end"`
	SyncCounts      map[string]int64 `json:"sync_counts"`
	SyncSuccess     int64            `json:"sync_success"` // promoted|no_op
	SyncFailures    int64            `json:"sync_failures"`
	SyncSkipped     int64            `json:"sync_skipped"`
	SyncRate        *float64         `json:"sync_rate_per_cron,omitempty"`
	PhaseCounts     map[string]int64 `json:"phase_counts"`
	PhaseCompleted  int64            `json:"phase_completed"`
	PhaseIncomplete int64            `json:"phase_incomplete"`
	PhaseRate       *float64         `json:"phase_completion_rate,omitempty"`
	Status          string           `json:"status"` // ok|unknown
}

func computeDenominators(syncCounts, phaseCounts db.OutcomeCounts) denominatorReport {
	r := denominatorReport{
		SyncCounts:  syncCounts.Counts,
		PhaseCounts: phaseCounts.Counts,
		Status:      "unknown",
	}
	if r.SyncCounts == nil {
		r.SyncCounts = map[string]int64{}
	}
	if r.PhaseCounts == nil {
		r.PhaseCounts = map[string]int64{}
	}
	r.SyncSuccess = syncCounts.Counts["promoted"] + syncCounts.Counts["no_op"]
	r.SyncFailures = syncCounts.Counts["quarantined"] + syncCounts.Counts["failed"]
	r.SyncSkipped = syncCounts.Counts["skipped"]
	syncDenom := r.SyncSuccess + r.SyncFailures
	if syncDenom > 0 {
		rate := float64(r.SyncSuccess) / float64(syncDenom)
		r.SyncRate = &rate
	}
	r.PhaseCompleted = phaseCounts.Counts["completed"]
	r.PhaseIncomplete = phaseCounts.Counts["running"]
	phaseDenom := phaseCounts.Total - r.PhaseIncomplete
	if phaseDenom > 0 {
		rate := float64(r.PhaseCompleted) / float64(phaseDenom)
		r.PhaseRate = &rate
	}
	if syncDenom > 0 && phaseDenom > 0 {
		r.Status = "ok"
	}
	return r
}

// ValidateRunCompleteness is the deterministic O1 completeness check: it
// names every missing mandatory transition instead of silently counting a
// partial run as healthy. kind is the run kind (sync|ladder|free_text);
// an unknown kind only requires the universal started+single-terminal shape.
func ValidateRunCompleteness(kind string, events []db.RunEvent) (bool, []string) {
	var missing []string
	seen := map[db.RunEventType]int{}
	for _, e := range events {
		seen[e.Type]++
	}
	if seen[db.RunEventStarted] == 0 {
		missing = append(missing, "run_started")
	}
	if len(events) > 0 && events[0].Type != db.RunEventStarted {
		missing = appendUnique(missing, "run_started_first")
	}
	if seen[db.RunEventTerminal] == 0 {
		missing = append(missing, "run_terminal")
	}
	if seen[db.RunEventTerminal] > 1 {
		missing = append(missing, "single_terminal_event")
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sync":
		if seen[db.RunEventSyncClaimed] == 0 {
			missing = append(missing, "sync_claimed")
		}
	case "ladder":
		if seen[db.RunEventPhaseEntered] == 0 {
			missing = append(missing, "phase_entered")
		}
		if seen[db.RunEventPhaseTerminal] == 0 {
			missing = append(missing, "phase_terminal")
		}
		if seen[db.RunEventReportTerminal] == 0 {
			missing = append(missing, "report_terminal")
		}
	case "free_text":
		if seen[db.RunEventRuleDecided] == 0 {
			missing = append(missing, "rule_decided")
		}
	}
	return len(missing) == 0, missing
}

