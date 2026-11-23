package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func telemetryFixture(t *testing.T) (*Manager, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "4")
	t.Setenv(campaignMaxActiveEnv, "2")
	task, err := m.CreateTask("campaign telemetry", "telemetry-task.test", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.Close()
	})
	return m, taskID
}

func TestPercentileUsesNearestRankForSmallSamples(t *testing.T) {
	values := []float64{100, 200}
	if got := percentile(values, 0.50); got != 100 {
		t.Fatalf("P50 = %v, want 100", got)
	}
	if got := percentile(values, 0.95); got != 200 {
		t.Fatalf("P95 = %v, want 200", got)
	}
}

func TestCampaignTelemetryRowWrittenOnStart(t *testing.T) {
	m, taskID := telemetryFixture(t)
	const raw = "start-secret-target.example"
	if err := m.recordCampaignStartTelemetry(taskID, campaignStartRecord{
		Target: raw, QueueTimeMS: 1200, ActiveTargets: 1, LeasedSlots: 3,
		RequestedCap: 2, EffectiveCap: 4, DelayMS: 15000,
		ProviderPressure: "normal", ExitStatus: "running",
	}); err != nil {
		t.Fatal(err)
	}
	var details string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id DESC LIMIT 1`, taskID, campaignTelemetryAction).Scan(&details); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"queue_time_ms", "active_targets", "leased_slots", "requested_cap", "effective_cap", "delay_ms", "provider_pressure", "exit_status"} {
		if !strings.Contains(details, field) {
			t.Fatalf("telemetry row missing %q: %s", field, details)
		}
	}
	if strings.Contains(details, raw) {
		t.Fatalf("telemetry row leaked the raw target: %s", details)
	}
	if !strings.Contains(details, discoveryMetricKey(raw)) {
		t.Fatalf("telemetry row missing the hashed target: %s", details)
	}
}

func TestTelemetryEndpointNoSecrets(t *testing.T) {
	m, taskID := telemetryFixture(t)
	const raw = "endpoint-secret-target.example"
	if err := m.recordCampaignStartTelemetry(taskID, campaignStartRecord{Target: raw, QueueTimeMS: 2500}); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.campaignTelemetryEndpoint(rec, httptest.NewRequest("GET", "/api/system/campaign/telemetry", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, raw) {
		t.Fatalf("telemetry endpoint leaked the raw target: %s", body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode telemetry: %v", err)
	}
	for _, field := range []string{"active_targets", "leased_slots", "pending_reservations", "stale_unowned_leases", "requested_cap", "effective_cap", "completed_per_hour", "queue_time_ms"} {
		if _, ok := out[field]; !ok {
			t.Fatalf("telemetry response missing %q: %s", field, body)
		}
	}
}

func TestTelemetryEndpointReportsStaleCacheOnQueryFailure(t *testing.T) {
	m, _ := telemetryFixture(t)
	s := &Server{m: m}
	first := httptest.NewRecorder()
	s.campaignTelemetryEndpoint(first, httptest.NewRequest(http.MethodGet, "/api/system/campaign/telemetry", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("initial telemetry = %d: %s", first.Code, first.Body.String())
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.campaignTelemetryEndpoint(rec, httptest.NewRequest(http.MethodGet, "/api/system/campaign/telemetry", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"stale":true`) || !strings.Contains(rec.Body.String(), `"last_known_at"`) {
		t.Fatalf("failed telemetry = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTelemetryLimitsNeverExceeded(t *testing.T) {
	m, taskID := telemetryFixture(t)
	var recorded []campaignStartRecord
	var admitted []string
	t.Cleanup(func() {
		for _, target := range admitted {
			m.campaignReleaseTarget(target)
		}
	})
	for i := 0; i < 5; i++ {
		target := campaignTestTarget("telemetry", i)
		ok, _ := m.campaignAdmitTarget(target, 1)
		if ok {
			admitted = append(admitted, target)
		}
		active, slots, limit, budget := m.campaignSchedulerSnapshot()
		rec := campaignStartRecord{
			Target: target, ActiveTargets: active, LeasedSlots: slots,
			RequestedCap: limit, EffectiveCap: budget, QueueTimeMS: int64(i * 100),
		}
		recorded = append(recorded, rec)
		if err := m.recordCampaignStartTelemetry(taskID, rec); err != nil {
			t.Fatal(err)
		}
		if !ok && active > limit {
			t.Fatalf("refused admission but active=%d > limit=%d", active, limit)
		}
	}
	rows, err := m.pg.Query(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id ASC`, taskID, campaignTelemetryAction)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var payload struct {
			Active int `json:"active_targets"`
			Slots  int `json:"leased_slots"`
			Limit  int `json:"requested_cap"`
			Budget int `json:"effective_cap"`
		}
		if json.Unmarshal([]byte(raw), &payload) != nil {
			continue
		}
		if payload.Active > payload.Limit || payload.Slots > payload.Budget {
			t.Fatalf("recorded limits exceeded: %s", raw)
		}
		seen++
	}
	if seen != len(recorded) {
		t.Fatalf("telemetry rows = %d, want %d", seen, len(recorded))
	}
	_ = time.Now
}
