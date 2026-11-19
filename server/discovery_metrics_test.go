package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryMetricsRecordHashed(t *testing.T) {
	root := uniqueLeaseTarget("metrics-root")
	_, m, taskID, _ := feedClassFixture(t, root)
	target := fmt.Sprintf("candidate-%d.example.org", time.Now().UnixNano())
	if err := m.recordDiscoveryMetric(taskID, "nvd", target, "candidate"); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id DESC LIMIT 1`, taskID, discoveryMetricsAction).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, target) {
		t.Fatalf("details_json leaked the raw target: %s", raw)
	}
	if !strings.Contains(raw, discoveryMetricKey(target)) {
		t.Fatalf("details_json = %s, want the hashed key", raw)
	}
	t.Logf("details_json=%s", raw)
}

func TestConversionMetricZeroWithoutEngagement(t *testing.T) {
	root := uniqueLeaseTarget("metrics-zero")
	_, m, _, _ := feedClassFixture(t, root)
	kind := fmt.Sprintf("metrics-empty-%d", time.Now().UnixNano())
	metrics, err := m.discoveryMetricsForKind(kind, 7)
	if err != nil {
		t.Fatal(err)
	}
	if metrics.Candidates != 0 || metrics.Engaged != 0 || metrics.Conversion != 0 {
		t.Fatalf("metrics = %+v, want a zero conversion with no leases", metrics)
	}
}

func TestMetricsKeysNeverRawAcrossAllSources(t *testing.T) {
	root := uniqueLeaseTarget("metrics-sweep")
	_, m, taskID, _ := feedClassFixture(t, root)
	target := fmt.Sprintf("sweep-%d.example.org", time.Now().UnixNano())
	sources := []string{
		"nvd", "kev", "epss", "rss", "urlscan", "nuclei-templates", "cloud-discovery", "rediscovery",
	}
	for _, source := range sources {
		if err := m.recordDiscoveryMetric(taskID, source, target, "candidate"); err != nil {
			t.Fatalf("%s: %v", source, err)
		}
	}
	rows, err := m.pg.Query(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id DESC LIMIT $3`, taskID, discoveryMetricsAction, len(sources))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(raw, target) {
			t.Fatalf("a source leaked the raw target: %s", raw)
		}
		if !strings.Contains(raw, discoveryMetricKey(target)) {
			t.Fatalf("missing hashed key in %s", raw)
		}
		seen++
	}
	if seen != len(sources) {
		t.Fatalf("metric rows = %d, want %d", seen, len(sources))
	}
}

func TestDiscoveryMetricsRecordedFromRealFeedAdmission(t *testing.T) {
	s, m, feedPath := campaignFeedFixture(t)
	target := fmt.Sprintf("metrics-admit-%d.example.com", time.Now().UnixNano())
	if err := os.WriteFile(feedPath, []byte(target+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.campaignStartFn = func(*Task, time.Duration) {}
	if n := s.processFeedOnce(feedPath); n != 1 {
		t.Fatalf("processFeedOnce = %d, want 1", n)
	}
	ids := processedTaskIDs(t, processedCreatedIDs(t, feedPath))
	if len(ids) != 1 {
		t.Fatalf("created tasks = %d, want 1", len(ids))
	}
	var raw string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id DESC LIMIT 1`, ids[0], discoveryMetricsAction).Scan(&raw); err != nil {
		t.Fatalf("discovery metric row missing: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["target_key"] != discoveryMetricKey(target) {
		t.Fatalf("target_key = %v, want the hashed target", payload["target_key"])
	}
	if payload["source"] != "feed" || payload["status"] != "promoted" {
		t.Fatalf("metric payload = %v, want feed/promoted", payload)
	}
	if strings.Contains(raw, target) {
		t.Fatalf("discovery metric leaked the raw target: %s", raw)
	}
	cleanupTasks(t, m, ids)
}

func TestTelemetryIncludesDiscoveryConversion(t *testing.T) {
	m, taskID := telemetryFixture(t)
	board, err := m.campaignTelemetryScoreboard()
	if err != nil {
		t.Fatal(err)
	}
	if board.DiscoveryConversion.WindowDays != discoveryMetricsDays {
		t.Fatalf("window_days = %d, want %d", board.DiscoveryConversion.WindowDays, discoveryMetricsDays)
	}
	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.campaignTelemetryEndpoint(rec, httptest.NewRequest("GET", "/api/system/campaign/telemetry", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	raw, ok := out["discovery_conversion"].(map[string]any)
	if !ok {
		t.Fatalf("telemetry response missing discovery_conversion: %s", rec.Body.String())
	}
	if raw["window_days"] != float64(discoveryMetricsDays) {
		t.Fatalf("discovery_conversion = %v", raw)
	}
	_ = taskID
}
