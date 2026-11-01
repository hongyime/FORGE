package server

import (
	"fmt"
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
