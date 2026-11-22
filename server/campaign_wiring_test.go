package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func campaignFeedFixture(t *testing.T) (*Server, *Manager, string) {
	t.Helper()
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(feedEnv, filepath.Join(t.TempDir(), "targets.txt"))
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "3000")
	t.Setenv(campaignMaxActiveEnv, "2")
	t.Setenv(feedSeedEnv, filepath.Join(t.TempDir(), "no-seed"))
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1 OR key LIKE $2`, campaignSchedStateKey, providerBreakerKeyPrefix+"%")
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1 OR key LIKE $2`, campaignSchedStateKey, providerBreakerKeyPrefix+"%")
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkers)
	})
	return s, m, targetFeedPath()
}

func TestFeedCampaignAdmissionPerTarget(t *testing.T) {
	s, m, feedPath := campaignFeedFixture(t)
	var body strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&body, "admit-%d-%d.example.com\n", time.Now().UnixNano(), i)
	}
	if err := os.WriteFile(feedPath, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	n := s.processFeedOnce(feedPath)
	created := processedCreatedIDs(t, feedPath)
	if n > 2 || len(created) > 2 {
		t.Fatalf("processed=%d created=%d, want at most the active-target cap of 2", n, len(created))
	}
	if remaining, _ := feedTargetLines(t, feedPath); remaining < 8 {
		t.Fatalf("remaining target lines = %d, want the unprocessed remainder", remaining)
	}
	active, slots, limit, budget := m.campaignSchedulerSnapshot()
	if active > limit || slots > budget {
		t.Fatalf("active=%d/%d slots=%d/%d exceeded", active, limit, slots, budget)
	}
	cleanupTasks(t, m, processedTaskIDs(t, created))
}

func TestCampaignStartJitterOnRealPath(t *testing.T) {
	s, m, feedPath := campaignFeedFixture(t)
	if err := os.WriteFile(feedPath, []byte(fmt.Sprintf("jitter-%d.example.com\n", time.Now().UnixNano())), 0o600); err != nil {
		t.Fatal(err)
	}
	var captured time.Duration
	s.campaignStartFn = func(_ *Task, delay time.Duration) { captured = delay }
	fetched := s.processFeedOnce(feedPath)
	if fetched != 1 {
		t.Fatalf("processed=%d, want 1", fetched)
	}
	min, max := campaignStartDelayBounds()
	if captured < min || captured > max {
		t.Fatalf("start delay = %v, want within %v..%v", captured, min, max)
	}
	cleanupTasks(t, m, processedTaskIDs(t, processedCreatedIDs(t, feedPath)))
}

func TestFeedTickDoesNotConsumeCampaignStartBurst(t *testing.T) {
	s, _, feedPath := campaignFeedFixture(t)
	if err := os.WriteFile(feedPath, []byte(fmt.Sprintf("burst-%d.example.com\n", time.Now().UnixNano())), 0o600); err != nil {
		t.Fatal(err)
	}
	s.egressProbeFn = func(context.Context, string) (string, error) { return "203.0.113.10", nil }
	s.campaignStartFn = func(*Task, time.Duration) {}
	s.campaignTiming = newCampaignTiming()

	s.feedTick(feedPath)
	t.Cleanup(func() { cleanupTasks(t, s.m, processedTaskIDs(t, processedCreatedIDs(t, feedPath))) })

	if s.campaignTiming.count != 0 {
		t.Fatalf("feed tick consumed %d campaign start burst token(s)", s.campaignTiming.count)
	}
}

func TestCampaignTelemetryRowOnRealStart(t *testing.T) {
	s, m, feedPath := campaignFeedFixture(t)
	target := fmt.Sprintf("telemetry-real-%d.example.com", time.Now().UnixNano())
	if err := os.WriteFile(feedPath, []byte(target+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.campaignStartFn = func(*Task, time.Duration) {}
	s.processFeedOnce(feedPath)
	ids := processedTaskIDs(t, processedCreatedIDs(t, feedPath))
	if len(ids) != 1 {
		t.Fatalf("created tasks = %d, want 1", len(ids))
	}
	var raw string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action=$2 ORDER BY id DESC LIMIT 1`, ids[0], campaignTelemetryAction).Scan(&raw); err != nil {
		t.Fatalf("telemetry row missing: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["target_key"] != discoveryMetricKey(target) {
		t.Fatalf("target_key = %v, want the hashed target", payload["target_key"])
	}
	for _, field := range []string{"queue_time_ms", "active_targets", "leased_slots", "requested_cap", "effective_cap", "delay_ms", "provider_pressure", "exit_status"} {
		if _, ok := payload[field]; !ok {
			t.Fatalf("telemetry row missing %q: %s", field, raw)
		}
	}
	if strings.Contains(raw, target) {
		t.Fatalf("telemetry leaked the raw target: %s", raw)
	}
	cleanupTasks(t, m, ids)
}
