package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func egressFixture(t *testing.T) (*Server, *Manager, int64) {
	t.Helper()
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("egress gate", fmt.Sprintf("egress-%d.test", time.Now().UnixNano()), nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return s, m, taskID
}

func egressActivities(t *testing.T, m *Manager, taskID int64) []map[string]any {
	t.Helper()
	task, ok := m.Task(fmt.Sprint(taskID))
	if !ok || task.Store == nil {
		return nil
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, act := range acts {
		if !strings.HasPrefix(act.Kind, "egress_") {
			continue
		}
		var meta map[string]any
		if json.Unmarshal(act.Metadata, &meta) == nil {
			meta["activity_kind"] = act.Kind
			out = append(out, meta)
		}
	}
	return out
}

func TestEgressGateEnforceRequiresProxyOrTunnelAttestation(t *testing.T) {
	s, m, taskID := egressFixture(t)
	const direct = "203.0.113.10"
	s.egressProbeFn = func(context.Context, string) (string, error) { return direct, nil }
	t.Setenv(egressGateEnv, "enforce")
	t.Setenv(egressBaselineEnv, "")
	t.Setenv(egressTunnelOKEnv, "")
	t.Setenv(egressAllowDirectEnv, "")

	ok, reason := s.egressGateCheck(context.Background())
	if ok || !strings.HasPrefix(reason, "egress_not_verified") {
		t.Fatalf("ok=%v reason=%q, want refusal without proxy/tunnel", ok, reason)
	}
	t.Setenv(egressTunnelOKEnv, "1")
	ok, reason = s.egressGateCheck(context.Background())
	if !ok || reason != "tunnel_ok" {
		t.Fatalf("ok=%v reason=%q, want the operator attestation to admit", ok, reason)
	}
	acts := egressActivities(t, m, taskID)
	found := false
	for _, meta := range acts {
		if meta["activity_kind"] == egressKindTunnelOK {
			found = true
			if meta["ip_hash"] != discoveryMetricKey(direct) {
				t.Fatalf("attestation hash = %v", meta["ip_hash"])
			}
		}
	}
	if !found {
		t.Fatalf("no egress_tunnel_ok activity: %v", acts)
	}
}

func TestEgressGateWarnContinuesWithRecord(t *testing.T) {
	s, m, taskID := egressFixture(t)
	const direct = "198.51.100.22"
	s.egressProbeFn = func(context.Context, string) (string, error) { return direct, nil }
	t.Setenv(egressGateEnv, "warn")
	t.Setenv(egressBaselineEnv, "")

	ok, reason := s.egressGateCheck(context.Background())
	if !ok || reason != "warn_mode" {
		t.Fatalf("ok=%v reason=%q, want warn to continue", ok, reason)
	}
	acts := egressActivities(t, m, taskID)
	if len(acts) == 0 || acts[len(acts)-1]["ip_hash"] != discoveryMetricKey(direct) {
		t.Fatalf("activities = %v, want the hashed IP", acts)
	}
	for _, meta := range acts {
		raw, _ := json.Marshal(meta)
		if strings.Contains(string(raw), direct) {
			t.Fatalf("activity leaked the raw IP: %s", raw)
		}
	}
}

func TestEgressGateRefusesOnBaselineMatch(t *testing.T) {
	s, _, _ := egressFixture(t)
	const direct = "192.0.2.44"
	s.egressProbeFn = func(context.Context, string) (string, error) { return direct, nil }
	t.Setenv(egressGateEnv, "enforce")
	t.Setenv(egressBaselineEnv, direct)
	t.Setenv(egressTunnelOKEnv, "1")

	ok, reason := s.egressGateCheck(context.Background())
	if ok || !strings.HasPrefix(reason, "residential_baseline_match") {
		t.Fatalf("ok=%v reason=%q, want a baseline-match refusal even with tunnel attestation", ok, reason)
	}
}

func TestEgressGateDetectsIneffectiveProxy(t *testing.T) {
	s, m, _ := egressFixture(t)
	const direct = "203.0.113.77"
	if err := m.SetGlobalProxy("http://127.0.0.1:65535"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetGlobalProxy("") })
	s.egressProbeFn = func(context.Context, string) (string, error) { return direct, nil }
	t.Setenv(egressGateEnv, "enforce")
	t.Setenv(egressBaselineEnv, "")

	ok, reason := s.egressGateCheck(context.Background())
	if !ok || reason != "proxy_not_effective" {
		t.Fatalf("ok=%v reason=%q, want a warn-and-continue for an ineffective proxy", ok, reason)
	}
}

func TestEgressGateOffSkipsProbe(t *testing.T) {
	s, _, _ := egressFixture(t)
	called := false
	s.egressProbeFn = func(context.Context, string) (string, error) {
		called = true
		return "203.0.113.1", nil
	}
	t.Setenv(egressGateEnv, "off")
	ok, reason := s.egressGateCheck(context.Background())
	if !ok || reason != "skipped" {
		t.Fatalf("ok=%v reason=%q, want off to skip", ok, reason)
	}
	if called {
		t.Fatal("off mode ran the egress probe")
	}
}

func TestEgressGateDefaultWarnProbeFailureContinues(t *testing.T) {
	s, m, taskID := egressFixture(t)
	t.Setenv(egressGateEnv, "")
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, egressGateSetting); err != nil {
		t.Fatal(err)
	}
	s.egressProbeFn = func(context.Context, string) (string, error) {
		return "", fmt.Errorf("offline")
	}
	ok, reason := s.egressGateCheck(context.Background())
	if !ok || reason != "direct_probe_failed" {
		t.Fatalf("ok=%v reason=%q, want default warn to continue after a probe failure", ok, reason)
	}
	acts := egressActivities(t, m, taskID)
	if len(acts) == 0 || acts[len(acts)-1]["activity_kind"] != egressKindWarn || acts[len(acts)-1]["ip_hash"] != "unavailable" {
		t.Fatalf("activities = %v, want an egress_warn with the unavailable marker", acts)
	}
}

func TestEgressGateEnforceRefusalHasRemediation(t *testing.T) {
	s, m, taskID := egressFixture(t)
	const direct = "203.0.113.88"
	s.egressProbeFn = func(context.Context, string) (string, error) { return direct, nil }
	t.Setenv(egressGateEnv, "enforce")
	t.Setenv(egressBaselineEnv, "")
	t.Setenv(egressTunnelOKEnv, "")
	t.Setenv(egressAllowDirectEnv, "")

	ok, reason := s.egressGateCheck(context.Background())
	if ok {
		t.Fatal("enforce refusal admitted without a proxy or tunnel attestation")
	}
	for _, want := range []string{"FORGE_EGRESS_TUNNEL_OK=1", "FORGE_EGRESS_RESIDENTIAL_BASELINE", "FORGE_EGRESS_ALLOW_DIRECT=1", "baseline match"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("refusal reason %q missing %q", reason, want)
		}
	}
	acts := egressActivities(t, m, taskID)
	found := false
	for _, meta := range acts {
		if meta["activity_kind"] != egressKindRefused {
			continue
		}
		found = true
		row, _ := json.Marshal(meta)
		for _, want := range []string{"FORGE_EGRESS_TUNNEL_OK=1", "FORGE_EGRESS_RESIDENTIAL_BASELINE"} {
			if !strings.Contains(string(row), want) {
				t.Fatalf("refusal row missing remediation %q: %s", want, row)
			}
		}
		if strings.Contains(string(row), direct) {
			t.Fatalf("refusal row leaked the raw IP: %s", row)
		}
		if meta["ip_hash"] != "" && meta["ip_hash"] != discoveryMetricKey(direct) {
			t.Fatalf("refusal row ip_hash = %v, want the hashed IP", meta["ip_hash"])
		}
	}
	if !found {
		t.Fatalf("no egress_refused activity: %v", acts)
	}
}
