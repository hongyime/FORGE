package server

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
)

func cloudDiscoveryFixture(t *testing.T) (*Server, *Manager, int64, string) {
	t.Helper()
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(feedEnv, filepath.Join(t.TempDir(), "targets.txt"))
	t.Setenv(campaignEnabledEnv, "")
	root := fmt.Sprintf("cloud-%d.test", time.Now().UnixNano())
	task, err := m.CreateTask("cloud discovery", root, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	if _, err := m.SetTaskStatusGuarded(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE kind=$1`, cloudDiscoveryKind)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	s.cloudDiscoveryTasksFn = func() ([]*db.Task, error) {
		return []*db.Task{{ID: taskID, Goal: root, Status: "done"}}, nil
	}
	return s, m, taskID, targetFeedPath()
}

func cloudActivities(t *testing.T, m *Manager, taskID int64) []map[string]any {
	t.Helper()
	task, ok := m.Task(fmt.Sprint(taskID))
	if !ok || task.Store == nil {
		return nil
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, act := range acts {
		if act.Kind != "cloud_discovery" {
			continue
		}
		var meta map[string]any
		if json.Unmarshal(act.Metadata, &meta) == nil {
			out = append(out, meta)
		}
	}
	return out
}

func TestCloudDiscoveryAddsConfirmedAccount(t *testing.T) {
	s, m, taskID, feedPath := cloudDiscoveryFixture(t)
	s.cloudDiscoveryProbeFn = func(_ context.Context, _ int64, provider string) (cloudProbeResult, error) {
		return cloudProbeResult{Provider: provider, AccountID: "123456789012", Evidence: "sts:GetCallerIdentity", Confirmed: true}, nil
	}
	if _, err := taskStoreFor(m, taskID).AddNode(db.KindFact, map[string]any{
		"kind": "cloud_capability", "source": "aws_capabilities", "account_id": "123456789012",
	}, 4, "confirmed", "aws_capabilities", nil); err != nil {
		t.Fatal(err)
	}

	added, err := s.cloudDiscoveryTick(context.Background())
	if err != nil || added != 1 {
		t.Fatalf("added=%d err=%v, want the confirmed account", added, err)
	}
	targets := feedTargetList(t, feedPath)
	if len(targets) != 1 || targets[0] != "123456789012" {
		t.Fatalf("feed targets = %v, want the confirmed account id", targets)
	}
	acts := cloudActivities(t, m, taskID)
	if len(acts) == 0 || acts[0]["status"] != "enqueued" || acts[0]["provider"] != "aws" {
		t.Fatalf("activities = %v, want an enqueued aws step", acts)
	}
}

func TestCloudDiscoveryIgnoresUnconfirmed(t *testing.T) {
	s, m, taskID, feedPath := cloudDiscoveryFixture(t)
	s.cloudDiscoveryProbeFn = func(_ context.Context, _ int64, provider string) (cloudProbeResult, error) {
		return cloudProbeResult{Provider: provider, Confirmed: false}, fmt.Errorf("probe timeout")
	}
	if _, err := taskStoreFor(m, taskID).AddNode(db.KindFact, map[string]any{
		"kind": "credential", "source": "aws_capabilities", "hint": "AKIA…ABCD",
	}, 4, "confirmed", "aws_capabilities", nil); err != nil {
		t.Fatal(err)
	}

	added, err := s.cloudDiscoveryTick(context.Background())
	if err != nil || added != 0 {
		t.Fatalf("added=%d err=%v, want no confirmed account", added, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("unconfirmed probe reached the feed: %v", targets)
	}
	acts := cloudActivities(t, m, taskID)
	if len(acts) == 0 || acts[0]["status"] != "unconfirmed" {
		t.Fatalf("activities = %v, want an unconfirmed step", acts)
	}
}

func TestCloudDiscoveryMaskedHintsOnly(t *testing.T) {
	s, m, taskID, feedPath := cloudDiscoveryFixture(t)
	const rawSecret = "AKIAIOSFODNN7EXAMPLE"
	if _, err := taskStoreFor(m, taskID).AddNode(db.KindFact, map[string]any{
		"kind": "credential", "source": "aws_capabilities", "hint": "AKIA…MPLE",
	}, 4, "confirmed", "aws_capabilities", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := taskStoreFor(m, taskID).AddNode(db.KindFact, map[string]any{
		"kind": "cloud_capability", "source": "aws_capabilities",
		"account_id": "210987654321", "principal": "arn:aws:iam::210987654321:user/op",
	}, 4, "confirmed", "aws_capabilities", nil); err != nil {
		t.Fatal(err)
	}

	added, err := s.cloudDiscoveryTick(context.Background())
	if err != nil || added != 1 {
		t.Fatalf("added=%d err=%v, want the fact-confirmed account", added, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 1 || targets[0] != "210987654321" {
		t.Fatalf("feed targets = %v", targets)
	}
	for _, meta := range cloudActivities(t, m, taskID) {
		raw, _ := json.Marshal(meta)
		if strings.Contains(string(raw), rawSecret) || strings.Contains(string(raw), "AKIA…MPLE") {
			t.Fatalf("activity leaked credential material: %s", raw)
		}
	}
	t.Logf("confirmed account enqueued with masked-hint-only evidence")
}

func taskStoreFor(m *Manager, taskID int64) *db.ExplorationStore {
	task, _ := m.Task(fmt.Sprint(taskID))
	return task.Store
}
