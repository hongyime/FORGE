package server

import (
	"context"
	"errors"
	"testing"

	"forge/agent"
	"forge/db"
)

func TestPlannerProjectionWatermarkDegradesThenCommitsOnRetry(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Projection retry", "projection-retry.example.test")
	e := NewEngine(m)
	e.ruleSet = nil
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string, []agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		return false, "", errors.New("provider unavailable")
	}

	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	degraded, err := task.Store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if degraded.State != "degraded" || degraded.Reason != db.ProjectionReasonPlannerError || degraded.Committed >= degraded.Desired {
		t.Fatalf("after failed planner projection=%+v", degraded)
	}

	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string, []agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		return false, "", nil
	}
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "retry")
	recovered, err := task.Store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != "healthy" || recovered.Reason != "" || recovered.Committed != recovered.Desired {
		t.Fatalf("after successful planner projection=%+v", recovered)
	}
}

func TestPlannerProjectionWatermarkStaysPendingAfterCancellation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Projection cancellation", "projection-cancel.example.test")
	e := NewEngine(m)
	e.ruleSet = nil
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string, []agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		e.cancelExec(task.ID, context.Canceled)
		return false, "", nil
	}

	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	watermark, err := task.Store.ProjectionWatermarks()
	if err != nil {
		t.Fatal(err)
	}
	if watermark.Committed >= watermark.Desired {
		t.Fatalf("cancelled planner committed projection=%+v", watermark)
	}
}
