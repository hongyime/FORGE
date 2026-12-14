package server

import (
	"context"
	"log"
	"strconv"
	"time"

	"forge/db"
)

func (e *Engine) plannerPG() *db.DB {
	if e == nil || e.m == nil {
		return nil
	}
	return e.m.PG()
}

// beginPlannerReservation opens the free-text run for one planner round and
// reserves exactly one planner unit before any model call (H3). It returns
// proceed=false when the reservation state forbids a second invocation
// (already settled, expired, or budget zero recorded as planner_disabled).
// Telemetry/reservation storage failure is fail-open for execution (I7): the
// degraded signal is logged and the planner round proceeds unreserved.
func (e *Engine) beginPlannerReservation(ctx context.Context, t *Task) (string, bool) {
	pg := e.plannerPG()
	if pg == nil || t == nil {
		return "", true
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return "", true
	}
	run, err := pg.CreateRun(ctx, &db.Run{Kind: db.RunKindFreeText, TaskID: &taskID})
	if err != nil {
		log.Printf("[planner-reservation] task %s create run: %v (proceeding unreserved)", t.ID, err)
		return "", true
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventStarted, Actor: "planner", IdempotencyKey: "started"})
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventRuleDecided, Actor: "planner", Outcome: "miss", IdempotencyKey: "rule:miss",
		Payload: db.SafeEventPayload{Attributes: map[string]string{"ruleset_sha256": RulesetHash(e.ruleSet)}}})
	res, err := pg.ReservePlanner(ctx, run.ID, "planner", e.llmBudgetLimit(), 5*time.Minute)
	if err != nil {
		incRunMetric("telemetry_degraded")
		log.Printf("[planner-reservation] task %s reserve: %v (proceeding unreserved)", t.ID, err)
		_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventTelemetryDegraded, Actor: "planner", Outcome: "reserve_failed", IdempotencyKey: "telemetry:reserve"})
		return run.ID, true
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventPlannerReserved, Actor: "planner", Outcome: res.State, IdempotencyKey: "planner:reserved",
		Payload: db.SafeEventPayload{Attributes: map[string]string{"state": res.State}, Counts: map[string]int64{"budget_limit": int64(res.BudgetLimit)}}})
	if res.State == "reserved" {
		incRunMetric("planner_reserved")
	}
	if res.State == "planner_disabled" {
		incRunMetric("planner_disabled")
	}
	if res.State != "reserved" {
		terminal := res.State
		_, _ = pg.AppendRunEvent(context.Background(), db.RunEvent{RunID: run.ID, Type: db.RunEventTerminal, Actor: "planner", Outcome: terminal, IdempotencyKey: "terminal"})
		return run.ID, false
	}
	return run.ID, true
}

// recordPlannerDisabled persists the budget-zero outcome as a planner_disabled
// reservation record (H3): no reservation is granted and no call starts.
func (e *Engine) recordPlannerDisabled(ctx context.Context, t *Task) {
	pg := e.plannerPG()
	if pg == nil || t == nil || e.llmBudgetLimit() != 0 {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	run, err := pg.CreateRun(ctx, &db.Run{Kind: db.RunKindFreeText, TaskID: &taskID})
	if err != nil {
		return
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventStarted, Actor: "planner", IdempotencyKey: "started"})
	res, err := pg.ReservePlanner(ctx, run.ID, "planner", 0, 0)
	if err != nil {
		return
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventPlannerReserved, Actor: "planner", Outcome: res.State, IdempotencyKey: "planner:reserved"})
	incRunMetric("planner_disabled")
	_, _ = pg.AppendRunEvent(context.Background(), db.RunEvent{RunID: run.ID, Type: db.RunEventTerminal, Actor: "planner", Outcome: "planner_disabled", IdempotencyKey: "terminal"})
}

// endPlannerReservation settles the round's reservation exactly once and
// closes the free-text run timeline (best-effort; never alters the outcome).
func (e *Engine) endPlannerReservation(ctx context.Context, runID, outcome string) {
	pg := e.plannerPG()
	if pg == nil || runID == "" {
		return
	}
	incRunMetric("planner_settled")
	if _, err := pg.SettlePlanner(ctx, runID, "planner", outcome); err != nil {
		log.Printf("[planner-reservation] run %s settle: %v", runID, err)
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventPlannerSettled, Actor: "planner", Outcome: outcome, IdempotencyKey: "planner:settled"})
	_, _ = pg.AppendRunEvent(context.Background(), db.RunEvent{RunID: runID, Type: db.RunEventTerminal, Actor: "planner", Outcome: outcome, IdempotencyKey: "terminal"})
}
