package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"forge/agent"
	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

func typedTerminalDecisions(t *testing.T, task *Task) []map[string]any {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	var out []map[string]any
	for _, a := range acts {
		var meta map[string]any
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta["decision_source"] == "recipe" && meta["recipe_status"] == "terminal" {
			out = append(out, meta)
		}
	}
	return out
}

// typedTerminalReportRunner exercises the real report phase while the other
// deterministic phases only record their completion, so the ladder finishes
// without any tool or LLM dependency.
type typedTerminalReportRunner struct {
	s *Server
	t *Task
}

func (r typedTerminalReportRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	if p == phase.PhaseReport {
		return r.s.runTypedReport(ctx, r.t, "ip")
	}
	return []string{p.String()}, nil
}

func TestTypedLadderTerminatesWithoutLLM(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.91")
	defer cleanup()
	s.engine.llmBudgetFn = func() int { return 0 }

	s.phaseRunnerFn = func(t *Task, _ string) autopilot.Runner {
		return typedTerminalReportRunner{s: s, t: t}
	}
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("phase rows = %d, want 7", len(rows))
	}
	for i, row := range rows {
		if row.Phase != phase.Phase(i) || row.Status != phase.Done {
			t.Fatalf("row %d = %s/%s, want %s/done", i, row.Phase, row.Status, phase.Phase(i))
		}
	}
	reportPath := filepath.Join(s.m.dir, "tasks", task.ID, "report.md")
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatalf("final report artifact missing: %v", err)
	}
	if status := s.m.TaskStatus(task.ID); status != "done" {
		t.Fatalf("status = %q, want done", status)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("planner started without a usable LLM")
	}
	terminals := typedTerminalDecisions(t, task)
	if len(terminals) != 1 {
		t.Fatalf("terminal decisions = %v, want exactly 1", terminals)
	}
	if terminals[0]["reason"] != ladderCampaignExhaustedReason || terminals[0]["llm_calls"] != float64(0) {
		t.Fatalf("terminal decision = %v", terminals[0])
	}
	if terminals[0]["report_md"] != reportPath {
		t.Fatalf("terminal decision report_md = %v, want %s", terminals[0]["report_md"], reportPath)
	}
	if intents := typedHandoffIntents(t, task); len(intents) != 0 {
		t.Fatalf("handoff intents = %d, want 0; the planner is not the loop closure", len(intents))
	}
	t.Logf("phases=%d report=%s status=%s llm_calls=%d terminal=%v", len(rows), reportPath, s.m.TaskStatus(task.ID), s.engine.TotalLLMCalls(task.ID), terminals[0])
}

func TestPlannerRuntimeErrorTerminatesTask(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.92")
	defer cleanup()
	seedTypedPhasesThrough(t, s.m, taskID, phase.PhaseReport)
	s.engine.ruleSet = nil
	s.engine.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		return false, "", errors.New("provider unreachable")
	}

	s.engine.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if status := s.m.TaskStatus(task.ID); status != "done" {
		t.Fatalf("status = %q, want done after a planner runtime error", status)
	}
	terminals := typedTerminalDecisions(t, task)
	if len(terminals) != 1 {
		t.Fatalf("terminal decisions = %v, want exactly 1", terminals)
	}
	want := "planner failed: provider unreachable; deterministic report is final"
	if terminals[0]["reason"] != want || terminals[0]["planner_started"] != true {
		t.Fatalf("terminal decision = %v, want reason %q planner_started=true", terminals[0], want)
	}
	t.Logf("status=%s terminal=%v", s.m.TaskStatus(task.ID), terminals[0])
}
