package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"forge/server/autopilot"
	"forge/server/phase"
)

// typedBlockedRunner fails on PhaseExploit, causing autopilot to block/halt the ladder.
type typedBlockedRunner struct{}

func (r typedBlockedRunner) RunPhase(_ context.Context, _ int64, p phase.Phase) ([]string, error) {
	if p == phase.PhaseExploit {
		return nil, errors.New("exploit payload execution failed")
	}
	return []string{p.String()}, nil
}

func TestTypedLadderBlockedFailure(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "203.0.113.93")
	defer cleanup()

	s.phaseRunnerFn = func(t *Task, _ string) autopilot.Runner {
		return typedBlockedRunner{}
	}
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles:              16,
		MaxConsecutiveFailures: 1, // Fail fast to block phase
		CycleInterval:          time.Nanosecond,
		Sleep:                  func(time.Duration) {},
	}

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	status := s.m.TaskStatus(task.ID)
	if status != "failed" {
		t.Fatalf("expected task status to be 'failed' on blocked ladder, got %q", status)
	}

	terminals := typedTerminalDecisions(t, task)
	if len(terminals) != 1 {
		t.Fatalf("expected 1 terminal decision, got %d (%v)", len(terminals), terminals)
	}
	if terminals[0]["reason"] != "ladder_blocked" || terminals[0]["task_status"] != "failed" {
		t.Fatalf("unexpected terminal decision: %+v", terminals[0])
	}
}
