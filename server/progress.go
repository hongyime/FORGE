package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

// ladderPhaseNoise labels the deterministic ladder itself as passive work.
const ladderPhaseNoise = 0

// progressRunner wraps the typed ladder runner so every phase entry and its
// terminal outcome becomes an activity row for the SSE stream, without changing
// the autopilot contract.
type progressRunner struct {
	s     *Server
	t     *Task
	inner autopilot.Runner
	runID string
	// attempts/versions track CAS phase-attempt rows (L1) across entries of
	// one ladder run; initialized at construction (value receiver copies).
	attempts map[phase.Phase]int
	versions map[phase.Phase]int
}

func (r progressRunner) RunPhase(ctx context.Context, taskID int64, p phase.Phase) ([]string, error) {
	if r.s == nil || r.s.engine == nil {
		return r.inner.RunPhase(ctx, taskID, p)
	}
	start := time.Now()
	r.s.emitLadderPhase(r.t, p, "entered", 0, 0)
	r.recordPhaseEvent(ctx, p, "entered", 0, 0)
	evidence, err := r.inner.RunPhase(ctx, taskID, p)
	if err != nil {
		status := "failed"
		var reenter *autopilot.ReenterError
		if errors.As(err, &reenter) {
			status = "reenter"
		}
		r.s.emitLadderPhase(r.t, p, status, time.Since(start), len(evidence))
		r.recordPhaseEvent(ctx, p, status, time.Since(start), len(evidence))
		return evidence, err
	}
	r.s.emitLadderPhase(r.t, p, "done", time.Since(start), len(evidence))
	r.recordPhaseEvent(ctx, p, "done", time.Since(start), len(evidence))
	return evidence, nil
}

// recordPhaseEvent is observational only: task_phases remains the authoritative
// phase state, so event storage failure cannot alter ladder execution.
func (r progressRunner) recordPhaseEvent(ctx context.Context, p phase.Phase, status string, duration time.Duration, evidence int) {
	if r.runID == "" || r.s == nil || r.s.m == nil || r.s.m.PG() == nil {
		return
	}
	pg := r.s.m.PG()
	if status == "entered" {
		r.recordPhaseAttemptEnter(ctx, pg, p)
	} else {
		r.recordPhaseAttemptTerminal(ctx, pg, p, status)
	}
	eventType := db.RunEventPhaseEntered
	if status != "entered" {
		eventType = db.RunEventPhaseTerminal
	}
	_, _ = pg.AppendRunEvent(ctx, db.RunEvent{
		RunID: r.runID, Type: eventType, Actor: "ladder", Outcome: status,
		Payload: db.SafeEventPayload{Attributes: map[string]string{"phase": p.String()}, Counts: map[string]int64{
			"duration_ms": duration.Milliseconds(), "evidence_count": int64(evidence),
		}},
	})
	if p == phase.PhaseReport && status == "done" {
		_, _ = pg.AppendRunEvent(ctx, db.RunEvent{
			RunID: r.runID, Type: db.RunEventReportTerminal, Actor: "ladder", Outcome: "done",
			IdempotencyKey: "report_terminal",
			Payload:        db.SafeEventPayload{Counts: map[string]int64{"evidence_count": int64(evidence)}},
		})
	}
}

func (r progressRunner) ladderTaskID() int64 {
	if r.t == nil {
		return 0
	}
	id, _ := strconv.ParseInt(r.t.ID, 10, 64)
	return id
}

// recordPhaseAttemptEnter persists the immutable attempt row before tool
// launch (L1). Attempt numbers increment per entry so resume/reenter creates
// a new attempt instead of duplicating an accepted one.
func (r progressRunner) recordPhaseAttemptEnter(ctx context.Context, pg *db.DB, p phase.Phase) {
	attempt := 1
	if r.attempts != nil {
		r.attempts[p]++
		attempt = r.attempts[p]
	}
	taskID := r.ladderTaskID()
	created, err := pg.CreatePhaseAttempt(ctx, db.PhaseAttempt{
		RunID: r.runID, TaskID: taskID, Phase: p.String(), AttemptNumber: attempt,
		Capability: "ladder", TargetRefSHA256: TargetRefHash(taskID, nil),
		Deadline: time.Now().Add(time.Hour), State: "running",
		NextPhase:      nextPhaseName(p),
		IdempotencyKey: fmt.Sprintf("phase:%s:attempt:%d:enter", p.String(), attempt),
		EvidenceRefs:   []string{},
	})
	if err != nil {
		return
	}
	if r.versions != nil {
		r.versions[p] = created.Version
	}
}

func (r progressRunner) recordPhaseAttemptTerminal(ctx context.Context, pg *db.DB, p phase.Phase, status string) {
	attempt := 1
	if r.attempts != nil && r.attempts[p] > 0 {
		attempt = r.attempts[p]
	}
	version := 1
	if r.versions != nil && r.versions[p] > 0 {
		version = r.versions[p]
	}
	state := "failed"
	switch status {
	case "done":
		state = "completed"
	case "reenter":
		state = "blocked"
	}
	incRunMetric("phase_terminal:" + state)
	_, _ = pg.TerminalizePhaseAttempt(ctx, r.runID, p.String(), attempt, version, state, status)
}

func nextPhaseName(p phase.Phase) string {
	if p >= phase.PhaseReport {
		return ""
	}
	return (p + 1).String()
}

func (s *Server) emitLadderPhase(t *Task, p phase.Phase, status string, duration time.Duration, evidence int) {
	meta := map[string]any{
		"decision_source": "recipe",
		"phase":           p.String(),
		"status":          status,
		"noise":           ladderPhaseNoise,
	}
	if status != "entered" {
		meta["duration_ms"] = duration.Milliseconds()
		meta["evidence_count"] = evidence
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "phase", IsError: status == "failed",
		Summary: fmt.Sprintf("Ladder phase %s %s", p, status), Metadata: raw,
	})
}

// clampLadderNoise bounds a recipe noise label to the frontier's 0-5 range.
func clampLadderNoise(noise int) int {
	if noise < 0 {
		return 0
	}
	if noise > 5 {
		return 5
	}
	return noise
}
