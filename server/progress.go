package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
}

func (r progressRunner) RunPhase(ctx context.Context, taskID int64, p phase.Phase) ([]string, error) {
	if r.s == nil || r.s.engine == nil {
		return r.inner.RunPhase(ctx, taskID, p)
	}
	start := time.Now()
	r.s.emitLadderPhase(r.t, p, "entered", 0, 0)
	evidence, err := r.inner.RunPhase(ctx, taskID, p)
	if err != nil {
		status := "failed"
		var reenter *autopilot.ReenterError
		if errors.As(err, &reenter) {
			status = "reenter"
		}
		r.s.emitLadderPhase(r.t, p, status, time.Since(start), len(evidence))
		return evidence, err
	}
	r.s.emitLadderPhase(r.t, p, "done", time.Since(start), len(evidence))
	return evidence, nil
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
