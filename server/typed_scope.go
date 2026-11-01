package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/db"
	"forge/server/phase"
)

// scopeAuthorizationNote is the recorded ROE note for the task's pre-authorized
// target. Pentest operations run against the operator's target list, so scope
// records the authorization deterministically instead of asking per engagement.
const scopeAuthorizationNote = "ROE * (pre-authorized)"

// scopeRunner records the ROE and target authorization for a typed goal. It
// never calls an LLM, and later phases gate on the approval it grants.
type scopeRunner struct {
	s    *Server
	t    *Task
	kind string
}

func (r scopeRunner) RunPhase(ctx context.Context, _ int64, _ phase.Phase) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.s.recordTargetAuthorization(r.t)
}

// recordTargetAuthorization grants the task's target authorization when the
// operator has not already granted it, records the decision, and returns the
// evidence the phase machine stores. An existing approval is left untouched so
// the operator's grant and note stay authoritative.
func (s *Server) recordTargetAuthorization(t *Task) ([]string, error) {
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed scope: invalid task id")
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil, fmt.Errorf("typed scope: no database")
	}
	pg := s.m.PG()
	granted, err := pg.HasApproval(taskID, db.ApprovalTargetAuthorization)
	if err != nil {
		return nil, fmt.Errorf("typed scope: target authorization lookup: %w", err)
	}
	if !granted {
		if err := pg.GrantApproval(taskID, db.ApprovalTargetAuthorization, "recipe", scopeAuthorizationNote); err != nil {
			return nil, fmt.Errorf("typed scope: grant target authorization: %w", err)
		}
		s.recordTargetAuthorizationDecision(t, taskID)
	}
	if err := pg.SeedCoverageLedger(taskID); err != nil {
		return nil, fmt.Errorf("typed scope: seed coverage ledger: %w", err)
	}
	return []string{"roe recorded", EvidenceTargetAuthorizationConfirmed}, nil
}

func (s *Server) recordTargetAuthorizationDecision(t *Task, taskID int64) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-scope",
		"phase":           "scope",
		"kind":            db.ApprovalTargetAuthorization,
		"note":            scopeAuthorizationNote,
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: db.ApprovalTargetAuthorization,
		Summary:  fmt.Sprintf("Scope recorded ROE for task %d: %s", taskID, scopeAuthorizationNote),
		Metadata: raw,
	})
}
