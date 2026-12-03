package server

import (
	"context"
	"encoding/json"
	"log"
	"strconv"
	"strings"
	"time"

	"forge/agent"
	"forge/db"
)

// runVerifier is the single production seam for finding verification. Its one
// production assignment is agent.RunVerifier; tests replace it to assert that a
// nuclei match or a zero LLM budget makes no model call.
var runVerifier = agent.RunVerifier

func (s *Server) enqueueFindingVerification(in db.RecordFindingInput, out *db.RecordedFinding) {
	if s == nil || s.m == nil || in.Verdict != db.VerdictNeedsValidation || out == nil || out.FindingID <= 0 {
		return
	}
	go s.runFindingVerification(context.Background(), out.FindingID)
}

func (s *Server) runFindingVerifier(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		id, err := s.m.pg.NextQueuedFindingVerification()
		if err == nil && id > 0 {
			s.runFindingVerification(ctx, id)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// isNucleiMatchFinding reports whether a finding is a local nuclei matcher hit,
// which is confirmed without any model call. A verifier_state of nuclei-match is
// conclusive; otherwise a non-empty template id in the evidence JSON counts,
// unless matcher-status is explicitly false.
func isNucleiMatchFinding(f *db.DBFinding) bool {
	if f == nil {
		return false
	}
	if f.VerifierState == "nuclei-match" {
		return true
	}
	var ev map[string]any
	if json.Unmarshal([]byte(f.Evidence), &ev) != nil {
		return false
	}
	tid, _ := ev["template_id"].(string)
	if strings.TrimSpace(tid) == "" {
		if alt, ok := ev["template-id"].(string); ok {
			tid = alt
		}
	}
	if strings.TrimSpace(tid) == "" {
		return false
	}
	if ms, ok := ev["matcher-status"].(bool); ok && !ms {
		return false
	}
	return true
}

// completeNucleiMatch records the local-confirmation verifier state and completes
// any queue row. It leaves the verdict and triage status untouched.
func (s *Server) completeNucleiMatch(findingID int64) {
	_, _ = s.m.pg.Exec(`UPDATE findings SET verifier_state='nuclei-match' WHERE id=$1`, findingID)
	_, _ = s.m.pg.Exec(`UPDATE finding_verification_queue SET state='completed', updated_at=now() WHERE finding_id=$1`, findingID)
}

func (s *Server) runFindingVerification(ctx context.Context, findingID int64) {
	// Load the finding before claiming or building any LLM runtime, so a nuclei
	// match and a zero budget both short-circuit without a model call.
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil || finding == nil {
		return
	}
	if isNucleiMatchFinding(finding) {
		// Confirmed locally: no queue claim, no model, no CLI adapter.
		s.completeNucleiMatch(findingID)
		return
	}
	if s.engine.LLMBudgetLimit() == 0 {
		// Zero budget: leave the prose finding queued for a later non-zero budget
		// without calling a model. Return before claiming.
		return
	}
	claimed, err := s.m.pg.ClaimFindingVerification(findingID)
	if err != nil || !claimed {
		return
	}
	if finding.TaskID == nil {
		_ = s.m.pg.RequeueFindingVerification(findingID)
		return
	}
	task := s.m.ResolveTask(strconv.FormatInt(*finding.TaskID, 10))
	if task == nil {
		_ = s.m.pg.RequeueFindingVerification(findingID)
		return
	}
	facts, err := task.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		_ = s.m.pg.RequeueFindingVerification(findingID)
		return
	}
	text := make([]string, 0, len(facts))
	for _, fact := range facts {
		var payload map[string]any
		if json.Unmarshal(fact.Payload, &payload) == nil {
			if raw, ok := payload["summary"].(string); ok {
				text = append(text, raw)
				continue
			}
		}
		text = append(text, string(fact.Payload))
	}
	provider := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "verifier"}
	if err := runVerifier(ctx, s.m.pg, provider, findingID, text); err != nil {
		_ = s.m.pg.RequeueFindingVerification(findingID)
		log.Printf("[verifier] finding %d deferred: %v", findingID, err)
	}
}
