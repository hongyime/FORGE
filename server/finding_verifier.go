package server

import (
	"context"
	"encoding/json"
	"log"
	"strconv"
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

func (s *Server) runFindingVerification(ctx context.Context, findingID int64) {
	claimed, err := s.m.pg.ClaimFindingVerification(findingID)
	if err != nil || !claimed {
		return
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil || finding == nil || finding.TaskID == nil {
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
