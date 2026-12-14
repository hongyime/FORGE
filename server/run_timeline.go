package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"forge/db"
)

type runTimelineEvent struct {
	Sequence       int64               `json:"sequence"`
	Type           string              `json:"type"`
	OccurredAt     string              `json:"occurred_at"`
	Actor          string              `json:"actor"`
	Outcome        string              `json:"outcome"`
	IdempotencyKey string              `json:"idempotency_key,omitempty"`
	Payload        db.SafeEventPayload `json:"payload"`
}

type runTimelineResponse struct {
	RunID    string             `json:"run_id"`
	Kind     string             `json:"kind"`
	Complete bool               `json:"complete"`
	Missing  []string           `json:"missing,omitempty"`
	Events   []runTimelineEvent `json:"events"`
}

// runTimeline serves the authenticated, paginated causal lineage view (O1).
// It returns only safe payload fields (refs/counts/attributes), never raw
// targets, commands, or prompts. Auth is the global /api middleware.
func (s *Server) runTimeline(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.PG() == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "run contract unavailable")
		return
	}
	pg := s.m.PG()
	runID := r.PathValue("run_id")
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}
	var kind string
	err := pg.QueryRowContext(r.Context(), `SELECT kind FROM run_contract_runs WHERE run_id=$1`, runID).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "run lookup failed")
		return
	}
	events, err := pg.RunTimeline(r.Context(), runID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "timeline unavailable")
		return
	}
	complete, missing := ValidateRunCompleteness(kind, events)
	resp := runTimelineResponse{RunID: runID, Kind: kind, Complete: complete, Missing: missing, Events: []runTimelineEvent{}}
	for _, e := range events {
		resp.Events = append(resp.Events, runTimelineEvent{
			Sequence: e.Sequence, Type: string(e.Type), OccurredAt: e.OccurredAt.Format(time.RFC3339),
			Actor: e.Actor, Outcome: e.Outcome, IdempotencyKey: e.IdempotencyKey, Payload: e.Payload,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// runMetricsEndpoint serves bounded counters plus the P1/P2 denominators for
// the trailing 24h window (O2). Authenticated like campaign telemetry;
// /api/health stays liveness-only.
func (s *Server) runMetricsEndpoint(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"metrics": globalRunMetrics.Snapshot(),
		"source":  "run_contract",
	}
	now := time.Now().UTC()
	from := now.Add(-24 * time.Hour)
	denom := denominatorReport{WindowStart: from.Format(time.RFC3339), WindowEnd: now.Format(time.RFC3339), Status: "unknown",
		SyncCounts: map[string]int64{}, PhaseCounts: map[string]int64{}}
	if s.m != nil && s.m.PG() != nil {
		syncCounts, serr := s.m.PG().SyncOutcomeCounts(r.Context(), from, now)
		phaseCounts, perr := s.m.PG().PhaseAttemptOutcomeCounts(r.Context(), from, now)
		if serr == nil && perr == nil {
			denom = computeDenominators(syncCounts, phaseCounts)
			denom.WindowStart = from.Format(time.RFC3339)
			denom.WindowEnd = now.Format(time.RFC3339)
		}
	}
	resp["denominators"] = denom
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
