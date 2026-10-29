package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"forge/db"
)

func (s *Server) taskObjective(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	objective, evaluation, err := pg.EvaluateTaskObjective(taskID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"objective":  objective,
		"evaluation": evaluation,
	})
}

func (s *Server) setTaskObjective(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	var objective db.Objective
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&objective); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := pg.SetTaskObjective(taskID, objective); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	objective, evaluation, err := pg.EvaluateTaskObjective(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"objective":  objective,
		"evaluation": evaluation,
	})
}

// objectiveSatisfied is the engine-side stop-condition hook. A task is only
// stopped when its objective is met AND no intent remains open: a met objective
// mid-engagement would otherwise truncate queued work. It fails open: an
// unreadable objective or intent count never stops a running task.
func (e *Engine) objectiveSatisfied(t *Task) (bool, string) {
	if e.m == nil || e.m.pg == nil || t.Store == nil {
		return false, ""
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false, ""
	}
	_, res, err := e.m.pg.EvaluateTaskObjective(taskID)
	if err != nil {
		return false, ""
	}
	if !res.Met {
		return false, res.Reason
	}
	openIntents, err := t.Store.CountOpenIntents()
	if err != nil || openIntents > 0 {
		return false, ""
	}
	return true, res.Reason
}
