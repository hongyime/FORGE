package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"forge/agent/honeypot"
	"forge/db"
)

func (s *Server) taskHoneypotCheck(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var obs honeypot.Observation
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&obs); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	v := honeypot.Assess(obs)
	action := "continue"
	if v.Flagged {
		action = "skipped"
		meta, _ := json.Marshal(map[string]any{
			"decision_source": "honeypot",
			"score":           v.Score,
			"reasons":         v.Reasons,
			"host":            obs.Host,
			"action":          action,
		})
		if t.Store != nil {
			_, _ = t.Store.AppendActivity(db.Activity{
				Worker:   "guard",
				Kind:     "decision",
				Summary:  "Possible honeypot: target skipped and task paused",
				Metadata: meta,
			})
		}
		s.engine.Pause(t.ID, errors.New("possible honeypot: target skipped"))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"flagged": v.Flagged,
		"score":   v.Score,
		"reasons": v.Reasons,
		"action":  action,
	})
}
