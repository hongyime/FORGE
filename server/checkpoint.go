package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"forge/db"
)

const resumePolicy = "rerun_unfinished_intent"

type checkpointIntent struct {
	ID      int64  `json:"id"`
	State   string `json:"state"`
	Summary string `json:"summary,omitempty"`
}

type taskCheckpoint struct {
	TaskID              string             `json:"task_id"`
	Status              string             `json:"status"`
	Paused              bool               `json:"paused"`
	ResumePolicy        string             `json:"resume_policy"`
	ResetRunningIntents int64              `json:"reset_running_intents"`
	LastActivity        string             `json:"last_activity,omitempty"`
	Intents             []checkpointIntent `json:"intents"`
	Artifacts           int                `json:"artifacts"`
	UpdatedAt           string             `json:"updated_at"`
}

func (s *Server) buildTaskCheckpoint(t *Task, reset int64) taskCheckpoint {
	cp := taskCheckpoint{TaskID: t.ID, ResumePolicy: resumePolicy, ResetRunningIntents: reset, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	if t != nil {
		lifecycle := t.lifecycleSnapshot()
		cp.Status = lifecycle.Status
		cp.Paused = lifecycle.Paused
	}
	if t.Store != nil {
		if intents, err := t.Store.ListByKind(db.KindIntent, 100); err == nil {
			for _, n := range intents {
				if n == nil {
					continue
				}
				cp.Intents = append(cp.Intents, checkpointIntent{ID: n.ID, State: n.State, Summary: intentSummaryOf(n)})
			}
		}
		if acts, _, err := t.Store.ActivityList(nil, 0, 1); err == nil && len(acts) > 0 {
			cp.LastActivity = acts[0].CreatedAt.UTC().Format(time.RFC3339)
		}
	}
	if man, err := s.buildEvidenceManifest(t); err == nil {
		cp.Artifacts = len(man.Files)
	}
	return cp
}

func (s *Server) writeTaskCheckpoint(t *Task, reset int64) taskCheckpoint {
	cp := s.buildTaskCheckpoint(t, reset)
	dir := filepath.Join(s.m.dir, "tasks", t.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return cp
	}
	raw, _ := json.MarshalIndent(cp, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "checkpoint.json"), raw, 0o600)
	return cp
}

func (s *Server) taskCheckpoint(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	writeJSON(w, 200, s.writeTaskCheckpoint(t, 0))
}
