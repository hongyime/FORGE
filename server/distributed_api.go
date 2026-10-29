package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"forge/server/distributed"
)

// SetDistributed attaches the optional Redis producer to this node. A worker-only
// node passes nil so the local API cannot enqueue into its own queue.
func (s *Server) SetDistributed(c *distributed.Coordinator, role string) {
	s.distMu.Lock()
	s.distCoord = c
	s.distRole = role
	s.distMu.Unlock()
}

func (s *Server) distributedProducer() (*distributed.Coordinator, string) {
	s.distMu.Lock()
	defer s.distMu.Unlock()
	return s.distCoord, s.distRole
}

// enqueueTaskJob pushes one job for a task. Worker and standalone nodes have no
// producer, so this is a no-op there and their local behavior stays unchanged.
func (s *Server) enqueueTaskJob(ctx context.Context, id, mode string) error {
	coord, _ := s.distributedProducer()
	if coord == nil {
		return nil
	}
	taskID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || taskID <= 0 {
		return nil
	}
	if err := coord.Enqueue(ctx, distributed.Job{ID: taskID, Mode: mode}); err != nil {
		return fmt.Errorf("distributed: enqueue task %s: %w", id, err)
	}
	return nil
}

// distributedEnqueue is the HTTP producer for the shared task queue.
func (s *Server) distributedEnqueue(w http.ResponseWriter, r *http.Request) {
	coord, _ := s.distributedProducer()
	if coord == nil {
		writeErr(w, http.StatusConflict, "distributed queue is not enabled on this node")
		return
	}
	var req struct {
		TaskID int64  `json:"task_id"`
		Mode   string `json:"mode"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = distributed.ModeResume
	}
	job := distributed.Job{ID: req.TaskID, Mode: mode}
	if err := coord.Enqueue(r.Context(), job); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "task_id": job.ID, "mode": job.Mode})
}

// distributedStatus reports the node role and the workers with a live heartbeat.
func (s *Server) distributedStatus(w http.ResponseWriter, r *http.Request) {
	coord, role := s.distributedProducer()
	out := map[string]any{"enabled": coord != nil, "role": role}
	if coord != nil {
		workers, err := coord.Workers(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		heartbeats, err := coord.Heartbeats(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["workers"] = workers
		out["heartbeats"] = heartbeats
	}
	writeJSON(w, http.StatusOK, out)
}
