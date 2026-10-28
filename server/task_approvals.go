package server

import (
	"net/http"
	"strings"

	"forge/db"
)

type taskApprovalReq struct {
	Kind string `json:"kind"`
	Note string `json:"note"`
}

// taskApprovalsGrant records one explicit operator authorization for a task.
func (s *Server) taskApprovalsGrant(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	if feedSafeMode() {
		writeErr(w, http.StatusConflict, "safe mode: approvals cannot be granted while FORGE_SAFE_MODE is enabled")
		return
	}
	var req taskApprovalReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if !db.ValidApprovalKind(kind) {
		writeErr(w, 400, "kind must be target_authorization, exploit or credential_access")
		return
	}
	if err := pg.GrantApproval(taskID, kind, "operator", req.Note); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "kind": kind})
}

// taskApprovalsList returns a task's recorded approvals.
func (s *Server) taskApprovalsList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	approvals, err := pg.ListApprovals(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if approvals == nil {
		approvals = []*db.TaskApproval{}
	}
	writeJSON(w, 200, map[string]any{"approvals": approvals})
}
