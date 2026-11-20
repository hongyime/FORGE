package server

import (
	"encoding/json"
	"net/http"
)

// campaignEmergencyStop requires an explicit confirmation because it pauses all
// live tasks, then returns each task's outcome for the caller to report.
func (s *Server) campaignEmergencyStop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirmed bool `json:"confirmed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Confirmed {
		writeErr(w, http.StatusBadRequest, "emergency stop requires confirmed=true")
		return
	}
	items, err := s.emergencyStopCampaign("emergency stop")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
