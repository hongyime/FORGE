package server

import (
	"encoding/json"
	"net/http"

	"forge/config"
	"forge/db"
)

func (s *Server) taskTripwireList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	assets, err := pg.ListTripwireAssets(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
}

func (s *Server) taskTripwireMark(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	var req struct {
		AssetID int64  `json:"asset_id"`
		Reason  string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.AssetID <= 0 {
		writeErr(w, http.StatusBadRequest, "asset_id is required")
		return
	}
	res, err := pg.RecordTripwireSuspect(db.TripwireSuspectRequest{
		TaskID: taskID, AssetID: req.AssetID, Reason: req.Reason,
		Config: db.TripwireConfig{SuspectThreshold: config.TripwireSuspectThreshold()},
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
