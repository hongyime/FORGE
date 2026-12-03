package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestStatsOutcomeRequiresAuth proves Requirement 3.6 / 12.3: GET /api/stats
// through the real mux with no bearer token is 401. requireAuth exempts only
// /api/health and /api/auth/*.
func TestStatsOutcomeRequiresAuth(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/stats without bearer = %d, want 401", w.Code)
	}
}

// TestStatsOutcomeFields proves the six outcome fields are attached to the
// authenticated GET /api/stats payload (Requirements 3.1, 3.2, 4.1, 4.4, 5.1,
// 12.1). Exact counts are covered by the isolated db outcome tests.
func TestStatsOutcomeFields(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	w := request("GET", "/api/stats", "")
	if w.Code != 200 {
		t.Fatalf("GET /api/stats = %d body=%s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"tasks_by_status", "terminal_success", "created_older_than_15m", "admission_source", "decision_source", "verifier_state"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("stats payload missing %q: %v", key, out)
		}
	}
	tbs, ok := out["tasks_by_status"].(map[string]any)
	if !ok {
		t.Fatalf("tasks_by_status is %T, want object", out["tasks_by_status"])
	}
	for _, st := range []string{"created", "running", "paused", "done", "failed", "timeout"} {
		if _, ok := tbs[st]; !ok {
			t.Fatalf("tasks_by_status missing status key %q: %v", st, tbs)
		}
	}
}
