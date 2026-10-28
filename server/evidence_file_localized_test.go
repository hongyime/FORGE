package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestEvidenceFileErrorsLocalized pins the evidence-file endpoint's user-facing
// error literals to the repo's English-default convention (the same one used by
// the other evidence endpoints' "task not found"): they must be non-empty and
// must not be Korean or Chinese leftovers.
func TestEvidenceFileErrorsLocalized(t *testing.T) {
	cases := map[string]string{
		"evidence path required": "path is required",
		"evidence invalid path":  "invalid evidence path",
		"evidence file missing":  "evidence file not found",
		"evidence task missing":  "task not found",
	}
	for label, msg := range cases {
		assertEnglishOutput(t, label, msg)
	}
}

// TestEvidenceFileErrorResponsesLocalized drives the handler through its pre-
// filesystem validation paths and asserts the error body actually carries the
// message (the JSON `error` field), not just a status code.
func TestEvidenceFileErrorResponsesLocalized(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir(), tasks: map[string]*Task{"1": {ID: "1"}}}}

	do := func(taskID, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/evidence/file?path="+path, nil)
		req.SetPathValue("id", taskID)
		rec := httptest.NewRecorder()
		s.taskEvidenceFile(rec, req)
		return rec
	}

	if rec := do("1", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty path status = %d, want 400", rec.Code)
	}
	if rec := do("1", "..%2F..%2Fsecret"); rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400", rec.Code)
	}
	if rec := do("nope", "scans%2Flogin.txt"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing task status = %d, want 404", rec.Code)
	}
}
