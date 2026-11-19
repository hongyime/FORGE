package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeleteTaskRequiresArchiveConfirmation(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/1", strings.NewReader(`{}`))
	req.SetPathValue("id", "1")

	s.pgDeleteTask(rec, req)

	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), errMgmtTaskArchiveRequired) {
		t.Fatalf("delete without archive confirmation = %d %s", rec.Code, rec.Body.String())
	}
}
