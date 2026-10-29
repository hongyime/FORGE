package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"forge/db"
)

func approvalHTTPFixture(t *testing.T) (*Manager, *Task, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("approval endpoint fixture", "Recon and enumerate the web service", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td, td, td, "")
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return m, task, s.Handler(), tok
}

func approvalRequest(t *testing.T, h http.Handler, tok, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTaskApprovalEndpoints(t *testing.T) {
	m, task, h, tok := approvalHTTPFixture(t)
	base := "/api/tasks/" + task.ID + "/approvals"

	rec := approvalRequest(t, h, tok, http.MethodPost, base,
		`{"kind":"target_authorization","note":"signed scope"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant status=%d body=%s", rec.Code, rec.Body.String())
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if ok, err := m.pg.HasApproval(taskID, db.ApprovalTargetAuthorization); err != nil || !ok {
		t.Fatalf("approval not recorded: ok=%v err=%v", ok, err)
	}

	rec = approvalRequest(t, h, tok, http.MethodGet, base, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Approvals []db.TaskApproval `json:"approvals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Approvals) != 1 || out.Approvals[0].Kind != db.ApprovalTargetAuthorization {
		t.Fatalf("approvals=%+v", out.Approvals)
	}

	rec = approvalRequest(t, h, tok, http.MethodPost, base, `{"kind":"not-a-kind"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid kind status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTaskApprovalSafeModeRefusesGrant(t *testing.T) {
	m, task, h, tok := approvalHTTPFixture(t)
	t.Setenv("FORGE_SAFE_MODE", "1")

	rec := approvalRequest(t, h, tok, http.MethodPost, "/api/tasks/"+task.ID+"/approvals",
		`{"kind":"target_authorization","note":"must not record"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("safe mode status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "safe mode") {
		t.Fatalf("safe mode message missing: %s", rec.Body.String())
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if ok, err := m.pg.HasApproval(taskID, db.ApprovalTargetAuthorization); err != nil || ok {
		t.Fatalf("safe mode still recorded approval: ok=%v err=%v", ok, err)
	}
}
