package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"forge/db"
)

func TestGetTaskSeverityBuckets(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer m.Close()

	marker := fmt.Sprintf("__server_get_task_severity_%d__", time.Now().UnixNano())
	task, err := m.CreateTask("get task severity", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM findings WHERE vulnclass=$1`, marker)
		_ = m.pg.DeleteTask(taskID)
	}()

	for _, severity := range []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "unknown"} {
		if _, err := m.pg.AddFinding(taskID, 0, marker, "", severity, "summary", "", "test", nil); err != nil {
			t.Fatalf("AddFinding(%s): %v", severity, err)
		}
	}

	s := &Server{m: m, engine: NewEngine(m)}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID, nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.getTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var got struct {
		Findings FindingSeverityDTO `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := FindingSeverityDTO{Critical: 1, High: 1, Medium: 1, Low: 1}
	if got.Findings != want {
		t.Fatalf("findings=%+v, want %+v (unknown severity must be excluded)", got.Findings, want)
	}
}
