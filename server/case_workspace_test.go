package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"forge/db"
)

func TestCaseEventExposesActivityIDAndTool(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("case-test", "timeline ids")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID)
	})
	es := d.Exploration(expID)
	if _, err := es.AddIntent(map[string]any{"summary": "ioc case test"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AppendActivity(db.Activity{Worker: "work#1", Kind: "tool", Tool: "bash", Summary: "nmap -sV"}); err != nil {
		t.Fatal(err)
	}
	acts, _, err := es.ActivityList(nil, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) != 1 {
		t.Fatalf("activities = %d", len(acts))
	}
	if acts[0].ID == 0 {
		t.Fatal("activity rows must always carry an id")
	}

	ev := caseEvent{
		ID:      acts[0].ID,
		Time:    acts[0].CreatedAt.UTC().Format(time.RFC3339),
		Worker:  acts[0].Worker,
		Kind:    acts[0].Kind,
		Tool:    acts[0].Tool,
		Summary: acts[0].Summary,
		Error:   acts[0].IsError,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["id"] != float64(acts[0].ID) {
		t.Fatalf("timeline row must expose the activity id: %s", raw)
	}
	if decoded["tool"] != "bash" {
		t.Fatalf("timeline row must expose the tool: %s", raw)
	}
}

func TestTaskCaseTimelinePaginatesNewestFirst(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("case page", "exercise pagination", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
	for i := 0; i < 201; i++ {
		if _, err := task.Store.AppendActivity(db.Activity{Worker: "worker", Kind: "tool", Summary: "page fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: m}
	page := func(before int64) caseWorkspace {
		path := "/api/tasks/" + task.ID + "/case"
		if before > 0 {
			path += "?before=" + strconv.FormatInt(before, 10)
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.taskCase(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("case status = %d: %s", rec.Code, rec.Body.String())
		}
		var got caseWorkspace
		if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	latest := page(0)
	if !latest.HasMore || len(latest.Timeline) != 200 || latest.Timeline[0].ID <= latest.Timeline[1].ID {
		t.Fatalf("latest timeline = %+v, hasMore=%v", latest.Timeline, latest.HasMore)
	}
	older := page(latest.Timeline[len(latest.Timeline)-1].ID)
	if older.HasMore || len(older.Timeline) != 1 || older.Timeline[0].ID >= latest.Timeline[len(latest.Timeline)-1].ID {
		t.Fatalf("older timeline = %+v, hasMore=%v", older.Timeline, older.HasMore)
	}
}
