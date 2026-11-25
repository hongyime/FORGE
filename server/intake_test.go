package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/server/autopilot"
	"forge/server/distributed"
	"forge/server/phase"
)

func TestNormalizeIntakeTarget(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		kind    string
		wantErr bool
	}{
		{"example.com", "example.com", "root_domain", false},
		{" Example.COM. ", "example.com", "root_domain", false},
		{"www.example.com", "example.com", "root_domain", false},
		{"https://www.example.com", "example.com", "root_domain", false},
		{"https://www.example.com/", "example.com", "root_domain", false},
		{"https://www.example.com/path", "https://www.example.com/path", "url", false},
		{"example.com/path", "https://example.com/path", "url", false},
		{"example.com/path/xxx.pdf", "https://example.com/path/xxx.pdf", "url", false},
		{"www.www.example.com", "www.example.com", "root_domain", false},
		{"www2.example.com", "www2.example.com", "root_domain", false},
		{"www-1.example.com", "www-1.example.com", "root_domain", false},
		{"domainwww1.customer.ne.jp", "domainwww1.customer.ne.jp", "root_domain", false},
		{"2.7.0.2", "2.7.0.2", "ip", false},
		{"https://app.example.com/login?q=1", "https://app.example.com/login?q=1", "url", false},
		{"example.com:8443", "example.com", "root_domain", false},
		{"127.0.0.1", "127.0.0.1", "ip", false},
		{"[2001:db8::1]:443", "2001:db8::1", "ip", false},
		{"2001:db8::1", "2001:db8::1", "ip", false},
		{"", "", "", true},
		{"not_a_domain", "", "", true},
		{"exa mple.com", "", "", true},
		{"http://", "", "", true},
		{"https://app.example.com/; id", "", "", true},
		{"https://app.example.com/$(id)", "", "", true},
		{"https://app.example.com/`id`", "", "", true},
		{"owner claim", "", "", true},
		{"must not run locally", "", "", true},
		{"requests.get", "", "", true},
		{"requests.post", "", "", true},
		{"-bad.example.com", "", "", true},
		{"bad-.example.com", "", "", true},
		{"bad. example.com", "", "", true},
	}
	for _, c := range cases {
		got, kind, err := normalizeIntakeTarget(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: want error, got %q/%q", c.in, got, kind)
			}
			continue
		}
		if err != nil || got != c.want || kind != c.kind {
			t.Errorf("%q: got (%q,%q,%v), want (%q,%q)", c.in, got, kind, err, c.want, c.kind)
		}
	}
}

func TestIntakeRejectsStaticAssetBeforeTaskCreation(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["https://static-intake.example.com/font.woff2"]}`))
	s.intake(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Created int                  `json:"created"`
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Created != 0 || len(out.Targets) != 1 || out.Targets[0].Status != "rejected" || out.Targets[0].Error != "static_asset" {
		t.Fatalf("intake result = %#v, want a static-asset rejection", out)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal LIKE '%static-intake.example.com%'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("static asset created %d task(s)", count)
	}
}

func TestIntakeReturnsExistingLiveTaskForDuplicateGoal(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	const target = "duplicate-intake.example.com"
	request := func() (int, intakeTargetResult) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["`+target+`"],"start":false}`))
		s.intake(rec, req)
		var out struct {
			Targets []intakeTargetResult `json:"targets"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Targets) != 1 {
			t.Fatalf("intake targets = %#v", out.Targets)
		}
		return rec.Code, out.Targets[0]
	}
	status, first := request()
	if status != http.StatusOK || first.Status != "created" || first.TaskID == "" {
		t.Fatalf("first intake = status %d result %#v", status, first)
	}
	taskID := mustTaskID(t, first.TaskID)
	t.Cleanup(func() { cleanupIntakeTask(t, m, taskID) })
	status, second := request()
	if status != http.StatusOK || second.Status != "existing" || second.TaskID != first.TaskID {
		t.Fatalf("second intake = status %d result %#v, want existing task %s", status, second, first.TaskID)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal=$1 AND deleted_at IS NULL`, target).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("live duplicate count=%d, want 1", count)
	}
}

func TestIntakeKeepsExplicitTaskName(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	_, spy := attachSpy(s, string(distributed.RoleControl))

	body := `{"targets":["explicit-name.example.com"],"name":"  Custom Engagement  ","goal":"recon"}`
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	ids := spy.taskIDs(t)
	if len(ids) != 1 {
		t.Fatalf("tasks = %d, want 1", len(ids))
	}
	t.Cleanup(func() { cleanupTasks(t, m, ids) })

	var name string
	if err := m.pg.QueryRow(`SELECT name FROM tasks WHERE id=$1`, ids[0]).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if want := "Custom Engagement"; name != want {
		t.Fatalf("task name = %q, want %q", name, want)
	}
}

func cleanupIntakeTask(t *testing.T, m *Manager, id int64) {
	t.Helper()
	_, _ = m.PG().Exec(`DELETE FROM task_phases WHERE task_id = $1`, id)
	_, _ = m.PG().Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, id)
	_, _ = m.DeleteTask(strconv.FormatInt(id, 10), DeleteTaskOptions{})
}

func TestIntakeTypedTargetEntersPhaseLadderWithoutLLM(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	s.ctx = context.Background()
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return &recordingPhaseRunner{} }
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	body := `{"targets":["203.0.113.9"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Targets) != 1 || out.Targets[0].TaskID == "" {
		t.Fatalf("intake targets = %#v, want one created task", out.Targets)
	}
	taskID := mustTaskID(t, out.Targets[0].TaskID)
	t.Cleanup(func() { cleanupIntakeTask(t, m, taskID) })

	task, ok := m.Task(out.Targets[0].TaskID)
	if !ok {
		t.Fatalf("task %s not found", out.Targets[0].TaskID)
	}
	defer s.engine.StopTask(task.ID)
	if task.Goal != "203.0.113.9" {
		t.Fatalf("task goal = %q, want the typed literal", task.Goal)
	}

	deadline := time.Now().Add(5 * time.Second)
	var rows []*phase.Record
	for {
		var err error
		rows, err = m.PG().Load(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 7 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("phase rows = %d, want 7 (typed intake did not enter the ladder)", len(rows))
		}
		time.Sleep(5 * time.Millisecond)
	}
	llmCalls := s.engine.TotalLLMCalls(task.ID)
	t.Logf("task=%s goal=%q phase_rows=%d first_phase=%s llm_calls=%d", task.ID, task.Goal, len(rows), rows[0].Phase, llmCalls)
	if llmCalls != 0 {
		t.Fatalf("LLM calls = %d, want 0 for a typed intake", llmCalls)
	}
	deadline = time.Now().Add(5 * time.Second)
	for s.m.TaskStatus(task.ID) != "done" {
		if time.Now().After(deadline) {
			t.Fatalf("typed intake did not exhaust the campaign, status=%s", s.m.TaskStatus(task.ID))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("typed intake started the planner; the candidate queue is the loop closure")
	}
}

func TestIntakeURLTargetEntersURLPhaseLadder(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	s.ctx = context.Background()
	kinds := make(chan string, 1)
	s.phaseRunnerFn = func(_ *Task, kind string) autopilot.Runner {
		kinds <- kind
		return &recordingPhaseRunner{}
	}
	s.phaseLoopOpts = autopilot.Options{MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {}}

	const target = "https://url-intake.example.com:8443/login?next=home"
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["`+target+`"]}`))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Targets) != 1 || out.Targets[0].TaskID == "" {
		t.Fatalf("intake targets = %#v, want one created task", out.Targets)
	}
	taskID := mustTaskID(t, out.Targets[0].TaskID)
	t.Cleanup(func() { cleanupIntakeTask(t, m, taskID) })
	task, ok := m.Task(out.Targets[0].TaskID)
	if !ok {
		t.Fatalf("task %s not found", out.Targets[0].TaskID)
	}
	defer s.engine.StopTask(task.ID)
	if task.Goal != target {
		t.Fatalf("task goal = %q, want literal URL %q", task.Goal, target)
	}
	select {
	case kind := <-kinds:
		if kind != "url" {
			t.Fatalf("typed ladder kind = %q, want url", kind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("URL intake did not enter the typed phase ladder")
	}
}

func TestIntakeExplicitFreeTextGoalKeepsLLMPath(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	s.ctx = context.Background()
	var mu sync.Mutex
	calls := 0
	s.legacyEngineStart = func(*Task) {
		mu.Lock()
		calls++
		mu.Unlock()
	}

	body := `{"targets":["free-text.example.com"],"goal":"  scan the host and report  "}`
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Targets) != 1 || out.Targets[0].TaskID == "" {
		t.Fatalf("intake targets = %#v, want one created task", out.Targets)
	}
	taskID := mustTaskID(t, out.Targets[0].TaskID)
	t.Cleanup(func() { cleanupIntakeTask(t, m, taskID) })

	task, ok := m.Task(out.Targets[0].TaskID)
	if !ok {
		t.Fatalf("task %s not found", out.Targets[0].TaskID)
	}
	if want := "scan the host and report"; task.Goal != want {
		t.Fatalf("task goal = %q, want %q", task.Goal, want)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("legacy decomposition calls = %d, want 1", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	n := calls
	mu.Unlock()
	if n != 1 {
		t.Fatalf("legacy decomposition calls = %d, want exactly 1", n)
	}
	rows, err := m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("task=%s goal=%q decomposition_calls=%d phase_rows=%d", task.ID, task.Goal, n, len(rows))
	if len(rows) != 0 {
		t.Fatalf("free-text intake created %d phase rows, want 0", len(rows))
	}
}

func TestIntakeRejectsImplausibleTargetBeforeCreate(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["bbbb.xsxxx.com"]}`))
	rec := httptest.NewRecorder()
	s.intake(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Targets []intakeTargetResult `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Targets) != 1 || out.Targets[0].Error != "placeholder_label" {
		t.Fatalf("targets = %#v, want plausibility rejection", out.Targets)
	}
	var created int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE goal=$1`, "bbbb.xsxxx.com").Scan(&created); err != nil || created != 0 {
		t.Fatalf("created tasks = %d err=%v, want zero", created, err)
	}
}

func TestIntakeDoesNotLaunchWhenPersistenceFails(t *testing.T) {
	for _, tc := range []struct {
		name, table, trigger, target, countQuery string
	}{
		{"scope", "task_scope", "fail_intake_scope_test", "scope-write-failure.example.com", `SELECT count(*) FROM task_scope WHERE task_id=$1`},
		{"asset link", "task_asset_links", "fail_intake_asset_link_test", "asset-link-failure.example.com", `SELECT count(*) FROM task_asset_links WHERE task_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowFeedTestTargets(t)
			s, m := newCreationTestServer(t)
			installIntakeFailureTrigger(t, m, tc.table, tc.trigger)

			launched := false
			s.legacyEngineStart = func(*Task) { launched = true }
			req := httptest.NewRequest(http.MethodPost, "/api/intake", strings.NewReader(`{"targets":["`+tc.target+`"],"goal":"recon"}`))
			rec := httptest.NewRecorder()
			s.intake(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("intake status = %d: %s", rec.Code, rec.Body.String())
			}
			if launched {
				t.Fatal("intake launched a task after persistence failed")
			}

			var out struct {
				Targets []intakeTargetResult `json:"targets"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Targets) != 1 || out.Targets[0].Status != "error" || out.Targets[0].TaskID != "" {
				t.Fatalf("targets = %#v, want one unreported persistence error", out.Targets)
			}

			description := fmt.Sprintf("Intake target %s (root_domain): recon", tc.target)
			var taskID int64
			if err := m.PG().QueryRow(`SELECT id FROM tasks WHERE description=$1`, description).Scan(&taskID); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cleanupIntakeTask(t, m, taskID) })
			var count int
			if err := m.PG().QueryRow(tc.countQuery, taskID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("persisted rows = %d, want 0 after %s failure", count, tc.name)
			}
		})
	}
}

func installIntakeFailureTrigger(t *testing.T, m *Manager, table, trigger string) {
	t.Helper()
	if _, err := m.PG().Exec(`CREATE FUNCTION fail_intake_persistence_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'intake persistence failure'; END $$`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.PG().Exec(`DROP FUNCTION IF EXISTS fail_intake_persistence_test()`) })
	if _, err := m.PG().Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON %s FOR EACH ROW EXECUTE FUNCTION fail_intake_persistence_test()`, trigger, table)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.PG().Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON %s`, trigger, table)) })
}
