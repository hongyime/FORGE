package server

import (
	"context"
	"encoding/json"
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
	for !s.engine.Started(task.ID) {
		if time.Now().After(deadline) {
			t.Fatal("typed intake ladder handoff did not start the planner")
		}
		time.Sleep(5 * time.Millisecond)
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
