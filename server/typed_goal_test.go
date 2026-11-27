package server

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

func TestClassifyTypedGoal(t *testing.T) {
	cases := []struct {
		goal string
		kind string
		ok   bool
	}{
		{"203.0.113.7", "ip", true},
		{"2001:db8::1", "ip", true},
		{"example.com", "domain", true},
		{"app.example.com.", "domain", true},
		{"https://example.com/path?q=1", "url", true},
		{"http://203.0.113.7:8443", "url", true},
		{"example.com/path", "url", true},
		{"example.com/path/xxx.pdf", "url", true},
		{"14.23.34.43/path", "url", true},
		{"Recon and enumerate the authorized target", "", false},
		{"scan example.com then report", "", false},
		{"v1.2", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		kind, ok := classifyTypedGoal(tc.goal)
		if ok != tc.ok || kind != tc.kind {
			t.Errorf("classifyTypedGoal(%q) = %q,%v want %q,%v", tc.goal, kind, ok, tc.kind, tc.ok)
		}
	}
}

type recordingPhaseRunner struct {
	mu     sync.Mutex
	calls  []phase.Phase
	onCall func(phase.Phase)
}

func (r *recordingPhaseRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, p)
	cb := r.onCall
	r.mu.Unlock()
	if cb != nil {
		cb(p)
	}
	return []string{p.String()}, nil
}

func (r *recordingPhaseRunner) firstCalls() []phase.Phase {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]phase.Phase(nil), r.calls...)
}

func typedGoalFixture(t *testing.T, goal string) (*Server, *Task, int64, func()) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("typed goal fixture", goal, nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	e := NewEngine(m)
	s := &Server{m: m, engine: e, ctx: context.Background()}
	cleanup := func() {
		deleteLadderTaskRows(m.PG(), taskID)
		_, _ = m.PG().Exec(`DELETE FROM task_phases WHERE task_id = $1`, taskID)
		_, _ = m.PG().Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.Close()
	}
	return s, task, taskID, cleanup
}

func seedTypedGoalScope(t *testing.T, s *Server, taskID int64, target string) {
	t.Helper()
	kind, ok := classifyTypedGoal(target)
	if !ok {
		t.Fatalf("seedTypedGoalScope: %q is not a typed goal", target)
	}
	if err := seedTypedTargetAutoScope(s.m.Assets(), taskID, kind, target); err != nil {
		t.Fatalf("seedTypedGoalScope(%q): %v", target, err)
	}
}

func deleteLadderTaskRows(pg *db.DB, taskID int64) {
	if pg == nil || taskID <= 0 {
		return
	}
	for _, q := range []string{
		`DELETE FROM task_evidence_manifests WHERE task_id=$1`,
		`DELETE FROM task_attempt_outcomes WHERE task_id=$1`,
		`DELETE FROM task_tactical_states WHERE task_id=$1`,
		`DELETE FROM task_ladder_candidates WHERE task_id=$1`,
		`DELETE FROM task_ladder_iterations WHERE task_id=$1`,
		`DELETE FROM task_archives WHERE task_id=$1`,
	} {
		_, _ = pg.Exec(q, taskID)
	}
}

func TestTypedGoalPhaseLadderCreatesRowsWithoutLLM(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.7")
	defer cleanup()

	runner := &recordingPhaseRunner{onCall: func(p phase.Phase) {
		if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
			t.Errorf("LLM calls before first phase step (%s) = %d, want 0", p, n)
		}
	}}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	calls := runner.firstCalls()
	if len(calls) != 7 || calls[0] != phase.PhaseScope || calls[6] != phase.PhaseReport {
		t.Fatalf("runner calls = %v, want scope..report", calls)
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("phase rows = %d, want 7", len(rows))
	}
	for i, row := range rows {
		if row.Phase != phase.Phase(i) || row.Status != phase.Done {
			t.Fatalf("row %d = %s/%s, want %s/done", i, row.Phase, row.Status, phase.Phase(i))
		}
		t.Logf("task_phases row: phase=%s status=%s attempts=%d evidence=%v", row.Phase, row.Status, row.Attempts, row.Evidence)
	}
	events, err := s.m.PG().List(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[len(events)-1].Action != "complete" {
		t.Fatalf("autopilot events = %#v, want a final complete event", events)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("total LLM calls = %d, want 0", n)
	}
}

func TestFreeTextGoalKeepsLegacyPathWithoutPhaseRows(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "Recon and enumerate the authorized target")
	defer cleanup()

	reachedPlanner := false
	s.legacyEngineStart = func(got *Task) {
		if got != task {
			t.Errorf("legacy path received task %v, want %v", got, task)
		}
		reachedPlanner = true
	}

	s.startTaskEngine(task)

	if !reachedPlanner {
		t.Fatal("free-text goal did not reach the legacy planner path")
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("free-text task_phases rows = %d", len(rows))
	if len(rows) != 0 {
		t.Fatalf("free-text goal created %d phase rows, want 0", len(rows))
	}
}

func TestTypedGoalPhaseResumesAfterRestart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("typed resume fixture", "198.51.100.42", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	defer func() {
		deleteLadderTaskRows(m.PG(), taskID)
		_, _ = m.PG().Exec(`DELETE FROM task_phases WHERE task_id = $1`, taskID)
		_, _ = m.PG().Exec(`DELETE FROM autopilot_events WHERE task_id = $1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.Close()
	}()

	first := &Server{m: m, engine: NewEngine(m), ctx: context.Background()}
	firstRunner := &recordingPhaseRunner{}
	first.phaseRunnerFn = func(*Task, string) autopilot.Runner { return firstRunner }
	first.phaseLoopOpts = autopilot.Options{
		MaxCycles: 1, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}
	first.startTaskEngine(task)
	defer first.engine.StopTask(task.ID)

	rows, err := m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Phase != phase.PhaseScope || rows[0].Status != phase.Done {
		t.Fatalf("after first run rows = %#v, want only scope/done", rows)
	}
	firstEvents, err := m.PG().List(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}

	second := &Server{m: m, engine: NewEngine(m), ctx: context.Background()}
	secondRunner := &recordingPhaseRunner{}
	second.phaseRunnerFn = func(*Task, string) autopilot.Runner { return secondRunner }
	second.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}
	second.startTaskEngine(task)
	defer second.engine.StopTask(task.ID)

	calls := secondRunner.firstCalls()
	if len(calls) == 0 || calls[0] != phase.PhaseRecon {
		t.Fatalf("resumed runner calls = %v, want to start at recon", calls)
	}
	rows, err = m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("after resume rows = %d, want 7", len(rows))
	}
	for i, row := range rows {
		if row.Phase != phase.Phase(i) || row.Status != phase.Done {
			t.Fatalf("resumed row %d = %s/%s, want %s/done", i, row.Phase, row.Status, phase.Phase(i))
		}
		t.Logf("resumed task_phases row: phase=%s status=%s attempts=%d", row.Phase, row.Status, row.Attempts)
	}
	allEvents, err := m.PG().List(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(allEvents) <= len(firstEvents) {
		t.Fatalf("events after resume = %d, want more than the %d persisted before restart", len(allEvents), len(firstEvents))
	}
	if n := second.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("total LLM calls after resume = %d, want 0", n)
	}
}

func TestScopePhaseGrantsAuthorization(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.7")
	defer cleanup()

	evidence, err := (scopeRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseScope)
	if err != nil {
		t.Fatalf("run scope phase: %v", err)
	}
	want := []string{"roe recorded", "target-authorization-confirmed"}
	if len(evidence) != len(want) {
		t.Fatalf("scope evidence = %v, want %v", evidence, want)
	}
	for i := range want {
		if evidence[i] != want[i] {
			t.Fatalf("scope evidence[%d] = %q, want %q", i, evidence[i], want[i])
		}
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("scope llm_calls = %d, want 0", n)
	}

	granted, err := s.m.PG().HasApproval(taskID, db.ApprovalTargetAuthorization)
	if err != nil {
		t.Fatal(err)
	}
	if !granted {
		t.Fatal("target authorization was not granted")
	}
	approvals, err := s.m.PG().ListApprovals(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 || approvals[0].Kind != db.ApprovalTargetAuthorization || approvals[0].Note != scopeAuthorizationNote {
		t.Fatalf("approvals = %#v, want one target_authorization with the ROE note", approvals)
	}

	if err := phase.NewEngine(s.m.PG()).Advance(taskID, phase.PhaseScope, evidence, ""); err != nil {
		t.Fatalf("advance scope: %v", err)
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("phase rows = %d, want 1", len(rows))
	}
	for _, wantEvidence := range want {
		found := false
		for _, got := range rows[0].Evidence {
			if got == wantEvidence {
				found = true
			}
		}
		if !found {
			t.Fatalf("task_phases evidence = %v, missing %q", rows[0].Evidence, wantEvidence)
		}
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, act := range acts {
		if act.Kind != db.ApprovalTargetAuthorization {
			continue
		}
		n++
		var meta map[string]any
		if err := json.Unmarshal(act.Metadata, &meta); err != nil {
			t.Fatalf("target_authorization metadata: %v", err)
		}
		if meta["decision_source"] != "recipe" || meta["llm_calls"] != float64(0) {
			t.Fatalf("target_authorization metadata = %v, want decision_source=recipe llm_calls=0", meta)
		}
	}
	if n != 1 {
		t.Fatalf("target_authorization activity rows = %d, want 1", n)
	}
	t.Logf("scope evidence=%v approvals=%d activity_rows=%d llm_calls=%d", evidence, len(approvals), n, s.engine.TotalLLMCalls(task.ID))
}

func TestScopePhaseKeepsExistingAuthorization(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "operator ROE note"); err != nil {
		t.Fatal(err)
	}

	evidence, err := (scopeRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseScope)
	if err != nil {
		t.Fatalf("run scope phase: %v", err)
	}
	if len(evidence) != 2 || evidence[0] != "roe recorded" || evidence[1] != "target-authorization-confirmed" {
		t.Fatalf("scope evidence = %v, want roe recorded + target-authorization-confirmed", evidence)
	}

	approvals, err := s.m.PG().ListApprovals(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 {
		t.Fatalf("approvals = %d, want the single pre-existing grant: %#v", len(approvals), approvals)
	}
	if approvals[0].GrantedBy != "operator" || approvals[0].Note != "operator ROE note" {
		t.Fatalf("pre-existing approval was overwritten: %#v", approvals[0])
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range acts {
		if act.Kind == db.ApprovalTargetAuthorization {
			t.Fatalf("scope re-recorded an existing authorization: %+v", act)
		}
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("scope llm_calls = %d, want 0", n)
	}
	t.Logf("scope kept existing approval granted_by=%s note=%q llm_calls=%d", approvals[0].GrantedBy, approvals[0].Note, s.engine.TotalLLMCalls(task.ID))
}
