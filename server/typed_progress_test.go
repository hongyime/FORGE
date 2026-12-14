package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"forge/agent"
	"forge/agent/recipes"
	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

type ladderProgress struct {
	entered map[string]bool
	done    map[string]bool
	count   int
}

func ladderPhaseActivities(t *testing.T, task *Task) ladderProgress {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	out := ladderProgress{entered: map[string]bool{}, done: map[string]bool{}}
	for _, act := range acts {
		if act.Kind != "phase" {
			continue
		}
		var meta map[string]any
		_ = json.Unmarshal(act.Metadata, &meta)
		name, _ := meta["phase"].(string)
		status, _ := meta["status"].(string)
		if meta["decision_source"] != "recipe" || meta["noise"] != float64(ladderPhaseNoise) {
			t.Fatalf("phase row %q meta = %v, want decision_source=recipe noise=0", name, meta)
		}
		switch status {
		case "entered":
			out.entered[name] = true
		case "done":
			out.done[name] = true
			if meta["duration_ms"] == nil || meta["evidence_count"] == nil {
				t.Fatalf("phase %q done meta = %v, want duration and evidence count", name, meta)
			}
		default:
			t.Fatalf("phase row %q status = %q, want entered or done", name, status)
		}
		out.count++
	}
	return out
}

func TestTypedLadderEmitsPhaseProgress(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.91")
	defer cleanup()

	runner := &recordingPhaseRunner{}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{
		MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {},
	}

	live, unsub := s.engine.Broadcaster().Subscribe(task.ID)
	defer unsub()

	s.startTaskEngine(task)
	defer s.engine.StopTask(task.ID)

	progress := ladderPhaseActivities(t, task)
	for p := phase.PhaseScope; p <= phase.PhaseReport; p++ {
		if !progress.entered[p.String()] || !progress.done[p.String()] {
			t.Fatalf("phase %s progress = entered:%v done:%v, want both", p, progress.entered, progress.done)
		}
	}
	if progress.count != 14 {
		t.Fatalf("phase rows = %d, want 7 entered + 7 done", progress.count)
	}

	var broadcast []db.Activity
	for {
		select {
		case act := <-live:
			if act.Kind == "phase" {
				broadcast = append(broadcast, act)
			}
		default:
			goto drained
		}
	}
drained:
	if len(broadcast) != progress.count {
		t.Fatalf("SSE broadcast phase rows = %d, want %d (same path as streamActivity)", len(broadcast), progress.count)
	}
	if intents := typedHandoffIntents(t, task); len(intents) != 0 {
		t.Fatalf("handoff intents = %d, want 0; campaign closure is not a planner handoff", len(intents))
	}
	if terminals := typedTerminalDecisions(t, task); len(terminals) != 1 || terminals[0]["reason"] != ladderCampaignExhaustedReason {
		t.Fatalf("terminal decisions = %v", terminals)
	}
	var runID, outcome string
	if err := s.m.PG().QueryRow(`SELECT run_id, terminal_outcome FROM run_contract_runs WHERE task_id=$1 AND kind='ladder' ORDER BY created_at DESC LIMIT 1`, taskID).Scan(&runID, &outcome); err != nil {
		t.Fatalf("ladder run contract: %v", err)
	}
	if outcome != "done" {
		t.Fatalf("ladder run outcome=%q, want done", outcome)
	}
	var events int
	if err := s.m.PG().QueryRow(`SELECT count(*) FROM run_contract_events WHERE run_id=$1`, runID).Scan(&events); err != nil {
		t.Fatalf("ladder run events: %v", err)
	}
	if events != 17 { // run_started + entered/done for seven phases + report_terminal + run_terminal
		t.Fatalf("ladder run events=%d, want 17", events)
	}
}

func TestTypedReconEmitsStepStartAndDone(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.92")
	defer cleanup()

	resolver := &fakePTRResolver{
		addr: map[string][]string{"203.0.113.92": {"ptr.example.com."}},
		ips:  map[string][]string{"ptr.example.com": {"203.0.113.92"}},
	}
	inv := typedReconTestInvoker(t, s.ptrCorrelateToolWith(resolver))
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}

	if _, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseRecon); err != nil {
		t.Fatalf("run typed ip recon: %v", err)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	var starts, dones int
	for _, act := range acts {
		var meta map[string]any
		_ = json.Unmarshal(act.Metadata, &meta)
		if meta["recipe_id"] != "ip-recon" || meta["tool"] != "ptr_correlate" {
			continue
		}
		if meta["phase"] != "recon" || meta["decision_source"] != "recipe" || meta["noise"] != float64(3) {
			t.Fatalf("recon step meta = %v, want phase=recon decision_source=recipe noise=3", meta)
		}
		switch meta["status"] {
		case "started":
			starts++
		case "ok":
			dones++
		}
	}
	if starts != 1 || dones != 1 {
		t.Fatalf("ptr_correlate rows = %d started / %d done, want 1/1", starts, dones)
	}
}

func TestTypedReconHandoffCarriesRecipeNoise(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.93")
	defer cleanup()

	set := typedReconHandoffSet(t)
	s.engine.recipeSetFn = func(string) (*recipes.Set, error) { return set, nil }
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return &fakeRecipeInvoker{}, func() {}
	}

	if _, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseRecon); err != nil {
		t.Fatalf("run typed recon handoff: %v", err)
	}
	rec, err := s.typedReconRecipe("ip")
	if err != nil {
		t.Fatalf("load shipped ip-recon noise: %v", err)
	}
	intents := typedHandoffIntents(t, task)
	if len(intents) != 1 {
		t.Fatalf("handoff intents = %d, want 1", len(intents))
	}
	if got := agent.IntentNoise(intents[0].Payload); got != rec.Noise {
		t.Fatalf("recon handoff noise = %d, want recipe noise %d", got, rec.Noise)
	}
}

func TestTypedEnumerateEmitsStepStartAndDone(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp open http Apache httpd 2.4.49")

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})
	nucleiOutput := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nuclei") {
			return nucleiOutput
		}
		return "80/tcp open http Apache httpd 2.4.49"
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	if _, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate); err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	rows := map[string]map[string]int{}
	for _, act := range acts {
		var meta map[string]any
		_ = json.Unmarshal(act.Metadata, &meta)
		recipeID, _ := meta["recipe_id"].(string)
		status, _ := meta["status"].(string)
		if recipeID == "" || meta["phase"] != "enumerate" || meta["decision_source"] != "recipe" || meta["noise"] != float64(3) {
			continue
		}
		if rows[recipeID] == nil {
			rows[recipeID] = map[string]int{}
		}
		rows[recipeID][status]++
	}
	for _, recipeID := range []string{typedEnumServiceRecipe, typedEnumFingerprintRecipe, typedEnumNucleiRecipe} {
		if rows[recipeID]["started"] != 1 || rows[recipeID]["ok"] != 1 {
			t.Fatalf("%s rows = %v, want 1 started + 1 ok", recipeID, rows[recipeID])
		}
	}
}
