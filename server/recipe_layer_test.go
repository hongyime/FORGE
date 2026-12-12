package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

const recipeRuleYAML = `id: fixture-skill-rule
match: {goal_type: recon, asset_type: service}
action: {skill: fixture-recipes, params: {read_only: true}}
priority: 90
`

const twoStepRecipeYAML = `id: fixture-two-step
match:
  goal_type: recon
  asset_type: service
  prior_state: [has_service]
notes: "Two-step fixture for {host}"
steps:
  - tool: bash
    params: {command: 'echo step1 {host}'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
  - tool: bash
    params: {command: 'echo step2 {host}'}
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`

type fakeRecipeInvoker struct {
	calls  []map[string]any
	fail   bool
	output string
}

func (f *fakeRecipeInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.calls = append(f.calls, params)
	if f.fail {
		return "partial output", errors.New("fixture step failure")
	}
	if f.output != "" {
		return f.output, nil
	}
	return fmt.Sprintf("output-%d-%s", len(f.calls), tool), nil
}

func writeServerRecipe(t *testing.T, body string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "fixture-recipes", "recipes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(skillsDirEnv, root)
}

func fixtureRuleSet(t *testing.T) *rules.Set {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rule.yaml"), []byte(recipeRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := rules.LoadDir(dir)
	if err != nil {
		t.Fatalf("load fixture rule: %v", err)
	}
	return set
}

func recipeTestEngine(t *testing.T, m *Manager, fake *fakeRecipeInvoker) *Engine {
	t.Helper()
	e := NewEngine(m)
	e.SetRuleSet(fixtureRuleSet(t))
	e.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fake, func() {}
	}
	return e
}

// findRecipeDecision returns the final summary activity for the deterministic
// recipe path and decodes its metadata.
func findRecipeDecision(t *testing.T, task *Task) (db.Activity, map[string]any) {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	for _, a := range acts {
		var meta map[string]any
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta["recipe_id"] != nil && meta["recipe_status"] != nil {
			return a, meta
		}
	}
	t.Fatal("no recipe decision activity recorded")
	return db.Activity{}, nil
}

func recipeStepActivities(t *testing.T, task *Task) []db.Activity {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	var out []db.Activity
	for _, a := range acts {
		if a.Worker == "recipe" && a.Kind == "tool" {
			out = append(out, a)
		}
	}
	return out
}

func TestRecipeEngineTwoStepsNoLLM(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	writeServerRecipe(t, twoStepRecipeYAML)

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"recipe-two-step.example.test")
	fake := &fakeRecipeInvoker{}
	e := recipeTestEngine(t, m, fake)
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("invoker calls=%d, want 2", len(fake.calls))
	}
	if cmd, _ := fake.calls[0]["command"].(string); !strings.Contains(cmd, "step1 recipe-two-step.example.test") {
		t.Fatalf("step 1 command=%q, want {host} substituted", cmd)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("intents=%d, want 0 for a completed recipe", len(intents))
	}
	steps := recipeStepActivities(t, task)
	if len(steps) != 2 {
		t.Fatalf("step activities=%d, want 2", len(steps))
	}
	var outputs []string
	for i, want := range []string{"output-1-bash", "output-2-bash"} {
		detail, err := task.Store.ActivityDetail(steps[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail != want {
			t.Fatalf("step %d detail=%q, want %q", i, detail, want)
		}
		outputs = append(outputs, detail)
	}
	decision, meta := findRecipeDecision(t, task)
	if meta["decision_source"] != "rule" || meta["rule_id"] != "fixture-skill-rule" {
		t.Fatalf("decision meta=%v", meta)
	}
	if meta["recipe_id"] != "fixture-two-step" || meta["recipe_status"] != "completed" {
		t.Fatalf("recipe meta=%v", meta)
	}
	if meta["llm_calls"] != float64(0) {
		t.Fatalf("llm_calls in decision=%v, want 0", meta["llm_calls"])
	}
	t.Logf("recipe=%v status=%v steps=%d outputs=%q llm_calls=%d intent_id=%v", meta["recipe_id"], meta["recipe_status"],
		len(steps), outputs, e.TotalLLMCalls(task.ID), decision.NodeID)
}

func TestRecipeEngineFailingStepAborts(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	writeServerRecipe(t, twoStepRecipeYAML)

	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"recipe-fail.example.test")
	fake := &fakeRecipeInvoker{fail: true}
	e := recipeTestEngine(t, m, fake)
	plannerCalls := 0
	e.planFn = func(context.Context, int64, *db.AssetStore, *db.ExplorationStore, string,
		[]agent.TriggerEvent, func(db.Activity)) (bool, string, error) {
		plannerCalls++
		return false, "", nil
	}
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if len(fake.calls) != 1 {
		t.Fatalf("invoker calls=%d, want only the failing first step", len(fake.calls))
	}
	if plannerCalls != 0 {
		t.Fatalf("round 1 planner_calls=%d, want 0", plannerCalls)
	}
	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("aborted recipe enqueued %d intents, want 0", len(intents))
	}
	steps := recipeStepActivities(t, task)
	if len(steps) != 1 || !steps[0].IsError {
		t.Fatalf("steps=%+v, want one failed step activity", steps)
	}
	_, meta := findRecipeDecision(t, task)
	if meta["recipe_status"] != "aborted" {
		t.Fatalf("status=%v, want aborted", meta["recipe_status"])
	}
	if errText, _ := meta["error"].(string); !strings.Contains(errText, "fixture step failure") {
		t.Fatalf("error=%q, want recorded fixture failure", errText)
	}
	t.Logf("calls=%d status=%v error=%q intents=%d llm_calls=%d", len(fake.calls), meta["recipe_status"],
		meta["error"], len(intents), e.TotalLLMCalls(task.ID))

	// A second round must not execute the recipe again (terminal abort is memoized)
	// and may fall through to the planner once all deterministic recipes are spent.
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")
	if len(fake.calls) != 1 {
		t.Fatalf("retry calls=%d, want the abort to stay terminal", len(fake.calls))
	}
	if plannerCalls != 1 {
		t.Fatalf("round 2 planner_calls=%d, want 1 after exhausted recipe", plannerCalls)
	}
}
func hasRecipeDecision(t *testing.T, task *Task) bool {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	for _, a := range acts {
		var meta map[string]any
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta["recipe_id"] != nil {
			return true
		}
	}
	return false
}

// TestRecipeRuleDispatchRequiresApproval proves both halves of the authorization
// gate end-to-end: without an approval record the seeded nuclei skill rule does
// not match and no recipe runs; after GrantApproval the same rule dispatches the
// real nuclei-recipes recipe through the (fake) invoker, with zero LLM calls.
func TestRecipeRuleDispatchRequiresApproval(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping")
	}

	noApproval := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"recipe-no-approval.example.test")
	fakeNo := &fakeRecipeInvoker{}
	eNo := NewEngine(m)
	eNo.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fakeNo, func() {}
	}
	eNo.runPlannerRound(context.Background(), noApproval, &agent.Planner{}, "edge")
	// web-service-enumeration (priority 90) fires before the nuclei scan (89);
	// spend it and run a second round to reach the nuclei rule.
	completeOpenIntents(t, noApproval)
	eNo.runPlannerRound(context.Background(), noApproval, &agent.Planner{}, "edge")

	if len(fakeNo.calls) != 0 || hasRecipeDecision(t, noApproval) {
		t.Fatalf("no approval invoked the recipe runner: calls=%d decision=%v",
			len(fakeNo.calls), hasRecipeDecision(t, noApproval))
	}
	if got := eNo.TotalLLMCalls(noApproval.ID); got != 0 {
		t.Fatalf("no-approval llm_calls=%d, want 0", got)
	}

	approved := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"recipe-approved.example.test")
	taskID := mustTaskID(t, approved.ID)
	if err := m.pg.GrantApproval(taskID, db.ApprovalTargetAuthorization, "test", "authorized"); err != nil {
		t.Fatal(err)
	}
	fakeYes := &fakeRecipeInvoker{}
	eYes := NewEngine(m)
	eYes.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fakeYes, func() {}
	}
	eYes.runPlannerRound(context.Background(), approved, &agent.Planner{}, "edge")
	completeOpenIntents(t, approved)
	eYes.runPlannerRound(context.Background(), approved, &agent.Planner{}, "edge")

	if len(fakeYes.calls) != 1 {
		t.Fatalf("approved recipe invoker calls=%d, want 1", len(fakeYes.calls))
	}
	cmd, _ := fakeYes.calls[0]["command"].(string)
	if !strings.Contains(cmd, "nuclei") || !strings.Contains(cmd, "targets.txt") {
		t.Fatalf("nuclei command=%q, want the sealed targets file", cmd)
	}
	if got := eYes.TotalLLMCalls(approved.ID); got != 0 {
		t.Fatalf("approved llm_calls=%d, want 0", got)
	}
	_, meta := findRecipeDecision(t, approved)
	if meta["recipe_id"] != "nuclei-exposure-pack" || meta["recipe_status"] != "completed" {
		t.Fatalf("recipe meta=%v", meta)
	}
	intents, err := approved.Store.ListByKind(db.KindIntent, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, intent := range intents {
		if intentHasRule(intent, "nuclei-exposure-scan") {
			t.Fatalf("completed recipe enqueued intent %d, want none", intent.ID)
		}
	}
}

// TestSeededNucleiSkillRuleAndRecipeLoad validates the shipped rule and recipe
// pair without a database, so a YAML typo fails the default test run.
func TestSeededNucleiSkillRuleAndRecipeLoad(t *testing.T) {
	set, err := rules.LoadDir(rulesDir())
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	var rule rules.Rule
	found := false
	for _, r := range set.Rules() {
		if r.ID == "nuclei-exposure-scan" {
			rule, found = r, true
			break
		}
	}
	if !found {
		t.Fatal("seeded nuclei-exposure-scan rule missing")
	}
	if rule.Action.Kind() != "skill" || rule.Action.Skill != "nuclei-recipes" {
		t.Fatalf("rule action=%s/%s, want skill/nuclei-recipes", rule.Action.Kind(), rule.Action.Skill)
	}

	recs, err := recipes.LoadSkill(skillsDir(), "nuclei-recipes")
	if err != nil {
		t.Fatalf("load nuclei recipes: %v", err)
	}
	rec, score, ok := recs.MatchBest(recipes.State{
		GoalType: "recon", AssetTypes: []string{"service"},
		PriorState: []string{"target-authorization-confirmed", "has_service"},
	})
	if !ok || rec.ID != "nuclei-exposure-pack" || score == 0 {
		t.Fatalf("nuclei recipe match=%q score=%d ok=%v", rec.ID, score, ok)
	}
}
