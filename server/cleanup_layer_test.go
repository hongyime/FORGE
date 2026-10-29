package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// fakeCleanupInvoker records the cleanup commands and replays the markers a
// target would print for the undo script.
type fakeCleanupInvoker struct {
	calls []map[string]any
}

func (f *fakeCleanupInvoker) Call(ctx context.Context, tool string, params map[string]any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.calls = append(f.calls, params)
	cmd, _ := params["command"].(string)
	if !strings.Contains(cmd, "cleanup_verify index=") {
		return "ok", nil
	}
	return strings.Join([]string{
		"cleanup_undo index=1 status=ok",
		"cleanup_verify index=1 mode=state-restored status=ok",
		"cleanup_undo index=0 status=ok",
		"cleanup_verify index=0 mode=state-restored status=ok",
		"cleanup_logs=preserved allow_log_tampering=false",
	}, "\n"), nil
}

func (f *fakeCleanupInvoker) commands() []string {
	out := make([]string, 0, len(f.calls))
	for _, c := range f.calls {
		cmd, _ := c["command"].(string)
		out = append(out, cmd)
	}
	return out
}

// TestCleanupUndoRunsThroughRecipeLayer drives the real dispatch path: inverse
// rows are read from the activity log, the reverse-order script is handed to the
// recipe's target step, the residual finding lands, and a second stop-path call
// is a no-op.
func TestCleanupUndoRunsThroughRecipeLayer(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Post-exploitation cleanup on a foothold", "cleanup-fixture.example.test")

	e := NewEngine(m)
	ruleSet, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	e.SetRuleSet(ruleSet)
	pack, err := recipes.LoadSkill(filepath.Join("..", "skills"), "cleanup-recipes")
	if err != nil {
		t.Fatalf("load cleanup pack: %v", err)
	}
	e.recipeSetFn = func(string) (*recipes.Set, error) { return pack, nil }
	fake := &fakeCleanupInvoker{}
	e.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fake, func() {}
	}

	e.recordRecipeInverses(task,
		rules.Rule{ID: "disable-monitoring"},
		recipes.Recipe{ID: "disable-monitoring-linux"},
		recipes.StepRecord{Index: 0, OK: true, Output: strings.Join([]string{
			`inverse_json={"action":"systemctl stop auditd","inverse":"systemctl start auditd","target":"auditd"}`,
			`inverse_json={"action":"iptables -I OUTPUT 1 -d 198.51.100.7 -j DROP","inverse":"iptables -D OUTPUT -d 198.51.100.7 -j DROP","target":"198.51.100.7"}`,
		}, "\n")})
	set := e.cleanupInverses(task)
	if len(set.Records) != 2 || len(set.Gaps) != 0 {
		t.Fatalf("inverse set=%+v, want two records", set)
	}

	e.runCleanupForTask(context.Background(), task, cleanupReasonObjectiveMet)
	cmds := fake.commands()
	if len(cmds) != 3 {
		t.Fatalf("recipe steps executed=%d, want 3 (%v)", len(cmds), cmds)
	}
	undo := cmds[1]
	last := strings.Index(undo, "cleanup_undo index=1 status=")
	first := strings.Index(undo, "cleanup_undo index=0 status=")
	if last < 0 || first < 0 || last > first {
		t.Fatalf("undo script is not reverse-ordered:\n%s", undo)
	}
	if !strings.Contains(undo, "cleanup_logs=preserved") || strings.Contains(undo, "cleanup_logs=wiped") {
		t.Fatalf("default cleanup script does not preserve logs:\n%s", undo)
	}
	if got := e.TotalLLMCalls(task.ID); got != 0 {
		t.Fatalf("llm_calls=%d, want 0", got)
	}

	findings, err := m.pg.ListFindings(50)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	residual := false
	for _, f := range findings {
		if f.VulnClass == cleanupResidualVulnClass && strings.Contains(f.Summary, "touched 2") &&
			strings.Contains(f.Summary, "restored 2") {
			residual = true
		}
	}
	if !residual {
		t.Fatalf("no residual audit finding; findings=%+v", findings)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	residualActivity := false
	for _, a := range acts {
		if a.Kind != "cleanup_residual" {
			continue
		}
		var meta map[string]any
		if json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta["touched"] == float64(2) && meta["restored"] == float64(2) {
			residualActivity = true
		}
	}
	if !residualActivity {
		t.Fatal("no cleanup_residual activity with touched/restored")
	}

	// A repeated stop-path evaluation must not re-run cleanup.
	e.runCleanupForTask(context.Background(), task, cleanupReasonObjectiveMet)
	if got := len(fake.calls); got != 3 {
		t.Fatalf("cleanup re-ran: %d steps, want 3", got)
	}
}

// TestBudgetBlockedPlannerRoundDoesNotRunCleanup proves the LLM budget stop is
// not a task end: the deterministic rule/recipe layer keeps working in later
// rounds, so a budget-blocked planner round must not tear the engagement down.
func TestBudgetBlockedPlannerRoundDoesNotRunCleanup(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Recon and enumerate the web service attack surface",
		"budget-cleanup.example.test")

	e, plannerCalls := budgetTestEngine(t, m, 0)
	pack, err := recipes.LoadSkill(filepath.Join("..", "skills"), "cleanup-recipes")
	if err != nil {
		t.Fatalf("load cleanup pack: %v", err)
	}
	e.recipeSetFn = func(string) (*recipes.Set, error) { return pack, nil }
	fake := &fakeCleanupInvoker{}
	e.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return fake, func() {}
	}
	e.recordRecipeInverses(task, rules.Rule{ID: "disable-monitoring"},
		recipes.Recipe{ID: "disable-monitoring-linux"},
		recipes.StepRecord{Index: 0, OK: true, Output: `inverse_json={"action":"systemctl stop auditd","inverse":"systemctl start auditd","target":"auditd"}`})

	// A queued trigger defers the deterministic rule layer for this round, so the
	// budget block is what stops the planner.
	task.NotifyGoal([]string{"enumerate the web service"})
	e.runPlannerRound(context.Background(), task, &agent.Planner{}, "edge")

	if got := plannerCalls(); got != 0 {
		t.Fatalf("planner_calls=%d, want 0 under budget=0", got)
	}
	if got := len(fake.calls); got != 0 {
		t.Fatalf("budget-blocked round ran cleanup: %d steps (%v)", got, fake.commands())
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatalf("activity list: %v", err)
	}
	for _, a := range acts {
		if a.Kind == "cleanup" || a.Kind == "cleanup_residual" {
			t.Fatalf("budget-blocked round recorded %s activity: %s", a.Kind, a.Summary)
		}
	}
}

// TestCleanupInversesReportPartialRecords proves unreadable or incomplete
// inverse rows become gaps, not silent omissions.
func TestCleanupInversesReportPartialRecords(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task := ruleTestTask(t, m, "Post-exploitation cleanup on a foothold", "")
	e := NewEngine(m)
	e.recordRecipeInverses(task, rules.Rule{ID: "disable-monitoring"}, recipes.Recipe{ID: "disable-monitoring-linux"},
		recipes.StepRecord{Index: 0, OK: true, Output: `inverse_json={"action":"systemctl stop auditd","inverse":"systemctl start auditd","target":"auditd"}`})
	partial, _ := json.Marshal(map[string]any{"action": "systemctl stop rsyslog"})
	e.emitActivity(task, db.Activity{Worker: "recipe", Kind: "inverse", Summary: "partial", Metadata: partial})

	set := e.cleanupInverses(task)
	if len(set.Records) != 1 || len(set.Gaps) != 1 {
		t.Fatalf("set=%+v, want one record and one gap", set)
	}
	script := cleanupUndoScript(set, false)
	if !strings.Contains(script, "cleanup_inverse_gap=") {
		t.Fatalf("gap not reported:\n%s", script)
	}
}
