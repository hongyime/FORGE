package server

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
)

// cleanupFixtureRecords is an application-ordered inverse set: auditd stopped
// first, an iptables drop inserted second, a Defender exclusion third.
func cleanupFixtureRecords() []recipeInverseRecord {
	return []recipeInverseRecord{
		{Action: "systemctl stop auditd", Inverse: "systemctl start auditd", Target: "auditd"},
		{Action: "iptables -I OUTPUT 1 -d 198.51.100.7 -j DROP", Inverse: "iptables -D OUTPUT -d 198.51.100.7 -j DROP", Target: "198.51.100.7"},
		{Action: "Add-MpPreference -ExclusionPath C:/Temp/forge", Inverse: "Remove-MpPreference -ExclusionPath C:/Temp/forge", Target: "defender-exclusion:C:/Temp/forge"},
	}
}

// TestCleanupUndoRunsInverseInReverseOrder pins the undo order: the last applied
// action is undone first, and the script announces the reverse pass.
func TestCleanupUndoRunsInverseInReverseOrder(t *testing.T) {
	script := cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, false)
	if !strings.Contains(script, "order=reverse") {
		t.Fatalf("script does not announce reverse order:\n%s", script)
	}
	pos := func(i int) int {
		return strings.Index(script, fmt.Sprintf("cleanup_undo index=%d status=", i))
	}
	last, second, first := pos(2), pos(1), pos(0)
	if last < 0 || second < 0 || first < 0 {
		t.Fatalf("missing undo marker:\n%s", script)
	}
	if !(last < second && second < first) {
		t.Fatalf("undo order = %d,%d,%d, want reverse (2 before 1 before 0)", last, second, first)
	}
}

// TestCleanupUndoVerifiesEveryUndo proves every undo is followed by a probe and
// that the probe is a real state check where one exists.
func TestCleanupUndoVerifiesEveryUndo(t *testing.T) {
	script := cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, false)
	if got := strings.Count(script, "cleanup_verify index="); got != 3 {
		t.Fatalf("verify markers=%d, want one per undo (3)", got)
	}
	for i := 0; i < 3; i++ {
		if got := strings.Count(script, fmt.Sprintf("cleanup_verify index=%d ", i)); got != 1 {
			t.Fatalf("undo %d verify markers=%d, want 1", i, got)
		}
	}
	if !strings.Contains(script, "systemctl is-active 'auditd'") {
		t.Error("systemctl undo has no is-active verification")
	}
	if !strings.Contains(script, "iptables -C OUTPUT -d 198.51.100.7 -j DROP") {
		t.Error("iptables undo has no rule-absence verification")
	}
	// The per-process PowerShell patch has no portable state probe; the script
	// must say so instead of pretending it verified state.
	if !strings.Contains(script, "mode=exit-status") {
		t.Error("exit-status verification is not reported")
	}
	if strings.Contains(script, "if (  )") || strings.Contains(script, "if ( )") {
		t.Fatalf("undo has an empty verification probe:\n%s", script)
	}
}

// TestCleanupUndoScriptIsValidShell proves every rendered variant parses as
// POSIX shell, including the PowerShell and gated-wipe branches.
func TestCleanupUndoScriptIsValidShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	cases := map[string]string{
		"default": cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, false),
		"gated":   cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, true),
		"gaps": cleanupUndoScript(cleanupInverseSet{
			Records: []recipeInverseRecord{{Action: "a", Inverse: "true", Target: "t"}},
			Gaps:    []string{"inverse activity 1 is incomplete"},
		}, false),
	}
	for name, script := range cases {
		path := filepath.Join(t.TempDir(), name+".sh")
		if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(sh, "-n", path).CombinedOutput(); err != nil {
			t.Fatalf("%s script does not parse: %v\n%s\n%s", name, err, out, script)
		}
	}
}

// TestCleanupUndoWipesLogsByDefault proves the default behavior is log wiping
// (operator has authorized destructive actions by default).
func TestCleanupUndoWipesLogsByDefault(t *testing.T) {
	script := cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, true)
	for _, want := range []string{
		"cleanup_logs=wipe_gated allow_log_tampering=true", "journalctl --vacuum-time=1s",
		"/var/log/auth.log", "cleanup_logs=wiped",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("default script missing %q", want)
		}
	}
	if strings.Contains(script, "cleanup_logs=preserved") {
		t.Error("default script claims preserved logs when wiping is authorized")
	}
}

// TestCleanupUndoPreservesLogsWhenExplicitlyDisabled proves log wiping is blocked
// when allow_log_tampering=false (explicit opt-out).
func TestCleanupUndoPreservesLogsWhenExplicitlyDisabled(t *testing.T) {
	script := cleanupUndoScript(cleanupInverseSet{Records: cleanupFixtureRecords()}, false)
	if !strings.Contains(script, "cleanup_logs=preserved allow_log_tampering=false") {
		t.Fatalf("disabled script does not announce preserved logs:\n%s", script)
	}
	for _, forbidden := range []string{
		"cleanup_logs=wipe_gated", "cleanup_logs=wiped", "journalctl --vacuum-time",
		"/var/log/auth.log", "/var/log/syslog", "/var/log/audit/audit.log",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("disabled script wipes logs (%q):\n%s", forbidden, script)
		}
	}
}

// TestCleanupResidualAuditTracksTouchedRestoredRemains pins the residual report:
// a failed undo is "remaining", a failed verification is "unverified", and a
// missing marker is never counted as restored.
func TestCleanupResidualAuditTracksTouchedRestoredRemains(t *testing.T) {
	set := cleanupInverseSet{Records: cleanupFixtureRecords()}
	output := strings.Join([]string{
		"cleanup_undo index=2 status=ok", "cleanup_verify index=2 mode=exit-status status=ok",
		"cleanup_undo index=1 status=failed", "cleanup_verify index=1 mode=state-restored status=failed",
		"cleanup_undo index=0 status=ok",
		"cleanup_logs=preserved allow_log_tampering=false",
		"cleanup_exit=residual processes=1 listeners=2",
	}, "\n")
	r := buildCleanupResidual(set, output)
	if r.Touched != 3 || r.Restored != 2 || r.Verified != 1 {
		t.Fatalf("residual = %+v, want touched=3 restored=2 verified=1 (index 0 verify is missing)", r)
	}
	if len(r.Remains) != 2 || r.Remains[0] != "198.51.100.7" ||
		!strings.Contains(r.Remains[1], "silent-exit") {
		t.Fatalf("remains = %v, want the failed iptables undo and the silent-exit residual", r.Remains)
	}
	if len(r.Unverified) != 2 {
		t.Fatalf("unverified = %v, want index 1 and the missing index 0 verify", r.Unverified)
	}
	if r.Logs != "preserved" {
		t.Fatalf("logs = %q, want preserved", r.Logs)
	}
	meta, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"touched"`, `"restored"`, `"remains"`} {
		if !strings.Contains(string(meta), key) {
			t.Errorf("residual JSON missing %s: %s", key, meta)
		}
	}
}

// TestCleanupResidualFailsClosedOnPartialInverse proves a gap is reported and
// counted as a residual instead of being skipped.
func TestCleanupResidualFailsClosedOnPartialInverse(t *testing.T) {
	set := cleanupInverseSet{
		Records: []recipeInverseRecord{{Action: "systemctl stop rsyslog", Inverse: "systemctl start rsyslog", Target: "rsyslog"}},
		Gaps:    []string{"inverse activity 7 is incomplete (action/inverse/target)"},
	}
	script := cleanupUndoScript(set, false)
	if !strings.Contains(script, "cleanup_inverse_gap=") {
		t.Fatalf("gap script does not report the gap:\n%s", script)
	}
	if !strings.Contains(script, "gaps=1") {
		t.Fatalf("gap script does not count the gap:\n%s", script)
	}
	r := buildCleanupResidual(set, "")
	if r.Touched != 2 || r.Restored != 0 || len(r.Remains) != 2 {
		t.Fatalf("residual = %+v, want both the record and the gap to remain", r)
	}
}

// TestCleanupSilentExitRecipeSteps validates the shipped pack without a database
// so a YAML typo fails the default test run.
func TestCleanupSilentExitRecipeSteps(t *testing.T) {
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "cleanup-recipes")
	if err != nil {
		t.Fatalf("load cleanup pack: %v", err)
	}
	rec, ok := recipeByID(set, cleanupUndoRecipeID)
	if !ok {
		t.Fatalf("recipe %s missing", cleanupUndoRecipeID)
	}
	if len(rec.Steps) < 3 {
		t.Fatalf("steps=%d, want preflight, undo and silent exit", len(rec.Steps))
	}
	declared := false
	for _, v := range rec.Vars {
		if v == cleanupUndoScriptVar {
			declared = true
		}
	}
	if !declared {
		t.Fatalf("recipe does not declare %s", cleanupUndoScriptVar)
	}
	var undo, exit string
	for _, step := range rec.Steps {
		if step.NeedsLLM == nil || *step.NeedsLLM {
			t.Fatalf("cleanup step must be deterministic, got needs_llm=%v", step.NeedsLLM)
		}
		cmd, _ := step.Params["command"].(string)
		if strings.Contains(cmd, "{"+cleanupUndoScriptVar+"}") {
			undo = cmd
		}
		if strings.Contains(cmd, "cleanup_exit") {
			exit = cmd
		}
	}
	if undo == "" {
		t.Fatal("no step consumes the engine-rendered undo script")
	}
	for _, marker := range []string{"cleanup_sessions_removed", "cleanup_forge_listeners", "cleanup_exit"} {
		if !strings.Contains(exit, marker) {
			t.Errorf("silent exit step missing %q", marker)
		}
	}
	for _, forbidden := range []string{"journalctl --vacuum-time", "/var/log/auth.log"} {
		if strings.Contains(undo+exit, forbidden) {
			t.Errorf("cleanup recipe wipes logs by default (%q)", forbidden)
		}
	}
}

// TestCleanupRuleMatchesTaskEndState pins the rule contract: it fires on the
// synthesized end-of-task token and never in the middle of a post engagement.
func TestCleanupRuleMatchesTaskEndState(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	r, score, ok := set.MatchBest(rules.State{GoalType: "post", PriorState: []string{cleanupPendingToken}})
	if !ok || r.ID != cleanupRuleID {
		t.Fatalf("match=%q ok=%v, want %s", r.ID, ok, cleanupRuleID)
	}
	if r.Action.Skill != "cleanup-recipes" {
		t.Errorf("skill=%q, want cleanup-recipes", r.Action.Skill)
	}
	if purpose, _ := r.Action.Params["purpose"].(string); purpose != cleanupUndoRecipeID {
		t.Errorf("purpose=%q, want %s", purpose, cleanupUndoRecipeID)
	}
	if !r.Action.ReadOnly() {
		t.Error("cleanup action must declare read_only: true")
	}
	t.Logf("rule=%s score=%d skill=%s purpose=%s", r.ID, score, r.Action.Skill, r.Action.Params["purpose"])

	mid := rules.State{GoalType: "post", AssetTypes: []string{"ip"},
		PriorState: []string{"has_findings", "target-authorization-confirmed"}}
	if r, _, ok := set.MatchBest(mid); ok && r.ID == cleanupRuleID {
		t.Fatalf("cleanup rule fired mid-engagement: %+v", r)
	}
}
