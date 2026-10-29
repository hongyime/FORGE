package server

import (
	"testing"

	"forge/agent/rules"
)

// TestShellModeSelectRuleMatchesActiveModes loads the shipped rule and proves it
// fires only when a tunnel mode is actionable, never for none/unknown.
func TestShellModeSelectRuleMatchesActiveModes(t *testing.T) {
	dir := rulesDir()
	if dir == "" {
		t.Fatal("rules directory not found")
	}
	set, err := rules.LoadDir(dir)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	rule, _, ok := set.MatchBest(rules.State{PriorState: []string{priorShellModeActive}})
	if !ok || rule.ID != "shell-mode-select" {
		t.Fatalf("matched rule = %+v (ok=%v), want shell-mode-select", rule, ok)
	}
	if rule.Action.Kind() != "skill" || rule.Action.Skill != "tunneling-recipes" {
		t.Fatalf("action = %+v, want skill tunneling-recipes", rule.Action)
	}
	for _, token := range []string{priorShellModeNone, priorEgressUnknown} {
		if r, _, matched := set.MatchBest(rules.State{PriorState: []string{token}}); matched && r.ID == "shell-mode-select" {
			t.Fatalf("shell-mode-select matched non-actionable token %q", token)
		}
	}
}
