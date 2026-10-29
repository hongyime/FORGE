package server

import (
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
)

func TestExfilPlanRuleMatchesWithoutLLM(t *testing.T) {
	dir := rulesDir()
	if dir == "" {
		t.Fatal("rules directory not found")
	}
	set, err := rules.LoadDir(dir)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	rule, _, ok := set.MatchBest(rules.State{GoalType: "generic", PriorState: []string{"has_findings"}})
	if !ok || rule.ID != "exfil-plan" {
		t.Fatalf("matched rule = %+v (ok=%v), want exfil-plan", rule, ok)
	}
	if rule.Action.Kind() != "goal" {
		t.Fatalf("action = %+v, want a goal (no tool, no skill, no LLM call)", rule.Action)
	}
	if strings.TrimSpace(rule.Action.Goal) == "" {
		t.Fatal("exfil-plan goal text is empty")
	}
}

func TestDataDiscoveryRecipeBoundedAndDeterministic(t *testing.T) {
	set, err := recipes.LoadDir(filepath.Join("..", "skills", "exfil-recipes", "recipes"))
	if err != nil {
		t.Fatalf("load exfil recipes: %v", err)
	}
	var discovery recipes.Recipe
	for _, r := range set.Recipes() {
		if r.ID == "exfil-data-discovery" {
			discovery = r
		}
	}
	if discovery.ID == "" {
		t.Fatal("exfil-data-discovery recipe not found")
	}
	if len(discovery.Steps) < 2 {
		t.Fatalf("discovery steps = %d, want at least 2", len(discovery.Steps))
	}
	for i, step := range discovery.Steps {
		if step.NeedsLLM == nil {
			t.Fatalf("step %d must set needs_llm explicitly", i+1)
		}
		if step.TimeoutSeconds < recipes.MinTimeoutSeconds || step.TimeoutSeconds > recipes.MaxTimeoutSeconds {
			t.Fatalf("step %d timeout %d out of bounds", i+1, step.TimeoutSeconds)
		}
		if step.NeedsLLM != nil && *step.NeedsLLM {
			continue
		}
		if strings.ToLower(strings.TrimSpace(step.Tool)) != "bash" {
			t.Fatalf("step %d tool = %q, want bash", i+1, step.Tool)
		}
		if step.Transport != recipes.TransportTarget {
			t.Fatalf("step %d transport = %q, want target", i+1, step.Transport)
		}
	}
	last := discovery.Steps[len(discovery.Steps)-1]
	if last.NeedsLLM == nil || !*last.NeedsLLM {
		t.Fatal("the last discovery step must hand transfer to the planner")
	}
}
