package rules

import "testing"

// TestDisableMonitoringRuleMatchesAFootholdAndYieldsToCredentialAccess pins the
// dispatch contract: the rule fires once findings exist, and it never outranks
// credential access on an exploit task.
func TestDisableMonitoringRuleMatchesAFootholdAndYieldsToCredentialAccess(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}

	foothold := State{
		GoalType:   "generic",
		AssetTypes: []string{"ip"},
		PriorState: []string{"has_findings", "target-authorization-confirmed"},
	}
	r, _, ok := set.MatchBest(foothold)
	if !ok || r.ID != "disable-monitoring" {
		t.Fatalf("match=%q ok=%v, want disable-monitoring", r.ID, ok)
	}
	if r.Noise != 5 {
		t.Errorf("noise=%d, want 5", r.Noise)
	}
	if r.Action.Skill != "evasion-edr-recipes" {
		t.Errorf("skill=%q, want evasion-edr-recipes", r.Action.Skill)
	}
	if !r.Action.ReadOnly() {
		t.Error("skill action must declare read_only: true")
	}
	if _, multi := r.Action.Params["recipe_multi"]; !multi {
		t.Error("rule must opt into multi-recipe dispatch")
	}

	if r, _, ok := set.MatchBest(State{AssetTypes: []string{"ip"}, PriorState: []string{"target-authorization-confirmed"}}); ok && r.ID == "disable-monitoring" {
		t.Fatalf("rule fired before a confirmed foothold: %+v", r)
	}

	// A harvested credential on a service outranks monitoring suppression: reuse
	// checking happens before telemetry tampering shrinks the evidence trail.
	exploit := State{
		GoalType:   "exploit",
		AssetTypes: []string{"service"},
		PriorState: []string{"has_findings"},
	}
	if r, _, ok := set.MatchBest(exploit); !ok || r.ID != "credential-reuse" {
		t.Fatalf("precedence match=%q ok=%v, want credential-reuse", r.ID, ok)
	}
}
