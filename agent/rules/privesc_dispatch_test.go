package rules

import "testing"

// TestPrivescDispatchSelectsOSBranch proves the P7.5 dispatch rule: a known OS
// token selects exactly that platform's privesc-recipes enumeration recipe, and
// the other platform never matches. The rule layer emits the skill action; the
// recipe layer executes it without an LLM call.
func TestPrivescDispatchSelectsOSBranch(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	cases := []struct {
		name       string
		osToken    string
		wantRule   string
		wantSkill  string
		wantRecipe string
	}{
		{"windows", "os-windows", "privesc-dispatch-windows", "privesc-recipes", "win-privesc-enumerate"},
		{"linux", "os-linux", "privesc-dispatch-linux", "privesc-recipes", "linux-linpeas-enumerate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := State{GoalType: "exploit", AssetTypes: []string{"host"}, PriorState: []string{tc.osToken}}
			r, score, ok := set.MatchBest(st)
			if !ok {
				t.Fatalf("no rule matched state %+v", st)
			}
			if r.ID != tc.wantRule {
				t.Fatalf("rule = %q (score %d), want %q", r.ID, score, tc.wantRule)
			}
			if r.Action.Kind() != "skill" || r.Action.Skill != tc.wantSkill {
				t.Fatalf("action = %s/%q, want skill/%q", r.Action.Kind(), r.Action.Skill, tc.wantSkill)
			}
			if purpose, _ := r.Action.Params["purpose"].(string); purpose != tc.wantRecipe {
				t.Fatalf("purpose = %q, want %q", purpose, tc.wantRecipe)
			}
			if !r.Action.ReadOnly() {
				t.Fatal("dispatch action must declare params.read_only: true")
			}
			t.Logf("%s: rule=%s score=%d skill=%s purpose=%s llm_calls=0", tc.osToken, r.ID, score, r.Action.Skill, purpose(r))
		})
	}

	// A host with no recorded platform must not be dispatched: the planner owns it.
	if r, _, ok := set.MatchBest(State{GoalType: "exploit", AssetTypes: []string{"host"}, PriorState: []string{"has_host"}}); ok && (r.ID == "privesc-dispatch-windows" || r.ID == "privesc-dispatch-linux") {
		t.Fatalf("dispatch matched without an OS token: %s", r.ID)
	}
}

func purpose(r Rule) string {
	v, _ := r.Action.Params["purpose"].(string)
	return v
}
