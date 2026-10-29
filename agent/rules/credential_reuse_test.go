package rules

import "testing"

// TestCredentialReuseRuleMatchesCredentialFindingOnService asserts the shipped
// rule fires only when both signals are present: a harvested-credential finding
// and a same-service asset in the task state.
func TestCredentialReuseRuleMatchesCredentialFindingOnService(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}

	got, ok := set.Match(State{
		GoalType:   "exploit",
		AssetTypes: []string{"service"},
		PriorState: []string{"has_findings"},
	})
	if !ok || got.ID != "credential-reuse" {
		t.Fatalf("match = %+v ok=%v, want credential-reuse", got, ok)
	}

	// No credential finding: only read-only recon rules could match, never reuse.
	if got, ok := set.Match(State{GoalType: "exploit", AssetTypes: []string{"service"}}); ok && got.ID == "credential-reuse" {
		t.Fatalf("rule fired without a credential finding: %+v", got)
	}
	// No service asset: a generic follow-up may match, but not reuse.
	if got, ok := set.Match(State{GoalType: "exploit", AssetTypes: []string{"ip"}, PriorState: []string{"has_findings"}}); ok && got.ID == "credential-reuse" {
		t.Fatalf("rule fired without a service asset: %+v", got)
	}

	for _, r := range set.Rules() {
		if r.ID == "credential-reuse" && r.Noise != 4 {
			t.Fatalf("noise = %d, want 4 (N4)", r.Noise)
		}
	}
}
