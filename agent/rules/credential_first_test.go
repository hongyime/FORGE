package rules

import "testing"

// TestCredentialFirstRuleMatchesCredentialFact proves the shipped rule fires
// only when a credential fact produced the has_credential token, and that it
// outranks the broader credential-reuse rule while keeping noise at 2.
func TestCredentialFirstRuleMatchesCredentialFact(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}

	got, ok := set.Match(State{
		GoalType:   "exploit",
		AssetTypes: []string{"service"},
		PriorState: []string{"has_credential"},
	})
	if !ok || got.ID != "credential-first" {
		t.Fatalf("match = %+v ok=%v, want credential-first", got, ok)
	}

	// Without the credential token the rule must never fire, even when a
	// finding already exists (credential-reuse may match instead).
	if got, ok := set.Match(State{
		GoalType:   "exploit",
		AssetTypes: []string{"service"},
		PriorState: []string{"has_findings"},
	}); ok && got.ID == "credential-first" {
		t.Fatalf("fired without a credential fact: %+v", got)
	}

	// A credential fact outranks credential-reuse because reuse checking must
	// happen before new exploitation.
	got, ok = set.Match(State{
		GoalType:   "exploit",
		AssetTypes: []string{"service"},
		PriorState: []string{"has_credential", "has_findings"},
	})
	if !ok || got.ID != "credential-first" {
		t.Fatalf("precedence match = %+v ok=%v, want credential-first over credential-reuse", got, ok)
	}

	var credentialFirst, credentialReuse *Rule
	rules := set.Rules()
	for i := range rules {
		switch rules[i].ID {
		case "credential-first":
			credentialFirst = &rules[i]
		case "credential-reuse":
			credentialReuse = &rules[i]
		}
	}
	if credentialFirst == nil || credentialReuse == nil {
		t.Fatal("credential-first and credential-reuse must both be loaded with distinct ids")
	}
	if credentialFirst.Noise != 2 {
		t.Fatalf("noise = %d, want 2", credentialFirst.Noise)
	}
	if credentialFirst.Priority <= credentialReuse.Priority {
		t.Fatalf("priority = %d, want above credential-reuse %d", credentialFirst.Priority, credentialReuse.Priority)
	}
	if credentialFirst.Action.Kind() != "goal" {
		t.Fatalf("action kind = %q, want goal (no LLM call)", credentialFirst.Action.Kind())
	}
}
