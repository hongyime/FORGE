package rules

import (
	"strings"
	"testing"
)

// cloudDispatchRow is one row of the four-provider dispatch matrix: the pasted
// provider token, the rule it selects, and the capability tool the goal names.
type cloudDispatchRow struct {
	Provider string
	RuleID   string
	Tool     string
}

func cloudDispatchRows() []cloudDispatchRow {
	return []cloudDispatchRow{
		{"aws", "cloud-detect-aws", "aws_capabilities"},
		{"gcp", "cloud-detect-gcp", "gcp_capabilities"},
		{"azure", "cloud-detect-azure", "azure_capabilities"},
		{"k8s", "cloud-detect-k8s", "k8s_review"},
	}
}

// TestCloudDispatchRuleMatrix proves four provider tokens select four distinct
// goal rules and that each goal names the provider's read-only capability tool.
func TestCloudDispatchRuleMatrix(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	for _, row := range cloudDispatchRows() {
		t.Run(row.Provider, func(t *testing.T) {
			st := State{
				GoalType:   "recon",
				Services:   []string{"cloud-provider-" + row.Provider},
				PriorState: []string{"target-authorization-confirmed"},
			}
			rule, score, ok := set.MatchBest(st)
			if !ok {
				t.Fatalf("no rule matched %s evidence", row.Provider)
			}
			if rule.ID != row.RuleID {
				t.Fatalf("matched %s, want %s", rule.ID, row.RuleID)
			}
			if rule.Action.Kind() != "goal" {
				t.Fatalf("rule %s action = %+v, want a goal for a worker-bound capability tool", rule.ID, rule.Action)
			}
			if !strings.Contains(rule.Action.Goal, row.Tool) {
				t.Fatalf("rule %s goal %q does not name %s", rule.ID, rule.Action.Goal, row.Tool)
			}
			if !hasToken(rule.Preconditions, "target-authorization-confirmed") {
				t.Fatalf("rule %s preconditions %v lack target-authorization-confirmed", rule.ID, rule.Preconditions)
			}
			if rule.Match.Service != "cloud-provider-"+row.Provider {
				t.Fatalf("rule %s service = %q, want cloud-provider-%s", rule.ID, rule.Match.Service, row.Provider)
			}
			if rule.Match.PriorState != "target-authorization-confirmed" {
				t.Fatalf("rule %s prior_state = %q, want target-authorization-confirmed", rule.ID, rule.Match.PriorState)
			}
			t.Logf("%-5s -> %-18s tool=%-17s score=%d", row.Provider, rule.ID, row.Tool, score)
		})
	}

	shipped := 0
	for _, rule := range set.Rules() {
		if strings.HasPrefix(rule.ID, "cloud-detect-") {
			shipped++
		}
	}
	if shipped != len(cloudDispatchRows()) {
		t.Fatalf("cloud-detect rules = %d, matrix rows = %d", shipped, len(cloudDispatchRows()))
	}
}

// TestCloudDispatchRulesStaySilentWithoutProviderToken proves a cloud rule
// matches only when the provider token is present. The token itself is derived
// only after target authorization (server/cloud_dispatch_test.go).
func TestCloudDispatchRulesStaySilentWithoutProviderToken(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	st := State{
		GoalType:   "recon",
		AssetTypes: []string{"ip"},
		PriorState: []string{"target-authorization-confirmed", "has_ip"},
	}
	for _, rule := range set.Rules() {
		if !strings.HasPrefix(rule.ID, "cloud-detect-") {
			continue
		}
		if _, hit := rule.Score(st); hit {
			t.Fatalf("rule %s matched without a provider token", rule.ID)
		}
	}
}

// TestCloudDispatchNoiseOrdering proves the metadata order the loop depends on:
// dispatch is detection-band noise (N0-N1) at priority 100, above every active
// (N4-N5) rule, so passive detection is evaluated before active enumeration and
// cloud writes.
func TestCloudDispatchNoiseOrdering(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	maxActivePriority := 0
	minActiveNoise := 6
	for _, rule := range set.Rules() {
		if strings.HasPrefix(rule.ID, "cloud-detect-") || rule.Noise < 4 {
			continue
		}
		if rule.Priority > maxActivePriority {
			maxActivePriority = rule.Priority
		}
		if rule.Noise < minActiveNoise {
			minActiveNoise = rule.Noise
		}
	}
	cloud := 0
	for _, rule := range set.Rules() {
		if !strings.HasPrefix(rule.ID, "cloud-detect-") {
			continue
		}
		cloud++
		if rule.Noise > 1 {
			t.Errorf("rule %s noise = %d, want detection band 0-1", rule.ID, rule.Noise)
		}
		if rule.Priority != 100 {
			t.Errorf("rule %s priority = %d, want 100", rule.ID, rule.Priority)
		}
		if rule.Priority < maxActivePriority {
			t.Errorf("rule %s priority = %d, below active-rule priority %d", rule.ID, rule.Priority, maxActivePriority)
		}
		if rule.Noise >= minActiveNoise {
			t.Errorf("rule %s noise = %d, must stay below active-rule noise %d", rule.ID, rule.Noise, minActiveNoise)
		}
		if rule.Entry != "none" || len(rule.Produces) != 1 || rule.Produces[0] != "data" || !rule.Reversible {
			t.Errorf("rule %s metadata = entry=%s produces=%v reversible=%v, want read-only data dispatch", rule.ID, rule.Entry, rule.Produces, rule.Reversible)
		}
		t.Logf("%-18s priority=%d noise=%d", rule.ID, rule.Priority, rule.Noise)
	}
	if cloud != 4 {
		t.Fatalf("cloud-detect rules = %d, want 4", cloud)
	}
	t.Logf("active-rule priority ceiling = %d", maxActivePriority)
}

func hasToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}
