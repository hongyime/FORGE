package server

import (
	"path/filepath"
	"testing"

	"forge/agent/rules"
	"forge/db"
)

func ruleByID(t *testing.T, set *rules.Set, id string) rules.Rule {
	t.Helper()
	for _, r := range set.Rules() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("rule %q not in the loaded set", id)
	return rules.Rule{}
}

// TestIPDomainCorrelateRuleMatchesAssetState proves the deterministic rule
// fires exactly when one side of the asset graph is missing: an IP with no bound
// domain, or a subdomain with no resolved address. It must stay silent once the
// two sides are joined.
func TestIPDomainCorrelateRuleMatchesAssetState(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	ipRule := ruleByID(t, set, "ip-domain-correlate")
	domainRule := ruleByID(t, set, "domain-ip-correlate")
	for _, r := range []rules.Rule{ipRule, domainRule} {
		if r.Action.Kind() != "tool" || r.Action.Name() != "ptr_correlate" || !r.Action.ReadOnly() {
			t.Fatalf("rule %s action = %+v, want read-only tool ptr_correlate", r.ID, r.Action)
		}
	}

	cases := []struct {
		name    string
		assets  []*db.Asset
		rule    rules.Rule
		wantHit bool
	}{
		{
			name:    "ip without a bound domain",
			assets:  []*db.Asset{{Type: "ip", IP: "192.0.2.50"}},
			rule:    ipRule,
			wantHit: true,
		},
		{
			name:    "subdomain without an address",
			assets:  []*db.Asset{{Type: "subdomain", Domain: "www.example.test"}},
			rule:    domainRule,
			wantHit: true,
		},
		{
			name: "both sides already known",
			assets: []*db.Asset{
				{Type: "ip", IP: "192.0.2.50", BoundDomains: []string{"www.example.test"}},
				{Type: "subdomain", Domain: "www.example.test", RecordType: "A", RecordValue: []string{"192.0.2.50"}},
			},
			rule:    ipRule,
			wantHit: false,
		},
		{
			name: "both sides already known (domain rule)",
			assets: []*db.Asset{
				{Type: "ip", IP: "192.0.2.50", BoundDomains: []string{"www.example.test"}},
				{Type: "subdomain", Domain: "www.example.test", RecordType: "A", RecordValue: []string{"192.0.2.50"}},
			},
			rule:    domainRule,
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := ruleState("Recon the target", tc.assets, false, false)
			_, hit := tc.rule.Score(st)
			if hit != tc.wantHit {
				t.Fatalf("rule %s score matched=%v, want %v (state %+v)", tc.rule.ID, hit, tc.wantHit, st)
			}
			// A matching correlation rule always names the read-only tool, so a
			// hit here is exactly the deterministic dispatch the ticket requires.
			if hit && !tc.rule.Action.ReadOnly() {
				t.Fatalf("rule %s emitted without read_only", tc.rule.ID)
			}
		})
	}
}
