package server

import (
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/rules"
	"forge/db"
)

// cloudDispatchCase is one row of the provider-evidence matrix. Either facts or
// assets supply the evidence; want lists the provider-specific tokens the row
// must derive.
type cloudDispatchCase struct {
	name   string
	facts  []*db.Node
	assets []*db.Asset
	want   []string
}

func cloudDispatchCases() []cloudDispatchCase {
	return []cloudDispatchCase{
		{name: "aws provider fact", facts: []*db.Node{factWith(`{"provider":"aws","service":"S3","region":"us-east-1"}`)}, want: []string{"aws"}},
		{name: "aws range fact", facts: []*db.Node{factWith(`{"ip":"52.1.2.3","matched":true,"ranges":[{"provider":"aws","service":"AMAZON","region":"us-east-1","prefix":"52.0.0.0/11"}]}`)}, want: []string{"aws"}},
		{name: "gcp range fact", facts: []*db.Node{factWith(`{"ranges":[{"provider":"gcp","service":"Google Cloud","region":"us-central1","prefix":"34.0.0.0/8"}]}`)}, want: []string{"gcp"}},
		{name: "azure provider fact", facts: []*db.Node{factWith(`{"cloud":"azure","service":"Microsoft.Storage","region":"westeurope"}`)}, want: []string{"azure"}},
		{name: "aws dns convention kind", facts: []*db.Node{factWith(`{"matched":true,"provider":"aws","kind":"aws-s3-bucket","bucket":"acme","host":"acme.s3.amazonaws.com"}`)}, want: []string{"aws"}},
		{name: "gcp gcs cname kind", facts: []*db.Node{factWith(`{"matched":true,"provider":"gcp","kind":"gcp-gcs-cname","host":"c.storage.googleapis.com"}`)}, want: []string{"gcp"}},
		{name: "azure blob host", facts: []*db.Node{factWith(`{"matched":true,"host":"acme.blob.core.windows.net"}`)}, want: []string{"azure"}},
		{name: "aws bucket asset", assets: []*db.Asset{{Type: "service", URL: "https://acme.s3.us-east-1.amazonaws.com"}}, want: []string{"aws"}},
		{name: "gcp bucket asset", assets: []*db.Asset{{Type: "subdomain", Domain: "acme.storage.googleapis.com"}}, want: []string{"gcp"}},
		{name: "azure blob asset", assets: []*db.Asset{{Type: "service", URL: "https://acme.blob.core.windows.net"}}, want: []string{"azure"}},
		{name: "eks api host", facts: []*db.Node{factWith(`{"host":"abc123.gr7.us-east-1.eks.amazonaws.com"}`)}, want: []string{"aws", "k8s"}},
		{name: "gke api host", facts: []*db.Node{factWith(`{"host":"container.googleapis.com"}`)}, want: []string{"gcp", "k8s"}},
		{name: "aks api host", facts: []*db.Node{factWith(`{"host":"cluster.hcp.westeurope.azmk8s.io"}`)}, want: []string{"azure", "k8s"}},
		{name: "kubelet port", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(10250), "service": "ssl"}}}}, want: []string{"k8s"}},
		{name: "etcd port", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": "2379"}}}}, want: []string{"k8s"}},
		{name: "kubernetes service", assets: []*db.Asset{{Type: "service", ServiceName: "kubernetes", ServiceType: "http"}}, want: []string{"k8s"}},
		{name: "dashboard title", assets: []*db.Asset{{Type: "service", URL: "https://k8s.example.test", PageTitle: "Kubernetes Dashboard"}}, want: []string{"k8s"}},
		{name: "aws credential kind", facts: []*db.Node{factWith(`{"kind":"credential","cred_kind":"aws-access-key-id","hint":"AK**"}`)}, want: []string{"aws"}},
		{name: "gcp credential kind", facts: []*db.Node{factWith(`{"kind":"credential","cred_kind":"gcp-access-token","hint":"ya**"}`)}, want: []string{"gcp"}},
		{name: "azure credential kind", facts: []*db.Node{factWith(`{"kind":"credential","cred_kind":"azure-access-token","hint":"ey**"}`)}, want: []string{"azure"}},
		{name: "k8s credential kind", facts: []*db.Node{factWith(`{"kind":"credential","cred_kind":"k8s-token","hint":"ey**"}`)}, want: []string{"k8s"}},
		{name: "capability source", facts: []*db.Node{factWith(`{"kind":"cloud_capability","source":"aws_capabilities","service":"s3"}`)}, want: []string{"aws"}},
		{name: "asset provider extra", assets: []*db.Asset{{Type: "ip", Extra: map[string]any{"provider": "gcp"}}}, want: []string{"gcp"}},
		{name: "lookalike host", facts: []*db.Node{factWith(`{"host":"nots3.amazonaws.com.evil.test"}`)}},
		{name: "ordinary host", facts: []*db.Node{factWith(`{"host":"example.com"}`)}},
		{name: "unrelated port", assets: []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(8080)}}}}},
		{name: "unrelated credential", facts: []*db.Node{factWith(`{"kind":"credential","cred_kind":"api-token","hint":"ab**"}`)}},
		{name: "unknown provider", facts: []*db.Node{factWith(`{"provider":"digitalocean","service":"droplet"}`)}},
	}
}

// TestCloudDispatchProviderTokens proves the provider matrix: every positive
// evidence row derives exactly the expected provider tokens (plus the generic
// cloud-provider token recipes match), and every negative row derives none.
func TestCloudDispatchProviderTokens(t *testing.T) {
	for _, tc := range cloudDispatchCases() {
		t.Run(tc.name, func(t *testing.T) {
			prior := map[string]bool{}
			services := map[string]bool{}
			cloudProviderPriorState(tc.facts, tc.assets, true, prior, services)

			for _, provider := range tc.want {
				token := "cloud-provider-" + provider
				if !prior[token] {
					t.Fatalf("prior = %v, want %s", prior, token)
				}
				if !services[token] {
					t.Fatalf("services = %v, want derived selector %s", services, token)
				}
			}
			if len(tc.want) > 0 && !prior[priorCloudProvider] {
				t.Fatalf("prior = %v, want generic %s", prior, priorCloudProvider)
			}
			if len(tc.want) == 0 {
				for token := range prior {
					if strings.HasPrefix(token, priorCloudProvider) {
						t.Fatalf("prior = %v, want no cloud token for negative evidence", prior)
					}
				}
			}
			// No provider token may be invented beyond the row's evidence.
			for token := range prior {
				if !strings.HasPrefix(token, priorCloudProvider+"-") {
					continue
				}
				got := strings.TrimPrefix(token, priorCloudProvider+"-")
				found := false
				for _, want := range tc.want {
					if got == want {
						found = true
					}
				}
				if !found {
					t.Fatalf("prior = %v, derived unexpected %s", prior, token)
				}
			}
			t.Logf("prior=%v", prior)
		})
	}
}

// TestCloudDispatchRequiresTargetAuthorization proves every provider token is
// absent until the operator records target authorization, so no dispatch rule
// can fire on evidence alone.
func TestCloudDispatchRequiresTargetAuthorization(t *testing.T) {
	for _, tc := range cloudDispatchCases() {
		if len(tc.want) == 0 {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			prior := map[string]bool{}
			services := map[string]bool{}
			cloudProviderPriorState(tc.facts, tc.assets, false, prior, services)
			for token := range prior {
				if strings.HasPrefix(token, priorCloudProvider) {
					t.Fatalf("prior = %v, token %s derived without authorization", prior, token)
				}
			}
			if len(services) != 0 {
				t.Fatalf("services = %v, selectors derived without authorization", services)
			}
		})
	}
}

// TestCloudDispatchRulesFireOnlyWithAuthorization drives the real derived state
// into the seeded rule set: the matching provider rule wins for authorized
// evidence (including a bucket-only task with no ip asset) and no cloud-detect
// rule is selected before authorization.
func TestCloudDispatchRulesFireOnlyWithAuthorization(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	cases := []struct {
		name    string
		facts   []*db.Node
		assets  []*db.Asset
		want    string
		wantSvc string
	}{
		{
			name:    "aws ip evidence",
			facts:   []*db.Node{factWith(`{"provider":"aws","service":"s3","region":"us-east-1"}`)},
			assets:  []*db.Asset{{Type: "ip", OpenPorts: []map[string]any{{"port": float64(443)}}}},
			want:    "cloud-detect-aws",
			wantSvc: "cloud-provider-aws",
		},
		{
			name:    "gcp bucket-only evidence",
			facts:   nil,
			assets:  []*db.Asset{{Type: "subdomain", Domain: "acme.storage.googleapis.com"}},
			want:    "cloud-detect-gcp",
			wantSvc: "cloud-provider-gcp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authorized := ruleStateWithFacts("Enumerate the cloud attack surface", tc.assets, true, false, tc.facts)
			if !containsFold(authorized.Services, tc.wantSvc) {
				t.Fatalf("services = %v, want derived %s selector", authorized.Services, tc.wantSvc)
			}
			if !containsFold(authorized.PriorState, "target-authorization-confirmed") {
				t.Fatalf("prior = %v, want target-authorization-confirmed", authorized.PriorState)
			}
			rule, score, ok := set.MatchBest(authorized)
			if !ok || rule.ID != tc.want {
				t.Fatalf("authorized match = %q (ok=%v), want %s", rule.ID, ok, tc.want)
			}
			t.Logf("authorized rule=%s score=%d noise=%d", rule.ID, score, rule.Noise)

			unauthorized := ruleStateWithFacts("Enumerate the cloud attack surface", tc.assets, false, false, tc.facts)
			rule, _, ok = set.MatchBest(unauthorized)
			if ok && strings.HasPrefix(rule.ID, "cloud-detect-") {
				t.Fatalf("unauthorized state selected cloud rule %s", rule.ID)
			}
		})
	}
}
