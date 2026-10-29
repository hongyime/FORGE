package server

import (
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// cloudPrivescCase is one provider escalation path: the capability facts that
// document the permission, the rule the fact set must select, and the existing
// recipe id the rule dispatches.
type cloudPrivescCase struct {
	provider string
	name     string
	ruleID   string
	skill    string
	recipe   string
	facts    []string
}

func cloudPrivescCases() []cloudPrivescCase {
	return []cloudPrivescCase{
		{
			provider: "aws", name: "passrole plus runinstances", ruleID: "privesc-cloud-aws-passrole",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-passrole",
			facts: []string{
				`{"kind":"cloud_capability","service":"iam","action":"PassRole"}`,
				`{"kind":"cloud_capability","service":"ec2","action":"RunInstances"}`,
			},
		},
		{
			provider: "aws", name: "create policy version", ruleID: "privesc-cloud-aws-policy-version",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-policy-version",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"CreatePolicyVersion"}`},
		},
		{
			provider: "aws", name: "attach user policy", ruleID: "privesc-cloud-aws-attach-policy",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-attach-policy",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"AttachUserPolicy"}`},
		},
		{
			provider: "aws", name: "create access key", ruleID: "privesc-cloud-aws-create-key",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-create-key",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"CreateAccessKey"}`},
		},
		{
			provider: "aws", name: "assume role", ruleID: "privesc-cloud-aws-assume-role",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-assume-role",
			facts: []string{`{"kind":"cloud_capability","service":"sts","action":"AssumeRole"}`},
		},
		{
			provider: "aws", name: "trust backdoor", ruleID: "privesc-cloud-aws-trust-backdoor",
			skill: "cloud-recipes-aws", recipe: "aws-privesc-trust-backdoor",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"UpdateAssumeRolePolicy"}`},
		},
		{
			provider: "gcp", name: "token minting", ruleID: "privesc-cloud-gcp-token-mint",
			skill: "cloud-recipes-gcp", recipe: "gcp-token-minting",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"serviceAccounts.getAccessToken"}`},
		},
		{
			provider: "gcp", name: "service account key", ruleID: "privesc-cloud-gcp-sa-key",
			skill: "cloud-recipes-gcp", recipe: "gcp-workload-identity-backdoor",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"serviceAccountKeys.create"}`},
		},
		{
			provider: "gcp", name: "workload identity binding", ruleID: "privesc-cloud-gcp-workload-identity",
			skill: "cloud-recipes-gcp", recipe: "gcp-workload-identity-backdoor",
			facts: []string{`{"kind":"cloud_capability","service":"iam","action":"serviceAccounts.setIamPolicy"}`},
		},
		{
			provider: "azure", name: "key vault data plane", ruleID: "privesc-cloud-azure-keyvault",
			skill: "cloud-recipes-azure", recipe: "azure-keyvault-data-plane",
			facts: []string{`{"kind":"cloud_capability","service":"microsoft.keyvault","action":"vaults/secrets/getSecret"}`},
		},
		{
			provider: "azure", name: "contributor plus key vault control plane", ruleID: "privesc-cloud-azure-keyvault",
			skill: "cloud-recipes-azure", recipe: "azure-keyvault-data-plane",
			facts: []string{
				`{"kind":"cloud_capability","service":"azure","action":"Contributor"}`,
				`{"kind":"cloud_capability","service":"microsoft.keyvault","action":"vaults/read"}`,
			},
		},
		{
			provider: "azure", name: "role assignment", ruleID: "privesc-cloud-azure-role-assignment",
			skill: "cloud-recipes-azure", recipe: "azure-directory-role-escalation",
			facts: []string{`{"kind":"cloud_capability","service":"microsoft.authorization","action":"roleAssignments/write"}`},
		},
		{
			provider: "azure", name: "elevate access", ruleID: "privesc-cloud-azure-role-assignment",
			skill: "cloud-recipes-azure", recipe: "azure-directory-role-escalation",
			facts: []string{`{"kind":"cloud_capability","service":"microsoft.authorization","action":"elevateAccess"}`},
		},
		{
			provider: "azure", name: "app registration credentials", ruleID: "privesc-cloud-azure-app-credentials",
			skill: "cloud-recipes-azure", recipe: "azure-app-registration-credentials",
			facts: []string{`{"kind":"cloud_capability","service":"microsoft.directory","action":"applications/credentials/update"}`},
		},
		{
			provider: "k8s", name: "rbac to cluster admin", ruleID: "privesc-cloud-k8s-cluster-admin",
			skill: "cloud-recipes-k8s", recipe: "k8s-token-request",
			facts: []string{`{"kind":"cloud_capability","verb":"create","resource":"clusterrolebindings"}`},
		},
		{
			provider: "k8s", name: "service account token", ruleID: "privesc-cloud-k8s-sa-token",
			skill: "cloud-recipes-k8s", recipe: "k8s-sa-token-theft",
			facts: []string{`{"kind":"cloud_capability","verb":"get","resource":"secrets"}`},
		},
		{
			provider: "k8s", name: "token request", ruleID: "privesc-cloud-k8s-sa-token",
			skill: "cloud-recipes-k8s", recipe: "k8s-sa-token-theft",
			facts: []string{`{"kind":"cloud_capability","verb":"create","resource":"serviceaccounts/token"}`},
		},
		{
			provider: "k8s", name: "pod escape", ruleID: "privesc-cloud-k8s-pod-escape",
			skill: "cloud-recipes-k8s", recipe: "k8s-escape-privileged",
			facts: []string{`{"kind":"cloud_capability","verb":"create","resource":"pods/exec"}`},
		},
		{
			provider: "k8s", name: "kube-hunter escape finding", ruleID: "privesc-cloud-k8s-pod-escape",
			skill: "cloud-recipes-k8s", recipe: "k8s-escape-privileged",
			facts: []string{`{"kind":"cloud_capability","verb":"reported","resource":"Privileged Container"}`},
		},
	}
}

func cloudPrivescRuleSet(t *testing.T) *rules.Set {
	t.Helper()
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	return set
}

func cloudPrivescNodes(facts []string) []*db.Node {
	out := make([]*db.Node, 0, len(facts))
	for _, f := range facts {
		out = append(out, factWith(f))
	}
	return out
}

// TestCloudIdentityPrivescFires proves the documented permission set selects
// the provider's escalation rule and names the shipped recipe. The table log is
// the manual QA provider->rule->recipe output.
func TestCloudIdentityPrivescFires(t *testing.T) {
	set := cloudPrivescRuleSet(t)
	for _, tc := range cloudPrivescCases() {
		t.Run(tc.provider+"/"+tc.name, func(t *testing.T) {
			st := ruleStateWithFacts("privilege escalation in the authorized cloud account", nil, true, false, cloudPrivescNodes(tc.facts))
			r, score, ok := set.MatchBest(st)
			if !ok {
				t.Fatalf("no rule matched state %+v", st)
			}
			if r.ID != tc.ruleID {
				t.Fatalf("rule = %q (score %d), want %q", r.ID, score, tc.ruleID)
			}
			if r.Action.Kind() != "skill" || r.Action.Skill != tc.skill {
				t.Fatalf("action = %s/%q, want skill/%q", r.Action.Kind(), r.Action.Skill, tc.skill)
			}
			if purpose, _ := r.Action.Params["purpose"].(string); purpose != tc.recipe {
				t.Fatalf("purpose = %q, want %q", purpose, tc.recipe)
			}
			if !r.Action.ReadOnly() {
				t.Fatal("dispatch action must declare params.read_only: true")
			}
			if r.Noise != 5 {
				t.Fatalf("noise = %d, want 5 (identity write)", r.Noise)
			}
			t.Logf("%s: rule=%s score=%d skill=%s purpose=%s llm_calls=0", tc.provider, r.ID, score, r.Action.Skill, tc.recipe)
		})
	}
}

// privescCloudFired returns every cloud identity-privesc rule that scores
// against st. A negative test must not pass just because a higher-priority rule
// happened to win Match, so it inspects the whole set instead of the winner.
func privescCloudFired(set *rules.Set, st rules.State) []string {
	var fired []string
	for _, r := range set.Rules() {
		if !strings.HasPrefix(r.ID, "privesc-cloud-") {
			continue
		}
		if _, ok := r.Score(st); ok {
			fired = append(fired, r.ID)
		}
	}
	return fired
}

// TestCloudIdentityPrivescRequiresFact proves no escalation rule fires from
// authorization alone.
func TestCloudIdentityPrivescRequiresFact(t *testing.T) {
	set := cloudPrivescRuleSet(t)
	st := ruleStateWithFacts("privilege escalation in the authorized cloud account", nil, true, false, nil)
	if fired := privescCloudFired(set, st); len(fired) != 0 {
		t.Fatalf("rules fired without a cloud permission fact: %v", fired)
	}
}

// TestCloudIdentityPrivescRequiresAuthorization proves the derived tokens and
// every escalation rule are absent until the operator records authorization.
func TestCloudIdentityPrivescRequiresAuthorization(t *testing.T) {
	set := cloudPrivescRuleSet(t)
	for _, tc := range cloudPrivescCases() {
		t.Run(tc.provider+"/"+tc.name, func(t *testing.T) {
			st := ruleStateWithFacts("privilege escalation in the authorized cloud account", nil, false, false, cloudPrivescNodes(tc.facts))
			if fired := privescCloudFired(set, st); len(fired) != 0 {
				t.Fatalf("rules fired without authorization: %v", fired)
			}
		})
	}
}

// TestCloudIdentityPrivescProviderIsolation proves one provider's permission
// facts never select another provider's escalation rule, so the derived token
// cannot cross the AWS/GCP/Azure/K8s classification boundary.
func TestCloudIdentityPrivescProviderIsolation(t *testing.T) {
	set := cloudPrivescRuleSet(t)
	cases := cloudPrivescCases()
	for _, tc := range cases {
		for _, other := range cases {
			if other.provider == tc.provider {
				continue
			}
			st := ruleStateWithFacts("privilege escalation in the authorized cloud account", nil, true, false, cloudPrivescNodes(other.facts))
			if _, hit := ruleByID(t, set, tc.ruleID).Score(st); hit {
				t.Fatalf("rule %s fired on %s facts %v", tc.ruleID, other.provider, other.facts)
			}
		}
	}
}

// TestCloudIdentityPrivescNamesExistingRecipe asserts every rule purpose is a
// recipe id in the loaded pack, so a typo fails here instead of at dispatch.
func TestCloudIdentityPrivescNamesExistingRecipe(t *testing.T) {
	set := cloudPrivescRuleSet(t)
	packs := map[string]*recipes.Set{}
	for _, tc := range cloudPrivescCases() {
		t.Run(tc.provider+"/"+tc.recipe, func(t *testing.T) {
			pack := packs[tc.skill]
			if pack == nil {
				loaded, err := recipes.LoadSkill(skillsDir(), tc.skill)
				if err != nil {
					t.Fatalf("load %s: %v", tc.skill, err)
				}
				packs[tc.skill] = loaded
				pack = loaded
			}
			for _, rec := range pack.Recipes() {
				if rec.ID == tc.recipe {
					return
				}
			}
			t.Fatalf("recipe %q is not in %s", tc.recipe, tc.skill)
		})
	}
	// The rule file itself must reference the same recipe the case asserts.
	for _, tc := range cloudPrivescCases() {
		rule := ruleByID(t, set, tc.ruleID)
		if purpose, _ := rule.Action.Params["purpose"].(string); purpose != tc.recipe {
			t.Fatalf("rule %q purpose = %q, want %q", tc.ruleID, purpose, tc.recipe)
		}
	}
}
