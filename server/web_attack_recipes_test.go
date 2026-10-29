package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// webAttackRecipeIDs are the recipes this ticket owns. Ticket 14 adds the
// advanced ids documented in the pack; they are absent here on purpose.
var webAttackRecipeIDs = []string{"domain-surface-sweep", "sqli-check", "default-cred-spray"}

var webAttackDocumentedIDs = []string{
	"domain-surface-sweep", "sqli-check", "default-cred-spray",
	"ssrf-oast-check", "ssti-xxe-deser-jwt-cors", "api-idor-bola", "web-vuln-followup",
}

func loadWebAttackRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "web-attack-recipes")
	if err != nil {
		t.Fatalf("load web-attack-recipes: %v", err)
	}
	return set
}

func webAttackRecipe(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found in web-attack-recipes", id)
	return recipes.Recipe{}
}

func webBashCommand(t *testing.T, step recipes.Step) string {
	t.Helper()
	cmd, _ := step.Params["command"].(string)
	return cmd
}

// recordingBash records the commands a recipe runs without touching a network.
type recordingBash struct{ commands []string }

func (r *recordingBash) Call(_ context.Context, tool string, params map[string]any) (string, error) {
	cmd, _ := params["command"].(string)
	if tool == "bash" && cmd != "" {
		r.commands = append(r.commands, cmd)
	}
	return "ok", nil
}

// TestWebAttackRecipesLoad proves every promised file passes the strict schema,
// carries capability metadata, and ends in a planner handoff.
func TestWebAttackRecipesLoad(t *testing.T) {
	set := loadWebAttackRecipes(t)
	for _, id := range webAttackRecipeIDs {
		r := webAttackRecipe(t, set, id)
		if len(r.Steps) < 3 {
			t.Errorf("%s: %d steps, want a guard, an attempt and a handoff", id, len(r.Steps))
		}
		if !strings.Contains(strings.ToLower(webBashCommand(t, r.Steps[0])), "command -v") {
			t.Errorf("%s: first step is not a binary-presence guard", id)
		}
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
		}
		for i, step := range r.Steps {
			if step.TimeoutSeconds < 1 || step.TimeoutSeconds > 300 {
				t.Errorf("%s step %d timeout %ds exceeds the pack bound", id, i+1, step.TimeoutSeconds)
			}
		}
		if r.Noise < 2 || r.Noise > 5 {
			t.Errorf("%s: noise %d outside the web pack range", id, r.Noise)
		}
		t.Logf("recipe=%s steps=%d noise=%d produces=%v reversible=%v", r.ID, len(r.Steps), r.Noise, r.Produces, r.Reversible)
	}
}

// TestDomainSurfaceSweepChain proves the chain order at execution time:
// vhost candidates, portal paths, login-form fingerprint, then handoff. It also
// pins the bounds and proves the sweep leaves the existing discovery rules to
// run instead of duplicating them.
func TestDomainSurfaceSweepChain(t *testing.T) {
	r := webAttackRecipe(t, loadWebAttackRecipes(t), "domain-surface-sweep")
	inv := &recordingBash{}
	res, err := recipes.Run(context.Background(), inv, r, map[string]any{
		"url": "https://app.example.test", "domain": "example.test", "task_id": "fixture",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Handoff || res.LLMCalls != 0 {
		t.Fatalf("handoff=%v llm_calls=%d, want true/0", res.Handoff, res.LLMCalls)
	}
	if len(inv.commands) != 4 {
		t.Fatalf("ran %d commands, want guard + vhost + paths + fingerprint", len(inv.commands))
	}
	if !strings.Contains(inv.commands[0], "command -v") {
		t.Errorf("step 1 is not the guard: %s", inv.commands[0])
	}
	if !strings.Contains(inv.commands[1], "Host: FUZZ.") || !strings.Contains(inv.commands[1], "-rate 50") || !strings.Contains(inv.commands[1], "-maxtime 40") {
		t.Errorf("step 2 is not the bounded vhost fuzz: %s", inv.commands[1])
	}
	if !strings.Contains(inv.commands[2], "for p in / /login") || !strings.Contains(inv.commands[2], `path=$p status=$code`) {
		t.Errorf("step 3 is not the portal-path status pass: %s", inv.commands[2])
	}
	if !strings.Contains(inv.commands[3], "portal_path=$p") || !strings.Contains(inv.commands[3], `type=.password`) {
		t.Errorf("step 4 is not the login-form fingerprint: %s", inv.commands[3])
	}
	t.Logf("sweep_chain=%d order=guard,vhost,paths,portal-fingerprint,handoff", len(inv.commands))
	chain := strings.Join(inv.commands, "\n")
	for _, duplicated := range []string{"common.txt", "nuclei", "crtsh", "dig "} {
		if strings.Contains(chain, duplicated) {
			t.Errorf("sweep repeats lower-priority discovery %q", duplicated)
		}
	}
	if strings.Contains(chain, "eval ") {
		t.Error("sweep command uses eval")
	}
}

// TestLoginPortalRuleMatch proves the rule matches only the exploit state for a
// service asset that already carries a URL, and that its goal names the spray
// recipe without executing it.
func TestLoginPortalRuleMatch(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	portal := []*db.Asset{{Type: "service", URL: "https://portal.example.test/login"}}
	st := ruleState("Exploit the login portal", portal, true, false)
	rule, score, ok := set.MatchBest(st)
	if !ok || rule.ID != "login-portal-found" {
		t.Fatalf("matched %q score=%d ok=%v, want login-portal-found", rule.ID, score, ok)
	}
	if rule.Action.Kind() != "goal" || !strings.Contains(rule.Action.Goal, "default-cred-spray") {
		t.Errorf("rule action=%+v, want a goal naming default-cred-spray", rule.Action)
	}
	t.Logf("rule=%s score=%d action=%s noise=%d", rule.ID, score, rule.Action.Goal, rule.Noise)
	if rule.Noise != 2 || rule.Reversible || len(rule.Produces) == 0 {
		t.Errorf("rule metadata noise=%d reversible=%v produces=%v", rule.Noise, rule.Reversible, rule.Produces)
	}
	if got, _, _ := set.MatchBest(ruleState("Recon the login portal", portal, true, false)); got.ID == "login-portal-found" {
		t.Error("login-portal-found matched a recon goal")
	}
	if got, _, _ := set.MatchBest(ruleState("Exploit the web service", []*db.Asset{{Type: "service"}}, true, false)); got.ID == "login-portal-found" {
		t.Error("login-portal-found matched a service without a URL")
	}
}

// TestWebAttackRecipesDocumented pins the pack contract: every shipped and
// reserved id appears in SKILL.md.
func TestWebAttackRecipesDocumented(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "web-attack-recipes", "SKILL.md"))
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	doc := string(raw)
	for _, id := range webAttackDocumentedIDs {
		if !strings.Contains(doc, "`"+id+"`") {
			t.Errorf("SKILL.md does not list recipe id %q", id)
		}
	}
	if len(doc) < 3000 {
		t.Errorf("SKILL.md is %d bytes, want the full pack contract", len(doc))
	}
}
