package recipes

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// siteInspectFake records the declared tool calls without touching the network.
// The server package owns the real HTTP behaviour; here the contract under test
// is recipe discovery, schema shape, and the deterministic call order.
type siteInspectFake struct {
	calls []map[string]any
}

func (f *siteInspectFake) Call(_ context.Context, tool string, params map[string]any) (string, error) {
	if tool != "site_inspect" {
		return "", fmt.Errorf("unexpected tool %q", tool)
	}
	f.calls = append(f.calls, params)
	return `{"check":"` + fmt.Sprint(params["check"]) + `","findings":[]}`, nil
}

func loadSiteInspectionPack(t *testing.T) *Set {
	t.Helper()
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "site-inspection-recipes")
	if err != nil {
		t.Fatalf("LoadSkill: %v", err)
	}
	return set
}

func siteInspectionRecipe(t *testing.T, id string) Recipe {
	t.Helper()
	for _, r := range loadSiteInspectionPack(t).Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found", id)
	return Recipe{}
}

func TestSiteInspectionPackIsDiscovered(t *testing.T) {
	catalog, err := Scan(filepath.Join(repoRoot(t), "skills"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	set := catalog["site-inspection-recipes"]
	if set == nil {
		t.Fatal("site-inspection-recipes not discovered")
	}
	if set.Len() != 2 {
		t.Fatalf("recipes = %d, want sensitive-data-protection and guided-site-scan", set.Len())
	}
}

func TestSiteInspectionRecipesStayWithinDeclaredChecks(t *testing.T) {
	declared := map[string]bool{"sensitive-data": true, "guided": true}
	for _, id := range []string{"sensitive-data-protection", "guided-site-scan"} {
		r := siteInspectionRecipe(t, id)
		authorized := false
		for _, state := range r.Match.PriorState {
			if state == "target-authorization-confirmed" {
				authorized = true
			}
		}
		if !authorized {
			t.Errorf("%s: prior_state must require target-authorization-confirmed", id)
		}
		if len(r.Steps) == 0 {
			t.Fatalf("%s: no steps", id)
		}
		for i, step := range r.Steps {
			if step.NeedsLLM == nil || *step.NeedsLLM {
				t.Errorf("%s: step %d must be deterministic (needs_llm: false)", id, i+1)
			}
			if strings.TrimSpace(step.Tool) != "site_inspect" {
				t.Errorf("%s: step %d tool = %q, want site_inspect", id, i+1, step.Tool)
			}
			if step.TimeoutSeconds < MinTimeoutSeconds || step.TimeoutSeconds > MaxTimeoutSeconds {
				t.Errorf("%s: step %d timeout %d out of range", id, i+1, step.TimeoutSeconds)
			}
			check, _ := step.Params["check"].(string)
			if !declared[check] {
				t.Errorf("%s: step %d check = %q, outside the declared list", id, i+1, check)
			}
			if u, _ := step.Params["url"].(string); strings.TrimSpace(u) != "{url}" {
				t.Errorf("%s: step %d url = %q, want the {url} placeholder", id, i+1, u)
			}
		}
	}
}

func TestSensitiveDataProtectionRecipeRunsDeterministically(t *testing.T) {
	r := siteInspectionRecipe(t, "sensitive-data-protection")
	inv := &siteInspectFake{}
	res, err := Run(context.Background(), inv, r, map[string]any{"url": "https://example.test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Handoff || res.LLMCalls != 0 || len(res.Steps) != 1 {
		t.Fatalf("result = %+v, want one deterministic step", res)
	}
	if len(inv.calls) != 1 || inv.calls[0]["check"] != "sensitive-data" {
		t.Fatalf("calls = %v, want one sensitive-data check", inv.calls)
	}
}

func TestGuidedSiteScanFlowOrdersBaselineThenSweep(t *testing.T) {
	r := siteInspectionRecipe(t, "guided-site-scan")
	inv := &siteInspectFake{}
	res, err := Run(context.Background(), inv, r, map[string]any{"url": "https://example.test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Handoff || res.LLMCalls != 0 || len(res.Steps) != 2 {
		t.Fatalf("result = %+v, want two deterministic steps", res)
	}
	if len(inv.calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(inv.calls))
	}
	if inv.calls[0]["check"] != "guided" || inv.calls[1]["check"] != "sensitive-data" {
		t.Fatalf("call order = %v, want guided then sensitive-data", inv.calls)
	}
}
