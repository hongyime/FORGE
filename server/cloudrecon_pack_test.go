package server

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// cloudReconInvoker records recipe tool calls; every call succeeds.
type cloudReconInvoker struct{ calls []string }

func (i *cloudReconInvoker) Call(_ context.Context, tool string, _ map[string]any) (string, error) {
	i.calls = append(i.calls, tool)
	return "ok", nil
}

// TestReconRecipesPack loads the shipped pack through the real loader (strict
// fields + validation) and runs every recipe deterministically: no LLM call,
// only declared tools, and a planner handoff for the cloud-discovery recipes.
func TestReconRecipesPack(t *testing.T) {
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "recon-recipes")
	if err != nil {
		t.Fatalf("load recon-recipes: %v", err)
	}
	if set.Len() < 4 {
		t.Fatalf("recipes = %d, want at least the four cloud-discovery recipes", set.Len())
	}

	allowed := map[string]bool{
		"bash": true, "cloud_range_map": true, "cloud_dns_convention": true,
		"bucket_exposure_probe": true, "code_leak_search": true,
		"ptr_correlate": true, "connector_crtsh": true, "connector_wayback": true,
		"connector_urlscan": true,
	}
	typedRecon := map[string]bool{"ip-recon": true, "domain-recon": true}
	vars := map[string]any{
		"ip": "203.0.113.10", "host": "www.acme.com", "domain": "acme.com",
		"task_id": "task-fixture",
	}
	var ids []string
	for _, rec := range set.Recipes() {
		ids = append(ids, rec.ID)
		for i, step := range rec.Steps {
			if *step.NeedsLLM {
				continue
			}
			if !allowed[strings.ToLower(strings.TrimSpace(step.Tool))] {
				t.Errorf("%s step %d uses undeclared tool %q", rec.ID, i+1, step.Tool)
			}
		}
		inv := &cloudReconInvoker{}
		res, err := recipes.Run(context.Background(), inv, rec, vars)
		if err != nil {
			t.Errorf("%s: run: %v", rec.ID, err)
			continue
		}
		if res.LLMCalls != 0 {
			t.Errorf("%s: llm_calls = %d, want 0", rec.ID, res.LLMCalls)
		}
		if !typedRecon[rec.ID] && !res.Handoff {
			t.Errorf("%s: want a planner handoff, got %+v", rec.ID, res)
		}
	}
	sort.Strings(ids)
	want := []string{"bucket-exposure-probe", "cloud-dns-conventions", "cloud-range-map", "code-leak-search", "domain-recon", "ip-recon"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("recipe ids = %v, want %v", ids, want)
	}
}
