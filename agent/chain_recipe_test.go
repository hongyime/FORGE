package agent

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"forge/agent/recipes"
)

type chainRecipeInvoker struct{ calls []string }

func (i *chainRecipeInvoker) Call(_ context.Context, tool string, _ map[string]any) (string, error) {
	i.calls = append(i.calls, tool)
	return "ok", nil
}

func TestChainRecipesHaveMappingsAndDeterministicHandoffs(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	set, err := recipes.LoadSkill(filepath.Join(filepath.Dir(file), "..", "skills"), "chain-recipes")
	if err != nil {
		t.Fatalf("load chain recipes: %v", err)
	}
	if set.Len() != 5 {
		t.Fatalf("chain recipe count = %d, want 5", set.Len())
	}
	mapper, err := NewMITREMapper()
	if err != nil {
		t.Fatalf("load MITRE mappings: %v", err)
	}

	lastID := ""
	for _, recipe := range set.Recipes() {
		if recipe.ID <= lastID {
			t.Fatalf("recipes are not ordered: %q before %q", lastID, recipe.ID)
		}
		lastID = recipe.ID
		if len(mapper.Lookup(recipe.ID)) == 0 || mapper.Tactic(recipe.ID) == "" {
			t.Errorf("%s has no MITRE mapping", recipe.ID)
		}
		if len(recipe.Preconditions) == 0 {
			t.Errorf("%s has no declared preconditions", recipe.ID)
		}
		last := recipe.Steps[len(recipe.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s final step is not a planner handoff", recipe.ID)
		}
		if inverse, _ := last.Params["inverse"].(string); strings.TrimSpace(inverse) == "" {
			t.Errorf("%s has no declared inverse", recipe.ID)
		}

		invoker := &chainRecipeInvoker{}
		result, err := recipes.Run(context.Background(), invoker, recipe, map[string]any{
			"host": "fixture.example", "url": "https://fixture.example",
		})
		if err != nil {
			t.Errorf("%s run: %v", recipe.ID, err)
			continue
		}
		if !result.Handoff || result.LLMCalls != 0 || len(invoker.calls) != len(recipe.Steps)-1 {
			t.Errorf("%s result=%+v calls=%d", recipe.ID, result, len(invoker.calls))
		}
	}
}
