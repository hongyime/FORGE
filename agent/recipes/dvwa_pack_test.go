package recipes

import (
	"path/filepath"
	"testing"
)

// TestDVWARecipesLoad proves every declared DVWA recipe is present and passes
// the recipe schema (ids, placeholders, timeouts, capability metadata).
func TestDVWARecipesLoad(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "dvwa-recipes")
	if err != nil {
		t.Fatalf("load dvwa pack: %v", err)
	}
	want := []string{
		"dvwa-sqli",
		"dvwa-cmdi",
		"dvwa-xss-reflected",
		"dvwa-bruteforce",
	}
	for _, id := range want {
		mustRecipe(t, set, id)
	}
	if set.Len() != len(want) {
		t.Fatalf("recipes = %d, want %d", set.Len(), len(want))
	}
}

// TestDVWARecipesPlaceholders proves every recipe declares the required
// dvwa_base_url and dvwa_session placeholders.
func TestDVWARecipesPlaceholders(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "dvwa-recipes")
	if err != nil {
		t.Fatalf("load dvwa pack: %v", err)
	}
	for _, id := range []string{"dvwa-sqli", "dvwa-cmdi", "dvwa-xss-reflected", "dvwa-bruteforce"} {
		r := mustRecipe(t, set, id)
		if !hasVar(r, "dvwa_base_url") {
			t.Errorf("recipe %s missing var dvwa_base_url", id)
		}
		if !hasVar(r, "dvwa_session") {
			t.Errorf("recipe %s missing var dvwa_session", id)
		}
	}
}

// TestDVWARecipesAuthorization proves every recipe requires the dvwa-reachable
// prior_state token, ensuring they only run against a confirmed lab target.
func TestDVWARecipesAuthorization(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "dvwa-recipes")
	if err != nil {
		t.Fatalf("load dvwa pack: %v", err)
	}
	for _, id := range []string{"dvwa-sqli", "dvwa-cmdi", "dvwa-xss-reflected", "dvwa-bruteforce"} {
		r := mustRecipe(t, set, id)
		if !hasPriorState(r, "dvwa-reachable") {
			t.Errorf("recipe %s prior_state = %v, want dvwa-reachable", id, r.Match.PriorState)
		}
	}
}

// TestDVWARecipesBoundedTimeouts proves every step has an explicit timeout.
func TestDVWARecipesBoundedTimeouts(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "dvwa-recipes")
	if err != nil {
		t.Fatalf("load dvwa pack: %v", err)
	}
	for _, id := range []string{"dvwa-sqli", "dvwa-cmdi", "dvwa-xss-reflected", "dvwa-bruteforce"} {
		r := mustRecipe(t, set, id)
		if len(r.Steps) == 0 {
			t.Errorf("recipe %s has no steps", id)
			continue
		}
		for i, step := range r.Steps {
			if step.TimeoutSeconds == 0 {
				t.Errorf("recipe %s step %d has zero timeout", id, i+1)
			}
		}
	}
}
