package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serviceStateChangingRecipes are the recipes whose attempt is credentialed
// (a logged spray) or whose service exposes a write path. They must carry
// reversible: false so the planner records the inverse before any write.
var serviceStateChangingRecipes = map[string]bool{
	"mssql-xp-cmdshell":       true,
	"mysql-weak-creds":        true,
	"postgres-trust-copy":     true,
	"oracle-default-accounts": true,
	"redis-unauth-config":     true,
}

// serviceWriteRecipes expose an explicit write path (command execution or a
// config write) whose inverse must be named in the recipe notes.
var serviceWriteRecipes = map[string]bool{
	"mssql-xp-cmdshell":   true,
	"mysql-weak-creds":    true,
	"postgres-trust-copy": true,
	"redis-unauth-config": true,
}

// TestServiceAttackRecipeStateChangingMarked proves the credentialed or
// state-writing recipes are marked non-reversible, document the inverse, keep
// the write in the planner handoff, never use eval, and never echo a spray
// secret (hydra output goes to a private temp file and only a hit count leaves
// the step).
func TestServiceAttackRecipeStateChangingMarked(t *testing.T) {
	set := loadServiceRecipes(t)
	for id := range serviceStateChangingRecipes {
		t.Run(id, func(t *testing.T) {
			r := serviceRecipeByID(t, set, id)
			if r.Reversible {
				t.Errorf("%s: reversible must be false for a credentialed or write-capable recipe", id)
			}
			if serviceWriteRecipes[id] && !strings.Contains(strings.ToLower(r.Notes), "inverse") {
				t.Errorf("%s: notes do not document the inverse of the write path", id)
			}
			last := r.Steps[len(r.Steps)-1]
			if last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Fatalf("%s: last step must be the planner handoff", id)
			}
			attempts := 0
			for _, step := range r.Steps[:len(r.Steps)-1] {
				cmd := serviceStepCommand(step)
				if strings.Contains(cmd, "eval ") {
					t.Errorf("%s: command uses eval", id)
				}
				if strings.Contains(cmd, "hydra") {
					if !strings.Contains(cmd, ">") {
						t.Errorf("%s: hydra step does not redirect its credential output", id)
					}
					if strings.Contains(cmd, "password") {
						t.Errorf("%s: hydra step names a password on stdout", id)
					}
				}
				if strings.Contains(cmd, "command -v") && !strings.Contains(cmd, "for ") {
					attempts++
				}
			}
			if attempts == 0 {
				t.Errorf("%s: no bounded attempt before the handoff", id)
			}
		})
	}
}

// TestServiceAttackRecipesDocumented proves SKILL.md names every recipe id in
// the pack contract, including the rows tickets 11 and 12 create in parallel.
func TestServiceAttackRecipesDocumented(t *testing.T) {
	path := filepath.Join("..", "skills", "service-attack-recipes", "SKILL.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	doc := string(raw)
	for _, id := range serviceRecipeIDsDocumented {
		if !strings.Contains(doc, "`"+id+"`") {
			t.Errorf("SKILL.md does not list recipe id %q", id)
		}
	}
	if len(doc) < 2000 {
		t.Errorf("SKILL.md is %d bytes, want the full pack contract", len(doc))
	}
	t.Logf("SKILL.md documents %d recipe ids", len(serviceRecipeIDsDocumented))
}

// TestServiceAttackRecipesMatchDispatch pins the recipe ids to the Phase 3
// dispatch table (the single source of truth) and checks that every goal-kind
// dispatch is backed by an irreversible recipe, while the read-only skill
// dispatches stay reversible.
func TestServiceAttackRecipesMatchDispatch(t *testing.T) {
	set := loadServiceRecipes(t)
	owned := map[string]bool{}
	for _, id := range serviceRecipeIDs {
		owned[id] = true
	}
	seen := map[string]bool{}
	for _, row := range serviceDispatchRows {
		for _, target := range row.Targets {
			if !owned[target.Recipe] {
				continue
			}
			seen[target.Recipe] = true
			r := serviceRecipeByID(t, set, target.Recipe)
			switch row.Dispatch {
			case dispatchGoal:
				if r.Reversible {
					t.Errorf("%s: goal-kind dispatch must map to reversible: false", target.Recipe)
				}
			case dispatchSkill:
				if !r.Reversible {
					t.Errorf("%s: read-only skill dispatch must map to reversible: true", target.Recipe)
				}
			}
			t.Logf("%-6s %-13s -> %-24s kind=%s reversible=%t noise=%d",
				target.Port, row.Service, target.Recipe, row.Dispatch, r.Reversible, r.Noise)
		}
	}
	for id := range owned {
		if !seen[id] {
			t.Errorf("recipe %q is not named by any service dispatch row", id)
		}
	}
}
