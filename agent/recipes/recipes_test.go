package recipes

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"testing/quick"
)

func recipeIDs(s *Set) []string {
	ids := make([]string, 0, s.Len())
	for _, r := range s.Recipes() {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

func equalRecipeIDs(a, b *Set) bool {
	ida, idb := recipeIDs(a), recipeIDs(b)
	if len(ida) != len(idb) {
		return false
	}
	for i := range ida {
		if ida[i] != idb[i] {
			return false
		}
	}
	return true
}

// TestLoadSkillAliasAndUnknown is the R1 example: the privilege-escalation name
// and privesc-recipes return the same catalog body, and an unknown skill errors.
func TestLoadSkillAliasAndUnknown(t *testing.T) {
	root := filepath.Join(repoRoot(t), "skills")
	alias, err := LoadSkill(root, "privilege-escalation-recipes")
	if err != nil {
		t.Fatalf("load alias: %v", err)
	}
	canonical, err := LoadSkill(root, "privesc-recipes")
	if err != nil {
		t.Fatalf("load privesc: %v", err)
	}
	if !equalRecipeIDs(alias, canonical) {
		t.Fatalf("alias ids %v != privesc ids %v", recipeIDs(alias), recipeIDs(canonical))
	}
	if alias.Len() <= 3 {
		t.Fatalf("alias returned %d recipes, want the larger privesc catalog", alias.Len())
	}
	if _, err := LoadSkill(root, "no-such-skill-xyz"); err == nil {
		t.Fatal("unknown skill did not return an error")
	}
}

// TestPropertyPrivilegeEscalationAlias is
// Feature: finding-verdict-and-outcomes, Property 11: Privilege-escalation catalog alias.
func TestPropertyPrivilegeEscalationAlias(t *testing.T) {
	root := filepath.Join(repoRoot(t), "skills")
	alias, err := LoadSkill(root, "privilege-escalation-recipes")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := LoadSkill(root, "privesc-recipes")
	if err != nil {
		t.Fatal(err)
	}
	if !equalRecipeIDs(alias, canonical) {
		t.Fatalf("alias ids %v != privesc ids %v", recipeIDs(alias), recipeIDs(canonical))
	}
	f := func(n uint16) bool {
		_, err := LoadSkill(root, fmt.Sprintf("nonexistent-skill-%d", n))
		return err != nil
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

func writeRecipeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(file)))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", root, err)
	}
	return root
}

// TestSeededRecipesLoad proves every skills/*/recipes/*.yaml file in the repo
// passes the schema and placeholder checks.
func TestSeededRecipesLoad(t *testing.T) {
	catalog, err := Scan(filepath.Join(repoRoot(t), "skills"))
	if err != nil {
		t.Fatalf("Scan seeded skills: %v", err)
	}
	want := []string{
		"credential-export-recipes", "edr-interference-recipes", "evasion-edr-recipes",
		"evasion-recipes", "payload-generation-recipes", "privilege-escalation-recipes",
		"sandbox-detection-recipes", "tunneling-recipes",
	}
	total := 0
	for _, skill := range want {
		set := catalog[skill]
		if set == nil || set.Len() == 0 {
			t.Errorf("skill %s: no recipes loaded", skill)
			continue
		}
		total += set.Len()
	}
	if total < len(want)*2 {
		t.Errorf("loaded %d recipes across %d skills, want at least the baseline + executable pair per skill (%d)", total, len(want), len(want)*2)
	}
}

func TestMatchLexicalPrecedenceAndSemantics(t *testing.T) {
	dir := t.TempDir()
	writeRecipeFile(t, dir, "b.yaml", `id: second-recipe
match: {goal_type: recon, asset_type: [web, host]}
notes: "n"
steps:
  - {tool: bash, params: {command: "true"}, needs_llm: false, timeout_seconds: 5, continue_on_error: false}
`)
	writeRecipeFile(t, dir, "a.yaml", `id: first-recipe
match:
  goal_type: [exploit, recon]
  asset_type: web
  prior_state: [has_url, has_service]
notes: "n"
steps:
  - {tool: bash, params: {command: "true"}, needs_llm: false, timeout_seconds: 5, continue_on_error: false}
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := set.Match(State{GoalType: "RECON", AssetTypes: []string{"web"}, PriorState: []string{"HAS_URL", "has_service"}})
	if !ok || got.ID != "first-recipe" {
		t.Fatalf("match=%+v ok=%v, want first-recipe (lexical id wins)", got, ok)
	}
	if got, ok := set.Match(State{GoalType: "recon", AssetTypes: []string{"web"}, PriorState: []string{"has_url"}}); ok && got.ID == "first-recipe" {
		t.Fatal("prior_state is AND: a partial match must not select first-recipe")
	}
	if got, ok := set.Match(State{GoalType: "recon", AssetTypes: []string{"host"}, PriorState: []string{"has_url", "has_service"}}); !ok || got.ID != "second-recipe" {
		t.Fatalf("asset_type list is OR; got %+v ok=%v", got, ok)
	}
	ids := set.Recipes()
	if len(ids) != 2 || ids[0].ID != "first-recipe" || ids[1].ID != "second-recipe" {
		t.Fatalf("evaluation order = %+v, want lexical id order", ids)
	}
}

func TestLoadDirRejectsMalformedRecipes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"bad-id", "id: Bad_ID\nnotes: n\nsteps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5}]\n", "kebab-case"},
		{"no-steps", "id: no-steps\nnotes: n\nsteps: []\n", "at least one step"},
		{"no-needs-llm", "id: no-llm\nnotes: n\nsteps: [{tool: bash, params: {x: y}, timeout_seconds: 5}]\n", "missing needs_llm"},
		{"bad-timeout", "id: bad-timeout\nnotes: n\nsteps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 1861}]\n", "out of range"},
		{"no-params", "id: no-params\nnotes: n\nsteps: [{tool: bash, needs_llm: false, timeout_seconds: 5}]\n", "empty params"},
		{"undeclared-placeholder", "id: undeclared\nnotes: n\nsteps: [{tool: bash, params: {x: '{typo}'}, needs_llm: false, timeout_seconds: 5}]\n", "undeclared placeholder"},
		{"unknown-field", "id: unknown-field\nnotes: n\nbogus: true\nsteps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5}]\n", "field bogus"},
		{"bad-transport", "id: bad-transport\nnotes: n\nsteps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5, transport: satellite}]\n", "unknown transport"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRecipeFile(t, dir, "r.yaml", tc.body)
			_, err := LoadDir(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadDir err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLoadDirAcceptsExecutableSuffix(t *testing.T) {
	dir := t.TempDir()
	writeRecipeFile(t, dir, "r.yaml", "id: lolbin-cscript.exe\nnotes: n\nsteps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5}]\n")
	if _, err := LoadDir(dir); err != nil {
		t.Fatalf("executable suffix should be valid: %v", err)
	}
}
