package server

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"

	"forge/agent/recipes"
	"forge/internal/norma/skill"

	"gopkg.in/yaml.v3"
)

// referenceSkillAreas is the curated corpus-backed skill set added for the
// reference-extraction wave. Each directory holds one SKILL.md and at least one
// machine-readable recipe under recipes/*.yaml.
var referenceSkillAreas = []struct {
	Dir  string
	Name string
}{
	{"evasion-recipes", "evasion-recipes"},
	{"edr-interference-recipes", "edr-interference-recipes"},
	{"sandbox-detection-recipes", "sandbox-detection-recipes"},
	{"payload-generation-recipes", "payload-generation-recipes"},
	{"credential-export-recipes", "credential-export-recipes"},
	{"privilege-escalation-recipes", "privilege-escalation-recipes"},
	{"tunneling-recipes", "tunneling-recipes"},
}

// referenceSkillsExtraRecipeEnv lets the negative-path check feed a deliberately
// broken recipe from outside the repo. Unset (the default) keeps the test
// hermetic: only the seven curated directories are read.
const referenceSkillsExtraRecipeEnv = "FORGE_TEST_RECIPE_EXTRA"

var (
	referenceRecipeIDPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	referenceGoalTypeValues  = map[string]bool{"recon": true, "exploit": true, "post": true}
	referenceAssetTypeValues = map[string]bool{"web": true, "host": true, "network": true, "domain": true}
)

type referenceRecipe struct {
	ID    string                `yaml:"id"`
	Match referenceRecipeMatch  `yaml:"match"`
	Notes string                `yaml:"notes"`
	Steps []referenceRecipeStep `yaml:"steps"`
}

type referenceRecipeMatch struct {
	GoalType   referenceGoalTypes `yaml:"goal_type"`
	AssetType  string             `yaml:"asset_type"`
	PriorState []string           `yaml:"prior_state"`
}

type referenceGoalTypes []string

// UnmarshalYAML accepts both the scalar form (goal_type: recon) and the list
// form (goal_type: [recon, exploit]) the recipe schema allows.
func (g *referenceGoalTypes) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		value := strings.TrimSpace(node.Value)
		if value == "" {
			*g = nil
			return nil
		}
		*g = referenceGoalTypes{value}
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return err
	}
	*g = list
	return nil
}

type referenceRecipeStep struct {
	Tool            string         `yaml:"tool"`
	Params          map[string]any `yaml:"params"`
	NeedsLLM        *bool          `yaml:"needs_llm"`
	TimeoutSeconds  int            `yaml:"timeout_seconds"`
	ContinueOnError bool           `yaml:"continue_on_error"`
}

func TestReferenceSkills(t *testing.T) {
	root := referenceSkillsRepoRoot(t)

	for _, area := range referenceSkillAreas {
		t.Run(area.Dir, func(t *testing.T) {
			dir := filepath.Join(root, "skills", area.Dir)
			registry, err := skill.LoadDir(dir)
			if err != nil {
				t.Fatalf("LoadDir(%s): %v", dir, err)
			}
			loaded := registry.List()
			if len(loaded) != 1 {
				t.Fatalf("%s: loaded %d skills, want exactly 1 (a stray SKILL.md usually means malformed or extra fixture)", area.Dir, len(loaded))
			}
			got := loaded[0]
			if got.Name != area.Name {
				t.Errorf("%s: loader name = %q, want %q", area.Dir, got.Name, area.Name)
			}
			if strings.TrimSpace(got.Description) == "" {
				t.Errorf("%s: description is empty; frontmatter did not parse", area.Dir)
			}
			body := strings.TrimSpace(got.Instructions)
			if len(body) < 200 {
				t.Errorf("%s: body has %d chars, want >= 200", area.Dir, len(body))
			}
			recipes, err := filepath.Glob(filepath.Join(dir, "recipes", "*.yaml"))
			if err != nil {
				t.Fatalf("%s: glob recipes: %v", area.Dir, err)
			}
			if len(recipes) == 0 {
				t.Errorf("%s: no recipes/*.yaml", area.Dir)
			}
			t.Logf("loader name=%s body_chars=%d recipes=%d", got.Name, utf8.RuneCountInString(body), len(recipes))
		})
	}

	// Requirement 10.5: the privilege-escalation ladder name resolves to the
	// larger privesc-recipes catalog, not the three-file reference pack.
	skillsRoot := filepath.Join(root, "skills")
	alias, err := recipes.LoadSkill(skillsRoot, "privilege-escalation-recipes")
	if err != nil {
		t.Fatalf("load privilege-escalation alias: %v", err)
	}
	privesc, err := recipes.LoadSkill(skillsRoot, "privesc-recipes")
	if err != nil {
		t.Fatalf("load privesc-recipes: %v", err)
	}
	if alias.Len() != privesc.Len() || alias.Len() <= 3 {
		t.Fatalf("privilege-escalation alias recipes=%d, want the larger privesc catalog %d", alias.Len(), privesc.Len())
	}
}

// TestPropertyPrivilegeEscalationAlias is
// Feature: finding-verdict-and-outcomes, Property 11: Privilege-escalation catalog alias.
func TestPropertyPrivilegeEscalationAlias(t *testing.T) {
	skillsRoot := filepath.Join(referenceSkillsRepoRoot(t), "skills")
	alias, err := recipes.LoadSkill(skillsRoot, "privilege-escalation-recipes")
	if err != nil {
		t.Fatal(err)
	}
	privesc, err := recipes.LoadSkill(skillsRoot, "privesc-recipes")
	if err != nil {
		t.Fatal(err)
	}
	aliasIDs, privescIDs := recipeIDList(alias), recipeIDList(privesc)
	if strings.Join(aliasIDs, ",") != strings.Join(privescIDs, ",") {
		t.Fatalf("alias ids %v != privesc ids %v", aliasIDs, privescIDs)
	}
	f := func(n uint16) bool {
		_, err := recipes.LoadSkill(skillsRoot, fmt.Sprintf("nonexistent-skill-%d", n))
		return err != nil
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

func recipeIDList(s *recipes.Set) []string {
	ids := make([]string, 0, s.Len())
	for _, r := range s.Recipes() {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

func TestReferenceSkillsRecipes(t *testing.T) {
	root := referenceSkillsRepoRoot(t)

	seen := make(map[string]string)
	total := 0

	for _, area := range referenceSkillAreas {
		files, err := filepath.Glob(filepath.Join(root, "skills", area.Dir, "recipes", "*.yaml"))
		if err != nil {
			t.Fatalf("%s: glob recipes: %v", area.Dir, err)
		}
		sort.Strings(files)
		if len(files) == 0 {
			t.Errorf("%s: no recipes/*.yaml", area.Dir)
			continue
		}
		for _, file := range files {
			recipe := referenceLoadRecipe(t, file)
			referenceValidateRecipe(t, file, recipe)

			if previous, duplicate := seen[recipe.ID]; duplicate {
				t.Errorf("%s: duplicate recipe id %q (already used by %s)", file, recipe.ID, previous)
			}
			seen[recipe.ID] = file

			for i, step := range recipe.Steps {
				if step.NeedsLLM == nil {
					t.Errorf("%s: step %d must set needs_llm explicitly", file, i+1)
					continue
				}
				if *step.NeedsLLM {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(step.Tool)) {
				case "bash":
					if cmd, _ := step.Params["command"].(string); strings.TrimSpace(cmd) == "" {
						t.Errorf("%s: step %d bash step has no command", file, i+1)
					}
				case "http", "https":
					if u, _ := step.Params["url"].(string); strings.TrimSpace(u) == "" {
						t.Errorf("%s: step %d http step has no url", file, i+1)
					}
				default:
					t.Errorf("%s: step %d uses unsupported tool %q", file, i+1, step.Tool)
				}
			}
			if last := recipe.Steps[len(recipe.Steps)-1]; last.NeedsLLM == nil || !*last.NeedsLLM {
				t.Errorf("%s: last step must hand off to the planner", file)
			}
			t.Logf("recipe id=%s area=%s steps=%d", recipe.ID, area.Dir, len(recipe.Steps))
			total++
		}
	}

	if total == 0 {
		t.Fatal("no recipes found across the curated skill directories")
	}
	t.Logf("repo recipe summary: total=%d unique_ids=%d schema=ok", total, len(seen))

	// Negative-path hook: an externally supplied recipe is validated with the
	// same rules so a deliberately broken fixture fails this test.
	if extra := strings.TrimSpace(os.Getenv(referenceSkillsExtraRecipeEnv)); extra != "" {
		recipe := referenceLoadRecipe(t, extra)
		referenceValidateRecipe(t, extra, recipe)
	}
}

func referenceValidateRecipe(t *testing.T, file string, recipe referenceRecipe) {
	t.Helper()

	if recipe.ID == "" {
		t.Errorf("%s: missing id", file)
	} else if !referenceRecipeIDPattern.MatchString(recipe.ID) {
		t.Errorf("%s: id %q is not kebab-case", file, recipe.ID)
	}
	if strings.TrimSpace(recipe.Notes) == "" {
		t.Errorf("%s: notes is empty", file)
	}

	for _, goalType := range recipe.Match.GoalType {
		if !referenceGoalTypeValues[goalType] {
			t.Errorf("%s: unknown goal_type %q", file, goalType)
		}
	}
	if recipe.Match.AssetType != "" && !referenceAssetTypeValues[recipe.Match.AssetType] {
		t.Errorf("%s: unknown asset_type %q", file, recipe.Match.AssetType)
	}

	if len(recipe.Steps) == 0 {
		t.Errorf("%s: steps is empty or missing", file)
		return
	}
	for i, step := range recipe.Steps {
		if strings.TrimSpace(step.Tool) == "" {
			t.Errorf("%s: step %d has no tool", file, i+1)
		}
		if len(step.Params) == 0 {
			t.Errorf("%s: step %d has empty params", file, i+1)
		}
		if step.NeedsLLM == nil {
			t.Errorf("%s: step %d is missing needs_llm (must be a bool)", file, i+1)
		}
		if step.TimeoutSeconds <= 0 {
			t.Errorf("%s: step %d has timeout_seconds %d, want > 0", file, i+1, step.TimeoutSeconds)
		}
	}
}

func referenceLoadRecipe(t *testing.T, file string) referenceRecipe {
	t.Helper()

	f, err := os.Open(file)
	if err != nil {
		t.Fatalf("open recipe %s: %v", file, err)
	}
	defer f.Close()

	var recipe referenceRecipe
	decoder := yaml.NewDecoder(f)
	if err := decoder.Decode(&recipe); err != nil {
		t.Fatalf("parse recipe %s: %v", file, err)
	}
	return recipe
}

// referenceSkillsRepoRoot resolves the repository root from this test file's
// location, so the test works regardless of the working directory and needs no
// database or network access.
func referenceSkillsRepoRoot(t *testing.T) string {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed; cannot locate repo root")
	}
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", root, err)
	}
	return root
}
