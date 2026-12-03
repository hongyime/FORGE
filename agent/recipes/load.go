package recipes

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadDir loads every *.yaml / *.yml file in dir, validates each recipe, rejects
// duplicate ids, and returns the set in deterministic id order. Each file must
// contain one recipe mapping or a sequence of recipe mappings.
func LoadDir(dir string) (*Set, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("recipes: empty directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("recipes: read %s: %w", dir, err)
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".yaml", ".yml":
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("recipes: no .yaml files under %s", dir)
	}
	sort.Strings(paths)

	seen := map[string]string{}
	var all []Recipe
	for _, path := range paths {
		loaded, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		for _, r := range loaded {
			normalize(&r)
			if err := validate(r); err != nil {
				return nil, fmt.Errorf("recipes: %s: %w", filepath.Base(path), err)
			}
			if prev, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("recipes: duplicate id %q in %s and %s", r.ID, prev, filepath.Base(path))
			}
			seen[r.ID] = filepath.Base(path)
			all = append(all, r)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return &Set{recipes: all}, nil
}

// Scan loads every skill's recipes under a skills root:
//
//	<root>/<skill>/recipes/*.yaml
//
// It returns skill name -> recipe set. Skills without a recipes directory are
// skipped; a set is only returned for skills that declare at least one recipe.
// Recipe ids stay unique across the whole root.
func Scan(root string) (map[string]*Set, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("recipes: empty skills root")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("recipes: read %s: %w", root, err)
	}
	out := map[string]*Set{}
	seen := map[string]string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name(), "recipes")
		if st, statErr := os.Stat(dir); statErr != nil || !st.IsDir() {
			continue
		}
		set, err := LoadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, r := range set.recipes {
			if prev, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("recipes: duplicate id %q in %s and %s", r.ID, prev, e.Name())
			}
			seen[r.ID] = e.Name()
		}
		out[e.Name()] = set
	}
	return out, nil
}

// skillAliases maps a reference skill name onto the directory whose recipes it
// loads. The privilege-escalation ladder name resolves to the privesc-recipes
// catalog, so both names return the same recipe body (one catalog, not two).
var skillAliases = map[string]string{
	"privilege-escalation-recipes": "privesc-recipes",
}

// LoadSkill loads one skill's recipes from <root>/<skill>/recipes, resolving a
// skill alias first.
func LoadSkill(root, skill string) (*Set, error) {
	skill = strings.TrimSpace(skill)
	if !kebabID.MatchString(skill) {
		return nil, fmt.Errorf("recipes: invalid skill %q", skill)
	}
	if alias, ok := skillAliases[skill]; ok {
		skill = alias
	}
	return LoadDir(filepath.Join(root, skill, "recipes"))
}

func normalize(r *Recipe) {
	r.ID = strings.TrimSpace(r.ID)
	r.Notes = strings.TrimSpace(r.Notes)
	for i := range r.Match.GoalType {
		r.Match.GoalType[i] = strings.TrimSpace(r.Match.GoalType[i])
	}
	for i := range r.Match.AssetType {
		r.Match.AssetType[i] = strings.TrimSpace(r.Match.AssetType[i])
	}
	for i := range r.Match.PriorState {
		r.Match.PriorState[i] = strings.TrimSpace(r.Match.PriorState[i])
	}
	for i := range r.Steps {
		r.Steps[i].Tool = strings.TrimSpace(r.Steps[i].Tool)
		r.Steps[i].Transport = strings.TrimSpace(r.Steps[i].Transport)
		if r.Steps[i].Transport == "" {
			r.Steps[i].Transport = TransportLocal
		}
	}
	for i := range r.Vars {
		r.Vars[i] = strings.TrimSpace(r.Vars[i])
	}
}

func validate(r Recipe) error {
	if r.ID == "" {
		return errors.New("recipe id is required")
	}
	if !kebabID.MatchString(r.ID) {
		return fmt.Errorf("recipe id %q must be kebab-case", r.ID)
	}
	if r.Notes == "" {
		return fmt.Errorf("recipe %q notes are required", r.ID)
	}
	if len(r.Steps) == 0 {
		return fmt.Errorf("recipe %q must declare at least one step", r.ID)
	}
	declared, err := declaredVars(r)
	if err != nil {
		return fmt.Errorf("recipe %q: %w", r.ID, err)
	}
	for i, step := range r.Steps {
		if step.Tool == "" {
			return fmt.Errorf("recipe %q step %d has no tool", r.ID, i+1)
		}
		if len(step.Params) == 0 {
			return fmt.Errorf("recipe %q step %d has empty params", r.ID, i+1)
		}
		if step.NeedsLLM == nil {
			return fmt.Errorf("recipe %q step %d is missing needs_llm (must be a bool)", r.ID, i+1)
		}
		if step.TimeoutSeconds < MinTimeoutSeconds || step.TimeoutSeconds > MaxTimeoutSeconds {
			return fmt.Errorf("recipe %q step %d timeout_seconds %d out of range %d..%d",
				r.ID, i+1, step.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds)
		}
		switch step.Transport {
		case TransportLocal, TransportTarget, TransportProxy:
		default:
			return fmt.Errorf("recipe %q step %d unknown transport %q (want %s, %s or %s)",
				r.ID, i+1, step.Transport, TransportLocal, TransportTarget, TransportProxy)
		}
		for _, name := range placeholdersIn(step.Params) {
			if !declared[name] {
				return fmt.Errorf("recipe %q step %d uses undeclared placeholder {%s}; declare it in notes or vars", r.ID, i+1, name)
			}
		}
	}
	if err := r.Meta.Validate(); err != nil {
		return fmt.Errorf("recipe %q: %w", r.ID, err)
	}
	return nil
}

func declaredVars(r Recipe) (map[string]bool, error) {
	out := map[string]bool{}
	for name := range builtinVars {
		out[name] = true
	}
	for _, name := range r.Vars {
		if name == "" || !varName.MatchString(name) {
			return nil, fmt.Errorf("invalid vars entry %q", name)
		}
		out[name] = true
	}
	for _, name := range placeholderNames(r.Notes) {
		out[name] = true
	}
	return out, nil
}

// placeholdersIn returns the distinct placeholder names used by a params tree,
// sorted for deterministic error messages.
func placeholdersIn(v any) []string {
	set := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			for _, name := range placeholderNames(x) {
				set[name] = true
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func loadFile(path string) ([]Recipe, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("recipes: read %s: %w", path, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("recipes: %s: %w", filepath.Base(path), err)
	}
	if len(root.Content) == 0 {
		return nil, fmt.Errorf("recipes: %s: empty document", filepath.Base(path))
	}
	node := root.Content[0]
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	switch node.Kind {
	case yaml.SequenceNode:
		var list []Recipe
		if err := dec.Decode(&list); err != nil {
			return nil, fmt.Errorf("recipes: %s: %w", filepath.Base(path), err)
		}
		for i := range list {
			list[i].Meta.ApplyDefaults(node.Content[i])
		}
		return list, nil
	case yaml.MappingNode:
		var one Recipe
		if err := dec.Decode(&one); err != nil {
			return nil, fmt.Errorf("recipes: %s: %w", filepath.Base(path), err)
		}
		one.Meta.ApplyDefaults(node)
		return []Recipe{one}, nil
	}
	return nil, fmt.Errorf("recipes: %s: expected a recipe mapping or list", filepath.Base(path))
}
