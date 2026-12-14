package recipes

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PackEntry binds one validated recipe file to its dispatch constraints (L2).
// The index is built only from successfully validated active bundles; a
// post-index file change invalidates the entry at dispatch-time rehash.
type PackEntry struct {
	RecipeID       string
	Path           string
	SHA256         string
	Phases         []string
	Capabilities   []string
	TargetClass    string
	Predecessors   []string
	TimeoutSeconds int
	SyncRunRef     string
}

// PackMeta overrides the constraints derived from a recipe itself.
type PackMeta struct {
	Phases         []string
	Capabilities   []string
	TargetClass    string
	Predecessors   []string
	TimeoutSeconds int
	SyncRunRef     string
}

// PackIndex is a local, bounded, validated-pack index over one directory.
type PackIndex struct {
	dir     string
	entries map[string]PackEntry
}

// DirForSkill resolves a skill name (including aliases) to its recipes dir.
func DirForSkill(root, skill string) string {
	if alias, ok := skillAliases[skill]; ok {
		skill = alias
	}
	return filepath.Join(root, skill, "recipes")
}

// BuildPackIndex loads and validates every recipe in dir and binds each file
// byte hash to its constraints. metas may be nil, in which case constraints
// derive from the recipe: phases from match.goal_type, capabilities from the
// distinct step tools, predecessors from preconditions, timeout from the
// maximum step timeout.
func BuildPackIndex(dir string, metas map[string]PackMeta) (*PackIndex, error) {
	set, err := LoadDir(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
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
	sort.Strings(paths)
	idx := &PackIndex{dir: dir, entries: map[string]PackEntry{}}
	fileOf := map[string]string{}
	for _, path := range paths {
		loaded, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		for _, r := range loaded {
			fileOf[r.ID] = path
		}
	}
	for _, r := range set.Recipes() {
		path := fileOf[r.ID]
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		entry := PackEntry{
			RecipeID:       r.ID,
			Path:           path,
			SHA256:         hex.EncodeToString(sum[:]),
			Phases:         append([]string(nil), r.Match.GoalType...),
			Predecessors:   append([]string(nil), r.Meta.Preconditions...),
			TimeoutSeconds: maxStepTimeout(r),
		}
		seen := map[string]bool{}
		for _, s := range r.Steps {
			if !seen[s.Tool] {
				seen[s.Tool] = true
				entry.Capabilities = append(entry.Capabilities, s.Tool)
			}
		}
		sort.Strings(entry.Capabilities)
		if m, ok := metas[r.ID]; ok {
			if len(m.Phases) > 0 {
				entry.Phases = m.Phases
			}
			if len(m.Capabilities) > 0 {
				entry.Capabilities = m.Capabilities
			}
			if m.TargetClass != "" {
				entry.TargetClass = m.TargetClass
			}
			if len(m.Predecessors) > 0 {
				entry.Predecessors = m.Predecessors
			}
			if m.TimeoutSeconds > 0 {
				entry.TimeoutSeconds = m.TimeoutSeconds
			}
			entry.SyncRunRef = m.SyncRunRef
		}
		idx.entries[r.ID] = entry
	}
	return idx, nil
}

func maxStepTimeout(r Recipe) int {
	max := 0
	for _, s := range r.Steps {
		if s.TimeoutSeconds > max {
			max = s.TimeoutSeconds
		}
	}
	return max
}

// Entry returns the indexed entry for id.
func (ix *PackIndex) Entry(id string) (PackEntry, bool) {
	if ix == nil {
		return PackEntry{}, false
	}
	e, ok := ix.entries[id]
	return e, ok
}

// Len reports the number of indexed recipes.
func (ix *PackIndex) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.entries)
}

// Check is the dispatch-time hash/capability/phase gate (L2). It rehashes the
// recipe file and denies on any mismatch before spawn. Empty phase,
// capability, or timeout arguments skip that dimension (used by callers that
// only pin hashes); evidence must always satisfy entry predecessors.
func (ix *PackIndex) Check(recipeID, phase, capability string, evidence []string, timeoutSeconds int) error {
	if ix == nil {
		return fmt.Errorf("recipes: pack index unavailable for %s", recipeID)
	}
	entry, ok := ix.entries[recipeID]
	if !ok {
		return fmt.Errorf("recipes: %s not in validated pack index", recipeID)
	}
	raw, err := os.ReadFile(entry.Path)
	if err != nil {
		return fmt.Errorf("recipes: %s rehash: %w", recipeID, err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != entry.SHA256 {
		return fmt.Errorf("recipes: %s changed since pack indexing (hash mismatch)", recipeID)
	}
	if phase != "" && !packContains(entry.Phases, phase) && !packContains(entry.Phases, "*") {
		return fmt.Errorf("recipes: %s not allowed in phase %s", recipeID, phase)
	}
	if capability != "" && !packContains(entry.Capabilities, capability) {
		return fmt.Errorf("recipes: %s lacks capability %s", recipeID, capability)
	}
	ev := map[string]bool{}
	for _, e := range evidence {
		ev[e] = true
	}
	for _, p := range entry.Predecessors {
		if !ev[p] {
			return fmt.Errorf("recipes: %s missing predecessor evidence %s", recipeID, p)
		}
	}
	if timeoutSeconds > 0 && entry.TimeoutSeconds > 0 && timeoutSeconds > entry.TimeoutSeconds {
		return fmt.Errorf("recipes: %s timeout %ds exceeds pack bound %ds", recipeID, timeoutSeconds, entry.TimeoutSeconds)
	}
	return nil
}

func packContains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
