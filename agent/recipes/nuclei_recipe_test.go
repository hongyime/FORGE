package recipes

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestNucleiRecipesEmitJSONL is a content lint over the tracked nuclei packs.
// The server parses nuclei output as JSONL, so a recipe that omits -jsonl can
// emit matches that never become findings.
func TestNucleiRecipesEmitJSONL(t *testing.T) {
	set, err := LoadSkill(filepath.Join(repoRoot(t), "skills"), "nuclei-recipes")
	if err != nil {
		t.Fatalf("load nuclei-recipes: %v", err)
	}
	checked := 0
	for _, rec := range set.Recipes() {
		for _, step := range rec.Steps {
			cmd, _ := step.Params["command"].(string)
			if !strings.Contains(cmd, "nuclei ") {
				continue
			}
			checked++
			if !strings.Contains(cmd, " -jsonl") {
				t.Errorf("nuclei-recipes/%s runs nuclei without -jsonl: %s", rec.ID, cmd)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no nuclei steps found in the tracked pack")
	}
}
