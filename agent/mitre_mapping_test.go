package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var mitreTechniqueID = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)

func TestMITREMappingCoversCVERecipes(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(filepath.Dir(file))
	// Enumerate the tracked seed corpus, not the on-disk workspace: the recipe
	// sync cron and nuclei watcher generate hundreds of unmapped recipes into
	// the same directory at runtime, and those are not this mapping's burden.
	if _, err := os.Stat(filepath.Join(root, ".git")); os.IsNotExist(err) {
		t.Skip("no .git at repo root; tracked-corpus enumeration unavailable")
	}
	out, err := exec.Command("git", "-C", root, "ls-files", "skills/cve-recipes/recipes").Output()
	if err != nil {
		t.Fatalf("git ls-files CVE recipes: %v", err)
	}
	var entries []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasSuffix(line, ".yaml") {
			entries = append(entries, line)
		}
	}
	mapper, err := NewMITREMapper()
	if err != nil {
		t.Fatalf("load MITRE mappings: %v", err)
	}
	count := 0
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(root, entry))
		if err != nil {
			t.Fatalf("read %s: %v", entry, err)
		}
		var recipe struct {
			ID string `yaml:"id"`
		}
		if err := yaml.Unmarshal(body, &recipe); err != nil {
			t.Fatalf("parse %s: %v", entry, err)
		}
		count++
		techniques := mapper.Lookup(recipe.ID)
		if len(techniques) == 0 {
			t.Errorf("%s has no MITRE mapping", recipe.ID)
		}
		for _, technique := range techniques {
			if !mitreTechniqueID.MatchString(technique) {
				t.Errorf("%s maps invalid technique %q", recipe.ID, technique)
			}
		}
	}
	if count < 50 {
		t.Fatalf("CVE recipe count = %d, want at least the seeded 50", count)
	}
}
