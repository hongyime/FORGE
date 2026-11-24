package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"gopkg.in/yaml.v3"
)

var mitreTechniqueID = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)

func TestMITREMappingCoversCVERecipes(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	recipesDir := filepath.Join(filepath.Dir(filepath.Dir(file)), "skills", "cve-recipes", "recipes")
	entries, err := os.ReadDir(recipesDir)
	if err != nil {
		t.Fatalf("read CVE recipes: %v", err)
	}
	mapper, err := NewMITREMapper()
	if err != nil {
		t.Fatalf("load MITRE mappings: %v", err)
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(recipesDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		var recipe struct {
			ID string `yaml:"id"`
		}
		if err := yaml.Unmarshal(body, &recipe); err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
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
