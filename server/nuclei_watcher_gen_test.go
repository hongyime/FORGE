package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNucleiWatcherRecipeGeneration(t *testing.T) {
	tempDir := t.TempDir()
	nucleiDir := filepath.Join(tempDir, "nuclei-templates")
	recipesDir := filepath.Join(tempDir, "cve-recipes")

	// Create mock nuclei template for CVE-2024-8888
	tmplDir := filepath.Join(nucleiDir, "cves", "2024")
	if err := os.MkdirAll(tmplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mockTemplate := `id: CVE-2024-8888
info:
  name: Mock Vulnerability
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/vulnerable"
`
	tmplPath := filepath.Join(tmplDir, "CVE-2024-8888.yaml")
	if err := os.WriteFile(tmplPath, []byte(mockTemplate), 0o644); err != nil {
		t.Fatal(err)
	}

	w := NewNucleiWatcher(NucleiWatcherConfig{
		NucleiDir:  nucleiDir,
		RecipesDir: recipesDir,
	})
	w.queueForGeneration(context.Background(), []string{"CVE-2024-8888"})

	expectedRecipe := w.generator.recipePath("CVE-2024-8888")
	content, err := os.ReadFile(expectedRecipe)
	if err != nil {
		t.Fatalf("expected recipe %s to be created: %v", expectedRecipe, err)
	}
	if !strings.Contains(string(content), "CVE-2024-8888") {
		t.Errorf("recipe content missing CVE ID: %s", string(content))
	}
}
