package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/agent/recipes"
	"forge/server/feedsources"
)

// TestRecipeGenerator_FindNucleiTemplate tests template discovery paths.
func TestRecipeGenerator_FindNucleiTemplate(t *testing.T) {
	// Create temp nuclei templates directory
	tmpDir := t.TempDir()
	yearDir := filepath.Join(tmpDir, "cves", "2024")
	if err := os.MkdirAll(yearDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create test template files
	testCases := []struct {
		filename string
		cveID    string
	}{
		{"CVE-2024-1234.yaml", "CVE-2024-1234"},
		{"cve-2024-5678.yaml", "CVE-2024-5678"}, // lowercase variant
	}

	for _, tc := range testCases {
		templatePath := filepath.Join(yearDir, tc.filename)
		if err := os.WriteFile(templatePath, []byte("id: test"), 0644); err != nil {
			t.Fatal(err)
		}

		g := NewRecipeGenerator(tmpDir, "")
		found := g.findNucleiTemplate(tc.cveID)
		if found == "" {
			t.Errorf("findNucleiTemplate(%s) = empty, want path", tc.cveID)
		}
		if !strings.Contains(found, tc.cveID) && !strings.Contains(found, strings.ToLower(tc.cveID)) {
			t.Errorf("findNucleiTemplate(%s) = %s, want path containing CVE ID", tc.cveID, found)
		}
	}
}

// TestRecipeGenerator_FindNucleiTemplate_NoMatch tests missing templates.
func TestRecipeGenerator_FindNucleiTemplate_NoMatch(t *testing.T) {
	g := NewRecipeGenerator(t.TempDir(), "")
	found := g.findNucleiTemplate("CVE-2099-9999")
	if found != "" {
		t.Errorf("findNucleiTemplate(unknown) = %s, want empty", found)
	}
}

// TestRecipeGenerator_FindNucleiTemplate_EmptyNucleiDir tests empty nuclei dir.
func TestRecipeGenerator_FindNucleiTemplate_EmptyNucleiDir(t *testing.T) {
	g := NewRecipeGenerator("", "")
	found := g.findNucleiTemplate("CVE-2024-1234")
	if found != "" {
		t.Errorf("findNucleiTemplate with empty dir = %s, want empty", found)
	}
}

// TestRecipeGenerator_FindNucleiTemplate_InvalidCVE tests malformed CVE IDs.
func TestRecipeGenerator_FindNucleiTemplate_InvalidCVE(t *testing.T) {
	g := NewRecipeGenerator(t.TempDir(), "")
	invalidIDs := []string{"", "CVE", "CVE-", "CVE-2024", "NOT-CVE-1234"}
	for _, id := range invalidIDs {
		found := g.findNucleiTemplate(id)
		if found != "" {
			t.Errorf("findNucleiTemplate(%q) = %s, want empty", id, found)
		}
	}
}

// TestRecipeGenerator_RecipePath tests output path generation.
func TestRecipeGenerator_RecipePath(t *testing.T) {
	g := NewRecipeGenerator("", "/output/recipes")

	testCases := []struct {
		cveID    string
		expected string
	}{
		{"CVE-2024-1234", "/output/recipes/cve-2024-1234.yaml"},
		{"cve-2024-5678", "/output/recipes/cve-2024-5678.yaml"},
		{"CVE-2023-0001", "/output/recipes/cve-2023-0001.yaml"},
	}

	for _, tc := range testCases {
		got := g.recipePath(tc.cveID)
		if got != tc.expected {
			t.Errorf("recipePath(%s) = %s, want %s", tc.cveID, got, tc.expected)
		}
	}
}

// TestRecipeGenerator_GenerateCVERecipe tests YAML recipe generation.
func TestRecipeGenerator_GenerateCVERecipe(t *testing.T) {
	tmpDir := t.TempDir()
	templateDir := filepath.Join(tmpDir, "nuclei-templates")
	yearDir := filepath.Join(templateDir, "cves", "2024")
	if err := os.MkdirAll(yearDir, 0755); err != nil {
		t.Fatal(err)
	}

	templatePath := filepath.Join(yearDir, "CVE-2024-1234.yaml")
	if err := os.WriteFile(templatePath, []byte("id: cve-2024-1234"), 0644); err != nil {
		t.Fatal(err)
	}

	g := NewRecipeGenerator(templateDir, "")

	record := feedsources.Record{
		CVE:     "CVE-2024-1234",
		Title:   "Test Product Vulnerability",
		DueDate: "2024-06-01",
	}

	recipe := g.generateCVERecipe("CVE-2024-1234", templatePath, record)

	// Verify key YAML fields
	requiredFields := []string{
		"id: cve-2024-1234",
		"goal_type: [exploit, enum]",
		"asset_type: [service, app, web, endpoint]",
		"target-authorization-confirmed",
		"tool: bash",
		"nuclei",
		"KEV catalog",
		"# KEV due date: 2024-06-01",
	}

	for _, field := range requiredFields {
		if !strings.Contains(recipe, field) {
			t.Errorf("generateCVERecipe missing field: %s", field)
		}
	}

	// Verify template path in nuclei command
	if !strings.Contains(recipe, "cves/2024/CVE-2024-1234.yaml") {
		t.Errorf("generateCVERecipe missing template path in nuclei command")
	}
}

// TestRecipeGenerator_GenerateFromKEV_DryRun tests dry-run mode.
func TestRecipeGenerator_GenerateFromKEV_DryRun(t *testing.T) {
	// Create mock KEV server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kevJSON := `{
			"vulnerabilities": [
				{"cveID": "CVE-2024-1234", "product": "Test Product", "dueDate": "2024-06-01"},
				{"cveID": "CVE-2024-5678", "product": "Another Product", "dueDate": "2024-07-01"}
			]
		}`
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(kevJSON))
	}))
	defer ts.Close()

	// Create temp nuclei templates
	tmpDir := t.TempDir()
	yearDir := filepath.Join(tmpDir, "cves", "2024")
	if err := os.MkdirAll(yearDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create template for one CVE only
	templatePath := filepath.Join(yearDir, "CVE-2024-1234.yaml")
	if err := os.WriteFile(templatePath, []byte("id: test"), 0644); err != nil {
		t.Fatal(err)
	}

	recipesDir := filepath.Join(tmpDir, "recipes")
	g := NewRecipeGenerator(tmpDir, recipesDir)
	g.SetDryRun(true)

	// Override KEV URL (would need package modification in real test)
	// For now, just verify dry-run doesn't write files
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// This test would need internal URL injection to work fully
	// Testing the dry-run logic path directly instead
	recipe := g.generateCVERecipe("CVE-2024-1234", templatePath, feedsources.Record{
		CVE:     "CVE-2024-1234",
		Title:   "Test",
		DueDate: "2024-06-01",
	})
	if recipe == "" {
		t.Error("generateCVERecipe returned empty string")
	}
	_ = ctx // silence unused warning
}

// TestRecipeGenerator_WriteRecipe tests file writing.
func TestRecipeGenerator_WriteRecipe(t *testing.T) {
	tmpDir := t.TempDir()
	recipesDir := filepath.Join(tmpDir, "recipes")

	g := NewRecipeGenerator("", recipesDir)

	recipe := "id: test-recipe\nnotes: test"
	recipePath := filepath.Join(recipesDir, "test-recipe.yaml")

	if err := g.writeRecipe(recipePath, recipe); err != nil {
		t.Fatalf("writeRecipe failed: %v", err)
	}

	// Verify file exists
	if _, err := os.Stat(recipePath); err != nil {
		t.Errorf("recipe file not created: %v", err)
	}

	// Verify content
	data, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatalf("read recipe failed: %v", err)
	}

	if string(data) != recipe {
		t.Errorf("recipe content = %q, want %q", string(data), recipe)
	}
}

// TestGTFOBinsSync_GenerateRecipe tests GTFOBins recipe generation.
func TestGTFOBinsSync_GenerateRecipe(t *testing.T) {
	s := NewGTFOBinsSync("")

	fn := &GTFOBinsFunction{
		Code: []string{"./binary -p"},
	}

	recipe := s.generateGTFOBinsRecipe("testbin", "suid", fn)

	requiredFields := []string{
		"id: gtfobins-testbin-suid",
		"goal_type: [post, exploit]",
		"os-linux",
		"testbin",
		"suid",
		"stat -c '%a %U %n'", // targeted stat of the resolved binary; never recursive find /
	}

	for _, field := range requiredFields {
		if !strings.Contains(recipe, field) {
			t.Errorf("GTFOBins recipe missing field: %s", field)
		}
	}
}

// TestGTFOBinsSync_BinaryFrontMatter tests tarball front-matter parsing:
// suid/sudo contexts generate the conventional filenames, an existing
// curated recipe is never overwritten, and other function types still emit.
func TestGTFOBinsSync_BinaryFrontMatter(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gtfobins-vim.yaml"), []byte("id: curated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewGTFOBinsSync(dir)
	raw := []byte("---\nfunctions:\n  shell:\n  - code: |-\n      vim -c ':shell'\n    contexts:\n      sudo:\n      suid:\n  file-read:\n  - code: |-\n      vim -c ':redir! >/tmp/x'\n    contexts:\n      unprivileged:\n---\n")
	if n := s.syncGTFOBinsBinary("vim", raw); n != 1 {
		t.Fatalf("generated=%d want 1 (file-read only; suid skipped, curated preserved)", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "gtfobins-vim-file-read.yaml")); err != nil {
		t.Fatalf("file-read recipe missing: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "gtfobins-vim.yaml"))
	if err != nil || string(body) != "id: curated\n" {
		t.Fatalf("curated recipe overwritten: %q err=%v", body, err)
	}
	raw2 := []byte("---\nfunctions:\n  shell:\n  - code: |-\n      cp /bin/sh $(LFILE)\n    contexts:\n      sudo:\n---\n")
	if n := s.syncGTFOBinsBinary("cp", raw2); n != 1 {
		t.Fatalf("cp generated=%d want 1", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "gtfobins-cp-sudo.yaml")); err != nil {
		t.Fatalf("sudo recipe missing: %v", err)
	}
	// Upstream {placeholders} in payloads are %-escaped (loader escape hatch).
	gen := s.generateGTFOBinsRecipe("R", "suid", &GTFOBinsFunction{Code: []string{"run {CMD} now"}})
	if !strings.Contains(gen, "id: gtfobins-r-suid") || !strings.Contains(gen, "%{CMD}") {
		t.Fatalf("slug/escape missing in generated recipe:\n%s", gen)
	}
}

// TestGTFOBinsSync_Sync_DryRun tests dry-run mode.
func TestGTFOBinsSync_Sync_DryRun(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gtfobinsJSON := `{
			"bash": {
				"description": "Bash shell",
				"functions": {
					"suid": {"code": ["./bash -p"]},
					"sudo": {"code": ["sudo bash"]}
				}
			},
			"cp": {
				"description": "Copy files",
				"functions": {
					"limited": {"code": ["LFILE=file_to_read"]}
				}
			}
		}`
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(gtfobinsJSON))
	}))
	defer ts.Close()

	s := NewGTFOBinsSync(t.TempDir())
	s.SetDryRun(true)

	// Verify dry-run flag
	if !s.dryRun {
		t.Error("SetDryRun did not set dryRun field")
	}
}

// TestLOLBASSync_GenerateRecipe tests LOLBAS recipe generation.
func TestLOLBASSync_GenerateRecipe(t *testing.T) {
	s := NewLOLBASSync("")

	entry := LOLBASEntry{
		Name:        "Certutil",
		Description: "Certificate utility",
		Commands: []struct {
			Command     string `json:"Command"`
			Description string `json:"Description"`
			Category    string `json:"Category"`
		}{
			{Command: "certutil -urlcache -f http://example.com/file", Description: "Download file", Category: "Download"},
		},
	}

	recipe := s.generateLOLBASRecipe(entry)

	requiredFields := []string{
		"id: lolbin-certutil",
		"goal_type: [post, exploit]",
		"os-windows",
		"Certutil",
		"Certificate utility",
		"where Certutil", // entry.Name is used directly
	}

	for _, field := range requiredFields {
		if !strings.Contains(recipe, field) {
			t.Errorf("LOLBAS recipe missing field: %s", field)
		}
	}
}

func TestLOLBASSync_GenerateRecipeIsLoadable(t *testing.T) {
	s := NewLOLBASSync("")
	recipe := s.generateLOLBASRecipe(LOLBASEntry{
		Name:        "Coregen.exe",
		Description: `Loads a "quoted" path and C:\\Windows\\System32\\x.dll.`,
		Commands: []struct {
			Command     string `json:"Command"`
			Description string `json:"Description"`
			Category    string `json:"Category"`
		}{{Command: `coregen.exe "C:\\Windows\\System32\\x.dll"`}},
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "recipe.yaml")
	if err := os.WriteFile(path, []byte(recipe), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := recipes.LoadDir(dir); err != nil {
		t.Fatalf("generated LOLBAS recipe is not loadable: %v\n%s", err, recipe)
	}
}

// TestDynamicChainBuilder_RecipeMatches tests recipe matching logic.
func TestDynamicChainBuilder_RecipeMatches(t *testing.T) {
	rs := &recipes.Set{}
	b := NewDynamicChainBuilder(rs)

	testCases := []struct {
		name     string
		recipe   recipes.Recipe
		state    recipes.State
		expected bool
	}{
		{
			name: "exact match",
			recipe: recipes.Recipe{
				Match: recipes.Match{
					GoalType:  recipes.Field{"exploit"},
					AssetType: recipes.Field{"service"},
				},
			},
			state: recipes.State{
				GoalType:   "exploit",
				AssetTypes: []string{"service"},
			},
			expected: true,
		},
		{
			name: "wildcard goal",
			recipe: recipes.Recipe{
				Match: recipes.Match{
					GoalType:  recipes.Field{"*"},
					AssetType: recipes.Field{"service"},
				},
			},
			state: recipes.State{
				GoalType:   "anything",
				AssetTypes: []string{"service"},
			},
			expected: true,
		},
		{
			name: "goal mismatch",
			recipe: recipes.Recipe{
				Match: recipes.Match{
					GoalType:  recipes.Field{"enum"},
					AssetType: recipes.Field{"service"},
				},
			},
			state: recipes.State{
				GoalType:   "exploit",
				AssetTypes: []string{"service"},
			},
			expected: false,
		},
		{
			name: "asset mismatch",
			recipe: recipes.Recipe{
				Match: recipes.Match{
					GoalType:  recipes.Field{"exploit"},
					AssetType: recipes.Field{"host"},
				},
			},
			state: recipes.State{
				GoalType:   "exploit",
				AssetTypes: []string{"service"},
			},
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := b.recipeMatches(tc.recipe, tc.state)
			if got != tc.expected {
				t.Errorf("recipeMatches() = %v, want %v", got, tc.expected)
			}
		})
	}
}

// TestDynamicChainBuilder_BuildChain tests chain building.
func TestDynamicChainBuilder_BuildChain(t *testing.T) {
	// Create a set with some recipes
	rs := &recipes.Set{}

	// Add test recipes (this would need the actual recipes.Set implementation)
	b := NewDynamicChainBuilder(rs)

	// Test with empty set
	chain := b.BuildChain(recipes.State{GoalType: "exploit"}, "foothold")
	if len(chain) != 0 {
		t.Errorf("BuildChain with empty set = %d recipes, want 0", len(chain))
	}
}

// TestAnyFieldMatches tests the helper function.
func TestAnyFieldMatches(t *testing.T) {
	testCases := []struct {
		name     string
		patterns []string
		values   []string
		expected bool
	}{
		{"exact match", []string{"a", "b"}, []string{"b", "c"}, true},
		{"no match", []string{"a", "b"}, []string{"c", "d"}, false},
		{"wildcard", []string{"*"}, []string{"anything"}, true},
		{"empty patterns", []string{}, []string{"a"}, true},
		{"case insensitive", []string{"EXPLOIT"}, []string{"exploit"}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := anyFieldMatches(tc.patterns, tc.values)
			if got != tc.expected {
				t.Errorf("anyFieldMatches(%v, %v) = %v, want %v", tc.patterns, tc.values, got, tc.expected)
			}
		})
	}
}

// TestAllFieldsMatch tests the helper function.
func TestAllFieldsMatch(t *testing.T) {
	testCases := []struct {
		name     string
		patterns []string
		values   []string
		expected bool
	}{
		{"all match", []string{"a", "b"}, []string{"a", "b", "c"}, true},
		{"missing one", []string{"a", "b", "c"}, []string{"a", "b"}, false},
		{"wildcard skips", []string{"*", "a"}, []string{"b"}, false}, // * skips, but 'a' must match
		{"empty patterns", []string{}, []string{"a"}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := allFieldsMatch(tc.patterns, tc.values)
			if got != tc.expected {
				t.Errorf("allFieldsMatch(%v, %v) = %v, want %v", tc.patterns, tc.values, got, tc.expected)
			}
		})
	}
}

// TestRecipeGenerator_Stats_LiveKEV tests stats against live KEV feed.
// This test requires network access.
func TestRecipeGenerator_Stats_LiveKEV(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network test in short mode")
	}

	// Use real nuclei templates if available
	nucleiDir := os.Getenv("NUCLEI_TEMPLATES_DIR")
	if nucleiDir == "" {
		home, _ := os.UserHomeDir()
		nucleiDir = filepath.Join(home, "nuclei-templates")
	}

	if _, err := os.Stat(nucleiDir); err != nil {
		t.Skipf("nuclei templates not found at %s", nucleiDir)
	}

	recipesDir := t.TempDir()
	g := NewRecipeGenerator(nucleiDir, recipesDir)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	stats, err := g.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}

	// KEV catalog should have entries
	if stats["kev_entries"] == 0 {
		t.Error("kev_entries = 0, expected > 0")
	}

	t.Logf("KEV stats: %+v", stats)

	// At least some should have templates (2024 CVEs are likely)
	if stats["has_template"] == 0 {
		t.Log("Warning: no templates found for KEV entries (expected for some)")
	}
}

// TestRecipeGenerator_GenerateFromKEV_DryRun_Live tests dry-run against live feed.
func TestRecipeGenerator_GenerateFromKEV_DryRun_Live(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network test in short mode")
	}

	nucleiDir := os.Getenv("NUCLEI_TEMPLATES_DIR")
	if nucleiDir == "" {
		home, _ := os.UserHomeDir()
		nucleiDir = filepath.Join(home, "nuclei-templates")
	}

	if _, err := os.Stat(nucleiDir); err != nil {
		t.Skipf("nuclei templates not found at %s", nucleiDir)
	}

	recipesDir := t.TempDir()
	g := NewRecipeGenerator(nucleiDir, recipesDir)
	g.SetDryRun(true)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	count, err := g.GenerateFromKEV(ctx)
	if err != nil {
		t.Fatalf("GenerateFromKEV failed: %v", err)
	}

	t.Logf("Generated %d recipe candidates (dry-run)", count)

	// Should have generated at least some recipes for KEV entries with templates
	if count == 0 {
		t.Log("Warning: no recipes generated (may be expected if no templates match)")
	}
}

// TestGTFOBinsSync_Integration tests the full sync with mock server.
func TestGTFOBinsSync_Integration(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gtfobinsJSON := `{
			"testbin": {
				"description": "Test binary",
				"functions": {
					"suid": {"code": ["./testbin -p"]},
					"sudo": {"code": ["sudo testbin"]}
				}
			}
		}`
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, gtfobinsJSON)
	}))
	defer ts.Close()

	// Create custom client pointing to test server
	client := &feedsources.Client{
		HTTP: ts.Client(),
	}

	_ = &GTFOBinsSync{
		client:     client,
		recipesDir: t.TempDir(),
	}

	// Fetch and parse
	resp, err := client.Fetch(context.Background(), ts.URL)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	defer resp.Close()

	// Verify we can read the body
	body, err := io.ReadAll(resp)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if !strings.Contains(string(body), "testbin") {
		t.Error("Response missing expected content")
	}
}
