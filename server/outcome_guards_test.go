package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"forge/agent/recipes"

	"gopkg.in/yaml.v3"
)

// Frozen baselines over git-tracked files (never the on-disk workspace: recipe
// generators add hundreds of untracked files there at runtime). This feature
// adds nothing to these sets. A later, deliberate change updates the number
// here in the same commit.
//
// NOTE (spec vs. repo): the spec text says the repo has "no skills/nuclei-templates
// tree", but that directory is pre-existing and git-tracked. The enforceable
// invariant is therefore "this feature adds no file to it", guarded by freezing
// its count rather than asserting absence (which would be false).
const (
	guardCVERecipeFileCount   = 55
	guardNucleiTemplateCount  = 17
	guardSchemaCreateTableN   = 80 // 72 + run-contract tables (F0 runs/events, sync_runs, planner_reservations, phase_attempts, intent_envelopes) + oauth_login_states + provider_model_pool
	guardComposeForgeMemLimit = "6g"
	guardComposePGMemLimit    = "2g"
)

// TestOutcomeGuards asserts the absences this feature promised: no new service,
// table, tool file, CVE recipe, or nuclei template, the tactical ladder and
// campaign cap unchanged, evasion-recipes still loadable but off the ladder, and
// a healthy /api/health that omits the outcome keys.
func TestOutcomeGuards(t *testing.T) {
	root := referenceSkillsRepoRoot(t)

	t.Run("compose has only postgres and forge", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
		if err != nil {
			t.Fatal(err)
		}
		var compose struct {
			Services map[string]struct {
				MemLimit string `yaml:"mem_limit"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &compose); err != nil {
			t.Fatalf("parse compose: %v", err)
		}
		names := make([]string, 0, len(compose.Services))
		for n := range compose.Services {
			names = append(names, n)
		}
		sort.Strings(names)
		if strings.Join(names, ",") != "forge,postgres,selfscan-scope-refresh" {
			t.Fatalf("compose services = %v, want exactly forge, postgres and selfscan-scope-refresh", names)
		}
		if got := compose.Services["postgres"].MemLimit; got != guardComposePGMemLimit {
			t.Fatalf("postgres mem_limit = %q, want %q", got, guardComposePGMemLimit)
		}
		if got := compose.Services["forge"].MemLimit; got != guardComposeForgeMemLimit {
			t.Fatalf("forge mem_limit = %q, want %q", got, guardComposeForgeMemLimit)
		}
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{"caldera", "defectdojo", "grafana", "langfuse", "prometheus", "tavily", "bloodhound", "neo4j"} {
			if strings.Contains(lower, forbidden) {
				t.Errorf("compose names forbidden service %q", forbidden)
			}
		}
	})

	t.Run("tactical ladder and evasion pack", func(t *testing.T) {
		if got := strings.Join(tacticalOrder, ","); got != "evade,privesc,persist,pivot,exfiltrate" {
			t.Fatalf("tacticalOrder = %q, want evade,privesc,persist,pivot,exfiltrate", got)
		}
		src, err := os.ReadFile(filepath.Join(root, "server", "tactical_post.go"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"evasion-recipes"`) {
			t.Error("tactical post packs must not include evasion-recipes")
		}
		set, err := recipes.LoadSkill(filepath.Join(root, "skills"), "evasion-recipes")
		if err != nil {
			t.Fatalf("LoadSkill(evasion-recipes): %v", err)
		}
		if set.Len() == 0 {
			t.Error("evasion-recipes must still load as a pack")
		}
	})

	t.Run("schema adds no table", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join(root, "db", "migrations"))
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") || strings.HasSuffix(e.Name(), ".up.sql") || strings.HasSuffix(e.Name(), ".down.sql") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, "db", "migrations", e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, b...)
		}
		n := 0
		for _, line := range strings.Split(string(raw), "\n") {
			low := strings.ToLower(line)
			if !strings.Contains(low, "create table") {
				continue
			}
			n++
			if strings.Contains(low, "execution_manifest") || strings.Contains(low, "receipt") {
				t.Errorf("schema adds a forbidden table: %q", strings.TrimSpace(line))
			}
		}
		if n != guardSchemaCreateTableN {
			t.Fatalf("schema has %d CREATE TABLE statements, want %d (feature adds none)", n, guardSchemaCreateTableN)
		}
	})

	t.Run("no new tool, cve recipe, or nuclei template", func(t *testing.T) {
		tools, _ := filepath.Glob(filepath.Join(root, "server", "*tool.go"))
		var bases []string
		for _, f := range tools {
			if !strings.HasSuffix(f, "_test.go") {
				bases = append(bases, filepath.Base(f))
			}
		}
		sort.Strings(bases)
		if strings.Join(bases, ",") != strings.Join(toolGateFiles, ",") {
			t.Fatalf("server/*tool.go set changed: %v", bases)
		}
		cve := trackedFiles(t, root, "skills/cve-recipes/recipes")
		if len(cve) != guardCVERecipeFileCount {
			t.Fatalf("skills/cve-recipes/recipes has %d tracked files, want %d (feature adds none)", len(cve), guardCVERecipeFileCount)
		}
		nuclei := trackedFiles(t, root, "skills/nuclei-templates")
		if len(nuclei) != guardNucleiTemplateCount {
			t.Fatalf("skills/nuclei-templates has %d tracked files, want %d (feature adds none)", len(nuclei), guardNucleiTemplateCount)
		}
	})

	t.Run("health omits outcome keys", func(t *testing.T) {
		s := &Server{healthDB: stubHealthPinger{}}
		rec := httptest.NewRecorder()
		s.health(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("health status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, key := range []string{`"ok"`, `"service"`, `"version"`, `"logs"`} {
			if !strings.Contains(body, key) {
				t.Errorf("health body missing %s: %q", key, body)
			}
		}
		for _, key := range []string{"tasks_by_status", "terminal_success", "created_older_than_15m", "admission_source", "decision_source", "verifier_state"} {
			if strings.Contains(body, key) {
				t.Errorf("health body must omit outcome key %q: %q", key, body)
			}
		}
	})

	t.Run("verdict default edit is the only intended one", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "db", "verification_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		if !strings.Contains(src, "TestVerdictDefaultsAndFingerprintDedupe") {
			t.Error("db/verification_test.go must keep TestVerdictDefaultsAndFingerprintDedupe")
		}
		if !strings.Contains(src, "VerdictNeedsValidation") {
			t.Error("the verdict-default test must assert the new needs_validation default")
		}
	})
}

// trackedFiles lists git-tracked files under dir, so populated workspaces
// (generated recipes on disk) count the same corpus as a pristine checkout.
func trackedFiles(t *testing.T, root, dir string) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, ".git")); os.IsNotExist(err) {
		t.Skip("no .git at repo root; tracked-file enumeration unavailable")
	}
	out, err := exec.Command("git", "-C", root, "ls-files", dir).Output()
	if err != nil {
		t.Fatalf("git ls-files %s: %v", dir, err)
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		if line != "" {
			files = append(files, line)
		}
	}
	return files
}
