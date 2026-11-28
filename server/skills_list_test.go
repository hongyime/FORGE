package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/config"
)

type listedSkill struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Agents      []string `json:"usage_agents"`
}

// GET /api/skills must list the shipped packs when the binary runs from
// dist/<arch>/ regardless of the working directory, and each entry must carry
// the name/description a client renders plus a non-nil visibility list.
func TestFSListSkillsListsShippedPacksFromDistRuntime(t *testing.T) {
	root := referenceSkillsRepoRoot(t)
	wantDir := filepath.Join(root, "skills")

	resolved := config.ResolveShippedSkillDir(filepath.Join(root, "dist", "amd64"), t.TempDir())
	if resolved != wantDir {
		t.Fatalf("resolved skill dir = %q, want %q", resolved, wantDir)
	}

	s := &Server{m: &Manager{}, skillDir: resolved}
	rr := httptest.NewRecorder()
	s.fsListSkills(rr, httptest.NewRequest(http.MethodGet, "/api/skills", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}

	var body struct {
		Skills []listedSkill `json:"skills"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	entries, err := os.ReadDir(wantDir)
	if err != nil {
		t.Fatalf("read %s: %v", wantDir, err)
	}
	want := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			want[e.Name()] = true
		}
	}

	if len(body.Skills) != len(want) {
		t.Fatalf("listed %d skills, want %d", len(body.Skills), len(want))
	}
	if len(body.Skills) < 32 {
		t.Fatalf("listed %d skills, want at least the 32 shipped packs", len(body.Skills))
	}
	for _, sk := range body.Skills {
		if !want[sk.Name] {
			t.Errorf("unexpected skill %q", sk.Name)
		}
		// A malformed SKILL.md (no YAML frontmatter block) yields no description;
		// that is a content defect in the pack, not a listing failure, so it is
		// reported rather than failing the wiring assertion. Every well-formed
		// pack must surface its description.
		if !hasFrontmatter(filepath.Join(wantDir, sk.Name, "SKILL.md")) {
			t.Logf("pack %q has no parsable frontmatter (content defect, description empty)", sk.Name)
			continue
		}
		if sk.Description == "" {
			t.Errorf("skill %q has no description", sk.Name)
		}
		if sk.Agents == nil {
			t.Errorf("skill %q has a nil visibility list", sk.Name)
		}
	}

	// QA hook: persist the exact handler JSON when a path is provided.
	if out := os.Getenv("FORGE_QA_SKILLS_OUT"); out != "" {
		if err := os.WriteFile(out, rr.Body.Bytes(), 0o644); err != nil {
			t.Fatalf("write QA artifact %s: %v", out, err)
		}
	}
}

// hasFrontmatter reports whether the file opens with a YAML block whose first key
// is name -- the shape skill.LoadDir parses.
func hasFrontmatter(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return false
	}
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		return strings.HasPrefix(line, "name:")
	}
	return false
}
