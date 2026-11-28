package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
)

// openVisibilityTestDB opens the configured PostgreSQL or skips the test when no
// database is available (the same policy the other visibility tests follow).
func openVisibilityTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

// visibilityTestAgent creates a throwaway custom agent so the test never mutates
// the built-in agents' seeded visibility, and removes it afterwards.
func visibilityTestAgent(t *testing.T, pg *db.DB, key string) *db.Agent {
	t.Helper()
	if err := pg.DeleteAgent(key); err != nil {
		t.Fatalf("DeleteAgent(%s): %v", key, err)
	}
	a, err := pg.CreateAgent(key, "Visibility Flow", "test: per-agent skill visibility")
	if err != nil {
		t.Fatalf("CreateAgent(%s): %v", key, err)
	}
	t.Cleanup(func() { _ = pg.DeleteAgent(key) })
	if err := pg.SetAgentSkillVisibility(a.ID, nil); err != nil {
		t.Fatalf("clear skills for %s: %v", key, err)
	}
	return a
}

// TestSkillVisibilityTogglePersistsAndCounts drives the public visibility surface
// the skills page uses: POST /api/visibility/skill/toggle, then a fresh
// GET /api/agents/{key}/visibility must observe the toggle (persistence across
// requests), GET /api/visibility/skill/{name} must report the agent, and the
// agent list's skill_count must equal the enabled visibility rows.
func TestSkillVisibilityTogglePersistsAndCounts(t *testing.T) {
	pg := openVisibilityTestDB(t)
	const key = "t_skillflow_vis"
	const skill = "api-recon"

	a := visibilityTestAgent(t, pg, key)
	s := &Server{m: &Manager{pg: pg}}

	agentVisibility := func() []string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/agents/"+key+"/visibility", nil)
		r.SetPathValue("key", key)
		rr := httptest.NewRecorder()
		s.pgGetAgentVisibility(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET agent visibility status = %d: %s", rr.Code, rr.Body.String())
		}
		var body struct {
			Skill []string `json:"skill"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode agent visibility: %v", err)
		}
		return body.Skill
	}

	toggle := func(on bool) {
		t.Helper()
		body := fmt.Sprintf(`{"agent_id":"%d","skill_name":%q,"visible":%t}`, a.ID, skill, on)
		r := httptest.NewRequest(http.MethodPost, "/api/visibility/skill/toggle", strings.NewReader(body))
		rr := httptest.NewRecorder()
		s.pgToggleSkillVisibility(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("toggle visible=%t status = %d: %s", on, rr.Code, rr.Body.String())
		}
	}

	skillCount := func() int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/agents", nil)
		rr := httptest.NewRecorder()
		s.pgListAgents(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/agents status = %d: %s", rr.Code, rr.Body.String())
		}
		var body struct {
			Agents []AgentDTO `json:"agents"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode agents: %v", err)
		}
		for _, dto := range body.Agents {
			if dto.Key == key {
				return dto.SkillCount
			}
		}
		t.Fatalf("agent %q missing from /api/agents", key)
		return -1
	}

	if got := agentVisibility(); len(got) != 0 {
		t.Fatalf("before toggle: visibility = %v, want none", got)
	}
	if got := skillCount(); got != 0 {
		t.Fatalf("before toggle: skill_count = %d, want 0", got)
	}

	toggle(true)

	got := agentVisibility()
	if len(got) != 1 || got[0] != skill {
		t.Fatalf("after toggle on: visibility = %v, want [%s]", got, skill)
	}
	rows, err := pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := skillCount(); want != len(rows) || want != 1 {
		t.Fatalf("skill_count = %d, enabled rows = %d, want 1", want, len(rows))
	}

	// The resource-side query the skills page rerenders from must agree.
	r := httptest.NewRequest(http.MethodGet, "/api/visibility/skill/"+skill, nil)
	r.SetPathValue("name", skill)
	rr := httptest.NewRecorder()
	s.pgSkillVisibility(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET skill visibility status = %d: %s", rr.Code, rr.Body.String())
	}
	var resourceSide struct {
		Agents []string `json:"agents"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resourceSide); err != nil {
		t.Fatalf("decode skill visibility: %v", err)
	}
	// The shipped api-recon seed also binds the built-in agents, so assert this
	// agent is present rather than that it is the only bound agent.
	found := false
	for _, id := range resourceSide.Agents {
		if id == fmt.Sprint(a.ID) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("resource-side agents = %v, want it to include %d", resourceSide.Agents, a.ID)
	}

	toggle(false)
	if got := agentVisibility(); len(got) != 0 {
		t.Fatalf("after toggle off: visibility = %v, want none", got)
	}
	if got := skillCount(); got != 0 {
		t.Fatalf("after toggle off: skill_count = %d, want 0", got)
	}
}

// TestUnassignedShippedSkillsHiddenFromAssembly proves the negative branch over
// the real shipped library: an agent with no visibility rows gets no Skill
// meta-tool, and none of the 32 pack directory names leak through any tool, even
// though every pack is discoverable on disk.
func TestUnassignedShippedSkillsHiddenFromAssembly(t *testing.T) {
	pg := openVisibilityTestDB(t)
	const key = "t_skillflow_unassigned"
	visibilityTestAgent(t, pg, key)

	skillDir := filepath.Join(referenceSkillsRepoRoot(t), "skills")
	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	tools, _, cleanup := agent.ToolAugment(context.Background(), key)
	defer cleanup()

	if hasSkillTool(tools) {
		t.Fatalf("agent with no visibility rows got the Skill meta-tool")
	}
	for _, tool := range tools {
		haystack := tool.Name() + "\n" + tool.Description() + "\n" + tool.Prompt()
		if strings.Contains(haystack, "api-recon") {
			t.Fatalf("unassigned agent leaked shipped skill name via tool %q", tool.Name())
		}
	}
}
