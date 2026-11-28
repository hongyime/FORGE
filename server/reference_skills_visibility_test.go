package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
	actool "forge/internal/norma/tool"
)

// TestReferenceSkillsVisibility proves the seven curated reference packs are
// reachable end to end by a BOUND agent and invisible to an unbound one:
//
//  1. bind all seven *-recipes directories to agent A through the same DB helper
//     the HTTP API uses (SetAgentSkillVisibility) and bind none to agent B;
//  2. assert AgentSkillNames returns exactly those seven for A and none for B;
//  3. drive the real runtime assembly path (wireAgentAugment -> agent.ToolAugment):
//     A must get the Skill meta-tool listing all seven, invoking it for
//     evasion-recipes must return that skill's body, and B must get neither the
//     meta-tool nor any of the seven names.
//
// Skills are discovered from the repository's skills/ directory by skill.LoadDir;
// there is no allowlist, so this test fails if a future change either stops
// discovering the packs or excludes them from per-agent binding.
func TestReferenceSkillsVisibility(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()

	// Fixed keys keep the test deterministic; delete first so a crashed earlier
	// run cannot make CreateAgent fail on the unique key.
	const boundKey = "t_refvis_bound"
	const unboundKey = "t_refvis_unbound"
	for _, key := range []string{boundKey, unboundKey} {
		if err := pg.DeleteAgent(key); err != nil {
			t.Fatalf("DeleteAgent(%s): %v", key, err)
		}
	}

	bound, err := pg.CreateAgent(boundKey, "Reference Skills Bound", "test: seven reference packs visible")
	if err != nil {
		t.Fatalf("CreateAgent(%s): %v", boundKey, err)
	}
	unbound, err := pg.CreateAgent(unboundKey, "Reference Skills Unbound", "test: no reference packs visible")
	if err != nil {
		t.Fatalf("CreateAgent(%s): %v", unboundKey, err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteAgent(boundKey)
		_ = pg.DeleteAgent(unboundKey)
	})

	wantBound := make([]string, 0, len(referenceSkillAreas))
	for _, area := range referenceSkillAreas {
		wantBound = append(wantBound, area.Dir)
	}
	sort.Strings(wantBound)

	if err := pg.SetAgentSkillVisibility(bound.ID, wantBound); err != nil {
		t.Fatalf("bind skills to %s: %v", boundKey, err)
	}
	if err := pg.SetAgentSkillVisibility(unbound.ID, nil); err != nil {
		t.Fatalf("clear skills for %s: %v", unboundKey, err)
	}

	gotBound, err := pg.AgentSkillNames(bound.ID)
	if err != nil {
		t.Fatalf("AgentSkillNames(%s): %v", boundKey, err)
	}
	if !slices.Equal(gotBound, wantBound) {
		t.Fatalf("bound skills = %v, want %v", gotBound, wantBound)
	}
	gotUnbound, err := pg.AgentSkillNames(unbound.ID)
	if err != nil {
		t.Fatalf("AgentSkillNames(%s): %v", unboundKey, err)
	}
	if len(gotUnbound) != 0 {
		t.Fatalf("unbound skills = %v, want none", gotUnbound)
	}

	// Real runtime assembly: the repository's shipped skills directory is exactly
	// what cmd/forge passes to wireAgentAugment via config.SkillDir().
	skillDir := filepath.Join(referenceSkillsRepoRoot(t), "skills")
	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	boundTools, _, cleanupBound := agent.ToolAugment(context.Background(), boundKey)
	defer cleanupBound()
	unboundTools, _, cleanupUnbound := agent.ToolAugment(context.Background(), unboundKey)
	defer cleanupUnbound()

	skillTool := findToolByName(boundTools, "Skill")
	if skillTool == nil {
		t.Fatalf("bound agent %s got no Skill meta-tool (tools=%d)", boundKey, len(boundTools))
	}
	listing := skillTool.Prompt()
	for _, name := range wantBound {
		if !strings.Contains(listing, name) {
			t.Errorf("bound Skill listing missing %q", name)
		}
	}

	// A load must return the skill body, not just the name. The Skill tool injects
	// the instructions as an Extra user message (see llm.SkillInvocationMessage).
	loaded, err := skillTool.Call(context.Background(), json.RawMessage(`{"name":"evasion-recipes"}`), nil)
	if err != nil {
		t.Fatalf("load evasion-recipes: %v", err)
	}
	if loaded.IsError {
		t.Fatalf("load evasion-recipes returned an error result: %s", loaded.Flatten())
	}
	var body strings.Builder
	for _, msg := range loaded.Extra {
		for _, block := range msg.Content {
			body.WriteString(block.Text)
		}
	}
	loadedBody := body.String()
	marker := "# Evasion Recipes"
	markerAt := strings.Index(loadedBody, marker)
	if markerAt < 0 {
		t.Fatalf("loaded evasion-recipes body missing %q (chars=%d)", marker, len(loadedBody))
	}
	preview := loadedBody[markerAt:]
	if len(preview) > 90 {
		preview = preview[:90]
	}

	// Negative branch: the unbound agent must surface none of the seven packs --
	// no Skill meta-tool at all, and no name leaking through any other tool.
	if leaked := findToolByName(unboundTools, "Skill"); leaked != nil {
		t.Fatalf("unbound agent %s got the Skill meta-tool", unboundKey)
	}
	for _, tool := range unboundTools {
		haystack := tool.Name() + "\n" + tool.Description() + "\n" + tool.Prompt()
		for _, name := range wantBound {
			if strings.Contains(haystack, name) {
				t.Fatalf("unbound agent %s leaked skill %q via tool %q", unboundKey, name, tool.Name())
			}
		}
	}

	t.Logf("bound_agent=%s skills=%v tools=%d", boundKey, gotBound, len(boundTools))
	t.Logf("unbound_agent=%s skills=%v tools=%d", unboundKey, gotUnbound, len(unboundTools))
	t.Logf("loaded_skill=evasion-recipes loaded_body_chars=%d preview=%q", len(loadedBody), preview)
}

// findToolByName returns the first tool with the given name, or nil.
func findToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, t := range tools {
		if t.Name() == name {
			return t
		}
	}
	return nil
}
