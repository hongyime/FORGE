package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent"
	"forge/agent/recipes"
	"forge/db"
)

// TestCloudReconToolWiring proves the four passive cloud-discovery helpers are
// first-class tools through the real production assembly, not just standalone
// functions:
//
//	wireTools(pg) -> SeedTool (worker-bound, idempotent)
//	s.hostTools() -> tool injected for every agent
//	agent.ToolResolve -> kept for worker, dropped for planner
//
// and that each name has a live caller: a shipped recon recipe step invokes it.
func TestCloudReconToolWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()

	keys := []string{"cloud_range_map", "cloud_dns_convention", "bucket_exposure_probe", "code_leak_search"}
	deleteRows := func() {
		for _, key := range keys {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, key)
		}
	}
	deleteRows()
	t.Cleanup(deleteRows)

	s := &Server{m: &Manager{pg: pg}}

	// Production seed, run twice: SeedTool is ON CONFLICT DO NOTHING.
	wireTools(pg, nil)
	t.Cleanup(func() { agent.ToolResolve = nil })
	wireTools(pg, nil)

	for _, key := range keys {
		var seeded int
		if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, key).Scan(&seeded); err != nil {
			t.Fatalf("count %s: %v", key, err)
		}
		if seeded != 1 {
			t.Fatalf("%s rows = %d, want 1 (SeedTool must be idempotent)", key, seeded)
		}
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("%s row missing: %v", key, err)
		}
		if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
			t.Fatalf("%s row system=%v enabled=%v agents=%v, want system/enabled/worker", key, row.System, row.Enabled, row.Agents)
		}
		if row.Description == "" || string(row.Schema) == "{}" {
			t.Errorf("%s row lost description/schema: desc=%q schema=%s", key, row.Description, row.Schema)
		}
	}

	// The production host-tools provider injects every helper.
	host, _ := s.hostTools()
	for _, key := range keys {
		if _, ok := names(host)[key]; !ok {
			t.Fatalf("s.hostTools() does not inject %s", key)
		}
	}

	// Real assembly path: host tools + per-agent binding gate.
	wireAgentAugment(pg, t.TempDir(), s.hostTools)
	t.Cleanup(func() { agent.ToolAugment = nil; agent.FindingTrafficBindingEnabled = nil })
	wireTools(pg, nil)

	ctx := context.Background()
	workerTools, _, cleanupWorker := agent.AugmentTools(ctx, "worker", nil)
	defer cleanupWorker()
	for _, key := range keys {
		if _, ok := names(workerTools)[key]; !ok {
			t.Errorf("worker does not see %s", key)
		}
	}
	plannerTools, _, cleanupPlanner := agent.AugmentTools(ctx, "planner", nil)
	defer cleanupPlanner()
	for _, key := range keys {
		if _, ok := names(plannerTools)[key]; ok {
			t.Errorf("planner can reach %s; the tool must stay worker-bound", key)
		}
	}

	// Live caller: the shipped recon-recipes pack invokes each name deterministically.
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "recon-recipes")
	if err != nil {
		t.Fatalf("load recon-recipes: %v", err)
	}
	invoked := map[string]bool{}
	for _, rec := range set.Recipes() {
		for _, step := range rec.Steps {
			invoked[strings.ToLower(strings.TrimSpace(step.Tool))] = true
		}
	}
	for _, key := range keys {
		if !invoked[key] {
			t.Errorf("%s has no live caller in recon-recipes", key)
		}
	}
	t.Logf("tools=%v seeded_worker_bound=true host_injected=true worker_visible=true planner_blocked=true recipe_callers=true", keys)
}
