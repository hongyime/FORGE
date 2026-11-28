package server

import (
	"context"
	"testing"

	"forge/agent"
	"forge/db"
)

// TestBannerAndSSHToolWiring proves the three new tools go through the real
// production assembly: seed is idempotent and worker-bound, hostTools injects
// them, and ToolResolve keeps them for a worker while dropping them for an
// unbound agent (planner).
func TestBannerAndSSHToolWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()

	keys := []string{"banner_cve", "banner_exploit_confirm", "ssh_brute"}
	deleteRows := func() {
		for _, key := range keys {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, key)
		}
	}
	deleteRows()
	t.Cleanup(deleteRows)

	s := &Server{m: &Manager{pg: pg}}
	// Two runs each: SeedTool is ON CONFLICT DO NOTHING, so exactly one row.
	if err := s.seedBannerCVETools(); err != nil {
		t.Fatalf("seed banner tools: %v", err)
	}
	if err := s.seedBannerCVETools(); err != nil {
		t.Fatalf("re-seed banner tools: %v", err)
	}
	if err := s.seedSSHBruteTool(); err != nil {
		t.Fatalf("seed ssh_brute: %v", err)
	}
	if err := s.seedSSHBruteTool(); err != nil {
		t.Fatalf("re-seed ssh_brute: %v", err)
	}

	for _, key := range keys {
		var seeded int
		if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, key).Scan(&seeded); err != nil {
			t.Fatalf("count %s: %v", key, err)
		}
		if seeded != 1 {
			t.Fatalf("%s rows = %d, want 1", key, seeded)
		}
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("%s row missing: %v", key, err)
		}
		if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
			t.Fatalf("%s row system=%v enabled=%v agents=%v, want system/enabled/worker", key, row.System, row.Enabled, row.Agents)
		}
	}

	host, _ := s.hostTools()
	for _, key := range keys {
		if _, ok := names(host)[key]; !ok {
			t.Fatalf("s.hostTools() does not inject %s", key)
		}
	}

	wireAgentAugment(pg, t.TempDir(), s.hostTools)
	t.Cleanup(func() { agent.ToolAugment = nil; agent.FindingTrafficBindingEnabled = nil })
	wireTools(pg, nil)
	t.Cleanup(func() { agent.ToolResolve = nil })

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
}
