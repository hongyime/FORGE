package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func campaignFixture(t *testing.T) (*Server, *Manager) {
	t.Helper()
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(campaignEnabledEnv, "")
	t.Setenv(campaignFanoutEnv, "100")
	t.Setenv(campaignMaxActiveEnv, "10")
	t.Setenv(feedSeedEnv, filepath.Join(t.TempDir(), "no-seed"))
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCampaignEnabled)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkers)
	})
	if err := m.pg.SetBool(settingCampaignEnabled, true); err != nil {
		t.Fatal(err)
	}
	return s, m
}

func findCampaignKill(t *testing.T, m *Manager) map[string]any {
	t.Helper()
	for _, task := range m.List() {
		if task == nil || task.Store == nil {
			continue
		}
		acts, _, err := task.Store.ActivityList(nil, 0, 200)
		if err != nil {
			continue
		}
		for _, act := range acts {
			if act.Kind != campaignKillKind {
				continue
			}
			var meta map[string]any
			if json.Unmarshal(act.Metadata, &meta) == nil {
				return meta
			}
		}
	}
	return nil
}

func TestCampaignKillSwitchStopsAdmission(t *testing.T) {
	s, m := campaignFixture(t)
	path := newTestFeed(t, "admit1.example.com\nadmit2.example.com\n")

	s.feedTick(path)
	createdIDs := processedCreatedIDs(t, path)
	if len(createdIDs) != 2 {
		t.Fatalf("tasks before kill = %d, want 2", len(createdIDs))
	}
	running := createdIDs[0]
	statusBefore := m.TaskStatus(running)

	if err := s.killCampaign("operator stop"); err != nil {
		t.Fatalf("kill campaign: %v", err)
	}
	if s.campaignEnabled() {
		t.Fatal("campaign stayed enabled after the kill switch")
	}

	// More work arrives while the switch is off: two ticks must admit nothing and
	// must keep the queued lines.
	if err := os.WriteFile(path, []byte("late1.example.com\nlate2.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.feedTick(path)
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 2 {
		t.Fatalf("tasks after two killed ticks = %d, want 2", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 2 {
		t.Fatalf("feed kept %d target lines, want the 2 unprocessed ones", targets)
	}
	if status := m.TaskStatus(running); status != statusBefore {
		t.Fatalf("running task status changed %q -> %q", statusBefore, status)
	}
	meta := findCampaignKill(t, m)
	if meta == nil {
		t.Fatal("no campaign_kill activity recorded")
	}
	if meta["reason"] != "operator stop" {
		t.Fatalf("campaign_kill reason = %v, want operator stop", meta["reason"])
	}
	cleanupTasks(t, m, processedTaskIDs(t, createdIDs))
	t.Logf("tasks=%d retained=%d status=%q kill=%v", len(createdIDs), 2, statusBefore, meta)
}

func TestCampaignReenableResumesWithoutDoubleFire(t *testing.T) {
	s, m := campaignFixture(t)
	path := newTestFeed(t, "resume1.example.com\nresume2.example.com\n")
	if err := m.pg.SetBool(settingCampaignEnabled, false); err != nil {
		t.Fatal(err)
	}

	s.feedTick(path)
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 0 {
		t.Fatalf("tasks admitted while disabled = %d, want 0", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 2 {
		t.Fatalf("feed lines while disabled = %d, want 2", targets)
	}

	if err := m.pg.SetBool(settingCampaignEnabled, true); err != nil {
		t.Fatal(err)
	}
	s.feedTick(path)
	ids := processedCreatedIDs(t, path)
	if len(ids) != 2 {
		t.Fatalf("tasks after re-enable = %d, want 2", len(ids))
	}
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 2 {
		t.Fatalf("tasks after an extra enabled tick = %d, want 2 (no double fire)", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 0 {
		t.Fatalf("feed lines after resume = %d, want 0", targets)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate task id %s after re-enable", id)
		}
		seen[id] = true
	}
	cleanupTasks(t, m, processedTaskIDs(t, ids))
	t.Logf("resumed once: tasks=%d unique=%d", len(ids), len(seen))
}
