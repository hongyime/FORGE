package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func feedSinkTestManager(t *testing.T) (*Manager, *db.DB, string) {
	t.Helper()
	allowFeedTestTargets(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	path := filepath.Join(t.TempDir(), "targets.txt")
	t.Setenv("FORGE_TARGET_FEED", path)
	t.Setenv("FORGE_SAFE_MODE", "")
	t.Setenv("FORGE_FEED_MAX_PER_CYCLE", "")
	t.Setenv(campaignEnabledEnv, "1")
	return &Manager{pg: d}, d, path
}

func readFeedFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read feed: %v", err)
	}
	return string(raw)
}

// TestEnqueueDiscoveredTargetExtendsFeed proves the self-extending feed on the real
// surface: a discovery appends to targets.txt, and the lease table stops the same
// target from being enqueued twice.
func TestEnqueueDiscoveredTargetExtendsFeed(t *testing.T) {
	m, d, path := feedSinkTestManager(t)
	const target = "sink-probe.example.com"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM target_leases WHERE target = $1`, target)
	})

	m.enqueueDiscoveredTarget(0, "subdomain", target)
	first := readFeedFile(t, path)
	if !strings.Contains(first, feedHeader) {
		t.Fatalf("feed header missing:\n%s", first)
	}
	if strings.Count(first, target) != 1 {
		t.Fatalf("target should appear once, got:\n%s", first)
	}

	m.enqueueDiscoveredTarget(0, "subdomain", target)
	second := readFeedFile(t, path)
	if strings.Count(second, target) != 1 {
		t.Fatalf("lease dedupe failed, target duplicated:\n%s", second)
	}
}

func TestEnqueueDiscoveredTargetRespectsSafeMode(t *testing.T) {
	m, _, path := feedSinkTestManager(t)
	t.Setenv("FORGE_SAFE_MODE", "1")

	m.enqueueDiscoveredTarget(0, "root_domain", "safe-mode.example.com")

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("safe mode must not create the feed file (stat err=%v)", err)
	}
}

// TestEnqueueDiscoveredRootDomainRecordsActivity proves autonomous list growth is
// auditable: the discovery is written to the feed and one target_auto_add row
// records its provenance and discoverer. No approval row is involved.
func TestEnqueueDiscoveredRootDomainRecordsActivity(t *testing.T) {
	m, d, path := feedSinkTestManager(t)
	const target = "auto-add-probe.example.com"
	task, err := d.CreateTaskWithOptions("target auto-add fixture", "recon", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM target_leases WHERE target = $1`, target)
	})

	m.enqueueDiscoveredTarget(task.ID, "root_domain", target)
	if feed := readFeedFile(t, path); !strings.Contains(feed, target) {
		t.Fatalf("target not auto-added to the feed:\n%s", feed)
	}

	acts, _, err := d.Exploration(task.ExplorationID).ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Kind != "target_auto_add" {
			continue
		}
		var meta struct {
			Target     string `json:"target"`
			Provenance string `json:"provenance"`
			Discoverer string `json:"discoverer"`
		}
		if json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta.Target == target && meta.Provenance == "root_domain" && meta.Discoverer == "discovery-pipeline" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no target_auto_add activity for %s: %+v", target, acts)
	}
}
