package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
	"forge/server/feedsources"
)

func feedClassFixture(t *testing.T, goal string) (*Server, *Manager, int64, string) {
	t.Helper()
	allowFeedTestTargets(t)
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(feedEnv, filepath.Join(t.TempDir(), "targets.txt"))
	t.Setenv(campaignEnabledEnv, "")
	task, err := m.CreateTask("feed class fixture", goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return s, m, taskID, targetFeedPath()
}

func latestFeedClassEvent(t *testing.T, m *Manager, taskID int64) map[string]any {
	t.Helper()
	var raw string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action='feed_class' ORDER BY id DESC LIMIT 1`, taskID).Scan(&raw); err != nil {
		t.Fatalf("read feed_class event: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode details_json: %v", err)
	}
	return out
}

func TestThreatIntelNeverPromoted(t *testing.T) {
	root := uniqueLeaseTarget("feedclass-ti")
	s, m, taskID, feedPath := feedClassFixture(t, root)
	advisory := "https://nvd.nist.gov/vuln/detail/CVE-2024-12345"
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target LIKE $1`, "%"+root)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key LIKE $1`, "root_domain:%")
	})

	enqueued, err := s.enqueueFeedItem(taskID, feedItem{Target: advisory, Source: "nvd"})
	if err != nil || enqueued {
		t.Fatalf("advisory enqueued=%v err=%v, want a recorded drop", enqueued, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("feed targets = %v, want none", targets)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassThreatIntel) || event["status"] != "dropped" {
		t.Fatalf("event = %v, want threat_intel/dropped", event)
	}
	if event["target_hash"] != hashFeedTarget(advisory) {
		t.Fatalf("target_hash = %v, want the hashed advisory", event["target_hash"])
	}

	// The feed file path applies the same rule: an advisory URL is consumed and
	// logged as rejected, never sent to intake.
	if err := os.WriteFile(feedPath, []byte(advisory+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := s.processFeedOnce(feedPath); n != 0 {
		t.Fatalf("processFeedOnce = %d, want 0 for an advisory-only feed", n)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("advisory stayed live in the feed: %v", targets)
	}
	rejected, err := os.ReadFile(filepath.Join(filepath.Dir(feedPath), "rejected.log"))
	if err != nil || !strings.Contains(string(rejected), "threat_intel") {
		t.Fatalf("rejected.log = %q err=%v, want the threat_intel drop", rejected, err)
	}
}

func TestUrlscanPromotionRequiresAssetLink(t *testing.T) {
	root := uniqueLeaseTarget("feedclass-urlscan")
	host := "app." + root
	orphanHost := fmt.Sprintf("app.orphan-%d.com", time.Now().UnixNano())
	s, m, taskID, feedPath := feedClassFixture(t, root)
	apex, _ := db.RootDomain(host)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target = $1`, host)
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE domain = $1 OR root_domain = $1`, root)
	})

	promoted, err := s.enqueueUrlscanObservation(taskID, orphanHost)
	if err != nil || promoted {
		t.Fatalf("unlinked urlscan host promoted=%v err=%v, want observation only", promoted, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("unlinked observation reached the feed: %v", targets)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassObservation) || event["status"] != "dropped" || event["reason"] != "no_asset_link" {
		t.Fatalf("event = %v, want observation/dropped/no_asset_link", event)
	}

	if _, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: root, TaskID: taskID}); err != nil {
		t.Fatal(err)
	}
	promoted, err = s.enqueueUrlscanObservation(taskID, host)
	if err != nil || !promoted {
		t.Fatalf("linked urlscan host promoted=%v err=%v, want promotion", promoted, err)
	}
	targets := feedTargetList(t, feedPath)
	if len(targets) != 2 || targets[0] != apex || targets[1] != host {
		t.Fatalf("feed targets = %v, want apex and promoted host [%s %s]", targets, apex, host)
	}
	event = latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassAssetInventory) || event["status"] != "enqueued" ||
		event["provenance"] != "observation->asset_inventory" {
		t.Fatalf("event = %v, want asset_inventory/enqueued/promotion provenance", event)
	}
}

func TestFeedClassPersistedWithHashedKeys(t *testing.T) {
	root := uniqueLeaseTarget("feedclass-hash")
	s, m, taskID, feedPath := feedClassFixture(t, root)
	target := "new." + root
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target = $1`, target)
	})

	enqueued, err := s.enqueueFeedItem(taskID, feedItem{
		Target: target, Kind: "subdomain", Source: "discovery", Provenance: "subdomain",
	})
	if err != nil || !enqueued {
		t.Fatalf("enqueue=%v err=%v, want the target enqueued", enqueued, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 1 || targets[0] != target {
		t.Fatalf("feed targets = %v, want %q", targets, target)
	}
	var raw string
	if err := m.pg.QueryRow(`SELECT details_json::text FROM autopilot_events
WHERE task_id=$1 AND action='feed_class' ORDER BY id DESC LIMIT 1`, taskID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, target) {
		t.Fatalf("details_json leaked the raw target: %s", raw)
	}
	if !strings.Contains(raw, hashFeedTarget(target)) || !strings.Contains(raw, string(feedClassAssetInventory)) {
		t.Fatalf("details_json = %s, want the hashed target + class", raw)
	}
	t.Logf("details_json=%s", raw)
}

func TestFeedsourceSinkStoresThreatIntelOnly(t *testing.T) {
	root := uniqueLeaseTarget("feedclass-sink")
	s, m, taskID, feedPath := feedClassFixture(t, root)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target LIKE $1`, "%"+root) })

	s.ingestThreatIntelRecords(taskID, "nvd", []feedsources.Record{{
		CVE: "CVE-2024-42424", Severity: "CRITICAL", Published: "2024-03-03T00:00:00",
		Source: "nvd", Class: feedsources.ClassThreatIntel,
	}})
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("threat-intel record reached the feed: %v", targets)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassThreatIntel) || event["status"] != "stored" {
		t.Fatalf("event = %v, want threat_intel/stored", event)
	}
	extra, _ := event["extra"].(map[string]any)
	if extra["severity"] != "CRITICAL" || extra["cve"] != "CVE-2024-42424" {
		t.Fatalf("extra = %v, want the enrichment metadata", extra)
	}
	if raw, _ := json.Marshal(event); strings.Contains(string(raw), root) {
		t.Fatalf("event leaked the raw target: %s", raw)
	}
}
