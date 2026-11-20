package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/db"
	"forge/server/feedsources"
)

func fastFeedClient() *feedsources.Client {
	return &feedsources.Client{HTTP: &http.Client{Timeout: 5 * time.Second}, MaxRecords: 50, RateLimit: 0, MaxRetries: 0}
}

func TestRSSIngestClassifiesObservation(t *testing.T) {
	root := uniqueLeaseTarget("rss-root")
	s, m, taskID, feedPath := feedClassFixture(t, root)
	s.feedClient = fastFeedClient()
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>Critical CVE roundup</title><link>https://news.example.test/advisory/1</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>
</channel></rss>`))
	}))
	defer feed.Close()
	t.Setenv(rssFeedsEnv, feed.URL)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, rssCursorPrefix+hashFeedTarget(feed.URL))
	})

	n, err := s.ingestRSS(context.Background(), taskID)
	if err != nil || n != 1 {
		t.Fatalf("ingest rss n=%d err=%v, want 1", n, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("rss observation reached the feed: %v", targets)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassObservation) || event["status"] != "dropped" || event["source"] != "rss" {
		t.Fatalf("event = %v, want observation/dropped/rss", event)
	}
	cursor, _ := m.pg.GetSchedState(rssCursorPrefix + hashFeedTarget(feed.URL))
	if strings.TrimSpace(cursor) == "" {
		t.Fatal("rss cursor was not persisted")
	}
}

func TestUrlscanPromotionViaAssetLink(t *testing.T) {
	root := fmt.Sprintf("urlscan-%d.com", time.Now().UnixNano())
	host := "app." + root
	s, m, taskID, feedPath := feedClassFixture(t, root)
	s.feedClient = fastFeedClient()
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target = ANY($1)`, []string{root, host})
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, root)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, urlscanCursorKey)
	})
	scan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"_id":"u1","page":{"domain":"` + host + `"}}]}`))
	}))
	defer scan.Close()
	t.Setenv(urlscanKeyEnv, "test-urlscan-key")
	t.Setenv(urlscanBaseURLEnv, scan.URL)
	if _, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: root, TaskID: taskID}); err != nil {
		t.Fatal(err)
	}

	promoted, err := s.ingestUrlscan(context.Background(), taskID)
	if err != nil || promoted != 1 {
		t.Fatalf("ingest urlscan promoted=%d err=%v, want 1", promoted, err)
	}
	targets := feedTargetList(t, feedPath)
	if len(targets) != 2 || targets[0] != root || targets[1] != host {
		t.Fatalf("feed targets = %v, want promoted host and its apex [%s %s]", targets, root, host)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassAssetInventory) || event["status"] != "enqueued" {
		t.Fatalf("event = %v, want asset_inventory/enqueued", event)
	}
}

func TestNucleiTemplateMetadataNeverBecomesTarget(t *testing.T) {
	root := uniqueLeaseTarget("nuclei-root")
	s, m, taskID, feedPath := feedClassFixture(t, root)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("id: CVE-2024-1111\ntags: cve,rce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.yaml"), []byte("id: forge-exposure\ntags: exposure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(nucleiTemplatesDirEnv, dir)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, nucleiCursorStateKey) })

	n, err := s.ingestNucleiTemplates(context.Background(), taskID)
	if err != nil || n != 2 {
		t.Fatalf("ingest templates n=%d err=%v, want 2", n, err)
	}
	if targets := feedTargetList(t, feedPath); len(targets) != 0 {
		t.Fatalf("template metadata reached the feed: %v", targets)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["class"] != string(feedClassThreatIntel) || event["status"] != "stored" {
		t.Fatalf("event = %v, want threat_intel/stored", event)
	}
	extra, _ := event["extra"].(map[string]any)
	if extra["template_id"] == "" || extra["template_id"] == nil {
		t.Fatalf("event extra = %v, want template_id", extra)
	}
	color, _ := m.pg.GetSchedState(nucleiCursorStateKey)
	if color == "" {
		t.Fatal("nuclei template cursor was not persisted")
	}
}

func TestUrlscanKeyMaskedInErrors(t *testing.T) {
	root := uniqueLeaseTarget("urlscan-key")
	s, m, taskID, _ := feedClassFixture(t, root)
	s.feedClient = fastFeedClient()
	const apiKey = "SUPER-SECRET-URLSCAN-KEY"
	scan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer scan.Close()
	t.Setenv(urlscanKeyEnv, apiKey)
	t.Setenv(urlscanBaseURLEnv, scan.URL)

	if _, err := s.ingestUrlscan(context.Background(), taskID); err == nil {
		t.Fatal("500 response returned no error")
	} else if strings.Contains(err.Error(), apiKey) {
		t.Fatalf("error leaked the api key: %v", err)
	}
	event := latestFeedClassEvent(t, m, taskID)
	if event["source"] != "urlscan" || event["status"] != "dropped" {
		t.Fatalf("event = %v, want a dropped urlscan failure", event)
	}
	if raw, _ := json.Marshal(event); strings.Contains(string(raw), apiKey) {
		t.Fatalf("failure event leaked the api key: %s", raw)
	}
}
