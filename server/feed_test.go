package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestFeed(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFeedLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(raw), "\n")
}

func TestFeedEnqueuePreservesHeader(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")

	n, err := enqueueFeedTargets(path, []string{"new.example.com"}, "subdomain", 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	lines := readFeedLines(t, path)
	if lines[0] != feedHeader {
		t.Fatalf("header = %q, want %q", lines[0], feedHeader)
	}
	if lines[1] != "new.example.com" {
		t.Fatalf("target line = %q", lines[1])
	}
}

func TestFeedEnqueueCapAndInCallDedupe(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\nexisting.example.com\n")

	targets := []string{
		"a.example.com", "a.example.com", "b.example.com", "c.example.com", "existing.example.com",
	}
	n, err := enqueueFeedTargets(path, targets, "subdomain", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("enqueued = %d, want cap of 2", n)
	}
	lines := readFeedLines(t, path)
	want := []string{feedHeader, "existing.example.com", "a.example.com", "b.example.com", ""}
	if len(lines) != len(want) {
		t.Fatalf("lines = %#v, want %#v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestFeedEnqueueLeaseDedupesAcrossCalls(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	claimed := map[string]bool{}
	claim := func(target, kind string) (bool, error) {
		key := kind + ":" + target
		if claimed[key] {
			return false, nil
		}
		claimed[key] = true
		return true, nil
	}

	n, err := enqueueFeedTargets(path, []string{"x.example.com", "x.example.com"}, "root_domain", 10, claim)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	n, err = enqueueFeedTargets(path, []string{"x.example.com"}, "root_domain", 10, claim)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("second cycle enqueued = %d, want 0 for a leased target", n)
	}
}

func TestFeedSafeModeNoop(t *testing.T) {
	path := newTestFeed(t, feedHeader+"\n")
	t.Setenv(feedEnv, path)
	t.Setenv(feedSafeModeEnv, "1")

	s := &Server{}
	s.enqueueDiscoveredTargets([]string{"new.example.com"}, "root_domain")

	if got := readFeedLines(t, path); len(got) != 2 || got[1] != "" {
		t.Fatalf("feed changed in safe mode: %#v", got)
	}
}

func TestFeedProcessedLogRows(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	entries := processedEntries(
		[]string{"a.example.com", "b.example.com"},
		[]intakeTargetResult{
			{Target: "a.example.com", TaskID: "101", Status: "created"},
			{Target: "b.example.com", Status: "rejected", Error: "bad"},
		},
	)
	if err := writeProcessedLog(dir, at, entries); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "processed.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("processed rows = %d, want 2: %q", len(lines), string(raw))
	}
	first := strings.Split(lines[0], "\t")
	if len(first) != 4 {
		t.Fatalf("row fields = %d, want 4: %q", len(first), lines[0])
	}
	if first[0] != "2026-10-28T12:00:00Z" {
		t.Fatalf("timestamp = %q", first[0])
	}
	if first[1] != "a.example.com" || first[2] != "101" || first[3] != "created" {
		t.Fatalf("first row = %#v", first)
	}
	second := strings.Split(lines[1], "\t")
	if second[1] != "b.example.com" || second[2] != "" || second[3] != "rejected" {
		t.Fatalf("second row = %#v", second)
	}
}

func TestFeedProcessedEntriesMatchesCanonicalTarget(t *testing.T) {
	entries := processedEntries(
		[]string{"Example.COM"},
		[]intakeTargetResult{{Target: "example.com", TaskID: "7", Status: "created"}},
	)
	if len(entries) != 1 || entries[0].TaskID != "7" || entries[0].Status != "created" {
		t.Fatalf("entries = %#v", entries)
	}
}
