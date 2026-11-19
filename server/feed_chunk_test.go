package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func chunkedFeedBody(targets int) string {
	var b strings.Builder
	b.WriteString(feedHeader + "\n")
	comment := 0
	for i := 1; i <= targets; i++ {
		fmt.Fprintf(&b, "chunk%03d.example.com\n", i)
		if i%3 == 0 {
			fmt.Fprintf(&b, "# comment %03d\n", comment)
			comment++
		}
	}
	return b.String()
}

func feedTargetLines(t *testing.T, path string) (targets, comments int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
		case strings.HasPrefix(trimmed, "#"):
			comments++
		default:
			targets++
		}
	}
	return targets, comments
}

func TestProcessFeedOnceChunksLargeFeed(t *testing.T) {
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(feedMaxPerCycleEnv, "")
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "3000")
	t.Setenv(campaignMaxActiveEnv, "1000")
	t.Setenv(campaignP95MemEnv, "1")
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkers)
	})
	path := newTestFeed(t, chunkedFeedBody(300))
	created := 0
	releaseCreated := func() {
		ids := processedTaskIDs(t, processedCreatedIDs(t, path))
		cleanupTasks(t, m, ids[created:])
		created = len(ids)
	}
	t.Cleanup(releaseCreated)

	first := s.processFeedOnce(path)
	if first < 1 || first > 25 {
		t.Fatalf("first tick processed = %d, want 1..25", first)
	}
	remaining, comments := feedTargetLines(t, path)
	if remaining != 300-first {
		t.Fatalf("remaining target lines = %d, want %d", remaining, 300-first)
	}
	if comments != 101 {
		t.Fatalf("remaining comment lines = %d, want 101 (100 comments + header)", comments)
	}
	if got := len(processedCreatedIDs(t, path)); got != first {
		t.Fatalf("tasks after first tick = %d, want %d", got, first)
	}
	releaseCreated()

	for tick := 2; tick <= 200; tick++ {
		n := s.processFeedOnce(path)
		if n < 0 || n > 25 {
			t.Fatalf("tick %d processed = %d, want 0..25", tick, n)
		}
		releaseCreated()
		if targets, _ := feedTargetLines(t, path); targets == 0 {
			break
		}
	}
	remaining, comments = feedTargetLines(t, path)
	if remaining != 0 {
		t.Fatalf("target lines remaining after 12 ticks = %d, want 0", remaining)
	}
	if comments != 101 {
		t.Fatalf("comment lines after 12 ticks = %d, want 101 intact", comments)
	}
	ids := processedCreatedIDs(t, path)
	if len(ids) != 300 {
		t.Fatalf("tasks created = %d, want 300 (no line dropped)", len(ids))
	}
	t.Logf("12 ticks: tasks=%d comments=%d remaining=%d", len(ids), comments, remaining)
}

func TestProcessFeedOnceNeverSendsOverCap(t *testing.T) {
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(feedMaxPerCycleEnv, "")
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "3000")
	t.Setenv(campaignMaxActiveEnv, "1000")
	t.Setenv(campaignP95MemEnv, "1")
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkers)
	})
	path := newTestFeed(t, chunkedFeedBody(60))
	created := 0
	releaseCreated := func() {
		ids := processedTaskIDs(t, processedCreatedIDs(t, path))
		cleanupTasks(t, m, ids[created:])
		created = len(ids)
	}
	t.Cleanup(releaseCreated)

	prev := 0
	for tick := 1; tick <= 200; tick++ {
		n := s.processFeedOnce(path)
		if n > 25 {
			t.Fatalf("tick %d processed = %d, over the cap", tick, n)
		}
		got := len(processedCreatedIDs(t, path))
		if got-prev != n {
			t.Fatalf("tick %d created %d tasks, want %d (never over the cap)", tick, got-prev, n)
		}
		prev = got
		releaseCreated()
		if targets, _ := feedTargetLines(t, path); targets == 0 {
			break
		}
	}
	if targets, _ := feedTargetLines(t, path); targets != 0 {
		t.Fatalf("target lines left = %d, want 0", targets)
	}
	t.Logf("ticks done: tasks=%d", prev)
}

func processedCreatedIDs(t *testing.T, feedPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(feedPath), "processed.log"))
	if err != nil {
		return nil
	}
	var ids []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 4 && fields[3] == "created" && fields[2] != "" {
			ids = append(ids, fields[2])
		}
	}
	return ids
}

func processedTaskIDs(t *testing.T, ids []string) []int64 {
	t.Helper()
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		n, err := strconv.ParseInt(id, 10, 64)
		if err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}
