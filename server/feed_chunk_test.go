package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"forge/server/distributed"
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
	_, spy := attachSpy(s, string(distributed.RoleControl))
	t.Setenv(feedMaxPerCycleEnv, "")
	path := newTestFeed(t, chunkedFeedBody(300))

	if n := s.processFeedOnce(path); n != 25 {
		t.Fatalf("first tick processed = %d, want the default cap of 25", n)
	}
	remaining, comments := feedTargetLines(t, path)
	if remaining != 275 {
		t.Fatalf("remaining target lines = %d, want 275", remaining)
	}
	if comments != 101 {
		t.Fatalf("remaining comment lines = %d, want 101 (100 comments + header)", comments)
	}
	if got := len(spy.taskIDs(t)); got != 25 {
		t.Fatalf("tasks after first tick = %d, want 25", got)
	}

	for tick := 2; tick <= 12; tick++ {
		n := s.processFeedOnce(path)
		if n != 25 && n != 0 {
			t.Fatalf("tick %d processed = %d, want 25 (or 0 once drained)", tick, n)
		}
	}
	remaining, comments = feedTargetLines(t, path)
	if remaining != 0 {
		t.Fatalf("target lines remaining after 12 ticks = %d, want 0", remaining)
	}
	if comments != 101 {
		t.Fatalf("comment lines after 12 ticks = %d, want 101 intact", comments)
	}
	ids := spy.taskIDs(t)
	if len(ids) != 300 {
		t.Fatalf("tasks created = %d, want 300 (no line dropped)", len(ids))
	}
	cleanupTasks(t, m, ids)
	t.Logf("12 ticks: tasks=%d comments=%d remaining=%d", len(ids), comments, remaining)
}

func TestProcessFeedOnceNeverSendsOverCap(t *testing.T) {
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	_, spy := attachSpy(s, string(distributed.RoleControl))
	t.Setenv(feedMaxPerCycleEnv, "")
	path := newTestFeed(t, chunkedFeedBody(60))

	prev := 0
	for tick, want := range []int{25, 25, 10} {
		n := s.processFeedOnce(path)
		if n != want {
			t.Fatalf("tick %d processed = %d, want %d", tick+1, n, want)
		}
		got := len(spy.taskIDs(t))
		if got-prev != want {
			t.Fatalf("tick %d created %d tasks, want %d (never over the cap)", tick+1, got-prev, want)
		}
		prev = got
	}
	if targets, _ := feedTargetLines(t, path); targets != 0 {
		t.Fatalf("target lines left = %d, want 0", targets)
	}
	cleanupTasks(t, m, spy.taskIDs(t))
	t.Logf("3 ticks: tasks=%d", prev)
}
