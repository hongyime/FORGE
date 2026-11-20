package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/db"
)

type fakeLogStore struct {
	mu       sync.Mutex
	next     int64
	inserted int
	failures int
	logs     []*db.DBLog
}

func (f *fakeLogStore) InsertLog(level, tag, text string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failures > 0 {
		f.failures--
		return 0, errors.New("insert failed")
	}
	f.next++
	f.inserted++
	f.logs = append(f.logs, &db.DBLog{ID: f.next, CreatedAt: time.Now(), Level: level, Tag: tag, Text: text})
	return f.next, nil
}

func (f *fakeLogStore) setFailures(n int) {
	f.mu.Lock()
	f.failures = n
	f.mu.Unlock()
}

func (f *fakeLogStore) RecentLogs(limit int) ([]*db.DBLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if limit > len(f.logs) {
		limit = len(f.logs)
	}
	return append([]*db.DBLog(nil), f.logs[len(f.logs)-limit:]...), nil
}

func (f *fakeLogStore) ListLogsAfter(afterID int64, limit int) ([]*db.DBLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*db.DBLog
	for _, l := range f.logs {
		if l.ID > afterID {
			out = append(out, l)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeLogStore) OldestLogID() (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.logs) == 0 {
		return 0, nil
	}
	return f.logs[0].ID, nil
}

func (f *fakeLogStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inserted
}

func newTestSink(capacity int) *logSinkT {
	return &logSinkT{cap: capacity, subs: map[chan LogLine]struct{}{}, out: io.Discard}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (s *logSinkT) allStamped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.ring {
		if s.ring[i].DBID == 0 {
			return false
		}
	}
	return true
}

func TestLogSinkDBIDStampedBeyondThreeThousand(t *testing.T) {
	s := newTestSink(4000)
	store := &fakeLogStore{}
	s.SetDB(context.Background(), store)

	const total = 3200
	for i := 1; i <= total; i++ {
		s.add(LogLine{TS: time.Now().Format(time.RFC3339), Level: "info", Text: fmt.Sprintf("line-%d", i)})
		if i%250 == 0 {
			waitUntil(t, "writer to drain", func() bool { return store.count() >= i })
		}
	}

	waitUntil(t, "all lines persisted", func() bool { return store.count() == total })
	waitUntil(t, "all ring DBIDs stamped", s.allStamped)

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) != total {
		t.Fatalf("ring len = %d, want %d", len(s.ring), total)
	}
	if len(s.idx) != len(s.ring) {
		t.Fatalf("index len = %d, ring len = %d", len(s.idx), len(s.ring))
	}
	for i := range s.ring {
		wantSeq := int64(i + 1)
		if s.ring[i].Seq != wantSeq {
			t.Fatalf("ring[%d].Seq = %d, want %d", i, s.ring[i].Seq, wantSeq)
		}
		if got, ok := s.lookup(wantSeq); !ok || got != i {
			t.Fatalf("lookup(%d) = (%d,%v), want (%d,true)", wantSeq, got, ok, i)
		}
	}
}

func TestLogSinkIndexTrimmedOnEviction(t *testing.T) {
	s := newTestSink(100)
	store := &fakeLogStore{}
	s.SetDB(context.Background(), store)

	const total = 300
	for i := 1; i <= total; i++ {
		s.add(LogLine{TS: time.Now().Format(time.RFC3339), Level: "info", Text: fmt.Sprintf("line-%d", i)})
		if i%50 == 0 {
			waitUntil(t, "writer to drain", func() bool { return store.count() >= i })
		}
	}

	waitUntil(t, "all lines persisted", func() bool { return store.count() == total })
	waitUntil(t, "ring DBIDs stamped", s.allStamped)

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) != 100 {
		t.Fatalf("ring len = %d, want 100", len(s.ring))
	}
	if s.ring[0].Seq != total-99 {
		t.Fatalf("oldest ring seq = %d, want %d", s.ring[0].Seq, total-99)
	}
	if len(s.idx) != len(s.ring) {
		t.Fatalf("index len = %d, ring len = %d", len(s.idx), len(s.ring))
	}
	for _, evicted := range []int64{1, total - 100} {
		if _, ok := s.lookup(evicted); ok {
			t.Fatalf("evicted seq %d still resolvable", evicted)
		}
		if _, ok := s.idx[evicted]; ok {
			t.Fatalf("evicted seq %d still in index", evicted)
		}
	}
	for i := range s.ring {
		seq := s.ring[i].Seq
		if got, ok := s.lookup(seq); !ok || got != i {
			t.Fatalf("lookup(%d) = (%d,%v), want (%d,true)", seq, got, ok, i)
		}
	}
}

func TestLogSinkPersistenceRetriesAndReportsLostWrites(t *testing.T) {
	s := newTestSink(10)
	store := &fakeLogStore{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.SetDB(ctx, store)

	store.setFailures(2)
	s.add(LogLine{TS: time.Now().Format(time.RFC3339), Level: "info", Text: "eventually persisted"})
	waitUntil(t, "recovered log write", func() bool { return s.persistenceStats()["persisted"] == 1 })
	stats := s.persistenceStats()
	if stats["retries"] != 2 || stats["lost"] != 0 {
		t.Fatalf("recovered write stats = %#v, want retries=2 lost=0", stats)
	}

	store.setFailures(3)
	s.add(LogLine{TS: time.Now().Format(time.RFC3339), Level: "error", Text: "lost after retries"})
	waitUntil(t, "lost log write", func() bool { return s.persistenceStats()["lost"] == 1 })
	stats = s.persistenceStats()
	if stats["persisted"] != 1 || stats["retries"] != 4 || stats["lost"] != 1 {
		t.Fatalf("exhausted write stats = %#v, want persisted=1 retries=4 lost=1", stats)
	}
}

func TestLogSinkPublishesOnlyPersistedLines(t *testing.T) {
	s := newTestSink(10)
	store := &fakeLogStore{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.SetDB(ctx, store)
	ch, unsub := s.subscribe()
	defer unsub()

	s.add(LogLine{TS: time.Now().Format(time.RFC3339), Level: "info", Text: "persisted"})
	select {
	case line := <-ch:
		if line.Seq != 1 || line.DBID != 1 || line.Text != "persisted" {
			t.Fatalf("published line = %#v, want persisted database id", line)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for persisted line")
	}
}

func TestStreamLogsResumesPersistentIDsAndSignalsGap(t *testing.T) {
	original := logSink
	sink := newTestSink(10)
	store := &fakeLogStore{next: 6, logs: []*db.DBLog{
		{ID: 5, CreatedAt: time.Now(), Level: "info", Text: "retained first"},
		{ID: 6, CreatedAt: time.Now(), Level: "warn", Text: "retained second"},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	sink.SetDB(ctx, store)
	logSink = sink
	t.Cleanup(func() {
		cancel()
		logSink = original
	})

	h := httptest.NewServer(http.HandlerFunc((&Server{}).streamLogs))
	defer h.Close()
	request, err := http.NewRequest(http.MethodGet, h.URL+"?since=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Last-Event-ID", "3")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	frames := bufio.NewScanner(response.Body)
	if got := readSSEFrame(t, frames); !strings.HasPrefix(got, "event: gap\n") {
		t.Fatalf("first frame = %q, want gap notice", got)
	}
	if got := readSSEFrame(t, frames); !strings.HasPrefix(got, "id: 5\n") {
		t.Fatalf("second frame = %q, want persisted ID 5", got)
	}
	if got := readSSEFrame(t, frames); !strings.HasPrefix(got, "id: 6\n") {
		t.Fatalf("third frame = %q, want persisted ID 6", got)
	}
}

func readSSEFrame(t *testing.T, scanner *bufio.Scanner) string {
	t.Helper()
	var lines []string
	for scanner.Scan() {
		if scanner.Text() == "" {
			return strings.Join(lines, "\n")
		}
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatal("stream closed before a complete SSE frame")
	return ""
}
