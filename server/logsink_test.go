package server

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	return f.next, nil
}

func (f *fakeLogStore) setFailures(n int) {
	f.mu.Lock()
	f.failures = n
	f.mu.Unlock()
}

func (f *fakeLogStore) RecentLogs(limit int) ([]*db.DBLog, error) { return nil, nil }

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
