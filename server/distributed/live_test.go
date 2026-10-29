package distributed

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"forge/server/bus"
)

// liveExecutor records the task id a worker runs.
type liveExecutor struct {
	ran chan int64
}

func (l *liveExecutor) RunTask(_ context.Context, job Job) error {
	l.ran <- job.ID
	return nil
}

// TestRedisLive exercises the real RESP client plus a worker round trip and the
// lease compare-and-delete release against a running Redis. It is skipped
// unless FORGE_REDIS_URL points at a reachable instance.
func TestRedisLive(t *testing.T) {
	rawURL := os.Getenv("FORGE_REDIS_URL")
	if rawURL == "" {
		t.Skip("FORGE_REDIS_URL not set; skipping live Redis test")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse FORGE_REDIS_URL: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := bus.Dial(ctx, u)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	const taskID = int64(4201)
	key := LeaseKey(taskID)
	if _, err := conn.Del(ctx, key); err != nil {
		t.Fatalf("clean stale lease: %v", err)
	}
	if err := conn.LPush(ctx, TaskQueueKey, "4201"); err != nil {
		t.Fatalf("lpush: %v", err)
	}

	ran := make(chan int64, 1)
	w := NewWorker(conn, &liveExecutor{ran: ran})
	loopCtx, stopLoop := context.WithCancel(ctx)
	defer stopLoop()
	done := make(chan error, 1)
	go func() { done <- w.RunLoop(loopCtx) }()

	select {
	case id := <-ran:
		if id != taskID {
			t.Fatalf("ran %d, want %d", id, taskID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("executor did not run")
	}

	// The compare-and-delete release must have freed the lease.
	waitFor(t, func() bool {
		_, ok, err := conn.Get(ctx, key)
		return err == nil && !ok
	})
	stopLoop()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}

	if success, failure := w.success.Load(), w.failure.Load(); success != 1 || failure != 0 {
		t.Fatalf("counters = %d/%d, want 1/0", success, failure)
	}

	// Heartbeat registration must make the worker visible to a coordinator.
	if err := w.Heartbeat(ctx); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	coord := NewCoordinator(conn, nil)
	workers, err := coord.Workers(ctx)
	if err != nil {
		t.Fatalf("workers: %v", err)
	}
	found := false
	for _, tok := range workers {
		if tok == w.Token() {
			found = true
		}
	}
	if !found {
		t.Fatalf("worker %s missing from %v", w.Token(), workers)
	}
	if _, err := conn.SRem(ctx, WorkerSetKey, w.Token()); err != nil {
		t.Fatalf("srem: %v", err)
	}
	if _, err := conn.Del(ctx, heartbeatPrefix+w.Token()); err != nil {
		t.Fatalf("del heartbeat: %v", err)
	}
}
