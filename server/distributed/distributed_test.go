package distributed

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/config"
)

type fakeQueue struct {
	mu       sync.Mutex
	tasks    []string
	tokens   map[string]string
	inflight map[string][]string
	sets     map[string]map[string]bool
	kv       map[string]string
	pushes   []string
	deletes  []string
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{
		tokens:   map[string]string{},
		inflight: map[string][]string{},
		sets:     map[string]map[string]bool{},
		kv:       map[string]string{},
	}
}

func (f *fakeQueue) LPush(_ context.Context, key string, values ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes = append(f.pushes, key)
	f.tasks = append(f.tasks, values...)
	return nil
}

func (f *fakeQueue) BRPop(ctx context.Context, _ string, _ time.Duration) (string, bool, error) {
	f.mu.Lock()
	if len(f.tasks) > 0 {
		v := f.tasks[0]
		f.tasks = f.tasks[1:]
		f.mu.Unlock()
		return v, true, nil
	}
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case <-time.After(5 * time.Millisecond):
		return "", false, nil
	}
}

func (f *fakeQueue) BRPopLPush(ctx context.Context, src, dst string, _ time.Duration) (string, bool, error) {
	f.mu.Lock()
	if src == TaskQueueKey && len(f.tasks) > 0 {
		v := f.tasks[0]
		f.tasks = f.tasks[1:]
		f.inflight[dst] = append(f.inflight[dst], v)
		f.mu.Unlock()
		return v, true, nil
	}
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case <-time.After(5 * time.Millisecond):
		return "", false, nil
	}
}

func (f *fakeQueue) RPopLPush(_ context.Context, src, _ string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.inflight[src]
	if len(list) == 0 {
		return "", false, nil
	}
	v := list[len(list)-1]
	f.inflight[src] = list[:len(list)-1]
	f.tasks = append(f.tasks, v)
	return v, true, nil
}

func (f *fakeQueue) LRem(_ context.Context, key, value string, _ int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.inflight[key]
	for i, v := range list {
		if v == value {
			f.inflight[key] = append(list[:i], list[i+1:]...)
			return 1, nil
		}
	}
	return 0, nil
}

func (f *fakeQueue) SetEX(_ context.Context, key, value string, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv[key] = value
	return nil
}

func (f *fakeQueue) Get(_ context.Context, key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.kv[key]
	return v, ok, nil
}

func (f *fakeQueue) SAdd(_ context.Context, key string, members ...string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sets[key] == nil {
		f.sets[key] = map[string]bool{}
	}
	var n int64
	for _, m := range members {
		if !f.sets[key][m] {
			f.sets[key][m] = true
			n++
		}
	}
	return n, nil
}

func (f *fakeQueue) SRem(_ context.Context, key string, members ...string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, m := range members {
		if f.sets[key][m] {
			delete(f.sets[key], m)
			n++
		}
	}
	return n, nil
}

func (f *fakeQueue) SMembers(_ context.Context, key string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.sets[key]))
	for m := range f.sets[key] {
		out = append(out, m)
	}
	return out, nil
}

func (f *fakeQueue) SetNXEX(_ context.Context, key, value string, _ time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.tokens[key]; ok {
		return false, nil
	}
	f.tokens[key] = value
	return true, nil
}

func (f *fakeQueue) CompareAndDelete(_ context.Context, key, value string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokens[key] != value {
		return false, nil
	}
	delete(f.tokens, key)
	f.deletes = append(f.deletes, key)
	return true, nil
}

func (f *fakeQueue) Del(_ context.Context, keys ...string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, k := range keys {
		if _, ok := f.tokens[k]; ok {
			delete(f.tokens, k)
			n++
		}
		f.deletes = append(f.deletes, k)
	}
	return n, nil
}

func (f *fakeQueue) remaining() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tasks)
}

func (f *fakeQueue) hold(taskID int64) {
	f.setOwner(LeaseKey(taskID), "other-owner")
}

func (f *fakeQueue) setOwner(key, token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[key] = token
}

func (f *fakeQueue) owner(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[key]
}

func (f *fakeQueue) held(taskID int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.tokens[LeaseKey(taskID)]
	return ok
}

type recorder struct {
	mu  sync.Mutex
	ran []int64
	err error
}

func (r *recorder) RunTask(_ context.Context, job Job) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ran = append(r.ran, job.ID)
	return r.err
}

func (r *recorder) tasks() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int64(nil), r.ran...)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}

// cancelAfter cancels the RunLoop once the wrapped executor returns, so a test
// observes exactly one execution.
type cancelAfter struct {
	inner  Executor
	cancel context.CancelFunc
}

func (c *cancelAfter) RunTask(ctx context.Context, job Job) error {
	err := c.inner.RunTask(ctx, job)
	c.cancel()
	return err
}

// runLoopOnce runs w.RunLoop and stops it after the first execution.
func runLoopOnce(t *testing.T, w *Worker) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Executor = &cancelAfter{inner: w.Executor, cancel: cancel}
	return w.RunLoop(ctx)
}

// startLoop runs w.RunLoop in the background and stops it once cond holds.
func startLoop(t *testing.T, w *Worker, cond func() bool) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- w.RunLoop(ctx) }()
	waitFor(t, cond)
	cancel()
	return <-done
}

func (f *fakeQueue) deleted(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.deletes {
		if k == key {
			return true
		}
	}
	return false
}

func TestNewDisabledIsInert(t *testing.T) {
	cases := []config.Env{
		{},
		{RedisURL: "redis://127.0.0.1:6379"},
		{DistributedEnabled: true},
	}
	for _, env := range cases {
		c, w, err := New(env)
		if err != nil {
			t.Fatalf("New(%+v): %v", env, err)
		}
		if c != nil || w != nil {
			t.Fatalf("New(%+v) returned live handles", env)
		}
		if err := c.Enqueue(context.Background(), Job{ID: 1, Mode: ModeResume}); err != nil {
			t.Fatalf("nil coordinator Enqueue: %v", err)
		}
		if err := w.RunLoop(context.Background()); err != nil {
			t.Fatalf("nil worker RunLoop: %v", err)
		}
	}
}

func TestWorkerClaimUsesDedicatedQueue(t *testing.T) {
	control := newFakeQueue()
	claims := newFakeQueue()
	claims.tasks = append(claims.tasks, encodeJob(Job{ID: 17, Mode: ModeResume}))
	w := NewWorker(control, nil)
	w.ClaimQ = claims
	value, ok, err := w.claim(context.Background())
	if err != nil || !ok {
		t.Fatalf("claim ok=%v err=%v", ok, err)
	}
	if value != encodeJob(Job{ID: 17, Mode: ModeResume}) {
		t.Fatalf("claim value=%q", value)
	}
	if len(control.tasks) != 0 || len(claims.tasks) != 0 {
		t.Fatalf("claim queues control=%v claims=%v", control.tasks, claims.tasks)
	}
}

func TestNewRejectsBadURL(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:6379", "redis://", "not-a-url"} {
		c, w, err := New(config.Env{DistributedEnabled: true, RedisURL: raw})
		if err == nil {
			t.Fatalf("New(%q) accepted bad url", raw)
		}
		if c != nil || w != nil {
			t.Fatalf("New(%q) returned handles with an error", raw)
		}
	}
}

func TestNewBadURLNeverEchoesCredentials(t *testing.T) {
	const raw = "redis://user:secret@host:notaport"
	c, w, err := New(config.Env{DistributedEnabled: true, RedisURL: raw})
	if err == nil {
		t.Fatal("New accepted a malformed url")
	}
	if c != nil || w != nil {
		t.Fatal("New returned handles with an error")
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), raw) {
		t.Fatalf("error leaked the url: %v", err)
	}
}

func TestEnqueue(t *testing.T) {
	q := newFakeQueue()
	c := NewCoordinator(q, nil)
	if err := c.Enqueue(context.Background(), Job{ID: 42, Mode: ModeResume}); err != nil {
		t.Fatal(err)
	}
	if len(q.tasks) != 1 || q.tasks[0] != "42:resume" {
		t.Fatalf("tasks = %#v", q.tasks)
	}
	if len(q.pushes) != 1 || q.pushes[0] != TaskQueueKey {
		t.Fatalf("pushes = %#v", q.pushes)
	}
	if err := c.Enqueue(context.Background(), Job{ID: 0, Mode: ModeResume}); err == nil {
		t.Fatal("expected invalid task id error")
	}
	if err := c.Enqueue(context.Background(), Job{ID: 1, Mode: "weird"}); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestRunLoopRunsLeasedTask(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"5"}
	rec := &recorder{}
	w := NewWorker(q, rec)

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := rec.tasks(); len(got) != 1 || got[0] != 5 {
		t.Fatalf("ran = %#v", got)
	}
	if q.held(5) {
		t.Fatal("lease was not released")
	}
}

func TestRunLoopLeasePreventsDoubleRun(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"7"}
	q.hold(7)
	rec := &recorder{}
	w := NewWorker(q, rec)

	err := startLoop(t, w, func() bool { return q.remaining() == 0 })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := rec.tasks(); len(got) != 0 {
		t.Fatalf("leased task ran: %#v", got)
	}
	if q.deleted(LeaseKey(7)) {
		t.Fatal("worker released a lease it did not own")
	}
	if got := q.owner(LeaseKey(7)); got != "other-owner" {
		t.Fatalf("lease owner = %q, want other-owner", got)
	}
}

func TestWorkerCallsExecutor(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"9"}
	rec := &recorder{}
	w := NewWorker(q, rec)

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := rec.tasks(); len(got) != 1 || got[0] != 9 {
		t.Fatalf("ran = %#v", got)
	}
	if success, failure := w.success.Load(), w.failure.Load(); success != 1 || failure != 0 {
		t.Fatalf("counters = %d/%d", success, failure)
	}
	if q.held(9) {
		t.Fatal("lease was not released")
	}
}

func TestWorkerRecordsFailure(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"11"}
	rec := &recorder{err: errors.New("executor boom")}
	w := NewWorker(q, rec)

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := w.lastErrorText(); !strings.Contains(got, "executor boom") {
		t.Fatalf("last error = %q", got)
	}
	if success, failure := w.success.Load(), w.failure.Load(); success != 0 || failure != 1 {
		t.Fatalf("counters = %d/%d", success, failure)
	}
	if q.held(11) {
		t.Fatal("lease was not released after failure")
	}
}

type stealingExecutor struct {
	q *fakeQueue
}

func (s *stealingExecutor) RunTask(_ context.Context, job Job) error {
	s.q.setOwner(LeaseKey(job.ID), "new-owner")
	return nil
}

type blockingExecutor struct{}

func (blockingExecutor) RunTask(ctx context.Context, _ Job) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestWorkerHeartbeatCarriesJobState(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"9"}
	w := NewWorker(q, &recorder{})

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	hb := heartbeatOf(t, q, w)
	if hb.Status != "idle" || hb.LastTask != 9 {
		t.Fatalf("heartbeat = %#v", hb)
	}
	if hb.TasksCompleted != 1 || hb.TasksFailed != 0 {
		t.Fatalf("heartbeat counters = %d/%d", hb.TasksCompleted, hb.TasksFailed)
	}
	if hb.TS == 0 {
		t.Fatal("heartbeat has no timestamp")
	}
}

func TestWorkerHeartbeatRecordsFailure(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"11"}
	w := NewWorker(q, &recorder{err: errors.New("executor boom")})

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	hb := heartbeatOf(t, q, w)
	if hb.Status != "idle" || hb.LastTask != 11 {
		t.Fatalf("heartbeat = %#v", hb)
	}
	if !strings.Contains(hb.LastError, "executor boom") {
		t.Fatalf("last_error = %q", hb.LastError)
	}
	if hb.TasksFailed != 1 || hb.TasksCompleted != 0 {
		t.Fatalf("heartbeat counters = %d/%d", hb.TasksCompleted, hb.TasksFailed)
	}
}

func heartbeatOf(t *testing.T, q *fakeQueue, w *Worker) WorkerHeartbeat {
	t.Helper()
	if err := w.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	raw := q.kv[heartbeatPrefix+w.Token()]
	q.mu.Unlock()
	var hb WorkerHeartbeat
	if err := json.Unmarshal([]byte(raw), &hb); err != nil {
		t.Fatalf("heartbeat payload %q: %v", raw, err)
	}
	return hb
}

func TestWorkerBoundsAdoptionTimeoutAndRequeues(t *testing.T) {
	old := JobAdoptTimeout
	JobAdoptTimeout = 20 * time.Millisecond
	defer func() { JobAdoptTimeout = old }()

	q := newFakeQueue()
	q.tasks = []string{"12"}
	w := NewWorker(q, blockingExecutor{})

	start := time.Now()
	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("adoption was not bounded: %v", elapsed)
	}
	if got := w.lastErrorText(); !strings.Contains(got, "deadline exceeded") {
		t.Fatalf("last error = %q, want deadline exceeded", got)
	}
	if got := q.tasks; len(got) != 1 || got[0] != "12:resume:1" {
		t.Fatalf("requeued = %#v, want one with Attempt 1", got)
	}
	if q.held(12) {
		t.Fatal("lease was not released after timeout")
	}
	if success, failure := w.success.Load(), w.failure.Load(); success != 0 || failure != 1 {
		t.Fatalf("counters = %d/%d", success, failure)
	}
}

type jobRecorder struct {
	jobs []Job
}

func (r *jobRecorder) RunTask(_ context.Context, job Job) error {
	r.jobs = append(r.jobs, job)
	return nil
}

func TestJobModeRoundTrip(t *testing.T) {
	for _, job := range []Job{{ID: 1, Mode: ModeBootstrap}, {ID: 2, Mode: ModeResume}} {
		got, err := decodeJob(encodeJob(job))
		if err != nil || got != job {
			t.Fatalf("round trip %+v = %+v, %v", job, got, err)
		}
	}
	if job, err := decodeJob("7"); err != nil || job.Mode != ModeResume {
		t.Fatalf("bare id = %+v, %v", job, err)
	}
	for _, bad := range []string{"0", "-1", "4:weird", "x"} {
		if _, err := decodeJob(bad); err == nil {
			t.Fatalf("decodeJob(%q) accepted invalid payload", bad)
		}
	}
}

func TestWorkerCarriesMode(t *testing.T) {
	q := newFakeQueue()
	c := NewCoordinator(q, nil)
	if err := c.Enqueue(context.Background(), Job{ID: 9, Mode: ModeBootstrap}); err != nil {
		t.Fatal(err)
	}
	rec := &jobRecorder{}
	w := NewWorker(q, rec)
	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if len(rec.jobs) != 1 || rec.jobs[0] != (Job{ID: 9, Mode: ModeBootstrap}) {
		t.Fatalf("jobs = %#v", rec.jobs)
	}
}

func TestWorkerHeartbeatAndWorkers(t *testing.T) {
	q := newFakeQueue()
	w := NewWorker(q, &recorder{})
	if err := w.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := NewCoordinator(q, nil)
	got, err := c.Workers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != w.Token() {
		t.Fatalf("workers = %#v", got)
	}
	beats, err := c.Heartbeats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(beats) != 1 || beats[0].Worker != w.Token() || beats[0].TS == 0 || beats[0].Status != "idle" {
		t.Fatalf("heartbeats = %#v", beats)
	}
	q.mu.Lock()
	delete(q.kv, heartbeatPrefix+w.Token())
	q.mu.Unlock()
	got, err = c.Workers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("workers after heartbeat expiry = %#v", got)
	}
}

func TestReaperRecoversDeadWorkerInflight(t *testing.T) {
	q := newFakeQueue()
	const dead = "host:1"
	q.sets[WorkerSetKey] = map[string]bool{dead: true}
	q.inflight[inflightPrefix+dead] = []string{"77:resume"}
	q.tokens[LeaseKey(77)] = dead
	c := NewCoordinator(q, nil)

	if err := c.reapOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.remaining() != 1 {
		t.Fatalf("recovered tasks = %#v", q.tasks)
	}
	if q.held(77) {
		t.Fatal("dead worker's lease was not freed")
	}
	if len(q.sets[WorkerSetKey]) != 0 {
		t.Fatal("dead worker stayed in the worker set")
	}
}

func TestReaperLeavesLiveWorkerAlone(t *testing.T) {
	q := newFakeQueue()
	const alive = "host:2"
	q.sets[WorkerSetKey] = map[string]bool{alive: true}
	q.kv[heartbeatPrefix+alive] = "1"
	q.inflight[inflightPrefix+alive] = []string{"88:resume"}
	q.tokens[LeaseKey(88)] = alive
	c := NewCoordinator(q, nil)

	if err := c.reapOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.remaining() != 0 {
		t.Fatal("live worker's job was reaped")
	}
	if !q.held(88) {
		t.Fatal("live worker's lease was removed")
	}
}

func TestParseRole(t *testing.T) {
	for _, raw := range []string{"", "standalone", "CONTROL", " worker "} {
		if _, err := ParseRole(raw); err != nil {
			t.Fatalf("ParseRole(%q): %v", raw, err)
		}
	}
	if _, err := ParseRole("boss"); err == nil {
		t.Fatal("ParseRole accepted an unknown role")
	}
}

func TestWorkerCannotReleaseReacquiredLease(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"21"}
	w := NewWorker(q, &stealingExecutor{q: q})

	if err := runLoopOnce(t, w); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := q.owner(LeaseKey(21)); got != "new-owner" {
		t.Fatalf("lease owner = %q, want new-owner", got)
	}
	if q.deleted(LeaseKey(21)) {
		t.Fatal("stale owner deleted the new owner's lease")
	}
}

func TestWorkerSkipsHeldLease(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"13"}
	q.hold(13)
	rec := &recorder{}
	w := NewWorker(q, rec)

	err := startLoop(t, w, func() bool { return q.remaining() == 0 })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := rec.tasks(); len(got) != 0 {
		t.Fatalf("ran = %#v", got)
	}
	if success, failure := w.success.Load(), w.failure.Load(); success != 0 || failure != 0 {
		t.Fatalf("counters = %d/%d", success, failure)
	}
	if got := q.owner(LeaseKey(13)); got != "other-owner" {
		t.Fatalf("lease owner = %q, want other-owner", got)
	}
}

func TestWorkerEmptyQueueIsNoop(t *testing.T) {
	q := newFakeQueue()
	w := NewWorker(q, &recorder{})

	err := startLoop(t, w, func() bool {
		_, ok, _ := q.Get(context.Background(), heartbeatPrefix+w.Token())
		return ok
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if success, failure := w.success.Load(), w.failure.Load(); success != 0 || failure != 0 {
		t.Fatalf("counters = %d/%d", success, failure)
	}
}

func TestWorkerDropsInvalidPayload(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"not-a-number"}
	rec := &recorder{}
	w := NewWorker(q, rec)

	err := startLoop(t, w, func() bool { return q.remaining() == 0 })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunLoop = %v, want context.Canceled", err)
	}
	if got := rec.tasks(); len(got) != 0 {
		t.Fatalf("ran = %#v", got)
	}
}

func TestWorkerWithoutExecutorIsNoop(t *testing.T) {
	q := newFakeQueue()
	q.tasks = []string{"17"}
	w := NewWorker(q, nil)

	if err := w.RunLoop(context.Background()); err == nil {
		t.Fatal("RunLoop accepted a worker with no executor")
	}
	if q.remaining() != 1 {
		t.Fatalf("task consumed without an executor: %d left", q.remaining())
	}
}

func TestReaperResetsDeadWorkerOwner(t *testing.T) {
	q := newFakeQueue()
	const dead = "host:9"
	q.sets[WorkerSetKey] = map[string]bool{dead: true}
	q.inflight[inflightPrefix+dead] = []string{"99:resume"}
	var tokens []string
	c := NewCoordinator(q, nil)
	c.ResetOwner = func(_ context.Context, token string) error {
		tokens = append(tokens, token)
		return nil
	}
	if err := c.reapOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0] != dead {
		t.Fatalf("owner resets = %#v, want [%s]", tokens, dead)
	}
	if q.remaining() != 1 {
		t.Fatalf("recovered tasks = %#v", q.tasks)
	}
}
