// Package distributed adds optional horizontal execution to FORGE: a Redis
// task bus plus a coordinator/worker split. It is inert unless
// FORGE_DISTRIBUTED_ENABLED is set and FORGE_REDIS_URL points at a Redis
// instance, and it adds no Go dependency.
package distributed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"forge/config"
	"forge/server/bus"
)

const (
	// TaskQueueKey is the list coordinators enqueue and workers claim.
	TaskQueueKey = "forge:tasks"
	// WorkerSetKey holds every worker token that ever registered.
	WorkerSetKey = "forge:workers"
	// LeaseTTL bounds how long a claim survives an owner crash.
	LeaseTTL = 600 * time.Second
	// ClaimTimeout is how long a blocking claim waits for the next task.
	ClaimTimeout = 5 * time.Second
	// HeartbeatTTL is how long a worker stays "alive" without a refresh.
	HeartbeatTTL = 15 * time.Second
	// HeartbeatInterval is how often a worker refreshes its liveness key.
	HeartbeatInterval = 5 * time.Second
	// ReapInterval is how often the control node scans for dead workers.
	ReapInterval = 10 * time.Second
	// ModeBootstrap starts a task from its initial state.
	ModeBootstrap = "bootstrap"
	// ModeResume continues an existing task.
	ModeResume = "resume"

	leasePrefix     = "forge:lease:"
	heartbeatPrefix = "forge:worker:"
	inflightPrefix  = "forge:inflight:"
	maxAttempts     = 3
)

// JobAdoptTimeout bounds the executor's adoption/startup step, not the long-lived
// engine loops that RunTask may leave running. It stays well below LeaseTTL so a
// hung job fails and requeues before its lease would expire. A var so tests can
// shrink it.
var JobAdoptTimeout = 60 * time.Second

// Role selects what a node does with the shared queue.
type Role string

const (
	// RoleStandalone claims and enqueues on one node (the default).
	RoleStandalone Role = "standalone"
	// RoleControl enqueues and reaps; it does not claim tasks.
	RoleControl Role = "control"
	// RoleWorker claims and runs; it does not expose the producer.
	RoleWorker Role = "worker"
)

// ParseRole validates FORGE_DISTRIBUTED_ROLE, defaulting to standalone.
func ParseRole(raw string) (Role, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(RoleStandalone):
		return RoleStandalone, nil
	case string(RoleControl):
		return RoleControl, nil
	case string(RoleWorker):
		return RoleWorker, nil
	}
	return "", fmt.Errorf("distributed: unknown role %q (want standalone, control or worker)", raw)
}

// Queue is the bus subset the coordinator and worker need. bus.Conn implements
// it; tests use an in-memory fake.
type Queue interface {
	LPush(ctx context.Context, key string, values ...string) error
	BRPop(ctx context.Context, key string, timeout time.Duration) (value string, ok bool, err error)
	BRPopLPush(ctx context.Context, src, dst string, timeout time.Duration) (value string, ok bool, err error)
	RPopLPush(ctx context.Context, src, dst string) (value string, ok bool, err error)
	LRem(ctx context.Context, key, value string, count int) (int64, error)
	SetEX(ctx context.Context, key, value string, ttl time.Duration) error
	SetNXEX(ctx context.Context, key, value string, ttl time.Duration) (bool, error)
	Get(ctx context.Context, key string) (string, bool, error)
	CompareAndDelete(ctx context.Context, key, value string) (bool, error)
	Del(ctx context.Context, keys ...string) (int64, error)
	SAdd(ctx context.Context, key string, members ...string) (int64, error)
	SRem(ctx context.Context, key string, members ...string) (int64, error)
	SMembers(ctx context.Context, key string) ([]string, error)
}

// Job is one task admission carried on the bus.
type Job struct {
	ID      int64
	Mode    string
	Attempt int
}

// Executor runs one job. A nil error means success.
type Executor interface {
	RunTask(ctx context.Context, job Job) error
}

// ExecutorFunc adapts a plain function to Executor.
type ExecutorFunc func(context.Context, Job) error

// RunTask implements Executor.
func (f ExecutorFunc) RunTask(ctx context.Context, job Job) error { return f(ctx, job) }

// Coordinator owns the task queue: it enqueues work, lists live workers and
// reaps jobs left behind by dead workers.
type Coordinator struct {
	Q        Queue
	Executor Executor
	// ResetOwner releases the database admission claims held by a dead worker
	// token. It runs before the worker's inflight jobs are re-delivered.
	ResetOwner func(ctx context.Context, token string) error
	token      string
}

// Worker claims and runs jobs.
type Worker struct {
	Q        Queue
	Executor Executor
	token    string

	success    atomic.Int64
	failure    atomic.Int64
	lastTask   atomic.Int64
	lastStatus atomic.Value // string: idle or busy
	lastError  atomic.Value // string: last task error, empty until first failure
}

// WorkerHeartbeat is the per-worker state published with each heartbeat.
type WorkerHeartbeat struct {
	Worker         string `json:"worker,omitempty"`
	TS             int64  `json:"ts"`
	Status         string `json:"status"`
	LastTask       int64  `json:"last_task"`
	LastError      string `json:"last_error"`
	TasksCompleted int64  `json:"tasks_completed"`
	TasksFailed    int64  `json:"tasks_failed"`
}

// New builds the distributed handles from the operator environment. It returns
// (nil, nil, nil) when distribution is disabled or no Redis URL is set.
func New(env config.Env) (*Coordinator, *Worker, error) {
	if !env.DistributedEnabled || strings.TrimSpace(env.RedisURL) == "" {
		log.Printf("[distributed] disabled: set FORGE_DISTRIBUTED_ENABLED=1 and FORGE_REDIS_URL=redis://host:6379 to enable")
		return nil, nil, nil
	}
	if err := validateURL(env.RedisURL); err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	coordConn, err := bus.Dial(ctx, env.RedisURL)
	if err != nil {
		return nil, nil, fmt.Errorf("distributed: connect coordinator: %w", err)
	}
	workerConn, err := bus.Dial(ctx, env.RedisURL)
	if err != nil {
		coordConn.Close()
		return nil, nil, fmt.Errorf("distributed: connect worker: %w", err)
	}
	return NewCoordinator(coordConn, nil), NewWorker(workerConn, nil), nil
}

func validateURL(raw string) error {
	u, err := urlParse(raw)
	if err != nil {
		return fmt.Errorf("distributed: invalid redis url")
	}
	if u.scheme != "redis" && u.scheme != "rediss" {
		return fmt.Errorf("distributed: unsupported redis scheme %q", u.scheme)
	}
	if u.host == "" {
		return fmt.Errorf("distributed: redis url has no host")
	}
	return nil
}

type parsedURL struct {
	scheme string
	host   string
}

// urlParse extracts only scheme and host so the raw URL is never retained.
func urlParse(raw string) (parsedURL, error) {
	rest := raw
	scheme := ""
	if i := strings.Index(rest, "://"); i > 0 {
		scheme = rest[:i]
		rest = rest[i+3:]
	}
	host := rest
	if i := strings.IndexAny(host, "/"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if scheme == "" || host == "" {
		return parsedURL{}, fmt.Errorf("distributed: incomplete redis url")
	}
	return parsedURL{scheme: strings.ToLower(scheme), host: host}, nil
}

// NewCoordinator builds a coordinator over q.
func NewCoordinator(q Queue, ex Executor) *Coordinator {
	return &Coordinator{Q: q, Executor: ex, token: leaseToken()}
}

// NewWorker builds a worker over q.
func NewWorker(q Queue, ex Executor) *Worker {
	return &Worker{Q: q, Executor: ex, token: leaseToken()}
}

// Token is the identity used for heartbeat and inflight keys.
func (w *Worker) Token() string {
	if w == nil {
		return ""
	}
	return w.token
}

// Enqueue adds a job to the tail of the shared queue. It is a no-op when the
// coordinator is not configured.
func (c *Coordinator) Enqueue(ctx context.Context, job Job) error {
	if c == nil || c.Q == nil {
		log.Printf("[distributed] enqueue skipped: task bus is not configured")
		return nil
	}
	if job.ID <= 0 {
		return fmt.Errorf("distributed: task id must be positive")
	}
	if job.Mode != ModeBootstrap && job.Mode != ModeResume {
		return fmt.Errorf("distributed: invalid queue mode %q", job.Mode)
	}
	if err := c.Q.LPush(ctx, TaskQueueKey, encodeJob(job)); err != nil {
		return fmt.Errorf("distributed: enqueue task %d: %w", job.ID, err)
	}
	return nil
}

// Start claims and runs tasks until ctx is canceled. It is the single-node loop;
// multi-node deployments use Worker.RunLoop plus Coordinator.ReapLoop.
func (c *Coordinator) Start(ctx context.Context) error {
	if c == nil || c.Q == nil {
		log.Printf("[distributed] coordinator skipped: task bus is not configured")
		return nil
	}
	if c.Executor == nil {
		return fmt.Errorf("distributed: coordinator has no executor")
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		value, ok, err := c.Q.BRPop(ctx, TaskQueueKey, ClaimTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("[distributed] coordinator claim failed: %v", err)
			if !sleep(ctx, time.Second) {
				return ctx.Err()
			}
			continue
		}
		if !ok {
			continue
		}
		job, err := decodeJob(value)
		if err != nil {
			log.Printf("[distributed] dropped invalid task payload: %v", err)
			continue
		}

		key := LeaseKey(job.ID)
		won, err := c.Q.SetNXEX(ctx, key, c.token, LeaseTTL)
		if err != nil {
			log.Printf("[distributed] lease acquire failed for task %d: %v", job.ID, err)
			continue
		}
		if !won {
			log.Printf("[distributed] task %d already leased, skipping", job.ID)
			continue
		}

		runErr := c.Executor.RunTask(ctx, job)
		release(ctx, c.Q, key, c.token)
		if runErr != nil {
			log.Printf("[distributed] task %d failed: %v", job.ID, runErr)
		}
	}
}

// Workers lists the tokens whose heartbeat is still alive.
func (c *Coordinator) Workers(ctx context.Context) ([]string, error) {
	if c == nil || c.Q == nil {
		return nil, nil
	}
	members, err := c.Q.SMembers(ctx, WorkerSetKey)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(members))
	for _, token := range members {
		if _, alive, err := c.Q.Get(ctx, heartbeatPrefix+token); err == nil && alive {
			out = append(out, token)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Heartbeats lists the payload each live worker published with its heartbeat.
func (c *Coordinator) Heartbeats(ctx context.Context) ([]WorkerHeartbeat, error) {
	if c == nil || c.Q == nil {
		return nil, nil
	}
	members, err := c.Q.SMembers(ctx, WorkerSetKey)
	if err != nil {
		return nil, err
	}
	out := make([]WorkerHeartbeat, 0, len(members))
	for _, token := range members {
		raw, alive, err := c.Q.Get(ctx, heartbeatPrefix+token)
		if err != nil || !alive {
			continue
		}
		var hb WorkerHeartbeat
		// A pre-upgrade heartbeat is a bare timestamp; report it as unknown state.
		if json.Unmarshal([]byte(raw), &hb) != nil {
			hb = WorkerHeartbeat{}
		}
		hb.Worker = token
		out = append(out, hb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Worker < out[j].Worker })
	return out, nil
}

// ReapLoop periodically recovers jobs from workers whose heartbeat expired.
func (c *Coordinator) ReapLoop(ctx context.Context) error {
	if c == nil || c.Q == nil {
		log.Printf("[distributed] reaper skipped: task bus is not configured")
		return nil
	}
	t := time.NewTicker(ReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := c.reapOnce(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[distributed] reap failed: %v", err)
			}
		}
	}
}

// reapOnce moves every inflight job of a dead worker back to the task queue and
// frees the dead lease. It is capped so one tick cannot run forever.
func (c *Coordinator) reapOnce(ctx context.Context) error {
	members, err := c.Q.SMembers(ctx, WorkerSetKey)
	if err != nil {
		return err
	}
	for _, token := range members {
		if _, alive, gerr := c.Q.Get(ctx, heartbeatPrefix+token); gerr != nil {
			return gerr
		} else if alive {
			continue
		}
		if c.ResetOwner != nil {
			if rerr := c.ResetOwner(ctx, token); rerr != nil {
				return rerr
			}
		}
		for i := 0; i < 1000; i++ {
			value, ok, rerr := c.Q.RPopLPush(ctx, inflightPrefix+token, TaskQueueKey)
			if rerr != nil {
				return rerr
			}
			if !ok {
				break
			}
			if job, derr := decodeJob(value); derr == nil {
				// The dead worker may still own the lease; only free it if so.
				release(ctx, c.Q, LeaseKey(job.ID), token)
			}
			log.Printf("[distributed] reaped job %q from dead worker %s", value, token)
		}
		if _, serr := c.Q.SRem(ctx, WorkerSetKey, token); serr != nil {
			return serr
		}
		_, _ = c.Q.Del(ctx, inflightPrefix+token)
	}
	return nil
}

// Heartbeat publishes this worker's liveness and job state.
func (w *Worker) Heartbeat(ctx context.Context) error {
	if w == nil || w.Q == nil {
		return nil
	}
	payload, err := json.Marshal(WorkerHeartbeat{
		TS:             time.Now().Unix(),
		Status:         w.status(),
		LastTask:       w.lastTask.Load(),
		LastError:      w.lastErrorText(),
		TasksCompleted: w.success.Load(),
		TasksFailed:    w.failure.Load(),
	})
	if err != nil {
		return err
	}
	if err := w.Q.SetEX(ctx, heartbeatPrefix+w.token, string(payload), HeartbeatTTL); err != nil {
		return err
	}
	_, err = w.Q.SAdd(ctx, WorkerSetKey, w.token)
	return err
}

func (w *Worker) status() string {
	if s, _ := w.lastStatus.Load().(string); s != "" {
		return s
	}
	return "idle"
}

func (w *Worker) lastErrorText() string {
	s, _ := w.lastError.Load().(string)
	return s
}

// RunLoop heartbeats and claims jobs until ctx is canceled. Each claim atomically
// moves the job into this worker's inflight list, so a crashed worker's job is
// recoverable by the reaper.
func (w *Worker) RunLoop(ctx context.Context) error {
	if w == nil || w.Q == nil {
		log.Printf("[distributed] worker skipped: task bus is not configured")
		return nil
	}
	if w.Executor == nil {
		return fmt.Errorf("distributed: worker has no executor")
	}
	if err := w.Heartbeat(ctx); err != nil {
		log.Printf("[distributed] initial heartbeat failed: %v", err)
	}
	go w.heartbeatLoop(ctx)
	defer w.deregister()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		value, ok, err := w.claim(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("[distributed] worker claim failed: %v", err)
			if !sleep(ctx, time.Second) {
				return ctx.Err()
			}
			continue
		}
		if !ok {
			continue
		}
		if err := w.execute(ctx, value); err != nil {
			log.Printf("[distributed] %v", err)
		}
	}
}

// Run claims and runs at most one job. An empty queue or a lease held by another
// owner returns nil.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.Q == nil {
		log.Printf("[distributed] worker skipped: task bus is not configured")
		return nil
	}
	if w.Executor == nil {
		log.Printf("[distributed] worker skipped: no executor wired")
		return nil
	}
	value, ok, err := w.claim(ctx)
	if err != nil {
		return fmt.Errorf("distributed: worker claim: %w", err)
	}
	if !ok {
		return nil
	}
	return w.execute(ctx, value)
}

func (w *Worker) claim(ctx context.Context) (string, bool, error) {
	return w.Q.BRPopLPush(ctx, TaskQueueKey, inflightPrefix+w.token, ClaimTimeout)
}

func (w *Worker) execute(ctx context.Context, value string) error {
	job, err := decodeJob(value)
	if err != nil {
		log.Printf("[distributed] dropped invalid task payload: %v", err)
		w.drop(ctx, value)
		return nil
	}

	won, err := w.Q.SetNXEX(ctx, LeaseKey(job.ID), w.token, LeaseTTL)
	if err != nil {
		w.drop(ctx, value)
		w.requeue(ctx, job)
		return fmt.Errorf("distributed: worker lease: %w", err)
	}
	if !won {
		// Another live owner holds the lease; this payload is a duplicate.
		w.drop(ctx, value)
		return nil
	}

	runCtx, cancel := context.WithTimeout(ctx, JobAdoptTimeout)
	w.lastTask.Store(job.ID)
	w.lastStatus.Store("busy")
	runErr := w.Executor.RunTask(runCtx, job)
	cancel()
	w.drop(ctx, value)
	release(ctx, w.Q, LeaseKey(job.ID), w.token)
	if runErr != nil {
		w.lastError.Store(runErr.Error())
		w.failure.Add(1)
		w.lastStatus.Store("idle")
		w.requeue(ctx, job)
		return fmt.Errorf("distributed: task %d: %w", job.ID, runErr)
	}
	w.success.Add(1)
	w.lastStatus.Store("idle")
	return nil
}

// drop removes the payload from this worker's inflight list.
func (w *Worker) drop(ctx context.Context, value string) {
	if _, err := w.Q.LRem(ctx, inflightPrefix+w.token, value, 1); err != nil {
		log.Printf("[distributed] inflight cleanup failed: %v", err)
	}
}

// requeue retries a failed job up to maxAttempts, then drops it.
func (w *Worker) requeue(ctx context.Context, job Job) {
	if job.Attempt+1 >= maxAttempts {
		log.Printf("[distributed] task %d failed %d time(s); dropping", job.ID, job.Attempt+1)
		return
	}
	job.Attempt++
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := w.Q.LPush(rctx, TaskQueueKey, encodeJob(job)); err != nil {
		log.Printf("[distributed] requeue task %d failed: %v", job.ID, err)
	}
}

func (w *Worker) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := w.Heartbeat(ctx); err != nil {
				log.Printf("[distributed] heartbeat failed: %v", err)
			}
		}
	}
}

// deregister removes this worker from the live set on shutdown.
func (w *Worker) deregister() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = w.Q.SRem(ctx, WorkerSetKey, w.token)
	_, _ = w.Q.Del(ctx, heartbeatPrefix+w.token)
}

// Counters reports completed tasks by outcome.
func (w *Worker) Counters() (success, failure int64) {
	if w == nil {
		return 0, 0
	}
	return w.success.Load(), w.failure.Load()
}

// Close releases the coordinator's bus connection.
func (c *Coordinator) Close() error {
	if c == nil {
		return nil
	}
	return closeQueue(c.Q)
}

// Close releases the worker's bus connection.
func (w *Worker) Close() error {
	if w == nil {
		return nil
	}
	return closeQueue(w.Q)
}

func closeQueue(q Queue) error {
	if c, ok := q.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// LeaseKey is the Redis key that owns a task claim.
func LeaseKey(taskID int64) string {
	return leasePrefix + strconv.FormatInt(taskID, 10)
}

// encodeJob packs a job as "<id>:<mode>[:<attempt>]".
func encodeJob(job Job) string {
	s := strconv.FormatInt(job.ID, 10) + ":" + job.Mode
	if job.Attempt > 0 {
		s += ":" + strconv.Itoa(job.Attempt)
	}
	return s
}

// decodeJob parses "<id>:<mode>[:<attempt>]". A bare id is accepted as resume so
// an operator can seed the queue with redis-cli.
func decodeJob(value string) (Job, error) {
	parts := strings.Split(strings.TrimSpace(value), ":")
	if len(parts) > 3 {
		return Job{}, fmt.Errorf("invalid task payload %q", value)
	}
	id, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil || id <= 0 {
		return Job{}, fmt.Errorf("invalid task id %q", parts[0])
	}
	mode := ModeResume
	if len(parts) > 1 && parts[1] != "" {
		mode = parts[1]
	}
	if mode != ModeBootstrap && mode != ModeResume {
		return Job{}, fmt.Errorf("invalid queue mode %q", mode)
	}
	attempt := 0
	if len(parts) > 2 && parts[2] != "" {
		attempt, err = strconv.Atoi(parts[2])
		if err != nil || attempt < 0 {
			return Job{}, fmt.Errorf("invalid attempt %q", parts[2])
		}
	}
	return Job{ID: id, Mode: mode, Attempt: attempt}, nil
}

// release frees a claim only when this owner still holds it, so a task that
// outlived LeasTTL cannot delete the new owner's lease.
func release(ctx context.Context, q Queue, key, owner string) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	deleted, err := q.CompareAndDelete(rctx, key, owner)
	if err != nil {
		log.Printf("[distributed] lease release failed for %s: %v", key, err)
		return
	}
	if !deleted {
		log.Printf("[distributed] lease %s no longer owned by this worker; left in place", key)
	}
}

// NodeToken is the process-wide worker identity (hostname:pid). Task admission
// uses the same value as its owner claim so the reaper can release the rows a
// crashed node left behind.
func NodeToken() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "forge"
	}
	return fmt.Sprintf("%s:%d", host, os.Getpid())
}

func leaseToken() string { return NodeToken() }

// sleep waits for d or cancellation, reporting false when ctx is done.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
