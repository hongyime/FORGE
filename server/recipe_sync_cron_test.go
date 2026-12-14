package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"forge/db"
)

func TestRecipeSyncCronJobs(t *testing.T) {
	jobs := RecipeSyncCronJobs("", t.TempDir(), t.TempDir(), t.TempDir())
	if len(jobs) != 4 {
		t.Fatalf("job count = %d, want 4", len(jobs))
	}
	for _, job := range jobs {
		if job.Name == "" || len(strings.Fields(job.Schedule)) != 5 || job.Handler == nil {
			t.Errorf("invalid job: %+v (expected valid 5-field cron schedule)", job)
		}
	}
	if err := jobs[3].Handler(); err != nil {
		t.Fatalf("empty nuclei watcher handler: %v", err)
	}
}

func TestCronJobRunnerStartCancels(t *testing.T) {
	runner := NewCronJobRunner(nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		runner.Start(ctx)
		close(stopped)
	}()
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("runner did not stop on context cancellation")
	}
}

func TestCronJobRunnerCASRace(t *testing.T) {
	dsn := db.TestDSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open err: %v", err)
	}
	defer pg.Close()

	var execCount atomic.Int32
	job := &CronJob{
		Name:     fmt.Sprintf("test-cas-race-%d", time.Now().UnixNano()),
		Schedule: "0 * * * *",
		Handler: func() error {
			execCount.Add(1)
			time.Sleep(50 * time.Millisecond)
			return nil
		},
	}

	runner := NewCronJobRunner(pg, []*CronJob{job})
	now := time.Now().Truncate(time.Hour)

	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			_ = runner.runJob(context.Background(), job, now)
		}()
	}
	wg.Wait()

	if count := execCount.Load(); count != 1 {
		t.Fatalf("expected handler to execute exactly once under concurrency, but executed %d times", count)
	}

	// Verify losing node advanced its NextRun so it does not retry 1 minute later
	if job.NextRun == nil {
		t.Fatal("expected job.NextRun to be populated after run attempt")
	}
	oneMinuteLater := now.Add(1 * time.Minute)
	if runner.shouldRun(job, oneMinuteLater) {
		t.Fatal("expected runner.shouldRun to be false 1 minute after run attempt")
	}
}

func TestCronJobRunnerRecordsTerminalSyncRun(t *testing.T) {
	dsn := db.TestDSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()
	job := &CronJob{Name: fmt.Sprintf("test-sync-run-%d", time.Now().UnixNano()), Schedule: "0 * * * *", Handler: func() error { return nil }}
	runner := NewCronJobRunner(pg, []*CronJob{job})
	if err := runner.runJob(context.Background(), job, time.Now().Truncate(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var runID, outcome string
	if err := pg.QueryRow(`SELECT run_id, terminal_outcome FROM run_contract_runs WHERE kind='sync' ORDER BY created_at DESC LIMIT 1`).Scan(&runID, &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome != "succeeded" {
		t.Fatalf("sync outcome=%q, want succeeded", outcome)
	}
	var events int
	if err := pg.QueryRow(`SELECT count(*) FROM run_contract_events WHERE run_id=$1`, runID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 3 { // started, claimed, terminal
		t.Fatalf("sync events=%d, want 3", events)
	}
}

func TestCronFailedStateRetryHelpers(t *testing.T) {
	ts, n, ok := parseFailedCronState("failed:2026-12-14T13:00:34Z:2")
	if !ok || n != 2 || ts.Hour() != 13 {
		t.Fatalf("parse attempts state = %v,%d,%v", ts, n, ok)
	}
	_, n, ok = parseFailedCronState("failed:2026-12-14T13:00:34Z")
	if !ok || n != 1 {
		t.Fatalf("parse legacy state n=%d ok=%v, want 1/true", n, ok)
	}
	if _, _, ok := parseFailedCronState("2026-12-14T13:00:34Z"); ok {
		t.Fatal("plain timestamp parsed as failed state")
	}
	if cronRetryBackoff(1) != 2*time.Minute || cronRetryBackoff(2) != 4*time.Minute || cronRetryBackoff(9) != 15*time.Minute {
		t.Fatal("backoff schedule wrong")
	}
	if formatFailedCronState(ts, 3) != "failed:2026-12-14T13:00:34Z:3" {
		t.Fatalf("format = %s", formatFailedCronState(ts, 3))
	}
}

// Self-healing at the runner level: a failing job retries on the runner tick
// after a short backoff (cap 3 attempts per interval), then succeeds without
// waiting for the next hourly schedule.
func TestCronJobRunnerSelfHealsWithinInterval(t *testing.T) {
	dsn := db.TestDSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open err: %v", err)
	}
	defer pg.Close()

	var calls atomic.Int32
	job := &CronJob{
		Name:     fmt.Sprintf("test-selfheal-%d", time.Now().UnixNano()),
		Schedule: "0 * * * *",
		Handler: func() error {
			if calls.Add(1) < 3 {
				return fmt.Errorf("transient boom")
			}
			return nil
		},
	}
	runner := NewCronJobRunner(pg, []*CronJob{job})
	t0 := time.Now().Truncate(time.Hour)

	if err := runner.runJob(context.Background(), job, t0); err == nil {
		t.Fatal("first attempt should fail")
	}
	if runner.shouldRun(job, t0.Add(1*time.Minute)) {
		t.Fatal("retry fired before 2m backoff elapsed")
	}
	if !runner.shouldRun(job, t0.Add(3*time.Minute)) {
		t.Fatal("retry not due at +3m after first failure")
	}
	if err := runner.runJob(context.Background(), job, t0.Add(3*time.Minute)); err == nil {
		t.Fatal("second attempt should fail")
	}
	if runner.shouldRun(job, t0.Add(6*time.Minute)) {
		t.Fatal("second retry fired before 4m backoff elapsed")
	}
	if !runner.shouldRun(job, t0.Add(8*time.Minute)) {
		t.Fatal("second retry not due at +8m (+4m backoff)")
	}
	if err := runner.runJob(context.Background(), job, t0.Add(8*time.Minute)); err != nil {
		t.Fatalf("third attempt should succeed: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("handler calls = %d, want 3", calls.Load())
	}
	if runner.shouldRun(job, t0.Add(30*time.Minute)) {
		t.Fatal("job reran inside the same hourly interval after healing")
	}
}

func TestCronJobRunnerShouldRunRecoversFromDB(t *testing.T) {
	dsn := db.TestDSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open err: %v", err)
	}
	defer pg.Close()

	now := time.Now().Truncate(time.Hour)
	jobName := fmt.Sprintf("test-reboot-recovery-%d", time.Now().UnixNano())
	key := "cron:" + jobName

	// Simulate that the job completed 10 minutes ago
	tenMinutesAgo := now.Add(10 * time.Minute)
	if err := pg.SetSchedState(key, tenMinutesAgo.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	// New process boot with fresh job (NextRun == nil)
	freshJob := &CronJob{
		Name:     jobName,
		Schedule: "0 * * * *", // Hourly
		Handler:  func() error { return nil },
	}
	runner := NewCronJobRunner(pg, []*CronJob{freshJob})

	// At 20 minutes past the hour, it should NOT run because it already ran for this hour
	twentyPast := now.Add(20 * time.Minute)
	if runner.shouldRun(freshJob, twentyPast) {
		t.Fatalf("expected shouldRun to be false on fresh boot when job ran 10 min ago")
	}

	// But at 1 hour 5 minutes later, it SHOULD run
	nextHour := now.Add(65 * time.Minute)
	if !runner.shouldRun(freshJob, nextHour) {
		t.Fatalf("expected shouldRun to be true when next scheduled hour arrived")
	}
}
