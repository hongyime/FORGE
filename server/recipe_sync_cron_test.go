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
