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
	jobs := RecipeSyncCronJobs("", t.TempDir())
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
}
