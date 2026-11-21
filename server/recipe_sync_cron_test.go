package server

import (
	"context"
	"testing"
	"time"
)

func TestRecipeSyncCronJobs(t *testing.T) {
	jobs := RecipeSyncCronJobs("", t.TempDir())
	if len(jobs) != 4 {
		t.Fatalf("job count = %d, want 4", len(jobs))
	}
	for _, job := range jobs {
		if job.Name == "" || job.Schedule != "0 * * * *" || job.Handler == nil {
			t.Errorf("invalid job: %+v (expected hourly schedule '0 * * * *')", job)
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
