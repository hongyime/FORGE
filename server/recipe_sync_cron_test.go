package server

import "testing"

func TestRecipeSyncCronJobs(t *testing.T) {
	jobs := RecipeSyncCronJobs("", t.TempDir())
	if len(jobs) != 4 {
		t.Fatalf("job count = %d, want 4", len(jobs))
	}
	for _, job := range jobs {
		if job.Name == "" || job.Schedule == "" || job.Handler == nil {
			t.Errorf("invalid job: %+v", job)
		}
	}
	if err := jobs[3].Handler(); err != nil {
		t.Fatalf("empty nuclei watcher handler: %v", err)
	}
}
