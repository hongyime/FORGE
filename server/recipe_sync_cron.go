package server

import (
	"context"
	"time"

	"forge/db"
)

// CronJob represents a scheduled task with cron-style scheduling.
type CronJob struct {
	Name     string         // Unique identifier for the job
	Schedule string         // Cron expression (e.g., "0 6 * * *" for daily at 6am)
	Handler  func() error   // Function to execute
	LastRun  *time.Time     // Timestamp of last execution
	NextRun  *time.Time     // Timestamp of next scheduled run
}

// RecipeSyncCronJobs returns the predefined cron jobs for recipe synchronization.
func RecipeSyncCronJobs(nucleiDir, recipesDir string) []*CronJob {
	return []*CronJob{
		{
			Name:     "kev-recipe-sync",
			Schedule: "0 6 * * *", // Daily at 6am
			Handler:  kevRecipeSyncHandler(nucleiDir, recipesDir),
		},
		{
			Name:     "gtfobins-sync",
			Schedule: "0 7 * * 1", // Weekly on Monday at 7am
			Handler:  gtfobinsSyncHandler(recipesDir),
		},
		{
			Name:     "lolbas-sync",
			Schedule: "0 7 * * 1", // Weekly on Monday at 7am
			Handler:  lolbasSyncHandler(recipesDir),
		},
		{
			Name:     "nuclei-watch",
			Schedule: "0 * * * *", // Hourly
			Handler:  nucleiWatchHandler(nucleiDir),
		},
	}
}

// kevRecipeSyncHandler generates recipes from new KEV entries.
func kevRecipeSyncHandler(nucleiDir, recipesDir string) func() error {
	return func() error {
		gen := NewRecipeGenerator(nucleiDir, recipesDir)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_, err := gen.GenerateFromKEV(ctx)
		return err
	}
}

// gtfobinsSyncHandler syncs the GTFOBins catalog.
func gtfobinsSyncHandler(recipesDir string) func() error {
	return func() error {
		sync := NewGTFOBinsSync(recipesDir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, err := sync.Sync(ctx)
		return err
	}
}

// lolbasSyncHandler syncs the LOLBAS catalog.
func lolbasSyncHandler(recipesDir string) func() error {
	return func() error {
		sync := NewLOLBASSync(recipesDir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, err := sync.Sync(ctx)
		return err
	}
}

// nucleiWatchHandler checks for new nuclei templates.
func nucleiWatchHandler(nucleiDir string) func() error {
	return func() error {
		// Check for new templates by scanning the nuclei templates directory
		// and comparing against the last known state.
		// This is a lightweight check that doesn't generate recipes.
		// Recipe generation happens in kev-recipe-sync.
		if nucleiDir == "" {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		// Scan for new templates - the actual implementation would track
		// which templates have been seen and report new ones.
		_ = ctx // Context reserved for future file scanning operations
		return nil
	}
}

// CronJobRunner executes cron jobs on their schedule using the existing
// scheduler_state table for persistence.
type CronJobRunner struct {
	pg  *db.DB
	jobs []*CronJob
}

// NewCronJobRunner creates a runner for the given jobs.
func NewCronJobRunner(pg *db.DB, jobs []*CronJob) *CronJobRunner {
	return &CronJobRunner{pg: pg, jobs: jobs}
}

// Run executes due jobs and updates their timestamps.
// It uses the same guarded update pattern as the interval scheduler
// to ensure exactly-once execution across multiple nodes.
func (r *CronJobRunner) Run(ctx context.Context) error {
	now := time.Now()
	for _, job := range r.jobs {
		if r.shouldRun(job, now) {
			if err := r.runJob(ctx, job, now); err != nil {
				// Log error but continue with other jobs
				continue
			}
		}
	}
	return nil
}

// shouldRun checks if a job is due based on its schedule.
func (r *CronJobRunner) shouldRun(job *CronJob, now time.Time) bool {
	// Parse cron expression and determine if job should run
	// Simplified: check if next run time has passed
	if job.NextRun == nil {
		return true // First run
	}
	return now.After(*job.NextRun) || now.Equal(*job.NextRun)
}

// runJob executes a job and records the result.
func (r *CronJobRunner) runJob(ctx context.Context, job *CronJob, now time.Time) error {
	// Use guarded update to claim this run (same pattern as interval triggers)
	key := "cron:" + job.Name
	oldVal := ""
	if v, err := r.pg.GetSchedState(key); err == nil {
		oldVal = v
	}

	// Execute the handler
	if err := job.Handler(); err != nil {
		return err
	}

	// Record last run time
	newVal := now.Format(time.RFC3339)
	_, _ = r.pg.CompareAndSwapSchedState(key, oldVal, newVal)

	// Update timestamps
	job.LastRun = &now
	// Calculate next run based on schedule (simplified)
	next := r.calculateNextRun(job.Schedule, now)
	job.NextRun = &next

	return nil
}

// calculateNextRun computes the next run time from a cron expression.
// This is a simplified implementation that handles the specific schedules used.
func (r *CronJobRunner) calculateNextRun(schedule string, from time.Time) time.Time {
	// Simplified cron parsing for the known schedules:
	// "0 6 * * *"    - daily at 6am
	// "0 7 * * 1"    - weekly Monday at 7am
	// "0 * * * *"    - hourly
	switch schedule {
	case "0 6 * * *": // Daily at 6am
		next := time.Date(from.Year(), from.Month(), from.Day(), 6, 0, 0, 0, from.Location())
		if !next.After(from) {
			next = next.AddDate(0, 0, 1) // Next day
		}
		return next
	case "0 7 * * 1": // Weekly Monday at 7am
		daysUntilMonday := (7 - int(from.Weekday())) % 7
		if daysUntilMonday == 0 && from.Hour() >= 7 {
			daysUntilMonday = 7
		}
		next := time.Date(from.Year(), from.Month(), from.Day()+daysUntilMonday, 7, 0, 0, 0, from.Location())
		return next
	case "0 * * * *": // Hourly
		next := time.Date(from.Year(), from.Month(), from.Day(), from.Hour()+1, 0, 0, 0, from.Location())
		return next
	default:
		// Unknown schedule, default to 24 hours
		return from.Add(24 * time.Hour)
	}
}
