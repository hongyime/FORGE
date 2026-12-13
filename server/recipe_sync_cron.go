package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"forge/db"
)

// CronJob represents a scheduled task with cron-style scheduling.
type CronJob struct {
	Name     string       // Unique identifier for the job
	Schedule string       // Cron expression (e.g., "0 6 * * *" for daily at 6am)
	Handler  func() error // Function to execute
	LastRun  *time.Time   // Timestamp of last execution
	NextRun  *time.Time   // Timestamp of next scheduled run
}

// RecipeSyncCronJobs returns the predefined cron jobs for recipe synchronization.
// Each source writes to its own pack: KEV/nuclei recipes to cveDir, GTFOBins
// privilege-escalation recipes to privescDir, LOLBAS recipes to lolbinsDir.
func RecipeSyncCronJobs(nucleiDir, cveDir, privescDir, lolbinsDir string) []*CronJob {
	return []*CronJob{
		{
			Name:     "kev-recipe-sync",
			Schedule: "0 * * * *", // Hourly
			Handler:  kevRecipeSyncHandler(nucleiDir, cveDir),
		},
		{
			Name:     "gtfobins-sync",
			Schedule: "0 * * * *", // Hourly
			Handler:  gtfobinsSyncHandler(privescDir),
		},
		{
			Name:     "lolbas-sync",
			Schedule: "0 * * * *", // Hourly
			Handler:  lolbasSyncHandler(lolbinsDir),
		},
		{
			Name:     "nuclei-watch",
			Schedule: "0 * * * *", // Hourly
			Handler:  nucleiWatchHandler(nucleiDir, cveDir),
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

// nucleiWatchHandler live-updates the template catalog (nuclei -ut via the
// refresher) and reports newly seen CVE templates. It is NOT dry-run: the
// templates on disk are brought current every hour without an image rebuild.
func nucleiWatchHandler(nucleiDir, recipesDir string) func() error {
	watcher := NewNucleiWatcher(NucleiWatcherConfig{NucleiDir: nucleiDir, RecipesDir: recipesDir})
	refresher, _ := NewTemplateRefresher(TemplateRefresherOptions{TemplatesDir: nucleiDir})
	return func() error {
		if nucleiDir == "" {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if refresher != nil {
			if _, err := refresher.Refresh(ctx); err != nil {
				return fmt.Errorf("refresh nuclei templates: %w", err)
			}
		}
		cves, err := watcher.ScanTemplates(ctx)
		if err != nil {
			return fmt.Errorf("scan nuclei templates: %w", err)
		}
		if len(cves) > 0 {
			fmt.Printf("nuclei_watch: %d CVE template(s) in catalog (refreshed)\n", len(cves))
		}
		return nil
	}
}

// CronJobRunner executes cron jobs on their schedule using the existing
// scheduler_state table for persistence.
type CronJobRunner struct {
	pg   *db.DB
	jobs []*CronJob
}

// NewCronJobRunner creates a runner for the given jobs.
func NewCronJobRunner(pg *db.DB, jobs []*CronJob) *CronJobRunner {
	return &CronJobRunner{pg: pg, jobs: jobs}
}

// Start runs the cron runner in a background loop until the context is canceled.
func (r *CronJobRunner) Start(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	// Initial run on startup
	_ = r.Run(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.Run(ctx)
		}
	}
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
	if job.NextRun == nil {
		if r.pg != nil {
			key := "cron:" + job.Name
			if val, err := r.pg.GetSchedState(key); err == nil && strings.TrimSpace(val) != "" {
				val = strings.TrimSpace(val)
				if strings.HasPrefix(val, "running:") {
					runStr := strings.TrimPrefix(val, "running:")
					if tRun, err := time.Parse(time.RFC3339, runStr); err == nil {
						if now.Sub(tRun) < 30*time.Minute {
							return false
						}
					}
				}
				ts := strings.TrimPrefix(strings.TrimPrefix(val, "running:"), "failed:")
				if tLast, err := time.Parse(time.RFC3339, ts); err == nil {
					next := r.calculateNextRun(job.Schedule, tLast)
					job.LastRun = &tLast
					job.NextRun = &next
					if now.Before(next) {
						return false
					}
				}
			}
		}
		return true // First run or state unavailable/due
	}
	return now.After(*job.NextRun) || now.Equal(*job.NextRun)
}

// runJob executes a job and records the result.
func (r *CronJobRunner) runJob(ctx context.Context, job *CronJob, now time.Time) error {
	next := r.calculateNextRun(job.Schedule, now)
	job.LastRun = &now
	job.NextRun = &next

	// Use guarded update to claim this run BEFORE executing the handler
	if r.pg != nil {
		key := "cron:" + job.Name
		oldVal := ""
		if v, err := r.pg.GetSchedState(key); err == nil {
			oldVal = v
		}

		claimVal := "running:" + now.Format(time.RFC3339)
		ok, err := r.pg.CompareAndSwapSchedState(key, oldVal, claimVal)
		if err != nil || !ok {
			return nil // Another node claimed this interval
		}

		if err := job.Handler(); err != nil {
			_, _ = r.pg.CompareAndSwapSchedState(key, claimVal, "failed:"+now.Format(time.RFC3339))
			return err
		}

		newVal := now.Format(time.RFC3339)
		_, _ = r.pg.CompareAndSwapSchedState(key, claimVal, newVal)
	} else {
		if err := job.Handler(); err != nil {
			return err
		}
	}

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
