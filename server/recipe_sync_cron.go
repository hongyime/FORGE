package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"forge/db"
)

// CronJob represents a scheduled task with cron-style scheduling.
type CronJob struct {
	mu       sync.Mutex
	Name     string       // Unique identifier for the job
	Schedule string       // Cron expression (e.g., "0 6 * * *" for daily at 6am)
	Handler  func() error // Function to execute
	LastRun  *time.Time   // Timestamp of last execution
	NextRun  *time.Time   // Timestamp of next scheduled run
	// LastOutcome, when set by the handler, is the terminal SyncRun manifest
	// the runner persists for this execution (S2).
	LastOutcome *SyncOutcome
}

// RecipeSyncCronJobs returns the predefined cron jobs for recipe synchronization.
// Each source writes to its own pack: KEV/nuclei recipes to cveDir, GTFOBins
// privilege-escalation recipes to privescDir, LOLBAS recipes to lolbinsDir.
func RecipeSyncCronJobs(nucleiDir, cveDir, privescDir, lolbinsDir string) []*CronJob {
	kevOut := &SyncOutcome{}
	gtfoOut := &SyncOutcome{}
	lolOut := &SyncOutcome{}
	nucOut := &SyncOutcome{}
	return []*CronJob{
		{
			Name:        "kev-recipe-sync",
			Schedule:    "0 * * * *", // Hourly
			Handler:     kevRecipeSyncHandler(nucleiDir, cveDir, kevOut),
			LastOutcome: kevOut,
		},
		{
			Name:        "gtfobins-sync",
			Schedule:    "0 * * * *", // Hourly
			Handler:     gtfobinsSyncHandler(privescDir, gtfoOut),
			LastOutcome: gtfoOut,
		},
		{
			Name:        "lolbas-sync",
			Schedule:    "0 * * * *", // Hourly
			Handler:     lolbasSyncHandler(lolbinsDir, lolOut),
			LastOutcome: lolOut,
		},
		{
			Name:        "nuclei-watch",
			Schedule:    "0 * * * *", // Hourly
			Handler:     nucleiWatchHandler(nucleiDir, cveDir, nucOut),
			LastOutcome: nucOut,
		},
	}
}

// kevRecipeSyncHandler generates recipes from new KEV entries into a staged
// candidate tree; only a validated tree is promoted (S1).
func kevRecipeSyncHandler(nucleiDir, recipesDir string, out *SyncOutcome) func() error {
	return func() error {
		outcome, err := runStagedSync(recipesDir, false, "kev", "kev-recipe-sync", "kev-recipe-generator-v1",
			func(candidate string) (int64, error) {
				gen := NewRecipeGenerator(nucleiDir, candidate)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				n, gerr := gen.GenerateFromKEV(ctx)
				return int64(n), gerr
			})
		*out = outcome
		return err
	}
}

// gtfobinsSyncHandler syncs the GTFOBins catalog through a staged candidate.
func gtfobinsSyncHandler(recipesDir string, out *SyncOutcome) func() error {
	return func() error {
		outcome, err := runStagedSync(recipesDir, false, "gtfobins", "gtfobins-sync", "gtfobins-sync-v1",
			func(candidate string) (int64, error) {
				sync := NewGTFOBinsSync(candidate)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				n, gerr := sync.Sync(ctx)
				return int64(n), gerr
			})
		*out = outcome
		return err
	}
}

// lolbasSyncHandler syncs the LOLBAS catalog through a staged candidate.
func lolbasSyncHandler(recipesDir string, out *SyncOutcome) func() error {
	return func() error {
		outcome, err := runStagedSync(recipesDir, false, "lolbas", "lolbas-sync", "lolbas-sync-v1",
			func(candidate string) (int64, error) {
				sync := NewLOLBASSync(candidate)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				n, gerr := sync.Sync(ctx)
				return int64(n), gerr
			})
		*out = outcome
		return err
	}
}

// nucleiWatchHandler live-updates the template catalog (nuclei -ut via the
// refresher) and reports newly seen CVE templates. It is NOT dry-run: the
// templates on disk are brought current every hour without an image rebuild.
func nucleiWatchHandler(nucleiDir, recipesDir string, out *SyncOutcome) func() error {
	watcher := NewNucleiWatcher(NucleiWatcherConfig{NucleiDir: nucleiDir, RecipesDir: recipesDir})
	refresher, _ := NewTemplateRefresher(TemplateRefresherOptions{TemplatesDir: nucleiDir})
	return func() error {
		*out = SyncOutcome{FeedKind: "nuclei-templates", SourceID: "nuclei-watch", TransformerVersion: "nuclei-watch-v1", Outcome: "validated", RetryClass: "none"}
		if nucleiDir == "" {
			out.Outcome = "no_op"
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
	mu   sync.Mutex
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
	r.mu.Lock()
	defer r.mu.Unlock()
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

const (
	cronMaxAttempts = 3
	cronRetryBase   = 2 * time.Minute
)

// cronRetryBackoff returns the delay before retry attempt n (1-based failures
// so far): 2m, 4m, capped at 15m.
func cronRetryBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := cronRetryBase << (failures - 1)
	if d > 15*time.Minute || d <= 0 {
		d = 15 * time.Minute
	}
	return d
}

// parseFailedCronState parses "failed:<rfc3339>" (legacy, 1 attempt) and
// "failed:<rfc3339>:<attempts>" scheduler states.
func parseFailedCronState(val string) (time.Time, int, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(val), "failed:")
	if !ok {
		return time.Time{}, 0, false
	}
	attempts := 1
	tsText := rest
	if i := strings.LastIndex(rest, ":"); i > 0 {
		if n, err := strconv.Atoi(rest[i+1:]); err == nil && n >= 1 && n <= 99 {
			// RFC3339 itself contains colons; only treat the suffix as an
			// attempt count when the head still parses as a timestamp.
			if _, terr := time.Parse(time.RFC3339, rest[:i]); terr == nil {
				tsText = rest[:i]
				attempts = n
			}
		}
	}
	ts, err := time.Parse(time.RFC3339, tsText)
	if err != nil {
		return time.Time{}, 0, false
	}
	return ts, attempts, true
}

func formatFailedCronState(ts time.Time, attempts int) string {
	return fmt.Sprintf("failed:%s:%d", ts.Format(time.RFC3339), attempts)
}

// shouldRun checks if a job is due based on its schedule.
func (r *CronJobRunner) shouldRun(job *CronJob, now time.Time) bool {
	job.mu.Lock()
	defer job.mu.Unlock()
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
				if tFail, attempts, isFailed := parseFailedCronState(val); isFailed {
					job.LastRun = &tFail
					if attempts < cronMaxAttempts {
						retryAt := tFail.Add(cronRetryBackoff(attempts))
						job.NextRun = &retryAt
						return !now.Before(retryAt)
					}
					next := r.calculateNextRun(job.Schedule, tFail)
					job.NextRun = &next
					return !now.Before(next)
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
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.LastRun != nil && job.LastRun.Equal(now) {
		return nil
	}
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

		r.recoverStaleClaim(ctx, job, oldVal, now)

		claimVal := "running:" + now.Format(time.RFC3339)
		ok, err := r.pg.CompareAndSwapSchedState(key, oldVal, claimVal)
		if err != nil || !ok {
			return nil // Another node claimed this interval
		}

		// The scheduler_state CAS remains the ownership authority. The run
		// contract is an additive, queryable outcome record and must never make
		// an otherwise runnable job fail closed when telemetry is unavailable.
		run, runErr := r.pg.CreateRun(ctx, &db.Run{Kind: db.RunKindSync})
		if runErr == nil {
			_, runErr = r.pg.AppendRunEvent(ctx, db.RunEvent{
				RunID: run.ID, Type: db.RunEventStarted, Actor: "cron",
				IdempotencyKey: "started",
			})
		}
		if runErr == nil {
			_, runErr = r.pg.AppendRunEvent(ctx, db.RunEvent{
				RunID: run.ID, Type: db.RunEventSyncClaimed, Actor: "cron",
				IdempotencyKey: "claimed",
				Payload:        db.SafeEventPayload{Attributes: map[string]string{"job_name": job.Name}},
			})
		}

		if err := job.Handler(); err != nil {
			failures := 1
			if _, n, isFailed := parseFailedCronState(oldVal); isFailed {
				failures = n + 1
			}
			_, _ = r.pg.CompareAndSwapSchedState(key, claimVal, formatFailedCronState(now, failures))
			if failures < cronMaxAttempts {
				retryAt := now.Add(cronRetryBackoff(failures))
				job.NextRun = &retryAt
			} else {
				next := r.calculateNextRun(job.Schedule, now)
				job.NextRun = &next
			}
			if runErr == nil {
				r.recordSyncOutcome(context.Background(), run.ID, job, err)
			}
			return err
		}

		newVal := now.Format(time.RFC3339)
		_, _ = r.pg.CompareAndSwapSchedState(key, claimVal, newVal)
		if runErr == nil {
			r.recordSyncOutcome(context.Background(), run.ID, job, nil)
		}
	} else {
		if err := job.Handler(); err != nil {
			return err
		}
	}

	return nil
}

// recoverStaleClaim terminalizes an expired running: claim explicitly so a
// stale claim is recovered/failed evidence, never a silent overwrite (S2).
func (r *CronJobRunner) recoverStaleClaim(ctx context.Context, job *CronJob, oldVal string, now time.Time) {
	oldVal = strings.TrimSpace(oldVal)
	if !strings.HasPrefix(oldVal, "running:") {
		return
	}
	tRun, err := time.Parse(time.RFC3339, strings.TrimPrefix(oldVal, "running:"))
	if err != nil || now.Sub(tRun) < 30*time.Minute {
		return
	}
	run, err := r.pg.CreateRun(ctx, &db.Run{Kind: db.RunKindSync})
	if err != nil {
		return
	}
	_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventStarted, Actor: "cron", IdempotencyKey: "started"})
	_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: run.ID, Type: db.RunEventSyncClaimed, Actor: "cron", IdempotencyKey: "claimed",
		Payload: db.SafeEventPayload{Attributes: map[string]string{"job_name": job.Name}}})
	_ = r.pg.RecordSyncRun(ctx, db.SyncRun{RunID: run.ID, FeedKind: "cron", SourceID: job.Name,
		Outcome: "failed", RetryClass: "recovery", ValidationRef: "stale_claim_recovered"})
	_, _ = r.pg.AppendRunEvent(context.Background(), db.RunEvent{RunID: run.ID, Type: db.RunEventTerminal, Actor: "cron", Outcome: "failed", IdempotencyKey: "terminal"})
	incRunMetric("sync_outcome:failed")
	incRunMetric("run_terminal:failed")
}

// recordSyncOutcome persists the handler's SyncOutcome manifest and emits
// fetched/validated/promoted|quarantined plus the single terminal event.
func (r *CronJobRunner) recordSyncOutcome(ctx context.Context, runID string, job *CronJob, handlerErr error) {
	outcome := "validated"
	terminal := "succeeded"
	var man *SyncOutcome
	if job.LastOutcome != nil && job.LastOutcome.Outcome != "" {
		man = job.LastOutcome
		outcome = man.Outcome
	}
	if handlerErr != nil {
		if outcome == "quarantined" {
			terminal = "quarantined"
		} else {
			outcome = "failed"
			terminal = "failed"
		}
	} else if outcome == "promoted" || outcome == "no_op" {
		terminal = outcome
	}
	row := db.SyncRun{RunID: runID, Outcome: outcome}
	if man != nil {
		row.FeedKind, row.SourceID, row.SourceSHA256, row.TransformerVersion = man.FeedKind, man.SourceID, man.SourceSHA256, man.TransformerVersion
		row.InputCount, row.OutputCount = man.InputCount, man.OutputCount
		row.CandidateSHA256, row.PriorSHA256, row.PromotedSHA256 = man.CandidateSHA256, man.PriorSHA256, man.PromotedSHA256
		row.RetryClass, row.ValidationRef, row.DurationMS = man.RetryClass, man.ValidationRef, man.DurationMS
	}
	if row.FeedKind == "" {
		row.FeedKind = "cron"
		row.SourceID = job.Name
	}
	if handlerErr != nil && row.RetryClass == "" {
		row.RetryClass = "transient"
	}
	if handlerErr != nil && outcome == "failed" && row.ValidationRef == "" {
		row.ValidationRef = boundedSyncRef(handlerErr.Error())
	}
	_ = r.pg.RecordSyncRun(ctx, row)

	attrs := map[string]string{"job_name": job.Name, "outcome": outcome}
	counts := map[string]int64{"input_count": row.InputCount, "output_count": row.OutputCount}
	payload := db.SafeEventPayload{Attributes: attrs, Counts: counts}
	if row.CandidateSHA256 != "" {
		payload.Attributes["candidate_sha256"] = row.CandidateSHA256
	}
	if man != nil {
		_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventSourceFetched, Actor: "cron", IdempotencyKey: "fetched", Payload: payload})
		_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventBundleValidated, Actor: "cron", Outcome: outcome, IdempotencyKey: "validated", Payload: payload})
	}
	if outcome == "promoted" {
		_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventBundlePromoted, Actor: "cron", Outcome: outcome, IdempotencyKey: "promoted", Payload: payload})
	}
	if outcome == "quarantined" {
		_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventBundleQuarantined, Actor: "cron", Outcome: outcome, IdempotencyKey: "quarantined", Payload: payload})
	}
	_, _ = r.pg.AppendRunEvent(ctx, db.RunEvent{RunID: runID, Type: db.RunEventTerminal, Actor: "cron", Outcome: terminal, IdempotencyKey: "terminal"})
	incRunMetric("sync_outcome:" + outcome)
	incRunMetric("run_terminal:" + terminal)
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
