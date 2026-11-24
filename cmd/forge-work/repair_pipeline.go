package main

import (
	"flag"
	"fmt"
	"io"

	"forge/db"
)

const failedStaticTaskGoalPattern = `\.(woff2?|ttf|otf|eot|css|png|jpe?g|svg|ico|gif|ds_store)([/?]|$)`

// cmdRepairPipeline is deliberately conservative. It prints exact IDs before
// mutation and only changes rows whose provenance and lack of execution are
// provable from durable state.
func cmdRepairPipeline(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("repair-pipeline", flag.ContinueOnError)
	fs.SetOutput(errw)
	apply := fs.Bool("apply", false, "apply the conservative repair")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintf(errw, "forge-work: database configuration: %v\n", err)
		return 1
	}
	store, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: open database: %v\n", err)
		return 1
	}
	defer store.Close()

	var stale, backfill, duplicates, strandedCampaign, staticTasks []int64
	rows, err := store.Query(`SELECT id FROM target_leases WHERE state='claimed' AND task_id IS NULL AND updated_at < now()-interval '24 hours' ORDER BY id`)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: stale lease query: %v\n", err)
		return 1
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			stale = append(stale, id)
		}
	}
	rows.Close()
	rows, err = store.Query(`SELECT DISTINCT t.id FROM tasks t WHERE t.admission_source='manual' AND EXISTS (
 SELECT 1 FROM campaign_work_items c WHERE c.kind='campaign' AND (
   c.task_id=t.id OR (c.task_id IS NULL AND lower(c.target)=lower(t.goal))
 )) ORDER BY t.id`)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: source backfill query: %v\n", err)
		return 1
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			backfill = append(backfill, id)
		}
	}
	rows.Close()
	rows, err = store.Query(`SELECT c.id FROM campaign_work_items c WHERE c.kind='campaign' AND c.status='leased' AND (
 c.leased_until < now() OR EXISTS (
   SELECT 1 FROM tasks t WHERE t.deleted_at IS NULL AND t.status='created' AND t.queued=true
   AND t.first_run_at IS NULL AND (t.id=c.task_id OR (c.task_id IS NULL AND lower(t.goal)=lower(c.target)))
 )) ORDER BY c.id`)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: stranded campaign query: %v\n", err)
		return 1
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			strandedCampaign = append(strandedCampaign, id)
		}
	}
	rows.Close()
	rows, err = store.Query(`WITH candidates AS (
 SELECT t.id, CASE WHEN t.goal ~* '^https?://' THEN regexp_replace(regexp_replace(lower(t.goal), '^https?://([^/?#]+).*$', '\1'), '^www\.', '') ELSE lower(t.goal) END AS dedupe_goal
 FROM tasks t WHERE t.admission_source IN ('endpoint','manual') AND t.queued=true AND t.status='created'
 AND t.first_run_at IS NULL AND t.owner IS NULL AND t.deleted_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM task_phases p WHERE p.task_id=t.id)
 AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.task_id=t.id)
 AND NOT EXISTS (SELECT 1 FROM task_evidence_manifests e WHERE e.task_id=t.id)
), ranked AS (
 SELECT id, row_number() OVER (PARTITION BY dedupe_goal ORDER BY id) AS duplicate_rank FROM candidates
) SELECT id FROM ranked WHERE duplicate_rank > 1 ORDER BY id`)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: duplicate query: %v\n", err)
		return 1
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			duplicates = append(duplicates, id)
		}
	}
	rows.Close()
	rows, err = store.Query(`SELECT t.id FROM tasks t WHERE t.deleted_at IS NULL
AND t.goal ~* $1
AND (t.status='failed' OR (t.status='created' AND t.queued=true AND t.first_run_at IS NULL AND t.owner IS NULL))
AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.task_id=t.id)
AND NOT EXISTS (SELECT 1 FROM task_evidence_manifests e WHERE e.task_id=t.id)
ORDER BY t.id`, failedStaticTaskGoalPattern)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: static task query: %v\n", err)
		return 1
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			staticTasks = append(staticTasks, id)
		}
	}
	rows.Close()
	fmt.Fprintf(out, "repair-pipeline dry-run=%t\nstale unowned claimed leases: %v\nstranded campaign reservations: %v\nfeed source backfill: %v\ndisposable queued duplicates: %v\nfailed or never-started queued static-asset tasks: %v\n", !*apply, stale, strandedCampaign, backfill, duplicates, staticTasks)
	if !*apply {
		return 0
	}
	if len(stale) > 0 {
		if _, err := store.Exec(`UPDATE target_leases SET state='pending', last_error='repair-pipeline: stale unowned claim requeued', updated_at=now() WHERE id=ANY($1) AND state='claimed' AND task_id IS NULL`, stale); err != nil {
			fmt.Fprintf(errw, "forge-work: requeue stale leases: %v\n", err)
			return 1
		}
	}
	if len(backfill) > 0 {
		if _, err := store.Exec(`UPDATE tasks SET admission_source='feed' WHERE id=ANY($1) AND admission_source='manual'`, backfill); err != nil {
			fmt.Fprintf(errw, "forge-work: backfill sources: %v\n", err)
			return 1
		}
	}
	if len(strandedCampaign) > 0 {
		if _, err := store.Exec(`UPDATE campaign_work_items SET status='pending', lease_owner='', leased_until=NULL
WHERE id=ANY($1) AND status='leased'`, strandedCampaign); err != nil {
			fmt.Fprintf(errw, "forge-work: release stranded campaign reservations: %v\n", err)
			return 1
		}
	}
	for _, id := range duplicates {
		if _, err := deleteDisposableDuplicateTask(store, id); err != nil {
			fmt.Fprintf(errw, "forge-work: delete duplicate task %d: %v\n", id, err)
			return 1
		}
	}
	for _, id := range staticTasks {
		if _, err := deleteDisposableStaticTask(store, id); err != nil {
			fmt.Fprintf(errw, "forge-work: delete static task %d: %v\n", id, err)
			return 1
		}
	}
	fmt.Fprintln(out, "repair-pipeline applied")
	return 0
}

// deleteDisposableDuplicateTask rechecks every safety predicate while holding
// the task-row lock, so a worker that claims it after the audit leaves it live.
func deleteDisposableDuplicateTask(store *db.DB, id int64) (bool, error) {
	res, err := store.Exec(`WITH deleted AS (
 DELETE FROM tasks t
 WHERE t.id=$1 AND t.admission_source IN ('endpoint','manual') AND t.queued=true AND t.status='created'
   AND t.first_run_at IS NULL AND t.owner IS NULL AND t.deleted_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM task_phases p WHERE p.task_id=t.id)
   AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.task_id=t.id)
   AND NOT EXISTS (SELECT 1 FROM task_evidence_manifests e WHERE e.task_id=t.id)
 RETURNING t.exploration_id
) DELETE FROM explorations e USING deleted d WHERE e.id=d.exploration_id`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// deleteDisposableStaticTask retains global assets while removing only failed
// or never-started queued static targets with no findings or evidence.
func deleteDisposableStaticTask(store *db.DB, id int64) (bool, error) {
	res, err := store.Exec(`WITH deleted AS (
 DELETE FROM tasks t
 WHERE t.id=$1 AND t.deleted_at IS NULL AND t.goal ~* $2
   AND (t.status='failed' OR (t.status='created' AND t.queued=true AND t.first_run_at IS NULL AND t.owner IS NULL))
   AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.task_id=t.id)
   AND NOT EXISTS (SELECT 1 FROM task_evidence_manifests e WHERE e.task_id=t.id)
 RETURNING t.exploration_id
) DELETE FROM explorations e USING deleted d WHERE e.id=d.exploration_id`, id, failedStaticTaskGoalPattern)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
