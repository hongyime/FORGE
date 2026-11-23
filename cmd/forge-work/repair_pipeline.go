package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"forge/db"
)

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

	var stale, backfill, duplicates []int64
	rows, err := store.Query(`SELECT id FROM target_leases WHERE state='claimed' AND task_id IS NULL AND updated_at < now()-interval '30 minutes' ORDER BY id`)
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
	rows, err = store.Query(`SELECT DISTINCT t.id FROM tasks t JOIN campaign_work_items c ON c.task_id=t.id
WHERE t.admission_source='manual' AND c.kind='campaign' ORDER BY t.id`)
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
	rows, err = store.Query(`WITH ranked AS (
 SELECT t.id, row_number() OVER (PARTITION BY t.goal ORDER BY t.id) AS duplicate_rank
 FROM tasks t WHERE t.admission_source='endpoint' AND t.queued=true AND t.status='created'
 AND t.first_run_at IS NULL AND t.owner IS NULL AND t.deleted_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM task_phases p WHERE p.task_id=t.id)
 AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.task_id=t.id)
 AND NOT EXISTS (SELECT 1 FROM task_evidence_manifests e WHERE e.task_id=t.id)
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
	fmt.Fprintf(out, "repair-pipeline dry-run=%t\nstale unowned claimed leases: %v\nfeed source backfill: %v\ndisposable endpoint duplicates: %v\n", !*apply, stale, backfill, duplicates)
	if !*apply {
		return 0
	}
	if len(stale) > 0 {
		if _, err := store.Exec(`UPDATE target_leases SET state='failed', last_error='repair-pipeline: stale unowned claim', updated_at=$2 WHERE id=ANY($1)`, stale, time.Now().UTC()); err != nil {
			fmt.Fprintf(errw, "forge-work: fail stale leases: %v\n", err)
			return 1
		}
	}
	if len(backfill) > 0 {
		if _, err := store.Exec(`UPDATE tasks SET admission_source='feed' WHERE id=ANY($1) AND admission_source='manual'`, backfill); err != nil {
			fmt.Fprintf(errw, "forge-work: backfill sources: %v\n", err)
			return 1
		}
	}
	for _, id := range duplicates {
		if err := store.DeleteTask(id); err != nil {
			fmt.Fprintf(errw, "forge-work: delete duplicate task %d: %v\n", id, err)
			return 1
		}
	}
	fmt.Fprintln(out, "repair-pipeline applied")
	return 0
}
