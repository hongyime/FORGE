package db

import (
	"fmt"

	"forge/server/autopilot"
	"forge/server/phase"
)

var _ autopilot.EventLog = (*DB)(nil)

// Append persists one autopilot event. A zero At lets PostgreSQL fill now().
func (d *DB) Append(ev autopilot.Event) error {
	if ev.TaskID <= 0 {
		return fmt.Errorf("autopilot events append: task_id is required")
	}
	var at any
	if !ev.At.IsZero() {
		at = ev.At
	}
	_, err := d.Exec(`
INSERT INTO autopilot_events(task_id, cycle, phase, action, detail, ok, created_at)
VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, now()))`,
		ev.TaskID, ev.Cycle, int(ev.Phase), ev.Action, ev.Detail, ev.OK, at)
	if err != nil {
		return fmt.Errorf("autopilot events append: task %d: %w", ev.TaskID, err)
	}
	return nil
}

// List returns a task's events in chronological order. A positive limit keeps
// the most recent events; zero keeps all.
func (d *DB) List(taskID int64, limit int) ([]autopilot.Event, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("autopilot events list: task_id is required")
	}

	query := `
SELECT created_at, task_id, cycle, phase, action, detail, ok
FROM autopilot_events WHERE task_id = $1 ORDER BY id ASC`
	args := []any{taskID}
	if limit > 0 {
		query = `
SELECT created_at, task_id, cycle, phase, action, detail, ok
FROM (
    SELECT id, created_at, task_id, cycle, phase, action, detail, ok
    FROM autopilot_events WHERE task_id = $1 ORDER BY id DESC LIMIT $2
) recent ORDER BY id ASC`
		args = append(args, limit)
	}

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("autopilot events list: task %d: %w", taskID, err)
	}
	defer rows.Close()

	out := make([]autopilot.Event, 0)
	for rows.Next() {
		var ev autopilot.Event
		var phaseNum int
		if err := rows.Scan(
			&ev.At, &ev.TaskID, &ev.Cycle, &phaseNum, &ev.Action, &ev.Detail, &ev.OK,
		); err != nil {
			return nil, fmt.Errorf("autopilot events list: scan task %d: %w", taskID, err)
		}
		ev.Phase = phase.Phase(phaseNum)
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("autopilot events list: task %d: %w", taskID, err)
	}
	return out, nil
}
