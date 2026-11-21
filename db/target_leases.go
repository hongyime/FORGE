package db

import (
	"fmt"
	"strings"
	"time"
)

// TargetLease is one discovered target claimed by the feed enqueue path.
type TargetLease struct {
	ID        int64     `json:"id"`
	Target    string    `json:"target"`
	Kind      string    `json:"kind"`
	State     string    `json:"state"`
	TaskID    int64     `json:"task_id"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"last_error"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ClaimTargetLease inserts the lease and reports whether this caller won it.
// A false result means the target was already claimed under the same kind.
func (d *DB) ClaimTargetLease(target, kind string) (bool, error) {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(kind) == "" {
		return false, fmt.Errorf("target lease: target and kind are required")
	}
	// A released (done/failed) lease may be claimed again; only an active claim
	// blocks a second caller.
	res, err := d.Exec(`
INSERT INTO target_leases(target, kind, state)
VALUES ($1, $2, 'claimed')
ON CONFLICT (target, kind) DO UPDATE
SET state = 'claimed', task_id = NULL, last_error = '', updated_at = now()
WHERE target_leases.state <> 'claimed'
   OR target_leases.updated_at < now() - interval '30 minutes'`, target, kind)
	if err != nil {
		return false, fmt.Errorf("target lease claim: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("target lease claim rows: %w", err)
	}
	return n > 0, nil
}

// ReleaseTargetLease closes a claimed lease. A non-empty errMsg marks it failed;
// an empty one marks it done. taskID <= 0 is stored as NULL.
func (d *DB) ReleaseTargetLease(target, kind string, taskID int64, errMsg string) error {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(kind) == "" {
		return fmt.Errorf("target lease: target and kind are required")
	}
	state := "done"
	if strings.TrimSpace(errMsg) != "" {
		state = "failed"
	}
	var task any
	if taskID > 0 {
		task = taskID
	}
	// Releasing is idempotent: only an active claim is closed, so a repeated
	// release does not inflate attempts or flip a completed lease to failed.
	_, err := d.Exec(`
UPDATE target_leases
SET state = $1, task_id = $2, last_error = $3, attempts = attempts + 1, updated_at = now()
WHERE target = $4 AND kind = $5 AND state = 'claimed'`, state, task, errMsg, target, kind)
	if err != nil {
		return fmt.Errorf("target lease release: %w", err)
	}
	return nil
}

// ListTargetLeases returns leases optionally filtered by state, oldest first.
func (d *DB) ListTargetLeases(state string, limit int) ([]*TargetLease, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	q := `SELECT id, target, kind, state, COALESCE(task_id, 0), attempts, last_error, created_at, updated_at
FROM target_leases`
	args := []any{}
	if state != "" {
		args = append(args, state)
		q += fmt.Sprintf(` WHERE state = $%d`, len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY id LIMIT $%d`, len(args))

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("list target leases: %w", err)
	}
	defer rows.Close()

	var out []*TargetLease
	for rows.Next() {
		l := &TargetLease{}
		if err := rows.Scan(
			&l.ID, &l.Target, &l.Kind, &l.State, &l.TaskID,
			&l.Attempts, &l.LastError, &l.CreatedAt, &l.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan target lease: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list target leases rows: %w", err)
	}
	return out, nil
}
