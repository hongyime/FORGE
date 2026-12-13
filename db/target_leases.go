package db

import (
	"database/sql"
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

// MaxTargetLeaseRetries is the maximum times a zero-finding target is retried before exhaustion.
const MaxTargetLeaseRetries = 5

// BaseTargetLeaseBackoff is the initial retry backoff duration (36 hours).
const BaseTargetLeaseBackoff = 36 * time.Hour

// StaleUnownedTargetLeaseAge is long enough to avoid interfering with a normal
// intake handoff while recovering claims that never received a task.
const StaleUnownedTargetLeaseAge = 24 * time.Hour

// CalculateTargetBackoff computes compounded exponential backoff based on attempts:
// Attempt 1: 36h, Attempt 2: 72h, Attempt 3: 144h, Attempt 4: 288h, Attempt 5: 576h.
func CalculateTargetBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return BaseTargetLeaseBackoff
	}
	shift := attempts - 1
	if shift > 4 {
		shift = 4
	}
	return BaseTargetLeaseBackoff * time.Duration(1<<shift)
}

// dnsNegativeKind is the lease kind holding cross-producer negative DNS
// markers. It never carries a task; ClaimTargetLease consults it before any
// producer kind so an unresolvable target is enqueued at most once per window.
const dnsNegativeKind = "dns_negative"

// DNSNegativeWindow bounds negative DNS caching: after expiry a fresh
// resolver attempt is allowed, so a recovered host is never suppressed forever.
const DNSNegativeWindow = 24 * time.Hour

// shortcut: DNS rejection is cached for 24 hours, replace with resolver-health-aware retry if transient DNS failures become material.
func (d *DB) MarkDNSNegative(target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return fmt.Errorf("target lease: target is required")
	}
	_, err := d.Exec(`
INSERT INTO target_leases(target, kind, state, last_error)
VALUES ($1, $2, 'failed', 'unresolvable_target')
ON CONFLICT (target, kind) DO UPDATE
SET state = 'failed', task_id = NULL, last_error = 'unresolvable_target', updated_at = now()`,
		target, dnsNegativeKind)
	if err != nil {
		return fmt.Errorf("mark DNS-negative target: %w", err)
	}
	return nil
}

// DNSNegativeActive reports whether target holds an unexpired negative DNS marker.
func (d *DB) DNSNegativeActive(target string) (bool, error) {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return false, nil
	}
	var active bool
	err := d.QueryRow(`SELECT EXISTS(
SELECT 1 FROM target_leases
WHERE target = $1 AND kind = $2 AND updated_at > now() - $3::interval)`,
		target, dnsNegativeKind, DNSNegativeWindow.String()).Scan(&active)
	if err != nil {
		return false, fmt.Errorf("check DNS-negative target: %w", err)
	}
	return active, nil
}

// ClaimTargetLease inserts the lease and reports whether this caller won it.
// A false result means the target was already claimed under the same kind.
func (d *DB) ClaimTargetLease(target, kind string) (bool, error) {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(kind) == "" {
		return false, fmt.Errorf("target lease: target and kind are required")
	}
	if kind != dnsNegativeKind {
		active, err := d.DNSNegativeActive(target)
		if err != nil {
			return false, err
		}
		if active {
			return false, nil
		}
	}
	// A released (done/failed) lease may be claimed again. Requeued leases can only
	// be claimed once their compounded backoff has elapsed. Exhausted leases are permanently locked.
	res, err := d.Exec(`
INSERT INTO target_leases(target, kind, state)
VALUES ($1, $2, 'claimed')
ON CONFLICT (target, kind) DO UPDATE
SET state = 'claimed', task_id = NULL, last_error = '', updated_at = now()
WHERE (target_leases.state NOT IN ('claimed', 'requeued', 'exhausted'))
   OR (target_leases.state = 'claimed' AND target_leases.updated_at < now() - interval '30 minutes')
   OR (target_leases.state = 'requeued' AND target_leases.updated_at < now() - (interval '36 hours' * power(2, GREATEST(0, LEAST(4, target_leases.attempts - 1)))))`, target, kind)
	if err != nil {
		return false, fmt.Errorf("target lease claim: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("target lease claim rows: %w", err)
	}
	return n > 0, nil
}

// HeartbeatTargetLease touches updated_at on an actively claimed lease so it is
// not stolen by the 30-minute stale lease timeout. Returns true if an active
// claimed lease was updated, false if no matching claimed lease exists.
func (d *DB) HeartbeatTargetLease(target, kind string) (bool, error) {
	target = strings.TrimSpace(target)
	kind = strings.TrimSpace(kind)
	if target == "" || kind == "" {
		return false, fmt.Errorf("target lease: target and kind are required")
	}
	res, err := d.Exec(`
UPDATE target_leases SET updated_at = now()
WHERE target = $1 AND kind = $2 AND state = 'claimed'`, target, kind)
	if err != nil {
		return false, fmt.Errorf("target lease heartbeat: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("target lease heartbeat rows: %w", err)
	}
	return n > 0, nil
}

// AttachTargetLeaseTask records the active in-flight task ID on a claimed lease row.
func (d *DB) AttachTargetLeaseTask(target, kind string, taskID int64) error {
	target = strings.TrimSpace(target)
	kind = strings.TrimSpace(kind)
	if target == "" || kind == "" {
		return fmt.Errorf("target lease: target and kind are required")
	}
	var task any
	if taskID > 0 {
		task = taskID
	}
	_, err := d.Exec(`
UPDATE target_leases SET task_id = $1, updated_at = now()
WHERE target = $2 AND kind = $3 AND state = 'claimed'`, task, target, kind)
	if err != nil {
		return fmt.Errorf("attach target lease task: %w", err)
	}
	return nil
}

// RequeueStaleUnownedTargetLeases returns claims that never acquired a task to
// the immediately claimable pending state. These are intake handoff failures,
// not scan attempts, so they do not consume retry budget.
func (d *DB) RequeueStaleUnownedTargetLeases(age time.Duration) (int64, error) {
	if age <= 0 {
		age = StaleUnownedTargetLeaseAge
	}
	res, err := d.Exec(`UPDATE target_leases
SET state='pending', last_error='stale unowned claim requeued', updated_at=now()
WHERE state='claimed' AND task_id IS NULL AND updated_at < now()-$1::interval`, age.String())
	if err != nil {
		return 0, fmt.Errorf("requeue stale unowned target leases: %w", err)
	}
	return res.RowsAffected()
}

// RequeueTargetLeaseWithCompoundedBackoff sets a lease to 'requeued' with compounded backoff
// if attempts < MaxTargetLeaseRetries (5). Once max retries are exceeded, it marks the lease 'exhausted'.
// Returns requeued=true if queued for retry, false if exhausted.
func (d *DB) RequeueTargetLeaseWithCompoundedBackoff(target, kind string, taskID int64) (bool, error) {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(kind) == "" {
		return false, fmt.Errorf("target lease: target and kind are required")
	}
	var task any
	if taskID > 0 {
		task = taskID
	}

	var attempts int
	err := d.QueryRow(`SELECT attempts FROM target_leases WHERE target = $1 AND kind = $2`, target, kind).Scan(&attempts)
	if err == sql.ErrNoRows {
		// Direct and endpoint intake do not always originate from the feed lease
		// table, so a terminal task may legitimately have nothing to requeue.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query target lease attempts: %w", err)
	}

	newAttempts := attempts + 1
	if newAttempts >= MaxTargetLeaseRetries {
		_, err := d.Exec(`
UPDATE target_leases
SET state = 'exhausted', task_id = $1, attempts = $2, updated_at = now()
WHERE target = $3 AND kind = $4`, task, newAttempts, target, kind)
		if err != nil {
			return false, fmt.Errorf("exhaust target lease: %w", err)
		}
		return false, nil
	}

	_, err = d.Exec(`
UPDATE target_leases
SET state = 'requeued', task_id = $1, attempts = $2, updated_at = now()
WHERE target = $3 AND kind = $4`, task, newAttempts, target, kind)
	if err != nil {
		return false, fmt.Errorf("requeue target lease: %w", err)
	}
	return true, nil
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
