package db

import (
	"encoding/json"
	"fmt"

	"forge/server/phase"
)

var _ phase.Store = (*DB)(nil)

// Load returns a task's phase rows ordered by phase ascending.
func (d *DB) Load(taskID int64) ([]*phase.Record, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("phase store load: task_id is required")
	}
	rows, err := d.Query(`
SELECT task_id, phase, status, attempts, blocked_reason, evidence, created_at, updated_at
FROM task_phases WHERE task_id = $1 ORDER BY phase ASC`, taskID)
	if err != nil {
		return nil, fmt.Errorf("phase store load: task %d: %w", taskID, err)
	}
	defer rows.Close()

	var out []*phase.Record
	for rows.Next() {
		rec := &phase.Record{}
		var phaseNum int
		var status string
		var rawEvidence []byte
		if err := rows.Scan(
			&rec.TaskID, &phaseNum, &status, &rec.Attempts, &rec.BlockedReason,
			&rawEvidence, &rec.EnteredAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("phase store load: scan task %d: %w", taskID, err)
		}
		rec.Phase = phase.Phase(phaseNum)
		rec.Status = phase.Status(status)
		if len(rawEvidence) > 0 {
			if err := json.Unmarshal(rawEvidence, &rec.Evidence); err != nil {
				return nil, fmt.Errorf("phase store load: task %d phase %d evidence: %w", taskID, phaseNum, err)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("phase store load: task %d: %w", taskID, err)
	}
	return out, nil
}

// Upsert inserts or replaces one task phase row. Evidence is stored whole, so
// callers must load and append before writing.
func (d *DB) Upsert(rec *phase.Record) error {
	if rec == nil {
		return fmt.Errorf("phase store upsert: nil record")
	}
	if rec.TaskID <= 0 {
		return fmt.Errorf("phase store upsert: task_id is required")
	}
	if rec.Phase < phase.PhaseScope || rec.Phase > phase.PhaseReport {
		return fmt.Errorf("phase store upsert: phase %d is outside %d..%d",
			int(rec.Phase), int(phase.PhaseScope), int(phase.PhaseReport))
	}

	status := rec.Status
	if status == "" {
		status = phase.Pending
	}
	evidence := rec.Evidence
	if evidence == nil {
		evidence = []string{}
	}
	rawEvidence, err := json.Marshal(evidence)
	if err != nil {
		return fmt.Errorf("phase store upsert: task %d phase %s marshal evidence: %w", rec.TaskID, rec.Phase, err)
	}

	var enteredAt any
	if !rec.EnteredAt.IsZero() {
		enteredAt = rec.EnteredAt
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("phase store upsert: task %d phase %s begin: %w", rec.TaskID, rec.Phase, err)
	}
	defer tx.Rollback() //nolint:errcheck
	_, err = tx.Exec(`
INSERT INTO task_phases(task_id, phase, status, attempts, blocked_reason, evidence, created_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, COALESCE($7, now()))
ON CONFLICT (task_id, phase) DO UPDATE SET
    status         = EXCLUDED.status,
    attempts       = EXCLUDED.attempts,
    blocked_reason = EXCLUDED.blocked_reason,
    evidence       = EXCLUDED.evidence,
    updated_at     = now()`,
		rec.TaskID, int(rec.Phase), string(status), rec.Attempts, rec.BlockedReason,
		string(rawEvidence), enteredAt)
	if err != nil {
		return fmt.Errorf("phase store upsert: task %d phase %s: %w", rec.TaskID, rec.Phase, err)
	}
	if err := appendTaskEventOutbox(tx, rec.TaskID, "phase", map[string]any{
		"phase": int(rec.Phase), "status": status, "attempts": rec.Attempts,
		"blocked_reason": rec.BlockedReason, "evidence": evidence,
	}); err != nil {
		return fmt.Errorf("phase store outbox: task %d phase %s: %w", rec.TaskID, rec.Phase, err)
	}
	return tx.Commit()
}
