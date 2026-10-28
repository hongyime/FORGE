package db

import (
	"fmt"
	"strings"
	"time"
)

// Approval kinds the operator API accepts. The recipe layer only consults
// target_authorization; other kinds are recorded for the exploit and
// credential-access phases.
const (
	ApprovalTargetAuthorization = "target_authorization"
	ApprovalExploit             = "exploit"
	ApprovalCredentialAccess    = "credential_access"
)

// TaskApproval is one explicit, recorded operator authorization for a task.
type TaskApproval struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Kind      string    `json:"kind"`
	GrantedBy string    `json:"granted_by"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// ValidApprovalKind reports whether kind is one the operator API may grant.
func ValidApprovalKind(kind string) bool {
	switch kind {
	case ApprovalTargetAuthorization, ApprovalExploit, ApprovalCredentialAccess:
		return true
	}
	return false
}

// GrantApproval records an operator approval, replacing the note and grantor
// when the same (task, kind) is granted again.
func (d *DB) GrantApproval(taskID int64, kind, grantedBy, note string) error {
	if taskID <= 0 {
		return fmt.Errorf("task approval: task_id is required")
	}
	kind = strings.TrimSpace(kind)
	if !ValidApprovalKind(kind) {
		return fmt.Errorf("task approval: invalid kind %q", kind)
	}
	if _, err := d.Exec(`
INSERT INTO task_approvals(task_id, kind, granted_by, note)
VALUES ($1, $2, $3, $4)
ON CONFLICT (task_id, kind) DO UPDATE SET
    granted_by = EXCLUDED.granted_by,
    note       = EXCLUDED.note`,
		taskID, kind, strings.TrimSpace(grantedBy), strings.TrimSpace(note)); err != nil {
		return fmt.Errorf("task approval grant: %w", err)
	}
	return nil
}

// HasApproval reports whether the explicit approval exists. It is the only
// source of the target-authorization-confirmed recipe precondition.
func (d *DB) HasApproval(taskID int64, kind string) (bool, error) {
	if taskID <= 0 {
		return false, fmt.Errorf("task approval: task_id is required")
	}
	var ok bool
	if err := d.QueryRow(`
SELECT EXISTS(SELECT 1 FROM task_approvals WHERE task_id = $1 AND kind = $2)`,
		taskID, strings.TrimSpace(kind)).Scan(&ok); err != nil {
		return false, fmt.Errorf("task approval lookup: %w", err)
	}
	return ok, nil
}

// ListApprovals returns a task's approvals in grant order.
func (d *DB) ListApprovals(taskID int64) ([]*TaskApproval, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task approval: task_id is required")
	}
	rows, err := d.Query(`
SELECT id, task_id, kind, granted_by, note, created_at
FROM task_approvals WHERE task_id = $1 ORDER BY created_at, id`, taskID)
	if err != nil {
		return nil, fmt.Errorf("task approval list: %w", err)
	}
	defer rows.Close()
	var out []*TaskApproval
	for rows.Next() {
		a := &TaskApproval{}
		if err := rows.Scan(&a.ID, &a.TaskID, &a.Kind, &a.GrantedBy, &a.Note, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("task approval scan: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("task approval rows: %w", err)
	}
	return out, nil
}
