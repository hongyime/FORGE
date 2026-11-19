package db

import (
	"context"
)

type GuardAuditRecord struct {
	TS      int64
	Tool    string
	Action  string
	Reason  string
	Command string
}

func (d *DB) InsertGuardAudit(ctx context.Context, taskID int64, entry GuardAuditRecord) error {
	_, err := d.ExecContext(ctx, `INSERT INTO guard_audit_records(task_id,tool,action,reason,command,created_at)
VALUES($1,$2,$3,$4,$5,to_timestamp($6))`, taskID, entry.Tool, entry.Action, entry.Reason, entry.Command, entry.TS)
	return err
}

func (d *DB) GuardAudit(ctx context.Context, taskID int64, limit int) ([]GuardAuditRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 2000
	}
	rows, err := d.QueryContext(ctx, `SELECT EXTRACT(EPOCH FROM created_at)::bigint, tool, action, reason, command
FROM guard_audit_records WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GuardAuditRecord
	for rows.Next() {
		var r GuardAuditRecord
		if err := rows.Scan(&r.TS, &r.Tool, &r.Action, &r.Reason, &r.Command); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}
