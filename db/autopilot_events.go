package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"forge/server/autopilot"
	"forge/server/phase"
)

var _ autopilot.EventLog = (*DB)(nil)

var mirrorSecretPattern = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer|api[_-]?key|token|secret|password)\s*[:=]?\s*[^\s,;]+`)
var mirrorKeyPattern = regexp.MustCompile(`[^a-z]`)

// TaskEventOutboxEvent is a redacted, ordered projection input. The source
// phase and autopilot tables remain the system of record.
type TaskEventOutboxEvent struct {
	ID        int64
	TaskID    int64
	Kind      string
	Payload   json.RawMessage
	CreatedAt time.Time
}

// TaskEventMirrorPending identifies a task with durable work for the projector.
type TaskEventMirrorPending struct {
	TaskID   int64
	Count    int
	OldestAt time.Time
}

// Append persists one autopilot event and its redacted outbox event atomically.
func (d *DB) Append(ev autopilot.Event) error {
	if ev.TaskID <= 0 {
		return fmt.Errorf("autopilot events append: task_id is required")
	}
	var at any
	if !ev.At.IsZero() {
		at = ev.At
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("autopilot events append: task %d begin: %w", ev.TaskID, err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err = tx.Exec(`INSERT INTO autopilot_events(task_id, cycle, phase, action, detail, ok, created_at)
VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, now()))`, ev.TaskID, ev.Cycle, int(ev.Phase), ev.Action, ev.Detail, ev.OK, at); err != nil {
		return fmt.Errorf("autopilot events append: task %d: %w", ev.TaskID, err)
	}
	if err := appendTaskEventOutbox(tx, ev.TaskID, "autopilot", map[string]any{
		"cycle": ev.Cycle, "phase": int(ev.Phase), "action": ev.Action, "detail": ev.Detail, "ok": ev.OK,
	}); err != nil {
		return fmt.Errorf("autopilot events outbox: task %d: %w", ev.TaskID, err)
	}
	return tx.Commit()
}

// List returns a task's events in chronological order. A positive limit keeps
// the most recent events; zero keeps all.
func (d *DB) List(taskID int64, limit int) ([]autopilot.Event, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("autopilot events list: task_id is required")
	}
	query := `SELECT created_at, task_id, cycle, phase, action, detail, ok FROM autopilot_events WHERE task_id = $1 ORDER BY id ASC`
	args := []any{taskID}
	if limit > 0 {
		query = `SELECT created_at, task_id, cycle, phase, action, detail, ok FROM (
SELECT id, created_at, task_id, cycle, phase, action, detail, ok FROM autopilot_events WHERE task_id = $1 ORDER BY id DESC LIMIT $2
) recent ORDER BY id ASC`
		args = append(args, limit)
	}
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("autopilot events list: task %d: %w", taskID, err)
	}
	defer rows.Close()
	var out []autopilot.Event
	for rows.Next() {
		var ev autopilot.Event
		var phaseNum int
		if err := rows.Scan(&ev.At, &ev.TaskID, &ev.Cycle, &phaseNum, &ev.Action, &ev.Detail, &ev.OK); err != nil {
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

// AppendEventDetails persists a structured provenance row and a redacted outbox
// event in one transaction.
func (d *DB) AppendEventDetails(taskID int64, action string, details []byte) error {
	if taskID <= 0 {
		return fmt.Errorf("autopilot events details: task_id is required")
	}
	if len(details) == 0 {
		details = []byte("{}")
	}
	var value any
	if err := json.Unmarshal(details, &value); err != nil {
		return fmt.Errorf("autopilot events details: task %d invalid JSON: %w", taskID, err)
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("autopilot events details: task %d begin: %w", taskID, err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err = tx.Exec(`INSERT INTO autopilot_events(task_id, cycle, phase, action, detail, ok, details_json)
VALUES ($1, 0, 0, $2, '', true, $3::jsonb)`, taskID, action, string(details)); err != nil {
		return fmt.Errorf("autopilot events details: task %d: %w", taskID, err)
	}
	if err := appendTaskEventOutbox(tx, taskID, "autopilot_details", map[string]any{"action": action, "details": value}); err != nil {
		return fmt.Errorf("autopilot events details outbox: task %d: %w", taskID, err)
	}
	return tx.Commit()
}

func appendTaskEventOutbox(tx *sql.Tx, taskID int64, kind string, payload any) error {
	raw, err := json.Marshal(redactMirrorValue(payload))
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO task_event_outbox(task_id,kind,payload) VALUES($1,$2,$3::jsonb)`, taskID, kind, string(raw))
	return err
}

func redactMirrorValue(value any) any {
	switch value := value.(type) {
	case string:
		return mirrorSecretPattern.ReplaceAllString(value, "$1=[REDACTED]")
	case []string:
		out := make([]string, len(value))
		for i := range value {
			out[i] = redactMirrorValue(value[i]).(string)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			if isMirrorSecretKey(key) {
				out[key] = "[REDACTED]"
			} else {
				out[key] = redactMirrorValue(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i := range value {
			out[i] = redactMirrorValue(value[i])
		}
		return out
	default:
		return value
	}
}

func isMirrorSecretKey(key string) bool {
	key = mirrorKeyPattern.ReplaceAllString(strings.ToLower(key), "")
	return key == "authorization" || key == "apikey" || key == "token" || key == "secret" || key == "password"
}

// ListTaskEventOutbox returns redacted events in durable sequence order.
func (d *DB) ListTaskEventOutbox(taskID, afterID int64) ([]TaskEventOutboxEvent, error) {
	rows, err := d.Query(`SELECT id,task_id,kind,payload,created_at FROM task_event_outbox WHERE task_id=$1 AND id>$2 ORDER BY id`, taskID, afterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []TaskEventOutboxEvent
	for rows.Next() {
		var event TaskEventOutboxEvent
		if err := rows.Scan(&event.ID, &event.TaskID, &event.Kind, &event.Payload, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// PendingTaskEventMirrors lists event streams that are not yet checkpointed.
func (d *DB) PendingTaskEventMirrors() ([]TaskEventMirrorPending, error) {
	rows, err := d.Query(`SELECT o.task_id,count(*),min(o.created_at)
FROM task_event_outbox o LEFT JOIN task_event_mirror_checkpoints c ON c.task_id=o.task_id
WHERE o.id>COALESCE(c.last_event_id,0) GROUP BY o.task_id ORDER BY min(o.id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []TaskEventMirrorPending
	for rows.Next() {
		var item TaskEventMirrorPending
		if err := rows.Scan(&item.TaskID, &item.Count, &item.OldestAt); err != nil {
			return nil, err
		}
		pending = append(pending, item)
	}
	return pending, rows.Err()
}

// AdvanceTaskEventMirrorCheckpoint never moves a cursor backwards.
func (d *DB) AdvanceTaskEventMirrorCheckpoint(taskID, eventID int64) error {
	_, err := d.Exec(`INSERT INTO task_event_mirror_checkpoints(task_id,last_event_id) VALUES($1,$2)
ON CONFLICT(task_id) DO UPDATE SET last_event_id=GREATEST(task_event_mirror_checkpoints.last_event_id,EXCLUDED.last_event_id),updated_at=now()`, taskID, eventID)
	return err
}
