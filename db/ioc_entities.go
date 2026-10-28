package db

import (
	"encoding/json"
	"fmt"
	"time"
)

// IOCEntity is one canonicalized observable discovered inside a task: a domain,
// IP, URL, hash, TLS certificate, ASN, org, registrar, email or account.
type IOCEntity struct {
	ID         int64          `json:"id"`
	TaskID     int64          `json:"task_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Canonical  string         `json:"canonical"`
	RawValue   string         `json:"raw_value,omitempty"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
	Attrs      map[string]any `json:"attrs,omitempty"`
	Source     string         `json:"source,omitempty"`
	SourceRef  string         `json:"source_ref,omitempty"`
	Confidence float64        `json:"confidence"`
}

// IOCEntityInput is the upsert payload for UpsertIOCEntity.
type IOCEntityInput struct {
	TaskID     int64
	Type       string
	Value      string
	Canonical  string
	RawValue   string
	Attrs      map[string]any
	Source     string
	SourceRef  string
	Confidence float64
}

// RejectedPivot records an entity the graph deliberately did not expand, so the
// operator can see why a pivot stopped instead of silently missing a node.
type RejectedPivot struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	EntityType  string    `json:"entity_type"`
	EntityValue string    `json:"entity_value"`
	Reason      string    `json:"reason"`
	CreatedAt   time.Time `json:"created_at"`
}

// UpsertIOCEntity inserts or merges one entity. first_seen keeps the earliest
// observation, last_seen the latest, and attrs merge rather than overwrite, so a
// later probe never erases what an earlier one learned.
func (d *DB) UpsertIOCEntity(in IOCEntityInput) (int64, error) {
	if in.TaskID <= 0 {
		return 0, fmt.Errorf("ioc entity: task_id is required")
	}
	if in.Type == "" || in.Value == "" {
		return 0, fmt.Errorf("ioc entity: type and value are required")
	}
	attrs, err := json.Marshal(nonNilAttrs(in.Attrs))
	if err != nil {
		return 0, fmt.Errorf("ioc entity: marshal attrs: %w", err)
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO ioc_entities(task_id, type, value, canonical, raw_value, attrs, source, source_ref, confidence)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)
ON CONFLICT (task_id, type, value) DO UPDATE SET
    canonical  = CASE WHEN EXCLUDED.canonical <> '' THEN EXCLUDED.canonical ELSE ioc_entities.canonical END,
    raw_value  = CASE WHEN EXCLUDED.raw_value <> '' THEN EXCLUDED.raw_value ELSE ioc_entities.raw_value END,
    attrs      = ioc_entities.attrs || EXCLUDED.attrs,
    source     = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE ioc_entities.source END,
    source_ref = CASE WHEN EXCLUDED.source_ref <> '' THEN EXCLUDED.source_ref ELSE ioc_entities.source_ref END,
    confidence = GREATEST(ioc_entities.confidence, EXCLUDED.confidence),
    first_seen = LEAST(ioc_entities.first_seen, EXCLUDED.first_seen),
    last_seen  = GREATEST(ioc_entities.last_seen, EXCLUDED.last_seen)
RETURNING id`,
		in.TaskID, in.Type, in.Value, in.Canonical, in.RawValue, string(attrs),
		in.Source, in.SourceRef, in.Confidence).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("ioc entity upsert: %w", err)
	}
	return id, nil
}

// ListIOCEntities returns a task's entities, optionally filtered by type.
func (d *DB) ListIOCEntities(taskID int64, typ string, limit int) ([]*IOCEntity, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	q := `SELECT id, task_id, type, value, canonical, raw_value,
       first_seen, last_seen, attrs, source, source_ref, confidence
FROM ioc_entities WHERE task_id = $1`
	args := []any{taskID}
	if typ != "" {
		args = append(args, typ)
		q += fmt.Sprintf(` AND type = $%d`, len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY id LIMIT $%d`, len(args))

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*IOCEntity
	for rows.Next() {
		e := &IOCEntity{}
		var rawAttrs []byte
		if err := rows.Scan(
			&e.ID, &e.TaskID, &e.Type, &e.Value, &e.Canonical, &e.RawValue,
			&e.FirstSeen, &e.LastSeen, &rawAttrs, &e.Source, &e.SourceRef, &e.Confidence,
		); err != nil {
			return nil, err
		}
		if len(rawAttrs) > 0 {
			_ = json.Unmarshal(rawAttrs, &e.Attrs)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordRejectedPivot stores why an entity was not expanded. Repeating the same
// rejection updates the reason instead of adding a row.
func (d *DB) RecordRejectedPivot(taskID int64, typ, value, reason string) error {
	if taskID <= 0 || typ == "" || value == "" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO ioc_rejected_pivots(task_id, entity_type, entity_value, reason)
VALUES ($1, $2, $3, $4)
ON CONFLICT (task_id, entity_type, entity_value) DO UPDATE SET reason = EXCLUDED.reason`,
		taskID, typ, value, reason)
	if err != nil {
		return fmt.Errorf("rejected pivot: %w", err)
	}
	return nil
}

// ListRejectedPivots returns every recorded rejected pivot for a task.
func (d *DB) ListRejectedPivots(taskID int64) ([]*RejectedPivot, error) {
	rows, err := d.Query(`
SELECT id, task_id, entity_type, entity_value, reason, created_at
FROM ioc_rejected_pivots WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*RejectedPivot
	for rows.Next() {
		p := &RejectedPivot{}
		if err := rows.Scan(&p.ID, &p.TaskID, &p.EntityType, &p.EntityValue, &p.Reason, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func nonNilAttrs(attrs map[string]any) map[string]any {
	if attrs == nil {
		return map[string]any{}
	}
	return attrs
}
