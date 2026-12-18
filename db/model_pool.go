package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"forge/agent/cli"
)

// ModelPoolEntry is the non-secret state of one pooled model.
type ModelPoolEntry struct {
	Model               string    `json:"model"`
	State               string    `json:"state"`
	Priority            int       `json:"priority"`
	CooldownUntil       time.Time `json:"cooldown_until,omitempty"`
	LastErrorClass      string    `json:"last_error_class,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastUsedAt          time.Time `json:"last_used_at,omitempty"`
	Leased              bool      `json:"leased"`
}

// SeedModelPool syncs one instance's pool to models: rows for models no longer
// listed are dropped, new models start healthy. An empty list is a no-op so a
// failed catalog read never wipes state.
func (d *DB) SeedModelPool(ctx context.Context, instanceKey string, models []string) error {
	instanceKey = strings.TrimSpace(instanceKey)
	if instanceKey == "" {
		return errors.New("model pool: instance key is required")
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(models))
	for _, m := range models {
		if m = strings.TrimSpace(m); m != "" && !seen[m] {
			seen[m] = true
			clean = append(clean, m)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM provider_model_pool
WHERE instance_key=$1 AND NOT (model = ANY($2))
  AND (lease_expires_at IS NULL OR lease_expires_at <= now())
  AND (cooldown_until IS NULL OR cooldown_until <= now())`, instanceKey, clean); err != nil {
		return fmt.Errorf("model pool seed delete: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO provider_model_pool(instance_key, model)
SELECT $1, m FROM unnest($2::text[]) AS m ON CONFLICT DO NOTHING`, instanceKey, clean); err != nil {
		return fmt.Errorf("model pool seed insert: %w", err)
	}
	return tx.Commit()
}

// AcquireModel leases the best eligible model (priority, then least recently
// used) and bumps its fencing token in one statement. An expired lease is
// recovered by the next acquirer because only a live lease blocks selection.
func (d *DB) AcquireModel(ctx context.Context, instanceKey, owner string, lease time.Duration) (cli.ModelLease, bool, error) {
	instanceKey, owner = strings.TrimSpace(instanceKey), strings.TrimSpace(owner)
	if instanceKey == "" || owner == "" || lease <= 0 {
		return cli.ModelLease{}, false, errors.New("model pool: instance key, owner and lease are required")
	}
	var l cli.ModelLease
	err := d.QueryRowContext(ctx, `
UPDATE provider_model_pool p SET
  lease_owner = $2,
  lease_expires_at = $3,
  fencing_token = p.fencing_token + 1,
  last_used_at = now(),
  updated_at = now()
WHERE (p.instance_key, p.model) = (
  SELECT instance_key, model FROM provider_model_pool
  WHERE instance_key = $1
    AND (cooldown_until IS NULL OR cooldown_until <= now())
    AND (lease_expires_at IS NULL OR lease_expires_at <= now())
  ORDER BY priority ASC, last_used_at ASC NULLS FIRST, model ASC
  LIMIT 1
  FOR UPDATE SKIP LOCKED
)
RETURNING p.model, p.fencing_token, p.consecutive_failures`,
		instanceKey, owner, time.Now().Add(lease)).Scan(&l.Model, &l.Token, &l.Failures)
	if errors.Is(err, sql.ErrNoRows) {
		var exists bool
		if qerr := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM provider_model_pool WHERE instance_key=$1)`, instanceKey).Scan(&exists); qerr != nil {
			return cli.ModelLease{}, false, fmt.Errorf("model pool acquire: %w", qerr)
		}
		if exists {
			return cli.ModelLease{}, false, cli.ErrModelPoolExhausted
		}
		return cli.ModelLease{}, false, nil
	}
	if err != nil {
		return cli.ModelLease{}, false, fmt.Errorf("model pool acquire: %w", err)
	}
	l.InstanceKey, l.Owner = instanceKey, owner
	return l, true, nil
}

// ReleaseModel records the turn outcome under the lease's fencing token. A
// stale holder matches no row and changes nothing.
func (d *DB) ReleaseModel(ctx context.Context, lease cli.ModelLease, errorClass string, cooldown time.Duration) error {
	var until *time.Time
	if cooldown > 0 {
		t := time.Now().Add(cooldown)
		until = &t
	}
	_, err := d.ExecContext(ctx, `
UPDATE provider_model_pool SET
  lease_owner = '',
  lease_expires_at = NULL,
  consecutive_failures = CASE WHEN $4 = '' THEN 0 ELSE consecutive_failures + 1 END,
  last_error_class = $4,
  state = CASE WHEN $5::timestamptz IS NULL THEN 'healthy' ELSE 'cooling' END,
  cooldown_until = $5,
  updated_at = now()
WHERE instance_key = $1 AND model = $2 AND fencing_token = $3 AND lease_owner = $6`,
		lease.InstanceKey, lease.Model, lease.Token, errorClass, until, lease.Owner)
	if err != nil {
		return fmt.Errorf("model pool release: %w", err)
	}
	return nil
}

// ModelPool lists one instance's pool state for the status API.
func (d *DB) ModelPool(ctx context.Context, instanceKey string) ([]ModelPoolEntry, error) {
	rows, err := d.QueryContext(ctx, `SELECT model, state, priority, cooldown_until, last_error_class, consecutive_failures, last_used_at,
(lease_expires_at IS NOT NULL AND lease_expires_at > now())
FROM provider_model_pool WHERE instance_key = $1 ORDER BY priority, model`, instanceKey)
	if err != nil {
		return nil, fmt.Errorf("model pool list: %w", err)
	}
	defer rows.Close()
	var out []ModelPoolEntry
	for rows.Next() {
		var e ModelPoolEntry
		var cooldown, used sql.NullTime
		if err := rows.Scan(&e.Model, &e.State, &e.Priority, &cooldown, &e.LastErrorClass, &e.ConsecutiveFailures, &used, &e.Leased); err != nil {
			return nil, fmt.Errorf("model pool scan: %w", err)
		}
		e.CooldownUntil, e.LastUsedAt = cooldown.Time, used.Time
		out = append(out, e)
	}
	return out, rows.Err()
}
