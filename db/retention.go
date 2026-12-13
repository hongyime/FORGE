package db

import (
	"context"
	"time"
)

// TransientRetention is the approved lifetime of transient operational
// history (server logs, guard audit, terminal notification history). The
// scheduled caller passes now.Add(-TransientRetention) as the cutoff.
const TransientRetention = 24 * time.Hour

// StaleDeliveryRetention is the explicit stale-work cutoff for pending or
// sending notification deliveries: they stay protected until this age even
// though terminal history purges at TransientRetention.
const StaleDeliveryRetention = 7 * 24 * time.Hour

type RetentionStats struct {
	ServerLogs             int64 `json:"server_logs"`
	GuardAudit             int64 `json:"guard_audit"`
	NotificationDeliveries int64 `json:"notification_deliveries"`
	NotificationEvents     int64 `json:"notification_events"`
	ChannelTombstones      int64 `json:"channel_tombstones"`
	AttemptDetailsScrubbed int64 `json:"attempt_details_scrubbed"`
	TaskPhasesScrubbed     int64 `json:"task_phases_scrubbed"`
}

// PurgeRetainedRecords removes one bounded batch of expired terminal history.
// Pending and sending deliveries are deliberately never eligible for deletion.
func (d *DB) PurgeRetainedRecords(ctx context.Context, before time.Time, limit int) (RetentionStats, error) {
	if limit <= 0 {
		limit = 1000
	}
	var out RetentionStats
	deleteBatch := func(query string, target *int64, args ...any) error {
		res, err := d.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		*target, _ = res.RowsAffected()
		return nil
	}
	// With the scheduled cutoff (now-TransientRetention) this resolves to
	// now-StaleDeliveryRetention: pending/sending work is deletable only
	// once it is stale, never merely because it is past transient age.
	stuckCutoff := before.Add(-(StaleDeliveryRetention - TransientRetention))
	if err := deleteBatch(`DELETE FROM server_logs WHERE id IN (SELECT id FROM server_logs WHERE created_at < $1 ORDER BY id LIMIT $2)`, &out.ServerLogs, before, limit); err != nil {
		return out, err
	}
	if err := deleteBatch(`DELETE FROM guard_audit_records WHERE id IN (SELECT id FROM guard_audit_records WHERE created_at < $1 ORDER BY id LIMIT $2)`, &out.GuardAudit, before, limit); err != nil {
		return out, err
	}
	if err := deleteBatch(`DELETE FROM notification_deliveries WHERE id IN (
SELECT id FROM notification_deliveries WHERE (created_at < $1 AND state NOT IN ($2,$3)) OR (created_at < $4) ORDER BY id LIMIT $5)`, &out.NotificationDeliveries, before, NotifyStatePending, NotifyStateSending, stuckCutoff, limit); err != nil {
		return out, err
	}
	if err := deleteBatch(`DELETE FROM notification_events WHERE id IN (
SELECT e.id FROM notification_events e WHERE e.created_at < $1 AND NOT EXISTS (
 SELECT 1 FROM notification_deliveries d WHERE d.event_id=e.id AND (d.state IN ($2,$3) AND d.created_at >= $4)) ORDER BY e.id LIMIT $5)`, &out.NotificationEvents, before, NotifyStatePending, NotifyStateSending, stuckCutoff, limit); err != nil {
		return out, err
	}
	if err := deleteBatch(`DELETE FROM notification_channels WHERE id IN (
SELECT c.id FROM notification_channels c WHERE c.deleted_at < $1 AND NOT EXISTS (
 SELECT 1 FROM notification_deliveries d WHERE d.channel_id=c.id AND (d.state IN ($2,$3) AND d.created_at >= $4)) ORDER BY c.id LIMIT $5)`, &out.ChannelTombstones, before, NotifyStatePending, NotifyStateSending, stuckCutoff, limit); err != nil {
		return out, err
	}
	// Compact reuse metadata is retained indefinitely; only raw detail is
	// scrubbed. Attempt rows keep task/iteration/phase/recipe/outcome/time.
	if err := deleteBatch(`UPDATE task_attempt_outcomes SET detail='' WHERE id IN (
SELECT id FROM task_attempt_outcomes WHERE created_at < $1 AND detail <> '' ORDER BY id LIMIT $2)`, &out.AttemptDetailsScrubbed, before, limit); err != nil {
		return out, err
	}
	// Terminal tasks only: a created, running, or paused task is never
	// scrubbed, however old its phase rows are.
	if err := deleteBatch(`UPDATE task_phases SET blocked_reason='', evidence='[]'::jsonb WHERE id IN (
SELECT p.id FROM task_phases p JOIN tasks t ON t.id = p.task_id
WHERE t.status IN ('done','failed','timeout') AND p.created_at < $1
AND (p.blocked_reason <> '' OR p.evidence <> '[]'::jsonb)
ORDER BY p.id LIMIT $2)`, &out.TaskPhasesScrubbed, before, limit); err != nil {
		return out, err
	}
	return out, nil
}
