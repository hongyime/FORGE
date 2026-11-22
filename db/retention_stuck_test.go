package db

import (
	"context"
	"testing"
	"time"

	"forge/notify"
)

func TestPurgeStuckNotificationDeliveries(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	// 15-day-old stuck delivery (exceeds 14-day stuck threshold)
	veryOld := time.Now().Add(-15 * 24 * time.Hour)

	channel := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	event := addTestEvent(t, d, notify.EventFindingCreated, 9301, notify.Snapshot{Severity: "high"})

	var deliveryID int64
	if err := d.QueryRow(`INSERT INTO notification_deliveries(event_id, channel_id, state, created_at)
VALUES($1,$2,$3,$4) RETURNING id`, event, channel.ID, NotifyStatePending, veryOld).Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE notification_events SET created_at=$2 WHERE id=$1`, event, veryOld); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteNotificationChannel(ctx, channel.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE notification_channels SET deleted_at=$2 WHERE id=$1`, channel.ID, veryOld); err != nil {
		t.Fatal(err)
	}

	stats, err := d.PurgeRetainedRecords(ctx, time.Now().Add(-RetentionDays*24*time.Hour), 100)
	if err != nil {
		t.Fatalf("PurgeRetainedRecords err: %v", err)
	}

	if stats.NotificationDeliveries != 1 {
		t.Fatalf("expected 1 stuck notification delivery purged, got %d", stats.NotificationDeliveries)
	}
	if stats.NotificationEvents != 1 {
		t.Fatalf("expected 1 parent notification event purged, got %d", stats.NotificationEvents)
	}
	if stats.ChannelTombstones != 1 {
		t.Fatalf("expected 1 channel tombstone purged, got %d", stats.ChannelTombstones)
	}

	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, deliveryID).Scan(&exists); err != nil || exists {
		t.Fatalf("stuck delivery %d still exists after purge: %v", deliveryID, err)
	}
}
