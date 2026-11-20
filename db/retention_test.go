package db

import (
	"context"
	"testing"
	"time"

	"forge/notify"
)

func TestPurgeRetainedRecordsPreservesActiveNotificationHistory(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	old := time.Now().Add(-8 * 24 * time.Hour)

	terminalChannel := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	pendingChannel := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	sendingChannel := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	terminalEvent := addTestEvent(t, d, notify.EventFindingCreated, 9201, notify.Snapshot{Severity: "high"})
	pendingEvent := addTestEvent(t, d, notify.EventFindingCreated, 9202, notify.Snapshot{Severity: "high"})
	sendingEvent := addTestEvent(t, d, notify.EventFindingCreated, 9203, notify.Snapshot{Severity: "high"})

	insertDelivery := func(eventID, channelID int64, state string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO notification_deliveries(event_id, channel_id, state, created_at)
VALUES($1,$2,$3,$4) RETURNING id`, eventID, channelID, state, old).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	terminalDelivery := insertDelivery(terminalEvent, terminalChannel.ID, NotifyStateSent)
	pendingDelivery := insertDelivery(pendingEvent, pendingChannel.ID, NotifyStatePending)
	sendingDelivery := insertDelivery(sendingEvent, sendingChannel.ID, NotifyStateSending)
	if _, err := d.Exec(`UPDATE notification_events SET created_at=$2 WHERE id IN ($1,$3,$4)`, terminalEvent, old, pendingEvent, sendingEvent); err != nil {
		t.Fatal(err)
	}
	for _, channelID := range []int64{terminalChannel.ID, pendingChannel.ID, sendingChannel.ID} {
		if err := d.DeleteNotificationChannel(ctx, channelID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE notification_channels SET deleted_at=$2 WHERE id IN ($1,$3,$4)`, terminalChannel.ID, old, pendingChannel.ID, sendingChannel.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO server_logs(created_at, level, tag, text) VALUES($1,'info','retention','old log')`, old); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertGuardAudit(ctx, 9200, GuardAuditRecord{TS: old.Unix(), Tool: "Bash", Action: "allow"}); err != nil {
		t.Fatal(err)
	}

	stats, err := d.PurgeRetainedRecords(ctx, time.Now().Add(-RetentionDays*24*time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if stats.ServerLogs != 1 || stats.GuardAudit != 1 || stats.NotificationDeliveries != 1 || stats.NotificationEvents != 1 || stats.ChannelTombstones != 1 {
		t.Fatalf("purge stats = %#v", stats)
	}
	for _, id := range []int64{terminalDelivery} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, id).Scan(&exists); err != nil || exists {
			t.Fatalf("terminal delivery %d survived retention: %v", id, err)
		}
	}
	for _, id := range []int64{terminalEvent} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, id).Scan(&exists); err != nil || exists {
			t.Fatalf("terminal event %d survived retention: %v", id, err)
		}
	}
	for _, id := range []int64{terminalChannel.ID} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id=$1)`, id).Scan(&exists); err != nil || exists {
			t.Fatalf("terminal channel %d survived retention: %v", id, err)
		}
	}
	for _, id := range []int64{pendingDelivery, sendingDelivery} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, id).Scan(&exists); err != nil || !exists {
			t.Fatalf("active delivery %d was removed: %v", id, err)
		}
	}
	for _, id := range []int64{pendingEvent, sendingEvent} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, id).Scan(&exists); err != nil || !exists {
			t.Fatalf("active event %d was removed: %v", id, err)
		}
	}
	for _, id := range []int64{pendingChannel.ID, sendingChannel.ID} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id=$1)`, id).Scan(&exists); err != nil || !exists {
			t.Fatalf("active channel %d was removed: %v", id, err)
		}
	}
}
