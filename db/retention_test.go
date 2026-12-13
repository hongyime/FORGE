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
	// 48h: past the 24h transient cutoff, well inside the 7-day stale
	// cutoff that still protects pending/sending deliveries.
	old := time.Now().Add(-48 * time.Hour)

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

	stats, err := d.PurgeRetainedRecords(ctx, time.Now().Add(-TransientRetention), 100)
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

// The 24-hour transient contract: rows at 23h survive, rows at 25h are
// purged, and a 25h-old pending delivery (with its event and deleted
// channel) survives because pending work is protected until the explicit
// 7-day stale cutoff.
func TestPurgeRetainedRecordsTransientBoundary(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	now := time.Now()
	h23 := now.Add(-23 * time.Hour)
	h25 := now.Add(-25 * time.Hour)

	exists := func(query string, id int64) bool {
		t.Helper()
		var ok bool
		if err := d.QueryRow(query, id).Scan(&ok); err != nil {
			t.Fatalf("exists(%d): %v", id, err)
		}
		return ok
	}
	insertLog := func(ts time.Time) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO server_logs(created_at, level, tag, text) VALUES($1,'info','retention-boundary','x') RETURNING id`, ts).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM server_logs WHERE id=$1`, id) })
		return id
	}
	insertGuard := func(ts time.Time) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO guard_audit_records(task_id,tool,action,created_at) VALUES(9200,'Bash','allow',$1) RETURNING id`, ts).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM guard_audit_records WHERE id=$1`, id) })
		return id
	}
	log23, log25 := insertLog(h23), insertLog(h25)
	guard23, guard25 := insertGuard(h23), insertGuard(h25)

	channelOld := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	channelYoung := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	channelPending := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	eventOld := addTestEvent(t, d, notify.EventFindingCreated, 9211, notify.Snapshot{Severity: "high"})
	eventYoung := addTestEvent(t, d, notify.EventFindingCreated, 9212, notify.Snapshot{Severity: "high"})
	eventPending := addTestEvent(t, d, notify.EventFindingCreated, 9213, notify.Snapshot{Severity: "high"})
	insertDelivery := func(eventID, channelID int64, state string, ts time.Time) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO notification_deliveries(event_id, channel_id, state, created_at) VALUES($1,$2,$3,$4) RETURNING id`, eventID, channelID, state, ts).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM notification_deliveries WHERE id=$1`, id) })
		return id
	}
	deliveryOld := insertDelivery(eventOld, channelOld.ID, NotifyStateSent, h25)
	deliveryYoung := insertDelivery(eventYoung, channelYoung.ID, NotifyStateSent, h23)
	deliveryPending := insertDelivery(eventPending, channelPending.ID, NotifyStatePending, h25)
	for _, pair := range []struct {
		id int64
		ts time.Time
	}{{eventOld, h25}, {eventYoung, h23}, {eventPending, h25}} {
		if _, err := d.Exec(`UPDATE notification_events SET created_at=$2 WHERE id=$1`, pair.id, pair.ts); err != nil {
			t.Fatal(err)
		}
	}
	for _, ch := range []struct {
		id int64
		ts time.Time
	}{{channelOld.ID, h25}, {channelYoung.ID, h23}, {channelPending.ID, h25}} {
		if err := d.DeleteNotificationChannel(ctx, ch.id); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE notification_channels SET deleted_at=$2 WHERE id=$1`, ch.id, ch.ts); err != nil {
			t.Fatal(err)
		}
	}

	stats, err := d.PurgeRetainedRecords(ctx, now.Add(-TransientRetention), 100)
	if err != nil {
		t.Fatal(err)
	}
	if stats.NotificationDeliveries != 1 || stats.NotificationEvents != 1 || stats.ChannelTombstones != 1 {
		t.Fatalf("notification purge stats = %#v, want exactly 1/1/1", stats)
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM server_logs WHERE id=$1)`, log23) || exists(`SELECT EXISTS(SELECT 1 FROM server_logs WHERE id=$1)`, log25) {
		t.Fatal("server_logs 23h/25h boundary violated")
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM guard_audit_records WHERE id=$1)`, guard23) || exists(`SELECT EXISTS(SELECT 1 FROM guard_audit_records WHERE id=$1)`, guard25) {
		t.Fatal("guard_audit_records 23h/25h boundary violated")
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, deliveryYoung) || exists(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, deliveryOld) {
		t.Fatal("terminal delivery 23h/25h boundary violated")
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE id=$1)`, deliveryPending) {
		t.Fatal("25h pending delivery was purged before the stale cutoff")
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, eventYoung) || exists(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, eventOld) || !exists(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, eventPending) {
		t.Fatal("notification event 23h/25h/pending boundary violated")
	}
	if !exists(`SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id=$1)`, channelYoung.ID) || exists(`SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id=$1)`, channelOld.ID) || !exists(`SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id=$1)`, channelPending.ID) {
		t.Fatal("channel tombstone 23h/25h/pending boundary violated")
	}
}
