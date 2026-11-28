package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"forge/notify"
)

func notifyTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func newTestChannel(t *testing.T, d *DB, kind, mode string, filter string) *NotificationChannel {
	t.Helper()
	if filter == "" {
		filter = `{}`
	}
	ch := &NotificationChannel{
		Name:       "\u6D4B\u8BD5\u6E20\u9053-" + t.Name(),
		Kind:       kind,
		Mode:       mode,
		Config:     json.RawMessage(`{"webhook":"https://example.com/hook"}`),
		Filter:     json.RawMessage(filter),
		RatePerMin: 100,
	}
	id, err := d.SaveNotificationChannel(context.Background(), ch)
	if err != nil {
		t.Fatalf("\u5EFA\u6E20\u9053\u5931\u8D25: %v", err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) })
	ch.ID = id
	return ch
}

func addTestEvent(t *testing.T, d *DB, kind string, findingID int64, snap notify.Snapshot) int64 {
	t.Helper()
	snap.Kind = kind
	snap.FindingID = findingID
	id, err := d.AddNotificationEvent(context.Background(), kind, findingID, snap)
	if err != nil {
		t.Fatalf("\u5199\u4E8B\u4EF6\u5931\u8D25: %v", err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE id=$1`, id) })
	return id
}

func TestNotificationAssetNamesResolvesAndPreservesOrder(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	insertAsset := func(query, value string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(query, value).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	domID := insertAsset(`INSERT INTO assets(type, domain) VALUES('subdomain',$1) RETURNING id`, "a.example.com")
	ipID := insertAsset(`INSERT INTO assets(type, ip) VALUES('ip',$1) RETURNING id`, "10.1.2.3")
	svcID := insertAsset(`INSERT INTO assets(type, url) VALUES('service',$1) RETURNING id`, "https://a.example.com/admin")
	t.Cleanup(func() {
		d.Exec(`DELETE FROM assets WHERE id IN ($1,$2,$3)`, domID, ipID, svcID)
	})

	got, err := d.NotificationAssetNames(ctx, []int64{svcID, 999999999, domID, ipID, svcID})
	if err != nil {
		t.Fatalf("\u89E3\u6790\u8D44\u4EA7\u540D\u5931\u8D25: %v", err)
	}
	want := []string{"https://a.example.com/admin", "a.example.com", "10.1.2.3"}
	if len(got) != len(want) {
		t.Fatalf("\u8D44\u4EA7\u540D\u6570\u91CF\u4E0D\u7B26,\u671F\u671B %v \u5F97\u5230 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("\u987A\u5E8F/\u53D6\u503C\u4E0D\u7B26,\u671F\u671B %v \u5F97\u5230 %v", want, got)
		}
	}
}

//

//

func TestRecordNotificationEventTxUnwindsOnFailure(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	if _, err := d.Exec(`ALTER TABLE notification_events DROP CONSTRAINT IF EXISTS notify_test_never`); err != nil {
		t.Fatal(err)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // \u64A4\u9500\u4E34\u65F6\u7EA6\u675F,\u89C1\u51FD\u6570\u6CE8\u91CA

	if _, err := tx.ExecContext(ctx, `ALTER TABLE notification_events ADD CONSTRAINT notify_test_never CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("\u52A0\u4E34\u65F6\u7EA6\u675F\u5931\u8D25: %v", err)
	}
	if RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, 1, notify.Snapshot{Severity: "high"}) {
		t.Fatal("\u5728\u5FC5\u7136\u5931\u8D25\u7684\u7EA6\u675F\u4E0B\u4ECD\u62A5\u544A\u5199\u5165\u6210\u529F")
	}

	var one int
	if err := tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		t.Fatalf("\u4E8B\u52A1\u5DF2\u88AB\u6C61\u67D3(\u4FDD\u5B58\u70B9\u672A\u751F\u6548): %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("\u56DE\u6EDA\u5931\u8D25: %v", err)
	}

	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='notify_test_never')`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("\u4E34\u65F6\u7EA6\u675F\u672A\u88AB\u56DE\u6EDA\u64A4\u9500,\u4F1A\u6C61\u67D3\u540E\u7EED\u7528\u4F8B")
	}
}

func TestFanOutRoutesEventsByFilter(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	all := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	onlyCritical := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"min_severity":"critical"}`)
	sqlOnly := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"vulnclass_include":["SQL"]}`)

	highSQL := addTestEvent(t, d, notify.EventFindingCreated, 1001, notify.Snapshot{Severity: "high", VulnClass: "SQL\u6CE8\u5165"})
	lowXSS := addTestEvent(t, d, notify.EventFindingCreated, 1002, notify.Snapshot{Severity: "low", VulnClass: "XSS"})
	criticalXSS := addTestEvent(t, d, notify.EventFindingCreated, 1003, notify.Snapshot{Severity: "critical", VulnClass: "XSS"})

	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatalf("\u5206\u6D3E\u5931\u8D25: %v", err)
	}

	cases := []struct {
		name    string
		eventID int64
		channel int64
		want    bool
	}{
		{"\u5168\u6536\u6E20\u9053\u6536\u5230 high", highSQL, all.ID, true},
		{"\u5168\u6536\u6E20\u9053\u6536\u5230 low", lowXSS, all.ID, true},
		{"\u4EC5\u4E25\u91CD\u6E20\u9053\u8DF3\u8FC7 high", highSQL, onlyCritical.ID, false},
		{"\u4EC5\u4E25\u91CD\u6E20\u9053\u6536\u5230 critical", criticalXSS, onlyCritical.ID, true},
		{"\u4EC5SQL\u6E20\u9053\u6536\u5230 SQL", highSQL, sqlOnly.ID, true},
		{"\u4EC5SQL\u6E20\u9053\u8DF3\u8FC7 XSS", lowXSS, sqlOnly.ID, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var exists bool
			if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE event_id=$1 AND channel_id=$2)`,
				tc.eventID, tc.channel).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists != tc.want {
				t.Fatalf("\u6295\u9012\u662F\u5426\u5B58\u5728: \u671F\u671B %v \u5F97\u5230 %v", tc.want, exists)
			}
		})
	}

	events, deliveries, err := d.FanOutPendingEvents(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if events != 0 || deliveries != 0 {
		t.Fatalf("\u5DF2\u5206\u6D3E\u7684\u4E8B\u4EF6\u4E0D\u5E94\u88AB\u518D\u6B21\u5904\u7406,\u5F97\u5230 events=%d deliveries=%d", events, deliveries)
	}
}

func TestFanOutMarksEventsWithNoMatchingChannel(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	pick := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"vulnclass_include":["\u7EDD\u4E0D\u5339\u914D\u7684\u7C7B\u578B"]}`)
	_ = pick

	ev := addTestEvent(t, d, notify.EventFindingCreated, 2001, notify.Snapshot{Severity: "high", VulnClass: "XSS"})
	_, deliveries, err := d.FanOutPendingEvents(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if deliveries != 0 {
		t.Fatalf("\u4E0D\u8BE5\u4EA7\u751F\u6295\u9012,\u5F97\u5230 %d", deliveries)
	}
	var fanned bool
	if err := d.QueryRowContext(ctx, `SELECT fanned_out FROM notification_events WHERE id=$1`, ev).Scan(&fanned); err != nil {
		t.Fatal(err)
	}
	if !fanned {
		t.Fatal("\u672A\u547D\u4E2D\u6E20\u9053\u7684\u4E8B\u4EF6\u4E5F\u5FC5\u987B\u6807\u8BB0\u4E3A\u5DF2\u5206\u6D3E,\u5426\u5219\u4F1A\u88AB\u65E0\u9650\u91CD\u626B")
	}
}

func TestClaimRealtimeDeliveriesHonorsLeaseAndMode(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	realtime := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	digest := newTestChannel(t, d, notify.KindDingTalk, NotifyModeDigest, `{}`)

	addTestEvent(t, d, notify.EventFindingCreated, 3001, notify.Snapshot{Severity: "high", VulnClass: "XSS"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	got, err := d.ClaimRealtimeDeliveries(ctx, realtime.ID, 10, time.Minute)
	if err != nil {
		t.Fatalf("\u9886\u53D6\u5931\u8D25: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("\u5E94\u9886\u5230 1 \u6761,\u5F97\u5230 %d", len(got))
	}
	if got[0].State != NotifyStateSending || got[0].Attempts != 1 {
		t.Fatalf("\u9886\u53D6\u540E\u5E94\u4E3A sending \u4E14 attempts=1,\u5F97\u5230 state=%s attempts=%d", got[0].State, got[0].Attempts)
	}

	if got[0].Channel == nil || len(got[0].Channel.Config) == 0 {
		t.Fatal("\u9886\u53D6\u7ED3\u679C\u7F3A\u5C11\u6E20\u9053\u914D\u7F6E,\u6E32\u67D3\u4F1A\u5931\u8D25")
	}
	if got[0].FindingID != 3001 {
		t.Fatalf("finding id \u672A\u4ECE\u4E8B\u4EF6\u5E26\u51FA,\u5F97\u5230 %d", got[0].FindingID)
	}

	again, err := d.ClaimRealtimeDeliveries(ctx, realtime.ID, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("\u79DF\u7EA6\u671F\u5185\u4E0D\u5E94\u91CD\u590D\u9886\u53D6,\u5F97\u5230 %d \u6761", len(again))
	}

	left, err := d.ClaimRealtimeDeliveries(ctx, digest.ID, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("\u5B9E\u65F6\u9886\u53D6\u4E0D\u5E94\u62FF\u5230 digest \u6E20\u9053\u7684\u6295\u9012,\u5F97\u5230 %d \u6761", len(left))
	}
}

func TestClaimExpiredLeaseRecovers(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 4001, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	first, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute)
	if err != nil || len(first) != 1 {
		t.Fatalf("\u9996\u6B21\u9886\u53D6\u5931\u8D25: %v (%d \u6761)", err, len(first))
	}

	if _, err := d.Exec(`UPDATE notification_deliveries SET next_attempt_at = now() - interval '1 minute' WHERE id=$1`, first[0].ID); err != nil {
		t.Fatal(err)
	}
	second, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 {
		t.Fatalf("\u79DF\u7EA6\u8FC7\u671F\u7684 sending \u884C\u5E94\u53EF\u88AB\u91CD\u65B0\u9886\u53D6,\u5F97\u5230 %d \u6761", len(second))
	}
	if second[0].Attempts != 2 {
		t.Fatalf("\u91CD\u65B0\u9886\u53D6\u5E94\u7D2F\u52A0\u5C1D\u8BD5\u6B21\u6570,\u5F97\u5230 %d", second[0].Attempts)
	}
}

func TestClaimSkipsDisabledChannel(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 5001, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	if err := d.SetNotificationChannelEnabled(ctx, ch.ID, false); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM notification_deliveries WHERE channel_id=$1`, ch.ID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != NotifyStateSkipped {
		t.Fatalf("\u505C\u7528\u6E20\u9053\u7684\u5B58\u91CF\u5F85\u53D1\u6295\u9012\u5E94\u88AB\u6807\u8BB0\u4E3A skipped,\u5F97\u5230 %s", state)
	}
	got, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("\u5DF2\u505C\u7528\u6E20\u9053\u4E0D\u5E94\u80FD\u88AB\u9886\u53D6,\u5F97\u5230 %d \u6761", len(got))
	}
}

func TestRetryNotificationDeliveryRejectsDisabledAndDeletedChannels(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 5011, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	var deliveryID int64
	if err := d.QueryRow(`SELECT id FROM notification_deliveries WHERE channel_id=$1`, ch.ID).Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetNotificationChannelEnabled(ctx, ch.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.RetryNotificationDelivery(ctx, deliveryID); !errors.Is(err, ErrNotificationChannelDisabled) {
		t.Fatalf("retry disabled channel error = %v, want %v", err, ErrNotificationChannelDisabled)
	}
	if err := d.DeleteNotificationChannel(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RetryNotificationDelivery(ctx, deliveryID); !errors.Is(err, ErrNotificationChannelNotFound) {
		t.Fatalf("retry deleted channel error = %v, want %v", err, ErrNotificationChannelNotFound)
	}
}

func TestDigestBatchDueAndStableBatchID(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeDigest, `{}`)
	for i := 0; i < 3; i++ {
		addTestEvent(t, d, notify.EventFindingCreated, int64(6000+i), notify.Snapshot{Severity: "high"})
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	due, err := d.DigestBatchDue(ctx, ch.ID, 30*time.Minute)
	if err != nil {
		t.Fatalf("\u5224\u65AD\u6279\u6B21\u5230\u671F\u5931\u8D25: %v", err)
	}
	if due {
		t.Fatal("\u521A\u5EFA\u7ACB\u7684\u6279\u6B21\u4E0D\u5E94\u7ACB\u5373\u5230\u671F")
	}

	if _, err := d.Exec(`UPDATE notification_deliveries SET created_at = now() - interval '40 minutes' WHERE channel_id=$1`, ch.ID); err != nil {
		t.Fatal(err)
	}
	due, err = d.DigestBatchDue(ctx, ch.ID, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !due {
		t.Fatal("\u8D85\u8FC7\u5468\u671F\u7684\u6279\u6B21\u5E94\u5224\u5B9A\u4E3A\u5230\u671F")
	}

	batch, err := d.ClaimDigestBatch(ctx, ch.ID, MaxDigestBatchSize, time.Minute)
	if err != nil {
		t.Fatalf("\u9886\u53D6\u6C47\u603B\u6279\u6B21\u5931\u8D25: %v", err)
	}
	if len(batch) != 3 {
		t.Fatalf("\u6C47\u603B\u5E94\u4E00\u6B21\u9886\u8D70\u5168\u90E8 3 \u6761,\u5F97\u5230 %d \u6761", len(batch))
	}
	if batch[0].BatchID == nil {
		t.Fatal("\u6C47\u603B\u6279\u6B21\u5FC5\u987B\u5199 batch_id,\u5426\u5219\u5386\u53F2\u91CC\u770B\u4E0D\u51FA\u8FD9\u51E0\u6761\u662F\u4E00\u8D77\u53D1\u7684")
	}
	firstBatchID := *batch[0].BatchID
	for _, dl := range batch {
		if dl.BatchID == nil || *dl.BatchID != firstBatchID {
			t.Fatalf("\u540C\u4E00\u6279\u6B21\u5E94\u5171\u4EAB batch_id,\u5F97\u5230 %v vs %d", dl.BatchID, firstBatchID)
		}
	}

	//

	allIDs := make([]int64, 0, len(batch))
	for _, dl := range batch {
		allIDs = append(allIDs, dl.ID)
	}
	if err := d.RescheduleDeliveries(ctx, allIDs, time.Second, "\u6A21\u62DF\u5931\u8D25"); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE notification_deliveries SET next_attempt_at = now() - interval '1 minute' WHERE channel_id=$1`, ch.ID); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := d.ClaimDigestBatch(ctx, ch.ID, MaxDigestBatchSize, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(reclaimed) != 3 {
		t.Fatalf("\u91CD\u9886\u5E94\u62FF\u5230\u5168\u90E8 3 \u6761,\u5F97\u5230 %d", len(reclaimed))
	}
	if reclaimed[0].BatchID == nil || *reclaimed[0].BatchID != firstBatchID {
		t.Fatalf("\u91CD\u8BD5\u540E batch_id \u5E94\u4FDD\u6301\u539F\u503C %d,\u5F97\u5230 %v", firstBatchID, reclaimed[0].BatchID)
	}
}

func TestDeliveryStateTransitions(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 7001, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	got, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute)
	if err != nil || len(got) != 1 {
		t.Fatalf("\u9886\u53D6\u5931\u8D25: %v (%d)", err, len(got))
	}
	id := got[0].ID

	if err := d.RescheduleDeliveries(ctx, []int64{id}, time.Second, "\u7F51\u7EDC\u6296\u52A8"); err != nil {
		t.Fatal(err)
	}
	var state, lastErr string
	if err := d.QueryRow(`SELECT state, last_error FROM notification_deliveries WHERE id=$1`, id).Scan(&state, &lastErr); err != nil {
		t.Fatal(err)
	}
	if state != NotifyStatePending || lastErr != "\u7F51\u7EDC\u6296\u52A8" {
		t.Fatalf("\u91CD\u6392\u540E\u5E94\u4E3A pending \u5E76\u8BB0\u5F55\u539F\u56E0,\u5F97\u5230 state=%s err=%q", state, lastErr)
	}

	if err := d.FailDeliveries(ctx, []int64{id}, "\u91CD\u8BD5\u8017\u5C3D"); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT state FROM notification_deliveries WHERE id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != NotifyStateFailed {
		t.Fatalf("\u5E94\u4E3A failed,\u5F97\u5230 %s", state)
	}

	if err := d.RetryNotificationDelivery(ctx, id); err != nil {
		t.Fatalf("\u91CD\u53D1\u5931\u8D25: %v", err)
	}
	var attempts int
	var next time.Time
	if err := d.QueryRow(`SELECT state, attempts, next_attempt_at FROM notification_deliveries WHERE id=$1`, id).Scan(&state, &attempts, &next); err != nil {
		t.Fatal(err)
	}
	if state != NotifyStatePending || attempts != 0 {
		t.Fatalf("\u91CD\u53D1\u540E\u5E94\u4E3A pending \u4E14 attempts=0,\u5F97\u5230 state=%s attempts=%d", state, attempts)
	}
	if next.After(time.Now().Add(time.Second)) {
		t.Fatal("\u91CD\u53D1\u5E94\u7ACB\u5373\u53EF\u9886")
	}

	if err := d.MarkDeliveriesSent(ctx, []int64{id}); err != nil {
		t.Fatal(err)
	}
	if err := d.RetryNotificationDelivery(ctx, id); err == nil {
		t.Fatal("\u5DF2\u9001\u8FBE\u7684\u6295\u9012\u4E0D\u8BE5\u5141\u8BB8\u91CD\u53D1")
	}
}

func TestListNotificationDeliveriesPagingAndFilter(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	for i := 0; i < 5; i++ {
		addTestEvent(t, d, notify.EventFindingCreated, int64(8000+i), notify.Snapshot{Severity: "high", Name: "\u5206\u9875\u6D4B\u8BD5"})
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimRealtimeDeliveries(ctx, ch.ID, 10, time.Minute); err != nil {
		t.Fatal(err)
	}

	page1, total, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: ch.ID, State: NotifyStateSending}, 1, 2)
	if err != nil {
		t.Fatalf("\u67E5\u8BE2\u5931\u8D25: %v", err)
	}
	if total != 5 {
		t.Fatalf("\u603B\u6570\u5E94\u4E3A 5,\u5F97\u5230 %d", total)
	}
	if len(page1) != 2 {
		t.Fatalf("\u6BCF\u9875 2 \u6761,\u5F97\u5230 %d", len(page1))
	}

	page2, _, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: ch.ID, State: NotifyStateSending}, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || page2[0].ID >= page1[0].ID {
		t.Fatalf("\u5206\u9875\u987A\u5E8F\u5E94\u4E3A\u65B0\u7684\u5728\u524D,\u5F97\u5230 page1[0]=%d page2[0]=%d", page1[0].ID, page2[0].ID)
	}

	if page1[0].ChannelName == "" || page1[0].FindingID == 0 {
		t.Fatalf("\u5386\u53F2\u9879\u7F3A\u5C11\u5C55\u793A\u5B57\u6BB5: %+v", page1[0])
	}

	pending, totalPending, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: ch.ID, State: NotifyStatePending}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if totalPending != 0 || len(pending) != 0 {
		t.Fatalf("\u4E0D\u8BE5\u6709 pending \u6295\u9012,\u5F97\u5230 %d \u6761 (total=%d)", len(pending), totalPending)
	}
}

func TestSetFindingStatusWithNotifyOnlyEmitsOnRealChange(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	tk, err := d.CreateTask("\u901A\u77E5\u72B6\u6001\u53D8\u66F4\u6D4B\u8BD5", "\u76EE\u6807", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "finding-status-notify.example", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	f, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "SQL\u6CE8\u5165", Name: "\u72B6\u6001\u53D8\u66F4\u7528\u4F8B",
		Severity: "high", Summary: "\u6458\u8981", Evidence: "notification fixture", AssetIDs: []int64{assetID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, f.FindingID) })

	var base int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1`, f.FindingID).Scan(&base); err != nil {
		t.Fatal(err)
	}
	if base < 1 {
		t.Fatal("\u6F0F\u6D1E\u843D\u5E93\u5E94\u5728\u540C\u4E00\u4E8B\u52A1\u91CC\u767B\u8BB0\u4E00\u6761\u63A8\u9001\u4E8B\u4EF6")
	}

	from, found, notified, err := d.SetFindingStatusWithNotify(ctx, f.FindingID, "pending")
	if err != nil || !found {
		t.Fatalf("\u72B6\u6001\u8BBE\u7F6E\u5931\u8D25: found=%v err=%v", found, err)
	}
	if notified {
		t.Fatal("\u72B6\u6001\u672A\u53D8\u5316\u65F6\u4E0D\u5E94\u767B\u8BB0\u63A8\u9001\u4E8B\u4EF6")
	}
	if from != "pending" {
		t.Fatalf("\u5E94\u8FD4\u56DE\u53D8\u66F4\u524D\u72B6\u6001 pending,\u5F97\u5230 %q", from)
	}

	from, found, notified, err = d.SetFindingStatusWithNotify(ctx, f.FindingID, "fixed")
	if err != nil || !found {
		t.Fatalf("\u72B6\u6001\u8BBE\u7F6E\u5931\u8D25: found=%v err=%v", found, err)
	}
	if !notified {
		t.Fatal("\u72B6\u6001\u5B9E\u9645\u53D8\u66F4\u65F6\u5E94\u767B\u8BB0\u63A8\u9001\u4E8B\u4EF6")
	}
	if from != "pending" {
		t.Fatalf("from \u5E94\u4E3A pending,\u5F97\u5230 %q", from)
	}
	var snapshot []byte
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2`,
		f.FindingID, notify.EventFindingStatusChanged).Scan(&snapshot); err != nil {
		t.Fatalf("\u672A\u627E\u5230\u72B6\u6001\u53D8\u66F4\u4E8B\u4EF6: %v", err)
	}
	var snap notify.Snapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.FromStatus != "pending" || snap.ToStatus != "fixed" {
		t.Fatalf("\u5FEB\u7167\u91CC\u7684\u72B6\u6001\u6D41\u8F6C\u4E0D\u5BF9: %s -> %s", snap.FromStatus, snap.ToStatus)
	}

	if snap.VulnClass != "SQL\u6CE8\u5165" || snap.Severity != "high" || snap.Name != "\u72B6\u6001\u53D8\u66F4\u7528\u4F8B" {
		t.Fatalf("\u5FEB\u7167\u7F3A\u5C11\u6E32\u67D3\u5B57\u6BB5: %+v", snap)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, f.FindingID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "fixed" {
		t.Fatalf("\u72B6\u6001\u5E94\u5DF2\u66F4\u65B0\u4E3A fixed,\u5F97\u5230 %s", status)
	}

	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, 999999999, "fixed"); err != nil || found {
		t.Fatalf("\u4E0D\u5B58\u5728\u7684\u6F0F\u6D1E\u5E94\u8FD4\u56DE found=false \u4E14\u65E0\u9519,\u5F97\u5230 found=%v err=%v", found, err)
	}
}

func TestNotificationStatsSnapshot(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	addTestEvent(t, d, notify.EventFindingCreated, 9001, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	stats, err := d.NotificationStatsSnapshot(ctx)
	if err != nil {
		t.Fatalf("\u7EDF\u8BA1\u5931\u8D25: %v", err)
	}
	if stats.Channels < 1 || stats.ChannelsOn < 1 {
		t.Fatalf("\u6E20\u9053\u8BA1\u6570\u4E0D\u5BF9: %+v", stats)
	}
	if stats.Pending < 1 {
		t.Fatalf("\u5E94\u7EDF\u8BA1\u5230\u5F85\u53D1\u6295\u9012: %+v", stats)
	}

	if stats.BacklogAgeMS < 0 || stats.BacklogAgeMS > int64(time.Hour/time.Millisecond) {
		t.Fatalf("\u79EF\u538B\u5E74\u9F84\u4E0D\u5408\u6CD5: %d ms", stats.BacklogAgeMS)
	}
	_ = ch
}

func TestNotificationChannelCRUDRoundTrip(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	ch := &NotificationChannel{
		Name:       "CRUD \u5F80\u8FD4",
		Kind:       notify.KindEmail,
		Mode:       NotifyModeDigest,
		Config:     json.RawMessage(`{"host":"smtp.example.com","port":587,"from":"a@b.c","to":["x@y.z"]}`),
		Filter:     json.RawMessage(`{"min_severity":"medium","on_status_change":true}`),
		RatePerMin: 42,
	}
	id, err := d.SaveNotificationChannel(ctx, ch)
	if err != nil {
		t.Fatalf("\u65B0\u5EFA\u5931\u8D25: %v", err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) })

	got, err := d.NotificationChannelByID(ctx, id)
	if err != nil {
		t.Fatalf("\u8BFB\u53D6\u5931\u8D25: %v", err)
	}
	if got.Mode != NotifyModeDigest || got.RatePerMin != 42 || got.Name != "CRUD \u5F80\u8FD4" {
		t.Fatalf("\u5F80\u8FD4\u5B57\u6BB5\u4E0D\u4E00\u81F4: %+v", got)
	}
	if !got.IsEnabled() {
		t.Fatal("\u9ED8\u8BA4\u5E94\u4E3A\u542F\u7528")
	}
	var cfg map[string]any
	if err := json.Unmarshal(got.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["host"] != "smtp.example.com" {
		t.Fatalf("\u914D\u7F6E\u672A\u6B63\u786E\u843D\u5E93: %v", cfg)
	}
	var filter notify.Filter
	if err := json.Unmarshal(got.Filter, &filter); err != nil {
		t.Fatal(err)
	}
	if filter.MinSeverity != "medium" || !filter.OnStatusChange {
		t.Fatalf("\u8FC7\u6EE4\u6761\u4EF6\u672A\u6B63\u786E\u843D\u5E93: %+v", filter)
	}

	got.Name = "\u6539\u540D\u4E86"
	off := false
	got.Enabled = &off
	if _, err := d.SaveNotificationChannel(ctx, got); err != nil {
		t.Fatal(err)
	}
	after, err := d.NotificationChannelByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != "\u6539\u540D\u4E86" || after.IsEnabled() {
		t.Fatalf("\u66F4\u65B0\u672A\u751F\u6548: %+v", after)
	}

	if err := d.DeleteNotificationChannel(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.NotificationChannelByID(ctx, id); err != ErrNotificationChannelNotFound {
		t.Fatalf("\u671F\u671B ErrNotificationChannelNotFound,\u5F97\u5230 %v", err)
	}
	if err := d.DeleteNotificationChannel(ctx, id); err != ErrNotificationChannelNotFound {
		t.Fatalf("\u91CD\u590D\u5220\u9664\u5E94\u62A5\u4E0D\u5B58\u5728,\u5F97\u5230 %v", err)
	}
}

//

func TestSaveNotificationChannelKeepsExplicitZeroRate(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	unlimited := &NotificationChannel{
		Name: "\u4E0D\u9650\u6D41", Kind: notify.KindDingTalk, RatePerMin: 0,
		Config: json.RawMessage(`{"webhook":"https://example.com/h"}`),
	}
	id, err := d.SaveNotificationChannel(ctx, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) })
	got, err := d.NotificationChannelByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RatePerMin != 0 {
		t.Fatalf("\u663E\u5F0F 0 \u8868\u793A\u4E0D\u9650\u6D41,\u5FC5\u987B\u539F\u6837\u4FDD\u5B58,\u5F97\u5230 %d", got.RatePerMin)
	}
	if got.Mode != NotifyModeRealtime {
		t.Fatalf("\u9ED8\u8BA4\u6A21\u5F0F\u5E94\u4E3A realtime,\u5F97\u5230 %s", got.Mode)
	}

	bad := &NotificationChannel{
		Name: "\u8D1F\u9650\u6D41", Kind: notify.KindDingTalk, RatePerMin: -1,
		Config: json.RawMessage(`{"webhook":"https://example.com/h"}`),
	}
	if _, err := d.SaveNotificationChannel(ctx, bad); err == nil {
		t.Fatal("\u8D1F\u9650\u6D41\u5E94\u88AB\u62D2\u7EDD")
	}
}

// TestDeleteChannelTombstonesDeliveriesForRetention keeps channel history for retention.
func TestDeleteChannelTombstonesDeliveriesForRetention(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{}`)
	ev := addTestEvent(t, d, notify.EventFindingCreated, 9101, notify.Snapshot{Severity: "high"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, ch.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before == 0 {
		t.Fatal("\u524D\u7F6E\u6761\u4EF6\u4E0D\u6210\u7ACB:\u672A\u4EA7\u751F\u6295\u9012")
	}
	if err := d.DeleteNotificationChannel(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, ch.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("deleted channel delivery history=%d, want %d", after, before)
	}
	var tombstoned bool
	if err := d.QueryRow(`SELECT deleted_at IS NOT NULL FROM notification_channels WHERE id=$1`, ch.ID).Scan(&tombstoned); err != nil {
		t.Fatal(err)
	}
	if !tombstoned {
		t.Fatal("deleted channel was not tombstoned")
	}
	var evExists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE id=$1)`, ev).Scan(&evExists); err != nil {
		t.Fatal(err)
	}
	if !evExists {
		t.Fatal("\u5220\u6E20\u9053\u4E0D\u5E94\u8FDE\u5E26\u5220\u9664\u4E8B\u4EF6\u672C\u8EAB")
	}
}

func TestClaimDigestBatchHonorsCallerLimit(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeDigest, `{}`)
	for i := 0; i < 10; i++ {
		addTestEvent(t, d, notify.EventFindingCreated, int64(7000+i), notify.Snapshot{Severity: "high"})
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}

	got, err := d.ClaimDigestBatch(ctx, ch.ID, 3, time.Minute)
	if err != nil {
		t.Fatalf("\u9886\u53D6\u5931\u8D25: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("\u5E94\u6309\u8C03\u7528\u65B9\u9650\u6D41\u989D\u5EA6\u53EA\u9886 3 \u6761,\u5F97\u5230 %d", len(got))
	}

	if got, err := d.ClaimDigestBatch(ctx, ch.ID, 0, time.Minute); err != nil || len(got) != 0 {
		t.Fatalf("\u989D\u5EA6\u4E3A 0 \u65F6\u5E94\u9886 0 \u6761\u4E14\u4E0D\u62A5\u9519,\u5F97\u5230 %d \u6761 err=%v", len(got), err)
	}
}

//

func TestFinishFindingRetestEmitsStatusChange(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	tk, err := d.CreateTask("\u590D\u6D4B\u63A8\u9001\u6D4B\u8BD5", "\u76EE\u6807", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "finding-retest-notify.example", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	f, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "SQL\u6CE8\u5165", Name: "\u590D\u6D4B\u76EE\u6807",
		Severity: "high", Summary: "\u6458\u8981", Evidence: "retest fixture", AssetIDs: []int64{assetID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, f.FindingID) })

	rt, _, _, err := d.CreateFindingRetest(ctx, f.FindingID, "\u590D\u6838")
	if err != nil {
		t.Fatal(err)
	}
	if rt.ConversationID == nil {
		t.Fatal("\u590D\u6D4B\u5E94\u5173\u8054\u4E00\u4E2A\u4F1A\u8BDD")
	}

	if ok, err := d.StartFindingRetest(ctx, rt.ID); err != nil || !ok {
		t.Fatalf("\u542F\u52A8\u590D\u6D4B\u5931\u8D25: ok=%v err=%v", ok, err)
	}
	if err := d.RecordFindingRetestResult(ctx, *rt.ConversationID, "fixed", "\u5DF2\u4FEE\u590D", "\u8BC1\u636E"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(rt.ID, "completed", ""); err != nil {
		t.Fatalf("\u7ED3\u675F\u590D\u6D4B\u5931\u8D25: %v", err)
	}

	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, f.FindingID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != FindingFixed {
		t.Fatalf("\u590D\u6D4B\u5224\u5DF2\u4FEE\u590D\u540E\u72B6\u6001\u5E94\u4E3A fixed,\u5F97\u5230 %s", status)
	}

	var snapshot []byte
	err = d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2 ORDER BY id DESC LIMIT 1`,
		f.FindingID, notify.EventFindingStatusChanged).Scan(&snapshot)
	if err != nil {
		t.Fatalf("\u590D\u6D4B\u5224\u5DF2\u4FEE\u590D\u5E94\u767B\u8BB0\u72B6\u6001\u53D8\u66F4\u63A8\u9001\u4E8B\u4EF6(\u5426\u5219\u914D\u4E86 on_status_change \u7684\u6E20\u9053\u6536\u4E0D\u5230): %v", err)
	}
	var snap notify.Snapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.FromStatus != "pending" || snap.ToStatus != FindingFixed {
		t.Fatalf("\u5FEB\u7167\u7684\u72B6\u6001\u6D41\u8F6C\u4E0D\u5BF9: %s -> %s", snap.FromStatus, snap.ToStatus)
	}

	if snap.Name != "\u590D\u6D4B\u76EE\u6807" || snap.Severity != "high" {
		t.Fatalf("\u5FEB\u7167\u7F3A\u5C11\u6E32\u67D3\u5B57\u6BB5: %+v", snap)
	}
}
