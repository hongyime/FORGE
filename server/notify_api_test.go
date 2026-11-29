package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/db"
	"forge/notify"
)

//

//

//

type notifyFixture struct {
	s           *Server
	pg          *db.DB
	request     func(method, path, body string) *httptest.ResponseRecorder
	n           *Notifier
	taskID      int64
	expID       int64
	assetID     int64
	cleanupMark int64
}

func newNotifyFixture(t *testing.T) *notifyFixture {
	t.Helper()

	t.Setenv(notify.AllowLocalTargetsEnv, "1")

	t.Setenv(notifyBackgroundDisabledEnv, "1")
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	task, err := s.m.CreateTask("\u901A\u77E5\u63A8\u9001\u6D4B\u8BD5", "\u63A8\u9001\u884C\u4E3A\u9A8C\u8BC1", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := s.m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("notify-%d.example", taskID),
		TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = s.m.Assets().DeleteByIDs([]int64{assetID})
	})

	var mark int64
	if err := pg.QueryRow(`SELECT COALESCE(max(id),0) FROM notification_events`).Scan(&mark); err != nil {
		t.Fatal(err)
	}

	//

	if _, err := pg.Exec(`UPDATE notification_events SET fanned_out = true WHERE id <= $1 AND NOT fanned_out`, mark); err != nil {
		t.Fatal(err)
	}

	f := &notifyFixture{s: s, pg: pg, request: request, n: newNotifier(s), taskID: taskID, expID: task.ExpID, assetID: assetID, cleanupMark: mark}
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM notification_events WHERE id > $1`, f.cleanupMark); err != nil {
			t.Logf("\u6E05\u7406\u901A\u77E5\u4E8B\u4EF6\u5931\u8D25: %v", err)
		}
	})

	if err := pg.SetBool(settingNotifyEnabled, true); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *notifyFixture) record(t *testing.T, vulnclass, severity string) int64 {
	t.Helper()
	out, err := f.s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        f.taskID,
		ExplorationID: f.expID,
		Worker:        "test",
		VulnClass:     vulnclass,
		Name:          vulnclass,
		Severity:      severity,
		Summary:       vulnclass + " \u7684\u6458\u8981",
		Evidence:      "poc",
		AssetIDs:      []int64{f.assetID},
	}, nil)
	if err != nil {
		t.Fatalf("\u8BB0\u5F55\u6F0F\u6D1E\u5931\u8D25: %v", err)
	}
	return out.FindingID
}

func (f *notifyFixture) channel(t *testing.T, id int64) *db.NotificationChannel {
	t.Helper()
	ch, err := f.pg.NotificationChannelByID(context.Background(), id)
	if err != nil {
		t.Fatalf("\u8BFB\u6E20\u9053\u5931\u8D25: %v", err)
	}
	return ch
}

func (f *notifyFixture) deliver(t *testing.T, chID int64, baseURL string) {
	t.Helper()
	ctx := context.Background()
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatalf("\u5206\u6D3E\u5931\u8D25: %v", err)
	}
	f.n.stepRealtime(ctx, f.channel(t, chID), 50, baseURL)
}

func (f *notifyFixture) createChannel(t *testing.T, payload map[string]any) int64 {
	t.Helper()
	raw, _ := json.Marshal(payload)
	r := f.request("POST", "/api/notify/channels", string(raw))
	if r.Code != 200 {
		t.Fatalf("\u5EFA\u6E20\u9053\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	var res struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &res); err != nil || res.ID == 0 {
		t.Fatalf("\u5EFA\u6E20\u9053\u8FD4\u56DE\u5F02\u5E38: %s (%v)", r.Body, err)
	}
	t.Cleanup(func() { f.pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, res.ID) })
	return res.ID
}

type fakeWebhook struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
}

func newFakeWebhook(t *testing.T) *fakeWebhook {
	t.Helper()
	f := &fakeWebhook{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.bodies = append(f.bodies, body)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeWebhook) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.bodies)
}

func (f *fakeWebhook) body(t *testing.T, i int) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if i >= len(f.bodies) {
		t.Fatalf("\u5047\u63A5\u6536\u7AEF\u53EA\u6536\u5230 %d \u6761\u8BF7\u6C42,\u53D6\u4E0D\u5230\u7B2C %d \u6761", len(f.bodies), i)
	}
	return f.bodies[i]
}

func (f *fakeWebhook) last(t *testing.T) map[string]any {
	t.Helper()
	if f.count() == 0 {
		t.Fatal("\u5047\u63A5\u6536\u7AEF\u6CA1\u6709\u6536\u5230\u4EFB\u4F55\u8BF7\u6C42")
	}
	return f.body(t, f.count()-1)
}

func markdownText(t *testing.T, body map[string]any) string {
	t.Helper()
	for _, key := range []string{"markdown", "actionCard"} {
		section, ok := body[key].(map[string]any)
		if !ok {
			continue
		}
		for _, field := range []string{"text", "content"} {
			if s, ok := section[field].(string); ok && s != "" {
				return s
			}
		}
	}
	t.Fatalf("\u8BF7\u6C42\u4F53\u91CC\u6CA1\u6709\u53EF\u8BC6\u522B\u7684\u6B63\u6587: %v", body)
	return ""
}

func (f *notifyFixture) agePendingBatch(t *testing.T, chID int64) {
	t.Helper()
	if _, err := f.pg.Exec(`UPDATE notification_deliveries SET created_at = now() - interval '2 hours'
WHERE channel_id=$1 AND state=$2`, chID, db.NotifyStatePending); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyEndToEndRealtimeDelivery(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u5B9E\u65F6\u63A8\u9001",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	f.record(t, "SQL\u6CE8\u5165", "high")
	f.deliver(t, chID, "")

	if hook.count() != 1 {
		t.Fatalf("\u5E94\u53D1\u51FA 1 \u6761\u6D88\u606F,\u5B9E\u9645 %d", hook.count())
	}
	text := markdownText(t, hook.last(t))

	for _, want := range []string{"SQL\u6CE8\u5165", "High", "Summary"} {
		if !strings.Contains(text, want) {
			t.Fatalf("\u6D88\u606F\u6B63\u6587\u7F3A\u5C11 %q:\n%s", want, text)
		}
	}

	var pending int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND state <> $2`,
		chID, db.NotifyStateSent).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("\u6295\u9012\u540E\u4ECD\u6709 %d \u6761\u672A\u6807\u8BB0 sent", pending)
	}
}

func TestNotifyChannelAPIMasksSecretsAndPreservesOnUpdate(t *testing.T) {
	f := newNotifyFixture(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u63A9\u7801\u7528\u4F8B",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": "https://oapi.dingtalk.com/robot/send?access_token=abc123456", "secret": "SECabcdef123456"},
	})

	r := f.request("GET", "/api/notify/channels", "")
	if r.Code != 200 {
		t.Fatalf("\u5217\u6E20\u9053\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	if strings.Contains(r.Body.String(), "abc123456") || strings.Contains(r.Body.String(), "SECabcdef123456") {
		t.Fatalf("\u63A5\u53E3\u56DE\u663E\u6CC4\u9732\u4E86\u51ED\u636E: %s", r.Body)
	}
	var listed struct {
		Channels []struct {
			ID         int64          `json:"id"`
			Config     map[string]any `json:"config"`
			SecretKeys []string       `json:"secret_keys"`
		} `json:"channels"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	var mine *struct {
		ID         int64          `json:"id"`
		Config     map[string]any `json:"config"`
		SecretKeys []string       `json:"secret_keys"`
	}
	for i := range listed.Channels {
		if listed.Channels[i].ID == chID {
			mine = &listed.Channels[i]
		}
	}
	if mine == nil {
		t.Fatal("\u65B0\u5EFA\u7684\u6E20\u9053\u672A\u51FA\u73B0\u5728\u5217\u8868\u91CC")
	}
	if !notify.IsMasked(fmt.Sprint(mine.Config["webhook"])) || !notify.IsMasked(fmt.Sprint(mine.Config["secret"])) {
		t.Fatalf("\u51ED\u636E\u5B57\u6BB5\u5E94\u4E3A\u63A9\u7801\u503C: %v", mine.Config)
	}
	if len(mine.SecretKeys) == 0 {
		t.Fatal("\u63A5\u53E3\u5E94\u544A\u77E5\u524D\u7AEF\u54EA\u4E9B\u5B57\u6BB5\u662F\u51ED\u636E")
	}

	body, _ := json.Marshal(map[string]any{
		"name":   "\u6539\u540D\u540E",
		"config": map[string]any{"webhook": fmt.Sprint(mine.Config["webhook"]), "secret": fmt.Sprint(mine.Config["secret"])},
	})
	if r := f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", chID), string(body)); r.Code != 200 {
		t.Fatalf("\u66F4\u65B0\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	cfg := f.channelConfig(t, chID)
	if cfg["webhook"] != "https://oapi.dingtalk.com/robot/send?access_token=abc123456" {
		t.Fatalf("\u63A9\u7801\u56DE\u4F20\u628A\u771F\u51ED\u636E\u8986\u76D6\u4E86: %v", cfg["webhook"])
	}
	if cfg["secret"] != "SECabcdef123456" {
		t.Fatalf("\u63A9\u7801\u56DE\u4F20\u628A secret \u8986\u76D6\u4E86: %v", cfg["secret"])
	}
	if f.channel(t, chID).Name != "\u6539\u540D\u540E" {
		t.Fatal("\u540D\u5B57\u672A\u66F4\u65B0")
	}

	body, _ = json.Marshal(map[string]any{"config": map[string]any{"secret": ""}})
	if r := f.request("PATCH", fmt.Sprintf("/api/notify/channels/%d", chID), string(body)); r.Code != 200 {
		t.Fatalf("\u6E05\u7A7A secret \u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	if _, still := f.channelConfig(t, chID)["secret"]; still {
		t.Fatal("\u7A7A\u4E32\u5E94\u6E05\u7A7A secret")
	}
}

func (f *notifyFixture) channelConfig(t *testing.T, id int64) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(f.channel(t, id).Config, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestNotifyChannelAPICreateValidation(t *testing.T) {
	f := newNotifyFixture(t)
	cases := []struct {
		name    string
		payload map[string]any
		wantSub string
	}{

		{"\u7C7B\u578B\u975E\u6CD5", map[string]any{"name": "x", "kind": "nope", "config": map[string]any{}}, "Invalid channel kind"},
		{"\u7F3A\u540D\u79F0", map[string]any{"kind": notify.KindDingTalk, "config": map[string]any{"webhook": "https://e.com/h"}}, "Enter a channel name"},
		{"\u7F3A webhook", map[string]any{"name": "x", "kind": notify.KindDingTalk, "config": map[string]any{}}, "Webhook URL is missing"},
		{"webhook \u534F\u8BAE\u975E\u6CD5", map[string]any{"name": "x", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": "file:///etc/passwd"}}, "Webhook URL is invalid"},
		{"\u6A21\u5F0F\u975E\u6CD5", map[string]any{"name": "x", "kind": notify.KindDingTalk, "mode": "sometimes", "config": map[string]any{"webhook": "https://e.com/h"}}, "Invalid delivery mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.payload)
			r := f.request("POST", "/api/notify/channels", string(raw))
			if r.Code != 400 {
				t.Fatalf("\u5E94\u8FD4\u56DE 400,\u5F97\u5230 %d: %s", r.Code, r.Body)
			}
			if !strings.Contains(r.Body.String(), tc.wantSub) {
				t.Fatalf("\u9519\u8BEF\u4FE1\u606F\u5E94\u63D0\u5230 %q,\u5F97\u5230 %s", tc.wantSub, r.Body)
			}
		})
	}
	if r := f.request("DELETE", "/api/notify/channels/99999999", ""); r.Code != 404 {
		t.Fatalf("\u5220\u9664\u4E0D\u5B58\u5728\u7684\u6E20\u9053\u5E94 404,\u5F97\u5230 %d", r.Code)
	}
}

func TestNotifyFilterBlocksBelowThreshold(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u4EC5\u4E25\u91CD",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
		"filter": map[string]any{"min_severity": "critical"},
	})
	f.record(t, "\u4F4E\u5371\u95EE\u9898", "low")
	if _, _, err := f.pg.FanOutPendingEvents(context.Background(), 500); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("\u4F4E\u4E8E\u9608\u503C\u7684\u6F0F\u6D1E\u4E0D\u8BE5\u4EA7\u751F\u6295\u9012,\u5F97\u5230 %d \u6761", n)
	}
	f.n.stepRealtime(context.Background(), f.channel(t, chID), 50, "")
	if hook.count() != 0 {
		t.Fatal("\u88AB\u8FC7\u6EE4\u7684\u6F0F\u6D1E\u4E0D\u5E94\u53D1\u51FA\u6D88\u606F")
	}
}

func TestNotifyDigestBatchesMultipleFindingsIntoOneMessage(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u6C47\u603B\u63A8\u9001",
		"kind":   notify.KindDingTalk,
		"mode":   db.NotifyModeDigest,
		"config": map[string]any{"webhook": hook.URL},
	})
	for i := 0; i < 3; i++ {
		f.record(t, fmt.Sprintf("\u6C47\u603B\u6F0F\u6D1E%d", i+1), "high")
	}
	ctx := context.Background()
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	ch := f.channel(t, chID)

	f.n.stepDigest(ctx, ch, 50, "")
	if hook.count() != 0 {
		t.Fatal("\u6C47\u603B\u6279\u6B21\u672A\u5230\u671F\u5C31\u53D1\u4E86")
	}

	f.agePendingBatch(t, chID)
	f.n.stepDigest(ctx, ch, 50, "")
	if got := hook.count(); got != 1 {
		t.Fatalf("\u4E09\u6761\u5E94\u6C47\u603B\u6210\u4E00\u6761\u6D88\u606F,\u5B9E\u9645\u53D1\u4E86 %d \u6761", got)
	}
	text := markdownText(t, hook.last(t))

	if !strings.Contains(text, "new vulnerabilities in the last") || !strings.Contains(text, "3 new vulnerabilities") {
		t.Fatalf("\u6C47\u603B\u6D88\u606F\u7F3A\u5C11\u6761\u6570/\u65F6\u95F4\u7A97\u6587\u6848:\n%s", text)
	}
	for i := 1; i <= 3; i++ {
		if !strings.Contains(text, fmt.Sprintf("\u6C47\u603B\u6F0F\u6D1E%d", i)) {
			t.Fatalf("\u6C47\u603B\u6D88\u606F\u7F3A\u5C11\u7B2C %d \u6761:\n%s", i, text)
		}
	}

	var distinct, total int
	if err := f.pg.QueryRow(`SELECT count(DISTINCT batch_id), count(*) FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&distinct, &total); err != nil {
		t.Fatal(err)
	}
	if total != 3 || distinct != 1 {
		t.Fatalf("\u4E09\u6761\u6295\u9012\u5E94\u5171\u4EAB\u4E00\u4E2A batch_id,\u5F97\u5230 distinct=%d total=%d", distinct, total)
	}
}

func TestNotifyDisabledChannelDoesNotSend(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":    "\u505C\u7528\u6E20\u9053",
		"kind":    notify.KindDingTalk,
		"enabled": false,
		"config":  map[string]any{"webhook": hook.URL},
	})
	f.record(t, "\u505C\u7528\u671F\u95F4\u7684\u6F0F\u6D1E", "critical")
	if _, _, err := f.pg.FanOutPendingEvents(context.Background(), 500); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("\u505C\u7528\u6E20\u9053\u4E0D\u8BE5\u4EA7\u751F\u6295\u9012,\u5F97\u5230 %d \u6761", n)
	}
}

func TestNotifyGlobalDisableDiscardsEventsCreatedBeforeReenable(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "global switch",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	if r := f.request("PUT", "/api/settings", `{"notify_enabled":false}`); r.Code != 200 {
		t.Fatalf("disable notifications: %d: %s", r.Code, r.Body)
	}
	findingID := f.record(t, "created while disabled", "critical")
	if r := f.request("PUT", "/api/settings", `{"notify_enabled":true}`); r.Code != 200 {
		t.Fatalf("enable notifications: %d: %s", r.Code, r.Body)
	}
	f.n.step(context.Background())
	if hook.count() != 0 {
		t.Fatalf("event created while disabled was delivered %d times", hook.count())
	}
	var fanned bool
	if err := f.pg.QueryRow(`SELECT fanned_out FROM notification_events WHERE finding_id=$1`, findingID).Scan(&fanned); err != nil {
		t.Fatal(err)
	}
	if !fanned {
		t.Fatal("event created while disabled remains eligible for fan-out")
	}
	var deliveries int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND event_id IN (SELECT id FROM notification_events WHERE finding_id=$2)`, chID, findingID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 0 {
		t.Fatalf("event created while disabled produced %d deliveries", deliveries)
	}
}

func TestNotifyStatusChangeDelivery(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u72B6\u6001\u53D8\u66F4\u8BA2\u9605",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
		"filter": map[string]any{"on_status_change": true},
	})
	finding := f.record(t, "\u72B6\u6001\u53D8\u66F4\u7528\u4F8B", "high")
	r := f.request("PATCH", fmt.Sprintf("/api/exploration/findings/%d", finding), `{"status":"fixed"}`)
	if r.Code != 200 {
		t.Fatalf("\u6539\u72B6\u6001\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	f.deliver(t, chID, "")

	found := false
	for i := 0; i < hook.count(); i++ {
		text := markdownText(t, hook.body(t, i))

		if strings.Contains(text, "Status change") && strings.Contains(text, "Fixed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("\u6CA1\u6709\u6536\u5230\u542B\u300C\u72B6\u6001\u53D8\u66F4 -> \u5DF2\u4FEE\u590D\u300D\u7684\u6D88\u606F(\u5171 %d \u6761)", hook.count())
	}
}

func TestNotifyStatusChangeSuppressedByDefault(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u4E0D\u8BA2\u9605\u72B6\u6001\u53D8\u66F4",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	finding := f.record(t, "\u4E0D\u8BA2\u9605\u53D8\u66F4", "high")
	if r := f.request("PATCH", fmt.Sprintf("/api/exploration/findings/%d", finding), `{"status":"false_positive"}`); r.Code != 200 {
		t.Fatalf("\u6539\u72B6\u6001\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	if _, _, err := f.pg.FanOutPendingEvents(context.Background(), 500); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
WHERE d.channel_id=$1 AND e.kind=$2`, chID, notify.EventFindingStatusChanged).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("\u672A\u8BA2\u9605\u72B6\u6001\u53D8\u66F4\u7684\u6E20\u9053\u4E0D\u8BE5\u6536\u5230\u72B6\u6001\u53D8\u66F4\u6295\u9012,\u5F97\u5230 %d \u6761", n)
	}
}

func TestNotifyTestMessageEndpoint(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u6D4B\u8BD5\u53D1\u9001",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	if r := f.request("POST", fmt.Sprintf("/api/notify/channels/%d/test", chID), ""); r.Code != 200 {
		t.Fatalf("\u6D4B\u8BD5\u53D1\u9001\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	if hook.count() != 1 {
		t.Fatalf("\u5047\u63A5\u6536\u7AEF\u5E94\u6536\u5230 1 \u6761\u6D4B\u8BD5\u6D88\u606F,\u5F97\u5230 %d", hook.count())
	}

	if text := markdownText(t, hook.last(t)); !strings.Contains(text, "Test message") {
		t.Fatalf("\u6D4B\u8BD5\u6D88\u606F\u5E94\u6807\u660E\u662F\u6D4B\u8BD5: %s", text)
	}

	badID := f.createChannel(t, map[string]any{
		"name":   "\u574F\u5730\u5740",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": "http://127.0.0.1:1/hook"},
	})
	if r := f.request("POST", fmt.Sprintf("/api/notify/channels/%d/test", badID), ""); r.Code != 502 {
		t.Fatalf("\u6295\u9012\u5931\u8D25\u5E94\u56DE 502,\u5F97\u5230 %d: %s", r.Code, r.Body)
	}
}

func TestNotifyDeliveriesHistoryAndRetry(t *testing.T) {
	f := newNotifyFixture(t)

	chID := f.createChannel(t, map[string]any{
		"name":   "\u5931\u8D25\u91CD\u8BD5",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": "http://127.0.0.1:1/hook"},
	})
	f.record(t, "\u4F1A\u5931\u8D25\u7684\u63A8\u9001", "high")
	ctx := context.Background()
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	ch := f.channel(t, chID)

	for i := 0; i < db.MaxNotifyAttempts; i++ {
		f.n.stepRealtime(ctx, ch, 50, "")
		if _, err := f.pg.Exec(`UPDATE notification_deliveries SET next_attempt_at = now() - interval '1 minute' WHERE channel_id=$1`, chID); err != nil {
			t.Fatal(err)
		}
	}
	var state string
	if err := f.pg.QueryRow(`SELECT state FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != db.NotifyStateFailed {
		t.Fatalf("\u91CD\u8BD5\u8017\u5C3D\u540E\u5E94\u4E3A failed,\u5F97\u5230 %s", state)
	}

	r := f.request("GET", fmt.Sprintf("/api/notify/deliveries?channel_id=%d&state=failed", chID), "")
	if r.Code != 200 {
		t.Fatalf("\u67E5\u5386\u53F2\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	var hist struct {
		Deliveries []struct {
			ID        int64  `json:"id"`
			State     string `json:"state"`
			LastError string `json:"last_error"`
			Attempts  int    `json:"attempts"`
			Title     string `json:"title"`
		} `json:"deliveries"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Total != 1 || len(hist.Deliveries) != 1 {
		t.Fatalf("\u5E94\u67E5\u5230 1 \u6761\u5931\u8D25\u6295\u9012,\u5F97\u5230 total=%d len=%d", hist.Total, len(hist.Deliveries))
	}
	if hist.Deliveries[0].LastError == "" {
		t.Fatal("\u5386\u53F2\u91CC\u5E94\u5E26\u4E0A\u5931\u8D25\u539F\u56E0,\u5426\u5219\u7528\u6237\u65E0\u6CD5\u6392\u67E5")
	}
	if hist.Deliveries[0].Attempts < db.MaxNotifyAttempts {
		t.Fatalf("\u5C1D\u8BD5\u6B21\u6570\u5E94\u88AB\u8BB0\u5F55,\u5F97\u5230 %d", hist.Deliveries[0].Attempts)
	}
	if hist.Deliveries[0].Title != "\u4F1A\u5931\u8D25\u7684\u63A8\u9001" {
		t.Fatalf("\u5386\u53F2\u5E94\u5E26\u51FA\u6F0F\u6D1E\u6807\u9898,\u5F97\u5230 %q", hist.Deliveries[0].Title)
	}

	if r := f.request("POST", fmt.Sprintf("/api/notify/deliveries/%d/retry", hist.Deliveries[0].ID), ""); r.Code != 200 {
		t.Fatalf("\u91CD\u53D1\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	var attempts int
	if err := f.pg.QueryRow(`SELECT state, attempts FROM notification_deliveries WHERE id=$1`, hist.Deliveries[0].ID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != db.NotifyStatePending || attempts != 0 {
		t.Fatalf("\u91CD\u53D1\u540E\u5E94\u4E3A pending \u4E14 attempts=0,\u5F97\u5230 %s/%d", state, attempts)
	}
}

func TestNotifyMetaAndSettingsRoundTrip(t *testing.T) {
	f := newNotifyFixture(t)
	r := f.request("GET", "/api/notify/meta", "")
	if r.Code != 200 {
		t.Fatalf("meta \u5931\u8D25: %s", r.Body)
	}
	var meta struct {
		Kinds []struct {
			Kind       string   `json:"kind"`
			SecretKeys []string `json:"secret_keys"`
		} `json:"kinds"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if len(meta.Kinds) != len(notify.Kinds()) {
		t.Fatalf("meta \u5E94\u5217\u51FA\u5168\u90E8 %d \u4E2A\u6E20\u9053,\u5F97\u5230 %d", len(notify.Kinds()), len(meta.Kinds))
	}
	for _, k := range meta.Kinds {
		if len(k.SecretKeys) == 0 {
			t.Errorf("\u6E20\u9053 %s \u672A\u4E0A\u62A5\u51ED\u636E\u5B57\u6BB5", k.Kind)
		}
	}

	if r := f.request("PUT", "/api/settings", `{"notify_public_base_url":"https://forge.example.com/","notify_digest_interval_min":15,"notify_enabled":true}`); r.Code != 200 {
		t.Fatalf("\u5199\u8BBE\u7F6E\u5931\u8D25 %d: %s", r.Code, r.Body)
	}
	t.Cleanup(func() {
		f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingNotifyPublicBaseURL, settingNotifyDigestMinutes)
	})
	payload := f.s.settingsPayload()
	if payload["notify_public_base_url"] != "https://forge.example.com" {
		t.Fatalf("\u56DE\u94FE\u5730\u5740\u672A\u89C4\u8303\u5316: %v", payload["notify_public_base_url"])
	}
	if payload["notify_digest_interval_min"] != 15 {
		t.Fatalf("\u6C47\u603B\u5468\u671F\u672A\u751F\u6548: %v", payload["notify_digest_interval_min"])
	}

	for _, body := range []string{
		`{"notify_public_base_url":"ftp://x"}`,
		`{"notify_digest_interval_min":0}`,
		`{"notify_digest_interval_min":99999}`,
	} {
		if r := f.request("PUT", "/api/settings", body); r.Code != 400 {
			t.Errorf("%s \u5E94\u8FD4\u56DE 400,\u5F97\u5230 %d", body, r.Code)
		}
	}
}

func TestNotifyDeepLinkUsesPublicBaseURL(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u56DE\u94FE",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	finding := f.record(t, "\u5E26\u56DE\u94FE\u7684\u6F0F\u6D1E", "high")
	f.deliver(t, chID, "https://forge.example.com")

	body := hook.last(t)
	card, _ := body["actionCard"].(map[string]any)
	if card == nil {
		t.Fatalf("\u6709\u56DE\u94FE\u65F6\u5E94\u7528 ActionCard,\u5F97\u5230 msgtype=%v", body["msgtype"])
	}
	want := fmt.Sprintf("https://forge.example.com/function/findings/detail?id=%d", finding)
	if card["singleURL"] != want {
		t.Fatalf("\u56DE\u94FE\u4E0D\u5BF9\n\u671F\u671B %s\n\u5F97\u5230 %v", want, card["singleURL"])
	}
}

func TestNotifyNoDeepLinkWithoutBaseURL(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name":   "\u65E0\u56DE\u94FE",
		"kind":   notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
	})
	f.record(t, "\u65E0\u56DE\u94FE\u7684\u6F0F\u6D1E", "high")
	f.deliver(t, chID, "")

	body := hook.last(t)
	if body["msgtype"] != "markdown" {
		t.Fatalf("\u672A\u914D\u5916\u90E8\u5730\u5740\u65F6\u5E94\u53D1 markdown,\u5F97\u5230 %v", body["msgtype"])
	}

	if text := markdownText(t, body); strings.Contains(text, "\uC0C1\uC138 \uBCF4\uAE30") {
		t.Fatalf("\u672A\u914D\u5916\u90E8\u5730\u5740\u65F6\u4E0D\u8BE5\u51FA\u73B0\u8BE6\u60C5\u94FE\u63A5:\n%s", text)
	}
}

//

//

func TestNotifyDigestSegmentsAndDefersRemainder(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)

	chID := f.createChannel(t, map[string]any{
		"name":   "\u5206\u6BB5\u6C47\u603B",
		"kind":   notify.KindWeCom,
		"mode":   db.NotifyModeDigest,
		"config": map[string]any{"webhook": hook.URL},
	})
	const total = 60

	longName := strings.Repeat("\u8D85\u957F\u6F0F\u6D1E\u540D\u79F0", 6)
	for i := 0; i < total; i++ {
		f.record(t, longName+strconv.Itoa(i+1), "high")
	}
	ctx := context.Background()
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	f.agePendingBatch(t, chID)
	ch := f.channel(t, chID)

	f.n.stepDigest(ctx, ch, 50, "")
	if hook.count() != 1 {
		t.Fatalf("\u5E94\u53EA\u53D1\u51FA\u4E00\u6761\u6D88\u606F,\u5F97\u5230 %d", hook.count())
	}

	var sent, pending int
	if err := f.pg.QueryRow(`SELECT
    count(*) FILTER (WHERE state=$2),
    count(*) FILTER (WHERE state=$3)
  FROM notification_deliveries WHERE channel_id=$1`, chID, db.NotifyStateSent, db.NotifyStatePending).
		Scan(&sent, &pending); err != nil {
		t.Fatal(err)
	}
	if sent == 0 {
		t.Fatal("\u5E94\u6709\u6761\u76EE\u88AB\u6807\u8BB0\u4E3A\u5DF2\u9001\u8FBE")
	}
	if pending == 0 {
		t.Fatalf("\u4E00\u6279 %d \u6761\u4E0D\u53EF\u80FD\u5168\u88C5\u8FDB 4096 \u5B57\u8282,\u5E94\u6709\u5269\u4F59\u5F85\u53D1;sent=%d", total, sent)
	}
	if sent+pending != total {
		t.Fatalf("\u6761\u76EE\u6570\u5BF9\u4E0D\u4E0A:sent=%d pending=%d total=%d(\u65E2\u6CA1\u9001\u8FBE\u4E5F\u6CA1\u5F85\u53D1=\u4E22\u5931)", sent, pending, total)
	}

	if text := markdownText(t, hook.last(t)); !strings.Contains(text, "continue in the next message") {
		t.Fatalf("\u6D88\u606F\u5E94\u8BF4\u660E\u8FD8\u6709\u6761\u76EE\u672A\u5305\u542B\u5728\u672C\u6761:\n%.400s", text)
	}

	var maxAttempts int
	if err := f.pg.QueryRow(`SELECT COALESCE(max(attempts),0) FROM notification_deliveries
WHERE channel_id=$1 AND state=$2`, chID, db.NotifyStatePending).Scan(&maxAttempts); err != nil {
		t.Fatal(err)
	}
	if maxAttempts > 0 {
		t.Fatalf("\u88AB\u63A8\u8FDF\u7684\u6761\u76EE\u4E0D\u8BE5\u6D88\u8017\u91CD\u8BD5\u6B21\u6570(\u5426\u5219\u51E0\u6761\u4E4B\u540E\u5C31\u4F1A\u88AB\u5224\u5931\u8D25),\u5F97\u5230 attempts=%d", maxAttempts)
	}

	rounds := 0
	for {
		var undelivered int
		if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries
WHERE channel_id=$1 AND state <> $2 AND state <> $3`, chID, db.NotifyStateSent, db.NotifyStateFailed).
			Scan(&undelivered); err != nil {
			t.Fatal(err)
		}
		if undelivered == 0 {
			break
		}
		rounds++
		if rounds > total+5 {
			t.Fatalf("\u5206\u6BB5\u6295\u9012\u4E0D\u6536\u655B:\u8DD1\u4E86 %d \u8F6E\u4ECD\u6709 %d \u6761\u60AC\u800C\u672A\u51B3", rounds, undelivered)
		}
		before := hook.count()
		f.n.stepDigest(ctx, ch, 50, "")
		if hook.count() == before {
			t.Fatalf("\u7B2C %d \u8F6E\u6CA1\u6709\u4EFB\u4F55\u8FDB\u5C55,\u5269\u4F59 %d \u6761\u4F1A\u6C38\u4E45\u5361\u4F4F", rounds, undelivered)
		}
	}
	if rounds < 2 {
		t.Fatalf("\u4E00\u6761 4096 \u5B57\u8282\u7684\u6D88\u606F\u88C5\u4E0D\u4E0B %d \u6761\u957F\u6807\u9898\u6F0F\u6D1E,\u5E94\u5206\u591A\u8F6E\u53D1\u51FA,\u5B9E\u9645\u53EA\u7528\u4E86 %d \u8F6E", total, rounds)
	}

	var failed int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND state=$2`,
		chID, db.NotifyStateFailed).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if failed != 0 {
		t.Fatalf("\u5047\u63A5\u6536\u7AEF\u59CB\u7EC8\u8FD4\u56DE\u6210\u529F,\u4E0D\u8BE5\u6709\u5931\u8D25\u6761\u76EE,\u5F97\u5230 %d", failed)
	}
}

//

func TestNotifyBackoffTableMatchesAttemptBudget(t *testing.T) {
	if len(notifyBackoff) != db.MaxNotifyAttempts {
		t.Fatalf("\u9000\u907F\u6863\u4F4D\u6570(%d)\u4E0E\u6700\u5927\u5C1D\u8BD5\u6B21\u6570(%d)\u4E0D\u4E00\u81F4----\u6539\u4E00\u4E2A\u5FC5\u987B\u540C\u65F6\u6539\u53E6\u4E00\u4E2A",
			len(notifyBackoff), db.MaxNotifyAttempts)
	}

	for i := 1; i < len(notifyBackoff); i++ {
		if notifyBackoff[i] < notifyBackoff[i-1] {
			t.Fatalf("\u9000\u907F\u95F4\u9694\u5FC5\u987B\u5355\u8C03\u4E0D\u51CF:\u7B2C %d \u6863 %v < \u7B2C %d \u6863 %v",
				i, notifyBackoff[i], i-1, notifyBackoff[i-1])
		}
	}
}

func TestNotifyRateLimitDoesNotConsumeRetryBudget(t *testing.T) {

	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	now := time.Now()

	if got := n.takeTokens(1, 1, notifyMaxSendsPerChannelPerTick, now); got != 1 {
		t.Fatalf("\u6EE1\u6876\u65F6\u6BCF\u5206\u949F 1 \u6761\u5E94\u53D6 1 \u4E2A\u4EE4\u724C,\u5F97\u5230 %d", got)
	}
	if got := n.takeTokens(1, 1, notifyMaxSendsPerChannelPerTick, now.Add(time.Millisecond)); got != 0 {
		t.Fatalf("\u4EE4\u724C\u8017\u5C3D\u540E\u5E94\u7ACB\u5373\u8FD4\u56DE 0,\u5F97\u5230 %d", got)
	}
	if got := n.takeTokens(1, 1, notifyMaxSendsPerChannelPerTick, now.Add(30*time.Second)); got != 0 {
		t.Fatalf("\u534A\u7A0B\u4E0D\u5E94\u8865\u6EE1\u4E00\u4E2A\u4EE4\u724C,\u5F97\u5230 %d", got)
	}
	if got := n.takeTokens(1, 1, notifyMaxSendsPerChannelPerTick, now.Add(time.Minute)); got != 1 {
		t.Fatalf("\u6EE1\u4E00\u4E2A\u5468\u671F\u5E94\u8865\u56DE 1 \u4E2A\u4EE4\u724C,\u5F97\u5230 %d", got)
	}

	if got := n.takeTokens(2, 0, notifyUnlimitedBurstPerTick+10, now); got != notifyUnlimitedBurstPerTick {
		t.Fatalf("\u4E0D\u9650\u6D41\u5E94\u8FD4\u56DE\u6BCF\u8F6E\u4E0A\u9650 %d,\u5F97\u5230 %d", notifyUnlimitedBurstPerTick, got)
	}

	if got := n.takeTokens(1, 1, notifyMaxSendsPerChannelPerTick, now.Add(time.Millisecond)); got != 0 {
		t.Fatalf("\u6E20\u9053 1 \u7684\u6876\u5E94\u4ECD\u7136\u4E3A\u7A7A,\u5F97\u5230 %d", got)
	}
}

//

func TestNotifyTakeTokensKeepsUnusedTokens(t *testing.T) {
	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	now := time.Now()

	if got := n.takeTokens(1, 100, 5, now); got != 5 {
		t.Fatalf("want=5 \u65F6\u5E94\u6070\u597D\u53D6 5 \u4E2A\u4EE4\u724C,\u5F97\u5230 %d", got)
	}

	if got := n.takeTokens(1, 100, 95, now); got != 95 {
		t.Fatalf("\u5269\u4F59\u4EE4\u724C\u5E94\u4ECD\u53EF\u53D6\u7528(\u671F\u671B 95),\u5F97\u5230 %d----\u6876\u88AB\u6574\u8F6E\u62BD\u7A7A\u4E86", got)
	}
	if got := n.takeTokens(1, 100, 1, now); got != 0 {
		t.Fatalf("\u6876\u5DF2\u53D6\u5C3D,\u5E94\u8FD4\u56DE 0,\u5F97\u5230 %d", got)
	}

	n2 := &Notifier{buckets: map[int64]*notifyBucket{}}
	if got := n2.takeTokens(1, 20, 0, now); got != 0 {
		t.Fatalf("want=0 \u5E94\u8FD4\u56DE 0,\u5F97\u5230 %d", got)
	}
	if got := n2.takeTokens(1, 20, 20, now); got != 20 {
		t.Fatalf("want=0 \u7684\u90A3\u6B21\u4E0D\u8BE5\u6D88\u8017\u4EE4\u724C,\u5E94\u4ECD\u53EF\u53D6\u6EE1 20,\u5F97\u5230 %d", got)
	}
}

//

func TestDigestTickPlanDecouplesBatchSizeFromSendBudget(t *testing.T) {
	tokens, claimLimit := digestTickPlan()

	if tokens != 1 {
		t.Fatalf("\u6C47\u603B\u4E00\u6279\u53EA\u53D1\u4E00\u6761\u6D88\u606F,\u5E94\u6070\u597D\u6D88\u8017 1 \u4E2A\u4EE4\u724C,\u5F97\u5230 %d", tokens)
	}
	if claimLimit != db.MaxDigestBatchSize {
		t.Fatalf("\u6C47\u603B\u6279\u6B21\u5927\u5C0F\u5E94\u4E3A\u5185\u5B58\u4E0A\u754C db.MaxDigestBatchSize=%d,\u5F97\u5230 %d",
			db.MaxDigestBatchSize, claimLimit)
	}

	if claimLimit <= notifyMaxSendsPerChannelPerTick {
		t.Fatalf("\u6C47\u603B\u6279\u6B21\u5927\u5C0F %d \u4E0D\u5E94\u53D7\u6BCF\u8F6E\u8BF7\u6C42\u9884\u7B97 %d \u7EA6\u675F----"+
			"\u8BF7\u6C42\u9884\u7B97\u662F\u7531\u79DF\u7EA6\u5012\u63A8\u7684\u300C\u53D1\u51E0\u6B21\u8BF7\u6C42\u300D,\u4E0E\u300C\u4E00\u6279\u88C5\u51E0\u6761\u6F0F\u6D1E\u300D\u662F\u4E24\u4E2A\u91CF\u7EB2",
			claimLimit, notifyMaxSendsPerChannelPerTick)
	}
}

//

func TestNotifyTickBudgetFitsWithinLease(t *testing.T) {
	worst := time.Duration(notifyMaxSendsPerChannelPerTick) * notifySendTimeout
	if worst >= notifyLease {
		t.Fatalf("\u5355\u6E20\u9053\u4E00\u8F6E\u7684\u6700\u574F\u8017\u65F6 %v \u4E0D\u5E94\u8FBE\u5230\u6216\u8D85\u8FC7\u79DF\u7EA6 %v"+
			"(notifyMaxSendsPerChannelPerTick=%d x notifySendTimeout=%v)----"+
			"\u6539\u8FD9\u4E09\u4E2A\u5E38\u91CF\u4E2D\u7684\u4EFB\u610F\u4E00\u4E2A\u90FD\u8981\u540C\u6B65\u68C0\u67E5\u53E6\u5916\u4E24\u4E2A",
			worst, notifyLease, notifyMaxSendsPerChannelPerTick, notifySendTimeout)
	}
}
