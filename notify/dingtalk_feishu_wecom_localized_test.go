package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// asciiStatusChangeItem builds a status-change item whose data is ASCII, so
// "output contains no CJK" assertions isolate skeleton-label regressions.
func asciiStatusChangeItem() Item {
	return Item{
		FindingID:  7,
		Name:       "login-flaw",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "SQL injection via q param",
		Assets:     []string{"a.example.com"},
		DetailURL:  "https://platform.example/finding/7",
		FromStatus: "pending",
		ToStatus:   "fixed",
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal card: %v", err)
	}
	return string(b)
}

// TestFeishuItemLinesEnglish checks the Feishu single-item card labels are English
// and match markdown.go.
func TestFeishuItemLinesEnglish(t *testing.T) {
	got := feishuItemLines(asciiStatusChangeItem())
	assertEnglish(t, "feishuItemLines", got)
	for _, want := range []string{
		"**Status change**: Pending -> Fixed",
		"**Type**: SQLi",
		"**Assets**: a.example.com",
		"**Summary**: SQL injection via q param",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Feishu single body should contain %q:\n%s", want, got)
		}
	}
}

// TestFeishuCardButtonsEnglish checks the Feishu card button labels are English and
// the ASCII-data card contains no CJK.
func TestFeishuCardButtonsEnglish(t *testing.T) {
	single, _ := feishuCard(Message{Items: []Item{asciiStatusChangeItem()}})
	singleJSON := mustJSON(t, single)
	if hasHan(singleJSON) || hasHangul(singleJSON) {
		t.Errorf("single Feishu card still contains CJK:\n%s", singleJSON)
	}
	if !strings.Contains(singleJSON, "View details") {
		t.Errorf("single Feishu card should have a 'View details' button:\n%s", singleJSON)
	}

	batch, _ := feishuCard(Message{Batch: true, HomeURL: "https://platform.example", Items: hanFreeItems(2)})
	batchJSON := mustJSON(t, batch)
	if hasHan(batchJSON) || hasHangul(batchJSON) {
		t.Errorf("batch Feishu card still contains CJK:\n%s", batchJSON)
	}
	if !strings.Contains(batchJSON, "View all on the platform") {
		t.Errorf("batch Feishu card should have a 'View all on the platform' button:\n%s", batchJSON)
	}
}

// TestDingTalkActionCardButtonEnglish checks the DingTalk ActionCard singleTitle is
// English through the real Send path.
func TestDingTalkActionCardButtonEnglish(t *testing.T) {
	var singleTitle string
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(_ *testing.T, body map[string]any, _ *http.Request) {
		card, _ := body["actionCard"].(map[string]any)
		singleTitle, _ = card["singleTitle"].(string)
	})
	m := Message{Items: []Item{asciiStatusChangeItem()}}
	if _, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, m); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if singleTitle != "View details" {
		t.Errorf("DingTalk ActionCard singleTitle = %q, want 'View details'", singleTitle)
	}
}

// TestChinaPlatformValidateEnglish checks DingTalk/Feishu/WeCom validation errors are
// English and keep the "Webhook" term.
func TestChinaPlatformValidateEnglish(t *testing.T) {
	for _, kind := range []string{KindDingTalk, KindFeishu, KindWeCom} {
		ch, ok := Get(kind)
		if !ok {
			t.Fatalf("%s channel is not registered", kind)
		}

		missing := ch.Validate(map[string]any{})
		if missing == nil {
			t.Fatalf("%s: empty config should fail validation", kind)
		}
		assertEnglish(t, kind+" missing", missing.Error())
		if !strings.Contains(missing.Error(), "Webhook") || !strings.Contains(missing.Error(), "missing") {
			t.Errorf("%s: missing-field error should mention 'Webhook' and 'missing', got %q", kind, missing)
		}

		bad := ch.Validate(map[string]any{"webhook": "ftp://x"})
		if bad == nil {
			t.Fatalf("%s: ftp URL should fail validation", kind)
		}
		if hasHan(bad.Error()) || hasHangul(bad.Error()) {
			t.Errorf("%s: invalid-URL error still contains CJK: %q", kind, bad)
		}
		if !strings.Contains(bad.Error(), "Webhook URL is invalid") {
			t.Errorf("%s: invalid-URL error should start with 'Webhook URL is invalid', got %q", kind, bad)
		}
	}
}

// TestChinaPlatformSendErrorsEnglish checks send failures carried into delivery
// history are English.
func TestChinaPlatformSendErrorsEnglish(t *testing.T) {
	bizCases := []struct {
		kind     string
		resp     string
		wantSubs []string
	}{
		{KindDingTalk, `{"errcode":310000,"errmsg":"keyword not matched"}`, []string{"DingTalk returned an error", "310000"}},
		{KindFeishu, `{"code":19021,"msg":"sign error"}`, []string{"Feishu returned an error", "19021"}},
		{KindWeCom, `{"errcode":45009,"errmsg":"freq out of limit"}`, []string{"WeCom rate limit reached", "45009"}},
		{KindWeCom, `{"errcode":93000,"errmsg":"invalid webhook"}`, []string{"WeCom returned an error", "93000"}},
	}
	for _, tc := range bizCases {
		srv := capturePost(t, tc.resp, nil)
		ch, ok := Get(tc.kind)
		if !ok {
			t.Fatalf("%s channel is not registered", tc.kind)
		}
		_, err := ch.Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
		if err == nil {
			t.Fatalf("%s: response %s should be an error", tc.kind, tc.resp)
		}
		if hasHan(err.Error()) || hasHangul(err.Error()) {
			t.Errorf("%s: send error still contains CJK: %q", tc.kind, err)
		}
		for _, sub := range tc.wantSubs {
			if !strings.Contains(err.Error(), sub) {
				t.Errorf("%s: send error should contain %q, got %q", tc.kind, sub, err)
			}
		}
	}

	parseCases := []struct {
		kind     string
		platform string
	}{
		{KindDingTalk, "DingTalk"},
		{KindFeishu, "Feishu"},
		{KindWeCom, "WeCom"},
	}
	for _, pc := range parseCases {
		srv := capturePost(t, `not-json`, nil)
		ch, ok := Get(pc.kind)
		if !ok {
			t.Fatalf("%s channel is not registered", pc.kind)
		}
		_, err := ch.Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
		if err == nil {
			t.Fatalf("%s: non-JSON response should be an error", pc.kind)
		}
		want := "failed to parse " + pc.platform + " response"
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: parse-failure error should contain %q, got %q", pc.kind, want, err)
		}
	}
}
