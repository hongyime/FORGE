package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func singleMsg() Message {
	return Message{
		Items: []Item{{
			FindingID: 42,
			Name:      `Login "SQL injection" risk`,
			VulnClass: "SQL injection",
			Severity:  "high",
			Summary:   "parameter id\nnot filtered, causing injection",
			Assets:    []string{"a.example.com", "b.example.com"},
			DetailURL: "https://forge.local/function/findings/detail?id=42",
		}},
	}
}

func batchMsg(n int) Message {
	m := Message{Batch: true, WindowMinutes: 30, HomeURL: "https://forge.local/function/findings"}
	for i := 0; i < n; i++ {
		m.Items = append(m.Items, Item{
			FindingID: int64(i + 1),
			Name:      "finding" + itoa(i+1),
			VulnClass: "XSS",
			Severity:  "medium",
			Summary:   "Reflected cross-site scripting",
			Assets:    []string{"target.example.com"},
		})
	}
	return m
}

func capturePost(t *testing.T, respBody string, assert func(t *testing.T, body map[string]any, r *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Errorf("\u8BF7\u6C42\u4F53\u4E0D\u662F\u5408\u6CD5 JSON: %v\n\u539F\u6587: %s", err, raw)
			}
		}
		if assert != nil {
			assert(t, body, r)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, respBody)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDingTalkSendsActionCardWhenLinkPresent(t *testing.T) {
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["msgtype"] != "actionCard" {
			t.Fatalf("\u6709\u56DE\u94FE\u65F6\u5E94\u53D1 actionCard,\u5F97\u5230 %v", body["msgtype"])
		}
		card, _ := body["actionCard"].(map[string]any)
		if card["singleURL"] != "https://forge.local/function/findings/detail?id=42" {
			t.Errorf("\u56DE\u94FE\u4E22\u5931: %v", card["singleURL"])
		}
	})
	if _, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestDingTalkFallsBackToMarkdownForBatch(t *testing.T) {
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["msgtype"] != "markdown" {
			t.Fatalf("\u6C47\u603B\u6D88\u606F\u5E94\u53D1 markdown,\u5F97\u5230 %v", body["msgtype"])
		}
		md, _ := body["markdown"].(map[string]any)
		if !strings.Contains(md["text"].(string), "in the last 30 minutes") {
			t.Errorf("\u6C47\u603B\u6B63\u6587\u7F3A\u5C11\u65F6\u95F4\u7A97: %v", md["text"])
		}
	})
	if _, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, batchMsg(3)); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestDingTalkBusinessErrorIsPermanent(t *testing.T) {
	srv := capturePost(t, `{"errcode":310000,"errmsg":"keywords not in content"}`, nil)
	_, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg())
	if err == nil {
		t.Fatal("errcode \u975E 0 \u5E94\u62A5\u9519")
	}
	if !IsPermanent(err) {
		t.Fatalf("\u5173\u952E\u8BCD\u4E0D\u5339\u914D\u5C5E\u4E8E\u914D\u7F6E\u9519\u8BEF,\u5E94\u6807\u8BB0\u4E3A\u6C38\u4E45\u5931\u8D25,\u5F97\u5230 %v", err)
	}
	if !strings.Contains(err.Error(), "310000") {
		t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u5E26\u4E0A\u5E73\u53F0\u9519\u8BEF\u7801,\u5F97\u5230 %v", err)
	}
}

func TestWeComTruncatesCJKWithinByteLimit(t *testing.T) {
	var contentLen int
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		md, _ := body["markdown"].(map[string]any)
		content, _ := md["content"].(string)
		contentLen = len(content)
		if !utf8.ValidString(content) {
			t.Fatal("\u622A\u65AD\u540E\u4E0D\u662F\u5408\u6CD5 UTF-8----\u4F01\u5FAE\u4F1A\u6574\u6761\u62D2\u6536")
		}
	})

	m := batchMsg(200)
	if _, err := (weComChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, m); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
	if contentLen > weComMarkdownLimit {
		t.Fatalf("\u6B63\u6587 %d \u5B57\u8282\u8D85\u51FA\u4F01\u5FAE\u4E0A\u9650 %d", contentLen, weComMarkdownLimit)
	}
	if contentLen == 0 {
		t.Fatal("\u6B63\u6587\u4E3A\u7A7A")
	}
}

func TestWeComRateLimitIsRetryableButKeyErrorIsPermanent(t *testing.T) {
	limited := capturePost(t, `{"errcode":45009,"errmsg":"api freq out of limit"}`, nil)
	_, err := (weComChannel{}).Send(context.Background(), map[string]any{"webhook": limited.URL}, singleMsg())
	if err == nil || IsPermanent(err) {
		t.Fatalf("45009 \u662F\u6EDA\u52A8\u7A97\u53E3\u9650\u6D41,\u5E94\u53EF\u91CD\u8BD5,\u5F97\u5230 %v", err)
	}

	badKey := capturePost(t, `{"errcode":93000,"errmsg":"invalid webhook url"}`, nil)
	_, err = (weComChannel{}).Send(context.Background(), map[string]any{"webhook": badKey.URL}, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("93000 \u662F key \u65E0\u6548,\u91CD\u8BD5\u4E0D\u4F1A\u81EA\u6108,\u5E94\u4E3A\u6C38\u4E45\u5931\u8D25,\u5F97\u5230 %v", err)
	}
}

func TestFeishuCardStructureAndSign(t *testing.T) {
	const secret = "SECtest123"
	srv := capturePost(t, `{"code":0,"msg":"success"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["msg_type"] != "interactive" {
			t.Fatalf("\u5E94\u53D1\u4EA4\u4E92\u5F0F\u5361\u7247,\u5F97\u5230 %v", body["msg_type"])
		}
		card, _ := body["card"].(map[string]any)
		header, _ := card["header"].(map[string]any)
		if header["template"] != "orange" {
			t.Errorf("high \u7EA7\u522B\u5E94\u4E3A orange \u914D\u8272,\u5F97\u5230 %v", header["template"])
		}

		if body["sign"] == nil || body["timestamp"] == nil {
			t.Fatalf("\u7F3A\u5C11\u52A0\u7B7E\u53C2\u6570: %v", body)
		}

		elements, _ := card["elements"].([]any)
		foundButton := false
		for _, e := range elements {
			em, _ := e.(map[string]any)
			if em["tag"] != "action" {
				continue
			}
			actions, _ := em["actions"].([]any)
			for _, a := range actions {
				am, _ := a.(map[string]any)
				if am["url"] == "https://forge.local/function/findings/detail?id=42" {
					foundButton = true
				}
			}
		}
		if !foundButton {
			t.Fatal("\u5361\u7247\u91CC\u6CA1\u6709\u6307\u5411\u8BE6\u60C5\u9875\u7684\u6309\u94AE")
		}
	})
	cfg := map[string]any{"webhook": srv.URL, "secret": secret}
	if _, err := (feishuChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestFeishuWithoutSecretOmitsSign(t *testing.T) {
	srv := capturePost(t, `{"code":0,"msg":"success"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["sign"] != nil || body["timestamp"] != nil {
			t.Fatalf("\u672A\u914D\u7F6E secret \u65F6\u4E0D\u5E94\u5E26\u52A0\u7B7E\u53C2\u6570: %v", body)
		}
	})
	if _, err := (feishuChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL}, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestTelegramEscapesHTMLInUntrustedContent(t *testing.T) {
	var text string
	srv := capturePost(t, `{"ok":true}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		text, _ = body["text"].(string)
		if body["parse_mode"] != "HTML" {
			t.Fatalf("\u5E94\u4F7F\u7528 HTML \u89E3\u6790\u6A21\u5F0F,\u5F97\u5230 %v", body["parse_mode"])
		}
	})
	m := Message{Items: []Item{{
		Severity: "high",

		Name:    `<script>alert(1)</script>`,
		Summary: "a & b < c",
	}}}
	if _, err := (telegramChannel{}).Send(context.Background(),
		map[string]any{"bot_token": "tok", "chat_id": "1", "base_url": srv.URL}, m); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
	if strings.Contains(text, "<script>") {
		t.Fatalf("\u672A\u8F6C\u4E49 HTML,\u5B58\u5728\u6CE8\u5165: %q", text)
	}
	if !strings.Contains(text, "&lt;script&gt;") {
		t.Fatalf("\u671F\u671B\u8F6C\u4E49\u540E\u7684\u5B9E\u4F53,\u5F97\u5230 %q", text)
	}
	if !strings.Contains(text, "a &amp; b") {
		t.Fatalf("& \u672A\u8F6C\u4E49,\u5F97\u5230 %q", text)
	}
}

func TestTelegramErrorClassification(t *testing.T) {
	rateLimited := capturePost(t, `{"ok":false,"error_code":429,"description":"Too Many Requests"}`, nil)
	_, err := (telegramChannel{}).Send(context.Background(),
		map[string]any{"bot_token": "tok", "chat_id": "1", "base_url": rateLimited.URL}, singleMsg())
	if err == nil || IsPermanent(err) {
		t.Fatalf("429 \u5E94\u53EF\u91CD\u8BD5,\u5F97\u5230 %v", err)
	}

	forbidden := capturePost(t, `{"ok":false,"error_code":403,"description":"bot was blocked by the user"}`, nil)
	_, err = (telegramChannel{}).Send(context.Background(),
		map[string]any{"bot_token": "tok", "chat_id": "1", "base_url": forbidden.URL}, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("403 \u662F\u914D\u7F6E\u95EE\u9898,\u5E94\u4E3A\u6C38\u4E45\u5931\u8D25,\u5F97\u5230 %v", err)
	}
}

func TestWebhookDefaultTemplateProducesValidJSON(t *testing.T) {

	srv := capturePost(t, `{"ok":true}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["title"] != "[\U0001F7E0 High] Login \"SQL injection\" risk" {
			t.Errorf("\u6807\u9898\u672A\u6B63\u786E\u8FD8\u539F: %v", body["title"])
		}
		items, _ := body["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("items \u6570\u91CF\u5E94\u4E3A 1,\u5F97\u5230 %d", len(items))
		}
		it, _ := items[0].(map[string]any)
		if it["summary"] != "parameter id\nnot filtered, causing injection" {
			t.Errorf("\u6458\u8981\u672A\u6B63\u786E\u8FD8\u539F: %v", it["summary"])
		}

		if _, ok := it["finding_id"].(float64); !ok {
			t.Errorf("finding_id \u5E94\u4E3A\u6570\u5B57,\u5F97\u5230 %T", it["finding_id"])
		}
	})
	if _, err := (webhookChannel{}).Send(context.Background(), map[string]any{"url": srv.URL}, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestWebhookCustomTemplateAndHeaders(t *testing.T) {
	srv := capturePost(t, `{"ok":true}`, func(t *testing.T, body map[string]any, r *http.Request) {
		if r.Header.Get("X-Token") != "s3cret" {
			t.Errorf("\u81EA\u5B9A\u4E49\u5934\u4E22\u5931: %v", r.Header)
		}
		if body["msg"] != "3 items" {
			t.Errorf("\u81EA\u5B9A\u4E49\u6A21\u677F\u6E32\u67D3\u6709\u8BEF: %v", body["msg"])
		}
		if body["first"] != "finding1" {
			t.Errorf("range \u63D0\u53D6\u6709\u8BEF: %v", body["first"])
		}
	})
	cfg := map[string]any{
		"url":           srv.URL,
		"headers":       map[string]any{"X-Token": "s3cret"},
		"body_template": `{"msg": {{json (printf "%d items" .Count)}}, "first": {{json (index .Items 0).Name}}}`,
	}
	if _, err := (webhookChannel{}).Send(context.Background(), cfg, batchMsg(3)); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
}

func TestWebhookRejectsNonJSONRenderResult(t *testing.T) {
	cfg := map[string]any{"url": "https://example.com/hook", "body_template": `not json at all`}
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("\u6E32\u67D3\u7ED3\u679C\u975E JSON \u5E94\u4E3A\u6C38\u4E45\u5931\u8D25(\u6A21\u677F\u5199\u9519\u4E86,\u91CD\u8BD5\u65E0\u7528),\u5F97\u5230 %v", err)
	}
}

func TestWebhookValidateCatchesBadConfigEarly(t *testing.T) {
	bad := []map[string]any{
		{},
		{"url": "file:///etc/passwd"},
		{"url": "https://example.com", "method": "DELETE"},
		{"url": "https://example.com", "body_template": `{{.Items.`},
	}
	for i, cfg := range bad {
		if err := (webhookChannel{}).Validate(cfg); err == nil {
			t.Errorf("\u7B2C %d \u7EC4\u914D\u7F6E\u5E94\u88AB\u62D2\u7EDD: %v", i, cfg)
		}
	}
}

func TestEmailMessageIsWellFormed(t *testing.T) {
	msg, err := buildEmailMessage("forge@example.com", []string{"a@example.com", "b@example.com"}, singleMsg())
	if err != nil {
		t.Fatalf("\u7EC4\u88C5\u90AE\u4EF6\u5931\u8D25: %v", err)
	}
	if !strings.HasPrefix(msg, "From: forge@example.com\r\n") {
		t.Fatalf("From \u5934\u6709\u8BEF:\n%s", msg)
	}
	if !strings.Contains(msg, "To: a@example.com, b@example.com\r\n") {
		t.Fatalf("To \u5934\u6709\u8BEF:\n%s", msg)
	}

	if !strings.Contains(msg, "Subject: =?utf-8?") {
		t.Fatalf("\u4E3B\u9898\u672A\u505A RFC 2047 \u7F16\u7801:\n%s", msg)
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(mustExtractHeader(t, msg, "Subject")); err != nil {
		t.Fatalf("\u4E3B\u9898\u65E0\u6CD5\u89E3\u7801: %v", err)
	} else if !strings.Contains(dec, "SQL injection") {
		t.Fatalf("\u4E3B\u9898\u89E3\u7801\u540E\u5185\u5BB9\u6709\u8BEF: %q", dec)
	}

	parts := strings.SplitN(msg, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatal("\u90AE\u4EF6\u7F3A\u5C11\u5934/\u4F53\u5206\u9694")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimSpace(parts[1]), "\r\n", ""))
	if err != nil {
		t.Fatalf("\u6B63\u6587 base64 \u89E3\u7801\u5931\u8D25: %v", err)
	}
	html := string(decoded)
	if !strings.HasPrefix(html, "<div") {
		t.Fatalf("\u6B63\u6587\u4E0D\u662F HTML: %.80s", html)
	}

	if !strings.Contains(html, `"SQL injection"`) {
		t.Fatalf("\u6807\u9898\u4E2D\u7684\u5F15\u53F7\u5728\u6587\u672C\u4F4D\u7F6E\u5E94\u539F\u6837\u4FDD\u7559: %.200s", html)
	}
}

func TestEmailEscapesStructuralInjection(t *testing.T) {
	m := Message{
		Items: []Item{{
			Severity:  "high",
			Name:      `<script>alert(1)</script>`,
			Summary:   "a & b > c",
			DetailURL: `https://forge.local/x?a="onmouseover=alert(1)`,
		}},
	}
	html := htmlBody(m, 0)
	if strings.Contains(html, "<script>") {
		t.Fatalf("\u6807\u9898\u672A\u8F6C\u4E49,\u53EF\u6CE8\u5165\u6807\u7B7E: %s", html)
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("\u671F\u671B\u8F6C\u4E49\u540E\u7684\u5B9E\u4F53: %s", html)
	}
	if !strings.Contains(html, "a &amp; b &gt; c") {
		t.Fatalf("& \u4E0E > \u672A\u8F6C\u4E49: %s", html)
	}

	if strings.Contains(html, `onmouseover=alert(1)">`) {
		t.Fatalf("href \u5C5E\u6027\u672A\u6B63\u786E\u8F6C\u4E49: %s", html)
	}
	if !strings.Contains(html, "&quot;") {
		t.Fatalf("\u5C5E\u6027\u4F4D\u7F6E\u7684\u5F15\u53F7\u5E94\u88AB\u8F6C\u4E49: %s", html)
	}
}

func mustExtractHeader(t *testing.T, msg, name string) string {
	t.Helper()
	for _, line := range strings.Split(msg, "\r\n") {
		if strings.HasPrefix(line, name+": ") {
			return strings.TrimPrefix(line, name+": ")
		}
	}
	t.Fatalf("\u672A\u627E\u5230 %s \u5934", name)
	return ""
}

func TestChannelValidateReportsMissingFields(t *testing.T) {

	cases := []struct {
		kind   string
		cfg    map[string]any
		substr string
	}{
		{KindDingTalk, map[string]any{}, "Webhook"},
		{KindFeishu, map[string]any{}, "Webhook"},
		{KindWeCom, map[string]any{}, "Webhook"},
		{KindTelegram, map[string]any{}, "Bot Token"},
		{KindTelegram, map[string]any{"bot_token": "t"}, "Chat ID"},
		{KindEmail, map[string]any{}, "SMTP"},
		{KindEmail, map[string]any{"host": "h"}, "port"},
		{KindEmail, map[string]any{"host": "h", "port": 587, "from": "f"}, "recipient"},
	}
	for _, tc := range cases {
		ch, ok := Get(tc.kind)
		if !ok {
			t.Fatalf("\u6E20\u9053 %s \u672A\u6CE8\u518C", tc.kind)
		}
		err := ch.Validate(tc.cfg)
		if err == nil {
			t.Errorf("%s \u914D\u7F6E %v \u5E94\u6821\u9A8C\u5931\u8D25", tc.kind, tc.cfg)
			continue
		}
		if !strings.Contains(err.Error(), tc.substr) {
			t.Errorf("%s \u7684\u9519\u8BEF\u4FE1\u606F\u5E94\u63D0\u5230 %q,\u5F97\u5230 %q", tc.kind, tc.substr, err.Error())
		}
	}
}

func TestEmailSMTPErrorClassification(t *testing.T) {
	cases := []struct {
		reply     string
		permanent bool
	}{
		{"450 4.7.1 Greylisting in action, please come back later", false},
		{"451 4.3.0 Temporary system failure", false},
		{"452 4.2.2 Mailbox full", false},
		{"550 5.1.1 User unknown", true},
		{"553 5.1.3 Bad address syntax", true},
		{"554 5.7.1 Relay access denied", true},

		{"unexpected EOF", false},
		{"", false},
	}
	for _, tc := range cases {
		err := smtpStageError("\u6536\u4EF6\u4EBA\u88AB\u62D2", errors.New(tc.reply))
		if got := IsPermanent(err); got != tc.permanent {
			t.Errorf("\u5E94\u7B54 %q: \u671F\u671B permanent=%v \u5F97\u5230 %v", tc.reply, tc.permanent, got)
		}

		if tc.reply != "" && !strings.Contains(err.Error(), tc.reply) {
			t.Errorf("\u5E94\u7B54 %q \u7684\u539F\u6587\u88AB\u4E22\u5F03: %v", tc.reply, err)
		}
	}
}

func TestRegistryCoversAllKinds(t *testing.T) {

	want := []string{KindDingTalk, KindEmail, KindFeishu, KindTelegram, KindWebhook, KindWeCom}
	got := Kinds()
	if len(got) != len(want) {
		t.Fatalf("\u6E20\u9053\u6570\u91CF\u5E94\u4E3A %d,\u5F97\u5230 %d: %v", len(want), len(got), got)
	}
	for _, k := range want {
		if !ValidKind(k) {
			t.Errorf("\u6E20\u9053 %s \u672A\u6CE8\u518C", k)
		}
		if ch, ok := Get(k); !ok || ch.Kind() != k {
			t.Errorf("\u6E20\u9053 %s \u7684 Kind() \u4E0E\u6CE8\u518C\u952E\u4E0D\u4E00\u81F4", k)
		}
	}
	if ValidKind("nope") {
		t.Error("\u672A\u6CE8\u518C\u7684\u7C7B\u578B\u4E0D\u5E94\u901A\u8FC7\u6821\u9A8C")
	}
}

func TestPermanentErrorUnwrap(t *testing.T) {
	base := &permanentSentinel{}
	err := Permanent(base)
	if !IsPermanent(err) {
		t.Fatal("\u5E94\u8BC6\u522B\u4E3A\u6C38\u4E45\u5931\u8D25")
	}
	if !strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("\u9519\u8BEF\u4FE1\u606F\u5E94\u900F\u4F20\u5E95\u5C42: %v", err)
	}
	if Permanent(nil) != nil {
		t.Fatal("Permanent(nil) \u5FC5\u987B\u8FD4\u56DE nil")
	}
	if IsPermanent(nil) {
		t.Fatal("nil \u4E0D\u662F\u6C38\u4E45\u5931\u8D25")
	}
}

type permanentSentinel struct{}

func (*permanentSentinel) Error() string { return "sentinel" }
