package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

//

//

//

var credentialCases = []struct {
	name   string
	ch     Channel
	cfg    map[string]any
	secret string
}{
	{
		name:   "\u9489\u9489 access_token \u5728 query",
		ch:     dingTalkChannel{},
		cfg:    map[string]any{"webhook": "http://127.0.0.1:1/robot/send?access_token=" + leakProbeToken},
		secret: leakProbeToken,
	},
	{
		name:   "\u4F01\u4E1A\u5FAE\u4FE1 key \u5728 query",
		ch:     weComChannel{},
		cfg:    map[string]any{"webhook": "http://127.0.0.1:1/cgi-bin/webhook/send?key=" + leakProbeToken},
		secret: leakProbeToken,
	},
	{
		name:   "\u98DE\u4E66 hook id \u5728\u8DEF\u5F84\u672B\u6BB5",
		ch:     feishuChannel{},
		cfg:    map[string]any{"webhook": "http://127.0.0.1:1/open-apis/bot/v2/hook/" + leakProbeToken},
		secret: leakProbeToken,
	},
	{
		name:   "Telegram bot token \u5728\u8DEF\u5F84\u4E2D\u6BB5",
		ch:     telegramChannel{},
		cfg:    map[string]any{"bot_token": leakProbeToken, "chat_id": "1", "base_url": "http://127.0.0.1:1"},
		secret: leakProbeToken,
	},
	{
		name:   "\u9489\u9489\u52A0\u7B7E\u5BC6\u94A5",
		ch:     dingTalkChannel{},
		cfg:    map[string]any{"webhook": "http://127.0.0.1:1/robot/send", "secret": leakProbeToken},
		secret: leakProbeToken,
	},
}

const leakProbeToken = "LEAKPROBE0123456789abcdef"

func TestChannelErrorsNeverLeakCredentials(t *testing.T) {
	for _, tc := range credentialCases {
		t.Run(tc.name, func(t *testing.T) {

			_, err := tc.ch.Send(context.Background(), tc.cfg, Message{
				Items: []Item{{FindingID: 1, Severity: "high", Name: "\u6CC4\u9732\u63A2\u9488"}},
			})
			if err == nil {
				t.Fatal("\u5BF9\u4E0D\u53EF\u8FBE\u5730\u5740\u5E94\u62A5\u9519")
			}
			assertNoSecret(t, err.Error(), tc.secret)
		})
	}
}

func TestChannelErrorsNeverLeakCredentialsInPermanentPath(t *testing.T) {
	cases := []struct {
		name string
		ch   Channel
		cfg  map[string]any
	}{

		{"\u9489\u9489\u5730\u5740\u975E\u6CD5", dingTalkChannel{}, map[string]any{"webhook": "file:///" + leakProbeToken}},
		{"\u4F01\u5FAE\u5730\u5740\u975E\u6CD5", weComChannel{}, map[string]any{"webhook": "gopher://" + leakProbeToken}},
		{"\u98DE\u4E66\u5730\u5740\u975E\u6CD5", feishuChannel{}, map[string]any{"webhook": "ftp://" + leakProbeToken + "/hook"}},
		{"Telegram API \u5730\u5740\u975E\u6CD5", telegramChannel{}, map[string]any{"bot_token": "tok", "chat_id": "1", "base_url": "file://" + leakProbeToken}},
		{"\u901A\u7528 Webhook \u5730\u5740\u975E\u6CD5", webhookChannel{}, map[string]any{"url": "javascript:" + leakProbeToken}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.ch.Send(context.Background(), tc.cfg, Message{Items: []Item{{Severity: "high"}}})
			if err == nil {
				t.Fatal("\u975E\u6CD5\u914D\u7F6E\u5E94\u62A5\u9519")
			}
			assertNoSecret(t, err.Error(), leakProbeToken)
		})
	}
}

func assertNoSecret(t *testing.T, text, secret string) {
	t.Helper()
	if strings.Contains(text, secret) {
		t.Fatalf("\u9519\u8BEF\u6587\u672C\u6CC4\u9732\u4E86\u51ED\u636E %q:\n    %s", secret, text)
	}
}

func TestRedactRequestTargetKeepsOnlySchemeAndHost(t *testing.T) {
	cases := map[string]string{
		"https://oapi.dingtalk.com/robot/send?access_token=S1":    "https://oapi.dingtalk.com/...",
		"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=S2": "https://qyapi.weixin.qq.com/...",
		"https://open.feishu.cn/open-apis/bot/v2/hook/S3":         "https://open.feishu.cn/...",
		"https://api.telegram.org/botS4/sendMessage":              "https://api.telegram.org/...",
		"http://10.0.0.5:8080/hook":                               "http://10.0.0.5:8080/...",
	}
	for in, want := range cases {
		got := redactRequestTarget(in)
		if got != want {
			t.Errorf("redactRequestTarget(%q) = %q,\u671F\u671B %q", in, got, want)
		}

		if parts := strings.SplitN(in, "://", 2); len(parts) == 2 {
			if hostAndRest := strings.SplitN(parts[1], "/", 2); len(hostAndRest) == 2 && hostAndRest[1] != "" {
				if strings.Contains(got, hostAndRest[1]) {
					t.Errorf("\u8131\u654F\u540E\u4ECD\u542B\u8DEF\u5F84/\u67E5\u8BE2\u7247\u6BB5 %q: %q", hostAndRest[1], got)
				}
			}
		}
	}

	for _, bad := range []string{"", "://", "not a url", "http://"} {
		if got := redactRequestTarget(bad); strings.Contains(got, bad) && bad != "" {
			t.Errorf("\u4E0D\u53EF\u89E3\u6790\u8F93\u5165 %q \u88AB\u56DE\u663E\u4E3A %q", bad, got)
		}
	}
}

func TestRedactTransportErrorStripsURL(t *testing.T) {
	inner := errors.New("dial tcp 127.0.0.1:1: connect: connection refused")
	uerr := &url.Error{
		Op:  "Post",
		URL: "https://api.telegram.org/bot" + leakProbeToken + "/sendMessage",
		Err: inner,
	}
	got := redactTransportError(uerr)
	assertNoSecret(t, got, leakProbeToken)
	if !strings.Contains(got, "api.telegram.org") {
		t.Errorf("\u5E94\u4FDD\u7559 host \u4EE5\u4FBF\u6392\u67E5,\u5F97\u5230 %q", got)
	}
	if !strings.Contains(got, "connection refused") {
		t.Errorf("\u5E94\u4FDD\u7559\u5E95\u5C42\u539F\u56E0\u4EE5\u4FBF\u6392\u67E5,\u5F97\u5230 %q", got)
	}

	if !strings.Contains(got, "Post") {
		t.Errorf("\u5E94\u4FDD\u7559\u64CD\u4F5C\u540D,\u5F97\u5230 %q", got)
	}
}

func TestRedactURLsInTextHandlesFallback(t *testing.T) {
	in := fmt.Sprintf("\u62D2\u7EDD\u8DE8\u4E3B\u673A\u91CD\u5B9A\u5411(a.example -> http://b.example/bot%s/send)", leakProbeToken)
	got := redactURLsInText(in)
	assertNoSecret(t, got, leakProbeToken)
	if !strings.Contains(got, "http://b.example/...") {
		t.Errorf("\u5E94\u628A\u5730\u5740\u66FF\u6362\u4E3A\u8131\u654F\u5F62\u6001,\u5F97\u5230 %q", got)
	}

	if plain := "dial tcp: connection refused"; redactURLsInText(plain) != plain {
		t.Error("\u4E0D\u542B\u5730\u5740\u7684\u6587\u672C\u4E0D\u5E94\u88AB\u6539\u52A8")
	}
}

func TestCrossHostRedirectRefused(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/robot/send?access_token="+leakProbeToken, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": redirector.URL + "/robot/send?access_token=" + leakProbeToken},
		Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("\u8DE8\u4E3B\u673A\u91CD\u5B9A\u5411\u5E94\u88AB\u62D2\u7EDD")
	}
	if hit {
		t.Fatal("\u8DF3\u8F6C\u76EE\u6807\u88AB\u8BBF\u95EE\u4E86----\u51ED\u636E\u5DF2\u968F\u91CD\u5B9A\u5411\u5916\u6CC4")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

func TestSameHostRedirectAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robot/send" {

			http.Redirect(w, r, "/robot/send/", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"},
		Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("\u540C\u4E3B\u673A\u91CD\u5B9A\u5411\u4E0D\u5E94\u88AB\u62D2\u7EDD: %v", err)
	}
}
