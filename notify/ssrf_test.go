package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

//

func TestMain(m *testing.M) {

	_ = os.Setenv(AllowLocalTargetsEnv, "1")
	os.Exit(m.Run())
}

func TestDialGuardRejectsLoopbackByDefault(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "") // \u5173\u6389\u9003\u751F\u53E3 = \u9ED8\u8BA4\u884C\u4E3A
	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("\u9ED8\u8BA4\u4E0D\u5E94\u5141\u8BB8\u6295\u9012\u5230\u73AF\u56DE\u5730\u5740")
	}
	if hit {
		t.Fatal("\u8BF7\u6C42\u5DF2\u7ECF\u6253\u5230\u4E86\u672C\u673A\u670D\u52A1----\u5B88\u536B\u6CA1\u751F\u6548")
	}

	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("\u62D2\u7EDD\u4FE1\u606F\u5E94\u8BF4\u660E\u5982\u4F55\u663E\u5F0F\u653E\u5F00: %v", err)
	}
}

func TestNotificationTransportDoesNotUseProxy(t *testing.T) {
	if notifyTransport.Proxy != nil {
		t.Fatal("notification transport must bypass HTTP proxies so its dial guard sees the destination")
	}
}

func TestDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("\u663E\u5F0F\u653E\u5F00\u540E\u5E94\u53EF\u6295\u9012: %v", err)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"169.254.169.254", // \u4E91\u5143\u6570\u636E\u7AEF\u70B9----\u672C\u51FD\u6570\u5B58\u5728\u7684\u4E3B\u8981\u7406\u7531
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", // IPv4-mapped \u5F62\u5F0F\u5FC5\u987B\u8FD8\u539F\u540E\u518D\u5224,\u5426\u5219\u662F\u7ED5\u8FC7\u53E3
		"",
	}
	for _, s := range blocked {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s \u5E94\u88AB\u62D2\u7EDD", s)
		}
	}

	allowed := []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s \u5E94\u88AB\u653E\u884C(\u79C1\u7F51\u662F\u5E38\u89C1\u7684\u5408\u6CD5\u6295\u9012\u76EE\u6807)", s)
		}
	}
}

func TestValidateHTTPURLRejectsLiteralPrivateTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, raw := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/hook",
	} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s \u5E94\u5728\u914D\u7F6E\u9636\u6BB5\u88AB\u62D2\u7EDD", raw)
		}
	}

	for _, raw := range []string{"https://oapi.dingtalk.com/robot/send", "http://10.0.0.9/hook"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("%s \u5E94\u901A\u8FC7\u6821\u9A8C: %v", raw, err)
		}
	}
}

//

func TestValidateHTTPURLErrorNeverLeaksCredentials(t *testing.T) {
	cases := []string{
		"http://127.0.0.1/%zz?access_token=" + leakProbeToken,         // \u975E\u6CD5\u767E\u5206\u53F7\u8F6C\u4E49
		"https://a.example.com:port/x?access_token=" + leakProbeToken, // \u7AEF\u53E3\u975E\u6570\u5B57
		"http://[::1?access_token=" + leakProbeToken,                  // \u62EC\u53F7\u4E0D\u914D\u5BF9
	}
	for _, raw := range cases {

		if _, err := url.Parse(raw); err == nil {
			t.Errorf("%q \u672C\u5E94\u89E3\u6790\u5931\u8D25,\u5426\u5219\u8FD9\u6761\u7528\u4F8B\u6CA1\u6709\u8986\u76D6\u5230\u76EE\u6807\u5206\u652F", raw)
			continue
		}
		err := validateHTTPURL(raw)
		if err == nil {
			t.Errorf("%q \u5E94\u6821\u9A8C\u5931\u8D25", raw)
			continue
		}
		assertNoSecret(t, err.Error(), leakProbeToken)
	}

	t.Setenv(AllowLocalTargetsEnv, "")
	err := (dingTalkChannel{}).Validate(map[string]any{"webhook": cases[0]})
	if err == nil {
		t.Fatal("\u975E\u6CD5\u5730\u5740\u5E94\u6821\u9A8C\u5931\u8D25")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

//

//

func TestEmailDialGuardRejectsLoopbackByDefault(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "") // \u5173\u6389\u9003\u751F\u53E3 = \u9ED8\u8BA4\u884C\u4E3A
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("\u9ED8\u8BA4\u4E0D\u5E94\u5141\u8BB8\u628A\u90AE\u4EF6\u6295\u9012\u5230\u73AF\u56DE\u5730\u5740")
	}

	if f.sawCommand("EHLO") || f.sawCommand("HELO") {
		t.Fatal("SMTP \u4F1A\u8BDD\u5DF2\u7ECF\u5EFA\u7ACB----\u5B88\u536B\u6CA1\u751F\u6548")
	}

	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("\u62D2\u7EDD\u4FE1\u606F\u5E94\u8BF4\u660E\u5982\u4F55\u663E\u5F0F\u653E\u5F00: %v", err)
	}
}

func TestEmailDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("\u663E\u5F0F\u653E\u5F00\u540E\u672C\u673A SMTP \u5E94\u53EF\u6295\u9012: %v", err)
	}
	if !f.sawCommand("EHLO") {
		t.Fatal("\u672A\u770B\u5230 EHLO----\u4F1A\u8BDD\u6CA1\u771F\u6B63\u5EFA\u7ACB")
	}
}
