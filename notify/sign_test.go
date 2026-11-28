package notify

import (
	"net/url"
	"testing"
	"time"
)

// Reference values computed independently by OpenSSL, not by this package's own implementation --
// otherwise the tests would only prove "code hasn't changed", not "algorithm is correct".
//
//	TS=1700000000000, SECRET=SECtest123
//	DingTalk: printf '%s\n%s' "$TS" "$SECRET" | openssl dgst -sha256 -hmac "$SECRET" -binary | openssl base64 -A
//	          -> w3RMHXzixTMdzr8OHJUmVLS4IoPJVdu+Ut1LE48MePE=
//	Feishu:   printf '' | openssl dgst -sha256 -hmac "$(printf '%s\n%s' "$TS" "$SECRET")" -binary | openssl base64 -A
//	          -> Hd4xFWQU6R6ad4nzy4ETIznzlqebqH7xcTFVmONTudo=
const (
	signTestTSMillis = int64(1700000000000)
	signTestSecret   = "SECtest123"
	dingTalkExpected = "w3RMHXzixTMdzr8OHJUmVLS4IoPJVdu+Ut1LE48MePE="
	feishuExpected   = "Hd4xFWQU6R6ad4nzy4ETIznzlqebqH7xcTFVmONTudo="
)

func TestDingTalkSignMatchesReference(t *testing.T) {
	got, err := dingTalkSignedURL("https://oapi.dingtalk.com/robot/send?access_token=tok", signTestSecret, time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatalf("\u7B7E\u540D\u5931\u8D25: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("\u4EA7\u51FA\u5730\u5740\u4E0D\u53EF\u89E3\u6790: %v", err)
	}
	q := u.Query()
	if q.Get("sign") != dingTalkExpected {
		t.Errorf("\u7B7E\u540D\u4E0D\u7B26\n\u671F\u671B %s\n\u5F97\u5230 %s", dingTalkExpected, q.Get("sign"))
	}
	if q.Get("timestamp") != "1700000000000" {
		t.Errorf("\u65F6\u95F4\u6233\u5E94\u4E3A\u6BEB\u79D2\u4E14\u539F\u6837\u5E26\u4E0A,\u5F97\u5230 %q", q.Get("timestamp"))
	}

	if q.Get("access_token") != "tok" {
		t.Errorf("\u539F\u6709 query \u53C2\u6570\u4E22\u5931,\u5F97\u5230 %q", q.Get("access_token"))
	}
}

func TestFeishuSignMatchesReference(t *testing.T) {
	got := feishuSign("1700000000000", signTestSecret)
	if got != feishuExpected {
		t.Errorf("\u7B7E\u540D\u4E0D\u7B26\n\u671F\u671B %s\n\u5F97\u5230 %s", feishuExpected, got)
	}
}

func TestSignAlgorithmsDiffer(t *testing.T) {
	ts := "1700000000000"
	dingURL, err := dingTalkSignedURL("https://example.com/hook", signTestSecret, time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatal(err)
	}
	dq, _ := url.Parse(dingURL)
	if dq.Query().Get("sign") == feishuSign(ts, signTestSecret) {
		t.Fatal("\u9489\u9489\u4E0E\u98DE\u4E66\u7B7E\u540D\u76F8\u540C,\u8BF4\u660E\u5176\u4E2D\u4E00\u5BB6\u7684\u7B97\u6CD5\u5B9E\u73B0\u9519\u4E86")
	}
}

func TestDingTalkNoSecretLeavesURLUntouched(t *testing.T) {

	const hook = "https://oapi.dingtalk.com/robot/send?access_token=tok"
	got, err := dingTalkSignedURL(hook, "", time.UnixMilli(signTestTSMillis))
	if err != nil {
		t.Fatal(err)
	}
	if got != hook {
		t.Fatalf("\u672A\u914D\u7F6E secret \u65F6\u5730\u5740\u4E0D\u5E94\u6539\u52A8,\u5F97\u5230 %q", got)
	}
}

func TestValidateHTTPURL(t *testing.T) {
	ok := []string{"https://example.com/hook", "http://10.0.0.1:8080/x?y=1"}
	for _, s := range ok {
		if err := validateHTTPURL(s); err != nil {
			t.Errorf("%q \u5E94\u88AB\u63A5\u53D7: %v", s, err)
		}
	}

	bad := []string{"", "file:///etc/passwd", "ftp://example.com", "https://", "gopher://x"}
	for _, s := range bad {
		if err := validateHTTPURL(s); err == nil {
			t.Errorf("%q \u5E94\u88AB\u62D2\u7EDD", s)
		}
	}
}
