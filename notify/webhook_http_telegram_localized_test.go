package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestTelegramItemLabelsEnglish checks the Telegram single-item labels are English
// and ASCII data renders without CJK.
func TestTelegramItemLabelsEnglish(t *testing.T) {
	m := Message{
		HomeURL: "https://example.com/panel",
		Items: []Item{{
			Name:       "sqli-login",
			VulnClass:  "injection",
			Severity:   "high",
			Summary:    "login form is injectable",
			Assets:     []string{"host-a.example.com"},
			DetailURL:  "https://example.com/f/1",
			FromStatus: "pending",
			ToStatus:   "fixed",
		}},
	}
	out, kept := telegramHTML(m)
	if kept != 1 {
		t.Fatalf("single message should report 1 item, got %d", kept)
	}
	if hasHan(out) || hasHangul(out) {
		t.Errorf("Telegram body still contains CJK:\n%s", out)
	}
	for _, want := range []string{"Status change", "Type", "Assets", "Summary", "View details"} {
		if !strings.Contains(out, want) {
			t.Errorf("Telegram body missing label %q:\n%s", want, out)
		}
	}
}

// TestTelegramBatchTitleEnglish checks the digest title overflow/time-window
// branches are English and match markdownTitle.
func TestTelegramBatchTitleEnglish(t *testing.T) {
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	over := telegramBatchTitle(Message{WindowMinutes: 30}, items, 5)
	assertEnglish(t, "telegramBatchTitle(overflow)", over)
	for _, want := range []string{"Vulnerability Summary . 5 total", "showing the first 2", "remaining 3", "next message", "Last 30 minutes"} {
		if !strings.Contains(over, want) {
			t.Errorf("overflow title missing %q: %q", want, over)
		}
	}

	full := telegramBatchTitle(Message{}, items, 2)
	assertEnglish(t, "telegramBatchTitle(full)", full)
	if !strings.Contains(full, "Vulnerability Summary . 2 total") {
		t.Errorf("full title should contain 'Vulnerability Summary . 2 total': %q", full)
	}
	if strings.Contains(full, "next message") {
		t.Errorf("full title should not mention the next message: %q", full)
	}
}

// TestTelegramValidateEnglish checks required-field errors are English and name the
// missing field.
func TestTelegramValidateEnglish(t *testing.T) {
	if err := (telegramChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("missing bot_token should fail validation")
	} else {
		assertEnglish(t, "telegram Validate(bot_token)", err.Error())
		if !strings.Contains(err.Error(), "Bot Token") {
			t.Errorf("error should mention Bot Token: %q", err.Error())
		}
	}
	if err := (telegramChannel{}).Validate(map[string]any{"bot_token": "t"}); err == nil {
		t.Fatal("missing chat_id should fail validation")
	} else {
		assertEnglish(t, "telegram Validate(chat_id)", err.Error())
		if !strings.Contains(err.Error(), "Chat ID") {
			t.Errorf("error should mention Chat ID: %q", err.Error())
		}
	}
}

// TestWebhookValidateEnglish checks the generic webhook validation errors are English.
func TestWebhookValidateEnglish(t *testing.T) {
	if err := (webhookChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("missing url should fail validation")
	} else {
		assertEnglish(t, "webhook Validate(url)", err.Error())
		if !strings.Contains(err.Error(), "Target URL") {
			t.Errorf("error should mention Target URL: %q", err.Error())
		}
	}
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "method": "DELETE"}); err == nil {
		t.Fatal("DELETE should fail validation")
	} else {
		assertEnglish(t, "webhook Validate(method)", err.Error())
		if !strings.Contains(err.Error(), "GET/POST/PUT/PATCH") {
			t.Errorf("error should list allowed methods: %q", err.Error())
		}
	}
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "body_template": "{{"}); err == nil {
		t.Fatal("broken template should fail validation")
	} else {
		assertEnglish(t, "webhook Validate(template)", err.Error())
		if !strings.Contains(err.Error(), "template") {
			t.Errorf("error should mention the template: %q", err.Error())
		}
	}
}

// TestValidateHTTPURLEnglish checks the shared URL validation helper returns English.
func TestValidateHTTPURLEnglish(t *testing.T) {
	if err := validateHTTPURL("ftp://example.com/x"); err == nil {
		t.Fatal("ftp scheme should be rejected")
	} else {
		assertEnglish(t, "validateHTTPURL(scheme)", err.Error())
		if !strings.Contains(err.Error(), "http") {
			t.Errorf("error should mention the supported schemes: %q", err.Error())
		}
	}
	if err := validateHTTPURL("http://"); err == nil {
		t.Fatal("hostless URL should be rejected")
	} else {
		assertEnglish(t, "validateHTTPURL(host)", err.Error())
	}
}

// TestHTTPLocalTargetBlockedEnglish checks the local/link-local block error is
// English and names the opt-in environment variable.
func TestHTTPLocalTargetBlockedEnglish(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	err := blockInternalDial("tcp", "127.0.0.1:25", nil)
	if err == nil {
		t.Fatal("local addresses should be blocked by default")
	}
	assertEnglish(t, "blockInternalDial", err.Error())
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("block error should name the opt-in variable %s: %q", AllowLocalTargetsEnv, err.Error())
	}
}

// TestHTTPRedactHelpersEnglish checks the redact placeholder and unknown-error branch
// are English.
func TestHTTPRedactHelpersEnglish(t *testing.T) {
	if got := redactRequestTarget(""); !strings.Contains(got, "cannot parse") {
		t.Errorf("unparsable address should use an English placeholder, got %q", got)
	}
	got := redactTransportError(&url.Error{Op: "Get", URL: "http://api.example", Err: nil})
	if hasHan(got) || hasHangul(got) {
		t.Errorf("redacted transport error still contains CJK: %q", got)
	}
	if !strings.Contains(got, "unknown error") {
		t.Errorf("nil Err should render 'unknown error', got %q", got)
	}
}

// TestHTTPStatusErrorsEnglish checks doJSON's status-code classification errors are
// English.
func TestHTTPStatusErrorsEnglish(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	cases := []struct {
		code int
		want string
	}{
		{http.StatusForbidden, "refused the request"},
		{http.StatusInternalServerError, "server error"},
		{http.StatusTooManyRequests, "rate-limited"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte("body"))
		}))
		_, err := doJSON(context.Background(), http.MethodPost, srv.URL, nil, map[string]any{"a": 1})
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d should be an error", tc.code)
		}
		assertEnglish(t, "doJSON(HTTP status)", err.Error())
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("HTTP %d error should contain %q, got %q", tc.code, tc.want, err.Error())
		}
	}
}
