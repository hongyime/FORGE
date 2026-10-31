package notify

import (
	"strings"
	"testing"
)

// TestHTMLItemLabelsEnglish checks the single-item email body labels are English.
func TestHTMLItemLabelsEnglish(t *testing.T) {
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
	out := htmlBody(m, 0)
	if hasHan(out) || hasHangul(out) {
		t.Errorf("email body still contains CJK:\n%s", out)
	}
	for _, want := range []string{
		"Status change", "Type", "Assets", "Summary", "View details", "View all on the platform",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("email body missing label %q:\n%s", want, out)
		}
	}
}

// TestHTMLBatchIntroEnglish checks both digest intro branches are English.
func TestHTMLBatchIntroEnglish(t *testing.T) {
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	withWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 30, Items: items})
	assertEnglish(t, "htmlBatchIntro(window)", withWindow)
	if !strings.Contains(withWindow, "2 new vulnerabilities in the last 30 minutes") {
		t.Errorf("window intro should be English and carry the count: %q", withWindow)
	}

	noWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 0, Items: items})
	assertEnglish(t, "htmlBatchIntro(no window)", noWindow)
	if !strings.Contains(noWindow, "2 new vulnerabilities") {
		t.Errorf("no-window intro should contain '2 new vulnerabilities': %q", noWindow)
	}
	if strings.Contains(noWindow, "minutes") {
		t.Errorf("no-window intro should not mention minutes: %q", noWindow)
	}
}

// TestEmailValidateEnglish checks the SMTP validation errors are English and name
// the offending field.
func TestEmailValidateEnglish(t *testing.T) {
	cases := []struct {
		name   string
		cfg    map[string]any
		substr string
	}{
		{"missing host", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}, "SMTP"},
		{"port out of range", map[string]any{"host": "h"}, "port"},
		{"missing sender", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}, "sender"},
		{"missing recipient", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}, "recipient"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := (emailChannel{}).Validate(tc.cfg)
			if err == nil {
				t.Fatalf("validation should fail: %v", tc.cfg)
			}
			assertEnglish(t, "Validate("+tc.name+")", err.Error())
			if !strings.Contains(err.Error(), tc.substr) {
				t.Errorf("error should mention %q, got %q", tc.substr, err.Error())
			}
		})
	}
}
