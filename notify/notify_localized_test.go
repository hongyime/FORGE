package notify

import (
	"strings"
	"testing"
)

// hasHan reports whether s contains any CJK integrated ideograph.
func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// hasHangul reports whether s contains any Hangul syllable.
func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			return true
		}
	}
	return false
}

// assertEnglish asserts the rendered string is English: no Han, no Hangul, and
// at least one Latin letter. The console is English-only.
func assertEnglish(t *testing.T, where, got string) {
	t.Helper()
	if hasHan(got) {
		t.Errorf("%s: contains CJK ideographs: %q", where, got)
	}
	if hasHangul(got) {
		t.Errorf("%s: contains Hangul: %q", where, got)
	}
	if !strings.ContainsFunc(got, func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}) {
		t.Errorf("%s: contains no Latin text: %q", where, got)
	}
}

// TestSeverityLabelEnglish checks every severity enum renders an English label.
func TestSeverityLabelEnglish(t *testing.T) {
	want := map[string]string{
		"critical": "Critical",
		"high":     "High",
		"medium":   "Medium",
		"low":      "Low",
	}
	for sev, label := range want {
		got := SeverityLabel(sev)
		assertEnglish(t, "SeverityLabel("+sev+")", got)
		if !strings.Contains(got, label) {
			t.Errorf("SeverityLabel(%q)=%q, want it to contain %q", sev, got, label)
		}
	}
	// Unknown severities are echoed unchanged.
	if got := SeverityLabel("made_up"); got != "made_up" {
		t.Errorf("unknown severity should be echoed unchanged, got %q", got)
	}
}

// TestStatusLabelEnglish checks every disposition status renders an English label.
func TestStatusLabelEnglish(t *testing.T) {
	want := map[string]string{
		"pending":        "Pending",
		"in_progress":    "In progress",
		"confirmed":      "Confirmed",
		"resolved":       "Resolved",
		"fixed":          "Fixed",
		"false_positive": "False positive",
		"ignored":        "Ignored",
		"duplicate":      "Duplicate",
		"risk_accepted":  "Risk accepted",
	}
	for status, label := range want {
		got := StatusLabel(status)
		assertEnglish(t, "StatusLabel("+status+")", got)
		if got != label {
			t.Errorf("StatusLabel(%q)=%q, want %q", status, got, label)
		}
	}
	// Unknown statuses are echoed unchanged.
	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Errorf("unknown status should be echoed unchanged, got %q", got)
	}
}

// TestItemTitlePlaceholderEnglish checks the fallback title for an item with no
// name or type is English and never empty.
func TestItemTitlePlaceholderEnglish(t *testing.T) {
	got := Item{}.Title()
	assertEnglish(t, "Item{}.Title()", got)
	if got != "(Unnamed vulnerability)" {
		t.Errorf("empty item title = %q, want %q", got, "(Unnamed vulnerability)")
	}
	if n := (Item{Name: "Login SQLi"}).Title(); n != "Login SQLi" {
		t.Errorf("name precedence broken, got %q", n)
	}
	if v := (Item{VulnClass: "XSS"}).Title(); v != "XSS" {
		t.Errorf("type fallback broken, got %q", v)
	}
}

// TestAssetLineEnglish checks the asset list separator and remainder marker are
// English/ASCII.
func TestAssetLineEnglish(t *testing.T) {
	if got := assetLine([]string{"a.example.com", "b.example.com"}, 3); got != "a.example.com, b.example.com" {
		t.Errorf("separator should be an ASCII comma, got %q", got)
	}
	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	if hasHan(got) || hasHangul(got) {
		t.Errorf("asset line still contains CJK: %q", got)
	}
	if !strings.Contains(got, "and 5 more") {
		t.Errorf("asset line should report the total 5 as 'and 5 more', got %q", got)
	}
}
