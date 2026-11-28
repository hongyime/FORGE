package notify

import (
	"strings"
	"testing"
)

// hanFreeItems builds items whose data contains no CJK, so "output contains no
// CJK" assertions isolate skeleton-label regressions.
func hanFreeItems(n int) []Item {
	items := make([]Item, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, Item{
			FindingID: int64(i + 1),
			Name:      "login-flaw",
			VulnClass: "SQLi",
			Severity:  "high",
			Summary:   "SQL injection via q param",
			Assets:    []string{"a.example.com"},
		})
	}
	return items
}

// TestMarkdownTitleEnglish checks the title shared by the markdown, Feishu, HTML,
// Telegram, and webhook channels is English.
func TestMarkdownTitleEnglish(t *testing.T) {
	got := markdownTitle(Message{Batch: true, Items: hanFreeItems(3)})
	assertEnglish(t, "markdownTitle(batch)", got)
	if !strings.Contains(got, "Vulnerability Summary") || !strings.Contains(got, "3 total") {
		t.Errorf("batch title should be 'Vulnerability Summary . 3 total', got %q", got)
	}
	empty := markdownTitle(Message{})
	assertEnglish(t, "markdownTitle(empty)", empty)
	if empty != "Vulnerability Alert" {
		t.Errorf("empty message title = %q, want 'Vulnerability Alert'", empty)
	}
}

// TestMarkdownBatchIntroEnglish checks the digest intro (time window, count,
// overflow notice) is English.
func TestMarkdownBatchIntroEnglish(t *testing.T) {
	items := hanFreeItems(3)

	win := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 3)
	if hasHan(win) || hasHangul(win) {
		t.Errorf("window intro still contains CJK: %q", win)
	}
	if !strings.Contains(win, "3 new vulnerabilities in the last 30 minutes") {
		t.Errorf("window intro should be '3 new vulnerabilities in the last 30 minutes', got %q", win)
	}

	noWin := markdownBatchIntro(Message{Batch: true}, items, 3)
	if hasHan(noWin) || hasHangul(noWin) {
		t.Errorf("intro still contains CJK: %q", noWin)
	}
	if !strings.Contains(noWin, "3 new vulnerabilities") || strings.Contains(noWin, "minutes") {
		t.Errorf("no-window intro should be '3 new vulnerabilities' without a time phrase, got %q", noWin)
	}

	trunc := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 5)
	if hasHan(trunc) || hasHangul(trunc) {
		t.Errorf("overflow notice still contains CJK: %q", trunc)
	}
	for _, want := range []string{"first 3", "remaining 2", "next message"} {
		if !strings.Contains(trunc, want) {
			t.Errorf("overflow notice should contain %q, got %q", want, trunc)
		}
	}
}

// TestWriteItemLabelsEnglish checks the single-item detail labels shared by the
// markdown channels are English.
func TestWriteItemLabelsEnglish(t *testing.T) {
	it := Item{
		Name:       "login-flaw",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "SQL injection via q param",
		Assets:     []string{"a.example.com"},
		DetailURL:  "https://platform.example/finding/1",
		FromStatus: "pending",
		ToStatus:   "fixed",
	}
	var b strings.Builder
	writeItem(&b, it, "", true)
	got := b.String()

	assertEnglish(t, "writeItem(single)", got)
	for _, want := range []string{
		"**Status change**: Pending -> Fixed",
		"**Type**: SQLi",
		"**Assets**: a.example.com",
		"**Summary**: SQL injection via q param",
		"[View details](https://platform.example/finding/1)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("single render should contain %q:\n%s", want, got)
		}
	}
}

// TestMarkdownBodyFooterEnglish checks the platform footer link is English.
func TestMarkdownBodyFooterEnglish(t *testing.T) {
	m := Message{Batch: true, HomeURL: "https://platform.example", Items: hanFreeItems(2)}
	body, kept := markdownBody(m, 0)
	if kept != 2 {
		t.Fatalf("without a limit (0) both items should fit, got %d", kept)
	}
	if !strings.Contains(body, "[View all on the platform](https://platform.example)") {
		t.Errorf("body footer should contain the English platform link:\n%s", body)
	}
}
