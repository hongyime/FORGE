package db

import (
	"testing"
	"unicode"
)

// assertRetestReasonEnglish asserts a retest reason constant is English. The
// constants are spliced into SQL literals in FinishFindingRetest and
// RecoverFindingRetests, so pinning them protects the user-facing text shown in the
// retest panel too.
func assertRetestReasonEnglish(t *testing.T, name, s string) {
	t.Helper()
	if s == "" {
		t.Fatalf("%s: empty string", name)
	}
	hasLatin := false
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hangul, r) {
			t.Fatalf("%s: non-English text remains: %q", name, s)
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLatin = true
		}
	}
	if !hasLatin {
		t.Fatalf("%s: no Latin text: %q", name, s)
	}
}

// TestFindingRetestReasonsLocalized asserts the two finish reasons stored in the
// finding_retests.error column and rendered as item.error in the retest panel are
// English. They share the column and panel with the sibling convRetest* reasons in
// server/conversations.go, which are already English.
func TestFindingRetestReasonsLocalized(t *testing.T) {
	assertRetestReasonEnglish(t, "retestNoConclusionReason", retestNoConclusionReason)
	assertRetestReasonEnglish(t, "retestServiceRestartReason", retestServiceRestartReason)
}
