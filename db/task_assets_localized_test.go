package db

import (
	"testing"
	"unicode"
)

// TestManualTaskScopeSummaryLocalized pins the manual task-scope provenance label
// to English, the product default. It is stored on task_asset_links.source_summary
// (AddTaskScope / SetTaskAssetSource) and rendered verbatim on the task detail
// sessions/assets tabs, so reverting it to Korean or Chinese would surface a
// mixed-language provenance label in the same panel. The existing
// task_assets_test.go already asserts the stored value equals this constant via the
// symbol, so pinning the constant here protects the user-facing text too.
func TestManualTaskScopeSummaryLocalized(t *testing.T) {
	if manualTaskScopeSummary == "" {
		t.Fatal("manualTaskScopeSummary: \uBE48 \uBB38\uC790\uC5F4")
	}
	hasLatin := false
	for _, r := range manualTaskScopeSummary {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("manualTaskScopeSummary: \uC911\uAD6D\uC5B4 \uD55C\uC790\uAC00 \uB0A8\uC544 \uC788\uC2B5\uB2C8\uB2E4: %q", manualTaskScopeSummary)
		}
		if unicode.Is(unicode.Hangul, r) {
			t.Fatalf("manualTaskScopeSummary: Korean remains at the English default: %q", manualTaskScopeSummary)
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLatin = true
		}
	}
	if !hasLatin {
		t.Fatalf("manualTaskScopeSummary: \uB77C\uD2F4 \uBB38\uC790\uAC00 \uC5C6\uC2B5\uB2C8\uB2E4: %q", manualTaskScopeSummary)
	}
}
