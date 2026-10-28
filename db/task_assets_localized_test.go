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
		t.Fatal("manualTaskScopeSummary: 빈 문자열")
	}
	hasLatin := false
	for _, r := range manualTaskScopeSummary {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("manualTaskScopeSummary: 중국어 한자가 남아 있습니다: %q", manualTaskScopeSummary)
		}
		if unicode.Is(unicode.Hangul, r) {
			t.Fatalf("manualTaskScopeSummary: Korean remains at the English default: %q", manualTaskScopeSummary)
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLatin = true
		}
	}
	if !hasLatin {
		t.Fatalf("manualTaskScopeSummary: 라틴 문자가 없습니다: %q", manualTaskScopeSummary)
	}
}
