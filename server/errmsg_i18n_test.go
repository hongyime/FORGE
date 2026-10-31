package server

import (
	"testing"
	"unicode"

	"forge/config"
)

// TestTrMsgResolvesEnglishDefault pins the catalog mechanism on the English-only
// console: a Korean source key is still the catalog key, but every path resolves
// an English translation and no path hands back the Korean source.
func TestTrMsgResolvesEnglishDefault(t *testing.T) {
	t.Cleanup(func() { config.CurrentLanguage = nil })
	t.Setenv("FORGE_LANG", "")

	hasHangul := func(s string) bool {
		for _, r := range s {
			if unicode.Is(unicode.Hangul, r) {
				return true
			}
		}
		return false
	}

	// A representative catalog key (an existing server error constant value).
	const koMsg = errAssetIDRequired
	if !hasHangul(koMsg) {
		t.Fatalf("precondition: catalog key should be the Korean source, got %q", koMsg)
	}
	wantEN := errCatalog[koMsg]["en"]
	if wantEN == "" || hasHangul(wantEN) {
		t.Fatalf("catalog must carry a Hangul-free English translation for %q, got %q", koMsg, wantEN)
	}

	// Unwired → the configured default, English.
	config.CurrentLanguage = nil
	if got := trMsg(koMsg); got != wantEN {
		t.Fatalf("unwired: trMsg must resolve the English default, got %q", got)
	}

	// Explicit English → the same translation.
	config.CurrentLanguage = func() string { return "en" }
	if got := trMsg(koMsg); got != wantEN {
		t.Fatalf("en: trMsg must resolve English, got %q", got)
	}

	// Legacy and unknown language codes → the configured default (English). A
	// stale hook value cannot re-enable a non-English console.
	for _, lang := range []string{"ko", "zh", "es", "ja", "fr"} {
		config.CurrentLanguage = func() string { return lang }
		if got := trMsg(koMsg); got != wantEN {
			t.Fatalf("%s: trMsg must fall back to the English default, got %q", lang, got)
		}
	}

	// A string not in the catalog (propagated lower-layer error) passes through.
	const notInCatalog = "some-lower-layer-error: connection refused"
	if got := trMsg(notInCatalog); got != notInCatalog {
		t.Fatalf("non-catalog string must pass through unchanged, got %q", got)
	}
}

// TestErrCatalogHasEnglishForEveryKey guards the catalog mechanism itself: every
// Korean source key must map to a non-empty, Hangul-free English value so the
// English-only console never falls back to Korean at the default.
func TestErrCatalogHasEnglishForEveryKey(t *testing.T) {
	for ko, tr := range errCatalog {
		en := tr["en"]
		if en == "" {
			t.Errorf("catalog key %q has no English translation", ko)
			continue
		}
		for _, r := range en {
			if unicode.Is(unicode.Hangul, r) {
				t.Errorf("catalog key %q English translation still contains Hangul: %q", ko, en)
				break
			}
		}
	}
}
