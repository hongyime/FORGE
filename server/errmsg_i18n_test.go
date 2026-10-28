package server

import (
	"testing"
	"unicode"

	"forge/config"
)

// TestTrMsgSwitchesLanguage pins the backend output-language switching: a
// user-facing Korean catalog key is returned verbatim under ko and translated
// under en/zh/es. With no runtime hook wired it resolves the configured default
// (config.Language()), which is English out of the box, so an unwired process is
// never stuck in Korean. This is the backend analogue of the web i18n catalog.
func TestTrMsgSwitchesLanguage(t *testing.T) {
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
		t.Fatalf("precondition: source message should be Korean, got %q", koMsg)
	}

	// Unwired → the configured default, English.
	config.CurrentLanguage = nil
	if got := trMsg(koMsg); got != errCatalog[koMsg]["en"] {
		t.Fatalf("unwired: trMsg must resolve the English default, got %q", got)
	}

	// ko → passthrough (the key itself).
	config.CurrentLanguage = func() string { return "ko" }
	if got := trMsg(koMsg); got != koMsg {
		t.Fatalf("ko: trMsg must return the Korean source, got %q", got)
	}

	// en/zh/es → a translated, non-empty string. en and es must carry no Hangul.
	for _, lang := range []string{"en", "zh", "es"} {
		config.CurrentLanguage = func() string { return lang }
		got := trMsg(koMsg)
		if got == "" || got == koMsg {
			t.Fatalf("%s: trMsg must translate away from the Korean source, got %q", lang, got)
		}
		if (lang == "en" || lang == "es") && hasHangul(got) {
			t.Fatalf("%s: translation must not contain Hangul, got %q", lang, got)
		}
	}

	// Unknown language code → the configured default (config.NormalizeLanguage
	// rejects it), which is English.
	config.CurrentLanguage = func() string { return "fr" }
	if got := trMsg(koMsg); got != errCatalog[koMsg]["en"] {
		t.Fatalf("unknown lang: trMsg must fall back to the English default, got %q", got)
	}

	// A string not in the catalog (propagated lower-layer error) passes through.
	config.CurrentLanguage = func() string { return "en" }
	const notInCatalog = "some-lower-layer-error: connection refused"
	if got := trMsg(notInCatalog); got != notInCatalog {
		t.Fatalf("non-catalog string must pass through unchanged, got %q", got)
	}
}
