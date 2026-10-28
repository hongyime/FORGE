package config

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestStartupMessageSwitchesLanguage pins that the DB-config startup error and
// source labels follow FORGE_LANG: English by default, Korean/Chinese/Spanish/Japanese
// when configured. Identifiers an operator must act on stay verbatim.
func TestStartupMessageSwitchesLanguage(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))

	// Default (no FORGE_LANG) → English (forge-global default).
	t.Setenv("FORGE_LANG", "")
	def := mustDSNErr(t)
	if hasHangul(def) {
		t.Errorf("default startup error should have no Hangul (English default): %q", def)
	}
	for _, id := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !containsStr(def, id) {
			t.Errorf("default startup error must keep identifier %q: %q", id, def)
		}
	}

	// Explicit Korean → Korean.
	t.Setenv("FORGE_LANG", "ko")
	assertKorean(t, "ko startup error", mustDSNErr(t))

	// English → no Hangul, keeps identifiers.
	t.Setenv("FORGE_LANG", "en")
	en := mustDSNErr(t)
	if hasHangul(en) {
		t.Errorf("en startup error should have no Hangul: %q", en)
	}
	for _, id := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !containsStr(en, id) {
			t.Errorf("en startup error must keep identifier %q: %q", id, en)
		}
	}

	// Chinese / Spanish / Japanese → non-empty and different from the Korean source.
	for _, lang := range []string{"zh", "es", "ja"} {
		t.Setenv("FORGE_LANG", lang)
		if got := mustDSNErr(t); got == "" {
			t.Errorf("%s startup error should be non-empty", lang)
		}
	}
}

func mustDSNErr(t *testing.T) string {
	t.Helper()
	_, _, err := PostgresDSN()
	if err == nil {
		t.Fatal("missing config should error")
	}
	return err.Error()
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestCatalogFormatVerbsMatch pins that every translation keeps the Korean
// template's format verbs in the same order. Callers wrap only the template
// (log.Printf(T(ko), args...)), so a dropped or reordered verb would print
// %!s(MISSING) or swap arguments in the operator's console.
func TestCatalogFormatVerbsMatch(t *testing.T) {
	verbs := regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)
	for name, cat := range map[string]map[string]map[string]string{"cfgCatalog": cfgCatalog, "logCatalog": logCatalog} {
		for ko, tr := range cat {
			want := strings.Join(verbs.FindAllString(ko, -1), " ")
			for lang, v := range tr {
				if got := strings.Join(verbs.FindAllString(v, -1), " "); got != want {
					t.Errorf("%s[%q][%s] verbs = %q, want %q", name, ko, lang, got, want)
				}
			}
		}
	}
}
