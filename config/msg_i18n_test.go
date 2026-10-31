package config

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestStartupMessageResolvesEnglish pins that the DB-config startup error and
// source labels resolve to English for the shipped console. Identifiers an
// operator must act on stay verbatim.
func TestStartupMessageResolvesEnglish(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))

	// Default (no FORGE_LANG) → English, the forge-global default.
	t.Setenv("FORGE_LANG", "")
	def := mustDSNErr(t)
	assertEnglish(t, "default startup error", def)
	for _, id := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !containsStr(def, id) {
			t.Errorf("default startup error must keep identifier %q: %q", id, def)
		}
	}

	// Explicit English → the same contract.
	t.Setenv("FORGE_LANG", "en")
	en := mustDSNErr(t)
	assertEnglish(t, "en startup error", en)
	for _, id := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !containsStr(en, id) {
			t.Errorf("en startup error must keep identifier %q: %q", id, en)
		}
	}

	// Legacy locale codes cannot re-enable a non-English console.
	for _, lang := range []string{"ko", "zh", "es", "ja"} {
		t.Setenv("FORGE_LANG", lang)
		assertEnglish(t, lang+" startup error", mustDSNErr(t))
	}
}

// TestCatalogHasEnglishForEveryKey guards the catalog mechanism: every Korean
// source key must carry a non-empty, CJK-free English value, so the English-only
// console never falls back to Korean or Chinese at the default.
func TestCatalogHasEnglishForEveryKey(t *testing.T) {
	for name, cat := range map[string]map[string]map[string]string{"cfgCatalog": cfgCatalog, "logCatalog": logCatalog} {
		for ko, tr := range cat {
			en := tr["en"]
			if en == "" {
				t.Errorf("%s[%q] has no English translation", name, ko)
				continue
			}
			if hasHangul(en) || hasHan(en) {
				t.Errorf("%s[%q] English translation still carries CJK text: %q", name, ko, en)
			}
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
