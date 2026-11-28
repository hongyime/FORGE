package config

import (
	"path/filepath"
	"testing"
)

// TestStartupMessageResolvesEnglish pins that the DB-config startup error and
// source labels resolve to English for the shipped console. Identifiers an
// operator must act on stay verbatim.
func TestStartupMessageResolvesEnglish(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))

	// Default (no FORGE_LANG) -> English, the forge-global default.
	t.Setenv("FORGE_LANG", "")
	def := mustDSNErr(t)
	assertEnglish(t, "default startup error", def)
	for _, id := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !containsStr(def, id) {
			t.Errorf("default startup error must keep identifier %q: %q", id, def)
		}
	}

	// Explicit English -> the same contract.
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
