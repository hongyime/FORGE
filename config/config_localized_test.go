package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hasHan reports whether s contains a CJK Han ideograph (the Chinese source text
// we are replacing). Hangul and ASCII identifiers must survive; Han must not.
func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4e00 && r <= 0x9fff {
			return true
		}
	}
	return false
}

func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xac00 && r <= 0xd7a3 {
			return true
		}
	}
	return false
}

func assertEnglish(t *testing.T, label, s string) {
	t.Helper()
	if hasHan(s) || hasHangul(s) {
		t.Errorf("%s: non-English text remains: %q", label, s)
	}
	latin := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			latin = true
			break
		}
	}
	if !latin {
		t.Errorf("%s: no Latin text: %q", label, s)
	}
}

// TestPostgresDSNErrorLocalized pins the install-path startup message to English.
// When neither FORGE_PG_DSN nor a config file supplies a database, PostgresDSN
// returns an error that propagates verbatim (db.DSN -> server.NewManager -> the
// `log.Fatalf("open stores: %v", err)` in cmd/forge/main.go). An operator who
// boots with missing config sees it first, so it must read as English.
func TestPostgresDSNErrorLocalized(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))
	// Pin English explicitly so FORGE_LANG in the environment cannot leak in.
	t.Setenv("FORGE_LANG", "en")

	_, _, err := PostgresDSN()
	if err == nil {
		t.Fatal("missing config should error")
	}
	assertEnglish(t, "startup error", err.Error())

	// The identifiers an operator must act on stay verbatim (not translated).
	for _, want := range []string{"FORGE_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("startup error should keep identifier %q verbatim: %q", want, err.Error())
		}
	}

	// A legacy locale code cannot re-enable a non-English console.
	t.Setenv("FORGE_LANG", "ko")
	_, _, legacyErr := PostgresDSN()
	if legacyErr == nil {
		t.Fatal("missing config should error")
	}
	assertEnglish(t, "legacy ko startup error", legacyErr.Error())

	// What the operator actually sees after propagation (no %w wrapping anywhere
	// on the path), recorded so the message can be eyeballed in context.
	t.Logf("open stores: %v", err)
}

// TestPostgresDSNSourceLocalized pins the three source labels (logged at
// server/manager.go:361) to English. They live in the same function as the
// startup error, so they share its language.
func TestPostgresDSNSourceLocalized(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	// Pin English explicitly so FORGE_LANG in the environment cannot leak in.
	t.Setenv("FORGE_LANG", "en")

	// env source
	t.Setenv("FORGE_CONFIG", filepath.Join(dir, "nope.json"))
	t.Setenv("FORGE_PG_DSN", "postgres://envwins/x")
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("env source: %v", err)
	} else {
		assertEnglish(t, "env source", source)
	}

	// config file dsn source
	t.Setenv("FORGE_PG_DSN", "")
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CONFIG", cfgPath)
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("dsn source: %v", err)
	} else {
		assertEnglish(t, "dsn source", source)
	}

	// config file fields source
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","dbname":"d","user":"u"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("fields source: %v", err)
	} else {
		assertEnglish(t, "fields source", source)
	}
}
