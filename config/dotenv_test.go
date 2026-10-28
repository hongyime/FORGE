package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeEnvFile(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDotEnvAppliesPairs(t *testing.T) {
	for _, k := range []string{"FORGE_DOTENV_A", "FORGE_DOTENV_B", "FORGE_DOTENV_QUOTED", "FORGE_DOTENV_EXPORT"} {
		os.Unsetenv(k)
		t.Cleanup(func() { os.Unsetenv(k) })
	}
	path := writeEnvFile(t, "# comment\n\nFORGE_DOTENV_A=one\nexport FORGE_DOTENV_B=two\nFORGE_DOTENV_QUOTED=\"three\"\n")
	n, err := LoadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("applied = %d, want 3", n)
	}
	if got := os.Getenv("FORGE_DOTENV_A"); got != "one" {
		t.Fatalf("A = %q", got)
	}
	if got := os.Getenv("FORGE_DOTENV_B"); got != "two" {
		t.Fatalf("B = %q", got)
	}
	if got := os.Getenv("FORGE_DOTENV_QUOTED"); got != "three" {
		t.Fatalf("quoted = %q", got)
	}
}

func TestLoadDotEnvDoesNotOverrideRealEnv(t *testing.T) {
	const key = "FORGE_DOTENV_PRECEDENCE"
	t.Setenv(key, "from-shell")
	path := writeEnvFile(t, key+"=from-file\n")

	n, err := LoadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("applied = %d, want 0 (existing env must win)", n)
	}
	if got := os.Getenv(key); got != "from-shell" {
		t.Fatalf("value = %q, want the shell export", got)
	}
}

func TestLoadDotEnvMissingFileIsAnError(t *testing.T) {
	if _, err := LoadDotEnv(filepath.Join(t.TempDir(), "absent.env")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestLoadDotEnvToleratesJunkLines(t *testing.T) {
	for _, k := range []string{"FORGE_DOTENV_OK"} {
		os.Unsetenv(k)
		t.Cleanup(func() { os.Unsetenv(k) })
	}
	path := writeEnvFile(t, "no-equals-sign\n=orphan\nFORGE_DOTENV_OK=yes\n")
	n, err := LoadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || os.Getenv("FORGE_DOTENV_OK") != "yes" {
		t.Fatalf("applied=%d value=%q", n, os.Getenv("FORGE_DOTENV_OK"))
	}
}
