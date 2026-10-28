package config

import (
	"strings"
	"testing"
)

func TestPostgresDSNDerivedFromComposeEnv(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("POSTGRES_USER", "forge")
	t.Setenv("POSTGRES_PASSWORD", "pw")
	t.Setenv("POSTGRES_DB", "forge")
	t.Setenv("POSTGRES_HOST", "")
	t.Setenv("POSTGRES_PORT", "")
	t.Setenv("POSTGRES_SSLMODE", "")

	dsn, source, err := PostgresDSN()
	if err != nil {
		t.Fatalf("PostgresDSN: %v", err)
	}
	if dsn != "postgres://forge:pw@127.0.0.1:5432/forge?sslmode=disable" {
		t.Fatalf("dsn = %q", dsn)
	}
	if source != "POSTGRES_*" {
		t.Fatalf("source = %q", source)
	}
}

func TestPostgresDSNExplicitEnvWinsOverComposeEnv(t *testing.T) {
	const explicit = "postgres://u:p@db.internal:6543/app?sslmode=require"
	t.Setenv("FORGE_PG_DSN", explicit)
	t.Setenv("POSTGRES_USER", "compose")
	t.Setenv("POSTGRES_DB", "compose")

	dsn, _, err := PostgresDSN()
	if err != nil {
		t.Fatal(err)
	}
	if dsn != explicit {
		t.Fatalf("dsn = %q, want the explicit FORGE_PG_DSN", dsn)
	}
}

func TestPostgresDSNComposeEnvHonoursHostPortSSL(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	t.Setenv("POSTGRES_USER", "u")
	t.Setenv("POSTGRES_PASSWORD", "p")
	t.Setenv("POSTGRES_DB", "d")
	t.Setenv("POSTGRES_HOST", "10.1.2.3")
	t.Setenv("POSTGRES_PORT", "6543")
	t.Setenv("POSTGRES_SSLMODE", "require")

	dsn, _, err := PostgresDSN()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.1.2.3:6543", "/d?", "sslmode=require"} {
		if !strings.Contains(dsn, want) {
			t.Errorf("dsn %q missing %q", dsn, want)
		}
	}
}

func TestPostgresDSNWithoutAnyConfigFails(t *testing.T) {
	t.Setenv("FORGE_PG_DSN", "")
	for _, k := range []string{"POSTGRES_USER", "POSTGRES_DB", "POSTGRES_HOST", "POSTGRES_PASSWORD"} {
		t.Setenv(k, "")
	}
	if _, _, err := PostgresDSN(); err == nil {
		t.Fatal("expected an error when nothing is configured")
	}
}
