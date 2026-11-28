package db

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
)

// ErrNoTestDB is returned when no dedicated test database is configured.
var ErrNoTestDB = errors.New("no test database configured")

// ValidateTestDSN verifies that dsn is a valid postgres connection string and
// that its database name is explicitly a test database (case-insensitive substring "test").
// It strictly rejects non-test databases (e.g. "forge", "postgres", production databases).
func ValidateTestDSN(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("invalid DSN: %w", err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if idx := strings.Index(dbName, "?"); idx != -1 {
		dbName = dbName[:idx]
	}
	dbName = strings.TrimSpace(dbName)
	if dbName == "" {
		return fmt.Errorf("database name is required in test DSN")
	}
	if !strings.Contains(strings.ToLower(dbName), "test") {
		return fmt.Errorf("refusing to run tests against non-test database %q: test database name must contain 'test' (e.g. forge_test)", dbName)
	}
	return nil
}

// ResolveTestDSN returns the connection string for running tests against PostgreSQL.
// It requires an explicit test-only environment configuration (FORGE_TEST_PG_DSN or
// FORGE_PG_DSN) and strictly rejects non-test database names. It NEVER falls back
// to config.json or ambient production credentials.
func ResolveTestDSN() (string, error) {
	var raw string
	if v := strings.TrimSpace(os.Getenv("FORGE_TEST_PG_DSN")); v != "" {
		raw = v
	} else if v := strings.TrimSpace(os.Getenv("FORGE_PG_DSN")); v != "" {
		raw = v
	}
	if raw == "" {
		return "", ErrNoTestDB
	}
	if err := ValidateTestDSN(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// TestDSN resolves the dedicated test database connection string. If no test
// database is configured, the test is skipped. If a DSN is configured but points
// to a non-test database, the test fails immediately (t.Fatalf).
func TestDSN(t testing.TB) string {
	t.Helper()
	dsn, err := ResolveTestDSN()
	if errors.Is(err, ErrNoTestDB) {
		t.Skipf("no test database configured (set FORGE_TEST_PG_DSN or FORGE_PG_DSN with a db name containing 'test') -- skipping")
	}
	if err != nil {
		t.Fatalf("test database rejected: %v", err)
	}
	return dsn
}
