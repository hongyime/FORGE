package enrich

import (
	"database/sql"
	"errors"
	"log"
	"os"
	"testing"

	"forge/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain serializes this package's DB-touching tests against db, agent,
// server and evidence via the shared advisory lock 7337741002.
func TestMain(m *testing.M) {
	dsn, err := db.ResolveTestDSN()
	if err != nil {
		if errors.Is(err, db.ErrNoTestDB) {
			os.Unsetenv("FORGE_PG_DSN")
			os.Exit(m.Run())
		}
		log.Fatalf("test database rejected: %v", err)
	}
	os.Setenv("FORGE_PG_DSN", dsn)
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
