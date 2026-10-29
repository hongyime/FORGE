package llmrec

import (
	"database/sql"
	"os"
	"testing"

	"forge/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain serializes this package's DB-touching tests against db, agent,
// server and evidence via the shared advisory lock 7337741002.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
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
