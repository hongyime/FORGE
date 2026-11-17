package evidence

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"testing"

	"forge/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// Initialize an explicitly configured fresh database while holding the same
// suite lock as db, agent and server. The lock is taken on a pinned connection
// from a separate pool BEFORE db.Open applies the schema: db.Open runs DDL that
// takes ACCESS EXCLUSIVE locks, and running it outside the shared serialization
// point deadlocks against another package's live transactions (SQLSTATE 40P01).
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
	os.Exit(runEvidenceSuite(m))
}
func runEvidenceSuite(m *testing.M) int {
	dsn := os.Getenv("FORGE_PG_DSN")
	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		panic(err)
	}
	defer raw.Close()
	conn, err := raw.Conn(context.Background())
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(7337741002)`); err != nil {
		panic(err)
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(7337741002)`)

	pg, err := db.Open(dsn)
	if err != nil {
		panic(err)
	}
	defer pg.Close()
	return m.Run()
}
