package server

import (
	"database/sql"
	"errors"
	"log"
	"os"
	"testing"

	"forge/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// Keep campaign admission tests independent of the host's CPU quota. The
	// production scheduler continues to read runtime.NumCPU through this seam.
	campaignCPUCount = func() int { return 64 }

	if len(os.Args) > 1 && os.Args[1] == "enum" {
		os.Exit(fakeEnumEntry(os.Args[1:]))
	}
	// server.New starts the realtime notifier's background delivery loop
	// (notifyTick) unless this env var is set. The notify integration tests
	// drive stepRealtime/stepDigest directly (see newNotifyFixture) and only
	// that fixture disabled the loop per-test. Other tests construct a server
	// with a live context.Background() that is never cancelled, so their
	// notifier goroutine leaks and keeps ticking for the rest of the binary;
	// when it fires inside a later test's window it claims that test's
	// deliveries out of band and corrupts the exact per-delivery attempt
	// accounting. That is what made TestNotifyDeliveriesHistoryAndRetry flake

	// background loop itself, so disable it suite-wide for determinism; the
	// loop's dispatch is covered through direct stepRealtime/stepDigest calls.
	os.Setenv(notifyBackgroundDisabledEnv, "1")

	os.Setenv(testDisableEngineRestoreEnv, "1")
	// Egress-gate admission probes must never hit the real network in tests.
	os.Setenv("FORGE_TEST_DISABLE_EGRESS_PROBE", "1")
	// The suite exercises the product's real out-of-box output language: English
	// (config.DefaultLanguage). Clear any ambient FORGE_LANG so the golden tests
	// assert the default instead of an operator's environment, and so no suite-wide
	// pin hides a divergence between the backend default and the UI's. Tests whose
	// subject is another locale set FORGE_LANG for themselves with t.Setenv.
	os.Unsetenv("FORGE_LANG")

	// Boot-time host CLI auto-provisioning must not seed real profiles from
	// the operator host into the shared test database: ready profiles
	// outrank scripted test providers, and every New() would re-probe the
	// installed CLIs. Provisioning tests set FORGE_AUTO_PROVISION locally.
	os.Setenv("FORGE_AUTO_PROVISION", "0")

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
