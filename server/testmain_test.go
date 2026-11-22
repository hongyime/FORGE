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
	// 假 aws-enumerator 再执行分派(与 cloudenum_test.go 集成测试配套):argv[1]=="enum"
	// 时立即进入假入口并退出,不触碰下方的 PG/env 初始化。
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
	// intermittently ("重试耗尽后应为 failed，得到 pending"). No test asserts on the
	// background loop itself, so disable it suite-wide for determinism; the
	// loop's dispatch is covered through direct stepRealtime/stepDigest calls.
	os.Setenv(notifyBackgroundDisabledEnv, "1")
	// 엔진 자동 기동(restoreTaskRuntimes 의 engine.Run)을 꺼서, 이전 테스트가 공유 DB 에
	// 남긴 작업이 다음 서버 기동 때 다시 실행되어 flaky 해지는 것을 막는다. 재시작 복원
	// 경로를 검증하는 side_questions_test 는 t.Setenv 로 이 값을 비운다.
	os.Setenv(testDisableEngineRestoreEnv, "1")
	// Egress-gate admission probes must never hit the real network in tests.
	os.Setenv("FORGE_TEST_DISABLE_EGRESS_PROBE", "1")
	// The suite exercises the product's real out-of-box output language: English
	// (config.DefaultLanguage). Clear any ambient FORGE_LANG so the golden tests
	// assert the default instead of an operator's environment, and so no suite-wide
	// pin hides a divergence between the backend default and the UI's. Tests whose
	// subject is another locale set FORGE_LANG for themselves with t.Setenv.
	os.Unsetenv("FORGE_LANG")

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
