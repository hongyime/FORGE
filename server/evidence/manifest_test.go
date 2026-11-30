package evidence

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestToolExecutionProducesManifestRowWithMatchingHashes(t *testing.T) {
	ctx := context.Background()

	// 1. In-memory SQLite database for isolated transactional testing (no live DB, disposable).
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open in-memory sqlite: %v", err)
	}
	defer db.Close()

	if err := EnsureTable(ctx, db); err != nil {
		t.Fatalf("ensure execution_manifests table: %v", err)
	}

	// 2. Fixed command execution.
	tool := "echo"
	version := "1.0.0"
	fixedPayload := "forge-manifest-fixed-command-proof"
	args := []string{"-n", fixedPayload}

	res, err := ExecuteTool(ctx, tool, version, args...)
	if err != nil {
		t.Fatalf("execute tool: %v", err)
	}

	// 3. Verify in-memory manifest properties and hash calculations.
	m := res.Manifest
	if m.Tool != tool {
		t.Errorf("manifest tool = %q, want %q", m.Tool, tool)
	}
	if m.Version != version {
		t.Errorf("manifest version = %q, want %q", m.Version, version)
	}
	if m.ExitStatus != 0 {
		t.Errorf("manifest exit status = %d, want 0", m.ExitStatus)
	}
	if m.StartedAt.IsZero() || m.EndedAt.IsZero() {
		t.Error("manifest timestamps must not be zero")
	}
	if m.EndedAt.Before(m.StartedAt) {
		t.Errorf("ended_at (%v) before started_at (%v)", m.EndedAt, m.StartedAt)
	}

	expectedArgHash := HashArgs(args)
	if m.ArgumentHash != expectedArgHash {
		t.Fatalf("argument hash = %q, want %q", m.ArgumentHash, expectedArgHash)
	}

	expectedStdoutHash := HashBytes(res.Stdout)
	if m.StdoutHash != expectedStdoutHash {
		t.Fatalf("stdout hash = %q, want %q", m.StdoutHash, expectedStdoutHash)
	}

	expectedStderrHash := HashBytes(res.Stderr)
	if m.StderrHash != expectedStderrHash {
		t.Fatalf("stderr hash = %q, want %q", m.StderrHash, expectedStderrHash)
	}

	// Output check: fixed command output should match our input.
	if string(res.Stdout) != fixedPayload {
		t.Errorf("stdout = %q, want %q", string(res.Stdout), fixedPayload)
	}

	// 4. Write manifest inside a transaction.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}

	m.TaskID = "task-42"
	m.StepIndex = 1
	m.Target = "https://example.target"
	m.TokenCost = 2500
	m.FindingCount = 4
	if err := m.WriteTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatalf("write manifest in tx: %v", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	// 5. Query the database to assert that exactly one manifest row was persisted with matching hashes.
	var (
		count          int
		storedTool     string
		storedVer      string
		storedArgH     string
		storedOutH     string
		storedErrH     string
		storedExit     int
		storedTaskID   string
		storedStep     int
		storedTarget   string
		storedTokens   int64
		storedFindings int
	)

	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM execution_manifests`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("manifest row count = %d, want 1", count)
	}

	err = db.QueryRowContext(ctx, `
		SELECT tool, version, argument_hash, stdout_hash, stderr_hash, exit_status, task_id, step_index,
		       target, token_cost, finding_count
		FROM execution_manifests
		LIMIT 1
	`).Scan(&storedTool, &storedVer, &storedArgH, &storedOutH, &storedErrH, &storedExit, &storedTaskID, &storedStep,
		&storedTarget, &storedTokens, &storedFindings)
	if err != nil {
		t.Fatalf("query manifest row: %v", err)
	}

	if storedTool != tool {
		t.Errorf("stored tool = %q, want %q", storedTool, tool)
	}
	if storedVer != version {
		t.Errorf("stored version = %q, want %q", storedVer, version)
	}
	if storedArgH != expectedArgHash {
		t.Errorf("stored argument hash = %q, want %q", storedArgH, expectedArgHash)
	}
	if storedOutH != expectedStdoutHash {
		t.Errorf("stored stdout hash = %q, want %q", storedOutH, expectedStdoutHash)
	}
	if storedErrH != expectedStderrHash {
		t.Errorf("stored stderr hash = %q, want %q", storedErrH, expectedStderrHash)
	}
	if storedExit != 0 {
		t.Errorf("stored exit status = %d, want 0", storedExit)
	}
	if storedTaskID != "task-42" || storedStep != 1 {
		t.Errorf("stored taskID=%s step=%d, want task-42 step=1", storedTaskID, storedStep)
	}
	if storedTarget != "https://example.target" {
		t.Errorf("stored target = %q, want https://example.target", storedTarget)
	}
	if storedTokens != 2500 {
		t.Errorf("stored tokens = %d, want 2500", storedTokens)
	}
	if storedFindings != 4 {
		t.Errorf("stored findings = %d, want 4", storedFindings)
	}
}

func TestExecutionManifestYieldInterface(t *testing.T) {
	m := ExecutionManifest{
		Target:       "target.example.test",
		TokenCost:    4200,
		FindingCount: 7,
	}
	if m.CampaignTarget() != "target.example.test" {
		t.Errorf("CampaignTarget() = %q, want %q", m.CampaignTarget(), "target.example.test")
	}
	if m.CampaignTokens() != 4200 {
		t.Errorf("CampaignTokens() = %d, want 4200", m.CampaignTokens())
	}
	if m.CampaignFindings() != 7 {
		t.Errorf("CampaignFindings() = %d, want 7", m.CampaignFindings())
	}
}

func TestExecutionManifestTransactionRollback(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := EnsureTable(ctx, db); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}

	m := NewManifest("echo", "1.0", []string{"test"}, []byte("ok"), nil, time.Now(), time.Now(), 0)
	if err := m.WriteTx(ctx, tx); err != nil {
		t.Fatalf("write tx: %v", err)
	}

	// Roll back transaction
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM execution_manifests`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 rows after rollback, got %d", count)
	}
}

type dialectSpyTx struct {
	queries  []string
	postgres bool
}

type stubSQLResult struct{}

func (stubSQLResult) LastInsertId() (int64, error) { return 1, nil }
func (stubSQLResult) RowsAffected() (int64, error) { return 1, nil }

func (s *dialectSpyTx) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	flat := strings.Join(strings.Fields(query), " ")
	s.queries = append(s.queries, flat)
	if s.postgres {
		if strings.Contains(flat, "current_database()") {
			return stubSQLResult{}, nil
		}
		if strings.Contains(flat, "AUTOINCREMENT") || strings.Contains(flat, "VALUES (?, ?") || strings.Contains(flat, "ADD COLUMN target TEXT NOT NULL DEFAULT") {
			return nil, errors.New(`syntax error at or near ","`)
		}
		return stubSQLResult{}, nil
	}
	if strings.Contains(flat, "current_database()") || strings.Contains(flat, "BIGSERIAL") || strings.Contains(flat, "VALUES ($1") {
		return nil, errors.New("unsupported dialect")
	}
	return stubSQLResult{}, nil
}

func TestEnsureTableUsesPostgresDdlOnly(t *testing.T) {
	tx := &dialectSpyTx{postgres: true}
	if err := EnsureTable(context.Background(), tx); err != nil {
		t.Fatalf("ensure postgres table: %v", err)
	}
	for _, query := range tx.queries {
		if strings.Contains(query, "AUTOINCREMENT") || strings.Contains(query, "ADD COLUMN target TEXT NOT NULL DEFAULT ''") {
			t.Fatalf("sqlite-only DDL sent to postgres: %q", query)
		}
	}
}

func TestWriteTxUsesPostgresPlaceholdersOnly(t *testing.T) {
	m := ExecutionManifest{
		Tool:         "nmap",
		ArgumentHash: "arg",
		StdoutHash:   "out",
		StderrHash:   "err",
		StartedAt:    time.Now().UTC(),
		EndedAt:      time.Now().UTC(),
	}
	tx := &dialectSpyTx{postgres: true}
	if err := m.WriteTx(context.Background(), tx); err != nil {
		t.Fatalf("write postgres manifest: %v", err)
	}
	for _, query := range tx.queries {
		if strings.Contains(query, "VALUES (?, ?") {
			t.Fatalf("sqlite placeholder sent to postgres: %q", query)
		}
	}
}

func TestExecutionManifestValidation(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := EnsureTable(ctx, db); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	m := ExecutionManifest{}
	if err := m.WriteTx(ctx, db); err == nil || !strings.Contains(err.Error(), "tool is required") {
		t.Errorf("expected tool required error, got %v", err)
	}

	m.Tool = "nmap"
	if err := m.WriteTx(ctx, db); err == nil || !strings.Contains(err.Error(), "hashes are required") {
		t.Errorf("expected hashes required error, got %v", err)
	}

	m.ArgumentHash = "hash1"
	m.StdoutHash = "hash2"
	m.StderrHash = "hash3"
	if err := m.WriteTx(ctx, db); err == nil || !strings.Contains(err.Error(), "timestamps are required") {
		t.Errorf("expected timestamps required error, got %v", err)
	}
}
