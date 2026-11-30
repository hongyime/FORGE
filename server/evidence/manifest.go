package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ExecutionManifest records cryptographic digest provenance for a tool execution.
// It stores hashes only (never full stdout/stderr), preserving execution integrity
// without bloating relational rows (full stdout is preserved in CAS).
type ExecutionManifest struct {
	ID           int64     `json:"id,omitempty"`
	TaskID       string    `json:"task_id,omitempty"`
	StepIndex    int       `json:"step_index,omitempty"`
	Tool         string    `json:"tool"`
	Version      string    `json:"version"`
	ArgumentHash string    `json:"argument_hash"`
	StdoutHash   string    `json:"stdout_hash"`
	StderrHash   string    `json:"stderr_hash"`
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
	ExitStatus   int       `json:"exit_status"`
	Target       string    `json:"target,omitempty"`
	TokenCost    int64     `json:"token_cost,omitempty"`
	FindingCount int       `json:"finding_count,omitempty"`
}

// CampaignTarget implements the campaign manifest yield interface.
func (m ExecutionManifest) CampaignTarget() string { return m.Target }

// CampaignTokens implements the campaign manifest yield interface.
func (m ExecutionManifest) CampaignTokens() int64 { return m.TokenCost }

// CampaignFindings implements the campaign manifest yield interface.
func (m ExecutionManifest) CampaignFindings() int { return m.FindingCount }

// DBTx abstracts *sql.Tx and *sql.DB for transactional manifest writes.
type DBTx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// DBQuery abstracts QueryRowContext for reading manifest rows.
type DBQuery interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// HashBytes computes the hex-encoded SHA-256 digest of b.
func HashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// HashString computes the hex-encoded SHA-256 digest of s.
func HashString(s string) string {
	return HashBytes([]byte(s))
}

// HashArgs computes the deterministic hex-encoded SHA-256 digest of argument slices.
func HashArgs(args []string) string {
	return HashString(strings.Join(args, "\x00"))
}

// NewManifest constructs an ExecutionManifest from raw execution components,
// computing cryptographic digests for arguments, stdout, and stderr.
func NewManifest(tool, version string, args []string, stdout, stderr []byte, startedAt, endedAt time.Time, exitStatus int) ExecutionManifest {
	return ExecutionManifest{
		Tool:         tool,
		Version:      version,
		ArgumentHash: HashArgs(args),
		StdoutHash:   HashBytes(stdout),
		StderrHash:   HashBytes(stderr),
		StartedAt:    startedAt.UTC(),
		EndedAt:      endedAt.UTC(),
		ExitStatus:   exitStatus,
	}
}

// postgresDialect reports whether tx accepts PostgreSQL syntax. The probe is a
// valid PostgreSQL query that fails on SQLite without emitting a server log.
func postgresDialect(ctx context.Context, tx DBTx) bool {
	if tx == nil {
		return false
	}
	_, err := tx.ExecContext(ctx, `SELECT current_database()`)
	return err == nil
}

// EnsureTable creates the execution_manifests table if it does not exist.
func EnsureTable(ctx context.Context, db DBTx) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS execution_manifests (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL DEFAULT '',
			step_index INTEGER NOT NULL DEFAULT 0,
			tool TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			argument_hash TEXT NOT NULL,
			stdout_hash TEXT NOT NULL,
			stderr_hash TEXT NOT NULL,
			started_at TIMESTAMP NOT NULL,
			ended_at TIMESTAMP NOT NULL,
			exit_status INTEGER NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			token_cost INTEGER NOT NULL DEFAULT 0,
			finding_count INTEGER NOT NULL DEFAULT 0,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		// PostgreSQL fallback with BIGSERIAL
		`CREATE TABLE IF NOT EXISTS execution_manifests (
			id BIGSERIAL PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			step_index INTEGER NOT NULL DEFAULT 0,
			tool TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			argument_hash TEXT NOT NULL,
			stdout_hash TEXT NOT NULL,
			stderr_hash TEXT NOT NULL,
			started_at TIMESTAMPTZ NOT NULL,
			ended_at TIMESTAMPTZ NOT NULL,
			exit_status INTEGER NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			token_cost BIGINT NOT NULL DEFAULT 0,
			finding_count INTEGER NOT NULL DEFAULT 0,
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	ddl := queries[0]
	alters := []string{
		`ALTER TABLE execution_manifests ADD COLUMN target TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE execution_manifests ADD COLUMN token_cost BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE execution_manifests ADD COLUMN finding_count INTEGER NOT NULL DEFAULT 0`,
	}
	if postgresDialect(ctx, db) {
		ddl = queries[1]
		alters = []string{
			`ALTER TABLE execution_manifests ADD COLUMN IF NOT EXISTS target TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE execution_manifests ADD COLUMN IF NOT EXISTS token_cost BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE execution_manifests ADD COLUMN IF NOT EXISTS finding_count INTEGER NOT NULL DEFAULT 0`,
		}
	}
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return err
	}
	for _, q := range alters {
		_, _ = db.ExecContext(ctx, q)
	}
	return nil
}

// WriteTx writes m within an active database transaction.
func (m *ExecutionManifest) WriteTx(ctx context.Context, tx DBTx) error {
	if m.Tool == "" {
		return errors.New("execution manifest: tool is required")
	}
	if m.ArgumentHash == "" || m.StdoutHash == "" || m.StderrHash == "" {
		return errors.New("execution manifest: hashes are required")
	}
	if m.StartedAt.IsZero() || m.EndedAt.IsZero() {
		return errors.New("execution manifest: timestamps are required")
	}

	query := `INSERT INTO execution_manifests (
		task_id, step_index, tool, version,
		argument_hash, stdout_hash, stderr_hash,
		started_at, ended_at, exit_status,
		target, token_cost, finding_count
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if postgresDialect(ctx, tx) {
		query = `INSERT INTO execution_manifests (
			task_id, step_index, tool, version,
			argument_hash, stdout_hash, stderr_hash,
			started_at, ended_at, exit_status,
			target, token_cost, finding_count
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`
	}

	res, err := tx.ExecContext(ctx, query,
		m.TaskID, m.StepIndex, m.Tool, m.Version,
		m.ArgumentHash, m.StdoutHash, m.StderrHash,
		m.StartedAt.UTC(), m.EndedAt.UTC(), m.ExitStatus,
		m.Target, m.TokenCost, m.FindingCount,
	)
	if err != nil {
		return fmt.Errorf("write execution manifest: %w", err)
	}

	if id, err := res.LastInsertId(); err == nil && id > 0 {
		m.ID = id
	}
	return nil
}

// ToolExecutionResult captures the full execution output along with its cryptographic manifest.
type ToolExecutionResult struct {
	Manifest ExecutionManifest
	Stdout   []byte
	Stderr   []byte
}

// ExecuteTool executes a command with tool provenance, measuring execution time
// and computing cryptographic digests for arguments, stdout, and stderr.
func ExecuteTool(ctx context.Context, tool, version string, args ...string) (*ToolExecutionResult, error) {
	cmd := exec.CommandContext(ctx, tool, args...)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	startedAt := time.Now().UTC()
	runErr := cmd.Run()
	endedAt := time.Now().UTC()

	exitStatus := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitStatus = exitErr.ExitCode()
		} else {
			exitStatus = -1
		}
	}

	stdoutBytes := stdoutBuf.Bytes()
	stderrBytes := stderrBuf.Bytes()

	manifest := NewManifest(tool, version, args, stdoutBytes, stderrBytes, startedAt, endedAt, exitStatus)

	return &ToolExecutionResult{
		Manifest: manifest,
		Stdout:   stdoutBytes,
		Stderr:   stderrBytes,
	}, runErr
}
