package db

import (
	"database/sql"
	"errors"
	"time"
)

// CLIAttempt is the safe audit ledger for one CLI provider invocation. Unlike
// LLMRecord it never carries raw transport or child-process output.
type CLIAttempt struct {
	ID               int64     `json:"id"`
	Ts               time.Time `json:"ts"`
	ProfileID        int64     `json:"profile_id"`
	CredentialSource string    `json:"credential_source_ref"`
	Adapter          string    `json:"adapter"`
	Model            string    `json:"model"`
	SessionID        string    `json:"session_id"`
	TaskID           string    `json:"task_id"`
	Worker           string    `json:"worker"`
	DurationMs       int       `json:"duration_ms"`
	NativeThreadID   string    `json:"native_thread_id,omitempty"`
	Result           string    `json:"result"`
	ErrorClass       string    `json:"error_class,omitempty"`
	UsageKnown       bool      `json:"usage_known"`
	InputTokens      *int      `json:"input_tokens,omitempty"`
	OutputTokens     *int      `json:"output_tokens,omitempty"`
	RequestPreview   string    `json:"request_preview,omitempty"`
	ResponsePreview  string    `json:"response_preview,omitempty"`
	AccountHint      string    `json:"account_hint,omitempty"`
}

const cliAttemptsSchema = `
CREATE TABLE IF NOT EXISTS cli_attempts (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    profile_id BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    credential_source_ref TEXT NOT NULL,
    adapter TEXT NOT NULL,
    model TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    worker TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL,
    native_thread_id TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL CHECK (result IN ('success','failure','canceled')),
    error_class TEXT NOT NULL DEFAULT '' CHECK (error_class IN ('','auth','quota','rate_limit','adapter_incompatible','canceled','timeout','host_resource')),
    usage_known BOOLEAN NOT NULL DEFAULT false,
    input_tokens INTEGER,
    output_tokens INTEGER,
    request_preview TEXT NOT NULL DEFAULT '',
    response_preview TEXT NOT NULL DEFAULT '',
    account_hint TEXT NOT NULL DEFAULT ''
);
ALTER TABLE cli_attempts ADD COLUMN IF NOT EXISTS account_hint TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_cli_attempts_task ON cli_attempts(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_cli_attempts_profile ON cli_attempts(profile_id, id DESC);
`

func (d *DB) EnsureCLIAttemptsTable() error {
	_, err := d.Exec(cliAttemptsSchema)
	return err
}

func (d *DB) InsertCLIAttempt(a *CLIAttempt) error {
	_, err := d.Exec(`INSERT INTO cli_attempts(profile_id,credential_source_ref,adapter,model,session_id,task_id,worker,duration_ms,native_thread_id,result,error_class,usage_known,input_tokens,output_tokens,request_preview,response_preview,account_hint)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		a.ProfileID, a.CredentialSource, a.Adapter, a.Model, a.SessionID, a.TaskID, a.Worker,
		a.DurationMs, a.NativeThreadID, a.Result, a.ErrorClass, a.UsageKnown, a.InputTokens,
		a.OutputTokens, a.RequestPreview, a.ResponsePreview, a.AccountHint)
	return err
}

func (d *DB) LatestCLIAttemptForProfile(profileID int64) (*CLIAttempt, error) {
	row := d.QueryRow(`SELECT id, ts, profile_id, credential_source_ref, adapter, model, session_id, task_id, worker, duration_ms, native_thread_id, result, error_class, usage_known, input_tokens, output_tokens, request_preview, response_preview, account_hint
FROM cli_attempts WHERE profile_id = $1 ORDER BY id DESC LIMIT 1`, profileID)
	var a CLIAttempt
	err := row.Scan(&a.ID, &a.Ts, &a.ProfileID, &a.CredentialSource, &a.Adapter, &a.Model, &a.SessionID, &a.TaskID, &a.Worker, &a.DurationMs, &a.NativeThreadID, &a.Result, &a.ErrorClass, &a.UsageKnown, &a.InputTokens, &a.OutputTokens, &a.RequestPreview, &a.ResponsePreview, &a.AccountHint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}
