package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SyncRun is the durable manifest for one sync run (S1/S2). Outcome is the
// terminal promotion verdict; intermediate outcomes (claimed/fetched/
// validated) record progress before the terminal row update.
type SyncRun struct {
	RunID              string
	FeedKind           string
	SourceID           string
	SourceSHA256       string
	TransformerVersion string
	InputCount         int64
	OutputCount        int64
	CandidateSHA256    string
	PriorSHA256        string
	PromotedSHA256     string
	Outcome            string
	RetryClass         string
	ValidationRef      string
	DurationMS         int64
}

var syncOutcomes = map[string]bool{
	"claimed": true, "fetched": true, "validated": true, "promoted": true,
	"no_op": true, "quarantined": true, "failed": true, "skipped": true,
}

// RecordSyncRun upserts the manifest row for a run. The run row must already
// exist (CreateRun first); outcome transitions are recorded by re-recording
// with the new outcome.
func (d *DB) RecordSyncRun(ctx context.Context, s SyncRun) error {
	if err := validateRunID(s.RunID); err != nil {
		return err
	}
	if !syncOutcomes[s.Outcome] {
		return fmt.Errorf("%w: sync outcome %q", ErrRunContractInvalid, s.Outcome)
	}
	if s.RetryClass == "" {
		s.RetryClass = "none"
	}
	s.ValidationRef = boundedRef(s.ValidationRef)
	_, err := d.ExecContext(ctx, `
INSERT INTO sync_runs(run_id,feed_kind,source_id,source_sha256,transformer_version,
  input_count,output_count,candidate_sha256,prior_sha256,promoted_sha256,outcome,
  retry_class,validation_ref,duration_ms)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT(run_id) DO UPDATE SET feed_kind=EXCLUDED.feed_kind,source_id=EXCLUDED.source_id,
  source_sha256=EXCLUDED.source_sha256,transformer_version=EXCLUDED.transformer_version,
  input_count=EXCLUDED.input_count,output_count=EXCLUDED.output_count,
  candidate_sha256=EXCLUDED.candidate_sha256,prior_sha256=EXCLUDED.prior_sha256,
  promoted_sha256=EXCLUDED.promoted_sha256,outcome=EXCLUDED.outcome,
  retry_class=EXCLUDED.retry_class,validation_ref=EXCLUDED.validation_ref,
  duration_ms=EXCLUDED.duration_ms,updated_at=now()`,
		s.RunID, s.FeedKind, s.SourceID, s.SourceSHA256, s.TransformerVersion,
		s.InputCount, s.OutputCount, s.CandidateSHA256, s.PriorSHA256, s.PromotedSHA256,
		s.Outcome, s.RetryClass, s.ValidationRef, s.DurationMS)
	if err != nil {
		return fmt.Errorf("sync run record: %w", err)
	}
	return nil
}

func boundedRef(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 160 {
		return s[:160]
	}
	return s
}

// PlannerReservation is one exactly-once planner budget reservation (H3).
type PlannerReservation struct {
	RunID          string
	IdempotencyKey string
	BudgetLimit    int
	ReservedUnits  int
	SettledUnits   int
	State          string
	Outcome        string
	ExpiresAt      *time.Time
	CreatedAt      time.Time
	SettledAt      *time.Time
	// AlreadySettled reports the idempotency key was previously settled, so
	// the caller must not start a second planner invocation.
	AlreadySettled bool
}

const plannerReservationSelect = `SELECT run_id,idempotency_key,budget_limit,reserved_units,settled_units,state,outcome,expires_at,created_at,settled_at FROM planner_reservations`

func scanPlannerReservation(row rowScanner) (*PlannerReservation, error) {
	var r PlannerReservation
	if err := row.Scan(&r.RunID, &r.IdempotencyKey, &r.BudgetLimit, &r.ReservedUnits,
		&r.SettledUnits, &r.State, &r.Outcome, &r.ExpiresAt, &r.CreatedAt, &r.SettledAt); err != nil {
		return nil, err
	}
	r.AlreadySettled = r.State == "settled"
	return &r, nil
}

// ReservePlanner reserves one planner unit for (runID, key) transactionally.
// Budget zero records a planner_disabled row and returns it with State
// "planner_disabled" so the caller rejects before any planner call. A retry
// with the same key returns the original reservation instead of a second one.
func (d *DB) ReservePlanner(ctx context.Context, runID, key string, budgetLimit int, ttl time.Duration) (*PlannerReservation, error) {
	if err := validateRunID(runID); err != nil {
		return nil, err
	}
	if key == "" || len(key) > 128 {
		return nil, fmt.Errorf("%w: planner idempotency key", ErrRunContractInvalid)
	}
	state := "reserved"
	if budgetLimit == 0 {
		state = "planner_disabled"
	}
	var expires any
	if ttl > 0 && state == "reserved" {
		expires = time.Now().Add(ttl)
	}
	row := d.QueryRowContext(ctx, `
INSERT INTO planner_reservations(run_id,idempotency_key,budget_limit,reserved_units,state,outcome,expires_at)
VALUES($1,$2,$3,1,$4,'', $5)
ON CONFLICT(run_id,idempotency_key) DO NOTHING
RETURNING run_id,idempotency_key,budget_limit,reserved_units,settled_units,state,outcome,expires_at,created_at,settled_at`,
		runID, key, budgetLimit, state, expires)
	res, err := scanPlannerReservation(row)
	if err == nil {
		return res, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("planner reserve: %w", err)
	}
	existing, err := scanPlannerReservation(d.QueryRowContext(ctx,
		plannerReservationSelect+` WHERE run_id=$1 AND idempotency_key=$2`, runID, key))
	if err != nil {
		return nil, fmt.Errorf("planner reserve existing: %w", err)
	}
	return existing, nil
}

// SettlePlanner settles a reservation exactly once. Re-settling with the same
// outcome is idempotent; a different outcome after settlement is a conflict.
func (d *DB) SettlePlanner(ctx context.Context, runID, key, outcome string) (*PlannerReservation, error) {
	res, err := d.ExecContext(ctx, `
UPDATE planner_reservations SET state='settled',settled_units=1,outcome=$3,settled_at=now()
WHERE run_id=$1 AND idempotency_key=$2 AND state='reserved'`, runID, key, outcome)
	if err != nil {
		return nil, fmt.Errorf("planner settle: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return scanPlannerReservation(d.QueryRowContext(ctx,
			plannerReservationSelect+` WHERE run_id=$1 AND idempotency_key=$2`, runID, key))
	}
	existing, err := scanPlannerReservation(d.QueryRowContext(ctx,
		plannerReservationSelect+` WHERE run_id=$1 AND idempotency_key=$2`, runID, key))
	if err != nil {
		return nil, fmt.Errorf("planner settle existing: %w", err)
	}
	if existing.State == "settled" && existing.Outcome == outcome {
		return existing, nil
	}
	return existing, fmt.Errorf("%w: planner reservation already %s", ErrRunContractInvalid, existing.State)
}

// ExpireStalePlannerReservations terminalizes expired reservations explicitly
// so recovery never silently hides consumption. Returns the count expired.
func (d *DB) ExpireStalePlannerReservations(ctx context.Context, before time.Time) (int64, error) {
	res, err := d.ExecContext(ctx, `
UPDATE planner_reservations SET state='expired',outcome='expired',settled_at=now()
WHERE state='reserved' AND expires_at IS NOT NULL AND expires_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("planner expire stale: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// PhaseAttempt is one CAS-protected phase attempt (L1).
type PhaseAttempt struct {
	RunID           string
	TaskID          int64
	Phase           string
	AttemptNumber   int
	RecipeRef       string
	RecipeSHA256    string
	Capability      string
	TargetRefSHA256 string
	Deadline        time.Time
	State           string
	Outcome         string
	NextPhase       string
	IdempotencyKey  string
	Version         int
	EvidenceRefs    []string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

const phaseAttemptSelect = `SELECT run_id,task_id,phase,attempt_number,recipe_ref,recipe_sha256,capability,target_ref_sha256,deadline,state,outcome,next_phase,idempotency_key,version,evidence_refs,created_at,updated_at FROM phase_attempts`

func scanPhaseAttempt(row rowScanner) (*PhaseAttempt, error) {
	var a PhaseAttempt
	var raw []byte
	if err := row.Scan(&a.RunID, &a.TaskID, &a.Phase, &a.AttemptNumber, &a.RecipeRef,
		&a.RecipeSHA256, &a.Capability, &a.TargetRefSHA256, &a.Deadline, &a.State,
		&a.Outcome, &a.NextPhase, &a.IdempotencyKey, &a.Version, &raw, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &a.EvidenceRefs)
	return &a, nil
}

var phaseAttemptStates = map[string]bool{
	"running": true, "completed": true, "skipped": true, "blocked": true,
	"failed": true, "cancelled": true, "expired": true,
}

// CreatePhaseAttempt persists an attempt before tool launch. A retry with the
// same idempotency key and recipe hash returns the original attempt; the same
// key with different content is a conflict and creates nothing.
func (d *DB) CreatePhaseAttempt(ctx context.Context, a PhaseAttempt) (*PhaseAttempt, error) {
	if err := validateRunID(a.RunID); err != nil {
		return nil, err
	}
	if a.Phase == "" || a.AttemptNumber <= 0 || a.IdempotencyKey == "" || len(a.IdempotencyKey) > 128 {
		return nil, fmt.Errorf("%w: phase attempt identity", ErrRunContractInvalid)
	}
	if a.State == "" {
		a.State = "running"
	}
	if !phaseAttemptStates[a.State] {
		return nil, fmt.Errorf("%w: phase attempt state", ErrRunContractInvalid)
	}
	if a.Deadline.IsZero() {
		a.Deadline = time.Now().Add(time.Hour)
	}
	refs := a.EvidenceRefs
	if refs == nil {
		refs = []string{}
	}
	raw, err := json.Marshal(refs)
	if err != nil {
		return nil, err
	}
	res, err := scanPhaseAttempt(d.QueryRowContext(ctx, `
INSERT INTO phase_attempts(run_id,task_id,phase,attempt_number,recipe_ref,recipe_sha256,capability,target_ref_sha256,deadline,state,outcome,next_phase,idempotency_key,evidence_refs)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
ON CONFLICT(run_id,phase,attempt_number) DO NOTHING
RETURNING run_id,task_id,phase,attempt_number,recipe_ref,recipe_sha256,capability,target_ref_sha256,deadline,state,outcome,next_phase,idempotency_key,version,evidence_refs,created_at,updated_at`,
		a.RunID, a.TaskID, a.Phase, a.AttemptNumber, a.RecipeRef, a.RecipeSHA256,
		a.Capability, a.TargetRefSHA256, a.Deadline, a.State, a.Outcome, a.NextPhase,
		a.IdempotencyKey, string(raw)))
	if err == nil {
		return res, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("phase attempt create: %w", err)
	}
	existing, err := scanPhaseAttempt(d.QueryRowContext(ctx,
		phaseAttemptSelect+` WHERE run_id=$1 AND phase=$2 AND attempt_number=$3`, a.RunID, a.Phase, a.AttemptNumber))
	if err != nil {
		// Idempotency-key conflict on a different attempt slot: report existing by key.
		byKey, kerr := scanPhaseAttempt(d.QueryRowContext(ctx,
			phaseAttemptSelect+` WHERE run_id=$1 AND idempotency_key=$2`, a.RunID, a.IdempotencyKey))
		if kerr != nil {
			return nil, fmt.Errorf("phase attempt existing: %w", err)
		}
		existing = byKey
	}
	if existing.IdempotencyKey != a.IdempotencyKey || existing.RecipeSHA256 != a.RecipeSHA256 {
		return nil, fmt.Errorf("%w: phase attempt conflict", ErrRunContractInvalid)
	}
	return existing, nil
}

// TerminalizePhaseAttempt CAS-terminalizes one running attempt exactly once.
// Re-terminalizing with the same outcome is idempotent; a different outcome
// or a stale version is a conflict.
func (d *DB) TerminalizePhaseAttempt(ctx context.Context, runID, phase string, attemptNumber, version int, state, outcome string) (*PhaseAttempt, error) {
	if !phaseAttemptStates[state] || state == "running" {
		return nil, fmt.Errorf("%w: phase attempt terminal state", ErrRunContractInvalid)
	}
	res, err := d.ExecContext(ctx, `
UPDATE phase_attempts SET state=$4,outcome=$5,version=version+1,updated_at=now()
WHERE run_id=$1 AND phase=$2 AND attempt_number=$3 AND state='running' AND version=$6`,
		runID, phase, attemptNumber, state, outcome, version)
	if err != nil {
		return nil, fmt.Errorf("phase attempt terminalize: %w", err)
	}
	existing, err := scanPhaseAttempt(d.QueryRowContext(ctx,
		phaseAttemptSelect+` WHERE run_id=$1 AND phase=$2 AND attempt_number=$3`, runID, phase, attemptNumber))
	if err != nil {
		return nil, fmt.Errorf("phase attempt load: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return existing, nil
	}
	if existing.State == state && existing.Outcome == outcome {
		return existing, nil
	}
	return existing, fmt.Errorf("%w: phase attempt already %s (version %d)", ErrRunContractInvalid, existing.State, existing.Version)
}

// ListPhaseAttempts returns a run's attempts in creation order (bounded).
func (d *DB) ListPhaseAttempts(ctx context.Context, runID string) ([]PhaseAttempt, error) {
	if err := validateRunID(runID); err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, phaseAttemptSelect+` WHERE run_id=$1 ORDER BY created_at, phase, attempt_number LIMIT 500`, runID)
	if err != nil {
		return nil, fmt.Errorf("phase attempts list: %w", err)
	}
	defer rows.Close()
	var out []PhaseAttempt
	for rows.Next() {
		a, err := scanPhaseAttempt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// RecordIntentEnvelope stores one canonical envelope decision idempotently by
// canonical hash (H1). runID may be empty for pure validation records.
func (d *DB) RecordIntentEnvelope(ctx context.Context, runID, intentRef, canonicalSHA string, envelopeJSON []byte, decision, reason string) error {
	if len(canonicalSHA) != 64 || len(envelopeJSON) == 0 || len(envelopeJSON) > 16384 {
		return fmt.Errorf("%w: intent envelope record", ErrRunContractInvalid)
	}
	if decision != "allow" && decision != "deny" {
		return fmt.Errorf("%w: intent envelope decision", ErrRunContractInvalid)
	}
	var runArg any
	if runID != "" {
		if err := validateRunID(runID); err != nil {
			return err
		}
		runArg = runID
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO intent_envelopes(run_id,intent_ref,canonical_sha256,envelope_json,decision,reason)
VALUES($1,$2,$3,$4::jsonb,$5,$6)
ON CONFLICT(canonical_sha256) DO NOTHING`,
		runArg, intentRef, canonicalSHA, string(envelopeJSON), decision, boundedRef(reason))
	if err != nil {
		return fmt.Errorf("intent envelope record: %w", err)
	}
	return nil
}

// OutcomeCounts is a bounded outcome tally for denominator reporting (P1/P2).
type OutcomeCounts struct {
	Counts map[string]int64
	Total  int64
}

// SyncOutcomeCounts tallies sync_runs outcomes in [from,to) (P1 denominator).
func (d *DB) SyncOutcomeCounts(ctx context.Context, from, to time.Time) (OutcomeCounts, error) {
	return d.outcomeCounts(ctx, `SELECT outcome,count(*) FROM sync_runs WHERE created_at>=$1 AND created_at<$2 GROUP BY outcome`, from, to)
}

// PhaseAttemptOutcomeCounts tallies phase_attempts states in [from,to) (P2).
func (d *DB) PhaseAttemptOutcomeCounts(ctx context.Context, from, to time.Time) (OutcomeCounts, error) {
	return d.outcomeCounts(ctx, `SELECT state,count(*) FROM phase_attempts WHERE created_at>=$1 AND created_at<$2 GROUP BY state`, from, to)
}

func (d *DB) outcomeCounts(ctx context.Context, query string, from, to time.Time) (OutcomeCounts, error) {
	out := OutcomeCounts{Counts: map[string]int64{}}
	rows, err := d.QueryContext(ctx, query, from, to)
	if err != nil {
		return out, fmt.Errorf("outcome counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var n int64
		if err := rows.Scan(&key, &n); err != nil {
			return out, err
		}
		out.Counts[key] = n
		out.Total += n
	}
	return out, rows.Err()
}
