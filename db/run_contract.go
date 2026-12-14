package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RunKind is the bounded top-level source of a causal execution timeline.
type RunKind string

const (
	RunKindSync     RunKind = "sync"
	RunKindLadder   RunKind = "ladder"
	RunKindFreeText RunKind = "free_text"
)

// Run is the durable root of a causal timeline. It intentionally references
// existing domain rows instead of duplicating their content.
type Run struct {
	ID              string
	Kind            RunKind
	ParentRunID     string
	TaskID          *int64
	IntentID        *int64
	ContractVersion int
	TerminalOutcome string
	CompletedAt     *time.Time
	CreatedAt       time.Time
}

// RunEventType is the fixed v1 vocabulary. Adding one is a contract change,
// so callers cannot invent an event name at runtime.
type RunEventType string

const (
	RunEventStarted           RunEventType = "run_started"
	RunEventSyncClaimed       RunEventType = "sync_claimed"
	RunEventSourceFetched     RunEventType = "source_fetched"
	RunEventBundleValidated   RunEventType = "bundle_validated"
	RunEventBundlePromoted    RunEventType = "bundle_promoted"
	RunEventBundleQuarantined RunEventType = "bundle_quarantined"
	RunEventRuleDecided       RunEventType = "rule_decided"
	RunEventIntentValidated   RunEventType = "intent_validated"
	RunEventPlannerReserved   RunEventType = "planner_reserved"
	RunEventPlannerSettled    RunEventType = "planner_settled"
	RunEventPhaseEntered      RunEventType = "phase_entered"
	RunEventPhaseTerminal     RunEventType = "phase_terminal"
	RunEventWorkerDispatched  RunEventType = "worker_dispatched"
	RunEventToolTerminal      RunEventType = "tool_terminal"
	RunEventFindingRecorded   RunEventType = "finding_recorded"
	RunEventReportTerminal    RunEventType = "report_terminal"
	RunEventTerminal          RunEventType = "run_terminal"
	RunEventTelemetryDegraded RunEventType = "telemetry_degraded"
)

var (
	ErrRunContractInvalid    = errors.New("run contract: invalid input")
	ErrRunContractTerminal   = errors.New("run contract: terminal event already exists")
	ErrRunContractPayload    = errors.New("run contract: unsafe payload")
	ErrRunContractUnknownRun = errors.New("run contract: run not found")
)

var allowedRunEventTypes = map[RunEventType]struct{}{
	RunEventStarted: {}, RunEventSyncClaimed: {}, RunEventSourceFetched: {},
	RunEventBundleValidated: {}, RunEventBundlePromoted: {}, RunEventBundleQuarantined: {},
	RunEventRuleDecided: {}, RunEventIntentValidated: {}, RunEventPlannerReserved: {},
	RunEventPlannerSettled: {}, RunEventPhaseEntered: {}, RunEventPhaseTerminal: {},
	RunEventWorkerDispatched: {}, RunEventToolTerminal: {}, RunEventFindingRecorded: {},
	RunEventReportTerminal: {}, RunEventTerminal: {}, RunEventTelemetryDegraded: {},
}

// SafeEventPayload deliberately has no raw target, URL, command, prompt, or
// provider output field. Values are bounded so a run timeline cannot become an
// unbounded log sink.
type SafeEventPayload struct {
	Refs       []string          `json:"refs,omitempty"`
	Counts     map[string]int64  `json:"counts,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// RunEvent is one append-only timeline entry. Sequence is assigned by Append.
type RunEvent struct {
	RunID          string
	Sequence       int64
	Type           RunEventType
	OccurredAt     time.Time
	Actor          string
	Outcome        string
	IdempotencyKey string
	Payload        SafeEventPayload
	PayloadSHA256  string
}

func validRunKind(kind RunKind) bool {
	return kind == RunKindSync || kind == RunKindLadder || kind == RunKindFreeText
}

func newRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("run contract: random id: %w", err)
	}
	return "run_" + hex.EncodeToString(b[:]), nil
}

func validateRunID(id string) error {
	if len(id) < 8 || len(id) > 96 {
		return fmt.Errorf("%w: run_id length", ErrRunContractInvalid)
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return fmt.Errorf("%w: run_id", ErrRunContractInvalid)
		}
	}
	return nil
}

func validateSafeEventPayload(p SafeEventPayload) error {
	if len(p.Refs) > 32 || len(p.Counts) > 32 || len(p.Attributes) > 32 {
		return fmt.Errorf("%w: too many fields", ErrRunContractPayload)
	}
	for _, ref := range p.Refs {
		if len(ref) == 0 || len(ref) > 160 {
			return fmt.Errorf("%w: invalid ref", ErrRunContractPayload)
		}
	}
	for key := range p.Counts {
		if !safeContractKey(key) {
			return fmt.Errorf("%w: invalid count key", ErrRunContractPayload)
		}
	}
	for key, value := range p.Attributes {
		if !safeContractKey(key) || len(value) > 160 || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("%w: invalid attribute", ErrRunContractPayload)
		}
	}
	return nil
}

func safeContractKey(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

func canonicalPayload(p SafeEventPayload) ([]byte, error) {
	if err := validateSafeEventPayload(p); err != nil {
		return nil, err
	}
	refs := append([]string(nil), p.Refs...)
	sort.Strings(refs)
	if p.Counts == nil {
		p.Counts = map[string]int64{}
	}
	if p.Attributes == nil {
		p.Attributes = map[string]string{}
	}
	return json.Marshal(struct {
		Refs       []string          `json:"refs,omitempty"`
		Counts     map[string]int64  `json:"counts,omitempty"`
		Attributes map[string]string `json:"attributes,omitempty"`
	}{Refs: refs, Counts: p.Counts, Attributes: p.Attributes})
}

// CreateRun creates the root record before any mutable operation. Supplying an
// ID makes retries idempotent only when the existing immutable fields match.
func (d *DB) CreateRun(ctx context.Context, r *Run) (*Run, error) {
	if r == nil || !validRunKind(r.Kind) {
		return nil, fmt.Errorf("%w: kind", ErrRunContractInvalid)
	}
	if r.ID == "" {
		id, err := newRunID()
		if err != nil {
			return nil, err
		}
		r.ID = id
	}
	if err := validateRunID(r.ID); err != nil {
		return nil, err
	}
	if r.ContractVersion == 0 {
		r.ContractVersion = 1
	}
	if r.ContractVersion != 1 || r.TerminalOutcome != "" || r.CompletedAt != nil {
		return nil, fmt.Errorf("%w: initial run state", ErrRunContractInvalid)
	}
	var got Run
	var parent sql.NullString
	var taskID, intentID sql.NullInt64
	err := d.QueryRowContext(ctx, `
INSERT INTO run_contract_runs(run_id, kind, parent_run_id, task_id, intent_id, contract_version)
VALUES ($1,$2,NULLIF($3,''),$4,$5,$6)
ON CONFLICT (run_id) DO UPDATE SET run_id=EXCLUDED.run_id
RETURNING run_id,kind,COALESCE(parent_run_id,''),task_id,intent_id,contract_version,
          terminal_outcome,completed_at,created_at`,
		r.ID, string(r.Kind), r.ParentRunID, r.TaskID, r.IntentID, r.ContractVersion,
	).Scan(&got.ID, &got.Kind, &parent, &taskID, &intentID, &got.ContractVersion,
		&got.TerminalOutcome, &got.CompletedAt, &got.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("run contract create: %w", err)
	}
	got.ParentRunID = parent.String
	if taskID.Valid {
		got.TaskID = &taskID.Int64
	}
	if intentID.Valid {
		got.IntentID = &intentID.Int64
	}
	if got.Kind != r.Kind || got.ParentRunID != r.ParentRunID || got.ContractVersion != r.ContractVersion {
		return nil, fmt.Errorf("%w: id collision", ErrRunContractInvalid)
	}
	return &got, nil
}

// AppendRunEvent appends exactly one event, assigning a monotonic sequence. An
// idempotency key returns its previously accepted event instead of duplicating it.
func (d *DB) AppendRunEvent(ctx context.Context, event RunEvent) (*RunEvent, error) {
	if err := validateRunID(event.RunID); err != nil {
		return nil, err
	}
	if _, ok := allowedRunEventTypes[event.Type]; !ok {
		return nil, fmt.Errorf("%w: event_type", ErrRunContractInvalid)
	}
	if len(event.Actor) > 64 || len(event.Outcome) > 96 || len(event.IdempotencyKey) > 128 {
		return nil, fmt.Errorf("%w: event field length", ErrRunContractInvalid)
	}
	payload, err := canonicalPayload(event.Payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	event.PayloadSHA256 = hex.EncodeToString(sum[:])
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("run contract append begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var locked string
	if err := tx.QueryRowContext(ctx, `SELECT run_id FROM run_contract_runs WHERE run_id=$1 FOR UPDATE`, event.RunID).Scan(&locked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRunContractUnknownRun
		}
		return nil, fmt.Errorf("run contract append lock: %w", err)
	}
	if event.IdempotencyKey != "" {
		if prior, err := scanRunEvent(tx.QueryRowContext(ctx, runEventSelect+` WHERE run_id=$1 AND idempotency_key=$2`, event.RunID, event.IdempotencyKey)); err == nil {
			if prior.Type != event.Type || prior.PayloadSHA256 != event.PayloadSHA256 {
				return nil, fmt.Errorf("%w: idempotency key collision", ErrRunContractInvalid)
			}
			return prior, tx.Commit()
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if event.Type == RunEventTerminal {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM run_contract_events WHERE run_id=$1 AND event_type='run_terminal')`, event.RunID).Scan(&exists); err != nil {
			return nil, fmt.Errorf("run contract terminal check: %w", err)
		}
		if exists {
			return nil, ErrRunContractTerminal
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence),0)+1 FROM run_contract_events WHERE run_id=$1`, event.RunID).Scan(&event.Sequence); err != nil {
		return nil, fmt.Errorf("run contract sequence: %w", err)
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO run_contract_events(run_id,sequence,event_type,occurred_at,actor,outcome,idempotency_key,safe_payload,payload_sha256)
VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8::jsonb,$9)`,
		event.RunID, event.Sequence, string(event.Type), event.OccurredAt, event.Actor,
		event.Outcome, event.IdempotencyKey, string(payload), event.PayloadSHA256)
	if err != nil {
		return nil, fmt.Errorf("run contract append insert: %w", err)
	}
	if event.Type == RunEventTerminal {
		if _, err := tx.ExecContext(ctx, `UPDATE run_contract_runs SET terminal_outcome=$2, completed_at=$3 WHERE run_id=$1`, event.RunID, event.Outcome, event.OccurredAt); err != nil {
			return nil, fmt.Errorf("run contract terminalize: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("run contract append commit: %w", err)
	}
	return &event, nil
}

const runEventSelect = `SELECT run_id,sequence,event_type,occurred_at,actor,outcome,COALESCE(idempotency_key,''),safe_payload,payload_sha256 FROM run_contract_events`

type rowScanner interface{ Scan(...any) error }

func scanRunEvent(row rowScanner) (*RunEvent, error) {
	var event RunEvent
	var raw []byte
	if err := row.Scan(&event.RunID, &event.Sequence, &event.Type, &event.OccurredAt,
		&event.Actor, &event.Outcome, &event.IdempotencyKey, &raw, &event.PayloadSHA256); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &event.Payload); err != nil {
		return nil, fmt.Errorf("run contract event payload: %w", err)
	}
	return &event, nil
}

// RunTimeline returns a bounded causal timeline in sequence order.
func (d *DB) RunTimeline(ctx context.Context, runID string, limit int) ([]RunEvent, error) {
	if err := validateRunID(runID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, runEventSelect+` WHERE run_id=$1 ORDER BY sequence ASC LIMIT $2`, runID, limit)
	if err != nil {
		return nil, fmt.Errorf("run contract timeline: %w", err)
	}
	defer rows.Close()
	out := make([]RunEvent, 0)
	for rows.Next() {
		event, err := scanRunEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *event)
	}
	return out, rows.Err()
}
