package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"forge/server/phase"
)

// LadderIteration is one persisted pass of the typed ladder.
type LadderIteration struct {
	ID          int64
	TaskID      int64
	Iteration   int
	Budget      int
	DedupeKey   string
	Target      string
	Kind        string
	Outcome     string
	PhasesReady bool
	Reentries   int
}

// LadderCandidate is one deduped next target.
type LadderCandidate struct {
	ID        int64
	TaskID    int64
	DedupeKey string
	Target    string
	Kind      string
	Source    string
	Status    string
	Reason    string
}

// TacticalState is one persisted post-exploitation contract.
type TacticalState struct {
	ID        int64
	TaskID    int64
	Iteration int
	State     string
	Status    string
	Attempts  int
	Input     json.RawMessage
	Output    json.RawMessage
	Evidence  []string
}

// AttemptOutcome is one bounded exploit or re-entry result. Detail is a short
// reason, never a raw artefact.
type AttemptOutcome struct {
	TaskID    int64
	Iteration int
	Phase     string
	RecipeID  string
	Outcome   string
	Detail    string
}

// EvidenceManifest lists sealed evidence handles. Entries are labels and ids.
type EvidenceManifest struct {
	TaskID    int64
	Iteration int
	Sealed    bool
	Entries   json.RawMessage
	ArchiveID int64
}

const ladderCols = `id, task_id, iteration, budget, dedupe_key, target, kind, outcome, phases_ready, reentries`

func scanLadder(row interface{ Scan(...any) error }) (*LadderIteration, error) {
	it := &LadderIteration{}
	err := row.Scan(&it.ID, &it.TaskID, &it.Iteration, &it.Budget, &it.DedupeKey,
		&it.Target, &it.Kind, &it.Outcome, &it.PhasesReady, &it.Reentries)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return it, nil
}

// ActiveLadderIteration returns the newest active iteration, or nil.
func (d *DB) ActiveLadderIteration(taskID int64) (*LadderIteration, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("ladder iteration: task_id is required")
	}
	return scanLadder(d.QueryRow(`SELECT `+ladderCols+` FROM task_ladder_iterations
WHERE task_id=$1 AND outcome='active' ORDER BY iteration DESC LIMIT 1`, taskID))
}

// InsertLadderIteration inserts one iteration. The dedupe key is unique per task.
func (d *DB) InsertLadderIteration(it LadderIteration) (*LadderIteration, error) {
	if it.TaskID <= 0 || it.Iteration <= 0 || it.Target == "" || it.Kind == "" || it.DedupeKey == "" {
		return nil, fmt.Errorf("ladder iteration: task, iteration, target, kind and dedupe key are required")
	}
	if it.Budget <= 0 {
		return nil, fmt.Errorf("ladder iteration: budget must be positive")
	}
	if it.Outcome == "" {
		it.Outcome = "active"
	}
	return scanLadder(d.QueryRow(`INSERT INTO task_ladder_iterations(
task_id, iteration, budget, dedupe_key, target, kind, outcome, phases_ready, reentries)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING `+ladderCols,
		it.TaskID, it.Iteration, it.Budget, it.DedupeKey, it.Target, it.Kind, it.Outcome, it.PhasesReady, it.Reentries))
}

// MarkLadderPhasesReady marks the iteration's phase rows as belonging to it.
func (d *DB) MarkLadderPhasesReady(id int64, ready bool) error {
	_, err := d.Exec(`UPDATE task_ladder_iterations SET phases_ready=$2, updated_at=now() WHERE id=$1`, id, ready)
	return err
}

// SetLadderOutcome records reported, exhausted or cancelled.
func (d *DB) SetLadderOutcome(id int64, outcome string) error {
	if outcome == "" {
		return fmt.Errorf("ladder iteration: outcome is required")
	}
	_, err := d.Exec(`UPDATE task_ladder_iterations SET outcome=$2, updated_at=now() WHERE id=$1`, id, outcome)
	return err
}

// IncrementLadderReentries adds one controlled enumerate re-entry.
func (d *DB) IncrementLadderReentries(id int64) error {
	_, err := d.Exec(`UPDATE task_ladder_iterations SET reentries=reentries+1, updated_at=now() WHERE id=$1`, id)
	return err
}

// ListLadderIterations returns iterations in ascending order.
func (d *DB) ListLadderIterations(taskID int64) ([]LadderIteration, error) {
	rows, err := d.Query(`SELECT `+ladderCols+` FROM task_ladder_iterations
WHERE task_id=$1 ORDER BY iteration ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LadderIteration
	for rows.Next() {
		it, err := scanLadder(rows)
		if err != nil {
			return nil, err
		}
		if it != nil {
			out = append(out, *it)
		}
	}
	return out, rows.Err()
}

// EnqueueLadderCandidate inserts a queued candidate. A duplicate dedupe key is
// not an error and reports created=false.
func (d *DB) EnqueueLadderCandidate(c LadderCandidate) (created bool, err error) {
	if c.TaskID <= 0 || c.DedupeKey == "" || c.Target == "" || c.Kind == "" || c.Source == "" {
		return false, fmt.Errorf("ladder candidate: task, dedupe key, target, kind and source are required")
	}
	var id int64
	err = d.QueryRow(`INSERT INTO task_ladder_candidates(task_id, dedupe_key, target, kind, source, status, reason)
VALUES ($1,$2,$3,$4,$5,'queued',$6)
ON CONFLICT (task_id, dedupe_key) DO NOTHING
RETURNING id`, c.TaskID, c.DedupeKey, c.Target, c.Kind, c.Source, c.Reason).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// NextLadderCandidate returns the oldest queued candidate.
func (d *DB) NextLadderCandidate(taskID int64) (*LadderCandidate, error) {
	c, err := scanCandidate(d.QueryRow(`SELECT id, task_id, dedupe_key, target, kind, source, status, reason
FROM task_ladder_candidates WHERE task_id=$1 AND status='queued' ORDER BY id ASC LIMIT 1`, taskID))
	return c, err
}

// ClaimLadderCandidate moves a queued candidate to active.
func (d *DB) ClaimLadderCandidate(id int64) error {
	res, err := d.Exec(`UPDATE task_ladder_candidates SET status='active', updated_at=now()
WHERE id=$1 AND status='queued'`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("ladder candidate %d was not queued", id)
	}
	return nil
}

// SetLadderCandidateStatus records done, rejected or queued.
func (d *DB) SetLadderCandidateStatus(id int64, status, reason string) error {
	_, err := d.Exec(`UPDATE task_ladder_candidates SET status=$2, reason=$3, updated_at=now() WHERE id=$1`, id, status, reason)
	return err
}

// ListLadderCandidates returns every candidate for the task.
func (d *DB) ListLadderCandidates(taskID int64) ([]LadderCandidate, error) {
	rows, err := d.Query(`SELECT id, task_id, dedupe_key, target, kind, source, status, reason
FROM task_ladder_candidates WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LadderCandidate
	for rows.Next() {
		c, err := scanCandidate(rows)
		if err != nil {
			return nil, err
		}
		if c != nil {
			out = append(out, *c)
		}
	}
	return out, rows.Err()
}

func scanCandidate(row interface{ Scan(...any) error }) (*LadderCandidate, error) {
	c := &LadderCandidate{}
	err := row.Scan(&c.ID, &c.TaskID, &c.DedupeKey, &c.Target, &c.Kind, &c.Source, &c.Status, &c.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// SaveTacticalState upserts one tactic contract.
func (d *DB) SaveTacticalState(st TacticalState) error {
	if st.TaskID <= 0 || st.Iteration <= 0 || st.State == "" || st.Status == "" {
		return fmt.Errorf("tactical state: task, iteration, state and status are required")
	}
	if len(st.Input) == 0 {
		st.Input = []byte(`{}`)
	}
	if len(st.Output) == 0 {
		st.Output = []byte(`{}`)
	}
	if st.Evidence == nil {
		st.Evidence = []string{}
	}
	raw, err := json.Marshal(st.Evidence)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO task_tactical_states(
task_id, iteration, state, status, attempts, input, output, evidence)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb)
ON CONFLICT (task_id, iteration, state) DO UPDATE SET
 status=EXCLUDED.status, attempts=EXCLUDED.attempts, input=EXCLUDED.input,
 output=EXCLUDED.output, evidence=EXCLUDED.evidence, updated_at=now()`,
		st.TaskID, st.Iteration, st.State, st.Status, st.Attempts, string(st.Input), string(st.Output), string(raw))
	return err
}

// LoadTacticalStates returns tactical rows for one iteration.
func (d *DB) LoadTacticalStates(taskID int64, iteration int) ([]TacticalState, error) {
	rows, err := d.Query(`SELECT id, task_id, iteration, state, status, attempts, input, output, evidence
FROM task_tactical_states WHERE task_id=$1 AND iteration=$2 ORDER BY id ASC`, taskID, iteration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TacticalState
	for rows.Next() {
		var st TacticalState
		var raw []byte
		if err := rows.Scan(&st.ID, &st.TaskID, &st.Iteration, &st.State, &st.Status, &st.Attempts, &st.Input, &st.Output, &raw); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &st.Evidence); err != nil {
				return nil, err
			}
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// InsertAttemptOutcome appends one attempt. Rows are not deduped; the caller bounds them.
func (d *DB) InsertAttemptOutcome(a AttemptOutcome) error {
	if a.TaskID <= 0 || a.Iteration <= 0 || a.Phase == "" || a.Outcome == "" {
		return fmt.Errorf("attempt outcome: task, iteration, phase and outcome are required")
	}
	_, err := d.Exec(`INSERT INTO task_attempt_outcomes(task_id, iteration, phase, recipe_id, outcome, detail)
VALUES ($1,$2,$3,$4,$5,$6)`, a.TaskID, a.Iteration, a.Phase, a.RecipeID, a.Outcome, a.Detail)
	return err
}

// ListAttemptOutcomes returns attempt rows in insertion order.
func (d *DB) ListAttemptOutcomes(taskID int64, iteration int) ([]AttemptOutcome, error) {
	rows, err := d.Query(`SELECT task_id, iteration, phase, recipe_id, outcome, detail
FROM task_attempt_outcomes WHERE task_id=$1 AND iteration=$2 ORDER BY id ASC`, taskID, iteration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttemptOutcome
	for rows.Next() {
		var a AttemptOutcome
		if err := rows.Scan(&a.TaskID, &a.Iteration, &a.Phase, &a.RecipeID, &a.Outcome, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SealEvidenceManifest upserts the sealed handle list for one iteration.
func (d *DB) SealEvidenceManifest(m EvidenceManifest) error {
	if m.TaskID <= 0 || m.Iteration <= 0 {
		return fmt.Errorf("evidence manifest: task and iteration are required")
	}
	if len(m.Entries) == 0 {
		m.Entries = []byte(`[]`)
	}
	_, err := d.Exec(`INSERT INTO task_evidence_manifests(task_id, iteration, sealed, entries, archive_id)
VALUES ($1,$2,$3,$4::jsonb,$5)
ON CONFLICT (task_id, iteration) DO UPDATE SET
 sealed=EXCLUDED.sealed, entries=EXCLUDED.entries,
 archive_id=COALESCE(EXCLUDED.archive_id, task_evidence_manifests.archive_id),
 updated_at=now()`, m.TaskID, m.Iteration, m.Sealed, string(m.Entries), nullInt(m.ArchiveID))
	return err
}

// LoadEvidenceManifest returns the manifest or nil.
func (d *DB) LoadEvidenceManifest(taskID int64, iteration int) (*EvidenceManifest, error) {
	m := &EvidenceManifest{}
	var archive sql.NullInt64
	err := d.QueryRow(`SELECT task_id, iteration, sealed, entries, archive_id
FROM task_evidence_manifests WHERE task_id=$1 AND iteration=$2`, taskID, iteration).
		Scan(&m.TaskID, &m.Iteration, &m.Sealed, &m.Entries, &archive)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if archive.Valid {
		m.ArchiveID = archive.Int64
	}
	return m, nil
}

func nullInt(v int64) any {
	if v <= 0 {
		return nil
	}
	return v
}

// ClearTaskPhases removes phase rows so the next iteration starts at scope.
func (d *DB) ClearTaskPhases(taskID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("clear phases: task_id is required")
	}
	_, err := d.Exec(`DELETE FROM task_phases WHERE task_id=$1`, taskID)
	return err
}

// ReopenPhase moves a finished phase back to pending so the ladder can re-enter it.
func (d *DB) ReopenPhase(taskID int64, p phase.Phase) error {
	if taskID <= 0 {
		return fmt.Errorf("reopen phase: task_id is required")
	}
	res, err := d.Exec(`UPDATE task_phases SET status='pending', blocked_reason='', updated_at=now()
WHERE task_id=$1 AND phase=$2`, taskID, int(p))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err = d.Exec(`INSERT INTO task_phases(task_id, phase, status) VALUES ($1,$2,'pending')
ON CONFLICT (task_id, phase) DO UPDATE SET status='pending', blocked_reason='', updated_at=now()`, taskID, int(p))
	return err
}
