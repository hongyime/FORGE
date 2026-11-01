// Package phase implements FORGE's deterministic kill-chain phase model: an
// ordered, auditable state machine over phases 0..6 with explicit prerequisites.
//
// Persistence is inverted behind Store so the transition rules stay free of SQL
// and of the db package. Every transition is an explicit, evidenced call; no LLM
// is involved.
package phase

import (
	"fmt"
	"strings"
	"time"
)

// Phase is one step of the kill chain. Lower values precede higher ones.
type Phase int

const (
	PhaseScope     Phase = 0
	PhaseRecon     Phase = 1
	PhaseEnumerate Phase = 2
	PhaseVuln      Phase = 3
	PhaseExploit   Phase = 4
	PhasePost      Phase = 5
	PhaseReport    Phase = 6
)

// String returns the stable lowercase name used by Parse and the UI.
func (p Phase) String() string {
	switch p {
	case PhaseScope:
		return "scope"
	case PhaseRecon:
		return "recon"
	case PhaseEnumerate:
		return "enumerate"
	case PhaseVuln:
		return "vuln"
	case PhaseExploit:
		return "exploit"
	case PhasePost:
		return "post"
	case PhaseReport:
		return "report"
	default:
		return fmt.Sprintf("phase(%d)", int(p))
	}
}

// Parse reverses String. Names are matched case-insensitively.
func Parse(s string) (Phase, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "scope":
		return PhaseScope, nil
	case "recon":
		return PhaseRecon, nil
	case "enumerate":
		return PhaseEnumerate, nil
	case "vuln":
		return PhaseVuln, nil
	case "exploit":
		return PhaseExploit, nil
	case "post":
		return PhasePost, nil
	case "report":
		return PhaseReport, nil
	default:
		return 0, fmt.Errorf("phase: unknown phase %q", s)
	}
}

// Status is the lifecycle state of one phase row.
type Status string

const (
	Pending Status = "pending"
	Active  Status = "active"
	Done    Status = "done"
	Blocked Status = "blocked"
	Skipped Status = "skipped"
)

// Record is the persisted state of one phase for one task.
type Record struct {
	TaskID        int64
	Phase         Phase
	Status        Status
	Attempts      int
	EnteredAt     time.Time
	UpdatedAt     time.Time
	BlockedReason string
	Evidence      []string
}

// Store persists phase records. The db package implements it; tests use a fake.
type Store interface {
	Load(taskID int64) ([]*Record, error)
	Upsert(*Record) error
}

// Engine enforces ordered progression for one task.
type Engine struct {
	store Store
}

// NewEngine returns an engine backed by store.
func NewEngine(store Store) *Engine {
	return &Engine{store: store}
}

// Current returns the phase the task should work on: the highest Active phase
// if one exists, otherwise the first phase not yet Done or Skipped. A persisted
// record at that phase is returned as-is so a Blocked phase stays visible.
func (e *Engine) Current(taskID int64) (*Record, error) {
	recs, err := e.load(taskID)
	if err != nil {
		return nil, fmt.Errorf("phase current: %w", err)
	}
	return currentFrom(taskID, recs), nil
}

func currentFrom(taskID int64, recs []*Record) *Record {
	var active *Record
	for _, r := range recs {
		if r != nil && r.Status == Active && (active == nil || r.Phase > active.Phase) {
			active = r
		}
	}
	if active != nil {
		return cloneRecord(active)
	}

	frontier := PhaseScope
	for frontier <= PhaseReport {
		r := recordAt(recs, frontier)
		if r == nil || (r.Status != Done && r.Status != Skipped) {
			break
		}
		frontier++
	}
	if frontier > PhaseReport {
		frontier = PhaseReport
	}
	if r := recordAt(recs, frontier); r != nil {
		return cloneRecord(r)
	}
	return &Record{TaskID: taskID, Phase: frontier, Status: Pending}
}

// CanEnter reports whether target may be entered given the current records.
// It refuses to skip ahead to a phase beyond the next incomplete one, requires
// every lower phase to be Done or Skipped, and refuses to cross a Blocked phase
// that has not been retried or explicitly skipped.
func (e *Engine) CanEnter(records []*Record, target Phase) (bool, string) {
	return CanEnter(records, target)
}

// CanEnter is the package-level gate used by Engine.CanEnter.
func CanEnter(records []*Record, target Phase) (bool, string) {
	if target < PhaseScope || target > PhaseReport {
		return false, fmt.Sprintf("phase %d is outside %d..%d", int(target), int(PhaseScope), int(PhaseReport))
	}

	for p := PhaseScope; p < target; p++ {
		r := recordAt(records, p)
		if r == nil {
			return false, fmt.Sprintf("phase %s is not done yet", p)
		}
		if r.Status == Blocked {
			return false, fmt.Sprintf("phase %s is blocked (%s); retry or skip it first", p, blockedReason(r))
		}
		if r.Status != Done && r.Status != Skipped {
			return false, fmt.Sprintf("phase %s must be done or skipped before %s", p, target)
		}
	}

	frontier := PhaseScope
	for frontier <= PhaseReport {
		r := recordAt(records, frontier)
		if r == nil || (r.Status != Done && r.Status != Skipped) {
			break
		}
		frontier++
	}
	if target > frontier {
		return false, fmt.Sprintf("cannot skip ahead from phase %s to %s", frontier, target)
	}
	return true, ""
}

// Advance marks target Done with the supplied evidence and an optional note.
// The note is appended to Evidence because the persisted record has no separate
// note column. A Blocked target is retried by calling Advance on it directly.
func (e *Engine) Advance(taskID int64, to Phase, evidence []string, note string) error {
	recs, err := e.load(taskID)
	if err != nil {
		return fmt.Errorf("phase advance: %w", err)
	}
	if ok, reason := CanEnter(recs, to); !ok {
		return fmt.Errorf("phase advance: task %d cannot enter %s: %s", taskID, to, reason)
	}

	prev := recordAt(recs, to)
	now := time.Now().UTC()
	rec := &Record{TaskID: taskID, Phase: to, Status: Done, UpdatedAt: now}
	if prev != nil {
		rec.Attempts = prev.Attempts
		rec.EnteredAt = prev.EnteredAt
		rec.Evidence = append(rec.Evidence, prev.Evidence...)
	}
	rec.Attempts++
	if rec.EnteredAt.IsZero() {
		rec.EnteredAt = now
	}
	rec.BlockedReason = ""
	rec.Evidence = append(rec.Evidence, evidence...)
	if note = strings.TrimSpace(note); note != "" {
		rec.Evidence = append(rec.Evidence, note)
	}

	if err := e.store.Upsert(rec); err != nil {
		return fmt.Errorf("phase advance: task %d phase %s: %w", taskID, to, err)
	}
	return nil
}

// Block marks the task's current phase Blocked with reason.
func (e *Engine) Block(taskID int64, reason string) error {
	recs, err := e.load(taskID)
	if err != nil {
		return fmt.Errorf("phase block: %w", err)
	}
	rec := currentFrom(taskID, recs)
	if rec.Status == Done {
		return fmt.Errorf("phase block: task %d phase %s is already done", taskID, rec.Phase)
	}

	now := time.Now().UTC()
	rec.Status = Blocked
	rec.BlockedReason = strings.TrimSpace(reason)
	rec.UpdatedAt = now
	if rec.EnteredAt.IsZero() {
		rec.EnteredAt = now
	}
	if err := e.store.Upsert(rec); err != nil {
		return fmt.Errorf("phase block: task %d phase %s: %w", taskID, rec.Phase, err)
	}
	return nil
}

// Skip marks the task's current phase Skipped with reason, unblocking anything
// that was waiting on it.
func (e *Engine) Skip(taskID int64, reason string) error {
	recs, err := e.load(taskID)
	if err != nil {
		return fmt.Errorf("phase skip: %w", err)
	}
	rec := currentFrom(taskID, recs)
	if rec.Status == Done {
		return fmt.Errorf("phase skip: task %d phase %s is already done", taskID, rec.Phase)
	}

	now := time.Now().UTC()
	rec.Status = Skipped
	rec.BlockedReason = strings.TrimSpace(reason)
	rec.UpdatedAt = now
	if rec.EnteredAt.IsZero() {
		rec.EnteredAt = now
	}
	if err := e.store.Upsert(rec); err != nil {
		return fmt.Errorf("phase skip: task %d phase %s: %w", taskID, rec.Phase, err)
	}
	return nil
}

// Prerequisites documents, for operators and the UI, the human-readable gate
// each phase must satisfy before it can be exited.
func (e *Engine) Prerequisites() map[Phase][]string {
	return Prerequisites()
}

// Prerequisites is the package-level gate documentation used by Engine.
func Prerequisites() map[Phase][]string {
	return map[Phase][]string{
		PhaseScope:     {"ROE recorded"},
		PhaseRecon:     {"scope done", "at least one target"},
		PhaseEnumerate: {"recon produced a host"},
		PhaseVuln:      {"enumeration produced a service or a usable web target"},
		PhaseExploit:   {"target authorization confirmed", "vuln candidate or web endpoint"},
		PhasePost:      {"exploitation succeeded or a confirmed foothold"},
		PhaseReport:    {"always proceeds; the report is generated even with zero findings"},
	}
}

func (e *Engine) load(taskID int64) ([]*Record, error) {
	if e == nil || e.store == nil {
		return nil, fmt.Errorf("nil store")
	}
	recs, err := e.store.Load(taskID)
	if err != nil {
		return nil, fmt.Errorf("load task %d: %w", taskID, err)
	}
	return recs, nil
}

func recordAt(records []*Record, p Phase) *Record {
	for _, r := range records {
		if r != nil && r.Phase == p {
			return r
		}
	}
	return nil
}

func blockedReason(r *Record) string {
	if r == nil || strings.TrimSpace(r.BlockedReason) == "" {
		return "no reason"
	}
	return r.BlockedReason
}

func cloneRecord(r *Record) *Record {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Evidence = append([]string(nil), r.Evidence...)
	return &cp
}
