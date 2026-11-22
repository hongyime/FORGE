// Package autopilot runs FORGE's deterministic campaign loop: it advances the
// persisted kill-chain phase state machine one phase at a time, paced by a
// cycle interval, and stops on human blocks, a circuit breaker, or completion.
//
// No LLM is involved. Phase execution is delegated to a Runner, and every
// transition is recorded in an EventLog so a restarted loop can resume from the
// persisted phase instead of starting over.
package autopilot

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"forge/agent/behavior"
	"forge/server/phase"
)

const (
	// DefaultMaxCycles bounds a run when Options.MaxCycles is not set.
	DefaultMaxCycles = 16
	// DefaultCycleInterval paces a run when Options.CycleInterval is not set.
	DefaultCycleInterval = 5 * time.Second
	// DefaultMaxConsecutiveFailures trips the breaker when unset.
	DefaultMaxConsecutiveFailures = 3
)

// Runner executes one phase for a task and returns its evidence. A nil error
// means the phase succeeded and may be advanced.
type Runner interface {
	RunPhase(ctx context.Context, taskID int64, p phase.Phase) (evidence []string, err error)
}

// ReenterError tells the loop to run the now-current phase again. The runner
// must already have reopened the earlier phase. Re-entry is not a failure and
// does not advance the phase that returned it.
type ReenterError struct {
	Detail string
}

func (e *ReenterError) Error() string {
	if e == nil || e.Detail == "" {
		return "autopilot: reenter"
	}
	return "autopilot: reenter: " + e.Detail
}

// Options tunes the loop. Zero values fall back to the Default* constants,
// except Jitter which simply disables jitter when zero.
type Options struct {
	MaxCycles              int
	CycleInterval          time.Duration
	Jitter                 time.Duration
	MaxConsecutiveFailures int
	Now                    func() time.Time
	Sleep                  func(time.Duration)

	// Behavior supplies the human-emulation work-hours window and pause
	// sampling. When nil, outside-window throttling and the default loud-phase
	// pause are disabled; an explicit LoudPhasePause still applies.
	Behavior *behavior.Profile
	// LoudPhases are the phases that must be followed by an inter-phase pause
	// so loud work never runs back-to-back. Nil means vuln and exploit.
	LoudPhases []phase.Phase
	// LoudPhasePause is the minimum pause after a loud phase. Zero samples the
	// behavior profile's inter-host pause when Behavior is set.
	LoudPhasePause time.Duration
}

// Event is one audited step of the loop.
type Event struct {
	At     time.Time
	TaskID int64
	Cycle  int
	Phase  phase.Phase
	Action string
	Detail string
	OK     bool
}

// EventLog persists loop events. The db package implements it; tests use the
// in-memory MemoryLog.
type EventLog interface {
	Append(Event) error
	List(taskID int64, limit int) ([]Event, error)
}

// Loop advances one task through its phases.
type Loop struct {
	engine *phase.Engine
	runner Runner
	log    EventLog
	opts   Options
	seed   int64
}

// New builds a loop. The RNG used for jitter is seeded from the loop, never the
// global source, so tests can make it deterministic by assigning loop.seed.
func New(engine *phase.Engine, runner Runner, log EventLog, opts Options) *Loop {
	if opts.MaxCycles <= 0 {
		opts.MaxCycles = DefaultMaxCycles
	}
	if opts.CycleInterval <= 0 {
		opts.CycleInterval = DefaultCycleInterval
	}
	if opts.MaxConsecutiveFailures <= 0 {
		opts.MaxConsecutiveFailures = DefaultMaxConsecutiveFailures
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Sleep == nil {
		opts.Sleep = time.Sleep
	}
	return &Loop{
		engine: engine,
		runner: runner,
		log:    log,
		opts:   opts,
		seed:   time.Now().UnixNano(),
	}
}

// Run drives taskID to completion or a stop condition. A human block returns
// nil because it is a decision, not a failure; a tripped circuit breaker returns
// a wrapped error after marking the phase blocked.
func (l *Loop) Run(ctx context.Context, taskID int64) error {
	if l == nil || l.engine == nil {
		return fmt.Errorf("autopilot: nil engine")
	}
	if l.runner == nil {
		return fmt.Errorf("autopilot: nil runner")
	}
	if l.log == nil {
		return fmt.Errorf("autopilot: nil log")
	}
	if taskID <= 0 {
		return fmt.Errorf("autopilot: task_id is required")
	}

	rng := rand.New(rand.NewSource(l.seed))
	failures := 0

	for cycle := 1; cycle <= l.opts.MaxCycles; cycle++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		rec, err := l.engine.Current(taskID)
		if err != nil {
			return fmt.Errorf("autopilot: task %d: %w", taskID, err)
		}

		if rec.Phase == phase.PhaseReport && rec.Status == phase.Done {
			return l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "complete", OK: true,
			})
		}
		if rec.Status == phase.Blocked {
			return l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "blocked", Detail: rec.BlockedReason, OK: false,
			})
		}
		if ok, reason := l.engine.CanEnter(admittedRecords(rec), rec.Phase); !ok {
			return l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "blocked", Detail: reason, OK: false,
			})
		}

		evidence, runErr := l.runner.RunPhase(ctx, taskID, rec.Phase)
		if err := ctx.Err(); err != nil {
			return err
		}

		var reenter *ReenterError
		if errors.As(runErr, &reenter) {
			detail := ""
			if reenter != nil {
				detail = reenter.Detail
			}
			if err := l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "reenter", Detail: detail, OK: true,
			}); err != nil {
				return err
			}
		} else if runErr != nil {
			failures++
			if err := l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "phase_failed", Detail: runErr.Error(), OK: false,
			}); err != nil {
				return err
			}
			if failures >= l.opts.MaxConsecutiveFailures {
				reason := fmt.Sprintf("circuit breaker: %d consecutive failures", failures)
				if err := l.engine.Block(taskID, reason); err != nil {
					return fmt.Errorf("autopilot: task %d phase %s: %w", taskID, rec.Phase, err)
				}
				if err := l.emit(Event{
					At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
					Action: "blocked", Detail: reason, OK: false,
				}); err != nil {
					return err
				}
				return fmt.Errorf("autopilot: task %d phase %s: %w", taskID, rec.Phase, runErr)
			}
		} else {
			if err := l.engine.Advance(taskID, rec.Phase, evidence, ""); err != nil {
				return fmt.Errorf("autopilot: task %d phase %s: %w", taskID, rec.Phase, err)
			}
			failures = 0
			if err := l.emit(Event{
				At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
				Action: "advance", Detail: strings.Join(evidence, "; "), OK: true,
			}); err != nil {
				return err
			}
			if rec.Phase == phase.PhaseReport {
				return l.emit(Event{
					At: l.opts.Now(), TaskID: taskID, Cycle: cycle, Phase: rec.Phase,
					Action: "complete", OK: true,
				})
			}
		}

		wait := l.opts.CycleInterval
		if l.opts.Jitter > 0 {
			wait += time.Duration(rng.Int63n(int64(l.opts.Jitter)))
		}
		wait += l.pacingDelay(rec.Phase)
		l.opts.Sleep(wait)
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	return fmt.Errorf("autopilot: task %d reached max cycles (%d)", taskID, l.opts.MaxCycles)
}

// admittedRecords rebuilds the record list for CanEnter. Engine keeps its store
// private and Current only returns the frontier or a higher Active phase, so
// every lower phase is necessarily Done or Skipped; marking them Done preserves
// CanEnter's real checks without adding a Load accessor to the phase package.
func admittedRecords(rec *phase.Record) []*phase.Record {
	recs := make([]*phase.Record, 0, int(rec.Phase)+1)
	for p := phase.PhaseScope; p < rec.Phase; p++ {
		recs = append(recs, &phase.Record{TaskID: rec.TaskID, Phase: p, Status: phase.Done})
	}
	return append(recs, rec)
}

// pacingDelay returns the extra wait after p: an off-hours throttle plus a
// loud-phase pause so loud work is never scheduled back-to-back.
func (l *Loop) pacingDelay(p phase.Phase) time.Duration {
	if l.opts.Behavior == nil {
		if l.isLoud(p) {
			return l.opts.LoudPhasePause
		}
		return 0
	}

	var d time.Duration
	if !l.opts.Behavior.InWorkHours(l.opts.Now()) {
		d += l.opts.Behavior.InterHostPause()
	}
	if l.isLoud(p) {
		if l.opts.LoudPhasePause > 0 {
			d += l.opts.LoudPhasePause
		} else {
			d += l.opts.Behavior.InterHostPause()
		}
	}
	return d
}

func (l *Loop) isLoud(p phase.Phase) bool {
	if l.opts.Behavior == nil && l.opts.LoudPhasePause <= 0 {
		return false
	}
	if len(l.opts.LoudPhases) == 0 {
		return p == phase.PhaseVuln || p == phase.PhaseExploit
	}
	for _, lp := range l.opts.LoudPhases {
		if lp == p {
			return true
		}
	}
	return false
}

func (l *Loop) emit(ev Event) error {
	if err := l.log.Append(ev); err != nil {
		return fmt.Errorf("autopilot: append event: %w", err)
	}
	return nil
}
