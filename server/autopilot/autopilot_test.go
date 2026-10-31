package autopilot

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"forge/agent/behavior"
	"forge/server/phase"
)

// fakeStore is an in-memory phase.Store.
type fakeStore struct {
	recs map[phase.Phase]*phase.Record
}

func newFakeStore(recs ...*phase.Record) *fakeStore {
	s := &fakeStore{recs: map[phase.Phase]*phase.Record{}}
	for _, r := range recs {
		s.recs[r.Phase] = cloneRecord(r)
	}
	return s
}

func (s *fakeStore) Load(taskID int64) ([]*phase.Record, error) {
	out := make([]*phase.Record, 0, len(s.recs))
	for _, r := range s.recs {
		out = append(out, cloneRecord(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Phase < out[j].Phase })
	return out, nil
}

func (s *fakeStore) Upsert(rec *phase.Record) error {
	s.recs[rec.Phase] = cloneRecord(rec)
	return nil
}

func cloneRecord(r *phase.Record) *phase.Record {
	cp := *r
	cp.Evidence = append([]string(nil), r.Evidence...)
	return &cp
}

// fakeRunner records the phases it was asked to run.
type fakeRunner struct {
	calls []phase.Phase
	run   func(ctx context.Context, p phase.Phase) ([]string, error)
}

func (f *fakeRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	f.calls = append(f.calls, p)
	if f.run == nil {
		return []string{"ok"}, nil
	}
	return f.run(ctx, p)
}

// fakeSleeper records requested waits instead of sleeping.
type fakeSleeper struct{ waits []time.Duration }

func (f *fakeSleeper) Sleep(d time.Duration) { f.waits = append(f.waits, d) }

func fixedNow() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func newTestLoop(store *fakeStore, runner Runner, log EventLog, opts Options) *Loop {
	l := New(phase.NewEngine(store), runner, log, opts)
	l.seed = 1
	return l
}

func eventActions(events []Event) []string {
	out := make([]string, len(events))
	for i, ev := range events {
		out[i] = ev.Action
	}
	return out
}

func TestRunResumesAtPersistedPhase(t *testing.T) {
	store := newFakeStore(
		&phase.Record{TaskID: 7, Phase: phase.PhaseScope, Status: phase.Done},
		&phase.Record{TaskID: 7, Phase: phase.PhaseRecon, Status: phase.Done},
	)
	runner := &fakeRunner{}
	sl := &fakeSleeper{}
	l := newTestLoop(store, runner, NewMemoryLog(), Options{
		MaxCycles: 10, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: sl.Sleep,
	})

	if err := l.Run(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) == 0 {
		t.Fatal("runner was never called")
	}
	if runner.calls[0] != phase.PhaseEnumerate {
		t.Fatalf("first phase = %s, want enumerate (must resume, not restart)", runner.calls[0])
	}
}

func TestRunAdvancesWithEvidence(t *testing.T) {
	store := newFakeStore()
	runner := &fakeRunner{run: func(context.Context, phase.Phase) ([]string, error) {
		return []string{"e1", "e2"}, nil
	}}
	log := NewMemoryLog()
	l := newTestLoop(store, runner, log, Options{
		MaxCycles: 10, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
	})

	if err := l.Run(context.Background(), 11); err != nil {
		t.Fatal(err)
	}
	rec := store.recs[phase.PhaseScope]
	if rec == nil || rec.Status != phase.Done {
		t.Fatalf("scope record = %#v, want done", rec)
	}
	if !reflect.DeepEqual(rec.Evidence, []string{"e1", "e2"}) {
		t.Fatalf("evidence = %#v", rec.Evidence)
	}
	events, err := log.List(11, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || events[0].Action != "advance" || events[0].Detail != "e1; e2" || !events[0].OK {
		t.Fatalf("first event = %#v, want advance with evidence", events[0])
	}
}

func TestRunRetriesThenTripsBreaker(t *testing.T) {
	store := newFakeStore()
	runErr := errors.New("phase exploded")
	runner := &fakeRunner{run: func(context.Context, phase.Phase) ([]string, error) {
		return nil, runErr
	}}
	log := NewMemoryLog()
	l := newTestLoop(store, runner, log, Options{
		MaxCycles: 5, CycleInterval: time.Millisecond, MaxConsecutiveFailures: 2,
		Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
	})

	err := l.Run(context.Background(), 13)
	if !errors.Is(err, runErr) {
		t.Fatalf("err = %v, want wrapped %v", err, runErr)
	}
	wantCalls := []phase.Phase{phase.PhaseScope, phase.PhaseScope}
	if !reflect.DeepEqual(runner.calls, wantCalls) {
		t.Fatalf("calls = %v, want %v (same phase retried)", runner.calls, wantCalls)
	}
	rec := store.recs[phase.PhaseScope]
	if rec == nil || rec.Status != phase.Blocked {
		t.Fatalf("scope record = %#v, want blocked", rec)
	}
	if rec.BlockedReason != "circuit breaker: 2 consecutive failures" {
		t.Fatalf("blocked reason = %q", rec.BlockedReason)
	}
	events, err := log.List(13, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantActions := []string{"phase_failed", "phase_failed", "blocked"}
	if got := eventActions(events); !reflect.DeepEqual(got, wantActions) {
		t.Fatalf("actions = %v, want %v", got, wantActions)
	}
	if events[2].Detail != "circuit breaker: 2 consecutive failures" {
		t.Fatalf("blocked detail = %q", events[2].Detail)
	}
	t.Logf("breaker: runner calls = %v (no retry storm); events = %v; blocked detail = %q",
		runner.calls, eventActions(events), events[2].Detail)
}

func TestRunRespectsContextCancellation(t *testing.T) {
	t.Run("before first cycle", func(t *testing.T) {
		runner := &fakeRunner{}
		l := newTestLoop(newFakeStore(), runner, NewMemoryLog(), Options{
			MaxCycles: 5, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := l.Run(ctx, 17); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("runner calls = %v, want none", runner.calls)
		}
	})

	t.Run("during a phase", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &fakeRunner{run: func(context.Context, phase.Phase) ([]string, error) {
			cancel()
			return []string{"ok"}, nil
		}}
		store := newFakeStore()
		l := newTestLoop(store, runner, NewMemoryLog(), Options{
			MaxCycles: 5, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
		})

		if err := l.Run(ctx, 19); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if rec := store.recs[phase.PhaseScope]; rec != nil {
			t.Fatalf("scope advanced after cancel: %#v", rec)
		}
	})
}

func TestRunEmitsDeterministicEventSequence(t *testing.T) {
	store := newFakeStore()
	runner := &fakeRunner{}
	log := NewMemoryLog()
	sl := &fakeSleeper{}
	l := newTestLoop(store, runner, log, Options{
		MaxCycles: 10, CycleInterval: 100 * time.Millisecond, Jitter: 0,
		Now: fixedNow, Sleep: sl.Sleep,
	})

	if err := l.Run(context.Background(), 23); err != nil {
		t.Fatal(err)
	}
	events, err := log.List(23, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"advance", "advance", "advance", "advance", "advance", "advance", "advance", "complete",
	}
	if got := eventActions(events); !reflect.DeepEqual(got, want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	wantPhases := []phase.Phase{
		phase.PhaseScope, phase.PhaseRecon, phase.PhaseEnumerate, phase.PhaseVuln,
		phase.PhaseExploit, phase.PhasePost, phase.PhaseReport, phase.PhaseReport,
	}
	for i, ev := range events {
		if ev.Phase != wantPhases[i] {
			t.Fatalf("event %d phase = %s, want %s", i, ev.Phase, wantPhases[i])
		}
		if !ev.At.Equal(fixedNow()) {
			t.Fatalf("event %d At = %v, want %v", i, ev.At, fixedNow())
		}
	}
	if len(sl.waits) != 6 {
		t.Fatalf("sleeps = %d, want 6", len(sl.waits))
	}
	for _, w := range sl.waits {
		if w != 100*time.Millisecond {
			t.Fatalf("wait = %v, want 100ms", w)
		}
	}
}

func TestRunResumesAcrossNewLoop(t *testing.T) {
	store := newFakeStore()
	log := NewMemoryLog()
	first := newTestLoop(store, &fakeRunner{}, log, Options{
		MaxCycles: 2, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
	})
	_ = first.Run(context.Background(), 31)

	runner := &fakeRunner{}
	second := newTestLoop(store, runner, log, Options{
		MaxCycles: 10, CycleInterval: time.Millisecond, Now: fixedNow, Sleep: (&fakeSleeper{}).Sleep,
	})
	if err := second.Run(context.Background(), 31); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) == 0 || runner.calls[0] != phase.PhaseEnumerate {
		t.Fatalf("resumed calls = %v, want to start at enumerate", runner.calls)
	}
	rows, err := store.Load(31)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("rows after resume = %d, want 7", len(rows))
	}
	for _, r := range rows {
		if r.Status != phase.Done {
			t.Fatalf("phase %s = %s, want done", r.Phase, r.Status)
		}
	}
}

func workHoursProfile(start, end, pauseMS int, now time.Time) *behavior.Profile {
	return behavior.New(behavior.Options{
		Config: behavior.Thresholds{
			InterHostPauseMinMS: pauseMS,
			InterHostPauseMaxMS: pauseMS,
			WorkHoursStart:      &start,
			WorkHoursEnd:        &end,
		}.Config(),
		Now: func() time.Time { return now },
	})
}

func TestRunThrottlesOutsideWorkHours(t *testing.T) {
	offHours := time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)
	profile := workHoursProfile(9, 18, 2000, offHours)
	sl := &fakeSleeper{}
	l := newTestLoop(newFakeStore(), &fakeRunner{}, NewMemoryLog(), Options{
		MaxCycles: 10, CycleInterval: 100 * time.Millisecond,
		Now: func() time.Time { return offHours }, Sleep: sl.Sleep, Behavior: profile,
	})
	if err := l.Run(context.Background(), 37); err != nil {
		t.Fatal(err)
	}
	if len(sl.waits) != 6 {
		t.Fatalf("sleeps = %d, want 6", len(sl.waits))
	}
	want := []time.Duration{
		2100 * time.Millisecond, 2100 * time.Millisecond, 2100 * time.Millisecond,
		4100 * time.Millisecond, 4100 * time.Millisecond, 2100 * time.Millisecond,
	}
	if !reflect.DeepEqual(sl.waits, want) {
		t.Fatalf("off-hours waits = %v, want %v", sl.waits, want)
	}

	inHours := time.Date(2026, 1, 2, 12, 0, 0, 0, time.Local)
	profile = workHoursProfile(9, 18, 2000, inHours)
	sl = &fakeSleeper{}
	l = newTestLoop(newFakeStore(), &fakeRunner{}, NewMemoryLog(), Options{
		MaxCycles: 10, CycleInterval: 100 * time.Millisecond,
		Now: func() time.Time { return inHours }, Sleep: sl.Sleep, Behavior: profile,
	})
	if err := l.Run(context.Background(), 41); err != nil {
		t.Fatal(err)
	}
	if sl.waits[0] != 100*time.Millisecond || sl.waits[1] != 100*time.Millisecond || sl.waits[2] != 100*time.Millisecond {
		t.Fatalf("in-hours non-loud waits = %v, want 100ms", sl.waits[:3])
	}
	if sl.waits[5] != 100*time.Millisecond {
		t.Fatalf("in-hours post wait = %v, want 100ms", sl.waits[5])
	}
}

func TestRunPausesAfterLoudPhase(t *testing.T) {
	sl := &fakeSleeper{}
	l := newTestLoop(newFakeStore(), &fakeRunner{}, NewMemoryLog(), Options{
		MaxCycles: 10, CycleInterval: 100 * time.Millisecond,
		LoudPhasePause: 750 * time.Millisecond,
		Now:            fixedNow, Sleep: sl.Sleep,
	})
	if err := l.Run(context.Background(), 43); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{
		100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond,
		850 * time.Millisecond, 850 * time.Millisecond, 100 * time.Millisecond,
	}
	if !reflect.DeepEqual(sl.waits, want) {
		t.Fatalf("waits = %v, want %v", sl.waits, want)
	}
}
