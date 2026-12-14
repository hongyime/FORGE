package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func runContractDB(t *testing.T) *DB {
	t.Helper()
	d, _, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestRunContractCreatesAndOrdersIdempotentEvents(t *testing.T) {
	d := runContractDB(t)
	ctx := context.Background()
	run, err := d.CreateRun(ctx, &Run{ID: "run_contract_ordered", Kind: RunKindLadder})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM run_contract_runs WHERE run_id=$1`, run.ID) })
	first, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventStarted, Actor: "server", IdempotencyKey: "start", Payload: SafeEventPayload{Refs: []string{"task:1"}}})
	if err != nil {
		t.Fatal(err)
	}
	again, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventStarted, Actor: "server", IdempotencyKey: "start", Payload: SafeEventPayload{Refs: []string{"task:1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if first.Sequence != 1 || again.Sequence != first.Sequence {
		t.Fatalf("idempotent sequence = %d/%d, want 1/1", first.Sequence, again.Sequence)
	}
	second, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventPhaseEntered, Actor: "ladder", IdempotencyKey: "scope", Payload: SafeEventPayload{Attributes: map[string]string{"phase": "scope"}}})
	if err != nil {
		t.Fatal(err)
	}
	if second.Sequence != 2 {
		t.Fatalf("second sequence=%d, want 2", second.Sequence)
	}
	timeline, err := d.RunTimeline(ctx, run.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline) != 2 || timeline[0].Sequence != 1 || timeline[1].Sequence != 2 {
		t.Fatalf("timeline=%+v", timeline)
	}
}

func TestRunContractRejectsUnsafeAndDuplicateTerminalEvents(t *testing.T) {
	d := runContractDB(t)
	ctx := context.Background()
	run, err := d.CreateRun(ctx, &Run{ID: "run_contract_terminal", Kind: RunKindFreeText})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM run_contract_runs WHERE run_id=$1`, run.ID) })
	if _, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventType("unknown")}); !errors.Is(err, ErrRunContractInvalid) {
		t.Fatalf("unknown type error=%v", err)
	}
	if _, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventStarted, Payload: SafeEventPayload{Attributes: map[string]string{"Bad": "value"}}}); !errors.Is(err, ErrRunContractPayload) {
		t.Fatalf("unsafe payload error=%v", err)
	}
	if _, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventTerminal, Outcome: "done", IdempotencyKey: "terminal"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventTerminal, Outcome: "failed", IdempotencyKey: "terminal-2"}); !errors.Is(err, ErrRunContractTerminal) {
		t.Fatalf("duplicate terminal error=%v", err)
	}
	var outcome string
	if err := d.QueryRow(`SELECT terminal_outcome FROM run_contract_runs WHERE run_id=$1`, run.ID).Scan(&outcome); err != nil {
		t.Fatal(err)
	}
	if outcome != "done" {
		t.Fatalf("terminal outcome=%q, want done", outcome)
	}
}

func TestRunContractConcurrentAppendsAreMonotonic(t *testing.T) {
	d := runContractDB(t)
	ctx := context.Background()
	run, err := d.CreateRun(ctx, &Run{ID: "run_contract_concurrent", Kind: RunKindSync})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM run_contract_runs WHERE run_id=$1`, run.ID) })
	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := d.AppendRunEvent(ctx, RunEvent{RunID: run.ID, Type: RunEventSourceFetched, Actor: "sync", IdempotencyKey: fmt.Sprintf("fetch-%d", i)})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	timeline, err := d.RunTimeline(ctx, run.ID, n)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline) != n {
		t.Fatalf("event count=%d, want %d", len(timeline), n)
	}
	for i, event := range timeline {
		if event.Sequence != int64(i+1) {
			t.Fatalf("sequence[%d]=%d", i, event.Sequence)
		}
	}
}
