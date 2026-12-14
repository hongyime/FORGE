package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func testRun(t *testing.T, d *DB) *Run {
	t.Helper()
	run, err := d.CreateRun(context.Background(), &Run{Kind: RunKindSync})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func TestSyncRunRecordAndCounts(t *testing.T) {
	pg, err := Open(TestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()
	ctx := context.Background()
	run := testRun(t, pg)
	in := SyncRun{RunID: run.ID, FeedKind: "kev", SourceID: "kev-recipe-sync",
		SourceSHA256: "abc", TransformerVersion: "v1", InputCount: 3, OutputCount: 2,
		CandidateSHA256: "def", PriorSHA256: "999", Outcome: "claimed"}
	if err := pg.RecordSyncRun(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.Outcome = "promoted"
	in.PromotedSHA256 = "def"
	if err := pg.RecordSyncRun(ctx, in); err != nil {
		t.Fatal(err)
	}
	bad := in
	bad.Outcome = "bogus"
	if err := pg.RecordSyncRun(ctx, bad); err == nil {
		t.Fatal("bogus sync outcome accepted")
	}
	counts, err := pg.SyncOutcomeCounts(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if counts.Counts["promoted"] < 1 {
		t.Fatalf("promoted count = %d, want >=1 (%v)", counts.Counts["promoted"], counts.Counts)
	}
}

func TestPlannerReservationExactlyOnce(t *testing.T) {
	pg, err := Open(TestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()
	ctx := context.Background()

	zeroRun := testRun(t, pg)
	zero, err := pg.ReservePlanner(ctx, zeroRun.ID, "planner", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if zero.State != "planner_disabled" {
		t.Fatalf("zero-budget state = %q, want planner_disabled", zero.State)
	}

	run := testRun(t, pg)
	first, err := pg.ReservePlanner(ctx, run.ID, "planner", 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != "reserved" {
		t.Fatalf("state = %q, want reserved", first.State)
	}
	again, err := pg.ReservePlanner(ctx, run.ID, "planner", 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again.CreatedAt != first.CreatedAt {
		t.Fatalf("retry created a second reservation: %v vs %v", again.CreatedAt, first.CreatedAt)
	}
	settled, err := pg.SettlePlanner(ctx, run.ID, "planner", "succeeded")
	if err != nil {
		t.Fatal(err)
	}
	if settled.State != "settled" || settled.SettledUnits != 1 {
		t.Fatalf("settled = %+v", settled)
	}
	if _, err := pg.SettlePlanner(ctx, run.ID, "planner", "succeeded"); err != nil {
		t.Fatalf("idempotent re-settle failed: %v", err)
	}
	if _, err := pg.SettlePlanner(ctx, run.ID, "planner", "failed"); err == nil {
		t.Fatal("conflicting re-settle accepted")
	}
	third, err := pg.ReservePlanner(ctx, run.ID, "planner", 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !third.AlreadySettled {
		t.Fatal("post-settlement reservation must report AlreadySettled")
	}
}

func TestPhaseAttemptCAS(t *testing.T) {
	pg, err := Open(TestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()
	ctx := context.Background()
	run := testRun(t, pg)
	att := PhaseAttempt{RunID: run.ID, TaskID: 7, Phase: "recon", AttemptNumber: 1,
		RecipeSHA256: "abc123", Capability: "tool:web_search", IdempotencyKey: "recon-enter-1",
		Deadline: time.Now().Add(time.Hour)}
	created, err := pg.CreatePhaseAttempt(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := pg.CreatePhaseAttempt(ctx, att)
	if err != nil {
		t.Fatal(err)
	}
	if retry.Version != created.Version {
		t.Fatalf("retry spawned duplicate attempt: %+v vs %+v", retry, created)
	}
	conflict := att
	conflict.RecipeSHA256 = "different"
	if _, err := pg.CreatePhaseAttempt(ctx, conflict); err == nil {
		t.Fatal("conflicting attempt accepted")
	}
	done, err := pg.TerminalizePhaseAttempt(ctx, run.ID, "recon", 1, created.Version, "completed", "done")
	if err != nil {
		t.Fatal(err)
	}
	if done.State != "completed" || done.Version != created.Version+1 {
		t.Fatalf("terminalized = %+v", done)
	}
	if _, err := pg.TerminalizePhaseAttempt(ctx, run.ID, "recon", 1, created.Version, "failed", "failed"); err == nil {
		t.Fatal("second terminalize with different outcome accepted")
	}
	if _, err := pg.TerminalizePhaseAttempt(ctx, run.ID, "recon", 1, created.Version, "completed", "done"); err != nil {
		t.Fatalf("idempotent terminalize failed: %v", err)
	}
	list, err := pg.ListPhaseAttempts(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("attempts = %d, want 1", len(list))
	}
}

func TestIntentEnvelopeRecordIdempotent(t *testing.T) {
	pg, err := Open(TestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()
	ctx := context.Background()
	run := testRun(t, pg)
	hash := fmt.Sprintf("%064x", 42)
	for i := 0; i < 2; i++ {
		if err := pg.RecordIntentEnvelope(ctx, run.ID, "intent:1", hash, []byte(`{"version":1}`), "allow", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM intent_envelopes WHERE canonical_sha256=$1`, hash).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("envelope rows = %d, want 1", n)
	}
	if err := pg.RecordIntentEnvelope(ctx, run.ID, "intent:1", "short", []byte(`{}`), "allow", ""); err == nil {
		t.Fatal("short hash accepted")
	}
}
