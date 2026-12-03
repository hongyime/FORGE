package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

// verifierCapTask builds a manager with one task, asset, and a needs_validation
// finding enqueued for verification. It returns the server, finding id, and the
// manager (already registered for cleanup).
func verifierCapTask(t *testing.T) (*Server, int64, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("verifier cap", "local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("verifier-cap-%d.example", tid),
		TaskID: tid,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		m.pg.DeleteTask(tid)
		_, _ = m.Assets().DeleteByIDs([]int64{assetID})
	})
	rec, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: tid, VulnClass: "xss", Name: "prose", Severity: db.SeverityHigh,
		Summary: "s", Evidence: "agent prose", Worker: "worker",
		AssetIDs: []int64{assetID}, Verdict: db.VerdictNeedsValidation, Dedupe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{m: m}, rec.FindingID, m
}

// TestFindingVerifierStopsAfterThreeFailures proves Requirement 2.5: a provider
// that always errors parks the queue row in state failed on the third failure,
// leaves the verdict at needs_validation, and the failed row is not claimed
// again.
func TestFindingVerifierStopsAfterThreeFailures(t *testing.T) {
	s, id, m := verifierCapTask(t)
	orig := runVerifier
	called := 0
	runVerifier = func(ctx context.Context, store *db.DB, provider llm.Provider, findingID int64, facts []string) error {
		called++
		return fmt.Errorf("provider down")
	}
	t.Cleanup(func() { runVerifier = orig })

	for attempt := 1; attempt <= 3; attempt++ {
		s.runFindingVerification(context.Background(), id)
	}
	if called != 3 {
		t.Fatalf("runVerifier called %d times, want 3", called)
	}
	var state string
	if err := m.pg.QueryRow(`SELECT state FROM finding_verification_queue WHERE finding_id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "failed" {
		t.Fatalf("queue state = %q, want failed after three failures", state)
	}
	f, err := m.pg.GetFinding(id)
	if err != nil || f.Verdict != db.VerdictNeedsValidation {
		t.Fatalf("verdict = %q err=%v, want needs_validation", f.Verdict, err)
	}
	// A failed row is not claimed again: the seam is not called a fourth time.
	s.runFindingVerification(context.Background(), id)
	if called != 3 {
		t.Fatalf("runVerifier called %d times after failed, want it left at 3", called)
	}
}
