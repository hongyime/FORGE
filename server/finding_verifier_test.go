package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"forge/db"
	"forge/internal/norma/llm"
)

// verifierServer builds a manager with one task and asset, plus a server with a
// real engine (needed for the LLM-budget guard in runFindingVerification).
func verifierServer(t *testing.T) (*Server, *Manager, int64, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("verifier", "local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("verifier-%d.example", tid),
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
	return &Server{m: m, engine: NewEngine(m)}, m, tid, assetID
}

func proseFinding(t *testing.T, s *Server, tid, assetID int64) int64 {
	t.Helper()
	store := s.m.ResolveTask(strconv.FormatInt(tid, 10)).Store
	rec, err := store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: tid, VulnClass: "xss", Name: "prose", Severity: db.SeverityHigh,
		Summary: "s", Evidence: "agent prose", Worker: "worker",
		AssetIDs: []int64{assetID}, Verdict: db.VerdictNeedsValidation, Dedupe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec.FindingID
}

// failIfCalled replaces the runVerifier seam and records whether it ran.
func failIfCalled(called *int) func(context.Context, *db.DB, llm.Provider, int64, []string) error {
	return func(context.Context, *db.DB, llm.Provider, int64, []string) error {
		*called++
		return fmt.Errorf("provider down")
	}
}

// TestFindingVerifierStopsAfterThreeFailures proves Requirement 2.5: a provider
// that always errors parks the queue row in state failed on the third failure,
// leaves the verdict at needs_validation, and the failed row is not claimed
// again.
func TestFindingVerifierStopsAfterThreeFailures(t *testing.T) {
	s, m, tid, assetID := verifierServer(t)
	id := proseFinding(t, s, tid, assetID)
	orig := runVerifier
	called := 0
	runVerifier = failIfCalled(&called)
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

// TestFindingVerifierBudgetZeroSkipsProse proves Requirement 8.2: with a zero
// LLM budget a prose finding is not claimed, no model is called, the verdict
// stays needs_validation, and the queue row stays queued for a later budget.
func TestFindingVerifierBudgetZeroSkipsProse(t *testing.T) {
	s, m, tid, assetID := verifierServer(t)
	s.engine.llmBudgetFn = func() int { return 0 }
	id := proseFinding(t, s, tid, assetID)
	orig := runVerifier
	called := 0
	runVerifier = failIfCalled(&called)
	t.Cleanup(func() { runVerifier = orig })

	s.runFindingVerification(context.Background(), id)
	if called != 0 {
		t.Fatalf("runVerifier called %d times with zero budget, want 0", called)
	}
	f, err := m.pg.GetFinding(id)
	if err != nil || f.Verdict != db.VerdictNeedsValidation {
		t.Fatalf("verdict = %q err=%v, want needs_validation", f.Verdict, err)
	}
	var state string
	if err := m.pg.QueryRow(`SELECT state FROM finding_verification_queue WHERE finding_id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "queued" {
		t.Fatalf("queue state = %q, want queued (a later non-zero budget can still run)", state)
	}
}

// TestFindingVerifierNucleiMatchSkipsModel proves Requirement 8.1 / 8.5: a nuclei
// match is confirmed locally with no model call, keeping verdict confirmed and
// verifier_state nuclei-match.
func TestFindingVerifierNucleiMatchSkipsModel(t *testing.T) {
	s, m, tid, assetID := verifierServer(t)
	store := s.m.ResolveTask(strconv.FormatInt(tid, 10)).Store
	rec, err := store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: tid, VulnClass: "banner-cve", Name: "nuclei", Severity: db.SeverityHigh,
		Summary: "s", Evidence: `{"template_id":"cves/2021/CVE-2021-41773.yaml","matcher":"rce","severity":"high","host":"10.0.0.5"}`,
		Worker: "recipe", AssetIDs: []int64{assetID}, Verdict: db.VerdictConfirmed, VerifierState: "nuclei-match", Dedupe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	id := rec.FindingID
	orig := runVerifier
	called := 0
	runVerifier = failIfCalled(&called)
	t.Cleanup(func() { runVerifier = orig })

	s.runFindingVerification(context.Background(), id)
	if called != 0 {
		t.Fatalf("runVerifier called %d times for a nuclei match, want 0", called)
	}
	f, err := m.pg.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	if f.Verdict != db.VerdictConfirmed || f.VerifierState != "nuclei-match" {
		t.Fatalf("finding verdict=%q state=%q, want confirmed/nuclei-match", f.Verdict, f.VerifierState)
	}
}
