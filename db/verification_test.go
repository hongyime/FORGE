package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"testing/quick"
)

// TestPropertyVerdictNormalization is
// Feature: finding-verdict-and-outcomes, Property 1: Verdict normalization.
// For any verdict string, a trimmed-empty value is stored as needs_validation,
// and confirmed or rejected is stored unchanged.
func TestPropertyVerdictNormalization(t *testing.T) {
	f := func(v string) bool {
		got := normalizeFindingVerdict(v)
		if strings.TrimSpace(v) == "" {
			return got == VerdictNeedsValidation
		}
		return got == strings.TrimSpace(v)
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
	// Named cases the generator rarely hits exactly.
	for in, want := range map[string]string{
		"":          VerdictNeedsValidation,
		"   ":       VerdictNeedsValidation,
		"\t\n":      VerdictNeedsValidation,
		"confirmed": VerdictConfirmed,
		"rejected":  VerdictRejected,
	} {
		if got := normalizeFindingVerdict(in); got != want {
			t.Fatalf("normalizeFindingVerdict(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPropertyObjectiveExcludesNonConfirmed is
// Feature: finding-verdict-and-outcomes, Property 3: Objective excludes a non-confirmed verdict.
// For any finding whose verdict is not confirmed, including needs_validation at
// severity high, the objective confirmed-count excludes that finding.
func TestPropertyObjectiveExcludesNonConfirmed(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "prop-objective.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "prop-objective.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "xss", "finding", SeverityHigh, "s", "e", "w", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	nonConfirmed := []string{VerdictNeedsValidation, VerdictRejected}
	f := func(n uint8) bool {
		v := nonConfirmed[int(n)%len(nonConfirmed)]
		if err := d.SetFindingVerdict(findingID, v); err != nil {
			return false
		}
		_, res, err := d.EvaluateTaskObjective(task.ID)
		return err == nil && !res.Met
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

func verificationTask(t *testing.T, d *DB, goal string) *Task {
	t.Helper()
	task, err := d.CreateTask(goal, goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
			t.Logf("cleanup task: %v", err)
		}
	})
	return task
}

func TestVerdictDefaultsAndFingerprintDedupe(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "verdict-defaults.example")
	es := d.Exploration(task.ExplorationID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "verdict-defaults.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	in := RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "Reflected XSS",
		Severity: SeverityHigh, Summary: "s", Evidence: "e", Worker: "w",
		AssetIDs: []int64{assetID}, Dedupe: true,
	}
	first, err := es.RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	second, err := es.RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if second.FindingID != first.FindingID || !second.Deduplicated {
		t.Fatalf("second finding = %+v first=%+v, want the same deduped row", second, first)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("findings = %d, want 1 after fingerprint dedupe", count)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Verdict != VerdictNeedsValidation {
		t.Fatalf("verdict = %q, want needs_validation by default", f.Verdict)
	}
	if f.Fingerprint != findingFingerprint(in) || f.Fingerprint == "" {
		t.Fatalf("fingerprint = %q, want the stable key %q", f.Fingerprint, findingFingerprint(in))
	}
}

// TestHistoricalFindingUnchangedOnNewRecord proves Requirement 1.7: recording a
// new finding, including a nuclei match that marks itself verifier_state
// nuclei-match, never rewrites verdict or verifier_state on a finding stored
// earlier.
func TestHistoricalFindingUnchangedOnNewRecord(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "historical-finding.example")
	es := d.Exploration(task.ExplorationID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "historical-finding.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	first, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "xss", Name: "Historic XSS",
		Severity: SeverityHigh, Summary: "s", Evidence: "e", Worker: "w",
		AssetIDs: []int64{assetID}, Verdict: VerdictConfirmed, Dedupe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	// A second, distinct finding -- including a nuclei match -- must not touch
	// the first row's verification axis.
	if _, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "banner-cve", Name: "New nuclei match",
		Severity: SeverityHigh, Summary: "s2", Evidence: "e2", Worker: "recipe",
		AssetIDs: []int64{assetID}, Verdict: VerdictConfirmed, VerifierState: "nuclei-match", Dedupe: true,
	}); err != nil {
		t.Fatal(err)
	}
	after, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Verdict != before.Verdict || after.VerifierState != before.VerifierState {
		t.Fatalf("historical finding changed: before verdict=%q state=%q, after verdict=%q state=%q",
			before.Verdict, before.VerifierState, after.Verdict, after.VerifierState)
	}
}

func TestFingerprintStableAcrossRuns(t *testing.T) {
	base := RecordFindingInput{TaskID: 1, VulnClass: "sqli", Name: "  SQL  Injection ", AssetIDs: []int64{9, 3}}
	alt := RecordFindingInput{TaskID: 1, VulnClass: "SQLI", Name: "sql injection", AssetIDs: []int64{3, 9}}
	if a, b := findingFingerprint(base), findingFingerprint(alt); a != b {
		t.Fatalf("fingerprint changed across normalized runs: %q vs %q", a, b)
	}
	if findingFingerprint(RecordFindingInput{VulnClass: "sqli", Name: "SQL Injection", AssetIDs: []int64{3}}) == findingFingerprint(base) {
		t.Fatal("fingerprint ignored the asset set")
	}
}

func TestRecordFindingRequiresTaskAssetAndEvidenceProvenance(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task := verificationTask(t, d, "finding-provenance.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "finding-provenance.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherTask := verificationTask(t, d, "other-finding-provenance.example")
	otherAssetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "other-finding-provenance.example", TaskID: otherTask.ID})
	if err != nil {
		t.Fatal(err)
	}
	base := RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss", Severity: SeverityHigh, Summary: "provenance", Worker: "test", AssetIDs: []int64{assetID}, Evidence: "command output"}

	for _, tc := range []struct {
		name string
		in   RecordFindingInput
		want string
	}{
		{"missing task", func() RecordFindingInput { in := base; in.TaskID = 0; return in }(), "task_id must be positive"},
		{"unknown task", func() RecordFindingInput { in := base; in.TaskID += 999999; return in }(), "task_id must reference an existing task"},
		{"missing assets", func() RecordFindingInput { in := base; in.AssetIDs = nil; return in }(), "asset_ids is required"},
		{"invalid asset", func() RecordFindingInput { in := base; in.AssetIDs = []int64{assetID + 999999}; return in }(), "asset_ids must reference assets belonging to the task"},
		{"foreign asset", func() RecordFindingInput { in := base; in.AssetIDs = []int64{otherAssetID}; return in }(), "asset_ids must reference assets belonging to the task"},
		{"missing evidence", func() RecordFindingInput { in := base; in.Evidence = " \t\n"; return in }(), "finding requires non-empty evidence or prepared traffic evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%v, want English %q", err, tc.want)
			}
		})
	}
	wrongExploration := base
	wrongExploration.ExplorationID++
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		_, err := RecordFindingTx(context.Background(), tx, wrongExploration, nil)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "task does not match exploration") {
		t.Fatalf("wrong exploration error=%v", err)
	}

	if _, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), base); err != nil {
		t.Fatalf("valid raw-only finding: %v", err)
	}

	prepared := PreparedTrafficEvidence{Ref: TrafficRef{TrafficID: "captured-traffic", Role: "proof"}, Snapshot: TrafficEvidenceSnapshot{SourceTrafficID: "captured-traffic", CapturedAt: 1, URL: "https://finding-provenance.example/", Method: "GET", Status: 200}}
	prepared.Snapshot.ID = TrafficSnapshotID(prepared.Snapshot)
	trafficOnly := base
	trafficOnly.Evidence = ""
	if err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		_, err := RecordFindingTx(context.Background(), tx, trafficOnly, []PreparedTrafficEvidence{prepared})
		return err
	}); err != nil {
		t.Fatalf("valid traffic-backed finding: %v", err)
	}
}

func TestFindingProvenanceErrorsAreEnglishAndLegacyRowsRemainReadable(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	invalidRole := "invalid"
	if err := d.EditFindingTraffic(context.Background(), 1, 1, 0, &invalidRole, nil, false, nil); err == nil || !strings.Contains(err.Error(), "invalid traffic evidence role") {
		t.Fatalf("invalid role error=%v", err)
	}
	legacyID, err := d.AddFinding(0, 0, "legacy", "legacy row", SeverityLow, "historic", "", "migration", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(legacyID) })
	legacy, err := d.GetFinding(legacyID)
	if err != nil || legacy == nil || legacy.TaskID != nil || len(legacy.AssetIDs) != 0 || legacy.Evidence != "" {
		t.Fatalf("legacy finding changed or unreadable: %+v err=%v", legacy, err)
	}
}

func TestFindingVerificationQueueIsTransactionalAndIdempotent(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task := verificationTask(t, d, "verification-queue.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "verification-queue.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	prose := RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss", Severity: SeverityHigh, Summary: "prose", Evidence: "agent prose", Worker: "worker", AssetIDs: []int64{assetID}, Verdict: VerdictNeedsValidation, Dedupe: true}
	first, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), prose)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exploration(task.ExplorationID).RecordFinding(context.Background(), prose); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil || f.Verdict != VerdictNeedsValidation || f.VerifierState != "queued" || f.Status != FindingPending {
		t.Fatalf("finding=%+v err=%v", f, err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM finding_verification_queue WHERE finding_id=$1 AND state='queued'`, first.FindingID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("queue count=%d err=%v", count, err)
	}
	if err := d.SetFindingVerification(first.FindingID, VerdictRejected, "evidence contradicted", "completed"); err != nil {
		t.Fatal(err)
	}
	f, err = d.GetFinding(first.FindingID)
	if err != nil || f.Verdict != VerdictRejected || f.VerdictRationale != "evidence contradicted" || f.VerifierState != "completed" || f.Status != FindingPending {
		t.Fatalf("verification update touched wrong fields: %+v err=%v", f, err)
	}
	claimed, err := d.ClaimFindingVerification(first.FindingID)
	if err != nil || claimed {
		t.Fatalf("completed job claimed=%v err=%v", claimed, err)
	}
}

func TestRequeueFindingVerificationCapsAtThreeAttempts(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "requeue-cap.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "requeue-cap.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	prose := RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss",
		Severity: SeverityHigh, Summary: "p", Evidence: "e", Worker: "w",
		AssetIDs: []int64{assetID}, Verdict: VerdictNeedsValidation, Dedupe: true,
	}
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), prose)
	if err != nil {
		t.Fatal(err)
	}
	id := rec.FindingID
	// Two failures keep requeueing; the third parks the row in failed.
	for attempt := 1; attempt <= 3; attempt++ {
		claimed, err := d.ClaimFindingVerification(id)
		if err != nil || !claimed {
			t.Fatalf("attempt %d claim=%v err=%v", attempt, claimed, err)
		}
		if err := d.RequeueFindingVerification(id); err != nil {
			t.Fatalf("attempt %d requeue: %v", attempt, err)
		}
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM finding_verification_queue WHERE finding_id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "failed" {
		t.Fatalf("queue state = %q, want failed after three failures", state)
	}
	claimed, err := d.ClaimFindingVerification(id)
	if err != nil || claimed {
		t.Fatalf("failed job claimed=%v err=%v, want it left alone", claimed, err)
	}
	f, err := d.GetFinding(id)
	if err != nil || f.Verdict != VerdictNeedsValidation {
		t.Fatalf("verdict = %q err=%v, want needs_validation", f.Verdict, err)
	}
}

// TestPropertyVerifierAttemptCap is
// Feature: finding-verdict-and-outcomes, Property 4: Verifier attempt cap.
// For any attempt count, a failure at attempts >= 3 sets the queue state to
// failed, leaves verdict needs_validation, and is not claimed again. A success
// at attempt 1, 2, or 3 sets the queue state to completed.
func TestPropertyVerifierAttemptCap(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "prop-cap.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "prop-cap.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss",
		Severity: SeverityHigh, Summary: "p", Evidence: "e", Worker: "w",
		AssetIDs: []int64{assetID}, Verdict: VerdictNeedsValidation, Dedupe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	id := rec.FindingID
	// Failure path: park the row as running with a generated attempt count, then
	// requeue, and assert the cap.
	failure := func(n uint8) bool {
		attempts := int(n%6) + 1 // 1..6
		if _, err := d.Exec(`UPDATE finding_verification_queue SET state='running', attempts=$2 WHERE finding_id=$1`, id, attempts); err != nil {
			return false
		}
		if err := d.RequeueFindingVerification(id); err != nil {
			return false
		}
		var state string
		if err := d.QueryRow(`SELECT state FROM finding_verification_queue WHERE finding_id=$1`, id).Scan(&state); err != nil {
			return false
		}
		want := "queued"
		if attempts >= 3 {
			want = "failed"
		}
		if state != want {
			return false
		}
		f, err := d.GetFinding(id)
		if err != nil || f.Verdict != VerdictNeedsValidation {
			return false
		}
		if attempts >= 3 {
			claimed, err := d.ClaimFindingVerification(id)
			if err != nil || claimed {
				return false
			}
		}
		return true
	}
	if err := quick.Check(failure, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
	// Success path: a completed verification parks the row as completed for any
	// attempt 1..3, regardless of the running attempt count.
	for attempts := 1; attempts <= 3; attempts++ {
		if _, err := d.Exec(`UPDATE finding_verification_queue SET state='running', attempts=$2 WHERE finding_id=$1`, id, attempts); err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(id, VerdictConfirmed, "ok", "completed"); err != nil {
			t.Fatal(err)
		}
		var state string
		if err := d.QueryRow(`SELECT state FROM finding_verification_queue WHERE finding_id=$1`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state != "completed" {
			t.Fatalf("attempt %d success state = %q, want completed", attempts, state)
		}
	}
}

func TestObjectiveExcludesNeedsValidation(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "objective-verdict.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "objective-verdict.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "xss", "finding", SeverityHigh, "s", "e", "w", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerdict(findingID, VerdictNeedsValidation); err != nil {
		t.Fatal(err)
	}
	_, res, err := d.EvaluateTaskObjective(task.ID)
	if err != nil || res.Met {
		t.Fatalf("needs_validation finding counted toward the objective: met=%v err=%v", res.Met, err)
	}
	if err := d.SetFindingVerdict(findingID, VerdictConfirmed); err != nil {
		t.Fatal(err)
	}
	_, res, err = d.EvaluateTaskObjective(task.ID)
	if err != nil || !res.Met {
		t.Fatalf("confirmed finding did not satisfy the objective: met=%v err=%v", res.Met, err)
	}
}

func TestObjectiveExcludesFalsePositiveEvenWhenConfirmed(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "objective-false-positive.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "objective-false-positive.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "xss", "finding", SeverityHigh, "s", "e", "w", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(findingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerdict(findingID, VerdictConfirmed); err != nil {
		t.Fatal(err)
	}
	_, res, err := d.EvaluateTaskObjective(task.ID)
	if err != nil || res.Met {
		t.Fatalf("false_positive finding counted even with verdict=confirmed: met=%v err=%v", res.Met, err)
	}
}

func TestLedgerValidatorFailsOnMissingClass(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "ledger-validator.example")
	if err := d.SeedCoverageLedger(task.ID); err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{"recon", "web", "api"} {
		if err := d.SetCoverageStatus(task.ID, "external", class, CoverageStatusCovered); err != nil {
			t.Fatal(err)
		}
	}
	missing, err := d.ValidateCoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0] != "auth" {
		t.Fatalf("missing = %v, want [auth]", missing)
	}
	if err := d.SetCoverageStatus(task.ID, "authenticated", "auth", CoverageStatusNotApplicable); err != nil {
		t.Fatal(err)
	}
	if missing, _ := d.ValidateCoverageLedger(task.ID); len(missing) != 0 {
		t.Fatalf("missing after marking auth = %v, want none", missing)
	}
}

func TestCoverageLedgerSeededGrid(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "ledger-seed.example")
	if err := d.SeedCoverageLedger(task.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListCoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(CoverageBoundaries)*len(CoverageClasses) {
		t.Fatalf("ledger rows = %d, want %d", len(rows), len(CoverageBoundaries)*len(CoverageClasses))
	}
	for _, row := range rows {
		if row.Status != CoverageStatusPending {
			t.Fatalf("seeded status = %q, want pending", row.Status)
		}
	}
}

func TestCoveragePctSemanticsUnchanged(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := verificationTask(t, d, "coverage-pct.example")
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "coverage-pct.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	factID, err := es.AddNode(KindFact, map[string]any{"summary": "touched"}, 4, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Anchor(factID, assetID); err != nil {
		t.Fatal(err)
	}
	before, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SeedCoverageLedger(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCoverageStatus(task.ID, "authenticated", "auth", CoverageStatusCovered); err != nil {
		t.Fatal(err)
	}
	after, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	beforePct, afterPct := -1.0, -2.0
	if before.Pct != nil {
		beforePct = *before.Pct
	}
	if after.Pct != nil {
		afterPct = *after.Pct
	}
	if beforePct != afterPct || before.Denominator != after.Denominator || before.Tested != after.Tested {
		t.Fatalf("asset coverage changed by ledger: before=%+v after=%+v", before, after)
	}
}
