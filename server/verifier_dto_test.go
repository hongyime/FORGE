package server

import (
	"forge/db"
	"testing"
)

func TestFindingDTOExposesVerifierFields(t *testing.T) {
	d := findingFromDB(&db.DBFinding{ID: 7, Status: db.FindingPending, Verdict: db.VerdictNeedsValidation, VerdictRationale: "awaiting evidence review", VerifierState: "queued"}, nil)
	if d.Verdict != db.VerdictNeedsValidation || d.VerdictRationale == "" || d.VerifierState != "queued" {
		t.Fatalf("dto=%+v", d)
	}
}
