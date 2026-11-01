package server

import (
	"context"
	"strings"
	"testing"

	"forge/report"
	"forge/server/phase"
)

func TestCoverageLedgerSeededAtScope(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.201")
	defer cleanup()
	if _, err := (scopeRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseScope); err != nil {
		t.Fatalf("scope: %v", err)
	}
	rows, err := s.m.PG().ListCoverageLedger(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(dbCoverageBoundaries())*len(dbCoverageClasses()) {
		t.Fatalf("ledger rows = %d, want the full grid", len(rows))
	}
	for _, row := range rows {
		if row.Status != "pending" {
			t.Fatalf("seeded status = %q, want pending", row.Status)
		}
	}
}

func dbCoverageBoundaries() []string { return []string{"external", "authenticated", "internal"} }
func dbCoverageClasses() []string    { return []string{"recon", "web", "auth", "api", "cloud"} }

func TestNeedsValidationRenderedSeparately(t *testing.T) {
	doc := &report.Report{
		Title: "Verification report",
		Findings: []report.Finding{
			{Title: "Confirmed issue", Severity: "high", Verdict: "confirmed", Summary: "confirmed body"},
			{Title: "Candidate issue", Severity: "medium", Verdict: "needs_validation", Summary: "needs a retest"},
		},
	}
	out := report.RenderMarkdown(doc)
	if !strings.Contains(out, "## Needs Validation") {
		t.Fatalf("markdown missing the Needs Validation section:\n%s", out)
	}
	section := out[strings.Index(out, "## Needs Validation"):]
	if !strings.Contains(section, "Candidate issue") {
		t.Fatalf("needs_validation finding missing from its section:\n%s", out)
	}
	main := out[:strings.Index(out, "## Needs Validation")]
	if strings.Contains(main, "Candidate issue") {
		t.Fatalf("needs_validation finding also rendered in the confirmed list")
	}
	if !strings.Contains(main, "Confirmed issue") {
		t.Fatalf("confirmed finding missing from the main list")
	}

	html, err := report.RenderHTML(doc)
	if err != nil {
		t.Fatalf("render html: %v", err)
	}
	htmlText := string(html)
	if !strings.Contains(htmlText, `id="needs-validation"`) || !strings.Contains(htmlText, "Candidate issue") {
		t.Fatalf("html missing the dedicated Needs Validation section:\n%s", htmlText)
	}
	mainHTML := htmlText[:strings.Index(htmlText, `id="needs-validation"`)]
	if strings.Contains(mainHTML, "Candidate issue") {
		t.Fatal("needs_validation finding also rendered in the confirmed HTML list")
	}
}
