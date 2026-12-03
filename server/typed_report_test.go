package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

func typedReportArtifactPaths(t *testing.T, s *Server, task *Task) (mdPath, htmlPath string) {
	t.Helper()
	dir := filepath.Join(s.m.dir, "tasks", task.ID)
	return filepath.Join(dir, "report.md"), filepath.Join(dir, "report.html")
}

func TestTypedReportGeneratesArtifacts(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	const secret = "SuperSecretValue12345"
	assetID, err := s.m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("typed-report-%d.example", taskID),
		TaskID: taskID,
	})
	if err != nil {
		t.Fatalf("seed report asset: %v", err)
	}
	secondAssetID, err := s.m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("typed-report-uncovered-%d.example", taskID),
		TaskID: taskID,
	})
	if err != nil {
		t.Fatalf("seed second report asset: %v", err)
	}
	defer func() { _, _ = s.m.Assets().DeleteByIDs([]int64{assetID, secondAssetID}) }()

	ctx := context.Background()
	first, err := task.Store.RecordFinding(ctx, db.RecordFindingInput{
		TaskID: taskID, VulnClass: "sqli", Name: "SQL injection in login", Severity: "high",
		Summary: "Authentication bypass with password=" + secret, Evidence: "POST /login -> 200", Worker: "worker",
		AssetIDs: []int64{assetID},
	})
	if err != nil {
		t.Fatalf("record first finding: %v", err)
	}
	second, err := task.Store.RecordFinding(ctx, db.RecordFindingInput{
		TaskID: taskID, VulnClass: "xss", Name: "Reflected XSS in search", Severity: "medium",
		Summary: "The q parameter is reflected unescaped.", Evidence: "GET /search?q=<script>", Worker: "worker",
		AssetIDs: []int64{assetID},
	})
	if err != nil {
		t.Fatalf("record second finding: %v", err)
	}

	evidence, err := s.runTypedReport(ctx, task, "domain")
	if err != nil {
		t.Fatalf("run typed report: %v", err)
	}
	mdPath, htmlPath := typedReportArtifactPaths(t, s, task)
	markdown, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("read markdown artifact: %v", err)
	}
	html, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read html artifact: %v", err)
	}
	text := string(markdown)
	for _, want := range []string{"SQL injection in login", "Reflected XSS in search", "NOT MET", "## Findings"} {
		if !strings.Contains(text, want) {
			t.Fatalf("markdown missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, secret) {
		t.Fatalf("markdown contains the plaintext secret %q", secret)
	}
	if len(html) == 0 || !strings.Contains(string(html), "Reflected XSS in search") {
		t.Fatalf("html artifact missing the finding title")
	}
	joined := strings.Join(evidence, "\n")
	for _, want := range []string{mdPath, htmlPath, "sha256="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("evidence = %v, want %q", evidence, want)
		}
	}

	for _, recorded := range []*db.RecordedFinding{first, second} {
		f, err := s.m.PG().GetFinding(recorded.FindingID)
		if err != nil {
			t.Fatalf("get finding %d: %v", recorded.FindingID, err)
		}
		if strings.TrimSpace(f.Report) == "" {
			t.Fatalf("finding %d has no deterministic report", recorded.FindingID)
		}
		if strings.Contains(f.Report, secret) {
			t.Fatalf("finding %d report contains the plaintext secret", recorded.FindingID)
		}
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("report evidence=%v md=%s html=%s llm_calls=%d", evidence, mdPath, htmlPath, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedReportWritesPack(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	if _, err := s.runTypedReport(context.Background(), task, "domain"); err != nil {
		t.Fatalf("run typed report: %v", err)
	}
	mdPath, _ := typedReportArtifactPaths(t, s, task)
	packReadme := filepath.Join(filepath.Dir(mdPath), "pack", "README.txt")
	data, err := os.ReadFile(packReadme)
	if err != nil {
		t.Fatalf("operator pack README not written: %v", err)
	}
	if !strings.Contains(string(data), "foothold=absent") {
		t.Fatalf("pack README must say foothold=absent without a foothold fact:\n%s", data)
	}
}

func TestTypedReportZeroFindingsStillProducesReport(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	evidence, err := s.runTypedReport(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed report with zero findings: %v", err)
	}
	mdPath, htmlPath := typedReportArtifactPaths(t, s, task)
	markdown, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("zero-finding report missing markdown artifact: %v", err)
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Fatalf("zero-finding report missing html artifact: %v", err)
	}
	if !strings.Contains(string(markdown), "_No findings") {
		t.Fatalf("markdown has no _No findings_ section:\n%s", markdown)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "zero findings") {
		t.Fatalf("evidence = %v, want a zero-finding note", evidence)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("report evidence=%v md=%s llm_calls=%d", evidence, mdPath, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedReportNoDBFallsBackToEvidenceOnly(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	pg := s.m.pg
	s.m.pg = nil
	defer func() { s.m.pg = pg }()

	evidence, err := s.runTypedReport(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed report without a database: %v", err)
	}
	mdPath, htmlPath := typedReportArtifactPaths(t, s, task)
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("no-db report missing markdown artifact: %v", err)
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Fatalf("no-db report missing html artifact: %v", err)
	}
	joined := strings.Join(evidence, "\n")
	if !strings.Contains(joined, "without database") {
		t.Fatalf("evidence = %v, want the no-database note", evidence)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("report evidence=%v llm_calls=%d", evidence, s.engine.TotalLLMCalls(task.ID))
}
