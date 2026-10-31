package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"

	"forge/db"
)

// containsCJK reports whether s still contains Han or Hangul characters. The
// English-only console must not leak CJK into generated reports.
func containsCJK(s string) (rune, bool) {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hangul, r) {
			return r, true
		}
	}
	return 0, false
}

func sampleFindingNode(t *testing.T) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "SQL Injection",
		"name":      "Login form SQL injection",
		"severity":  "high",
		"summary":   "Error-based SQL injection confirmed on the login parameter.",
		"evidence":  map[string]string{"poc": "' OR '1'='1"},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return &db.Node{ID: 1, Kind: "finding", Payload: payload}
}

func sampleDBFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:              123,
		VulnClass:       "SQL Injection",
		Name:            "Login form SQL injection",
		Severity:        "high",
		Summary:         "Error-based SQL injection confirmed on the login parameter.",
		Evidence:        "' OR '1'='1",
		Status:          "confirmed",
		Report:          "Detailed analysis body.",
		CreatedAt:       time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		EvidenceVersion: 2,
		TaskDescription: "Demo target penetration test",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   9,
				Role: "request",
				Note: "Injection payload delivery point",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://sandbox.local/login",
					Status: 200,
				},
			},
		},
	}
}

// TestReportMarkdownEnglish verifies the exploration-graph report skeleton is
// English and carries no CJK characters.
func TestReportMarkdownEnglish(t *testing.T) {
	out := Markdown(Input{
		Title:       "Demo task",
		Goal:        "Full sandbox review",
		GeneratedAt: time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		AssetCounts: map[string]int{"host": 2, "url": 5},
		Findings:    []*db.Node{sampleFindingNode(t)},
	})
	if r, ok := containsCJK(out); ok {
		t.Fatalf("report skeleton still contains CJK %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Penetration Test Report: Demo task",
		"- **Task goal**: Full sandbox review",
		"- **Generated at**:",
		"## Summary",
		"- Confirmed findings: **1**",
		"## Findings",
		"**PoC / Evidence:**",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report skeleton missing %q", want)
		}
	}
}

// TestReportMarkdownEmptyEnglish verifies the empty-findings notice is English.
func TestReportMarkdownEmptyEnglish(t *testing.T) {
	out := Markdown(Input{Title: "Empty task", GeneratedAt: time.Now()})
	if r, ok := containsCJK(out); ok {
		t.Fatalf("empty report still contains CJK %q:\n%s", string(r), out)
	}
	if !strings.Contains(out, "_No findings were confirmed in this run._") {
		t.Errorf("empty report notice is not English:\n%s", out)
	}
}

// TestFindingsMarkdownEnglish verifies the summary/detail Markdown export
// skeleton and severity labels are English and carry no CJK characters.
func TestFindingsMarkdownEnglish(t *testing.T) {
	f := sampleDBFinding()
	out := FindingsMarkdown([]*db.DBFinding{f}, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsCJK(out); ok {
		t.Fatalf("findings summary report still contains CJK %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Vulnerability Summary Report",
		"- **Generated at**:",
		"- **Total findings**: 1",
		"## Summary",
		"| Severity | Count |",
		"| Critical |", "| High |", "| Medium |", "| Low |",
		"## Finding Details",
		"- **Type**: SQL Injection",
		"- **Status**: confirmed",
		"- **Task**: Demo target penetration test",
		"- **Found at**:",
		"**Evidence:**",
		"**Detailed report:**",
		"## Related Traffic Evidence",
		"Evidence version: 2, bindings: 1.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary report missing %q", want)
		}
	}

	single := SingleFindingMarkdown(f, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsCJK(single); ok {
		t.Fatalf("single report still contains CJK %q:\n%s", string(r), single)
	}
	for _, want := range []string{
		"- **Severity**: high",
		"## Summary",
		"## Evidence",
		"## Detailed report",
		"[Request message](evidence/123/9/request.http)",
		"[Response message](evidence/123/9/response.http)",
	} {
		if !strings.Contains(single, want) {
			t.Errorf("single report missing %q", want)
		}
	}
}

// TestFindingsCSVEnglish verifies the CSV export header is English and carries
// no CJK characters.
func TestFindingsCSVEnglish(t *testing.T) {
	raw := FindingsCSV([]*db.DBFinding{sampleDBFinding()})
	out := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	header := strings.SplitN(out, "\n", 2)[0]
	if r, ok := containsCJK(header); ok {
		t.Fatalf("CSV header still contains CJK %q: %s", string(r), header)
	}
	for _, col := range []string{"ID", "Name", "Type", "Severity", "Status", "Task", "Found at", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs"} {
		if !strings.Contains(header, col) {
			t.Errorf("CSV header missing column %q: %s", col, header)
		}
	}
}
