package report

import (
	"strings"
	"testing"
)

func sampleReport() *Report {
	return &Report{
		TaskID:      "task-7",
		Title:       "External engagement",
		Operator:    "operator-1",
		GeneratedAt: "2026-10-28T09:00:00Z",
		Findings: []Finding{
			{
				ID:          "F-3",
				Title:       "Low finding",
				Severity:    "low",
				Asset:       "https://target.example/app",
				Summary:     "Minor version disclosure.",
				Evidence:    "Server: nginx/1.18.0",
				Remediation: "Hide the server banner.",
				Technique:   "T1592",
			},
			{
				ID:          "F-2",
				Title:       "Second high finding",
				Severity:    "high",
				Asset:       "https://target.example/api",
				Summary:     "Verbose errors leak stack traces.",
				Remediation: "Apply the error-handling patch.",
			},
			{
				ID:          "F-1",
				Title:       "First high finding",
				Severity:    "high",
				Asset:       "https://target.example/login",
				Summary:     "Authentication bypass.",
				Evidence:    "POST /login -> 200",
				Remediation: "Apply the patch.",
			},
		},
		Evidence: []EvidenceFile{
			{Path: "files/zeta.log", SHA256: "bbbb", Size: 200},
			{Path: "files/alpha.txt", SHA256: "aaaa", Size: 10},
		},
	}
}

func TestRenderHTMLSeverityCountsAndOrder(t *testing.T) {
	out, err := RenderHTML(sampleReport())
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	html := string(out)

	for _, want := range []string{
		`<td>CRITICAL</td><td class="num">0</td>`,
		`<td>HIGH</td><td class="num">2</td>`,
		`<td>MEDIUM</td><td class="num">0</td>`,
		`<td>LOW</td><td class="num">1</td>`,
		`<td>INFO</td><td class="num">0</td>`,
		`Total findings: <strong>3</strong>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}

	if strings.Index(html, "First high finding") > strings.Index(html, "Low finding") {
		t.Error("findings are not ordered by severity")
	}
	if strings.Index(html, "First high finding") > strings.Index(html, "Second high finding") {
		t.Error("equal-severity findings are not ordered by ID")
	}
}

func TestRenderHTMLEscapesFindingTitle(t *testing.T) {
	doc := &Report{
		Title: "Escaping",
		Findings: []Finding{
			{ID: "F-1", Title: `<script>alert(1)</script>`, Severity: "critical"},
		},
	}
	out, err := RenderHTML(doc)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	html := string(out)
	if strings.Contains(html, `<script>alert(1)</script>`) {
		t.Fatal("raw script tag rendered unescaped")
	}
	if !strings.Contains(html, `&lt;script&gt;alert(1)&lt;/script&gt;`) {
		t.Fatal("escaped script tag not found")
	}
}

func TestRenderHTMLEvidenceLinksAndAppendix(t *testing.T) {
	out, err := RenderHTML(sampleReport())
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	html := string(out)
	for _, want := range []string{
		`<h2>Evidence Appendix</h2>`,
		`<a href="files/alpha.txt">files/alpha.txt</a>`,
		`<a href="files/zeta.log">files/zeta.log</a>`,
		`<code>aaaa</code>`,
		`<td class="num">10</td>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Index(html, "files/alpha.txt") > strings.Index(html, "files/zeta.log") {
		t.Error("evidence appendix is not sorted by path")
	}
}

func TestRenderHTMLEmptyReport(t *testing.T) {
	out, err := RenderHTML(&Report{})
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	html := string(out)
	if !strings.HasPrefix(html, "<!DOCTYPE html>") || !strings.HasSuffix(strings.TrimSpace(html), "</html>") {
		t.Fatal("empty report is not a complete HTML document")
	}
	for _, want := range []string{
		`<h1>Penetration Test Report</h1>`,
		`No findings were confirmed in this engagement.`,
		`No evidence files were recorded.`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("empty HTML missing %q", want)
		}
	}
	if strings.Contains(html, `class="finding`) {
		t.Error("empty report rendered a finding article")
	}
}

func TestRenderMarkdownRemediationParity(t *testing.T) {
	doc := sampleReport()
	md := RenderMarkdown(doc)
	html, err := RenderHTML(doc)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}

	if !strings.Contains(md, `**Remediation:** Apply the patch.`) {
		t.Error("Markdown is missing the remediation line")
	}
	if !strings.Contains(string(html), `<h4>Remediation</h4><p>Apply the patch.</p>`) {
		t.Error("HTML is missing the matched remediation block")
	}
	if !strings.Contains(md, `[files/alpha.txt](files/alpha.txt)`) {
		t.Error("Markdown is missing the evidence link")
	}
	if !strings.Contains(md, "ATT&CK technique") {
		t.Error("Markdown is missing the ATT&CK technique line")
	}
	if !strings.Contains(md, "## Evidence Appendix") {
		t.Error("Markdown is missing the evidence appendix")
	}
}
