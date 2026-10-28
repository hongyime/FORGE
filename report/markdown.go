package report

import (
	"fmt"
	"strings"
)

// RenderMarkdown renders the shared Report model with remediation and evidence
// sections matching RenderHTML.
func RenderMarkdown(doc *Report) string {
	if doc == nil {
		doc = &Report{}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", reportTitle(doc))
	if doc.TaskID != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", doc.TaskID)
	}
	if doc.Operator != "" {
		fmt.Fprintf(&b, "- **Operator**: %s\n", doc.Operator)
	}
	if doc.GeneratedAt != "" {
		fmt.Fprintf(&b, "- **Generated**: %s\n", doc.GeneratedAt)
	}
	b.WriteString("\n")

	b.WriteString("## Executive Summary\n\n")
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(doc.Findings))
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, c := range severityBuckets(doc) {
		fmt.Fprintf(&b, "| %s | %d |\n", c.Label, c.Count)
	}
	b.WriteString("\n")

	b.WriteString("## Findings\n\n")
	if len(doc.Findings) == 0 {
		b.WriteString("_No findings were confirmed in this engagement._\n\n")
	} else {
		for i, f := range orderedFindings(doc.Findings) {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, severityBadge(f.Severity), nz(f.Title, "Untitled finding"))
			if f.ID != "" {
				fmt.Fprintf(&b, "- **ID**: %s\n", f.ID)
			}
			if f.Asset != "" {
				fmt.Fprintf(&b, "- **Affected asset**: %s\n", f.Asset)
			}
			if f.Technique != "" {
				fmt.Fprintf(&b, "- **ATT&CK technique**: %s\n", f.Technique)
			}
			b.WriteString("\n")
			if s := strings.TrimSpace(f.Summary); s != "" {
				fmt.Fprintf(&b, "%s\n\n", s)
			}
			if e := strings.TrimSpace(f.Evidence); e != "" {
				fmt.Fprintf(&b, "**Evidence excerpt:**\n\n```\n%s\n```\n\n", e)
			}
			if r := strings.TrimSpace(f.Remediation); r != "" {
				fmt.Fprintf(&b, "**Remediation:** %s\n\n", r)
			}
		}
	}

	b.WriteString("## Evidence Appendix\n\n")
	if len(doc.Evidence) == 0 {
		b.WriteString("_No evidence files were recorded._\n")
	} else {
		b.WriteString("| File | Size (bytes) | SHA-256 |\n| --- | --- | --- |\n")
		for _, e := range orderedEvidence(doc.Evidence) {
			fmt.Fprintf(&b, "| [%s](%s) | %d | `%s` |\n", e.Path, e.Path, e.Size, e.SHA256)
		}
	}
	return b.String()
}
