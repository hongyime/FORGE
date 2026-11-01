package report

import (
	"fmt"
	"strings"
	"time"
)

// RenderMarkdown renders the shared Report model with assurance, remediation
// and evidence sections matching RenderHTML.
func RenderMarkdown(doc *Report) string {
	doc = sanitizeReport(doc)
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

	renderGoal(&b, doc.Goal)

	b.WriteString("## Findings\n\n")
	var mainFindings, needsValidation []Finding
	if len(doc.Findings) == 0 {
		b.WriteString("_No findings were confirmed in this engagement._\n\n")
	} else {
		mainFindings, needsValidation = splitByVerdict(orderedFindings(doc.Findings))
		for i, f := range mainFindings {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, severityBadge(f.Severity), nz(f.Title, "Untitled finding"))
			if f.ID != "" {
				fmt.Fprintf(&b, "- **ID**: %s\n", f.ID)
			}
			if f.Status != "" {
				fmt.Fprintf(&b, "- **Status**: %s\n", statusLabel(f.Status))
			}
			if f.Asset != "" {
				fmt.Fprintf(&b, "- **Affected asset**: %s\n", f.Asset)
			}
			if f.Technique != "" {
				fmt.Fprintf(&b, "- **ATT&CK technique**: %s\n", f.Technique)
			}
			if f.CVE != "" {
				fmt.Fprintf(&b, "- **CVE**: %s\n", f.CVE)
			}
			renderCVSS(&b, f.CVSS)
			renderThreatIntel(&b, f.Threat)
			if f.SeveritySource == "unrated" && f.Severity == "unrated" {
				b.WriteString("- **Severity basis**: unrated; no CVSS v4.0 assessment or analyst rationale\n")
			} else if f.SeveritySource == "analyst" && f.SeverityRationale != "" {
				fmt.Fprintf(&b, "- **Severity basis**: analyst rationale: %s\n", f.SeverityRationale)
			}
			b.WriteString("\n")
			if s := strings.TrimSpace(f.Summary); s != "" {
				fmt.Fprintf(&b, "%s\n\n", s)
			}
			if e := strings.TrimSpace(f.Evidence); e != "" {
				fmt.Fprintf(&b, "**Evidence excerpt:**\n\n```\n%s\n```\n\n", e)
			}
			renderPoC(&b, f.PoC)
			renderArtifacts(&b, f.Artifacts)
			renderCustody(&b, f.Custody)
			renderVerification(&b, f.Verification)
			if len(f.GateReasons) > 0 {
				b.WriteString("**False-positive gate:**\n\n")
				for _, r := range f.GateReasons {
					fmt.Fprintf(&b, "- %s\n", r)
				}
				b.WriteString("\n")
			}
			if r := strings.TrimSpace(f.Remediation); r != "" {
				fmt.Fprintf(&b, "**Remediation:** %s\n\n", r)
			}
		}
	}

	if len(needsValidation) > 0 {
		b.WriteString("## Needs Validation\n\n")
		b.WriteString("These findings are recorded but not yet confirmed; they do not satisfy the objective.\n\n")
		for i, f := range needsValidation {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, severityBadge(f.Severity), nz(f.Title, "Untitled finding"))
			if f.Asset != "" {
				fmt.Fprintf(&b, "- **Affected asset**: %s\n", f.Asset)
			}
			if s := strings.TrimSpace(f.Summary); s != "" {
				fmt.Fprintf(&b, "%s\n\n", s)
			}
		}
	}

	b.WriteString("## Evidence Appendix\n\n")
	if len(doc.Evidence) == 0 {
		b.WriteString("_No evidence files were recorded._\n")
	} else {
		b.WriteString("| File | Kind | Size (bytes) | SHA-256 | Captured |\n| --- | --- | --- | --- | --- |\n")
		for _, e := range orderedEvidence(doc.Evidence) {
			fmt.Fprintf(&b, "| [%s](%s) | %s | %d | `%s` | %s |\n",
				e.Path, e.Path, nz(e.Kind, "file"), e.Size, e.SHA256, stamp(e.CapturedAt))
		}
	}
	return b.String()
}

func renderGoal(b *strings.Builder, g *GoalVerdict) {
	if g == nil {
		return
	}
	b.WriteString("## Goal\n\n")
	verdict := "NOT MET"
	if g.Met {
		verdict = "MET"
	}
	fmt.Fprintf(b, "- **Objective**: %s (min severity %s, %d per asset)\n",
		g.Objective.Kind, g.Objective.MinSeverity, g.Objective.PerAsset)
	fmt.Fprintf(b, "- **Verdict**: %s\n", verdict)
	if g.Reason != "" {
		fmt.Fprintf(b, "- **Reason**: %s\n", g.Reason)
	}
	b.WriteString("\n")
}

func renderCVSS(b *strings.Builder, c *CVSSAssessment) {
	if c == nil || c.Vector == "" {
		return
	}
	baseLabel := c.BaseSeverity
	if baseLabel == "" && c.BaseScore != nil {
		baseLabel = SeverityForScore(*c.BaseScore)
	}
	line := fmt.Sprintf("- **CVSS v4.0**: `%s`", c.Vector)
	if score := scoreString(c.BaseScore); score != "" {
		line += " (base " + score
		if baseLabel != "" {
			line += " " + strings.Title(baseLabel)
		}
		line += ")"
	} else if baseLabel != "" {
		line += " (" + strings.Title(baseLabel) + ")"
	}
	b.WriteString(line + "\n")
	if c.EnvironmentalVector != "" {
		line = fmt.Sprintf("- **CVSS v4.0 environmental**: `%s`", c.EnvironmentalVector)
		if score := scoreString(c.EnvironmentalScore); score != "" {
			envLabel := c.EnvironmentalSeverity
			if envLabel == "" {
				envLabel = SeverityForScore(*c.EnvironmentalScore)
			}
			line += " (score " + score
			if envLabel != "" {
				line += " " + strings.Title(envLabel)
			}
			line += ")"
		}
		b.WriteString(line + "\n")
	}
}

func renderPoC(b *strings.Builder, p *PoC) {
	if p == nil {
		return
	}
	b.WriteString("**Proof of concept (clean state):**\n\n")
	if p.CleanState != "" {
		fmt.Fprintf(b, "%s\n\n", p.CleanState)
	}
	if p.Request != "" {
		fmt.Fprintf(b, "**Minimal request or command:**\n\n```\n%s\n```\n\n", p.Request)
	}
	if p.Before != "" {
		fmt.Fprintf(b, "**Before:**\n\n```\n%s\n```\n\n", p.Before)
	}
	if p.After != "" {
		fmt.Fprintf(b, "**After:**\n\n```\n%s\n```\n\n", p.After)
	}
}

func renderArtifacts(b *strings.Builder, artifacts []EvidenceArtifact) {
	if len(artifacts) == 0 {
		return
	}
	b.WriteString("**Evidence bundle:**\n\n")
	b.WriteString("| Kind | Path | Size (bytes) | SHA-256 | Captured |\n| --- | --- | --- | --- | --- |\n")
	for _, a := range artifacts {
		fmt.Fprintf(b, "| %s | %s | %d | `%s` | %s |\n", a.Kind, a.Path, a.Size, a.SHA256, stamp(a.CapturedAt))
	}
	b.WriteString("\n")
}

func renderCustody(b *strings.Builder, entries []CustodyEntry) {
	if len(entries) == 0 {
		return
	}
	b.WriteString("**Chain of custody:**\n\n")
	b.WriteString("| At | Actor | Action | SHA-256 |\n| --- | --- | --- | --- |\n")
	for _, e := range entries {
		fmt.Fprintf(b, "| %s | %s | %s | `%s` |\n", stamp(e.At), e.Actor, e.Action, e.ArtifactSHA256)
	}
	b.WriteString("\n")
}

func renderVerification(b *strings.Builder, v Verification) {
	if v.ReRun == nil && v.NegativeControl == nil {
		return
	}
	b.WriteString("**False-positive gate controls:**\n\n")
	if v.ReRun != nil {
		fmt.Fprintf(b, "- Independent re-run: reproduced=%t at %s (`%s`)\n",
			v.ReRun.Reproduced, stamp(v.ReRun.At), v.ReRun.ArtifactSHA256)
	}
	if v.NegativeControl != nil {
		fmt.Fprintf(b, "- Negative control: blocked=%t at %s (`%s`)\n",
			v.NegativeControl.Blocked, stamp(v.NegativeControl.At), v.NegativeControl.ArtifactSHA256)
	}
	b.WriteString("\n")
}

func statusLabel(status string) string {
	switch status {
	case FindingStatusConfirmed:
		return "Confirmed"
	case FindingStatusUnconfirmed:
		return "Unconfirmed"
	default:
		return status
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func splitByVerdict(findings []Finding) (main, needsValidation []Finding) {
	for _, f := range findings {
		if f.Verdict == "needs_validation" {
			needsValidation = append(needsValidation, f)
			continue
		}
		main = append(main, f)
	}
	return main, needsValidation
}
