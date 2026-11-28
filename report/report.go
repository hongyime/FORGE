// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs section 15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"forge/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
}

// Report is the shared document model behind the HTML and Markdown renderers.
// Every string field may carry target-controlled content and must be escaped by
// the renderer.
type Report struct {
	TaskID      string
	Title       string
	Operator    string
	GeneratedAt string
	Goal        *GoalVerdict
	Findings    []Finding
	Evidence    []EvidenceFile
}

// GoalVerdict ties the report to the task's machine-checkable objective.
type GoalVerdict struct {
	Objective db.Objective `json:"objective"`
	Met       bool         `json:"met"`
	Reason    string       `json:"reason"`
}

// Finding is one confirmed issue in a Report.
type Finding struct {
	ID          string
	Title       string
	Severity    string
	Asset       string
	Summary     string
	Evidence    string
	Remediation string
	Technique   string
	// Verdict is the finding's verification axis (confirmed / needs_validation /
	// rejected), distinct from Status (the assurance gate) and triage.
	Verdict string

	// Assurance fields. A finding without a complete PoC, hashed evidence
	// bundle, re-run and negative control is reported as unconfirmed.
	CVE               string             `json:"cve,omitempty"`
	Status            string             `json:"status,omitempty"`
	PoC               *PoC               `json:"poc,omitempty"`
	Artifacts         []EvidenceArtifact `json:"artifacts,omitempty"`
	Custody           []CustodyEntry     `json:"custody,omitempty"`
	Verification      Verification       `json:"verification,omitempty"`
	CVSS              *CVSSAssessment    `json:"cvss,omitempty"`
	Threat            *ThreatIntel       `json:"threat,omitempty"`
	SeverityRationale string             `json:"severity_rationale,omitempty"`
	SeveritySource    string             `json:"severity_source,omitempty"`
	GateReasons       []string           `json:"gate_reasons,omitempty"`
}

// EvidenceFile is one file listed in the report appendix.
type EvidenceFile struct {
	Path       string    `json:"path"`
	Kind       string    `json:"kind,omitempty"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	CapturedAt time.Time `json:"captured_at,omitempty"`
}

type findingView struct {
	VulnClass   string
	Name        string
	Severity    string
	Summary     string
	PoC         string
	Remediation string
	Technique   string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass   string `json:"vulnclass"`
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Summary     string `json:"summary"`
		Remediation string `json:"remediation"`
		Technique   string `json:"technique"`
		Evidence    struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC, p.Remediation, p.Technique}
}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

// severityKey folds a free-form severity into a known bucket. Unknown or empty
// values become "other" so they cannot influence the badge class.
func severityKey(s string) string {
	k := strings.ToLower(strings.TrimSpace(s))
	switch k {
	case "critical", "high", "medium", "low", "info":
		return k
	}
	return "other"
}

func severityRank(s string) int {
	switch severityKey(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	}
	return 5
}

func severityBadge(s string) string {
	if severityKey(s) == "other" {
		return "INFO"
	}
	return strings.ToUpper(severityKey(s))
}

type severityCount struct {
	Key   string
	Label string
	Count int
}

func severityBuckets(doc *Report) []severityCount {
	counts := map[string]int{}
	for _, f := range doc.Findings {
		counts[severityKey(f.Severity)]++
	}
	out := make([]severityCount, 0, len(severityOrder)+1)
	for _, k := range severityOrder {
		out = append(out, severityCount{Key: k, Label: strings.ToUpper(k), Count: counts[k]})
	}
	if n := counts["other"]; n > 0 {
		out = append(out, severityCount{Key: "other", Label: "OTHER", Count: n})
	}
	return out
}

func orderedFindings(fs []Finding) []Finding {
	out := append([]Finding(nil), fs...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func orderedEvidence(fs []EvidenceFile) []EvidenceFile {
	out := append([]EvidenceFile(nil), fs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func reportTitle(doc *Report) string {
	return nz(doc.Title, "Penetration Test Report")
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report: %s\n\n", nz(in.Title, "Untitled task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(not specified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No findings were confirmed in this run._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Unclassified")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			if f.Technique != "" {
				fmt.Fprintf(&b, "- **ATT&CK Technique**: %s\n", f.Technique)
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "**Remediation:** %s\n\n", f.Remediation)
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
