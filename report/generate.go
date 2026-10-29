package report

import (
	"time"

	"forge/db"
)

// GeneratorInput is everything the generator needs. All lookups are injected so
// the output is deterministic and no test reaches a network.
type GeneratorInput struct {
	TaskID          string
	Title           string
	Operator        string
	GeneratedAt     time.Time
	Findings        []Finding
	Evidence        []EvidenceFile
	Objective       *db.Objective
	ObjectiveResult *db.ObjectiveResult
	ThreatIntel     ThreatIntelProvider
}

// Generate builds a report: it attaches threat context, applies the
// false-positive gate, anchors severity to the CVSS/analyst basis, scrubs
// credentials, and records the objective verdict.
func Generate(in GeneratorInput) *Report {
	doc := &Report{
		TaskID:      MaskSecrets(in.TaskID),
		Title:       MaskSecrets(in.Title),
		Operator:    MaskSecrets(in.Operator),
		GeneratedAt: in.GeneratedAt.UTC().Format(time.RFC3339),
	}
	for _, e := range in.Evidence {
		doc.Evidence = append(doc.Evidence, EvidenceFile{
			Path:       MaskSecrets(e.Path),
			Kind:       e.Kind,
			SHA256:     e.SHA256,
			Size:       e.Size,
			CapturedAt: e.CapturedAt,
		})
	}
	if in.Objective != nil && in.ObjectiveResult != nil {
		doc.Goal = &GoalVerdict{
			Objective: *in.Objective,
			Met:       in.ObjectiveResult.Met,
			Reason:    MaskSecrets(in.ObjectiveResult.Reason),
		}
	}
	for _, f := range in.Findings {
		doc.Findings = append(doc.Findings, generateFinding(f, in.ThreatIntel))
	}
	return doc
}

func generateFinding(f Finding, intel ThreatIntelProvider) Finding {
	f = scrubFinding(f)
	if f.CVE != "" && intel != nil {
		if t, ok := intel.Lookup(f.CVE); ok {
			f.Threat = &t
		}
	}
	if f.CVSS != nil && f.CVSS.Vector != "" {
		f.SeveritySource = "cvss"
		if band := f.CVSS.Severity(); band != "" {
			f.Severity = band
		} else {
			f.Severity = "unrated"
			f.GateReasons = append(f.GateReasons,
				"CVSS vector carries no score or severity label; severity is reported as unrated")
		}
	} else if f.SeverityRationale != "" {
		f.SeveritySource = "analyst"
	} else {
		f.SeveritySource = "unrated"
		if f.Severity != "" {
			f.GateReasons = append(f.GateReasons,
				"severity has no CVSS v4 assessment or analyst rationale and is reported as unrated")
			f.Severity = "unrated"
		}
	}
	if f.CVSS != nil {
		f.GateReasons = append(f.GateReasons, f.CVSS.Problems()...)
	}
	gate := f.FalsePositiveGate()
	f.GateReasons = append(f.GateReasons, gate.Reasons...)
	if gate.Confirmed {
		f.Status = FindingStatusConfirmed
	} else {
		f.Status = FindingStatusUnconfirmed
	}
	return f
}

func scrubFinding(f Finding) Finding {
	f.ID = MaskSecrets(f.ID)
	f.Title = MaskSecrets(f.Title)
	f.Asset = MaskSecrets(f.Asset)
	f.Summary = MaskSecrets(f.Summary)
	f.Evidence = MaskSecrets(f.Evidence)
	f.Remediation = MaskSecrets(f.Remediation)
	f.Technique = MaskSecrets(f.Technique)
	f.CVE = MaskSecrets(f.CVE)
	f.SeverityRationale = MaskSecrets(f.SeverityRationale)
	if f.PoC != nil {
		p := *f.PoC
		p.CleanState = MaskSecrets(p.CleanState)
		p.Request = MaskSecrets(p.Request)
		p.Before = MaskSecrets(p.Before)
		p.After = MaskSecrets(p.After)
		f.PoC = &p
	}
	for i := range f.Artifacts {
		f.Artifacts[i].Path = MaskSecrets(f.Artifacts[i].Path)
		f.Artifacts[i].Kind = MaskSecrets(f.Artifacts[i].Kind)
	}
	for i := range f.Custody {
		f.Custody[i].Actor = MaskSecrets(f.Custody[i].Actor)
		f.Custody[i].Action = MaskSecrets(f.Custody[i].Action)
	}
	if f.Verification.ReRun != nil {
		r := *f.Verification.ReRun
		r.Command = MaskSecrets(r.Command)
		f.Verification.ReRun = &r
	}
	if f.Verification.NegativeControl != nil {
		n := *f.Verification.NegativeControl
		n.Command = MaskSecrets(n.Command)
		f.Verification.NegativeControl = &n
	}
	if f.Threat != nil {
		t := *f.Threat
		t.Source = MaskSecrets(t.Source)
		f.Threat = &t
	}
	return f
}

// sanitizeReport is the render-boundary defense: even a hand-built Report is
// scrubbed before any text leaves the package.
func sanitizeReport(doc *Report) *Report {
	if doc == nil {
		return &Report{}
	}
	out := *doc
	out.TaskID = MaskSecrets(out.TaskID)
	out.Title = MaskSecrets(out.Title)
	out.Operator = MaskSecrets(out.Operator)
	out.Findings = make([]Finding, len(doc.Findings))
	for i, f := range doc.Findings {
		out.Findings[i] = scrubFinding(f)
	}
	out.Evidence = make([]EvidenceFile, len(doc.Evidence))
	for i, e := range doc.Evidence {
		out.Evidence[i] = e
		out.Evidence[i].Path = MaskSecrets(e.Path)
	}
	if doc.Goal != nil {
		g := *doc.Goal
		g.Reason = MaskSecrets(g.Reason)
		out.Goal = &g
	}
	return &out
}
