package server

import (
	"errors"
	"regexp"
	"sort"
	"strings"

	"forge/db"
)

// Windows privilege-escalation report parser.
//
// winPEAS text output, a PrivescCheck TXT/short report, privesc.ps1 output and
// PrivKit BOF console output are reduced to a bounded, deterministic finding
// list. Parsing never executes anything, never touches the network, and never
// echoes raw credential material: every evidence line is cleaned and any
// password-shaped value is masked before a finding leaves the parser.
const (
	winPrivescMaxInput    = 1 << 20
	winPrivescMaxFindings = 200
	winPrivescMaxEvidence = 240
)

// WindowsPrivescFinding is one observed escalation surface.
type WindowsPrivescFinding struct {
	Technique  string `json:"technique"`
	Subject    string `json:"subject"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
	CVE        string `json:"cve,omitempty"`
	Handoff    bool   `json:"handoff"`
}

// ParseWindowsPrivesc dispatches by producer. originTarget is mandatory so a
// finding always names the on-list host it came from.
func ParseWindowsPrivesc(source, originTarget, content string) ([]WindowsPrivescFinding, error) {
	if strings.TrimSpace(originTarget) == "" {
		return nil, errors.New("windows privesc parsing requires origin_target")
	}
	text := winPrivescANSI.ReplaceAllString(winPrivescLimit(content), "")
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "winpeas", "winpeas.exe", "winpeasx64.exe", "winpeasx86.exe":
		return parseWinPEAS(text), nil
	case "privesccheck", "privesccheck.ps1", "privesccheck.txt":
		return parsePrivescCheck(text), nil
	case "privesc-ps1", "privesc", "privesc.ps1":
		return parsePrivescPS1(text), nil
	case "privkit", "privkit-bof", "privkit.txt":
		return parsePrivKit(text), nil
	}
	return nil, errors.New("unknown windows privesc source " + source)
}

func winPrivescLimit(content string) string {
	if len(content) > winPrivescMaxInput {
		return content[:winPrivescMaxInput]
	}
	return content
}

var (
	winPrivescANSI = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	winPrivescCVE  = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,7}\b`)
	// A key/value pair that carries a secret. The value is replaced whole, so
	// the evidence line can never leak the password it observed.
	winPrivescSecret = regexp.MustCompile(`(?i)((?:password|passwd|pwd|credentials?)\s*[:=]\s*)\S+`)
	winPrivescCreds  = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]+\\[A-Za-z0-9_.$-]+:)\S+`)
)

// winPrivescCleanEvidence removes ANSI/control characters, masks secret-shaped
// values, collapses whitespace and bounds the line.
func winPrivescCleanEvidence(line string) string {
	line = winPrivescANSI.ReplaceAllString(line, "")
	line = winPrivescSecret.ReplaceAllString(line, "${1}***")
	line = winPrivescCreds.ReplaceAllString(line, "${1}***")
	var b strings.Builder
	space := false
	for _, r := range line {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			space = true
		case r < 0x20 || r == 0x7f:
			continue
		default:
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
		}
		if b.Len() >= winPrivescMaxEvidence {
			break
		}
	}
	return b.String()
}

func winPrivescFirstCVE(line string) string {
	if m := winPrivescCVE.FindString(line); m != "" {
		return strings.ToUpper(m)
	}
	return ""
}

// winPrivescSeverity normalizes a scanner severity into the four FORGE levels.
// An empty result means "informational / not a finding".
func winPrivescSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case db.SeverityCritical:
		return db.SeverityCritical
	case db.SeverityHigh:
		return db.SeverityHigh
	case db.SeverityMedium:
		return db.SeverityMedium
	case db.SeverityLow, "informational", "info":
		return db.SeverityLow
	}
	return ""
}

type winPrivescSink struct {
	seen     map[string]bool
	findings []WindowsPrivescFinding
}

func newWinPrivescSink() *winPrivescSink {
	return &winPrivescSink{seen: map[string]bool{}}
}

func (s *winPrivescSink) add(f WindowsPrivescFinding) {
	if s == nil || len(s.findings) >= winPrivescMaxFindings {
		return
	}
	if f.Severity == "" {
		f.Severity = db.SeverityMedium
	}
	f.Evidence = winPrivescCleanEvidence(f.Evidence)
	key := f.Technique + "|" + strings.ToLower(f.Subject) + "|" + f.CVE
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.findings = append(s.findings, f)
}

// annotateLast appends one bounded detail (for example a service ImagePath) to
// the most recent finding.
func (s *winPrivescSink) annotateLast(detail string) {
	if s == nil || len(s.findings) == 0 {
		return
	}
	detail = winPrivescCleanEvidence(detail)
	if detail == "" {
		return
	}
	last := &s.findings[len(s.findings)-1]
	if strings.Contains(last.Evidence, detail) {
		return
	}
	if last.Evidence != "" {
		last.Evidence += " | "
	}
	last.Evidence += detail
	if len(last.Evidence) > winPrivescMaxEvidence {
		last.Evidence = last.Evidence[:winPrivescMaxEvidence]
	}
}

func (s *winPrivescSink) list() []WindowsPrivescFinding {
	out := append([]WindowsPrivescFinding(nil), s.findings...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := winPrivescSeverityRank(out[i].Severity), winPrivescSeverityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].Technique != out[j].Technique {
			return out[i].Technique < out[j].Technique
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

func winPrivescSeverityRank(severity string) int {
	switch severity {
	case db.SeverityCritical:
		return 0
	case db.SeverityHigh:
		return 1
	case db.SeverityMedium:
		return 2
	case db.SeverityLow:
		return 3
	}
	return 4
}
