package server

import (
	"errors"
	"regexp"
	"sort"
	"strings"

	"forge/db"
)

// Linux privilege-escalation report parser.
//
// linpeas output, a GTFOBins lookup and a container-escape probe are reduced to
// a bounded, deterministic finding list. Discovery is read-only: every finding
// is an observation, and findings that need a state change carry handoff=true so
// the planner authorizes the mutating step separately. Parsing never executes
// anything, never touches the network, and never echoes raw tool output beyond
// one cleaned evidence line.
const (
	linuxPrivescMaxFindings = 200
	linuxPrivescMaxEvidence = 240
)

// LinuxPrivescFinding is one observed escalation surface.
type LinuxPrivescFinding struct {
	Technique    string `json:"technique"`
	Subject      string `json:"subject"`
	OriginTarget string `json:"origin_target,omitempty"`
	Severity     string `json:"severity"`
	Confidence   string `json:"confidence"`
	Evidence     string `json:"evidence"`
	CVE          string `json:"cve,omitempty"`
	Handoff      bool   `json:"handoff"`
}

var (
	linuxANSI       = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	linuxSudoLine   = regexp.MustCompile(`^\(([^)]+)\)\s+(.+)$`)
	linuxSudoVer    = regexp.MustCompile(`(?i)sudo version\s+([0-9][0-9A-Za-z.\-]*)`)
	linuxKernelLine = regexp.MustCompile(`(?i)(?:linux version|kernel[=:\s]+)\s*([0-9][0-9A-Za-z.\-]*)`)
	linuxCronPath   = regexp.MustCompile(`(?i)(/etc/cron[^ ]*|/var/spool/cron[^ ]*|/etc/crontab)`)
	linuxBareKernel = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-]*$`)
)

// ParseLinuxPrivesc dispatches by producer. originTarget is mandatory so a
// finding always names the on-list host it came from.
func ParseLinuxPrivesc(source, originTarget, content string) ([]LinuxPrivescFinding, error) {
	if strings.TrimSpace(originTarget) == "" {
		return nil, errors.New("linux privesc parsing requires origin_target")
	}
	var findings []LinuxPrivescFinding
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "linpeas":
		findings = ParseLinpeas(content)
	case "gtfobins":
		findings = ParseGTFOBins(content)
	case "container-escape":
		findings = ParseContainerEscape(content)
	case "kernel-cve":
		findings = ParseLinuxKernelCVE(content, nil)
	default:
		return nil, errors.New("unknown linux privesc source " + source)
	}
	for i := range findings {
		findings[i].OriginTarget = strings.TrimSpace(originTarget)
	}
	return findings, nil
}

// ParseLinpeas reads the linpeas sections that matter for escalation: SUID/SGID
// binaries, Linux capabilities, non-interactive sudo grants, writable cron
// paths, writable PATH entries, the kernel/polkit/sudo versions, and container
// markers.
func ParseLinpeas(content string) []LinuxPrivescFinding {
	text := linuxANSI.ReplaceAllString(limitCredInput([]byte(content)), "")
	sink := newLinuxPrivescSink()
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		linuxParseLine(line, sink)
	}
	return sink.list()
}

func linuxParseLine(line string, sink *linuxPrivescSink) {
	if fields := strings.Fields(line); len(fields) >= 2 && len(fields[0]) == 10 && fields[0][0] == '-' {
		perms := fields[0]
		if perms[3] == 's' || perms[3] == 'S' || perms[6] == 's' || perms[6] == 'S' {
			for i := len(fields) - 1; i > 0; i-- {
				if strings.HasPrefix(fields[i], "/") {
					linuxAddSUID(sink, fields[i], line)
					break
				}
			}
		}
	}
	if path, caps, ok := linuxCapabilityLine(line); ok {
		sink.add(LinuxPrivescFinding{
			Technique: "capabilities", Subject: path, Evidence: linuxCleanEvidence(line),
			Severity: linuxCapSeverity(caps), Confidence: "high", Handoff: true,
		})
	}
	if m := linuxSudoLine.FindStringSubmatch(line); len(m) == 3 {
		linuxAddSudo(sink, m[1], strings.TrimSpace(m[2]), line)
	}
	if ver := linuxSudoVer.FindStringSubmatch(line); len(ver) == 2 {
		if linuxVersionTuple(ver[1]) != nil && linuxVersionLess(ver[1], "1.9.5p2") {
			sink.add(LinuxPrivescFinding{
				Technique: "sudo-misconfig", Subject: "sudo " + ver[1], Evidence: linuxCleanEvidence(line),
				Severity: db.SeverityHigh, Confidence: "high", CVE: "CVE-2021-3156", Handoff: true,
			})
		}
	}
	if m := linuxCronPath.FindStringSubmatch(line); len(m) == 2 {
		low := strings.ToLower(line)
		if (strings.Contains(low, "writable") && !strings.Contains(low, "not writable")) || strings.Contains(low, "rwxrwxrwx") {
			sink.add(LinuxPrivescFinding{
				Technique: "cron", Subject: m[1], Evidence: linuxCleanEvidence(line),
				Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
			})
		}
	}
	if low := strings.ToLower(line); strings.Contains(low, "path=") && strings.Contains(low, "writ") {
		sink.add(LinuxPrivescFinding{
			Technique: "path-hijack", Subject: linuxPathValue(line), Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityMedium, Confidence: "medium", Handoff: true,
		})
	}
	linuxParseContainerLine(line, sink)
	if m := linuxKernelLine.FindStringSubmatch(line); len(m) == 2 {
		sink.addLinuxKernel(m[1], linuxCleanEvidence(line))
	}
	if linuxBareKernel.MatchString(line) {
		sink.addLinuxKernel(line, linuxCleanEvidence(line))
	}
}

func linuxPathValue(line string) string {
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(strings.ToUpper(f), "PATH=") {
			return linuxCleanEvidence(f)
		}
	}
	return linuxCleanEvidence(line)
}

func linuxCleanEvidence(line string) string {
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
		if b.Len() >= linuxPrivescMaxEvidence {
			break
		}
	}
	return b.String()
}

type linuxPrivescSink struct {
	seen     map[string]bool
	findings []LinuxPrivescFinding
}

func newLinuxPrivescSink() *linuxPrivescSink {
	return &linuxPrivescSink{seen: map[string]bool{}}
}

func (s *linuxPrivescSink) add(f LinuxPrivescFinding) {
	if len(s.findings) >= linuxPrivescMaxFindings {
		return
	}
	f.Subject = linuxCleanEvidence(f.Subject)
	key := f.Technique + "|" + strings.ToLower(f.Subject) + "|" + f.CVE
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.findings = append(s.findings, f)
}

func (s *linuxPrivescSink) list() []LinuxPrivescFinding {
	out := append([]LinuxPrivescFinding(nil), s.findings...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := linuxSeverityRank(out[i].Severity), linuxSeverityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

func linuxSeverityRank(severity string) int {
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
