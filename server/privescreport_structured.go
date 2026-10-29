package server

import (
	"regexp"
	"strings"

	"forge/db"
)

// Structured scanner output: PrivescCheck reports and PrivKit BOF console
// output both carry an explicit machine marker per finding, so they are parsed
// separately from the free-text winPEAS/privesc.ps1 output.
var (
	winPrivCheckShort   = regexp.MustCompile(`(?i)\[CATEGORY=[^\]]*\]\[TEST=([^\]]*)\]\[SEVERITY=([^\]]*)\]`)
	winPrivCheckStatus  = regexp.MustCompile(`(?i)^\[\*\]\s*STATUS\s*:\s*VULNERABLE\s*\(([^)]+)\)`)
	winPrivKitPrivilege = regexp.MustCompile(`(?i)^\[\+\]\s*(Se[A-Za-z]+Privilege)\s*:\s*Enabled`)
)

// parsePrivescCheck reads both the TXT report (CATEGORY/NAME banner plus a
// STATUS line) and the short console format ([CATEGORY=...][TEST=...]).
func parsePrivescCheck(text string) []WindowsPrivescFinding {
	sink := newWinPrivescSink()
	test := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "|") {
			if parts := strings.Split(line, "|"); len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[1]), "NAME") {
				test = strings.TrimSpace(parts[2])
			}
			continue
		}
		if m := winPrivCheckShort.FindStringSubmatch(line); len(m) == 3 {
			winPrivescAddCheck(sink, strings.TrimSpace(m[1]), m[2], line)
			continue
		}
		if m := winPrivCheckStatus.FindStringSubmatch(line); len(m) == 2 {
			winPrivescAddCheck(sink, test, m[1], line)
			continue
		}
		if strings.HasPrefix(strings.ToUpper(line), "[*] SUMMARY") {
			sink.annotateLast(line)
			continue
		}
		if cve := winPrivescFirstCVE(line); cve != "" && winCVEContext(line) {
			sink.add(WindowsPrivescFinding{
				Technique: "kernel-cve", Subject: cve,
				Severity: db.SeverityCritical, Confidence: "medium", CVE: cve, Evidence: line, Handoff: true,
			})
		}
	}
	return sink.list()
}

func winPrivescAddCheck(sink *winPrivescSink, test, severity, evidence string) {
	sev := winPrivescSeverity(severity)
	if sev == "" {
		return
	}
	if strings.TrimSpace(test) == "" {
		test = "PrivescCheck finding"
	}
	sink.add(WindowsPrivescFinding{
		Technique: winPrivescTechniqueFor(test), Subject: test,
		Severity: sev, Confidence: "high", Evidence: evidence, CVE: winPrivescFirstCVE(evidence), Handoff: true,
	})
}

func winPrivKitSection(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "alwaysinstall"):
		return "always"
	case strings.Contains(low, "token privilege"):
		return "token"
	case strings.Contains(low, "unquoted service path"):
		return "unquoted"
	case strings.Contains(low, "modifiable service"):
		return "services"
	case strings.Contains(low, "modifiable autorun"):
		return "autorun"
	case strings.Contains(low, "hijackable path"):
		return "path"
	case strings.Contains(low, "uac status"):
		return "uac"
	case strings.Contains(low, "autologon"), strings.Contains(low, "autologin"):
		return "autologon"
	}
	return ""
}

// parsePrivKit reads PrivKit BOF console output. The `=== ... ===` banners give
// the section, and only explicit WRITABLE/VULNERABLE/Enabled lines become
// findings. The AutologonCheck credential line is deliberately never parsed.
func parsePrivKit(text string) []WindowsPrivescFinding {
	sink := newWinPrivescSink()
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(line, "===") {
			section = winPrivKitSection(line)
			continue
		}
		if strings.HasPrefix(line, "[+] VULNERABLE:") && !strings.Contains(low, "found!") {
			subject := strings.TrimSpace(strings.TrimPrefix(line, "[+] VULNERABLE:"))
			switch {
			case strings.Contains(low, "alwaysinstallelevated"):
				sink.add(WindowsPrivescFinding{
					Technique: "alwaysinstallelevated", Subject: "AlwaysInstallElevated",
					Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
				})
			case section == "unquoted":
				sink.add(WindowsPrivescFinding{
					Technique: "unquoted-service-path", Subject: subject,
					Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
				})
			case section == "services":
				sink.add(WindowsPrivescFinding{
					Technique: "service-permissions", Subject: subject,
					Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
				})
			case section == "autorun":
				sink.add(WindowsPrivescFinding{
					Technique: "autorun-permissions", Subject: subject,
					Severity: db.SeverityMedium, Confidence: "high", Evidence: line, Handoff: true,
				})
			case section == "autologon":
				sink.add(WindowsPrivescFinding{
					Technique: "credential-exposure", Subject: "Winlogon autologon",
					Severity: db.SeverityHigh, Confidence: "high",
					Evidence: "autologon credentials present in registry (value masked)", Handoff: true,
				})
			}
			continue
		}
		if strings.HasPrefix(line, "[+] WRITABLE:") && section == "path" {
			sink.add(WindowsPrivescFinding{
				Technique: "path-hijack", Subject: strings.TrimSpace(strings.TrimPrefix(line, "[+] WRITABLE:")),
				Severity: db.SeverityMedium, Confidence: "high", Evidence: line, Handoff: true,
			})
			continue
		}
		if m := winPrivKitPrivilege.FindStringSubmatch(line); len(m) == 2 {
			sink.add(WindowsPrivescFinding{
				Technique: "token-abuse", Subject: m[1],
				Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
			})
			continue
		}
		if section == "uac" && (strings.Contains(low, "uac bypass") || strings.Contains(low, "not elevated")) {
			sink.add(WindowsPrivescFinding{
				Technique: "uac-bypass", Subject: "UAC configuration",
				Severity: db.SeverityMedium, Confidence: "high", Evidence: line, Handoff: true,
			})
			continue
		}
		if section == "unquoted" && strings.HasPrefix(low, "imagepath:") ||
			section == "services" && strings.HasPrefix(low, "binary path:") {
			sink.annotateLast(line)
		}
	}
	return sink.list()
}
