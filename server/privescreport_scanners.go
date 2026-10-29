package server

import (
	"regexp"
	"strings"

	"forge/db"
)

// Conservative line matchers. Each one keys on a marker a scanner prints when
// it has actually observed the condition, never on a section heading alone, so a
// clean report does not manufacture findings.
var (
	winAlwaysInstall    = regexp.MustCompile(`(?i)alwaysinstallelevated\b.*?(?:set to\s*1|=\s*1|:\s*1|enabled|true)\b`)
	winAlwaysInstallNeg = regexp.MustCompile(`(?i)(not set|not vulnerable|requires both)`)
	winSensitivePriv    = regexp.MustCompile(`(?i)\b(Se(?:Impersonate|AssignPrimaryToken|Backup|Restore|TakeOwnership|LoadDriver|Debug|CreateToken)Privilege)\b.*\bEnabled\b`)
	winUACLine          = regexp.MustCompile(`(?i)(enablelua ?= ?[01]|consentpromptbehavioradmin ?= ?[0-9]+|autoelevate|uac\s+(?:is\s+)?(?:enabled|disabled)|uac bypass)`)
	winDLLLine          = regexp.MustCompile(`(?i)(\bmissing\b.*\.dll|\.dll.*\bwritable\b|\bwritable\b.*\.dll|dll\s+hijack)`)
	winUnquotedService  = regexp.MustCompile(`(?i)^[A-Za-z]:\\.*[ \t].*\.(?:exe|com|bat|cmd)(?:[ \t].*)?$`)
	winModifiableSvc    = regexp.MustCompile(`(?i)\b(modifiable|write permission|writable|full control|change permission|service change config)\b`)
	winGroupWriteLine   = regexp.MustCompile(`(?i)^group:\s*([^,]+),\s*permissions:\s*(.+?)\s+on\s+(.+)$`)
	winWritablePerm     = regexp.MustCompile(`(?i)(write|modify|fullcontrol|full control|appenddata|createdirectories|createfiles|takeownership|changepersmissions|change permissions)`)
)

func winCVEContext(line string) bool {
	low := strings.ToLower(line)
	for _, keyword := range []string{"kernel", "driver", "privilege", "escalat", "exploit", "bypass", "spooler", "win32k"} {
		if strings.Contains(low, keyword) {
			return true
		}
	}
	return false
}

func winUnquotedPathLine(line string) bool {
	return !strings.Contains(line, `"`) && winUnquotedService.MatchString(line)
}

func winPrivescTechniqueFor(test string) string {
	low := strings.ToLower(test)
	switch {
	case strings.Contains(low, "alwaysinstall"):
		return "alwaysinstallelevated"
	case strings.Contains(low, "unquoted"):
		return "unquoted-service-path"
	case strings.Contains(low, "dll"):
		return "dll-hijack"
	case strings.Contains(low, "uac"):
		return "uac-bypass"
	case strings.Contains(low, "privilege"), strings.Contains(low, "token"):
		return "token-abuse"
	case strings.Contains(low, "kernel"), strings.Contains(low, "hotfix"), strings.Contains(low, "driver"), strings.Contains(low, "patch"):
		return "kernel-cve"
	case strings.Contains(low, "credential"), strings.Contains(low, "autologon"), strings.Contains(low, "wdigest"), strings.Contains(low, "cached"):
		return "credential-exposure"
	case strings.Contains(low, "service"):
		return "service-permissions"
	}
	return "misconfiguration"
}

func winPEASSection(low string) string {
	switch {
	case strings.Contains(low, "unquoted service path"):
		return "unquoted"
	case strings.Contains(low, "service permission"), strings.Contains(low, "modifiable service"):
		return "services"
	case strings.Contains(low, "token privilege"):
		return "token"
	case strings.Contains(low, "dll"):
		return "dll"
	case strings.Contains(low, "uac"):
		return "uac"
	case strings.Contains(low, "alwaysinstall"):
		return "always"
	case strings.Contains(low, "autologon"), strings.Contains(low, "autologin"):
		return "autologon"
	}
	return ""
}

// parseWinPEAS reads winPEAS text output. The section headers select the
// context for path-based checks; every other check is a direct line match.
func parseWinPEAS(text string) []WindowsPrivescFinding {
	sink := newWinPrivescSink()
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "[+] checking") {
			section = winPEASSection(low)
			continue
		}
		winPrivescLineChecks(line, low, section, sink)
	}
	return sink.list()
}

// parsePrivescPS1 reads the output of Privesc-master's privesc.ps1. Its section
// headers are plain sentences, and the findings are the lines that follow.
func parsePrivescPS1(text string) []WindowsPrivescFinding {
	sink := newWinPrivescSink()
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "checking alwaysinstallelevated"):
			section = "always"
		case strings.Contains(low, "checking user privileges"):
			section = "token"
		case strings.Contains(low, "services with space in path"):
			section = "unquoted"
		case strings.Contains(low, "path variable entries"):
			section = "path"
		case strings.Contains(low, "temp directory read permissions"),
			strings.Contains(low, "program files directory permissions"),
			strings.Contains(low, "system32 file"), strings.Contains(low, "system32 directory"):
			section = "dll"
		case strings.Contains(low, "autologin"), strings.Contains(low, "autologon"):
			section = "autologon"
		}
		winPrivescLineChecks(line, low, section, sink)
		if m := winGroupWriteLine.FindStringSubmatch(line); len(m) == 4 {
			if !winWritablePerm.MatchString(m[2]) {
				continue
			}
			technique := "path-hijack"
			if section == "dll" {
				technique = "dll-hijack"
			}
			sink.add(WindowsPrivescFinding{
				Technique: technique, Subject: strings.TrimSpace(m[3]),
				Severity: db.SeverityMedium, Confidence: "medium",
				Evidence: line, Handoff: true,
			})
		}
	}
	return sink.list()
}

// winPrivescLineChecks is shared by the free-text scanners.
func winPrivescLineChecks(line, low, section string, sink *winPrivescSink) {
	if winAlwaysInstall.MatchString(line) && !winAlwaysInstallNeg.MatchString(line) {
		sink.add(WindowsPrivescFinding{
			Technique: "alwaysinstallelevated", Subject: "AlwaysInstallElevated",
			Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
		})
	}
	if m := winSensitivePriv.FindStringSubmatch(line); len(m) == 2 {
		sink.add(WindowsPrivescFinding{
			Technique: "token-abuse", Subject: m[1],
			Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
		})
	}
	if winUACLine.MatchString(line) && !strings.Contains(low, "checking") {
		sink.add(WindowsPrivescFinding{
			Technique: "uac-bypass", Subject: "UAC configuration",
			Severity: db.SeverityMedium, Confidence: "medium", Evidence: line, Handoff: true,
		})
	}
	if winDLLLine.MatchString(line) && section != "unquoted" {
		sink.add(WindowsPrivescFinding{
			Technique: "dll-hijack", Subject: "DLL search path",
			Severity: db.SeverityMedium, Confidence: "medium", Evidence: line, Handoff: true,
		})
	}
	if section == "services" && winModifiableSvc.MatchString(line) {
		sink.add(WindowsPrivescFinding{
			Technique: "service-permissions", Subject: line,
			Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
		})
	}
	if section == "unquoted" && winUnquotedPathLine(line) {
		sink.add(WindowsPrivescFinding{
			Technique: "unquoted-service-path", Subject: line,
			Severity: db.SeverityHigh, Confidence: "high", Evidence: line, Handoff: true,
		})
	}
	if section == "autologon" && (strings.Contains(low, "defaultpassword") || strings.Contains(low, "defaultusername")) {
		sink.add(WindowsPrivescFinding{
			Technique: "credential-exposure", Subject: "Winlogon autologon",
			Severity: db.SeverityHigh, Confidence: "high",
			Evidence: "autologon credentials present in registry (value masked)", Handoff: true,
		})
	}
	if cve := winPrivescFirstCVE(line); cve != "" && winCVEContext(low) {
		sink.add(WindowsPrivescFinding{
			Technique: "kernel-cve", Subject: cve,
			Severity: db.SeverityCritical, Confidence: "medium", CVE: cve, Evidence: line, Handoff: true,
		})
	}
}
