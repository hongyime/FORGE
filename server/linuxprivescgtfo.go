package server

import (
	"strings"

	"forge/db"
)

// linuxGTFOBins is the curated escape map: a setuid or sudo-reachable binary and
// the canonical GTFOBins command that turns it into a shell. The command is
// evidence only; this parser never runs it.
var linuxGTFOBins = map[string]string{
	"awk":     `awk 'BEGIN {system("/bin/sh")}'`,
	"bash":    "bash -p",
	"cp":      "cp /bin/sh /tmp/sh && chmod u+s /tmp/sh",
	"dash":    "dash -p",
	"dd":      "dd if=/dev/zero of=/tmp/forge",
	"env":     "env /bin/sh -p",
	"find":    `find . -exec /bin/sh -p \; -quit`,
	"gdb":     `gdb -nx -ex '!sh' -ex quit`,
	"less":    "less /etc/passwd then !sh",
	"more":    "more /etc/passwd then !sh",
	"nano":    "nano -s /bin/sh",
	"nmap":    "nmap --interactive then !sh",
	"perl":    `perl -e 'exec "/bin/sh";'`,
	"php":     `php -r 'pcntl_exec("/bin/sh");'`,
	"python":  `python -c 'import os; os.setuid(0); os.system("/bin/sh")'`,
	"python3": `python3 -c 'import os; os.setuid(0); os.system("/bin/sh")'`,
	"ruby":    `ruby -e 'exec "/bin/sh"'`,
	"sh":      "sh -p",
	"strace":  `strace -o /dev/null /bin/sh -p`,
	"tar":     `tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh`,
	"tee":     "echo forge | tee /etc/forge-probe",
	"vim":     `vim -c ':!/bin/sh'`,
	"vi":      `vi -c ':!/bin/sh'`,
	"xxd":     "xxd /etc/passwd | less",
}

var linuxDangerousCaps = map[string]bool{
	"cap_setuid": true, "cap_setgid": true, "cap_sys_admin": true,
	"cap_dac_read_search": true, "cap_dac_override": true, "cap_sys_ptrace": true,
}

func linuxAddSUID(sink *linuxPrivescSink, path, line string) {
	base := strings.ToLower(path[strings.LastIndex(path, "/")+1:])
	if base == "pkexec" {
		sink.add(LinuxPrivescFinding{
			Technique: "pwnkit", Subject: path, Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityCritical, Confidence: "high", CVE: "CVE-2021-4034", Handoff: true,
		})
		return
	}
	if cmd, ok := linuxGTFOBins[base]; ok {
		sink.add(LinuxPrivescFinding{
			Technique: "suid-gtfobins", Subject: path,
			Evidence: linuxCleanEvidence(line) + " | " + cmd,
			Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
		})
		return
	}
	sink.add(LinuxPrivescFinding{
		Technique: "suid-gtfobins", Subject: path, Evidence: linuxCleanEvidence(line),
		Severity: db.SeverityLow, Confidence: "medium", Handoff: false,
	})
}

func linuxCapabilityLine(line string) (path, caps string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "/") {
		return "", "", false
	}
	for _, f := range fields[1:] {
		if strings.Contains(strings.ToLower(f), "cap_") {
			return fields[0], strings.ToLower(f), true
		}
	}
	return "", "", false
}

func linuxCapSeverity(caps string) string {
	for name := range linuxDangerousCaps {
		if strings.Contains(caps, name) {
			return db.SeverityHigh
		}
	}
	return db.SeverityMedium
}

func linuxAddSudo(sink *linuxPrivescSink, runas, rule, line string) {
	low := strings.ToLower(rule)
	if !strings.Contains(low, "nopasswd") && !strings.Contains(low, "all") {
		return
	}
	severity := db.SeverityMedium
	confidence := "medium"
	for name := range linuxGTFOBins {
		if strings.Contains(low, "/"+name) || strings.Contains(low, " "+name) {
			severity, confidence = db.SeverityHigh, "high"
			break
		}
	}
	if strings.Contains(rule, "*") || strings.Contains(low, "sudoedit") || strings.Contains(low, "env_keep") {
		severity, confidence = db.SeverityHigh, "high"
	}
	sink.add(LinuxPrivescFinding{
		Technique: "sudo-misconfig", Subject: "(" + runas + ") " + rule, Evidence: linuxCleanEvidence(line),
		Severity: severity, Confidence: confidence, Handoff: true,
	})
}

// ParseGTFOBins reads `binary | function | command` lookup lines and keeps the
// functions that grant a root shell.
func ParseGTFOBins(content string) []LinuxPrivescFinding {
	sink := newLinuxPrivescSink()
	for _, raw := range strings.Split(limitCredInput([]byte(content)), "\n") {
		line := strings.TrimSpace(linuxANSI.ReplaceAllString(raw, ""))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}
		binary := strings.TrimSpace(parts[0])
		if binary == "" {
			continue
		}
		fn := strings.ToLower(strings.TrimSpace(parts[1]))
		if fn != "suid" && fn != "sudo" && fn != "capabilities" && fn != "limited-suid" {
			continue
		}
		base := strings.ToLower(binary[strings.LastIndex(binary, "/")+1:])
		cmd := strings.TrimSpace(strings.Join(parts[2:], "|"))
		if cmd == "" {
			cmd = linuxGTFOBins[base]
		}
		sink.add(LinuxPrivescFinding{
			Technique: "suid-gtfobins", Subject: binary,
			Evidence: linuxCleanEvidence(strings.TrimSpace(line + " | " + cmd)),
			Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
		})
	}
	return sink.list()
}
