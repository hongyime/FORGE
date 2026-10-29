package server

import (
	"strings"

	"forge/db"
)

// ParseContainerEscape reads the escape markers a container probe prints.
func ParseContainerEscape(content string) []LinuxPrivescFinding {
	sink := newLinuxPrivescSink()
	for _, raw := range strings.Split(limitCredInput([]byte(content)), "\n") {
		line := strings.TrimSpace(linuxANSI.ReplaceAllString(raw, ""))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		linuxParseContainerLine(line, sink)
	}
	return sink.list()
}

func linuxParseContainerLine(line string, sink *linuxPrivescSink) {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "privileged=true") || strings.Contains(low, "privileged=yes"):
		sink.add(LinuxPrivescFinding{
			Technique: "container-escape", Subject: "privileged-container", Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityCritical, Confidence: "high", Handoff: true,
		})
	case strings.Contains(low, "docker.sock"):
		sink.add(LinuxPrivescFinding{
			Technique: "container-escape", Subject: "docker-socket", Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
		})
	case strings.Contains(low, "cap_sys_admin"):
		sink.add(LinuxPrivescFinding{
			Technique: "container-escape", Subject: "cap-sys-admin", Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
		})
	case strings.Contains(low, "hostpath") || strings.HasPrefix(low, "host_mount=") || strings.Contains(low, "mount=/host"):
		sink.add(LinuxPrivescFinding{
			Technique: "container-escape", Subject: "host-mount", Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityHigh, Confidence: "high", Handoff: true,
		})
	case strings.Contains(low, ".dockerenv") || strings.Contains(low, "kubepods") ||
		strings.HasPrefix(low, "container=") || strings.Contains(low, "cgroup="):
		sink.add(LinuxPrivescFinding{
			Technique: "container-escape", Subject: "containerized", Evidence: linuxCleanEvidence(line),
			Severity: db.SeverityLow, Confidence: "high", Handoff: false,
		})
	}
}
