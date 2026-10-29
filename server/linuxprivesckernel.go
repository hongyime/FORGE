package server

import (
	"strconv"
	"strings"

	"forge/db"
)

// Kernel and setuid vulnerability candidate selection for the Linux privesc
// parser. The table below is the deterministic fallback; when corpus snippets
// are supplied (the same CVE-corpus path banner_cve uses) a candidate is only
// kept when the corpus actually mentions its CVE id. The parser never fetches
// anything: an empty corpus means "use the table".

type linuxKernelCVE struct {
	cve  string
	note string
	min  [3]int
	max  [3]int // zero max means unbounded
}

// linuxKernelTable lists the kernel/setuid ranges this build claims to know.
// Ranges were fixed upstream; distro backports are not modelled, so matches are
// reported with medium confidence and always handed to the planner.
var linuxKernelTable = []linuxKernelCVE{
	{cve: "CVE-2022-0847", note: "DirtyPipe: pipe buffer write past end", min: [3]int{5, 8, 0}, max: [3]int{5, 10, 102}},
	{cve: "CVE-2022-0847", note: "DirtyPipe: pipe buffer write past end", min: [3]int{5, 11, 0}, max: [3]int{5, 15, 25}},
	{cve: "CVE-2022-0847", note: "DirtyPipe: pipe buffer write past end", min: [3]int{5, 16, 0}, max: [3]int{5, 16, 11}},
	{cve: "CVE-2023-0386", note: "OverlayFS: copy-up from nosuid mount", min: [3]int{5, 11, 0}, max: [3]int{6, 2, 0}},
	{cve: "CVE-2021-3493", note: "OverlayFS: Ubuntu overlayfs privilege check", min: [3]int{4, 4, 0}, max: [3]int{5, 11, 0}},
}

// ParseLinuxKernelCVE parses a kernel banner (uname -r, /proc/version or a
// linpeas kernel line) and returns candidate CVEs. corpus is optional CVE text
// from the local reference corpus; when non-empty it filters the candidates.
func ParseLinuxKernelCVE(content string, corpus []string) []LinuxPrivescFinding {
	kernel := linuxKernelFromContent(content)
	if kernel == "" {
		return nil
	}
	sink := newLinuxPrivescSink()
	if len(corpus) > 0 {
		for _, candidate := range linuxKernelCandidates(kernel) {
			if linuxCorpusMentions(corpus, candidate.cve) {
				sink.add(linuxKernelFinding(kernel, candidate, "corpus"))
			}
		}
		return sink.list()
	}
	sink.addLinuxKernel(kernel, "kernel="+kernel)
	return sink.list()
}

func linuxKernelFinding(kernel string, candidate linuxKernelCVE, source string) LinuxPrivescFinding {
	return LinuxPrivescFinding{
		Technique: "kernel-cve", Subject: kernel,
		Evidence: linuxCleanEvidence("kernel=" + kernel + " source=" + source + " | " + candidate.note),
		Severity: db.SeverityCritical, Confidence: "medium", CVE: candidate.cve, Handoff: true,
	}
}

func (s *linuxPrivescSink) addLinuxKernel(kernel, evidence string) {
	for _, candidate := range linuxKernelCandidates(kernel) {
		s.add(linuxKernelFinding(kernel, candidate, linuxCleanEvidence(evidence)))
	}
}

func linuxKernelCandidates(kernel string) []linuxKernelCVE {
	version := linuxVersionTuple(kernel)
	if version == nil {
		return nil
	}
	var out []linuxKernelCVE
	for _, candidate := range linuxKernelTable {
		if linuxVersionAtLeast(version, candidate.min) && (candidate.max == [3]int{} || linuxVersionBefore(version, candidate.max)) {
			out = append(out, candidate)
		}
	}
	return out
}

func linuxKernelFromContent(content string) string {
	for _, raw := range strings.Split(limitCredInput([]byte(content)), "\n") {
		line := strings.TrimSpace(linuxANSI.ReplaceAllString(raw, ""))
		if m := linuxKernelLine.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
		if linuxBareKernel.MatchString(line) {
			return line
		}
	}
	return ""
}

func linuxCorpusMentions(corpus []string, cve string) bool {
	for _, snippet := range corpus {
		if strings.Contains(strings.ToUpper(snippet), cve) {
			return true
		}
	}
	return false
}

// linuxVersionTuple parses "5.15.0-91-generic" into [5 15 0]. Nil means the
// string is not a version this parser can reason about.
func linuxVersionTuple(v string) []int {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return nil
	}
	out := make([]int, 3)
	for i := 0; i < len(parts) && i < 3; i++ {
		digits := parts[i]
		end := 0
		for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
			end++
		}
		if end == 0 {
			return nil
		}
		n, err := strconv.Atoi(digits[:end])
		if err != nil {
			return nil
		}
		out[i] = n
	}
	return out
}

func linuxVersionLess(left, right string) bool {
	l, r := linuxVersionTuple(left), linuxVersionTuple(right)
	if l == nil || r == nil {
		return false
	}
	return linuxVersionBefore(l, [3]int{r[0], r[1], r[2]})
}

func linuxVersionAtLeast(version []int, min [3]int) bool {
	for i := range min {
		if version[i] != min[i] {
			return version[i] > min[i]
		}
	}
	return true
}

func linuxVersionBefore(version []int, max [3]int) bool {
	for i := range max {
		if version[i] != max[i] {
			return version[i] < max[i]
		}
	}
	return false
}
