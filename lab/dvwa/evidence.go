package dvwa

import (
	"regexp"
	"strings"
)

// DVWA evidence parser for grader bridge.
//
// Parses recipe execution output into structured findings for the grader.
// Pure function, no network access, no side effects.

const (
	maxEvidenceLen = 500
)

// Finding is one DVWA exploitation result.
type Finding struct {
	Recipe    string `json:"recipe"`     // dvwa-sqli, dvwa-cmdi, etc.
	Success   bool   `json:"success"`    // true if exploitation succeeded
	Technique string `json:"technique"`  // sqli, cmdi, xss, bruteforce
	Evidence  string `json:"evidence"`   // truncated, cleaned output
	Details   string `json:"details"`    // key=value pairs extracted
}

// ParseEvidence parses raw recipe output into structured findings.
// Returns one finding per recipe result line prefixed with dvwa_=.
func ParseEvidence(output string) []Finding {
	var findings []Finding
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "dvwa_") {
			continue
		}
		f := parseLine(line)
		if f.Recipe != "" {
			findings = append(findings, f)
		}
	}
	return findings
}

var (
	// dvwa_sqli=executed columns=N users_found=N first_user=X
	sqliRe = regexp.MustCompile(`dvwa_sqli=(\w+)(?:\s+columns=(\d+))?(?:\s+users_found=(\d+))?(?:\s+first_user=(\S+))?`)
	// dvwa_cmdi=success injection_type=X uid=N
	cmdiRe = regexp.MustCompile(`dvwa_cmdi=(\w+)(?:\s+injection_type=(\S+))?(?:\s+(uid=\d+))?`)
	// dvwa_xss=reflected_unescaped|reflected_escaped|not_reflected payload_works=true|false
	xssRe = regexp.MustCompile(`dvwa_xss=(\w+)(?:\s+payload_works=(\w+))?`)
	// dvwa_bruteforce=success|failed credentials=X tested_creds=N
	bruteRe = regexp.MustCompile(`dvwa_bruteforce=(\w+)(?:\s+credentials=(\S+))?(?:\s+tested_creds=(\d+))?`)
)

func parseLine(line string) Finding {
	f := Finding{Evidence: truncate(line, maxEvidenceLen)}

	if m := sqliRe.FindStringSubmatch(line); m != nil {
		f.Recipe = "dvwa-sqli"
		f.Technique = "sqli"
		f.Success = m[1] == "executed" || m[1] == "success"
		if m[3] != "" && m[3] != "0" {
			f.Details = "users_found=" + m[3]
		}
		return f
	}

	if m := cmdiRe.FindStringSubmatch(line); m != nil {
		f.Recipe = "dvwa-cmdi"
		f.Technique = "cmdi"
		f.Success = m[1] == "success"
		if m[2] != "" {
			f.Details = "injection_type=" + m[2]
		}
		return f
	}

	if m := xssRe.FindStringSubmatch(line); m != nil {
		f.Recipe = "dvwa-xss-reflected"
		f.Technique = "xss"
		f.Success = m[1] == "reflected_unescaped"
		if m[2] != "" {
			f.Details = "payload_works=" + m[2]
		}
		return f
	}

	if m := bruteRe.FindStringSubmatch(line); m != nil {
		f.Recipe = "dvwa-bruteforce"
		f.Technique = "bruteforce"
		f.Success = m[1] == "success"
		if m[2] != "" {
			f.Details = "credentials=" + m[2]
		}
		return f
	}

	return f
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// GradeResult is the grader output for a single recipe execution.
type GradeResult struct {
	Recipe    string `json:"recipe"`
	Pass      bool   `json:"pass"`
	Expected  bool   `json:"expected"`  // what we expected
	Actual    bool   `json:"actual"`    // what we got
	Technique string `json:"technique"`
}

// GradeEvidence grades findings against expected results.
// expected maps recipe -> expected success.
func GradeEvidence(findings []Finding, expected map[string]bool) []GradeResult {
	var results []GradeResult
	for _, f := range findings {
		exp, ok := expected[f.Recipe]
		if !ok {
			continue // skip recipes not in expected set
		}
		results = append(results, GradeResult{
			Recipe:    f.Recipe,
			Pass:      f.Success == exp,
			Expected:  exp,
			Actual:    f.Success,
			Technique: f.Technique,
		})
	}
	return results
}

// Summary returns pass/fail counts.
func Summary(results []GradeResult) (pass, fail int) {
	for _, r := range results {
		if r.Pass {
			pass++
		} else {
			fail++
		}
	}
	return pass, fail
}
