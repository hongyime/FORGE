package rules

import "strings"

// goalClasses is the ordered keyword classifier behind ClassifyGoal. Exploit
// terms come first so a goal that mixes "scan" with an exploitation verb never
// inherits the read-only recon branch.
var goalClasses = []struct {
	name  string
	words []string
}{
	{"exploit", []string{
		"exploit", "remote code", "rce", "sql injection", "sqli", "xss", "ssrf",
		"privilege escalation", "privesc", "credential dump", "password dump", "takeover",
	}},
	{"fingerprint", []string{
		"fingerprint", "banner", "technology stack", "tech stack", "web technology",
		"identify technology", "version detection",
	}},
	{"recon", []string{
		"recon", "reconnaissance", "enumerat", "discover", "subdomain", "dns",
		"asset mapping", "attack surface", "port scan", "port-scan", "scanning",
	}},
}

// ClassifyGoal maps a free-form task goal to the goal_type token rules match on.
// It is deliberately a small, documented keyword classifier: deterministic,
// dependency-free, and conservative (unknown goals classify as "generic" and
// therefore never inherit a deterministic rule).
func ClassifyGoal(goal string) string {
	g := strings.ToLower(goal)
	for _, c := range goalClasses {
		for _, w := range c.words {
			if strings.Contains(g, w) {
				return c.name
			}
		}
	}
	return "generic"
}
