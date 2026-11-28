package report

import (
	"regexp"
	"strconv"
	"strings"
)

// The masking invariant: a rendered report may show a secret's length and a
// bounded prefix/suffix, never the full value. The same rule as agent/creds.
var (
	secretAssignment = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|access[_-]?token|session[_-]?token|refresh[_-]?token|api[_-]?key|access[_-]?key|client[_-]?secret)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`)
	bearerToken      = regexp.MustCompile(`(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})`)
	awsAccessKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	urlUserInfo      = regexp.MustCompile(`://([^/\s:@]+):([^/\s@]+)@`)
)

// MaskSecrets removes raw credential values from text that will be rendered in
// a report. It is applied to every dynamic field by the generator and again at
// the render boundary, and it is idempotent.
func MaskSecrets(s string) string {
	s = secretAssignment.ReplaceAllStringFunc(s, func(match string) string {
		idx := secretAssignment.FindStringSubmatchIndex(match)
		if len(idx) < 8 {
			return match
		}
		value := match[idx[6]:idx[7]]
		if strings.Contains(value, "...") {
			return match
		}
		quoted := strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "'")
		if quoted && len(value) >= 2 {
			value = value[1 : len(value)-1]
		}
		masked := maskSecret(value)
		if quoted {
			masked = string(match[idx[6]]) + masked + string(match[idx[6]])
		}
		return match[:idx[6]] + masked + match[idx[7]:]
	})
	s = bearerToken.ReplaceAllStringFunc(s, func(match string) string {
		idx := bearerToken.FindStringSubmatchIndex(match)
		if len(idx) < 6 || strings.Contains(match[idx[4]:idx[5]], "...") {
			return match
		}
		return match[:idx[4]] + maskSecret(match[idx[4]:idx[5]]) + match[idx[5]:]
	})
	s = urlUserInfo.ReplaceAllStringFunc(s, func(match string) string {
		idx := urlUserInfo.FindStringSubmatchIndex(match)
		if len(idx) < 6 || strings.Contains(match[idx[4]:idx[5]], "...") {
			return match
		}
		return match[:idx[4]] + maskSecret(match[idx[4]:idx[5]]) + match[idx[5]:]
	})
	return awsAccessKey.ReplaceAllStringFunc(s, func(match string) string {
		if strings.Contains(match, "...") {
			return match
		}
		return maskSecret(match)
	})
}

func maskSecret(v string) string {
	n := len(v)
	switch {
	case n >= 12:
		return v[:4] + "..." + v[n-4:] + " (len=" + strconv.Itoa(n) + ")"
	case n > 2:
		return "..." + v[n-2:] + " (len=" + strconv.Itoa(n) + ")"
	default:
		return "... (len=" + strconv.Itoa(n) + ")"
	}
}

// ScrubSecrets is the generator-facing name for the same masking invariant.
func ScrubSecrets(s string) string { return MaskSecrets(s) }
