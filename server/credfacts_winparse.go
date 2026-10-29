package server

import "strings"

// Windows credential artifacts. The parser accepts the impacket secretsdump
// text form (SAM/LSA when online, NTDS.dit when offline) and the same colon
// format used for DCSync. Hash values are secrets: they are masked exactly like
// passwords and never returned.
const (
	blankLMHash = "aad3b435b51404eeaad3b435b51404ee"
	blankNTHash = "31d6cfe0d16ae931b73c59d7e0c089c0"
)

// ParseSecretsDump reads secretsdump output and returns one masked fact per
// non-empty hash or DPAPI secret.
func ParseSecretsDump(source, originTarget string, content []byte) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	sink := newCredFactSink()
	for _, raw := range strings.Split(limitCredInput(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "[*]") || strings.HasPrefix(line, "[+]") || strings.HasPrefix(line, "[-]") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(line), "DPAPI_SYSTEM:") {
			_, value, _ := strings.Cut(line, ":")
			sink.add(newCredFact(source, originTarget, "", "", "dpapi", strings.TrimSpace(value)))
			continue
		}
		if idx := strings.Index(line, "$DCC2$"); idx > 0 {
			owner := strings.TrimSuffix(strings.TrimSpace(line[:idx]), ":")
			domain, user := splitDomainUser(owner)
			sink.add(newCredFact(source, originTarget, user, domain, "dcc2", line[idx:]))
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		userField := strings.TrimSpace(fields[0])
		if userField == "" || strings.ContainsAny(userField, " \t") {
			continue
		}
		lm, nt := strings.TrimSpace(fields[2]), strings.TrimSpace(fields[3])
		if !isHashField(lm) || !isHashField(nt) {
			continue
		}
		domain, user := splitDomainUser(userField)
		if lm != blankLMHash && lm != "" {
			sink.add(newCredFact(source, originTarget, user, domain, "lm", lm))
		}
		if nt != blankNTHash && nt != "" {
			sink.add(newCredFact(source, originTarget, user, domain, "ntlm", nt))
		}
	}
	return sink.list()
}

// isHashField accepts the empty string or a 32-character hex LM/NT hash.
func isHashField(v string) bool {
	if v == "" {
		return true
	}
	if len(v) != 32 {
		return false
	}
	for _, r := range v {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// splitDomainUser accepts DOMAIN\user and DOMAIN/user (cached logons) forms.
func splitDomainUser(v string) (domain, user string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, `\/`); i > 0 {
		return strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])
	}
	return "", v
}
