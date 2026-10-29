package server

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// gcpAccessTokenPattern matches short-lived OAuth access tokens. The value is
// only ever masked into a hint; it is never stored or returned in full.
var gcpAccessTokenPattern = regexp.MustCompile(`\bya29\.[0-9A-Za-z._-]{10,}`)

// gcpPrivateKeyPattern matches a PEM block in case a tool echoes a key file.
var gcpPrivateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)

// gcpJSONSecretPatterns scrub secret-bearing JSON fields from any text that
// could reach a note or error message.
var (
	gcpJSONPrivateKey = regexp.MustCompile(`"private_key"\s*:\s*"[^"]*"`)
	gcpJSONSecret     = regexp.MustCompile(`"(access_token|id_token|refresh_token|client_secret|private_key_id)"\s*:\s*"[^"]*"`)
)

// gcpPermissionTokenPattern is the plain-text fallback: service.resource.verb.
var gcpPermissionTokenPattern = regexp.MustCompile(`\b([a-z][a-z0-9-]{1,24})\.([A-Za-z][A-Za-z0-9]*\.[A-Za-z][A-Za-z0-9]{1,63})\b`)

// gcpPermissionDeny keeps hostnames and URLs out of the fallback.
var gcpPermissionDeny = map[string]bool{
	"http": true, "https": true, "www": true, "googleapis": true,
	"gstatic": true, "github": true, "example": true, "cloud": true,
}

// parseGCPCapabilityFacts parses stdout plus optional loot documents. Malformed
// or partial JSON degrades to no facts; it never panics.
func parseGCPCapabilityFacts(stdout string, loot [][]byte, source string) []gcpCapabilityFact {
	var out []gcpCapabilityFact
	if strings.TrimSpace(stdout) != "" {
		out = append(out, parseGCPCapabilityDocument([]byte(stdout), source)...)
	}
	for _, doc := range loot {
		out = append(out, parseGCPCapabilityDocument(doc, source)...)
		if len(out) >= gcpCapabilityMaxFacts {
			break
		}
	}
	return out
}

func parseGCPCapabilityDocument(data []byte, source string) []gcpCapabilityFact {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if !json.Valid([]byte(trimmed)) {
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return nil
		}
		return textGCPCapabilityFacts(trimmed, source)
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil
	}
	var out []gcpCapabilityFact
	collectGCPCapabilityNode(doc, source, 0, &out)
	return out
}

func collectGCPCapabilityNode(node any, source string, depth int, out *[]gcpCapabilityFact) {
	if depth > 8 || len(*out) >= gcpCapabilityMaxFacts {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if collectGCPPEASObject(v, source, out) {
			return
		}
		if collectGenericGCPObject(v, source, out) {
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectGCPCapabilityNode(v[k], source, depth+1, out)
			if len(*out) >= gcpCapabilityMaxFacts {
				return
			}
		}
	case []any:
		for _, child := range v {
			collectGCPCapabilityNode(child, source, depth+1, out)
			if len(*out) >= gcpCapabilityMaxFacts {
				return
			}
		}
	}
}

// collectGCPPEASObject handles one GCPPEAS result element (principal,
// permissions, permissions_cat, resources). Denied permissions are not grants.
func collectGCPPEASObject(m map[string]any, source string, out *[]gcpCapabilityFact) bool {
	perms := stringList(m["permissions"])
	if len(perms) == 0 {
		return false
	}
	principal := gcpPrincipalFrom(m["principal"])
	resource := "*"
	if resources := stringList(m["resources"]); len(resources) > 0 {
		resource = truncateAWSCapabilityValue(resources[0])
	}
	risks := awsRiskByAction(m["permissions_cat"])
	for _, perm := range perms {
		if strings.HasPrefix(strings.TrimSpace(perm), "-") {
			continue
		}
		service, action, ok := splitGCPPermission(perm)
		if !ok {
			continue
		}
		addGCPCapabilityFact(out, gcpCapabilityFact{
			Principal: principal,
			Service:   service,
			Action:    action,
			Resource:  resource,
			Risk:      risks[strings.ToLower(perm)],
			Source:    source,
		})
	}
	return true
}

// collectGenericGCPObject handles CloudFox JSON artifacts and flat
// permission/action rows.
func collectGenericGCPObject(m map[string]any, source string, out *[]gcpCapabilityFact) bool {
	perm := fieldString(m, "permission")
	if perm == "" {
		perm = fieldString(m, "action")
	}
	if perm == "" {
		return false
	}
	if effect := strings.ToLower(fieldString(m, "effect")); effect == "deny" {
		return true
	}
	service, action, ok := splitGCPPermission(perm)
	if !ok {
		return true
	}
	resource := fieldString(m, "resource")
	if resource == "" {
		resource = fieldString(m, "name")
	}
	if resource == "" {
		resource = "*"
	}
	addGCPCapabilityFact(out, gcpCapabilityFact{
		Principal: gcpPrincipalFrom(m),
		Service:   service,
		Action:    action,
		Resource:  truncateAWSCapabilityValue(resource),
		Risk:      normalizeGCPRisk(fieldString(m, "risk") + fieldString(m, "severity")),
		Source:    source,
	})
	return true
}

// textGCPCapabilityFacts is the bounded plain-text fallback.
func textGCPCapabilityFacts(text, source string) []gcpCapabilityFact {
	var out []gcpCapabilityFact
	for _, match := range gcpPermissionTokenPattern.FindAllStringSubmatch(text, gcpCapabilityMaxFacts) {
		if len(match) != 3 {
			continue
		}
		service := strings.ToLower(match[1])
		action := match[2]
		if gcpPermissionDeny[service] || strings.Contains(strings.ToLower(action), "googleapis") {
			continue
		}
		addGCPCapabilityFact(&out, gcpCapabilityFact{
			Service:  service,
			Action:   action,
			Resource: "*",
			Risk:     "unknown",
			Source:   source,
		})
		if len(out) >= gcpCapabilityMaxFacts {
			break
		}
	}
	return out
}

func addGCPCapabilityFact(out *[]gcpCapabilityFact, f gcpCapabilityFact) {
	if f.Service == "" || f.Action == "" || len(*out) >= gcpCapabilityMaxFacts {
		return
	}
	f.Service = strings.ToLower(strings.TrimSpace(f.Service))
	f.Action = strings.TrimSpace(f.Action)
	f.Risk = normalizeGCPRisk(f.Risk)
	if f.Resource == "" {
		f.Resource = "*"
	}
	*out = append(*out, f)
}

func splitGCPPermission(perm string) (string, string, bool) {
	perm = strings.TrimSpace(perm)
	service, action, ok := strings.Cut(perm, ".")
	if !ok || service == "" || action == "" || !strings.Contains(action, ".") {
		return "", "", false
	}
	return strings.ToLower(service), action, true
}

func normalizeGCPRisk(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(risk))
	}
	return "unknown"
}

func gcpPrincipalFrom(raw any) string {
	if m, ok := raw.(map[string]any); ok {
		for _, key := range []string{"email", "principal", "name", "id", "unique_id", "account_id", "arn"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return truncateAWSCapabilityValue(s)
			}
		}
	}
	return ""
}
