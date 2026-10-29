package server

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

var (
	// k8sTokenPattern matches a Kubernetes service-account/OIDC JWT. The value
	// is only ever masked into a credential hint.
	k8sTokenPattern      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}`)
	k8sPEMPattern        = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	k8sBearerPattern     = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/-]{8,}=*`)
	k8sJSONSecretPattern = regexp.MustCompile(`(?i)"(token|access_token|id_token|refresh_token|client_secret|client-key-data|client-certificate-data|password)"\s*:\s*"[^"]*"`)
	// k8sCanIColumn separates the four tabwriter columns. A single space is
	// content (verbs and names are space-separated inside brackets).
	k8sCanIColumn = regexp.MustCompile(`\t+|[ ]{2,}`)
	// k8sHunterTextLine is the bounded plain-text fallback for kube-hunter.
	k8sHunterTextLine = regexp.MustCompile(`(?i)^\s*\[?(critical|high|medium|low)\]?[:\s-]+(.+)$`)
)

// parseKubeHunterFacts parses a JSON report, tolerating leading log lines, or
// falls back to severity-prefixed text lines. Malformed input yields no facts.
func parseKubeHunterFacts(stdout, target string) []k8sCapabilityFact {
	text := strings.TrimSpace(stdout)
	if text == "" {
		return nil
	}
	var out []k8sCapabilityFact
	if doc := firstJSONValue(text); doc != nil {
		collectKubeHunterValue(doc, target, 0, &out)
	}
	if len(out) == 0 {
		out = textKubeHunterFacts(text, target)
	}
	return out
}

// firstJSONValue returns the first decodable JSON value after any log prefix.
func firstJSONValue(text string) any {
	attempts := 0
	for i := 0; i < len(text) && attempts < 32; i++ {
		if text[i] != '{' && text[i] != '[' {
			continue
		}
		attempts++
		dec := json.NewDecoder(strings.NewReader(text[i:]))
		var v any
		if err := dec.Decode(&v); err == nil {
			return v
		}
	}
	return nil
}

func collectKubeHunterValue(node any, target string, depth int, out *[]k8sCapabilityFact) {
	if depth > 8 || len(*out) >= k8sReviewMaxFacts {
		return
	}
	switch v := node.(type) {
	case []any:
		for _, child := range v {
			collectKubeHunterValue(child, target, depth+1, out)
		}
	case map[string]any:
		if findings, ok := v["vulnerabilities"].([]any); ok {
			for _, child := range findings {
				collectKubeHunterValue(child, target, depth+1, out)
			}
			return
		}
		if isKubeHunterFinding(v) {
			addKubeHunterFinding(v, target, out)
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectKubeHunterValue(v[k], target, depth+1, out)
			if len(*out) >= k8sReviewMaxFacts {
				return
			}
		}
	}
}

func isKubeHunterFinding(m map[string]any) bool {
	return fieldString(m, "severity") != "" ||
		strings.HasPrefix(strings.ToUpper(fieldString(m, "id")), "KHV") ||
		(fieldString(m, "category") != "" && fieldString(m, "location") != "")
}

func addKubeHunterFinding(m map[string]any, target string, out *[]k8sCapabilityFact) {
	if len(*out) >= k8sReviewMaxFacts {
		return
	}
	id := fieldString(m, "id")
	if id == "" {
		id = fieldString(m, "vid")
	}
	category := fieldString(m, "category")
	resource := category
	if resource == "" {
		resource = id
	}
	if resource == "" {
		resource = "finding"
	}
	subject := fieldString(m, "location")
	if subject == "" {
		subject = target
	}
	*out = append(*out, k8sCapabilityFact{
		Subject:  truncateK8sValue(redactK8sText(subject)),
		Verb:     "reported",
		Resource: truncateK8sValue(redactK8sText(resource)),
		Risk:     normalizeK8sRisk(fieldString(m, "severity")),
		Source:   "kube-hunter",
		Finding:  truncateK8sValue(redactK8sText(id)),
	})
}

// textKubeHunterFacts is a minimal fallback: only lines that start with a
// severity token are treated as findings, so banners and logs are ignored.
func textKubeHunterFacts(text, target string) []k8sCapabilityFact {
	var out []k8sCapabilityFact
	for _, line := range strings.Split(text, "\n") {
		match := k8sHunterTextLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if len(match) != 3 {
			continue
		}
		resource := strings.TrimSpace(match[2])
		if resource == "" || strings.Contains(strings.ToLower(resource), "starting kube-hunter") {
			continue
		}
		out = append(out, k8sCapabilityFact{
			Subject:  target,
			Verb:     "reported",
			Resource: truncateK8sValue(redactK8sText(resource)),
			Risk:     normalizeK8sRisk(match[1]),
			Source:   "kube-hunter",
		})
		if len(out) >= k8sReviewMaxFacts {
			break
		}
	}
	return out
}
