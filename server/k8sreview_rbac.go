package server

import (
	"strings"
)

// parseKubectlCanIFacts parses `kubectl auth can-i --list` rows. A row that
// does not split into the four tabwriter columns is skipped, never guessed.
func parseKubectlCanIFacts(stdout, subject, namespace string) []k8sCapabilityFact {
	who := strings.TrimSpace(subject)
	if who == "" {
		who = "current-identity"
	}
	var out []k8sCapabilityFact
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Resources") && strings.Contains(trimmed, "Verbs") {
			continue
		}
		cols := k8sCanIColumn.Split(trimmed, 4)
		if len(cols) < 4 {
			continue
		}
		resources := k8sListField(cols[0])
		urls := k8sListField(cols[1])
		names := k8sListField(cols[2])
		verbs := k8sListField(cols[3])
		if len(verbs) == 0 {
			continue
		}
		if len(resources) == 0 {
			for _, u := range urls {
				resources = append(resources, "non-resource:"+u)
			}
		}
		for _, resource := range resources {
			for _, verb := range verbs {
				out = append(out, k8sCapabilityFact{
					Subject:       who,
					Verb:          strings.ToLower(verb),
					Resource:      truncateK8sValue(redactK8sText(resource)),
					Namespace:     namespace,
					Risk:          k8sVerbRisk(verb, resource),
					Source:        "kubectl-can-i",
					ResourceNames: truncateK8sValue(strings.Join(names, ",")),
				})
				if len(out) >= k8sReviewMaxFacts {
					return out
				}
			}
		}
	}
	return out
}

// k8sListField strips the brackets kubectl prints around a column value and
// splits comma/space separated entries. "[]" is the empty list.
func k8sListField(field string) []string {
	field = strings.TrimSpace(field)
	if field == "" || field == "[]" {
		return nil
	}
	if strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]") {
		field = strings.TrimSuffix(strings.TrimPrefix(field, "["), "]")
	}
	parts := strings.FieldsFunc(field, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeK8sRisk(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "warning", "moderate":
		return "medium"
	case "low", "info", "informational":
		return "low"
	}
	return "unknown"
}

func k8sVerbRisk(verb, resource string) string {
	v := strings.ToLower(strings.TrimSpace(verb))
	r := strings.ToLower(strings.TrimSpace(resource))
	switch v {
	case "*", "impersonate", "escalate", "bind", "approve", "sign":
		return "critical"
	}
	write := k8sWriteVerb(v)
	sensitive := k8sSensitiveResource(r)
	if write && sensitive {
		return "critical"
	}
	if write || v == "proxy" {
		return "high"
	}
	if k8sReadVerb(v) && sensitive {
		return "high"
	}
	if k8sReadVerb(v) {
		return "low"
	}
	return "unknown"
}

func k8sWriteVerb(v string) bool {
	switch v {
	case "create", "update", "patch", "delete", "deletecollection", "replace":
		return true
	}
	return false
}

func k8sReadVerb(v string) bool {
	switch v {
	case "get", "list", "watch":
		return true
	}
	return false
}

func k8sSensitiveResource(r string) bool {
	for _, needle := range []string{
		"secret", "serviceaccount", "token", "role", "webhook", "daemonset",
		"cronjob", "pods/exec", "pods/attach", "pods/portforward", "node",
		"certificate", "persistentvolume", "clusterrole",
	} {
		if strings.Contains(r, needle) {
			return true
		}
	}
	return false
}

// redactK8sText removes token and key material from text that could reach a
// note, log or tool result.
func redactK8sText(text string) string {
	text = k8sBearerPattern.ReplaceAllString(text, "${1}[redacted]")
	text = k8sJSONSecretPattern.ReplaceAllString(text, `"${1}":"[redacted]"`)
	text = k8sPEMPattern.ReplaceAllString(text, "[redacted private key]")
	return k8sTokenPattern.ReplaceAllStringFunc(text, func(tok string) string { return maskHint(tok, 4) })
}

func truncateK8sValue(s string) string {
	const limit = 256
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}
