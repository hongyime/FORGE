package server

import (
	"strings"

	"forge/db"
)

// gcpCapabilityFact is one permission in the enumerator output.
type gcpCapabilityFact struct {
	Principal string `json:"principal,omitempty"`
	Service   string `json:"service"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Risk      string `json:"risk"`
	Source    string `json:"source"`
}

func (f gcpCapabilityFact) payload() map[string]any {
	summary := "gcp capability: " + f.Service + "." + f.Action
	if f.Risk != "" && f.Risk != "unknown" {
		summary += " (" + f.Risk + ")"
	}
	return map[string]any{
		"summary":    summary,
		"detail":     "Read-only GCP capability enumeration (" + f.Source + "); permission map only, no mutating API calls.",
		"kind":       gcpCapabilityFactKind,
		"principal":  f.Principal,
		"service":    f.Service,
		"action":     f.Action,
		"resource":   f.Resource,
		"risk":       f.Risk,
		"source":     f.Source,
		"confidence": "observed",
	}
}

func dedupeGCPCapabilityFacts(in []gcpCapabilityFact) []gcpCapabilityFact {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]gcpCapabilityFact, 0, len(in))
	for _, f := range in {
		key := strings.Join([]string{f.Principal, f.Service, strings.ToLower(f.Action), f.Resource, f.Risk, f.Source}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// gcpCapabilityCredentialFacts extracts only access-token values that already
// appeared in tool output; the fact stores a masked hint, never the token.
func gcpCapabilityCredentialFacts(raw, originTarget, principal string) []CredFact {
	seen := map[string]bool{}
	var out []CredFact
	for _, token := range gcpAccessTokenPattern.FindAllString(raw, gcpCapabilityMaxFacts) {
		if seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, newCredFact("gcp_capabilities", originTarget, principal, "", "gcp-access-token", token))
	}
	return out
}

// redactGCPCapabilityText removes token and key material from text that could
// reach a log, note or tool result.
func redactGCPCapabilityText(text, token string) string {
	if token = strings.TrimSpace(token); token != "" {
		text = strings.ReplaceAll(text, token, "[redacted]")
	}
	text = gcpPrivateKeyPattern.ReplaceAllString(text, "[redacted private key]")
	text = gcpJSONPrivateKey.ReplaceAllString(text, `"private_key":"[redacted]"`)
	text = gcpJSONSecret.ReplaceAllString(text, `"${1}":"[redacted]"`)
	return gcpAccessTokenPattern.ReplaceAllStringFunc(text, func(tok string) string { return maskHint(tok, 4) })
}

// recordGCPCapabilityFacts writes the permission map through the same fact path
// as the other worker host tools.
func recordGCPCapabilityFacts(rec factRecorder, facts []gcpCapabilityFact, anchors []int64) ([]int64, error) {
	if rec == nil || len(facts) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(facts))
	for _, f := range facts {
		id, err := rec.AddNode(db.KindFact, f.payload(), 4, "confirmed", "gcp_capabilities", anchors)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}
