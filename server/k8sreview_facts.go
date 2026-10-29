package server

import (
	"strings"

	"forge/db"
)

// k8sCapabilityFact is one RBAC grant or kube-hunter finding. Subject/verb/
// resource/namespace/risk mirror the cloud capability facts so the exploration
// graph needs no new node kind.
type k8sCapabilityFact struct {
	Subject       string `json:"subject,omitempty"`
	Verb          string `json:"verb"`
	Resource      string `json:"resource"`
	Namespace     string `json:"namespace,omitempty"`
	Risk          string `json:"risk"`
	Source        string `json:"source"`
	Finding       string `json:"finding,omitempty"`
	ResourceNames string `json:"resource_names,omitempty"`
}

func (f k8sCapabilityFact) payload() map[string]any {
	summary := "k8s capability: " + f.Verb + " " + f.Resource
	if f.Risk != "" && f.Risk != "unknown" {
		summary += " (" + f.Risk + ")"
	}
	return map[string]any{
		"summary":        summary,
		"detail":         "Read-only Kubernetes RBAC/hunter review (" + f.Source + "); permission map only, no mutating API calls.",
		"kind":           k8sReviewFactKind,
		"subject":        f.Subject,
		"verb":           f.Verb,
		"resource":       f.Resource,
		"namespace":      f.Namespace,
		"risk":           f.Risk,
		"source":         f.Source,
		"finding":        f.Finding,
		"resource_names": f.ResourceNames,
		"confidence":     "observed",
	}
}

func dedupeK8sCapabilityFacts(in []k8sCapabilityFact) []k8sCapabilityFact {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]k8sCapabilityFact, 0, len(in))
	for _, f := range in {
		key := strings.Join([]string{
			f.Subject, strings.ToLower(f.Verb), f.Resource, f.Namespace,
			f.Risk, f.Source, f.Finding, f.ResourceNames,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// k8sCredentialFacts extracts only token values that already appeared in tool
// output; the fact stores a masked hint, never the token.
func k8sCredentialFacts(raw, originTarget, subject string) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []CredFact
	for _, token := range k8sTokenPattern.FindAllString(raw, 16) {
		if seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, newCredFact("k8s_review", originTarget, subject, "", "k8s-token", token))
	}
	return out
}

// recordK8sCapabilityFacts writes the permission map through the shared fact
// path used by the AWS and GCP adapters.
func recordK8sCapabilityFacts(rec factRecorder, facts []k8sCapabilityFact, anchors []int64) ([]int64, error) {
	if rec == nil || len(facts) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(facts))
	for _, f := range facts {
		id, err := rec.AddNode(db.KindFact, f.payload(), 4, "confirmed", "k8s_review", anchors)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}
