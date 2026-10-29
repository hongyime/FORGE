package server

import (
	"strings"

	"forge/db"
)

// azureCapabilityFact is one Azure permission or Entra identity observation.
// Identity facts use Service "entra-id"; permission facts use the ARM resource
// provider or "graph".
type azureCapabilityFact struct {
	Principal string `json:"principal,omitempty"`
	Service   string `json:"service"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Risk      string `json:"risk"`
	Source    string `json:"source"`
}

func (f azureCapabilityFact) payload() map[string]any {
	summary := "azure capability: " + f.Service + "/" + f.Action
	if f.Risk != "" && f.Risk != "unknown" {
		summary += " (" + f.Risk + ")"
	}
	return map[string]any{
		"summary":    summary,
		"detail":     "Read-only Azure capability enumeration (" + f.Source + "); permission and identity map only, no mutating API calls.",
		"kind":       azureCapabilityFactKind,
		"principal":  f.Principal,
		"service":    f.Service,
		"action":     f.Action,
		"resource":   f.Resource,
		"risk":       f.Risk,
		"source":     f.Source,
		"confidence": "observed",
	}
}

func dedupeAzureCapabilityFacts(in []azureCapabilityFact) []azureCapabilityFact {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]azureCapabilityFact, 0, len(in))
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

// recordAzureCapabilityFacts writes the permission/identity map through the same
// fact path as the other worker host tools.
func recordAzureCapabilityFacts(rec factRecorder, facts []azureCapabilityFact, anchors []int64) ([]int64, error) {
	if rec == nil || len(facts) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(facts))
	for _, f := range facts {
		id, err := rec.AddNode(db.KindFact, f.payload(), 4, "confirmed", "azure_capabilities", anchors)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}
