package server

import (
	"encoding/json"

	actool "forge/internal/norma/tool"
)

// cloudCapabilityProviders is the additive seam for per-provider capability
// tools. Each provider package registers a factory from its own init() so the
// GCP/Azure/K8s adapters never have to edit this file or each other.
//
// A factory receives the server because capability tools write task facts and
// read settings through it. Registration order is irrelevant; tool names must
// stay unique across providers (see cloudCapabilityTools).
var cloudCapabilityProviders []func(*Server) []actool.CoreTool

// cloudCapabilityDefaultAgents mirrors the AWS adapter: capability tools write
// task facts and must never become globally bound.
var cloudCapabilityDefaultAgents = []string{"worker"}

// registerCloudCapabilityProvider adds one provider factory. It is safe to call
// from package init() (the registry is only read after wiring starts).
func registerCloudCapabilityProvider(f func(*Server) []actool.CoreTool) {
	if f == nil {
		return
	}
	cloudCapabilityProviders = append(cloudCapabilityProviders, f)
}

// cloudCapabilityTools returns every registered provider's tools. Duplicate
// names are dropped deterministically so one provider cannot shadow another.
func cloudCapabilityTools(s *Server) []actool.CoreTool {
	var out []actool.CoreTool
	seen := map[string]bool{}
	for _, provider := range cloudCapabilityProviders {
		for _, t := range provider(s) {
			if t.Name() == "" || seen[t.Name()] {
				continue
			}
			seen[t.Name()] = true
			out = append(out, t)
		}
	}
	return out
}

// seedCloudCapabilityTools seeds every registered provider tool, worker-bound,
// through the same idempotent SeedTool path as the other host tools.
func (s *Server) seedCloudCapabilityTools() error {
	for _, t := range cloudCapabilityTools(s) {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(cloudCapabilityDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

func init() {
	// Ticket 15's AWS adapter and ticket 17's GCP adapter register here; tickets
	// 18/19 add their own init() calls without touching shared wiring.
	registerCloudCapabilityProvider((*Server).awsCapabilityTools)
	registerCloudCapabilityProvider((*Server).gcpCapabilityTools)
}
