package server

import (
	"strings"

	"forge/agent"
	"forge/agent/creds"
	"forge/db"
)

// ingestDiscoveredProfiles turns discovered API keys into usable LLM profiles.
// It only handles providers that speak an LLM wire format, consumes each vault
// handle once, and never logs or returns the raw value.
func (s *Server) ingestDiscoveredProfiles(rep *creds.Report) []string {
	if rep == nil || s.credsVault == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	pg := s.m.PG()
	existing, _ := pg.ListProfiles()
	names := make(map[string]bool, len(existing))
	active := false
	for _, p := range existing {
		names[p.Name] = true
		if p.IsDefault {
			active = true
		}
	}
	var created []string
	for _, f := range rep.Findings {
		if f.ValueHash == "" || f.Provider == "" || names["discovered-"+strings.ToLower(f.Provider)+"-"+shortHash(f.ValueHash)] {
			continue
		}
		format, ok := llmFormatForProvider(f.Provider)
		switch strings.ToLower(strings.TrimSpace(f.Provider)) {
		case "deepseek", "openrouter", "groq", "xai":
			format, ok = "openai", true
		}
		if !ok {
			continue
		}
		raw, ok := s.credsVault.Peek(f.ValueHash)
		if !ok {
			continue
		}
		vendor := agent.DetectKeyVendor(raw)
		name := "discovered-" + strings.ToLower(f.Provider) + "-" + shortHash(f.ValueHash)
		model := vendor.Model
		if model == "" {
			if format == "anthropic" {
				model = "claude-opus-4-8"
			} else {
				model = "gpt-4o"
			}
		}
		id, err := pg.SaveProfile(&db.LLMProfile{
			Name:      name,
			Format:    format,
			Model:     model,
			BaseURL:   vendor.BaseURL,
			APIKey:    raw,
			Streaming: true,
		})
		if err != nil {
			continue
		}
		names[name] = true
		created = append(created, name)
		if !active {
			if err := pg.SetActiveProfile(id); err == nil {
				active = true
			}
		}
	}
	if len(created) > 0 {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	return created
}

func shortHash(hash string) string {
	if len(hash) <= 8 {
		return hash
	}
	return hash[:8]
}
