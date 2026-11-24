// Package agent provides MITRE ATT&CK technique mapping for recipes.
//
// This file maps recipe IDs to MITRE ATT&CK technique IDs based on
// goal_type, asset_type, and recipe content analysis.
package agent

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed mitre_technique_map.json
var mitreMappingJSON []byte

// MITRETechnique represents a MITRE ATT&CK technique.
type MITRETechnique struct {
	ID          string `json:"technique_id"`
	Name        string `json:"name"`
	Tactic      string `json:"tactic"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
}

// RecipeMapping maps a recipe ID to MITRE techniques.
type RecipeMapping struct {
	RecipeID   string   `json:"recipe_id"`
	Techniques []string `json:"techniques"`
	Tactic     string   `json:"tactic"`
	Confidence string   `json:"confidence"` // high, medium, low
	Source     string   `json:"source"`     // explicit, inferred, auto
}

// MITREMapper provides recipe-to-technique mapping.
type MITREMapper struct {
	techniques map[string]MITRETechnique
	mappings   map[string]RecipeMapping
}

// NewMITREMapper loads the technique map.
func NewMITREMapper() (*MITREMapper, error) {
	m := &MITREMapper{
		techniques: make(map[string]MITRETechnique),
		mappings:   make(map[string]RecipeMapping),
	}

	// Load mappings from embedded JSON
	var mappings []RecipeMapping
	if err := json.Unmarshal(mitreMappingJSON, &mappings); err != nil {
		return nil, fmt.Errorf("mitre: unmarshal mappings: %w", err)
	}

	for _, mapping := range mappings {
		m.mappings[mapping.RecipeID] = mapping
	}

	return m, nil
}

// Lookup finds MITRE techniques for a recipe ID.
func (m *MITREMapper) Lookup(recipeID string) []string {
	mapping, ok := m.mappings[recipeID]
	if !ok {
		// Auto-discovered LOLBins may arrive before their hand-curated mapping.
		// Keep them searchable under the conservative parent technique until a
		// more specific mapping is added.
		if strings.HasPrefix(strings.ToLower(recipeID), "lolbin-") {
			return []string{"T1218"}
		}
		return nil
	}
	return mapping.Techniques
}

// Tactic returns the primary tactic for a recipe.
func (m *MITREMapper) Tactic(recipeID string) string {
	mapping, ok := m.mappings[recipeID]
	if !ok {
		return ""
	}
	return mapping.Tactic
}

// RecipesForTechnique returns mappings that declare technique, ordered by recipe ID.
func (m *MITREMapper) RecipesForTechnique(technique string) []RecipeMapping {
	var out []RecipeMapping
	for _, mapping := range m.mappings {
		for _, candidate := range mapping.Techniques {
			if candidate == technique {
				mapping.Techniques = append([]string(nil), mapping.Techniques...)
				out = append(out, mapping)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecipeID < out[j].RecipeID })
	return out
}

// MappingCount reports the number of mapped recipes.
func (m *MITREMapper) MappingCount() int { return len(m.mappings) }

// Coverage returns overall MITRE coverage statistics.
func (m *MITREMapper) Coverage() (mapped, total int, byTactic map[string]int) {
	byTactic = make(map[string]int)
	seen := make(map[string]bool)

	for _, mapping := range m.mappings {
		for _, t := range mapping.Techniques {
			if !seen[t] {
				seen[t] = true
				mapped++
			}
		}
		byTactic[mapping.Tactic]++
	}

	return mapped, 706, byTactic // 706 techniques in MITRE ATT&CK
}

// InferTechnique attempts to infer MITRE technique from recipe metadata.
func InferTechnique(recipeID, goalType, assetType string, priorState []string) []string {
	var techniques []string

	// Goal type to technique mapping
	goalTechniques := map[string][]string{
		"recon":      {"T1595", "T1590", "T1589"}, // Active Scanning, Gather Victim Info
		"enum":       {"T1046", "T1087", "T1018"}, // Network Service Scanning, Account Discovery
		"exploit":    {"T1190", "T1133", "T1078"}, // Exploit Public App, External Remote Services
		"post":       {"T1059", "T1021"},          // Command and Scripting Interpreter
		"privesc":    {"T1548", "T1068"},          // Abuse Elevation Control, Exploit for Client Execution
		"credential": {"T1003", "T1558"},          // OS Credential Dumping, Steal or Forge Kerberos Tickets
		"lateral":    {"T1021", "T1563"},          // Remote Services, Remote Service Session Hijacking
		"exfil":      {"T1041", "T1048"},          // Exfiltration Over C2 Channel, Exfiltration Over Alternative Protocol
		"persist":    {"T1053", "T1547"},          // Scheduled Task/Job, Boot or Logon Autostart Execution
		"evasion":    {"T1562", "T1070"},          // Impair Defenses, Indicator Removal
		"c2":         {"T1071", "T1090"},          // Application Layer Protocol, Proxy
	}

	for gt, techs := range goalTechniques {
		if strings.Contains(strings.ToLower(goalType), gt) {
			techniques = append(techniques, techs...)
		}
	}

	// Prior state to technique mapping
	for _, state := range priorState {
		switch {
		case strings.Contains(state, "os-linux"):
			techniques = append(techniques, "T1059.004") // Bash
		case strings.Contains(state, "os-windows"):
			techniques = append(techniques, "T1059.001", "T1059.003") // PowerShell, CMD
		case strings.Contains(state, "foothold"):
			techniques = append(techniques, "T1505") // Server Software Component
		case strings.Contains(state, "domain"):
			techniques = append(techniques, "T1558", "T1003") // Kerberos, Credential Dumping
		case strings.Contains(state, "container"):
			techniques = append(techniques, "T1610") // Container escape
		case strings.Contains(state, "cloud"):
			techniques = append(techniques, "T1552.005", "T1078.004") // Cloud Instance Metadata, Cloud Accounts
		}
	}

	// Remove duplicates
	seen := make(map[string]bool)
	var unique []string
	for _, t := range techniques {
		if !seen[t] {
			seen[t] = true
			unique = append(unique, t)
		}
	}

	sort.Strings(unique)
	return unique
}

// GenerateMapping creates a recipe mapping from metadata.
func GenerateMapping(recipeID, goalType, assetType string, priorState []string) RecipeMapping {
	techniques := InferTechnique(recipeID, goalType, assetType, priorState)

	tactic := "unknown"
	for _, t := range techniques {
		if strings.HasPrefix(t, "T159") {
			tactic = "reconnaissance"
		} else if strings.HasPrefix(t, "T104") || strings.HasPrefix(t, "T105") {
			tactic = "execution"
		} else if strings.HasPrefix(t, "T1548") || strings.HasPrefix(t, "T1068") {
			tactic = "privilege-escalation"
		} else if strings.HasPrefix(t, "T1003") || strings.HasPrefix(t, "T155") {
			tactic = "credential-access"
		} else if strings.HasPrefix(t, "T1021") || strings.HasPrefix(t, "T1563") {
			tactic = "lateral-movement"
		}
		break
	}

	confidence := "low"
	if len(techniques) > 0 {
		confidence = "medium"
	}

	return RecipeMapping{
		RecipeID:   recipeID,
		Techniques: techniques,
		Tactic:     tactic,
		Confidence: confidence,
		Source:     "inferred",
	}
}
