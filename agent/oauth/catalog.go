package oauth

import (
	"sort"
	"strings"
	"sync"
)

// CatalogProfile is the non-secret profile metadata used for deterministic role
// selection. It intentionally excludes endpoints, keys, token bundles, and env.
type CatalogProfile struct {
	ID       int64
	Model    string
	Priority int
	Ready    bool
}

// RoleBudget is the fixed per-round budget for an orchestration role.
type RoleBudget struct {
	MaxTokens       int
	ThinkingType    string
	ReasoningEffort string
}

// Catalog caches discovered model capabilities. Discovery is local model-name
// classification only; it never calls a provider or reads credentials.
type Catalog struct {
	mu       sync.RWMutex
	profiles []catalogModel
}

type catalogModel struct {
	CatalogProfile
	tier int
}

func NewCatalog() *Catalog { return &Catalog{} }

// Refresh replaces the cache from currently eligible profiles. The stable sort
// makes selection independent of database row order.
func (c *Catalog) Refresh(profiles []CatalogProfile) {
	models := make([]catalogModel, 0, len(profiles))
	for _, p := range profiles {
		if p.ID > 0 && p.Ready && strings.TrimSpace(p.Model) != "" {
			models = append(models, catalogModel{CatalogProfile: p, tier: modelTier(p.Model)})
		}
	}
	sort.Slice(models, func(i, j int) bool {
		if models[i].ID != models[j].ID {
			return models[i].ID < models[j].ID
		}
		return models[i].Model < models[j].Model
	})
	c.mu.Lock()
	c.profiles = models
	c.mu.Unlock()
}

// Invalidate drops the cached discovery result. The next Refresh supplies a
// complete replacement, so profile changes cannot retain stale capabilities.
func (c *Catalog) Invalidate() {
	c.mu.Lock()
	c.profiles = nil
	c.mu.Unlock()
}

// BudgetForRole returns fixed output and reasoning policy for task roles.
func BudgetForRole(role string) (RoleBudget, bool) {
	switch role {
	case "planner", "goals":
		return RoleBudget{MaxTokens: 16384, ThinkingType: "enabled", ReasoningEffort: "high"}, true
	case "worker":
		return RoleBudget{MaxTokens: 8192, ThinkingType: "disabled", ReasoningEffort: "low"}, true
	case "verifier":
		return RoleBudget{MaxTokens: 4096, ThinkingType: "enabled", ReasoningEffort: "medium"}, true
	default:
		return RoleBudget{}, false
	}
}

// Select picks the best currently-ready model for a role. The scoring is fully
// local and stable: capability tier first, then configured pool priority, then ID.
func (c *Catalog) Select(role string) (CatalogProfile, RoleBudget, bool) {
	budget, ok := BudgetForRole(role)
	if !ok {
		return CatalogProfile{}, RoleBudget{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.profiles) == 0 {
		return CatalogProfile{}, RoleBudget{}, false
	}
	best := c.profiles[0]
	for _, candidate := range c.profiles[1:] {
		if betterForRole(role, candidate, best) {
			best = candidate
		}
	}
	return best.CatalogProfile, budget, true
}

func betterForRole(role string, candidate, current catalogModel) bool {
	candidateScore, currentScore := roleScore(role, candidate.tier), roleScore(role, current.tier)
	if candidateScore != currentScore {
		return candidateScore > currentScore
	}
	if candidate.Priority != current.Priority {
		return candidate.Priority > current.Priority
	}
	return candidate.ID < current.ID
}

func roleScore(role string, tier int) int {
	switch role {
	case "planner", "goals":
		return tier
	case "worker":
		return 10 - tier
	case "verifier":
		if tier == 3 {
			return 10
		}
		if tier < 3 {
			return tier
		}
		return 6 - tier
	default:
		return 0
	}
}

func modelTier(model string) int {
	name := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(name, "opus"), strings.Contains(name, "ultra"):
		return 4
	case strings.Contains(name, "terra"), strings.Contains(name, "sol"), strings.Contains(name, "sonnet"), strings.Contains(name, "-pro"), strings.Contains(name, " o3"):
		return 3
	case strings.Contains(name, "luna"), strings.Contains(name, "mini"), strings.Contains(name, "flash"), strings.Contains(name, "haiku"), strings.Contains(name, "lite"):
		return 1
	default:
		return 2
	}
}
