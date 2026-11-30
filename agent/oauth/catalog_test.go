package oauth

import "testing"

func TestCatalogSelectsRolesDeterministically(t *testing.T) {
	catalog := NewCatalog()
	catalog.Refresh([]CatalogProfile{
		{ID: 30, Model: "gpt-5.6-terra", Priority: 1, Ready: true},
		{ID: 20, Model: "gpt-5.6-luna", Priority: 1, Ready: true},
		{ID: 10, Model: "claude-opus-5", Priority: 1, Ready: true},
		{ID: 40, Model: "gpt-5.6-sol", Priority: 99, Ready: false},
	})

	for _, tc := range []struct {
		role      string
		profileID int64
		maxTokens int
		thinking  string
		reasoning string
	}{
		{"planner", 10, 16384, "enabled", "high"},
		{"goals", 10, 16384, "enabled", "high"},
		{"worker", 20, 8192, "disabled", "low"},
		{"verifier", 30, 4096, "enabled", "medium"},
	} {
		t.Run(tc.role, func(t *testing.T) {
			got, budget, ok := catalog.Select(tc.role)
			if !ok {
				t.Fatal("no model selected")
			}
			if got.ID != tc.profileID {
				t.Fatalf("profile=%d, want %d", got.ID, tc.profileID)
			}
			if budget.MaxTokens != tc.maxTokens || budget.ThinkingType != tc.thinking || budget.ReasoningEffort != tc.reasoning {
				t.Fatalf("budget=%+v", budget)
			}
		})
	}
}

func TestCatalogInvalidationDropsCachedModels(t *testing.T) {
	catalog := NewCatalog()
	catalog.Refresh([]CatalogProfile{{ID: 1, Model: "gpt-5.6-luna", Ready: true}})
	if got, _, ok := catalog.Select("worker"); !ok || got.ID != 1 {
		t.Fatalf("before invalidation: profile=%+v ok=%v", got, ok)
	}
	catalog.Invalidate()
	if _, _, ok := catalog.Select("worker"); ok {
		t.Fatal("invalidated catalog retained a model")
	}
	catalog.Refresh([]CatalogProfile{{ID: 2, Model: "gpt-5.6-terra", Ready: true}})
	if got, _, ok := catalog.Select("worker"); !ok || got.ID != 2 {
		t.Fatalf("after refresh: profile=%+v ok=%v", got, ok)
	}
}

func TestCatalogFiltersAndBreaksTiesDeterministically(t *testing.T) {
	catalog := NewCatalog()
	catalog.Refresh([]CatalogProfile{
		{ID: 0, Model: "opus", Ready: true},
		{ID: 1, Model: " ", Ready: true},
		{ID: 2, Model: "opus", Ready: false},
		{ID: 8, Model: "model-z", Priority: 1, Ready: true},
		{ID: 7, Model: "model-a", Priority: 1, Ready: true},
		{ID: 9, Model: "model-b", Priority: 2, Ready: true},
	})
	if len(catalog.profiles) != 3 || catalog.profiles[0].ID != 7 || catalog.profiles[1].ID != 8 {
		t.Fatalf("filtered/sorted profiles = %#v", catalog.profiles)
	}
	if got, _, ok := catalog.Select("planner"); !ok || got.ID != 9 {
		t.Fatalf("priority tie-break selected %+v, ok=%v", got, ok)
	}
	catalog.Refresh([]CatalogProfile{{ID: 8, Model: "model-z", Priority: 2, Ready: true}, {ID: 7, Model: "model-a", Priority: 2, Ready: true}})
	if got, _, ok := catalog.Select("planner"); !ok || got.ID != 7 {
		t.Fatalf("ID tie-break selected %+v, ok=%v", got, ok)
	}
	if _, _, ok := catalog.Select("unknown"); ok {
		t.Fatal("unknown role selected a model")
	}
}

func TestCatalogRoleScoresCoverVerifierTiers(t *testing.T) {
	if budget, ok := BudgetForRole("unknown"); ok || budget != (RoleBudget{}) {
		t.Fatalf("unknown budget = %+v, %v", budget, ok)
	}
	for _, tc := range []struct{ tier, want int }{{1, 1}, {2, 2}, {3, 10}, {4, 2}} {
		if got := roleScore("verifier", tc.tier); got != tc.want {
			t.Fatalf("verifier tier %d score = %d, want %d", tc.tier, got, tc.want)
		}
	}
}
