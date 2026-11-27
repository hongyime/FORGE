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
