package recipes

import "testing"

func TestMatchBestPrefersSpecificRecipe(t *testing.T) {
	generic := Recipe{ID: "generic"}
	specific := Recipe{ID: "specific", Match: Match{
		GoalType:   Field{"recon"},
		AssetType:  Field{"web"},
		PriorState: []string{"has_url"},
	}}
	s := &Set{recipes: []Recipe{generic, specific}}
	st := State{GoalType: "recon", AssetTypes: []string{"web"}, PriorState: []string{"has_url"}}

	got, score, ok := s.MatchBest(st)
	if !ok || got.ID != "specific" {
		t.Fatalf("MatchBest = %q ok=%v, want specific", got.ID, ok)
	}
	if want := 30 + 30 + 10; score != want {
		t.Fatalf("score = %d, want %d", score, want)
	}
	if _, _, ok := (&Set{recipes: []Recipe{specific}}).MatchBest(State{GoalType: "post", AssetTypes: []string{"ip"}}); ok {
		t.Fatal("MatchBest matched a non-matching state")
	}
}

func TestMatchBestTieKeepsIDOrder(t *testing.T) {
	s := &Set{recipes: []Recipe{{ID: "a"}, {ID: "b"}}}
	got, score, ok := s.MatchBest(State{})
	if !ok || got.ID != "a" || score != 0 {
		t.Fatalf("MatchBest = %q score=%d ok=%v, want a/0", got.ID, score, ok)
	}
}
