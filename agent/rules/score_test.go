package rules

import "testing"

func TestMatchBestPrefersSpecificityOverPriority(t *testing.T) {
	generic := Rule{ID: "generic", Match: Match{GoalType: "recon"}, Priority: 80}
	specific := Rule{ID: "specific", Match: Match{GoalType: "recon", AssetType: "service", PriorState: "has_service"}, Priority: 60}
	s := &Set{rules: []Rule{generic, specific}}
	st := State{GoalType: "recon", AssetTypes: []string{"service"}, PriorState: []string{"has_service"}}

	got, score, ok := s.MatchBest(st)
	if !ok || got.ID != "specific" {
		t.Fatalf("MatchBest = %q ok=%v, want specific", got.ID, ok)
	}
	if want := 60 + 20 + 20 + 10; score != want {
		t.Fatalf("score = %d, want %d", score, want)
	}
	if _, _, ok := s.MatchBest(State{GoalType: "exploit", AssetTypes: []string{"ip"}}); ok {
		t.Fatal("MatchBest matched a non-matching state")
	}
}

func TestMatchBestTieKeepsLoaderOrder(t *testing.T) {
	s := &Set{rules: []Rule{
		{ID: "first", Priority: 50},
		{ID: "second", Priority: 50},
	}}
	got, score, ok := s.MatchBest(State{})
	if !ok || got.ID != "first" || score != 50 {
		t.Fatalf("MatchBest = %q score=%d ok=%v, want first/50", got.ID, score, ok)
	}
}
