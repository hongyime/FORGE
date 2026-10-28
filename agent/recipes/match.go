package recipes

import "strings"

// Match returns the first recipe (id ascending) whose fields match st.
func (s *Set) Match(st State) (Recipe, bool) {
	if s == nil {
		return Recipe{}, false
	}
	for _, r := range s.recipes {
		if recipeMatches(r, st) {
			return r, true
		}
	}
	return Recipe{}, false
}

// Score returns the match specificity: a recipe that pins goal type, asset type
// and prior-state predicates outranks one that matches everything.
func (r Recipe) Score(st State) (int, bool) {
	if !recipeMatches(r, st) {
		return 0, false
	}
	score := 0
	if !fieldWildcard(r.Match.GoalType) {
		score += 30
	}
	if !fieldWildcard(r.Match.AssetType) {
		score += 30
	}
	for _, p := range r.Match.PriorState {
		if !isWildcard(p) {
			score += 10
		}
	}
	return score, true
}

func fieldWildcard(f Field) bool {
	return len(f) == 0 || (len(f) == 1 && isWildcard(f[0]))
}

// MatchBest returns the highest-scoring matching recipe. Ties keep id order.
func (s *Set) MatchBest(st State) (Recipe, int, bool) {
	if s == nil {
		return Recipe{}, 0, false
	}
	var best Recipe
	bestScore := 0
	found := false
	for _, r := range s.recipes {
		score, ok := r.Score(st)
		if !ok {
			continue
		}
		if !found || score > bestScore {
			best, bestScore, found = r, score, true
		}
	}
	return best, bestScore, found
}
func recipeMatches(r Recipe, st State) bool {
	return anyFieldMatches(r.Match.GoalType, []string{st.GoalType}) &&
		anyFieldMatches(r.Match.AssetType, st.AssetTypes) &&
		allFieldsMatch(r.Match.PriorState, st.PriorState)
}

// anyFieldMatches is OR semantics with wildcard support.
func anyFieldMatches(patterns Field, values []string) bool {
	for _, p := range patterns {
		if isWildcard(p) {
			return true
		}
	}
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		for _, v := range values {
			if strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(v)) {
				return true
			}
		}
	}
	return false
}

// allFieldsMatch is AND semantics; a wildcard entry is satisfied by definition.
func allFieldsMatch(patterns, values []string) bool {
	for _, p := range patterns {
		if isWildcard(p) {
			continue
		}
		found := false
		for _, v := range values {
			if strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(v)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func isWildcard(v string) bool {
	v = strings.TrimSpace(v)
	return v == "" || v == Wildcard
}
