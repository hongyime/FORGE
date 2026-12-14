package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"forge/agent/rules"
)

// RuleDisposition is the replayable, pinned record of one rule-layer decision
// (H2). Exactly one disposition is produced per evaluation: matched, denied,
// or miss. Only a miss may request a planner reservation; a denied rule never
// falls through to the planner.
type RuleDisposition struct {
	Disposition   string   `json:"disposition"` // matched|denied|miss
	RuleID        string   `json:"rule_id,omitempty"`
	RulesetSHA256 string   `json:"ruleset_sha256"`
	InputSHA256   string   `json:"input_sha256"`
	CandidateIDs  []string `json:"candidate_ids,omitempty"`
}

// denyParam marks a rule action as an explicit deny. A precise deny beats a
// broad allow regardless of score order.
const denyParam = "deny"

// RuleIsDeny reports whether a rule carries params.deny=true.
func RuleIsDeny(r rules.Rule) bool {
	v, ok := r.Action.Params[denyParam].(bool)
	return ok && v
}

// RulesetHash pins the loaded ruleset content: priority, match predicates,
// and action identity in evaluation (loader) order.
func RulesetHash(set *rules.Set) string {
	h := sha256.New()
	if set != nil {
		for _, r := range set.Rules() {
			fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s|%s|%s|%s\n", r.ID, r.Priority,
				r.Match.GoalType, r.Match.AssetType, r.Match.Service, r.Match.Port,
				r.Match.PriorState, r.Action.Kind(), r.Action.Name())
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// NormalizeGoalInput is the byte-stable canonical form used for disposition
// input hashes: Unicode-aware case folding and whitespace collapsing, so
// case/whitespace variants of one request hash identically.
func NormalizeGoalInput(goal string) string {
	return strings.Join(strings.Fields(strings.ToLower(goal)), " ")
}

// DecideRules evaluates the pinned ruleset against state and input. Candidate
// order is the existing score order (matchingRules), which is deterministic
// for a pinned set; the first deny candidate wins over any allow.
func DecideRules(set *rules.Set, st rules.State, input string) RuleDisposition {
	disp := RuleDisposition{
		Disposition:   "miss",
		RulesetSHA256: RulesetHash(set),
		InputSHA256:   sha256Hex([]byte(NormalizeGoalInput(input))),
	}
	matches := matchingRules(set, st)
	for _, m := range matches {
		disp.CandidateIDs = append(disp.CandidateIDs, m.rule.ID)
	}
	for _, m := range matches {
		if RuleIsDeny(m.rule) {
			disp.Disposition = "denied"
			disp.RuleID = m.rule.ID
			return disp
		}
	}
	if len(matches) > 0 {
		disp.Disposition = "matched"
		disp.RuleID = matches[0].rule.ID
	}
	return disp
}
