package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/rules"
)

func dispositionTestRules(t *testing.T) *rules.Set {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"broad.yaml": "id: broad-allow\nmatch:\n  goal_type: recon\naction:\n  tool: WebFetch\n  params: {read_only: true}\npriority: 80\n",
		"deny.yaml":  "id: precise-deny\nmatch:\n  goal_type: recon\n  service: ssh\n  port: \"22\"\naction:\n  tool: WebFetch\n  params: {read_only: true, deny: true}\npriority: 10\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	set, err := rules.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestRuleDispositionDenyBeatsBroadAllow(t *testing.T) {
	set := dispositionTestRules(t)
	st := rules.State{GoalType: "recon", Services: []string{"ssh"}, Ports: []string{"22"}}
	disp := DecideRules(set, st, "  Scan   SSH  ")
	if disp.Disposition != "denied" || disp.RuleID != "precise-deny" {
		t.Fatalf("disposition = %+v, want denied/precise-deny", disp)
	}
	if len(disp.CandidateIDs) != 2 || disp.CandidateIDs[0] != "precise-deny" {
		t.Fatalf("candidates = %v, want precise-deny first (specificity order)", disp.CandidateIDs)
	}
}

func TestRuleDispositionMatchedAndMiss(t *testing.T) {
	set := dispositionTestRules(t)
	matched := DecideRules(set, rules.State{GoalType: "recon"}, "scan it")
	if matched.Disposition != "matched" || matched.RuleID != "broad-allow" {
		t.Fatalf("matched = %+v", matched)
	}
	miss := DecideRules(set, rules.State{GoalType: "exploit"}, "scan it")
	if miss.Disposition != "miss" || miss.RuleID != "" {
		t.Fatalf("miss = %+v", miss)
	}
	empty := DecideRules(set, rules.State{}, "")
	if empty.Disposition == "" || len(empty.InputSHA256) != 64 {
		t.Fatalf("empty = %+v", empty)
	}
}

func TestRuleDispositionByteStable(t *testing.T) {
	set := dispositionTestRules(t)
	st := rules.State{GoalType: "recon", Services: []string{"SSH"}, Ports: []string{"22"}}
	a := DecideRules(set, st, "Scan\u00a0SSH")
	b := DecideRules(set, st, "  scan  ssh ")
	if a.Disposition != b.Disposition || a.RuleID != b.RuleID ||
		a.RulesetSHA256 != b.RulesetSHA256 || a.InputSHA256 != b.InputSHA256 {
		t.Fatalf("unstable disposition:\n%+v\n%+v", a, b)
	}
	if NormalizeGoalInput("  A\u202f B\tC ") != "a b c" {
		t.Fatalf("normalize = %q", NormalizeGoalInput("  A\u202f B\tC "))
	}
	if strings.TrimSpace(RulesetHash(set)) == "" || len(RulesetHash(set)) != 64 {
		t.Fatalf("ruleset hash = %q", RulesetHash(set))
	}
}
