package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRule drops one YAML file into dir and returns its path.
func writeRule(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

const webRuleTmpl = `id: %s
match:
  goal_type: recon
  asset_type: service
action:
  tool: WebFetch
  params: {read_only: true}
priority: %d
`

func TestRulesLoadDirDeterministicOrderAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	// Written out of lexical order on purpose: precedence must come from the
	// loaded set, never from directory/file iteration order.
	writeRule(t, dir, "z-last.yaml", fmt.Sprintf(webRuleTmpl, "recon-web-tie", 90))
	writeRule(t, dir, "a-first.yaml", `id: recon-web-high
match: {goal_type: recon, asset_type: service}
action: {tool: WebFetch, params: {read_only: true}}
priority: 90
`)
	writeRule(t, dir, "m-middle.yaml", `id: recon-web-low
match: {goal_type: recon, asset_type: service}
action: {tool: WebFetch, params: {read_only: true}}
priority: 10
`)
	writeRule(t, dir, "b-wild.yaml", `id: any-generic
action: {tool: Read, params: {read_only: true}}
priority: 1
`)

	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	// Highest priority wins.
	got, ok := set.Match(State{GoalType: "recon", AssetTypes: []string{"service"}})
	if !ok || got.ID != "recon-web-high" {
		t.Fatalf("high-priority match = %+v ok=%v, want recon-web-high", got, ok)
	}

	// Case-insensitive on both sides.
	got, ok = set.Match(State{GoalType: "RECON", AssetTypes: []string{"SERVICE"}})
	if !ok || got.ID != "recon-web-high" {
		t.Fatalf("case-insensitive match = %+v ok=%v", got, ok)
	}

	// Omitted match fields and missing state both mean wildcard.
	got, ok = set.Match(State{GoalType: "generic"})
	if !ok || got.ID != "any-generic" {
		t.Fatalf("omitted-fields match = %+v ok=%v, want any-generic", got, ok)
	}

	// Deterministic evaluation order: priority desc, then lexical id.
	var ids []string
	for _, r := range set.Rules() {
		ids = append(ids, r.ID)
	}
	want := []string{"recon-web-high", "recon-web-tie", "recon-web-low", "any-generic"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("rules order = %v, want %v", ids, want)
	}

	// A second load must produce the exact same order.
	again, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(idsOf(again), ",") != strings.Join(idsOf(set), ",") {
		t.Fatalf("non-deterministic load: %v != %v", idsOf(again), idsOf(set))
	}
}

func idsOf(s *Set) []string {
	var ids []string
	for _, r := range s.Rules() {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestRuleMatchLexicalTieBreak(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "one.yaml", `id: zzz-tie
match: {goal_type: recon}
action: {tool: Read, params: {read_only: true}}
priority: 50
`)
	writeRule(t, dir, "two.yaml", `id: aaa-tie
match: {goal_type: recon}
action: {tool: Read, params: {read_only: true}}
priority: 50
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := set.Match(State{GoalType: "recon"})
	if !ok || got.ID != "aaa-tie" {
		t.Fatalf("lexical tie-break = %+v ok=%v, want aaa-tie", got, ok)
	}
}

func TestRuleMatchWildcardField(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "wild.yaml", `id: wildcard-any
match: {goal_type: "*", asset_type: "*", prior_state: "*"}
action: {tool: Read, params: {read_only: true}}
priority: 5
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := set.Match(State{}); !ok || got.ID != "wildcard-any" {
		t.Fatalf("wildcard match on empty state = %+v ok=%v", got, ok)
	}
	if _, ok := set.Match(State{GoalType: "exploit"}); !ok {
		t.Fatal("wildcard rule must match any goal")
	}
}

func TestLoadDirRejectsInvalidRules(t *testing.T) {
	cases := []struct {
		name string
		file string
		body string
		want string
	}{
		{
			name: "non-kebab id",
			file: "bad-id.yaml",
			body: "id: Bad_ID\naction: {tool: Read, params: {read_only: true}}\n",
			want: "kebab-case",
		},
		{
			name: "both action kinds",
			file: "both.yaml",
			body: "id: both-kinds\naction: {skill: api-recon, tool: WebFetch, params: {read_only: true}}\n",
			want: "exactly one of skill|tool",
		},
		{
			name: "no action kind",
			file: "none.yaml",
			body: "id: no-kind\naction: {params: {read_only: true}}\n",
			want: "exactly one of skill|tool",
		},
		{
			name: "unknown tool",
			file: "tool.yaml",
			body: "id: unknown-tool\naction: {tool: Shred, params: {read_only: true}}\n",
			want: "not a known read-only tool",
		},
		{
			name: "missing read_only",
			file: "ro.yaml",
			body: "id: destructive-tool\naction: {tool: Bash}\n",
			want: "read_only: true",
		},
		{
			name: "unknown field",
			file: "typo.yaml",
			body: "id: typo-field\naction: {tool: Read, params: {read_only: true}, command: id}\n",
			want: "field command not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRule(t, dir, tc.file, tc.body)
			_, err := LoadDir(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadDir err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestRulesLoadDirRejectsDuplicateIDs(t *testing.T) {
	dir := t.TempDir()
	body := "id: duplicate-rule\naction: {tool: Read, params: {read_only: true}}\n"
	writeRule(t, dir, "a.yaml", body)
	writeRule(t, dir, "b.yaml", body)
	_, err := LoadDir(dir)
	if err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Fatalf("LoadDir err=%v, want duplicate id rejection", err)
	}
}

func TestLoadDirAcceptsRuleListDocument(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "list.yaml", `- id: first-rule
  action: {tool: Read, params: {read_only: true}}
  priority: 2
- id: second-rule
  match: {goal_type: recon}
  action: {tool: Read, params: {read_only: true}}
  priority: 1
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(list): %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("len = %d, want 2", set.Len())
	}
}

// TestSeededRulesLoadAndMatch keeps the shipped rules honest: they must load
// through the same validated path as any operator-supplied rules and produce the
// documented intent action for each documented state.
func TestSeededRulesLoadAndMatch(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	if set.Len() < 3 {
		t.Fatalf("seeded rules = %d, want >= 3", set.Len())
	}
	cases := []struct {
		state State
		want  string
	}{
		{State{GoalType: "recon", AssetTypes: []string{"service"}}, "web-service-enumeration"},
		{State{GoalType: "recon", AssetTypes: []string{"root_domain"}}, "domain-dns-recon"},
		{State{GoalType: "fingerprint", PriorState: []string{"has_url"}}, "web-url-fingerprint"},
	}
	for _, tc := range cases {
		got, ok := set.Match(tc.state)
		if !ok || got.ID != tc.want {
			t.Fatalf("state %+v matched %+v ok=%v, want %s", tc.state, got, ok, tc.want)
		}
		if !got.Action.ReadOnly() {
			t.Fatalf("seeded rule %s is not read-only", got.ID)
		}
		if got.IntentSummary() == "" {
			t.Fatalf("seeded rule %s has no intent summary", got.ID)
		}
	}
}

func TestRuleClassifyGoal(t *testing.T) {
	cases := map[string]string{
		"Recon the target's attack surface":           "recon",
		"enumerate subdomains and DNS records":        "recon",
		"Fingerprint the web technology stack":        "fingerprint",
		"identify technology versions on the gateway": "fingerprint",
		"Exploit the login form with SQL injection":   "exploit",
		"scan and exploit the exposed admin endpoint": "exploit",
		"write the final customer report":             "generic",
		"":                                            "generic",
	}
	for goal, want := range cases {
		if got := ClassifyGoal(goal); got != want {
			t.Errorf("ClassifyGoal(%q) = %q, want %q", goal, got, want)
		}
	}
}
func TestGoalActionLoadsWithoutReadOnly(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "goal.yaml", `id: finding-followup
match: {prior_state: has_findings}
action: {goal: Verify the confirmed finding}
priority: 25
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	rule, ok := set.Match(State{PriorState: []string{"has_findings"}})
	if !ok || rule.Action.Kind() != "goal" || rule.Action.Goal != "Verify the confirmed finding" {
		t.Fatalf("goal rule = %+v ok=%v", rule, ok)
	}
	if rule.IntentSummary() != "Verify the confirmed finding" {
		t.Fatalf("goal summary = %q", rule.IntentSummary())
	}
}
