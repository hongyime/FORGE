// Package rules implements FORGE's seeded deterministic rule layer.
//
// The layer sits in front of the LLM planner. For every planning round the
// engine derives a small, machine-checkable State (goal class, task asset type
// and prior observations) and asks the loaded rule set for the highest
// precedence match. A match queues one intent through the same frontier path
// the planner's add_intent tool uses and skips the LLM call for that round; a
// miss leaves the planner completely unchanged.
//
// Rule files are YAML documents with exactly this shape:
//
//	id: web-service-enumeration          # unique, kebab-case
//	match:                               # every field optional; "*" = wildcard
//	  goal_type: recon
//	  asset_type: service
//	  prior_state: has_url
//	action:                              # exactly one of skill|tool|goal
//	  tool: WebFetch
//	  params: {read_only: true}
//	priority: 80                         # higher wins; ties break on lexical id
//
// Action params are advisory hints recorded verbatim on the emitted intent: the
// rule layer never executes a tool itself. Every skill/tool action must declare
// read_only: true and tool actions must name a known read-only runtime tool, so
// a seeded rule can never encode a destructive intent. A goal action mints an
// open goal instead of an intent and executes nothing.
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"forge/agent/capability"
)

// Wildcard matches any value for a rule field. An empty field means the same.
const Wildcard = "*"

var kebabID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// readOnlyTools is the allowlist a tool action may name. Every entry is a
// runtime tool whose normal use only reads state from the target or local disk.
// Bash is included for resolver lookups (dig/nslookup) and is constrained by the
// rule's mandatory read_only flag.
var readOnlyTools = map[string]bool{
	"Bash":          true,
	"Read":          true,
	"LS":            true,
	"Glob":          true,
	"Grep":          true,
	"WebFetch":      true,
	"web_search":    true,
	"ptr_correlate": true, // worker-bound host tool: DNS lookups plus an idempotent asset-graph upsert; no destructive action against the target
}

// Match is the rule's matching condition. Omitted (or "*") fields are wildcards.
// Service and Port match the scan-derived values the engine exposes on State;
// Port is compared as text and must be a decimal port number when it is set.
type Match struct {
	GoalType   string `yaml:"goal_type"`
	AssetType  string `yaml:"asset_type"`
	Service    string `yaml:"service"`
	Port       string `yaml:"port"`
	PriorState string `yaml:"prior_state"`
}

// Action is what the emitted intent asks the worker to do, or a goal to mint.
// Exactly one of Skill, Tool or Goal must be set; Params is recorded verbatim on
// the intent payload.
type Action struct {
	Skill  string         `yaml:"skill,omitempty"`
	Tool   string         `yaml:"tool,omitempty"`
	Goal   string         `yaml:"goal,omitempty"`
	Params map[string]any `yaml:"params,omitempty"`
}

// Kind reports which action key is set: "skill", "tool", "goal", or "" when the
// action is invalid (more than one, or none, set).
func (a Action) Kind() string {
	set := 0
	kind := ""
	if a.Skill != "" {
		set++
		kind = "skill"
	}
	if a.Tool != "" {
		set++
		kind = "tool"
	}
	if a.Goal != "" {
		set++
		kind = "goal"
	}
	if set != 1 {
		return ""
	}
	return kind
}

// Name returns the selected skill or tool name ("" for a goal or invalid action).
func (a Action) Name() string {
	switch a.Kind() {
	case "skill":
		return a.Skill
	case "tool":
		return a.Tool
	}
	return ""
}

// ReadOnlyToolName reports whether name is in the read-only tool allowlist
// enforced by LoadDir, so dispatch-time envelope validation (H1) applies the
// same authority as rule loading.
func ReadOnlyToolName(name string) bool { return readOnlyTools[name] }

// ReadOnly reports whether the action explicitly opted into the non-destructive
// contract enforced by LoadDir.
func (a Action) ReadOnly() bool {
	v, ok := a.Params["read_only"].(bool)
	return ok && v
}

// Rule is one seeded deterministic rule.
type Rule struct {
	ID              string `yaml:"id"`
	Match           Match  `yaml:"match"`
	Action          Action `yaml:"action"`
	Priority        int    `yaml:"priority"`
	capability.Meta `yaml:",inline"`
}

// IntentSummary is the human-readable summary written on the intent the engine
// creates for this rule.
func (r Rule) IntentSummary() string {
	if r.Action.Kind() == "goal" {
		return strings.TrimSpace(r.Action.Goal)
	}
	return fmt.Sprintf("Deterministic rule %s: read-only %s %s", r.ID, r.Action.Kind(), r.Action.Name())
}

// State is the engine-derived view used for matching. Each field has the same
// meaning as the rule field with the corresponding name; slice fields match
// when any entry matches (case-insensitive).
type State struct {
	GoalType   string
	AssetTypes []string
	Services   []string
	Ports      []string
	PriorState []string
}

// Set is an immutable, precedence-ordered rule set.
type Set struct {
	rules []Rule
}

// Rules returns the loaded rules in evaluation order (priority descending, id
// ascending). The returned slice is a copy.
func (s *Set) Rules() []Rule {
	if s == nil {
		return nil
	}
	return append([]Rule(nil), s.rules...)
}

// Len reports how many rules are loaded.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

// NoiseFor returns the noise label of the rule with this id. The second result
// is false when the set is empty or the id is unknown, so the caller can fall
// back to the default noise.
func (s *Set) NoiseFor(id string) (int, bool) {
	if s == nil {
		return 0, false
	}
	for _, r := range s.rules {
		if r.ID == id {
			return r.Noise, true
		}
	}
	return 0, false
}

// LoadDir loads every *.yaml / *.yml file in dir, validates each rule, rejects
// duplicate ids, and returns the set in deterministic precedence order. Each
// file must contain one rule mapping or a sequence of rule mappings.
func LoadDir(dir string) (*Set, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("rules: empty directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("rules: read %s: %w", dir, err)
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".yaml", ".yml":
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("rules: no .yaml files under %s", dir)
	}
	sort.Strings(paths)

	seen := map[string]string{}
	var all []Rule
	for _, path := range paths {
		loaded, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		for _, r := range loaded {
			normalize(&r)
			if err := validate(r); err != nil {
				return nil, fmt.Errorf("rules: %s: %w", filepath.Base(path), err)
			}
			if prev, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("rules: duplicate id %q in %s and %s", r.ID, prev, filepath.Base(path))
			}
			seen[r.ID] = filepath.Base(path)
			all = append(all, r)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Priority != all[j].Priority {
			return all[i].Priority > all[j].Priority
		}
		return all[i].ID < all[j].ID
	})
	return &Set{rules: all}, nil
}

func normalize(r *Rule) {
	r.ID = strings.TrimSpace(r.ID)
	r.Match.GoalType = strings.TrimSpace(r.Match.GoalType)
	r.Match.AssetType = strings.TrimSpace(r.Match.AssetType)
	r.Match.Service = strings.TrimSpace(r.Match.Service)
	r.Match.Port = strings.TrimSpace(r.Match.Port)
	r.Match.PriorState = strings.TrimSpace(r.Match.PriorState)
	r.Action.Skill = strings.TrimSpace(r.Action.Skill)
	r.Action.Tool = strings.TrimSpace(r.Action.Tool)
	r.Action.Goal = strings.TrimSpace(r.Action.Goal)
}

func validate(r Rule) error {
	if r.ID == "" {
		return errors.New("rule id is required")
	}
	if !kebabID.MatchString(r.ID) {
		return fmt.Errorf("rule id %q must be kebab-case", r.ID)
	}
	if r.Priority < 0 || r.Priority > 100 {
		return fmt.Errorf("rule %q priority %d out of range 0..100", r.ID, r.Priority)
	}
	if p := r.Match.Port; p != "" && p != Wildcard {
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("rule %q port %q is not a port number", r.ID, p)
		}
	}
	switch r.Action.Kind() {
	case "":
		return fmt.Errorf("rule %q action must set exactly one of skill|tool|goal", r.ID)
	case "skill":
		if !kebabID.MatchString(r.Action.Skill) {
			return fmt.Errorf("rule %q skill %q must be kebab-case", r.ID, r.Action.Skill)
		}
	case "tool":
		if !readOnlyTools[r.Action.Tool] {
			return fmt.Errorf("rule %q tool %q is not a known read-only tool", r.ID, r.Action.Tool)
		}
	}
	if r.Action.Kind() != "goal" && !r.Action.ReadOnly() {
		return fmt.Errorf("rule %q must declare params.read_only: true", r.ID)
	}
	if err := r.Meta.Validate(); err != nil {
		return fmt.Errorf("rule %q: %w", r.ID, err)
	}
	return nil
}

// loadFile decodes one YAML file as either a single rule mapping or a sequence
// of rules. Decoding is strict: unknown fields are rejected so a typo can never
// silently turn into a rule that matches nothing (or worse, something else).
func loadFile(path string) ([]Rule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rules: read %s: %w", path, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("rules: %s: %w", filepath.Base(path), err)
	}
	if len(root.Content) == 0 {
		return nil, fmt.Errorf("rules: %s: empty document", filepath.Base(path))
	}
	node := root.Content[0]
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	switch node.Kind {
	case yaml.SequenceNode:
		var list []Rule
		if err := dec.Decode(&list); err != nil {
			return nil, fmt.Errorf("rules: %s: %w", filepath.Base(path), err)
		}
		for i := range list {
			list[i].Meta.ApplyDefaults(node.Content[i])
		}
		return list, nil
	case yaml.MappingNode:
		var one Rule
		if err := dec.Decode(&one); err != nil {
			return nil, fmt.Errorf("rules: %s: %w", filepath.Base(path), err)
		}
		one.Meta.ApplyDefaults(node)
		return []Rule{one}, nil
	}
	return nil, fmt.Errorf("rules: %s: expected a rule mapping or list", filepath.Base(path))
}

// Match returns the highest-precedence rule whose fields match st. Matching is
// case-insensitive; omitted and "*" fields match anything.
func (s *Set) Match(st State) (Rule, bool) {
	if s == nil {
		return Rule{}, false
	}
	for _, r := range s.rules {
		if ruleMatches(r, st) {
			return r, true
		}
	}
	return Rule{}, false
}

// Score returns the match score: priority plus specificity bonuses, so a rule
// that names a goal type, an asset type or prior-state predicates outranks a
// generic rule with the same priority. An exact service or port selector is the
// most specific predicate a rule can carry, so it outweighs the coarse class
// predicates: a rule for one port must beat a generic sweep rule on that port.
func (r Rule) Score(st State) (int, bool) {
	if !ruleMatches(r, st) {
		return 0, false
	}
	score := r.Priority
	if !ruleWildcard(r.Match.GoalType) {
		score += 20
	}
	if !ruleWildcard(r.Match.AssetType) {
		score += 20
	}
	if !ruleWildcard(r.Match.Service) {
		score += 40
	}
	if !ruleWildcard(r.Match.Port) {
		score += 50
	}
	if !ruleWildcard(r.Match.PriorState) {
		score += 10
	}
	return score, true
}

func ruleWildcard(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "" || v == Wildcard
}

// MatchBest returns the highest-scoring matching rule. Ties keep loader order
// (priority descending, id ascending).
func (s *Set) MatchBest(st State) (Rule, int, bool) {
	if s == nil {
		return Rule{}, 0, false
	}
	var best Rule
	bestScore := 0
	found := false
	for _, r := range s.rules {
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
func ruleMatches(r Rule, st State) bool {
	return fieldMatches(r.Match.GoalType, st.GoalType) &&
		fieldMatches(r.Match.AssetType, st.AssetTypes...) &&
		fieldMatches(r.Match.Service, st.Services...) &&
		fieldMatches(r.Match.Port, st.Ports...) &&
		fieldMatches(r.Match.PriorState, st.PriorState...)
}

func fieldMatches(pattern string, values ...string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == Wildcard {
		return true
	}
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), p) {
			return true
		}
	}
	return false
}
