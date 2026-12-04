// Package recipes implements FORGE's deterministic recipe runner.
//
// A recipe is a skill-declared, machine-readable sequence of tool calls:
//
//	id: evasion-waf-fingerprint-baseline          # unique, kebab-case
//	match:                                        # every field optional; "*" = wildcard
//	  goal_type: [recon, exploit]                 # scalar or list; list entries are OR
//	  asset_type: web                             # scalar or list; list entries are OR
//	  prior_state: [target-authorized, has_url]   # list entries are AND
//	notes: "Read-only baseline for {url}"         # placeholders here are declared
//	vars: [target]                                # OPTIONAL extra declared placeholders
//	steps:
//	  - tool: bash
//	    params: {command: "dig +short {domain}"}
//	    needs_llm: false                          # required bool
//	    timeout_seconds: 20                       # 1..1860
//	    continue_on_error: false
//	    transport: proxy                          # local (default) | target | proxy
//
// Recipes are executed by Run, which never touches an LLM. A step marked
// needs_llm stops the recipe and asks the caller to hand off to the normal
// planner/worker path. Any other failure aborts unless the step opted into
// continue_on_error. Output is bounded so a recipe can never flood the activity
// log, and cancellation is honoured between and during steps.
//
// The transport field states where the step is meant to run. Local steps are
// only legitimate when the recipe has no target-scoped intent: a step that must
// read the victim's filesystem or processes is target, and a step that reaches
// the target from the worker over the network is proxy. A target step never
// falls back to local execution; without a caller-supplied TargetTransport it
// fails closed.
package recipes

import (
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"forge/agent/capability"
)

// Wildcard matches any value for a recipe field. An empty field means the same.
const Wildcard = "*"

// MinTimeoutSeconds / MaxTimeoutSeconds bound a step's per-call deadline. The
// upper bound keeps a malformed recipe from pinning a worker indefinitely while
// still allowing a long content-discovery step (ffuf-content-discovery runs
// maxtime 1800 under a 1860s deadline).
const (
	MinTimeoutSeconds = 1
	MaxTimeoutSeconds = 1860
)

// kebabID permits the lowercase slug format used by seeded packs, including
// legacy underscores and executable-style suffixes such as lolbin-cscript.exe.
var kebabID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9]+)*$`)
var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var placeholder = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// builtinVars are the substitution variables the engine provides for every
// recipe. Recipes may still declare their own in vars or notes; this set keeps
// the seeded skill packs (which describe their input in prose, e.g. "for {host}")
// loadable without rewriting skill content. Anything outside this set must be
// declared explicitly.
var builtinVars = map[string]bool{
	"host": true, "url": true, "domain": true, "ip": true, "port": true,
	"objective": true, "role": true, "object_id": true, "technique": true,
	"task_id": true, "goal": true,
	"allow_log_tampering": true, "allow_destructive_data_ops": true,
	"allow_blob_probe": true, "allow_takeover_actions": true,
	// Generated LOLBin handoff templates use these uppercase placeholders.
	"CLSID": true, "CMD": true, "LSASS_PID": true, "PATH": true,
	"PATH_ABSOLUTE": true, "PATH_SMB": true, "PID": true, "REMOTEURL": true,
	// Common shell variable names that may appear inside ${} in bash commands
	"tool": true, "t": true,
	// Common URL variants
	"base_url": true,
}

// placeholderSpans returns regexp match indices for placeholders that are not
// escaped with a leading '%'. Format strings such as curl's "%{http_code}" are
// tool syntax, not recipe substitutions, and must stay literal.
func placeholderSpans(s string) [][]int {
	var out [][]int
	for _, idx := range placeholder.FindAllStringSubmatchIndex(s, -1) {
		if idx[0] > 0 && s[idx[0]-1] == '%' {
			continue
		}
		out = append(out, idx)
	}
	return out
}

// placeholderNames returns the distinct unescaped placeholder names in s.
func placeholderNames(s string) []string {
	var out []string
	for _, idx := range placeholderSpans(s) {
		out = append(out, s[idx[2]:idx[3]])
	}
	return out
}

// Field is a YAML scalar-or-list. The recipe schema allows both
// `goal_type: recon` and `goal_type: [recon, exploit]`.
type Field []string

// UnmarshalYAML accepts a scalar or a sequence of scalars.
func (f *Field) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		v := strings.TrimSpace(node.Value)
		if v == "" {
			*f = nil
			return nil
		}
		*f = Field{v}
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return err
	}
	*f = list
	return nil
}

// Match is the recipe's matching condition. Omitted (or "*") fields are
// wildcards. Goal/asset lists are OR-ed; prior_state entries are AND-ed.
type Match struct {
	GoalType   Field    `yaml:"goal_type"`
	AssetType  Field    `yaml:"asset_type"`
	PriorState []string `yaml:"prior_state"`
}

// Transport values for Step.Transport.
const (
	TransportLocal  = "local"
	TransportTarget = "target"
	TransportProxy  = "proxy"
)

// Step is one scripted tool call.
type Step struct {
	Tool            string         `yaml:"tool"`
	Params          map[string]any `yaml:"params"`
	NeedsLLM        *bool          `yaml:"needs_llm"`
	TimeoutSeconds  int            `yaml:"timeout_seconds"`
	ContinueOnError bool           `yaml:"continue_on_error"`
	Transport       string         `yaml:"transport"`
}

// Recipe is one skill-declared deterministic plan.
type Recipe struct {
	ID              string   `yaml:"id"`
	Match           Match    `yaml:"match"`
	Notes           string   `yaml:"notes"`
	Vars            []string `yaml:"vars"`
	Steps           []Step   `yaml:"steps"`
	capability.Meta `yaml:",inline"`
}

// MissingVars returns the distinct step placeholders vars cannot resolve, in
// first-use order. It inspects only step params, which is exactly what a run
// needs; nothing is executed.
func (r Recipe) MissingVars(vars map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, step := range r.Steps {
		for _, name := range placeholdersIn(step.Params) {
			if seen[name] {
				continue
			}
			seen[name] = true
			if v, ok := vars[name]; !ok || v == nil {
				out = append(out, name)
			}
		}
	}
	return out
}

// State is the engine-derived view used for recipe matching. It mirrors
// agent/rules.State so both layers see the same task facts.
type State struct {
	GoalType   string
	AssetTypes []string
	PriorState []string
}

// Set is an immutable, id-ordered recipe set.
type Set struct {
	recipes []Recipe
}

// NewSet constructs a recipe set from the provided recipes in deterministic id order.
func NewSet(recipes ...Recipe) *Set {
	all := append([]Recipe(nil), recipes...)
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return &Set{recipes: all}
}

// Recipes returns the loaded recipes in evaluation order (id ascending).
func (s *Set) Recipes() []Recipe {
	if s == nil {
		return nil
	}
	return append([]Recipe(nil), s.recipes...)
}

// Len reports how many recipes are loaded.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.recipes)
}
