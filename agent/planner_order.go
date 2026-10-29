package agent

import (
	"encoding/json"
	"sort"
	"sync"

	"forge/db"
)

// DefaultIntentNoise is the noise label for an intent that carries none. LLM
// intents have no rule/recipe metadata, so they default to 3: noticeable but
// never able to outrank deterministic passive work (noise 0-2).
const DefaultIntentNoise = 3

const (
	minIntentNoise = 0
	maxIntentNoise = 5
)

// IntentNoise reads the 0-5 noise label from an intent payload. A missing,
// malformed or out-of-range label resolves to DefaultIntentNoise.
func IntentNoise(payload json.RawMessage) int {
	if len(payload) == 0 {
		return DefaultIntentNoise
	}
	var p struct {
		Noise *int `json:"noise"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Noise == nil {
		return DefaultIntentNoise
	}
	return clampIntentNoise(*p.Noise)
}

func clampIntentNoise(n int) int {
	if n < minIntentNoise {
		return minIntentNoise
	}
	if n > maxIntentNoise {
		return maxIntentNoise
	}
	return n
}

var (
	ruleNoiseMu sync.RWMutex
	ruleNoiseFn func(string) (int, bool)
)

// SetRuleNoiseResolver installs the lookup that labels rule-produced intents
// with the rule's noise metadata. nil clears it. Set once at startup.
func SetRuleNoiseResolver(fn func(ruleID string) (int, bool)) {
	ruleNoiseMu.Lock()
	ruleNoiseFn = fn
	ruleNoiseMu.Unlock()
}

func resolveRuleNoise(ruleID string) (int, bool) {
	if ruleID == "" {
		return 0, false
	}
	ruleNoiseMu.RLock()
	fn := ruleNoiseFn
	ruleNoiseMu.RUnlock()
	if fn == nil {
		return 0, false
	}
	return fn(ruleID)
}

type orderKey struct {
	node      *db.Node
	noise     int
	dependsOn []int64
}

// OrderIntents returns the intents in scheduling order: passive first (noise
// ascending), then priority descending, then id ascending. An intent whose
// payload lists depends_on ids is placed after every such intent present in the
// same batch; a dependency absent from the batch is treated as already met.
// Nodes without noise metadata sort at DefaultIntentNoise, so existing intents
// remain schedulable. The input slice is not modified.
func OrderIntents(nodes []*db.Node) []*db.Node {
	items := make([]orderKey, 0, len(nodes))
	present := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		items = append(items, orderKey{
			node:      n,
			noise:     IntentNoise(n.Payload),
			dependsOn: intentDependsOn(n.Payload),
		})
		present[n.ID] = true
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.noise != b.noise {
			return a.noise < b.noise
		}
		if a.node.Priority != b.node.Priority {
			return a.node.Priority > b.node.Priority
		}
		return a.node.ID < b.node.ID
	})
	placed := make(map[int64]bool, len(items))
	out := make([]*db.Node, 0, len(items))
	for len(items) > 0 {
		picked := -1
		for i := range items {
			if dependenciesSatisfied(items[i].dependsOn, present, placed) {
				picked = i
				break
			}
		}
		if picked < 0 {
			picked = 0 // dependency cycle: keep the deterministic key order
		}
		out = append(out, items[picked].node)
		placed[items[picked].node.ID] = true
		items = append(items[:picked], items[picked+1:]...)
	}
	return out
}

func dependenciesSatisfied(deps []int64, present, placed map[int64]bool) bool {
	for _, dep := range deps {
		if present[dep] && !placed[dep] {
			return false
		}
	}
	return true
}

func intentDependsOn(payload json.RawMessage) []int64 {
	if len(payload) == 0 {
		return nil
	}
	var p struct {
		DependsOn []int64 `json:"depends_on"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil
	}
	return p.DependsOn
}
