package agent

import (
	"encoding/json"
	"testing"

	"forge/db"
)

func intentNode(id int64, priority int, payload map[string]any) *db.Node {
	raw, _ := json.Marshal(payload)
	return &db.Node{ID: id, Kind: db.KindIntent, Priority: priority, Payload: raw}
}

func nodeIDs(nodes []*db.Node) []int64 {
	ids := make([]int64, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	return ids
}

func assertOrder(t *testing.T, got []*db.Node, want ...int64) {
	t.Helper()
	ids := nodeIDs(got)
	if len(ids) != len(want) {
		t.Fatalf("order length = %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("order = %v, want %v", ids, want)
		}
	}
}

func TestPlannerOrderMixedNoiseFixture(t *testing.T) {
	nodes := []*db.Node{
		intentNode(1, 9, map[string]any{"summary": "loud write", "noise": 4}),
		intentNode(2, 5, map[string]any{"summary": "passive lookup", "noise": 1}),
		intentNode(3, 7, map[string]any{"summary": "passive scan", "noise": 1}),
		intentNode(4, 10, map[string]any{"summary": "llm intent, no label"}),
		intentNode(5, 6, map[string]any{"summary": "depends on scan", "noise": 2, "depends_on": []int64{3}}),
		intentNode(6, 7, map[string]any{"summary": "passive tie", "noise": 1}),
		intentNode(7, 8, map[string]any{"summary": "silent but blocked", "noise": 0, "depends_on": []int64{6}}),
	}
	assertOrder(t, OrderIntents(nodes), 3, 6, 7, 2, 5, 4, 1)
}

func TestPlannerOrderDependencyBeatsNoise(t *testing.T) {
	nodes := []*db.Node{
		intentNode(1, 5, map[string]any{"noise": 0, "depends_on": []int64{2}}),
		intentNode(2, 5, map[string]any{"noise": 3}),
	}
	assertOrder(t, OrderIntents(nodes), 2, 1)
}

func TestPlannerOrderDeterministicTieBreak(t *testing.T) {
	nodes := []*db.Node{
		intentNode(9, 5, map[string]any{"noise": 2}),
		intentNode(3, 5, map[string]any{"noise": 2}),
		intentNode(5, 5, map[string]any{"noise": 2}),
	}
	assertOrder(t, OrderIntents(nodes), 3, 5, 9)
}

func TestPlannerOrderCycleStaysDeterministic(t *testing.T) {
	nodes := []*db.Node{
		intentNode(1, 5, map[string]any{"noise": 2, "depends_on": []int64{2}}),
		intentNode(2, 5, map[string]any{"noise": 1, "depends_on": []int64{1}}),
	}
	assertOrder(t, OrderIntents(nodes), 2, 1)
}

func TestNoiseOrderRecipeIntentOutranksLLMIntent(t *testing.T) {
	nodes := []*db.Node{
		intentNode(1, 10, map[string]any{"summary": "llm intent, no noise label"}),
		intentNode(2, 10, map[string]any{"summary": "recipe intent", "noise": 2}),
		intentNode(3, 1, map[string]any{"summary": "passive recipe intent", "noise": 0}),
	}
	assertOrder(t, OrderIntents(nodes), 3, 2, 1)
	if got := IntentNoise(nodes[0].Payload); got != DefaultIntentNoise {
		t.Fatalf("unlabeled LLM intent noise = %d, want default %d", got, DefaultIntentNoise)
	}
}

func TestPlannerOrderNilAndUnlabeledRemainSchedulable(t *testing.T) {
	nodes := []*db.Node{nil, intentNode(1, 5, nil), intentNode(2, 5, map[string]any{})}
	assertOrder(t, OrderIntents(nodes), 1, 2)
}

func TestNoiseOrderIntentNoise(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    int
	}{
		{"missing payload", "", DefaultIntentNoise},
		{"no field", `{"summary":"x"}`, DefaultIntentNoise},
		{"explicit zero", `{"noise":0}`, 0},
		{"middle", `{"noise":3}`, 3},
		{"max", `{"noise":5}`, 5},
		{"above range clamps", `{"noise":9}`, 5},
		{"below range clamps", `{"noise":-2}`, 0},
		{"wrong type falls back", `{"noise":"loud"}`, DefaultIntentNoise},
		{"malformed falls back", `{`, DefaultIntentNoise},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IntentNoise(json.RawMessage(tc.payload)); got != tc.want {
				t.Fatalf("IntentNoise(%q) = %d, want %d", tc.payload, got, tc.want)
			}
		})
	}
}

func TestNoiseOrderRuleResolverLabelsIntent(t *testing.T) {
	t.Cleanup(func() { SetRuleNoiseResolver(nil) })
	SetRuleNoiseResolver(func(id string) (int, bool) {
		if id == "passive-rule" {
			return 1, true
		}
		return 0, false
	})
	if n, ok := resolveRuleNoise("passive-rule"); !ok || n != 1 {
		t.Fatalf("resolveRuleNoise(passive-rule) = %d,%v, want 1,true", n, ok)
	}
	if _, ok := resolveRuleNoise("unknown"); ok {
		t.Fatal("unknown rule must not resolve")
	}
	if _, ok := resolveRuleNoise(""); ok {
		t.Fatal("empty rule id must not resolve")
	}
}
