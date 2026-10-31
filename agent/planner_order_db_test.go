package agent

import (
	"encoding/json"
	"testing"
)

func TestNoiseOrderRuleIntentPayloadAndFrontier(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("t32 ordering", "test goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	t.Cleanup(func() { SetRuleNoiseResolver(nil) })
	SetRuleNoiseResolver(func(id string) (int, bool) {
		switch id {
		case "passive-rule":
			return 1, true
		case "loud-rule":
			return 4, true
		}
		return 0, false
	})

	passive, err := EnqueueIntent(IntentRequest{
		Store: es, Summary: "deterministic passive rule", Priority: 8,
		Extra: map[string]any{"rule_id": "passive-rule"}, Origin: "rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	loud, err := EnqueueIntent(IntentRequest{
		Store: es, Summary: "deterministic loud rule", Priority: 8,
		Extra: map[string]any{"rule_id": "loud-rule"}, Origin: "rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	llm, err := es.AddIntent(map[string]any{"summary": "llm intent", "priority": 10}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	node, err := es.GetNode(passive)
	if err != nil || node == nil {
		t.Fatalf("get passive intent: node=%v err=%v", node, err)
	}
	var payload struct {
		Noise *int `json:"noise"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Noise == nil || *payload.Noise != 1 {
		t.Fatalf("passive rule intent noise = %v, want 1", payload.Noise)
	}
	if got := IntentNoise(node.Payload); got != 1 {
		t.Fatalf("IntentNoise(passive) = %d, want 1", got)
	}

	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	assertOrder(t, fr, passive, llm, loud)
}

func TestNoiseOrderTypedHandoffNoiseFrontier(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("t31 typed handoff ordering", "test goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	passive, err := EnqueueIntent(IntentRequest{
		Store: es, Summary: "typed ladder handoff", Priority: 5,
		Extra: map[string]any{"noise": 0, "decision_source": "recipe"}, Origin: "recipe",
	})
	if err != nil {
		t.Fatal(err)
	}
	mid, err := EnqueueIntent(IntentRequest{
		Store: es, Summary: "recipe noise 2 handoff", Priority: 5,
		Extra: map[string]any{"noise": 2, "decision_source": "recipe"}, Origin: "recipe",
	})
	if err != nil {
		t.Fatal(err)
	}
	llm, err := es.AddIntent(map[string]any{"summary": "llm intent", "priority": 10}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	assertOrder(t, fr, passive, mid, llm)
}
