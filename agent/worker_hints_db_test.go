package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "forge/internal/norma/tool"
)

func TestWorkerProposedHintsAreDeduped(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("w3-04 hint dedup", "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	ts := NewToolSet(d.Exploration(expID), "worker-1")

	var hint actool.CoreTool
	for _, tool := range ts.WorkerTools() {
		switch tool.Name() {
		case "add_hint":
			hint = tool
		case "add_intent":
			t.Fatal("workers must never be able to dispatch intents")
		}
	}
	if hint == nil {
		t.Fatal("worker toolset has no add_hint")
	}
	add := func(text string) string {
		raw, _ := json.Marshal(map[string]any{"text": text})
		res, err := hint.Call(context.Background(), raw, &actool.ToolContext{})
		if err != nil {
			t.Fatalf("add_hint call: %v", err)
		}
		return res.Flatten()
	}
	if out := add("focus on the admin panel"); !strings.Contains(out, "hint added") {
		t.Fatalf("first hint = %q", out)
	}
	if out := add("  FOCUS on the admin panel "); !strings.Contains(out, "already exists") {
		t.Fatalf("duplicate hint = %q", out)
	}
	hints, err := d.Exploration(expID).ListByKind("hint", 0)
	if err != nil || len(hints) != 1 {
		t.Fatalf("hints = %d, err = %v; want exactly 1", len(hints), err)
	}
}
