package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRegistryOperations(t *testing.T) {
	r := NewRegistry()
	if len(r.List()) != 0 {
		t.Fatalf("expected empty registry, got %d", len(r.List()))
	}

	sleepTool := NewSleep()
	r.Add(sleepTool)

	if len(r.List()) != 1 {
		t.Fatalf("expected 1 tool in registry, got %d", len(r.List()))
	}

	got, ok := r.Get("sleep")
	if !ok || got.Name() != "sleep" {
		t.Fatalf("failed to Get('sleep'): ok=%v, got=%+v", ok, got)
	}

	// Re-add replaces and preserves order
	r.Add(sleepTool)
	if len(r.List()) != 1 {
		t.Fatalf("re-add should not duplicate in list, got %d", len(r.List()))
	}

	schemas := r.Schemas()
	if len(schemas) != 1 || schemas[0].Name != "sleep" {
		t.Fatalf("unexpected schemas: %+v", schemas)
	}
}

func TestSleepToolExecution(t *testing.T) {
	sleepTool := NewSleep()
	if !sleepTool.IsReadOnly(nil) {
		t.Error("sleep tool should be read only")
	}

	// Normal run with 0 -> clamped to 1s
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// Should be interrupted by context timeout
	res, err := sleepTool.Call(ctx, json.RawMessage(`{"seconds": 5}`), nil)
	if err != nil {
		t.Fatalf("sleep tool returned error: %v", err)
	}
	if !strings.Contains(res.Content[0].Text, "sleep interrupted") {
		t.Fatalf("expected 'sleep interrupted', got %q", res.Content[0].Text)
	}
}
