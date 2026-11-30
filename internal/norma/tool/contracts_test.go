package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func callTool(t *testing.T, tool CoreTool, raw string, tc *ToolContext) Result {
	t.Helper()
	result, err := tool.Call(t.Context(), json.RawMessage(raw), tc)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAskUserQuestionContracts(t *testing.T) {
	if got, err := NewAskUserQuestion(nil).Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed question = %#v, %v", got, err)
	}
	if got := callTool(t, NewAskUserQuestion(nil), `{"questions":[]}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "no questions") {
		t.Fatalf("empty questions = %#v", got)
	}
	if got := callTool(t, NewAskUserQuestion(nil), `{"questions":[{"question":"continue?","options":[]}]}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "no question handler") {
		t.Fatalf("nil handler = %#v", got)
	}
	var seen Question
	tool := NewAskUserQuestion(func(_ context.Context, q Question) Answer {
		seen = q
		return Answer{Selected: []string{"yes", "later"}}
	})
	got := callTool(t, tool, `{"questions":[{"header":"Next","question":"continue?","multiSelect":true,"options":[{"label":"yes","description":"proceed"}]}]}`, nil)
	if got.IsError || got.Flatten() != "Q: continue?\nA: yes, later" || !seen.MultiSelect || seen.Options[0].Description != "proceed" {
		t.Fatalf("question result=%#v seen=%#v", got, seen)
	}
}

func TestTodoContracts(t *testing.T) {
	store := NewTodoStore()
	if got, err := store.Tool().Call(t.Context(), []byte("{"), nil); err == nil || got.IsError {
		t.Fatalf("malformed todo = %#v, %v", got, err)
	}
	got := callTool(t, store.Tool(), `{"todos":[{"content":"inspect","status":"in_progress"},{"content":"report","status":"pending"}]}`, nil)
	if got.IsError || got.Flatten() != todoAck || RenderTodoReminder(store.List()) != "1. [in_progress] inspect\n2. [pending] report" {
		t.Fatalf("todo result=%#v list=%#v", got, store.List())
	}
	items := store.List()
	items[0].Content = "mutated"
	if store.List()[0].Content != "inspect" || RenderTodoReminder(nil) != "" {
		t.Fatalf("TodoStore leaked its state: %#v", store.List())
	}
}

func TestDeferredToolsEnforceDiscoveryUnlockAndSchema(t *testing.T) {
	var received string
	deferred := Build(Spec{
		Name:        "mcp__scope__list_projects",
		Description: "List projects in scope",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"project": map[string]any{"type": "string"},
		}, "required": []any{"project"}},
		Run: func(_ context.Context, raw json.RawMessage, _ *ToolContext) (Result, error) {
			received = string(raw)
			return Text("called"), nil
		},
	})
	reg := NewRegistry(deferred)
	search := NewSearchExtraTools(reg, []string{deferred.Name()})
	if got := callTool(t, search, `{"query":""}`, nil); !got.IsError {
		t.Fatalf("empty search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"select:list_projects"}`, nil); got.IsError || !strings.Contains(got.Flatten(), deferred.Name()) || !strings.Contains(got.Flatten(), "params schema") {
		t.Fatalf("suffix search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"scope projects"}`, nil); got.IsError || !strings.Contains(got.Flatten(), deferred.Name()) {
		t.Fatalf("keyword search = %#v", got)
	}
	if got := callTool(t, search, `{"query":"missing"}`, nil); got.IsError || !strings.Contains(got.Flatten(), "No matching") {
		t.Fatalf("missing search = %#v", got)
	}

	unlock := NewUnlockSet()
	execute := NewExecuteExtraTool(reg, unlock)
	if got := callTool(t, execute, `not-json`, nil); !got.IsError || !strings.Contains(got.Flatten(), "invalid character") {
		t.Fatalf("malformed execute = %#v", got)
	}
	if got := callTool(t, execute, `{}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "tool_name is required") {
		t.Fatalf("missing name = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"missing"}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "unknown tool") {
		t.Fatalf("unknown tool = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{"project":"x"}}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "not unlocked") {
		t.Fatalf("locked tool = %#v", got)
	}
	unlock.Add(deferred.Name())
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{}}`, nil); !got.IsError || !strings.Contains(got.Flatten(), "missing required") {
		t.Fatalf("invalid params = %#v", got)
	}
	if got := callTool(t, execute, `{"tool_name":"mcp__scope__list_projects","params":{"project":"p"}}`, nil); got.IsError || got.Flatten() != "called" || received != `{"project":"p"}` {
		t.Fatalf("executed tool = %#v received=%q", got, received)
	}
	if got := NewUnlockSet("b", "a"); strings.Join(got.List(), ",") != "a,b" || !strings.Contains(RenderDeferredToolsBlock([]string{"b", "a"}), "a\nb") || RenderDeferredToolsBlock(nil) != "" {
		t.Fatal("unlock/deferred rendering is not stable")
	}
}

func TestSchemaAndOutputContracts(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"name":  map[string]any{"type": "string"},
		"count": map[string]any{"type": "integer"},
		"ok":    map[string]any{"type": "boolean"},
		"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "number"}},
	}, "required": []any{"name", "count"}}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"name":"x","count":2,"ok":true,"tags":[1.5]}`, true},
		{`{"name":"x"}`, false},
		{`{"name":2,"count":2}`, false},
		{`{"name":"x","count":2.5}`, false},
		{`{"name":"x","count":2,"tags":["bad"]}`, false},
		{`{`, false},
	} {
		err := ValidateInput(schema, json.RawMessage(tc.raw))
		if (err == nil) != tc.want {
			t.Fatalf("ValidateInput(%s) = %v, want valid=%v", tc.raw, err, tc.want)
		}
	}
	if ValidateInput(nil, []byte("not json")) != nil {
		t.Fatal("nil schema should accept raw input")
	}

	tc := &ToolContext{MaxOutputChars: 4}
	if got := Capture(tc, "abcdefgh"); !strings.Contains(got, "characters truncated") || !strings.HasPrefix(got, "ab") || !strings.HasSuffix(got, "gh") {
		t.Fatalf("truncated capture = %q", got)
	}
	dir := t.TempDir()
	spill := &ToolContext{MaxOutputChars: 4, OutputDir: dir, WorkingDir: dir}
	got := Capture(spill, "abcdefgh")
	if !strings.Contains(got, "<persisted-output>") || !strings.Contains(got, "output-") || CaptureOnce(spill, got) != got {
		t.Fatalf("spilled capture = %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("spill files = %v, %v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil || string(data) != "abcdefgh" {
		t.Fatalf("spill content = %q, %v", data, err)
	}
	if head, lines := headWithinBudget("one\ntwo\n", 5); head != "one\n" || lines != 1 {
		t.Fatalf("headWithinBudget = %q, %d", head, lines)
	}
	if !isBinary([]byte("x\x00")) || isBinary([]byte("text")) || resolvePath(&ToolContext{WorkingDir: "/tmp/root"}, "child") != "/tmp/root/child" {
		t.Fatal("output helper contract failed")
	}
}
