package subagent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/internal/norma/llm"
	"forge/internal/norma/tool"
	"forge/internal/norma/transcript"
)

type replyProvider struct {
	requests []llm.CompletionRequest
	err      error
}

func (p *replyProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.requests = append(p.requests, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "child answer"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *replyProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests = append(p.requests, req)
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("child answer")}}, "end_turn", llm.Usage{}, nil
}

func TestFilterTools(t *testing.T) {
	parent := tool.NewRegistry(tool.NewSleep(), tool.NewRead())
	if got := filterTools(nil, []string{"sleep"}); len(got.List()) != 0 {
		t.Fatalf("nil parent tools = %d, want 0", len(got.List()))
	}
	if got := filterTools(parent, nil); got != parent {
		t.Fatal("empty allowlist should preserve the parent registry")
	}
	got := filterTools(parent, []string{"sleep", "missing"})
	if len(got.List()) != 1 || got.List()[0].Name() != "sleep" {
		t.Fatalf("filtered tools = %#v", got.Schemas())
	}
}

func TestRunAndAgentToolBoundaries(t *testing.T) {
	p := &replyProvider{}
	cfg := Config{
		Provider:    p,
		ParentTools: tool.NewRegistry(tool.NewSleep()),
		Agents: map[string]Definition{
			"reader": {Description: "reads", Prompt: []string{"child system"}, Tools: []string{"sleep"}, MaxTurns: 2},
		},
		MaxDepth: 2,
	}
	text, err := Run(context.Background(), cfg, "reader", "inspect this", "/work")
	if err != nil || text != "child answer" {
		t.Fatalf("Run() = %q, %v", text, err)
	}
	if len(p.requests) != 1 || strings.Join(p.requests[0].System, ",") != "child system" || p.requests[0].Messages[0].Text() != "inspect this" {
		t.Fatalf("child request = %#v", p.requests)
	}
	if _, err := Run(context.Background(), cfg, "missing", "x", ""); err == nil || !strings.Contains(err.Error(), "unknown agent_type") {
		t.Fatalf("unknown Run error = %v", err)
	}

	agent := NewTool(cfg)
	res, err := agent.Call(context.Background(), json.RawMessage(`{"agent_type":"missing","prompt":"x"}`), &tool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "unknown agent_type") {
		t.Fatalf("unknown Agent result = %#v, %v", res, err)
	}
	deep := context.WithValue(context.Background(), depthKey, 2)
	res, err = agent.Call(deep, json.RawMessage(`{"agent_type":"reader","prompt":"x"}`), &tool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "recursion depth 2 exceeded") {
		t.Fatalf("depth Agent result = %#v, %v", res, err)
	}
	res, err = agent.Call(context.Background(), json.RawMessage(`{"agent_type":"reader","prompt":"x"}`), &tool.ToolContext{})
	if err != nil || res.IsError || res.Flatten() != "child answer" {
		t.Fatalf("Agent result = %#v, %v", res, err)
	}
}

func TestAgentToolReportsProviderFailure(t *testing.T) {
	cfg := Config{
		Provider: &replyProvider{err: errors.New("provider down")},
		Agents:   map[string]Definition{"worker": {}},
	}
	res, err := NewTool(cfg).Call(context.Background(), json.RawMessage(`{"agent_type":"worker","prompt":"x"}`), &tool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "subagent failed: provider down") {
		t.Fatalf("failed Agent result = %#v, %v", res, err)
	}
}

func TestRunPersistsSidechainWithoutParentSession(t *testing.T) {
	root := t.TempDir()
	cfg := Config{
		Provider:   &replyProvider{},
		Agents:     map[string]Definition{"worker": {}},
		Transcript: transcript.NewStore(root),
	}
	if _, err := Run(context.Background(), cfg, "worker", "persist me", ""); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(root, "*", "subagents", "*.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("sidechain paths = %v, %v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil || !strings.Contains(string(data), "persist me") || !strings.Contains(string(data), "child answer") {
		t.Fatalf("sidechain = %q, %v", data, err)
	}
}
