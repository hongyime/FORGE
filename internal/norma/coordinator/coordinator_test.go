package coordinator

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"forge/internal/norma/llm"
	"forge/internal/norma/permission"
	"forge/internal/norma/tool"
)

type mockProvider struct {
	reply string
	err   error
}

func (m *mockProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if m.err != nil {
			yield(llm.StreamEvent{}, m.err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: m.reply}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (m *mockProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if m.err != nil {
		return llm.Message{}, "", llm.Usage{}, m.err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(m.reply)}}, "end_turn", llm.Usage{}, nil
}

func TestConfigDefaults(t *testing.T) {
	cfg := Config{}
	prompts := cfg.workerPrompt()
	if len(prompts) != 1 || prompts[0] != DefaultWorkerPrompt {
		t.Fatalf("expected DefaultWorkerPrompt, got %v", prompts)
	}
	if mode := cfg.mode(); mode != permission.ModeAcceptEdits {
		t.Fatalf("expected ModeAcceptEdits, got %v", mode)
	}

	cfgOverride := Config{
		WorkerPrompt:   []string{"custom worker prompt"},
		PermissionMode: permission.ModeBypass,
	}
	if p := cfgOverride.workerPrompt(); len(p) != 1 || p[0] != "custom worker prompt" {
		t.Fatalf("expected custom worker prompt, got %v", p)
	}
	if m := cfgOverride.mode(); m != permission.ModeBypass {
		t.Fatalf("expected ModeBypass, got %v", m)
	}
}

func TestSubagentConfigAndAgentTool(t *testing.T) {
	reg := tool.NewRegistry()
	cfg := Config{
		Provider:    &mockProvider{reply: "done"},
		WorkerTools: reg,
		MaxDepth:    2,
		MaxTurns:    10,
	}

	sc := cfg.subagentConfig()
	if sc.MaxDepth != 2 {
		t.Errorf("sc.MaxDepth = %d, want 2", sc.MaxDepth)
	}
	def, ok := sc.Agents["worker"]
	if !ok {
		t.Fatalf("expected 'worker' agent definition")
	}
	if def.MaxTurns != 10 {
		t.Errorf("def.MaxTurns = %d, want 10", def.MaxTurns)
	}
	if def.PermissionMode != permission.ModeAcceptEdits {
		t.Errorf("def.PermissionMode = %v, want ModeAcceptEdits", def.PermissionMode)
	}

	agentTool := cfg.AgentTool()
	if agentTool == nil || agentTool.Name() != "Agent" {
		t.Fatalf("expected Agent tool, got %+v", agentTool)
	}
}

func TestSystemSegment(t *testing.T) {
	cfg := Config{}
	seg := cfg.SystemSegment()
	if !strings.Contains(seg, "# Coordinator mode") {
		t.Fatalf("expected coordinator mode header in %q", seg)
	}

	reg := tool.NewRegistry()
	reg.Add(tool.NewSleep())
	cfgWithTools := Config{WorkerTools: reg}
	segWithTools := cfgWithTools.SystemSegment()
	if !strings.Contains(segWithTools, "sleep") {
		t.Fatalf("expected tool list in segment to mention sleep, got %q", segWithTools)
	}
}

func TestRunParallel(t *testing.T) {
	ctx := context.Background()

	// 1. Empty tasks
	cfg := Config{Provider: &mockProvider{reply: "task result"}}
	results := cfg.RunParallel(ctx, nil)
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}

	// 2. Successful parallel runs
	tasks := []string{"task 1", "task 2", "task 3"}
	cfg = Config{
		Provider:    &mockProvider{reply: "worker completed"},
		MaxParallel: 2,
	}
	results = cfg.RunParallel(ctx, tasks)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Task != tasks[i] {
			t.Errorf("results[%d].Task = %q, want %q", i, r.Task, tasks[i])
		}
		if r.Output != "worker completed" {
			t.Errorf("results[%d].Output = %q, want %q", i, r.Output, "worker completed")
		}
		if r.Err != nil {
			t.Errorf("results[%d].Err = %v, want nil", i, r.Err)
		}
	}

	// 3. Error path
	errBoom := errors.New("boom")
	cfgErr := Config{
		Provider: &mockProvider{err: errBoom},
	}
	errResults := cfgErr.RunParallel(ctx, []string{"failing task"})
	if len(errResults) != 1 || errResults[0].Err == nil {
		t.Fatalf("expected error from failed worker, got %+v", errResults)
	}
}
