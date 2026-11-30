package agentcore

import (
	"context"
	"iter"
	"strings"
	"testing"

	"forge/internal/norma/compaction"
	"forge/internal/norma/harness"
	"forge/internal/norma/llm"
	"forge/internal/norma/memory"
	"forge/internal/norma/tool"
)

type captureProvider struct{ requests []llm.CompletionRequest }

func (p *captureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.requests = append(p.requests, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{InputTokens: 3, OutputTokens: 2}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *captureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests = append(p.requests, req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{InputTokens: 3, OutputTokens: 2}, nil
}

type fakeCompactor struct{}

func (fakeCompactor) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message { return msgs }
func (fakeCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (fakeCompactor) IsOverflow(error) bool { return false }

type promptHooks struct{ starts, submits int }

func (h *promptHooks) FireSessionStart(context.Context) { h.starts++ }
func (h *promptHooks) FireUserPromptSubmit(context.Context, string) string {
	h.submits++
	return "hook context"
}
func (*promptHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (*promptHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (*promptHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func hasTool(s *Session, name string) bool {
	_, ok := s.registry.Get(name)
	return ok
}

func TestNewSessionOptionsAndWarnings(t *testing.T) {
	var warnings []string
	extra := tool.Build(tool.Spec{Name: "extra", Schema: map[string]any{"type": "object"}})
	s := NewSession(Options{
		Tools:                  []tool.CoreTool{extra},
		DeferredTools:          []string{"extra"},
		EnableWebFetch:         true,
		EnableWebSearch:        true,
		Todos:                  tool.NewTodoStore(),
		AskUser:                func(context.Context, tool.Question) tool.Answer { return tool.Answer{} },
		DisableBackgroundTasks: true,
		SystemPrompt:           []string{"base"},
		AppendSystemPrompt:     []string{"append"},
		Compaction:             &compaction.Config{},
		Compactor:              fakeCompactor{},
		OnWarn:                 func(msg string) { warnings = append(warnings, msg) },
	})
	defer s.Close()

	if s.opts.PermissionMode == "" {
		t.Fatal("NewSession left the permission mode unset")
	}
	if s.compactor == nil || len(warnings) != 1 || !strings.Contains(warnings[0], "Compaction is IGNORED") {
		t.Fatalf("compactor precedence warning = %q, compactor = %T", warnings, s.compactor)
	}
	for _, name := range []string{"extra", "SearchExtraTools", "ExecuteExtraTool", "WebFetch", "web_search", "TodoWrite", "AskUserQuestion"} {
		if !hasTool(s, name) {
			t.Errorf("missing opted-in tool %q", name)
		}
	}
	if s.UnlockSet() == nil || !s.UnlockSet().Has("extra") {
		t.Fatal("deferred tool was not unlocked by default")
	}
	if got := s.system(); strings.Join(got, ",") != "base,append" {
		t.Fatalf("system() = %q, want base then append", got)
	}
}

func TestSessionPromptRunAndLifecycle(t *testing.T) {
	p := &captureProvider{}
	s := NewSession(Options{
		Provider:               p,
		SystemPrompt:           []string{"static"},
		AppendSystemPrompt:     []string{"dynamic"},
		DynamicBoundary:        1,
		DisableBackgroundTasks: true,
		SystemReminderFunc:     func() string { return "remember this" },
		Tools:                  []tool.CoreTool{tool.NewSleep()},
	})
	defer s.Close()

	got, err := Run(context.Background(), Options{Provider: p, DisableBackgroundTasks: true}, "one shot")
	if err != nil || got != "done" {
		t.Fatalf("Run() = %q, %v", got, err)
	}
	for range s.Prompt(context.Background(), "hello") {
	}
	if len(p.requests) != 2 {
		t.Fatalf("provider requests = %d, want 2", len(p.requests))
	}
	req := p.requests[1]
	if strings.Join(req.System, ",") != "static,dynamic" || req.DynamicBoundary != 1 {
		t.Fatalf("system request = %#v, boundary = %d", req.System, req.DynamicBoundary)
	}
	if len(req.Messages) != 2 || !strings.Contains(req.Messages[0].Text(), "system-reminder") || req.Messages[1].Text() != "hello" {
		t.Fatalf("request messages = %#v", req.Messages)
	}
	if len(s.Messages()) != 2 || s.Messages()[1].Text() != "done" || s.Usage().OutputTokens != 2 {
		t.Fatalf("session state was not updated: messages=%#v usage=%#v", s.Messages(), s.Usage())
	}
	s.Reset()
	if len(s.Messages()) != 0 || s.Usage() != (llm.Usage{}) {
		t.Fatalf("Reset() left state: messages=%#v usage=%#v", s.Messages(), s.Usage())
	}
}

func TestResumeAndMessageCleanup(t *testing.T) {
	s := NewSession(Options{DisableBackgroundTasks: true})
	if err := s.Resume("old"); err == nil || !strings.Contains(err.Error(), "requires Options.Transcript") {
		t.Fatalf("Resume without transcript error = %v", err)
	}
	msgs := []llm.Message{
		llm.UserText("keep"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "Bash"}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "Read"}}},
	}
	clean := cleanResumed(msgs)
	if len(clean) != 1 || clean[0].Text() != "keep" {
		t.Fatalf("cleanResumed() = %#v", clean)
	}
	reminder := buildSystemReminder("extra")
	if !strings.Contains(reminder, "# currentDate") || !strings.Contains(reminder, "extra") || !strings.HasSuffix(reminder, "</system-reminder>") {
		t.Fatalf("buildSystemReminder() = %q", reminder)
	}
}

func TestSessionBackgroundTaskToolsLifecycle(t *testing.T) {
	s := NewSession(Options{Tools: []tool.CoreTool{tool.NewSleep()}})
	if s.tasks == nil {
		t.Fatal("background manager was not created")
	}
	for _, name := range []string{"TaskOutput", "TaskStop", "TaskList", "Monitor"} {
		if !hasTool(s, name) {
			t.Errorf("missing background tool %q", name)
		}
	}
	if err := s.Close(); err != nil || s.tasks != nil {
		t.Fatalf("Close() = %v, tasks=%#v", err, s.tasks)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() = %v", err)
	}
}

func TestPromptFiresHooksAndInjectsContext(t *testing.T) {
	p := &captureProvider{}
	h := &promptHooks{}
	s := NewSession(Options{Provider: p, Hooks: h, DisableBackgroundTasks: true})
	defer s.Close()
	for range s.Prompt(context.Background(), "first") {
	}
	for range s.Prompt(context.Background(), "second") {
	}
	if h.starts != 1 || h.submits != 2 {
		t.Fatalf("hook calls starts=%d submits=%d", h.starts, h.submits)
	}
	if len(p.requests) != 2 || !strings.Contains(p.requests[0].Messages[len(p.requests[0].Messages)-1].Text(), "first\n\nhook context") || !strings.Contains(p.requests[1].Messages[len(p.requests[1].Messages)-1].Text(), "second\n\nhook context") {
		t.Fatalf("hook-injected requests = %#v", p.requests)
	}
}

func TestPromptAutoInjectsRelevantMemory(t *testing.T) {
	store := memory.NewStore(t.TempDir())
	if err := store.Save(memory.Memory{Name: "Forge policy", Description: "testing policy", Type: memory.TypeProject, Content: "Always retain evidence."}); err != nil {
		t.Fatal(err)
	}
	p := &captureProvider{}
	s := NewSession(Options{Provider: p, Memory: &MemoryOptions{Store: store, AutoInject: true}, DisableBackgroundTasks: true})
	defer s.Close()
	for range s.Prompt(context.Background(), "what is the forge policy?") {
	}
	if len(p.requests) != 1 || !strings.Contains(p.requests[0].Messages[len(p.requests[0].Messages)-1].Text(), "Always retain evidence.") {
		t.Fatalf("memory request = %#v", p.requests)
	}
}

var _ harness.Compactor = fakeCompactor{}
