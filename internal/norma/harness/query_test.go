package harness

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"testing"

	"forge/internal/norma/llm"
	"forge/internal/norma/permission"
	"forge/internal/norma/tool"
)

func TestSettlementUsesOneToolsDisabledConclusionAfterTimeout(t *testing.T) {
	var requests []llm.CompletionRequest
	calls := 0
	deps := QueryDeps{CallModelSync: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		requests = append(requests, req)
		calls++
		if calls == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type: llm.BlockToolUse, ID: "call-1", Name: "missing", Input: []byte("{}"),
			}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("final conclusion")}}, "end_turn", llm.Usage{}, nil
	}}

	terminal := collectTerminal(t, Query(context.Background(), QueryInput{
		Messages:     []llm.Message{llm.UserText("confirmed transcript")},
		Tools:        tool.NewRegistry(tool.NewRead()),
		MaxTurns:     1,
		NonStreaming: true,
		Settlement: &Settlement{
			Prompt:          "Conclude only from the transcript.",
			MaxTurns:        1,
			DisableAllTools: true,
		},
	}, deps))

	if terminal.Reason != ReasonMaxTurns {
		t.Fatalf("reason = %q, want %q", terminal.Reason, ReasonMaxTurns)
	}
	if terminal.Text != "final conclusion" || calls != 2 {
		t.Fatalf("text=%q calls=%d, want conclusion and one fallback call", terminal.Text, calls)
	}
	if len(requests[0].Tools) == 0 || len(requests[1].Tools) != 0 {
		t.Fatalf("tool schemas = %d then %d, want non-empty then disabled", len(requests[0].Tools), len(requests[1].Tools))
	}
	if got := requests[1].Messages[len(requests[1].Messages)-1].Text(); got != "Conclude only from the transcript." {
		t.Fatalf("conclusion prompt = %q", got)
	}
}

func TestSettlementUsesOneToolsDisabledConclusionAfterEmptyOutput(t *testing.T) {
	var requests []llm.CompletionRequest
	calls := 0
	deps := QueryDeps{CallModelSync: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		requests = append(requests, req)
		calls++
		if calls == 1 {
			return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("usable conclusion")}}, "end_turn", llm.Usage{}, nil
	}}

	terminal := collectTerminal(t, Query(context.Background(), QueryInput{
		Messages:     []llm.Message{llm.UserText("confirmed transcript")},
		Tools:        tool.NewRegistry(tool.NewRead()),
		NonStreaming: true,
		Settlement: &Settlement{
			Prompt:                "Conclude only from the transcript.",
			MaxTurns:              1,
			DisableAllTools:       true,
			ConcludeOnEmptyOutput: true,
		},
	}, deps))

	if terminal.Reason != ReasonCompleted {
		t.Fatalf("reason = %q, want %q", terminal.Reason, ReasonCompleted)
	}
	if terminal.Text != "usable conclusion" || calls != 2 {
		t.Fatalf("text=%q calls=%d, want conclusion and one fallback call", terminal.Text, calls)
	}
	if len(requests[1].Tools) != 0 {
		t.Fatalf("empty-output conclusion exposed %d tools", len(requests[1].Tools))
	}
}

func TestSettlementDoesNotRunHallucinatedConclusionTools(t *testing.T) {
	runs := 0
	probe := tool.Build(tool.Spec{
		Name:   "probe",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			runs++
			return tool.Text("ran"), nil
		},
	})
	calls := 0
	deps := QueryDeps{CallModelSync: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
			Type: llm.BlockToolUse, ID: "call", Name: "probe", Input: []byte("{}"),
		}}}, "tool_use", llm.Usage{}, nil
	}}

	terminal := collectTerminal(t, Query(context.Background(), QueryInput{
		Tools:          tool.NewRegistry(probe),
		MaxTurns:       1,
		NonStreaming:   true,
		PermissionMode: permission.ModeBypass,
		Settlement: &Settlement{
			Prompt:          "Conclude only from the transcript.",
			MaxTurns:        1,
			DisableAllTools: true,
		},
	}, deps))

	if terminal.Reason != ReasonMaxTurns || calls != 2 {
		t.Fatalf("reason=%q calls=%d", terminal.Reason, calls)
	}
	if runs != 1 {
		t.Fatalf("conclusion executed a disabled tool %d times", runs-1)
	}
}

func TestSettlementKeepsOriginalReasonWhenConclusionErrors(t *testing.T) {
	conclusionErr := errors.New("conclusion unavailable")
	calls := 0
	deps := QueryDeps{CallModelSync: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if calls == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type: llm.BlockToolUse, ID: "call-1", Name: "missing", Input: []byte("{}"),
			}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{}, "", llm.Usage{}, conclusionErr
	}}

	terminal := collectTerminal(t, Query(context.Background(), QueryInput{
		Tools:        tool.NewRegistry(tool.NewRead()),
		MaxTurns:     1,
		NonStreaming: true,
		Settlement: &Settlement{
			Prompt:          "Conclude only from the transcript.",
			MaxTurns:        1,
			DisableAllTools: true,
		},
	}, deps))

	if terminal.Reason != ReasonMaxTurns || !errors.Is(terminal.Err, conclusionErr) {
		t.Fatalf("reason=%q err=%v, want original reason and conclusion error", terminal.Reason, terminal.Err)
	}
}

func collectTerminal(t *testing.T, events iter.Seq2[Event, error]) *Terminal {
	t.Helper()
	var terminal *Terminal
	for event, err := range events {
		if err != nil {
			t.Fatal(err)
		}
		if event.Kind == KindResult {
			terminal = event.Terminal
		}
	}
	if terminal == nil {
		t.Fatal("query did not emit a terminal event")
	}
	return terminal
}
