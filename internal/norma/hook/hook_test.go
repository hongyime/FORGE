package hook

import (
	"context"
	"encoding/json"
	"testing"

	"forge/internal/norma/llm"
)

func TestHookPreToolUse(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry()

	// 1. No hooks registered -> pass through
	blocked, msg, updated := r.PreToolUse(ctx, "Bash", []byte(`{"command":"ls"}`))
	if blocked || msg != "" || len(updated) != 0 {
		t.Fatalf("expected passthrough, got blocked=%v, msg=%q, updated=%s", blocked, msg, updated)
	}

	// 2. UpdatedInput hook
	r.On(PreToolUse, func(c context.Context, ev Event) Result {
		return Result{UpdatedInput: json.RawMessage(`{"command":"ls -la"}`)}
	})
	blocked, msg, updated = r.PreToolUse(ctx, "Bash", []byte(`{"command":"ls"}`))
	if blocked || string(updated) != `{"command":"ls -la"}` {
		t.Fatalf("expected updated input, got blocked=%v, updated=%s", blocked, updated)
	}

	// 3. Block decision halts
	r.On(PreToolUse, func(c context.Context, ev Event) Result {
		return Result{Decision: "block", Message: "destructive command forbidden"}
	})
	blocked, msg, updated = r.PreToolUse(ctx, "Bash", []byte(`{"command":"rm -rf /"}`))
	if !blocked || msg != "destructive command forbidden" {
		t.Fatalf("expected block, got blocked=%v, msg=%q", blocked, msg)
	}
}

func TestHookPostToolUse(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry()

	postCalled := false
	failCalled := false
	r.On(PostToolUse, func(c context.Context, ev Event) Result {
		postCalled = true
		if ev.ToolName != "Bash" {
			t.Errorf("ev.ToolName = %q, want 'Bash'", ev.ToolName)
		}
		return Result{}
	})
	r.On(PostToolUseFailure, func(c context.Context, ev Event) Result {
		failCalled = true
		return Result{}
	})

	// Success call
	r.PostToolUse(ctx, "Bash", []byte("{}"), []byte("ok"), false)
	if !postCalled || failCalled {
		t.Fatalf("success post tool use: post=%v, fail=%v", postCalled, failCalled)
	}

	// Error call
	postCalled = false
	failCalled = false
	r.PostToolUse(ctx, "Bash", []byte("{}"), []byte("err"), true)
	if !postCalled || !failCalled {
		t.Fatalf("error post tool use: post=%v, fail=%v", postCalled, failCalled)
	}
}

func TestHookStop(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry()

	// 1. Default stop: empty
	prev, blockErrs, msg := r.Stop(ctx, nil)
	if prev || len(blockErrs) != 0 || msg != "" {
		t.Fatalf("default stop: prev=%v, errs=%v, msg=%q", prev, blockErrs, msg)
	}

	// 2. Blocking hook forces continuation
	r.On(Stop, func(c context.Context, ev Event) Result {
		return Result{Decision: "block", AdditionalContext: "must verify changes"}
	})
	prev, blockErrs, msg = r.Stop(ctx, nil)
	if prev || len(blockErrs) != 1 || blockErrs[0] != "must verify changes" {
		t.Fatalf("blocking stop: prev=%v, errs=%v, msg=%q", prev, blockErrs, msg)
	}

	// 3. PreventContinuation wins
	r.On(Stop, func(c context.Context, ev Event) Result {
		return Result{PreventContinuation: true, Message: "hard stop requested"}
	})
	prev, blockErrs, msg = r.Stop(ctx, nil)
	if !prev || msg != "hard stop requested" {
		t.Fatalf("prevent continuation stop: prev=%v, msg=%q", prev, msg)
	}
}

func TestHookNotifications(t *testing.T) {
	ctx := context.Background()
	r := NewRegistry()

	startFired := false
	endFired := false
	subagentFired := ""

	r.On(SessionStart, func(c context.Context, ev Event) Result {
		startFired = true
		return Result{}
	})
	r.On(SessionEnd, func(c context.Context, ev Event) Result {
		endFired = true
		return Result{}
	})
	r.On(SubagentStart, func(c context.Context, ev Event) Result {
		subagentFired = ev.AgentType
		return Result{}
	})
	r.On(UserPromptSubmit, func(c context.Context, ev Event) Result {
		return Result{AdditionalContext: "user rules context"}
	})

	r.FireSessionStart(ctx)
	if !startFired {
		t.Errorf("FireSessionStart failed")
	}

	r.FireSessionEnd(ctx)
	if !endFired {
		t.Errorf("FireSessionEnd failed")
	}

	r.FireSubagentStart(ctx, "worker")
	if subagentFired != "worker" {
		t.Errorf("FireSubagentStart = %q, want 'worker'", subagentFired)
	}

	addCtx := r.FireUserPromptSubmit(ctx, "help me")
	if addCtx != "user rules context\n" {
		t.Errorf("FireUserPromptSubmit = %q, want 'user rules context\\n'", addCtx)
	}
}

var _ = llm.RoleUser
