package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"forge/agent/behavior"
	"forge/guard"
	"forge/internal/norma/hook"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

func countingBashTool(calls *int) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:     "Bash",
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			*calls++
			return actool.Text("ran"), nil
		},
	})
}

func TestRecipeToolInvokerPacesBeforeExecution(t *testing.T) {
	calls := 0
	var slept []time.Duration
	now := time.Date(2026, time.October, 30, 10, 0, 0, 0, time.Local)
	profile := behavior.New(behavior.Options{
		Config: behavior.Config{DwellMin: 10 * time.Millisecond, DwellMax: 20 * time.Millisecond},
		Seed:   5,
		Now:    func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		},
	})
	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": countingBashTool(&calls)},
		workDir:   t.TempDir(),
		maxOutput: 8192,
		behavior:  profile,
	}

	out, err := inv.Call(context.Background(), "bash", map[string]any{"command": "echo hi"})
	if err != nil || out != "ran" {
		t.Fatalf("call out=%q err=%v", out, err)
	}
	if calls != 1 {
		t.Fatalf("tool calls = %d, want 1", calls)
	}
	if len(slept) != 1 {
		t.Fatalf("paced %d times, want exactly 1 before execution", len(slept))
	}
	if d := slept[0]; d < 10*time.Millisecond || d > 20*time.Millisecond {
		t.Fatalf("pace = %s, want within [10ms, 20ms]", d)
	}
}

func TestRecipeToolInvokerDoesNotPaceBlockedSteps(t *testing.T) {
	calls := 0
	var slept int
	profile := behavior.New(behavior.Options{
		Seed: 5,
		Sleep: func(context.Context, time.Duration) error {
			slept++
			return nil
		},
	})
	blocking := guard.New()
	blocking.Hooks().On(hook.PreToolUse, func(context.Context, hook.Event) hook.Result {
		return hook.Result{Decision: "block", Message: "recipe policy"}
	})
	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": countingBashTool(&calls)},
		guard:     blocking,
		workDir:   t.TempDir(),
		maxOutput: 8192,
		behavior:  profile,
	}

	if _, err := inv.Call(context.Background(), "bash", map[string]any{"command": "echo hi"}); err == nil {
		t.Fatal("blocked step returned no error")
	}
	if calls != 0 {
		t.Fatalf("tool calls = %d, want 0", calls)
	}
	if slept != 0 {
		t.Fatalf("paced %d times for a blocked step, want 0", slept)
	}
}

func TestNewBehaviorProfileIsDefaultOn(t *testing.T) {
	p := newBehaviorProfile()
	if p == nil {
		t.Fatal("newBehaviorProfile returned nil")
	}
	if p.MaxConcurrency() <= 0 {
		t.Fatalf("MaxConcurrency = %d, want the built-in default", p.MaxConcurrency())
	}
	if p.InterHostPause() <= 0 {
		t.Fatal("InterHostPause = 0, want a non-zero default")
	}
}
