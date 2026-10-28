package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/guard"
	"forge/internal/norma/hook"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

func TestRecipeToolInvokerHonoursGuardAndPermissions(t *testing.T) {
	calls := 0
	buildTool := func(perm func(context.Context, json.RawMessage, permission.Context) permission.Decision) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        "Bash",
			ReadOnly:    func(json.RawMessage) bool { return true },
			Permissions: perm,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				calls++
				return actool.Text("ran"), nil
			},
		})
	}
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}

	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": buildTool(allow)},
		workDir:   t.TempDir(),
		maxOutput: 8192,
	}
	if out, err := inv.Call(context.Background(), "bash", map[string]any{"command": "echo hi"}); err != nil || out != "ran" {
		t.Fatalf("allow path out=%q err=%v calls=%d", out, err, calls)
	}

	blocking := guard.New()
	blocking.Hooks().On(hook.PreToolUse, func(context.Context, hook.Event) hook.Result {
		return hook.Result{Decision: "block", Message: "recipe policy"}
	})
	inv.guard = blocking
	calls = 0
	if _, err := inv.Call(context.Background(), "bash", map[string]any{"command": "echo hi"}); err == nil || !strings.Contains(err.Error(), "blocked by guard") {
		t.Fatalf("guard block err=%v", err)
	}
	if calls != 0 {
		t.Fatalf("guard-blocked step executed %d times, want 0", calls)
	}

	denied := &recipeToolInvoker{
		tools: map[string]actool.CoreTool{"bash": buildTool(func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Denied("blocked by policy")
		})},
		workDir:   t.TempDir(),
		maxOutput: 8192,
	}
	calls = 0
	if _, err := denied.Call(context.Background(), "bash", map[string]any{"command": "echo hi"}); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("permission deny err=%v", err)
	}
	if calls != 0 {
		t.Fatalf("denied step executed %d times, want 0", calls)
	}
}
