package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"forge/guard"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// recipeToolInvoker executes one recipe step through the real CoreTool, with
// the same permission check + PreToolUse/PostToolUse guard hooks the agents go
// through. It deliberately does not add a second approval system.
type recipeToolInvoker struct {
	tools     map[string]actool.CoreTool
	guard     *guard.Guard
	workDir   string
	maxOutput int
}

func (i *recipeToolInvoker) Call(ctx context.Context, name string, params map[string]any) (string, error) {
	tool, ok := i.tools[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return "", fmt.Errorf("recipe tool %q is not available in the agent assembly", name)
	}
	input, err := json.Marshal(params)
	if err != nil {
		return "", fmt.Errorf("encode %s params: %w", name, err)
	}
	if !toolAcceptsRawInput(tool) {
		if err := actool.ValidateInput(tool.InputSchema(), input); err != nil {
			return "", fmt.Errorf("invalid %s input: %w", name, err)
		}
	}
	pc := permission.Context{Mode: permission.ModeBypass, WorkingDir: i.workDir}
	dec := permission.Evaluate(ctx, permission.Request{
		ToolName: tool.Name(), Input: input,
		IsReadOnly:   tool.IsReadOnly(input),
		ToolDecision: tool.CheckPermissions(ctx, input, pc),
		Ctx:          pc,
	})
	if dec.Behavior != permission.Allow {
		msg := dec.Message
		if msg == "" {
			msg = "denied"
		}
		return "", fmt.Errorf("tool call not permitted: %s", msg)
	}
	if len(dec.UpdatedInput) > 0 {
		input = dec.UpdatedInput
	}
	if i.guard != nil {
		if block, msg, updated := i.guard.Hooks().PreToolUse(ctx, tool.Name(), input); block {
			return "", fmt.Errorf("blocked by guard: %s", msg)
		} else if len(updated) > 0 {
			input = updated
		}
	}
	tc := &actool.ToolContext{
		WorkingDir:     i.workDir,
		AgentID:        "recipe",
		ToolUseID:      fmt.Sprintf("recipe-%d", time.Now().UnixNano()),
		MaxOutputChars: i.maxOutput,
	}
	res, err := tool.Call(ctx, input, tc)
	if i.guard != nil {
		raw, _ := json.Marshal(res.Flatten())
		i.guard.Hooks().PostToolUse(ctx, tool.Name(), input, raw, res.IsError)
	}
	if err != nil {
		return res.Flatten(), err
	}
	out := res.Flatten()
	if res.IsError {
		return out, fmt.Errorf("tool %s reported an error: %s", tool.Name(), boundRecipeText(out, 300))
	}
	return out, nil
}

func toolAcceptsRawInput(t actool.CoreTool) bool {
	r, ok := t.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}
