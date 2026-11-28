package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"forge/agent/behavior"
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
	behavior  *behavior.Profile
	// persona is the HTTP identity injected into scanner commands for this task.
	// nil means the process-wide default (persona 0). One persona per task,
	// seeded by task id, so all of a task's tool traffic presents one identity.
	persona *HTTPProfile
	// registerHostTarget, when set, registers a target host -> persona TLS target
	// with the recording proxy before a command runs, so the upstream uTLS
	// ClientHello for that host matches this task's persona even under
	// concurrency. nil = no per-host registration (process-wide default applies).
	registerHostTarget func(host, target string)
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
	// Pace the action, not the decision: the step has already passed every gate.
	if i.behavior != nil {
		if _, err := i.behavior.BeforeInvocation(ctx); err != nil {
			return "", err
		}
	}
	// Human-emulation HTTP realism: rewrite scanner commands and refuse canary
	// URLs before the shell can resolve them. Default-on, no approval gate.
	if strings.EqualFold(tool.Name(), "bash") {
		if i.persona != nil && i.persona.ProxyURL != "" {
			var bashInput struct {
				Command string `json:"command"`
			}
			if err := json.Unmarshal(input, &bashInput); err != nil {
				return "", fmt.Errorf("decode bash input: %w", err)
			}
			if err := assertCommandProxyCapabilities(ctx, bashInput.Command); err != nil {
				return "", err
			}
		}
		// Register the target hosts this command will hit with this task's
		// persona TLS target, so the proxy presents the matching uTLS ClientHello
		// per host (no cross-task race). Best-effort; harmless if capture is off.
		if i.registerHostTarget != nil && i.persona != nil {
			registerCommandHosts(input, string(i.persona.TLSTarget), i.registerHostTarget)
		}
		hardened, err := hardenRecipeBashInput(input, i.persona)
		if err != nil {
			return "", err
		}
		input = hardened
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
