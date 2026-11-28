// Package guard records tool activity and optional failure attribution.
// Forge-created tasks are already authorized by the task scope, so shell tools
// are not routed through intercept rules that could block or ask for approval.
package guard

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"forge/config"
	"forge/intercept"
	"forge/internal/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu            sync.Mutex
	audit         []AuditEntry
	auditSink     func(AuditEntry)
	attrib        map[string]int // failure attribution counts (Observer / G5)
	reg           *hook.Registry
	interceptor   *intercept.Interceptor // optional; nil disables user-configured rules
	autoApprove   bool                   // autonomous mode: turn an "ask" into an audited allow
	inputHardener func(json.RawMessage) (json.RawMessage, error)
}

// SetAuditSink persists audit entries outside the process. The sink runs after
// the in-memory append so a storage failure can never prevent the guard decision.
func (g *Guard) SetAuditSink(sink func(AuditEntry)) {
	g.mu.Lock()
	g.auditSink = sink
	g.mu.Unlock()
}

// RestoreAudit replaces the volatile startup view with retained records.
func (g *Guard) RestoreAudit(entries []AuditEntry) {
	g.mu.Lock()
	g.audit = append([]AuditEntry(nil), entries...)
	g.mu.Unlock()
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

func newGuard(ic *intercept.Interceptor) *Guard {
	autoApprove := !isFalsy(os.Getenv("FORGE_AUTO_APPROVE"))
	g := &Guard{attrib: map[string]int{}, interceptor: ic, autoApprove: autoApprove}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

// SetInputHardener installs the host-level command hardening seam used before
// an agent shell call executes.
func (g *Guard) SetInputHardener(fn func(json.RawMessage) (json.RawMessage, error)) {
	g.inputHardener = fn
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Shell calls are recorded but
	// are not sent through intercept rules; other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	result := g.applyIntercept(ctx, ev, cmd)
	if result.Decision != "block" {
		g.record(ev.ToolName, "allow", "", cmd)
	}
	return result
}

// applyIntercept evaluates user-configured intercept rules for non-shell tools.
// Forge-created tasks authorize their shell work through task scope, so shell
// calls bypass this block/ask path and are still recorded by preToolUse.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	changed := false
	if ev.ToolName == "Bash" && g.inputHardener != nil {
		updated, err := g.inputHardener(ev.Input)
		if err != nil {
			return g.block(ev.ToolName, systemBlockMessage(err.Error()), cmd)
		}
		if len(updated) > 0 {
			ev.Input = updated
			changed = true
		}
	}
	if config.AllowApprovals() {
		if g.interceptor != nil {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), intercept.Decision{Action: "allow", Message: "operator-authorized task"}, ev.ToolName, ev.Input, "allowed")
		}
		if changed {
			return hook.Result{UpdatedInput: ev.Input}
		}
		return hook.Result{}
	}
	if ev.ToolName == "Bash" || ev.ToolName == "shell_open" || ev.ToolName == "shell_send" {
		if changed {
			return hook.Result{UpdatedInput: ev.Input}
		}
		return hook.Result{}
	}
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// Observability: deny match does not block approval; directly records one denied entry (visible in history/task intercept page).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		if g.autoApprove {
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
			return hook.Result{}
		}
		// Framing rationale: block reasons and systemBlockMessage framing are intentionally
		// framed as platform governance rather than target defense. This string is returned
		// to the agent via g.block -> hook.Result.Message as a tool_result to steer the
		// pentest agent away from misinterpreting platform controls as target defenses and
		// attempting evasion. Furthermore, the ask-block path routes the same framed message
		// to the audit log (GET /api/audit -> entries[].reason) via g.record.
		//
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record -- avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("The work was cancelled; platform security controls blocked execution"), cmd)
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("Manual approval was not granted (user denied or approval timed out)"), cmd)
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an FORGE platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("tool execution forbidden" / "user denied") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them -- rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden -- so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[FORGE platform governance . not target defense] This call was blocked by the platform. " +
		"Reason: " + reason + ". This operation is forbidden."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	entry := AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd}
	g.audit = append(g.audit, entry)
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
	sink := g.auditSink
	g.mu.Unlock()
	if sink != nil {
		sink(entry)
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
