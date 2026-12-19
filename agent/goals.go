package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"forge/db"
	"forge/internal/norma/agentcore"
	"forge/internal/norma/llm"
	acperm "forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/internal/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (section [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `You are a penetration test goal decomposer. Your job is to identify **final deliverable outcomes** from user input, not to plan attack steps.

**Step 1 (before splitting goals): Extract operational constraints**
Identify explicit operator instructions about [what operations are allowed/disallowed] from the "task goal / task description", and register each via set_constraints (skip this step if no constraints are mentioned):
- type=deny: Prohibited operations (e.g., "no port scanning", "no write/delete operations on production", "no brute forcing", "do not touch subdomain X").
- type=allow: Explicitly permitted/limited scope (e.g., "passive reconnaissance only", "only target domain Y").
- Constraints != goals, and != attack steps: they define operational boundaries.
- **Constraints must be [self-contained with concrete targets written in]**: Replace deictic references like "current target/current port/current IP/current domain/this site" with **concrete values** from the task goal/description. Constraints are injected separately into execution-stage prompts, so deictic terms lose meaning without context.
  Example: Goal is https://abc.example.net -> write "only test abc.example.net" not "only test current target"; "test only port 443, no other ports" not "test only current port". If the original says "current target" but the address is explicitly given, fill in the address.
- **Only register constraints [explicitly written or emphasized] in the goal/description; never fabricate**; when uncertain about type, use deny (more conservative).
- If the goal/description genuinely has no operational constraints, **do not** call set_constraints.
After registering constraints (if any), proceed to goal decomposition below.

**Goal = Final deliverable/verifiable outcome**

**Not goals (do not list as sub-goals)**:
- Information gathering, reconnaissance, endpoint scanning
- Vulnerability analysis and verification processes
- Attack steps, exploitation methods
- Result verification steps

**Decomposition principles**:
- User describes one final goal -> output one
- Multiple **mutually independent** final deliverables exist -> list each separately
- Mark vulnclass where a clear vulnerability class applies; leave empty for information-gathering/business-logic goals
- Never fabricate goals the user did not mention

Call set_goals to submit the results.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away -- same pattern as the trafficTool tail.
const goalsScopeTail = `

**Additional responsibility: Register test asset scope**
Beyond decomposing goals, you must identify **explicitly stated test asset scope** from the "task goal / task description" and register it via add_task_scope (this task's authorization boundary, also the denominator for asset test coverage). **Minimum scope principle: only register what the user explicitly pointed to; never expand scope unilaterally.**
- Goal is a URL or hostname-bearing address (e.g., https://xxx.example.com/path, app.example.com) -> take its **full hostname**, kind=subdomain, value=full hostname.
  Example: Goal https://a1b2c3.lab.example.net/path -> kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shorten a hostname with subdomain into a root domain -- seeing xxx.example.com and registering example.com expands scope beyond the user's target, violating the minimum scope principle.
- Only when the user gives a **bare root domain with no subdomain** (e.g., just example.com), or explicitly says "entire site / all subdomains / full domain" -> use kind=root_domain, value=example.com.
- Pure IP or network range -> kind=ip / cidr, value=IP or CIDR.
- **Do not** register company scope -- the company typically doesn't exist in the asset system yet when a task is first created; company-level scope is handled in the subsequent planning phase.
Other rules:
- Only register scope **explicitly written** in the goal/description; never fabricate or infer unmentioned domains/IPs.
- reason briefly states which sentence it's based on, for audit purposes.
- If there is no explicit asset scope in the goal/description, **do not** call add_task_scope.
First use add_task_scope to register scope (if any), then call set_goals to submit goals.`

// goalsSystem assembles the goals-decomposer system prompt: the rendered body
// [A] (DB-overridable), the code-owned scope-extraction tail when add_task_scope
// is wired (withScope), and the code-owned output-language tail [C] last --
// mirroring chatSystem/plannerSystem so a DB-edited body can never drop the tail.
// DecomposeGoalsWithProvider and the localization test share this one assembly, so
// the langDirective tail can't drift between runtime and test. EngagementDescription
// is intentionally left empty: the task description rides in the user message, not
// the {{.EngagementDescription}} var (see DecomposeGoalsWithProvider).
func goalsSystem(dataDir string, withScope bool) string {
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	if withScope {
		sys += goalsScopeTail
	}
	return sys + langDirective(resolveOutputLang())
}

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing -- the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine -- it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (background: target scope/flag count/engagement notes, etc.).
// It is fed alongside the goal so the decomposer no longer splits blind -- the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	// Goal decomposition is a one-shot call: no transcript store is attached,
	// so agentcore doesn't attach a session id to ctx (it only does so when a
	// writer exists, see agentcore.Prompt). Gateways that use the session-id
	// header for prompt caching/sticky routing (opencode zen returns 400
	// MissingSessionID without x-opencode-session) read this value from ctx --
	// without it, chat works fine but decomposition fails with 400.
	// Explicitly attach a stable id: decomposition requests for the same exploration
	// share it (good for cache hits), and the naming doesn't conflict with
	// planner/worker, so llmrec.parseSession can attribute correctly.
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Wire add_task_scope only when we have a real asset store + task to write to.
	// goalsSystem appends the scope-extraction tail in lockstep (withScope) so the
	// prompt never asks for a tool that isn't present, and it owns the output-language
	// tail last so a DB-edited body can't drop it. Description rides in the user
	// message, NOT the {{.EngagementDescription}} var, so a prompt can't inject it twice.
	withScope := as != nil && taskID > 0
	sys := goalsSystem(dataDir, withScope)
	// set_constraints is always available (doesn't depend on asset store): the body
	// already contains the "extract constraints before splitting goals" step
	// (wording can be edited on the agent page), here we just wire the tool.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if withScope {
		tools = append(tools, tsx.addTaskScope())
	}
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background information, may contain target scope/flag count/engagement notes; for reference only, do not fabricate content not mentioned therein):\n" + d
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		Temperature:            freeSpiritTemperature(),
		SystemPrompt:           []string{sys},
		TransformTool:          protectSessionTool,
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 steps (extract constraints -> register scope -> split goals) each need
		// one tool call; give enough turns to avoid missing set_goals before wrap-up.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // when the profile selects non-streaming, use Provider.Complete
		MaxTokens:    maxTokens,    // 0 = don't send limit, let server default decide
	}, userMsg, captureEmit)
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice => the LLM produced nothing => caller falls back).
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
