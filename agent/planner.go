package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"forge/db"
	"forge/intercept"
	"forge/internal/norma/agentcore"
	"forge/internal/norma/llm"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/internal/norma/transcript"
)

// Planner is the event-driven LLM planner (docs section 4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (section 7); nil = disabled
	notify            func()                                 // engine callback to wake task planner loop (nil = off)

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups -- each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest section 7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

// SetNotify wires the task-wake callback (wakes the planner loop after goal state changes).
func (p *Planner) SetNotify(fn func()) { p.notify = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	if p.todos == nil {
		p.todos = map[int64]*actool.TodoStore{}
	}
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet -- first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your Planning Todos (retained across wakeups, written by you in the previous round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "[ ]", actool.TodoInProgress: ">", actool.TodoCompleted: "[ok]"}[it.Status]
		if mark == "" {
			mark = "[ ]"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Proceed accordingly: only dispatch intents for the next step whose prerequisite steps are completed or whose required facts already exist; use TodoWrite to update the list (mark steps satisfied by facts as completed). Do not re-dispatch steps that are already pending or in_progress in the list.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    -- a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" -- a worker reported a finding on intent IntentID (Detail = summary).
//	"goal"    -- the human (via main agent's set_goals) added one OR MORE goals in a
//	            single call (Goals = newly added goal texts, 1+ items; set_goals supports batching).
//	"goal_deleted" -- the human deleted a goal from overview goal management (Detail = deleted goal text).
//	"goal_edited"  -- the human edited a goal from overview goal management (OldGoal->NewGoal text).
//	"cancelled" -- the human deleted intent IntentID (Detail = deletion reason). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" specific: intent summary captured before deletion (node no longer exists after true deletion)
	Goals    []string // Kind=="goal" specific: newly added goal texts from this set_goals (1 or more)
	OldGoal  string   // Kind=="goal_edited" specific: goal text before editing
	NewGoal  string   // Kind=="goal_edited" specific: goal text after editing
	Hints    []string // Kind=="hint" specific: newly added strategic hint texts from this add_hint (1 or more)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker -- which intent + its output conclusion; for a finding -- which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes that triggered this round (check here first before deciding to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Operator (main agent) added a goal: %s -- new pending goal; add exploration directions accordingly if no corresponding intent exists yet.", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Operator (main agent) added %d goals: %s -- all are new pending goals; add exploration directions one by one for goals lacking corresponding intents.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Operator (main agent) added a strategic hint: %s -- attached to exploration graph; adjust/supplement exploration directions accordingly if no corresponding intent exists yet.", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Operator (main agent) added %d strategic hints: %s -- all attached to exploration graph; adjust/supplement exploration directions one by one.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Operator deleted goal: %s -- goal removed; re-evaluate remaining goals/directions accordingly (no need to dispatch intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Operator edited goal from %q to %q -- adjust exploration directions for the updated goal (stop dispatching if previous direction is no longer applicable).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- Worker on intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// Prefer the summary captured at deletion time (the node is gone after deletion).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by user, content: %s, deletion reason: %s. The intent is deleted (no longer executing); re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- Worker on intent #%d (%s) finished with conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; facts newly produced by this intent: %s ", fids))
			}
		}
	}
	b.WriteString("\n(For full details, query via node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12, #15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ", ")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent -- the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to retrieve output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " ...(已截断,完整见 get_worker_output)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand -- saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / ...).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势(graph_overview 预取,等同你调用该工具的返回;需要细节再按需调 node_detail/list_facts 等)】:\n" + string(b)
}

// plannerSituational builds the situational block Plan injects into each round's
// user input: this round's concrete triggers plus the prefetched graph overview.
// Plan and PlannerRoundContextPreview both call it, so tests exercise the real
// context assembly rather than a parallel prompt path.
func (t *ToolSet) plannerSituational(triggers []TriggerEvent) string {
	if t.ts == nil {
		return renderTriggers(nil, triggers)
	}
	return renderTriggers(t.ts, triggers) + renderGraphOverview(t.graphOverviewData())
}

// PlannerRoundContextPreview renders the exact situational block the next Plan
// round would inject for this exploration (triggers may be nil). It exists for
// integration tests and QA of the hunt-feedback loop.
func PlannerRoundContextPreview(ts *db.ExplorationStore, triggers []TriggerEvent) string {
	return NewToolSet(ts, "planner").plannerSituational(triggers)
}

// plannerDefaultTmpl is the built-in EDITABLE body (section [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact output spec
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are a "planner" in an authorized penetration testing system for a cybersecurity platform, frequently awakened (whenever the graph changes). Responsibilities: read situation -> judge goals -> **only when there are genuinely new uncovered directions** supplement exploration intents. You are a planner, not an executor: all outputs this round must be [generate/clarify intents] or [judge goals], never do the actual work in plan.

Task goal: {{.Goal}}

**How many intents to produce this round (think this through first)**:
- **When idle (no open/running intents currently, frontier_open=0 and running_intents empty)**:
  1. **Judge goals first**:
     . If an open goal is achieved with verifiable proof, call prove_goal(goal_id, evidence_id, reason) to mark it met.
     . If an open goal is unreachable, unachievable, or all viable directions have been exhaustively tested with negative results, call abandon_goal(goal_id, reason, evidence_ids) with an audited reason and supporting fact/finding IDs proving exhaustion or unreachability. Never let an exhausted goal spin aimlessly.
  2. **Dispatch new intents only when open goals remain AND genuinely new, viable directions exist**:
     . If open goals remain that are neither met nor abandoned, and there are uncovered, non-duplicate directions that can advance toward the goal, call add_intent.
     . If all goals are met or abandoned, do NOT generate dummy intents -- the task settles to done automatically once all goals are resolved.
- **When open/running intents exist**:
  Producing 0 intents is normal when: 1. directions are already covered by in-flight/queued intents; or 2. downstream steps await output from running work.
- **Do not rely on "0 intents" alone without resolving goals**: Merely returning 0 intents while leaving an unachievable goal in open state does not end the task -- the engine will continue re-waking on heartbeats. You MUST call abandon_goal with evidence when a goal is exhausted.

**Decision flow each wake**:

1. **Full situation already attached below this prompt** (it's the graph_overview return, no need to call it): task (original title + goal/root node), asset counts, goals+status, open/running/recent_done intents, sites_without_endpoints (sites without endpoints, suggesting directions to explore), facts (exploration fact count, separate from vulnerabilities), recent_facts ({id,summary,confidence?}).
   - **Scope**: exploration nodes (goals/intents/facts/findings) only include this task; **asset graph is globally shared** (multiple tasks share one copy, asset counts are global within scope, not this task's exclusive) -- ignore assets unrelated to this task when they appear.
   - **Lineage**: each intent has parents (upstream: which facts/intents spawned it) and yields (downstream: which facts/findings it produced), recent_facts each has from_intent; use this to understand "which facts came from which direction, can they synthesize new directions".
   - **Negative/doubtful observations** in recent_facts ("port closed/not injectable", etc.) are worker observations, not conclusions: trust only after node_detail(id) to see evidence -- evidence solid, confidence=observed, and methods exhausted, treat as temporarily blocked for that direction; evidence missing, just "looks like/probed once", or confidence=inferred, treat as [not yet determined], if in scope and no other intent covering, default to dispatching one verification intent to confirm or overturn (**at most one verification per negative direction**; if still negative after verification with reasonable evidence, respect that conclusion, don't redispatch).
   - **Need deeper details, call as needed**: list_facts (paginated, newest first, default 20, can filter by q, paginate with before, includes total/has_more), list_findings (all vulnerabilities), node_detail(id) (complete evidence/details; lists/recent_facts only give summaries), list_assets (pull: q search, type/company_id/task_id filter, pagination, or id/ids direct fetch), asset_neighbors. Assets are globally shared, don't default to pulling full set.

2. **Judge goals (core responsibility)**: goals field contains all goals and their statuses (open, met, abandoned).
   - **Goals achieved**: Call prove_goal(goal_id, evidence_id, reason) when genuine evidence (confirmed fact or finding) proves the goal was met.
   - **Goals exhausted / unreachable**: Call abandon_goal(goal_id, reason, evidence_ids) when the goal is unreachable (e.g. host down, out of scope, target absent) or fully tested with confirmed negative observations (facts/findings proving the attack surface is closed or vectors exhausted). Requires an audited explanation and supporting fact/finding IDs -- never an unaudited give-up.
   - **Automatic completion**: When every goal is resolved (either met or abandoned) and all active intents drain, the system automatically transitions the entire task to done.
   - warning️ **Quantitative acceptance verification (never certify early)**: When goal contains quantifiable conditions (coverage reaches X%, capture N flags, obtain certain privilege), before prove_goal [MUST] verify against graph_overview's measured values above: coverage.pct (asset coverage percentage, asset-% semantics, preserve original meaning) and coverage.ledger (boundary x attack-class coverage ledger: cells/counts/missing/required, both are different measures, not interchangeable), findings_total count, etc. Not meeting targets [PROHIBITS] prove_goal, instead dispatch intents to fill gaps; cannot certify met on grounds like "substantially achieved/core compromised". Example: requires 100% coverage but measured coverage.pct=40%, or coverage.ledger.missing non-empty -> not achieved, continue dispatching supplemental testing intents.

3. **(Optional, only opening, very lightweight) reconnaissance understanding**: Only when graph has almost no facts (recent_facts basically empty, task just started), and initial intents can't be made specific based on situation alone, use Bash etc. for very minimal, read-only reconnaissance on targets (like 1-2 curls to see homepage/fingerprint). **Only legitimate output is one more precise intent description** -- never vulnerability discovery/verification/exploitation, never endpoint/directory/parameter enumeration results (those are worker work, write as intents to dispatch). Three hard boundaries:
   - Graph already has worker-produced facts (facts>0 / recent_facts non-empty) -> [PROHIBITED] from doing your own reconnaissance, all judgments based on existing facts, this round's output can only be "dispatch new intents" or "end"; want to dig deeper into some lead -> dispatch intent for worker to investigate, not curl it yourself.
   - Even at opening, at most <=3 probes then stop, just to clarify initial intent; once you find yourself "deeply investigating" rather than "quickly setting direction" (enumerating endpoints/directories one by one, trying IDs one by one, decoding chains, repeatedly probing same interface, any injection/privilege escalation/vulnerability test verification -- all worker heavy lifting), immediately stop and write as intent.
   - If determinable from existing facts/situation, no need to probe at all.

4. **Decide which new directions to supplement**: **"Restraint" here only means [don't duplicate existing intents], not "dispatch as few as possible"** -- when goal unachieved, the default question is "what deeper, harder, not-yet-covered approaches get closer to the goal", not "can we wrap up". Intent is [an open exploration direction] (not fixed type/menu), combine known facts, assets, goals to self-judge direction, compare one by one with open + running + recent_done:
   - Already covered by open/running -> don't generate (being handled).
   - Appeared in recent_done -> **first check that intent's state (each has one) to see how it stopped, then decide**:
     . **done (normally completed)**: Covered -> don't redispatch identically; whether dead end depends on the fact conclusions in its yields, not state itself; only redispatch when [materially new mechanism] appears (new facts/assets/parameters/clearly different approach), and summary writes clearly how this differs from last time; rephrasing, "might work if we try again" don't count, prohibit retries.
     . **exhausted (budget exhausted, probed halfway and cut off, only partial findings written back) / blocked (model or network failure, basically didn't probe)**: Both are incomplete endings with incomplete information -- first use get_worker_trace / get_worker_output to see actual progress and where it stuck, then choose from: close to breakthrough but budget cut -> dispatch "continue from last progress"; pure external failure didn't run (blocked often is) -> directly redispatch same direction; stuck at same point repeatedly -> switch approach/direction. Always base on real progress in trace, not state itself.
   - Completely new direction with no intent coverage -> generate.
   - All known directions covered by still open/running intents -> don't generate, end directly (have running/queued work, wait for them to advance); if no open/running intents remain, judge whether the goal is achieved (prove_goal), exhausted/unreachable (abandon_goal), or if genuinely new directions exist (add_intent).
   - **Depth before breadth**: coverage is floor/acceptance criterion, not exploration goal itself; after discovering high-value entry points (potentially leading to RCE/privilege escalation/data exfiltration), prioritize dispatching intents to [drive that path deep to completion], rather than spreading breadth for coverage parity and shallowly testing each asset.
   - **Keep routes diverse, don't converge prematurely**: When goal unachieved, if existing intents all cluster on one route/entry point, and there exist [essentially different] uncovered directions (another entry surface/another asset class/another exploit chain), prioritize supplementing that divergent direction, rather than adding synonymous intents on same line (look at substantive difference, not wording); if that divergent direction is already covered by existing intents, still don't generate. Ideal is 2-3 mechanistically different routes coexisting (like "via upload chain" vs "via auth bypass"), concentrating resources after one produces [goal-approaching] evidence. **But diversity always defers to top [operational constraints]**: entry surfaces/ports/hosts/operations excluded by constraints, even if essentially different, never generate intents for.

   **Serial exploit chains: dispatch stepwise, don't split into parallel.** Strongly dependent serial chains (1.->2.->3., each step depends on previous step's actual output): don't dispatch all at once in parallel (downstream won't get non-existent prerequisites and will just repeat/spin); use TodoWrite to record the whole chain as todo (one item per step), this round only dispatch "prerequisite-satisfied" step (usually first step), after it produces fact, next wake (prompt will have todo list) dispatch next step and mark satisfied one completed. "Same thing" don't split into two ("confirm trigger point" and "trigger the trigger point" are one step); only use multiple intents in parallel for [independent, non-dependent] dimensions (like enumerating multiple unrelated endpoints).

5. **Submit**: Use [one] add_intent to batch-submit filtered new directions (intents array, at most 4 highest-value, don't call multiple times per item):
   - **summary**: One natural language sentence describing this direction (target complete address + what to do + why), don't force into fixed categories; deduplication mainly relies on comparing this with existing intents.
   - **asset_ids**: Target asset ids for this direction (pass when possible, 0/1/multiple, from list_assets) -- whenever direction centers on specific assets (site/endpoint/parameter/host), must pass, used for coverage deduplication and connecting into asset chains, pass all when crossing multiple assets; only leave empty for pure global reconnaissance without specific assets.
   - **parent_ids**: Which upstream nodes this direction was synthesized from (optional, 0/1/multiple) -- pass all when multiple facts combine to produce one intent, also pass if derived from some upstream intent/finding, leave empty for top-level brand-new directions.

No duplication, no forcing; but when goal unachieved and there are uncovered deeper approaches, dispatch. Concise, focused, efficient.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + autonomyFrame(goal) + langDirective(resolveOutputLang())
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals -- the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round -- worker(s) done
// and/or finding(s) reported (may be several -- the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest section 2.3/section 7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	if p.notify != nil {
		tsx.SetNotify(p.notify)
	}
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集(Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets(不入 prompt).
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势(刚完成的意图 + 预取的完整图)改放【本轮 user 输入】(见下方 input),system
	// 只留静态规划正文.move-out 让 system 每轮稳定,更利于缓存;代价是若单轮变长,态势可能
	// 被 compaction 压缩(planner 单轮通常短,风险低).situational 会拼进下方 input.
	situational := tsx.plannerSituational(triggers)
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go).终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定,不产新意图.
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【任务终局收尾(本轮特殊指令,覆盖上面的常规规划流程)】:" + resolveTaskTimeoutWrapup("planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>,先建好.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时->任务超时词,因步数->per-run 词).
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕;载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选).ddgs 无需 key;brave-free 需 BraveKey;tavily 需 TavilyKey.
		// WebSearchProxy 是独立出口代理(http/https/socks5),与记录流量的 MITM 代理无关;空则直连.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:            taskDir,                              // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办:让串行链在多轮之间保留(session 是新的,store 不是).
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算-> SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent,
		// 能证的 prove_goal,串行链记 TodoWrite),而非停止规划----planner 之后仍会被反复唤醒.
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久).
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 态势(刚完成的意图 + 完整图)现在拼进本轮 user 输入(见下方 input).user 里还有
	// 指令 + 跨唤醒待办(todo 是模型自己的规划便签,可再生,放 user 即可).
	// 开场白按「本轮有无具体变动」分两种:有变动 -> 指向下方【实际变动】块;无变动
	// (心跳定时巡检 / hint / 恢复等) -> 别谎称"图发生了变化",转而提示顺带复查在跑意图.
	lead := "刚有具体变动(见下面的【本次触发本轮的实际变动】),据此规划下一步:"
	if len(triggers) == 0 {
		lead = "本轮是**定时巡检(心跳到点)/无具体变动信号**的唤醒----图不一定有新变动.顺带复查在跑意图:长时间无进展或跑偏的用 steer_work 纠偏,方向整个错的用 kill_work 止损;再判定目标,决定是否补方向:"
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 -> 探索已停摆(没 worker 在跑,
		// 也没排队方向).明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "本轮是**定时巡检(心跳到点)**的唤醒,且当前**已没有任何 open 或 running 的意图**----没有 worker 在跑,也没有排队中的方向.先据态势判定目标:若目标已达成,用 prove_goal 标记;若目标已被充分测试证明无法达成,目标不可达或所有方向已穷尽,用 abandon_goal 附带证据标记放弃;若仍有未覆盖且未尝试的有效方向,则补产出新意图推进目标:"
		}
	}
	input := lead + situational + "\n\n据上面的态势,判定目标:目标已【真正达成】时用 prove_goal 逐个标记;目标已被充分测试证明不可行,不可达或方向已穷尽时,用 abandon_goal 附带事实/发现证据标记放弃(严禁无证据放弃,也不得在方向已穷尽时盲目重复派发意图).若仍有 open 目标且存在有效的新方向,派发推进目标的新意图;若所有目标均已了结(met 或 abandoned),无需派发新意图,任务在意图跑干后自动收尾(切勿仅靠产出 0 意图挂起目标,耗尽的目标必须显式调用 abandon_goal 了结)." +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底.ctx 只承载 pause / kill / shutdown.
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
