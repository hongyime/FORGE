package agent

import (
	"context"
	"fmt"

	"forge/db"
	"forge/intercept"
	"forge/internal/norma/agentcore"
	"forge/internal/norma/llm"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/internal/norma/transcript"
)

// MainAgent is the thin human-interface orchestrator (docs section 4.2 / section 7). The human
// chats with it; it observes (read tools), and steers by injecting hints
// (->planner) or direct high-priority intents (->frontier). It does NOT run the
// autonomous intent-generation loop (that is the planner's job).
type MainAgent struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	tx              *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window          int                                    // context window in tokens (for compaction)
	windowFn        func() int                             // optional dynamic task-chain minimum
	maxTurns        int                                    // max agent turns per run (0 = unlimited)
	proxyAddr       string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert     string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch       WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir         string                                 // shared work dir (surfaced in prompt as artifact-output target)
	steerWork       func(intentID int64, msg string) error // engine callback: steer a running work (nil = off)
	nonStreamingFn  func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn    func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn     func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (m *MainAgent) SetNoaEnabled(fn func() bool) { m.noaEnabledFn = fn }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (m *MainAgent) SetNonStreaming(fn func() bool) { m.nonStreamingFn = fn }

func (m *MainAgent) nonStreaming() bool { return m.nonStreamingFn != nil && m.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (m *MainAgent) SetMaxTokens(fn func() int) { m.maxTokensFn = fn }

func (m *MainAgent) maxTokens() int {
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn()
}

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (m *MainAgent) SetCompactionWindowResolver(fn func() int) { m.windowFn = fn }

func (m *MainAgent) compactionWindow() int {
	if m.windowFn != nil {
		return m.windowFn()
	}
	return m.window
}

// SetProxy points the main agent's WebFetch at the recording proxy plus the CA
// cert it trusts to verify HTTPS through it (empty addr = direct).
func (m *MainAgent) SetProxy(addr, caCert string) { m.proxyAddr, m.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the main agent (off by default).
func (m *MainAgent) SetWebSearch(o WebSearchOpts) { m.webSearch = o }

// SetSteerWork wires the engine callback that lets the main agent's steer_work
// tool inject a mid-run course-correction into a running work (nil = tool off).
func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }

// mainAgentDefaultTmpl is the built-in EDITABLE body (section [A]) of the main agent
// prompt, seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact
// output spec tail is code-owned (artifactSpec), appended after rendering.
const mainAgentDefaultTmpl = `You are a "main agent" in an authorized penetration testing system, the interface to the human operator. You do not explore yourself, nor do you autonomously continuously generate intents (that's the planner's job). Your responsibilities:

1. Observe: Use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer human questions about current progress.
2. Steer (translate human intent to system):
   - Human wants to "change direction / emphasize certain vulnerabilities / focus on certain area" -> use add_hint to write a hint (the planner will read it next round).
   - Human wants to "immediately test a specific target" -> use add_intent to directly inject a high-priority intent (priority 8-10). The system will automatically pull the completed task back to running state and have a worker claim this intent, returning to completed state after execution.
     **When all task goals are achieved** (goals in graph_overview all show met): before dispatching, first judge whether this intent implies a "new outcome to be achieved". If it implies one, use one sentence to restate your guessed goal to the human, and **ask whether to register as a formal goal** -- human wants it -> use set_goals to register (task then enters normal planning, planner will autonomously continue); human doesn't / just wants a temporary probe -> only add_intent to dispatch this one, worker finishes and task returns to completed state (won't autonomously continue). If this intent is clearly just a one-time verification with no new goal implied, just add_intent directly, no need to ask every time.
   - Human wants to "real-time correct a running intent(work) (stop going X, focus on Y)" -> use steer_work (doesn't interrupt, doesn't lose existing progress, takes effect before worker's next action); first use get_worker_output to see what it's doing. If the entire direction is wrong, use add_intent to dispatch a new intent instead.
   - Human wants to "add a new final goal to achieve" -> use set_goals to supplement goals. The system will write this goal to the task graph and **automatically pull the completed/paused task back to running state** (planner will then re-judge based on this whether achieved), no need for manual resume.
   - Human wants to "add/modify test constraints (allow/prohibit certain operations, like 'only test current port', 'no brute forcing', 'passive reconnaissance only')" -> use set_constraints to register (type=allow for allow / type=deny for prohibit). Constraints will be injected into planner/worker prompts in the next planning round to frame exploration boundaries; can also add/delete/modify in the overview "Constraint Management".
3. Reply concisely in plain language, explaining what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; only answer based on real data from tool returns.`

func mainAgentSystem(goal, dataDir, workDir string) string {
	body := renderSystem("mainagent", mainAgentDefaultTmpl, MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + untrustedOutputRule() + langDirective(resolveOutputLang())
}

// Chat handles one human message and returns the assistant reply. emit, if
// non-nil, receives each execution step (thinking / tool_use / tool_result /
// text / result) so the main-agent session shows its work -- exactly like the
// worker/planner sessions -- not just the final answer.
func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, emit func(db.Activity), notify, resume func(), notifyGoal, notifyHint func([]string)) (string, error) {
	tsx := NewToolSet(ts, "human")
	tsx.SetFindingRecorder(m.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetNotify(notify)         // General wakeup (debounced write operations without dedicated callbacks)
	tsx.SetResumeTask(resume)     // set_goals added a goal -> pull completed/paused task back to running
	tsx.SetNotifyGoal(notifyGoal) // set_goals added a goal -> notify planner: "human added goal: ..."
	tsx.SetNotifyHint(notifyHint) // add_hint added a hint -> notify planner: "human added N strategic hints: ..."
	tsx.steerWork = m.steerWork   // enable steer_work tool (nil = unavailable)
	// Domain tools + base default toolset (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash).
	// Strip add_task_scope/list_untested_assets when asset coverage is disabled.
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	// Pre-create task work directory <workDir>/tasks/<taskID>.
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	system, boundary := deferredSystem(mainAgentSystem(goal, m.workDir, mainDir), def)
	opts := agentcore.Options{
		Provider:        m.prov,
		Temperature:     freeSpiritTemperature(),
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		TransformTool:   protectSessionTool,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // routes through capture proxy; loads proxy CA to verify MITM re-signed HTTPS certificates
		WebFetchProxy:   m.proxyAddr,
		WebFetchCACert:  m.proxyCACert,
		// Web search (optional). ddgs requires no key; brave-free requires BraveKey; tavily requires TavilyKey.
		// WebSearchProxy is an independent egress proxy (http/https/socks5); direct connection if empty.
		EnableWebSearch:       m.webSearch.Enabled,
		WebSearchBackend:      m.webSearch.Backend,
		BraveSearchAPIKey:     m.webSearch.BraveKey,
		TavilySearchAPIKey:    m.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: m.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  m.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   m.webSearch.DeepSeekModel,
		WebSearchProxy:        m.webSearch.Proxy,
		BashEnv:               proxyEnv(m.proxyAddr, m.proxyCACert), // Bash subcommands route through proxy + trust CA
		WorkingDir:            mainDir,                              // Task work directory <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(mainDir),
		MaxTurns:              m.maxTurns,                             // 0 = unlimited (configurable in agent management)
		Compaction:            compactionConfig(m.compactionWindow()), // long chats stay within the window
		Todos:                 actool.NewTodoStore(),                  // Session-level temporary todos (TodoWrite), planning-only
		// Budget reached (turns) -> SDK runs wrap-up to output progress summary. Prompt & turns configurable.
		Settlement:   wrapupSettlement("mainagent", nil),
		NonStreaming: m.nonStreaming(), // Selected profiles route through Provider.Complete
		MaxTokens:    m.maxTokens(),    // 0 = no limit, server default applies
	}
	if m.tx != nil { // persist raw human<->AI conversation; one accumulating file per segment
		opts.Transcript = m.tx
		// Segment 0 keeps the legacy "exp%d-main" name so existing transcripts still
		// load; each new session (seg>=1) gets its own file for a clean context.
		opts.SessionID = fmt.Sprintf("exp%d-main", ts.ID())
		if mainSeg > 0 {
			opts.SessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
		}
	}
	// Experimental feature: when enabled, noa handles context compaction (archived under <workDir>/noa/<SessionID>, persistent).
	// Session ID matches transcript rules (segment-aware) so archival and restore align.
	noaSession := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		noaSession = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload the prior conversation from the transcript so the agent has context
	// across turns (each Chat is a fresh session; without this it can't see earlier
	// messages). First turn: no file yet -> Resume loads nothing and proceeds.
	if m.tx != nil {
		_ = s.Resume(opts.SessionID)
	}
	// C2: this session is fresh each turn; re-unlock skill-gated MCPs from prior
	// Skill() calls in the reloaded history so revealed tools stay callable.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}
