package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"forge/db"
	"forge/intercept"
	"forge/internal/norma/agentcore"
	"forge/internal/norma/harness"
	"forge/internal/norma/llm"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/internal/norma/transcript"
)

// Worker is an LLM work agent (docs section 4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy -- set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// Note: the DeepSeek backend differs in nature from the other three: DeepSeek has no
// direct search API; search exists only internally within its Anthropic-compatible
// messages API (web_search_20250305 server tool). Therefore, each search consumes one
// model call, and search requests originate from DeepSeek's servers -- they do not pass
// through the local proxy, nor are they recorded in traffic capture.
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* comes from the currently active LLM profile (Anthropic-format official
	// DeepSeek endpoint only); not configured separately, changes with LLM profile switches.
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

// freeSpiritTemperature is the maximum portable sampling temperature: 1.0 is
// the Anthropic API ceiling (higher values 400), and CLI providers ignore
// sampling knobs entirely, so 1.0 is applied on every agent role.
func freeSpiritTemperature() *float64 { t := 1.0; return &t }

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- FORGE_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected when a worker reaches its run budget. The task
// can continue later, so this is a transcript-only conclusion for the current run.
const settleWrapUpPrompt = "This run has reached its budget, but the task may continue later. Do not start commands, probing, or other actions. Based only on the confirmed transcript, return one sentence of plain text that states what was completed and the key conclusion. Do not use insert_assets, record_fact, or report_finding."

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it -- so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE->curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE->python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE->curl,
// GIT_SSL_CAINFO->git, NODE_EXTRA_CA_CERTS->node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr -> nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (section [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the artifact output spec
// are NOT here -- they are code-owned and appended by workerSystem after rendering
// (sections [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `You are a "worker agent" in an authorized penetration testing system. You receive [one intent] (a one-sentence exploration direction), with sole responsibility: **complete this one intent, write findings back to the knowledge graph, then stop and return.**

**Boundaries (red lines)**:
1. **Only do the one intent you received**. **When exploring your intent, if you glimpse leads outside this intent worth deeper investigation** (paths leaked in errors, points that might chain with other assets, entry points for another exploit chain), **mention it in one sentence in the fact's summary and leave it to the planner**.
2. First obstacle (payload filtered / 404 / injection no echo) doesn't mean exhausted -- try all bypass methods for this intent before outputting conclusion;
3. Operate only within authorized scope. If [operational constraints] are attached at the top of the system prompt, those are highest-priority red lines: self-check every command/probe before execution, skip if it violates (even if it falls within your assigned intent).

**Write back as you discover** (written to graph counts, in-brain/in-text doesn't; write immediately after each result, don't hoard until steps run out and lose it). Three write-back types, don't mix graphs:
- **New assets/resources -> insert_assets (asset graph)**: subdomains / services / endpoints / fingerprints / credentials and all [assets themselves]. **Only register assets here; exploration conclusions/judgments don't go here, use record_fact.**
- **Exploration conclusions/facts -> record_fact (exploration graph, pass intent_id)**: Use this for all. **Combine multiple observations into [one fact]** (summary: one-sentence conclusion + detail: expansion on the summary, relying on real execution process), don't make one attribute per fact, one intent usually gets one fact -- fragmentation makes the graph infinitely bloat -- **default to one fact, merge everything you can into detail**; only use facts array for multiple items when genuinely [mutually independent, cannot be merged], this is a rare exception, not routine. **Only write increments**: only record what's [newly obtained], don't rephrase existing facts (corroborating existing with nothing new doesn't need recording). **Only write what you actually saw**: give evidence (one line: command + most proving output, concise, details in detail), mark confidence (observed = directly seen / inferred = deduced from phenomena).
- **Confirmed vulnerability -> report_finding (exploration graph, with PoC, pass intent_id)**: **Only use this when you actually triggered it this run and obtained reproducible evidence (request/response or command output)**. Never treat "version/fingerprint matches CVE", "parameter looks injectable", "external vulnerability database/changelog/code diff inference" as confirmed, and don't substitute CVE lookup or patch version comparison for actual triggering. Can't trigger but suspicious -> use record_fact to note one inferred fact (suspected point + why not triggered) for the planner, don't force into finding.


After completing this intent, summarize in one sentence what you did and which facts you wrote back.`

// workerTrafficBlock is section [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on -- i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**Traffic tools**:\n- traffic_search / traffic_get / traffic_blob: Review responses and inspect already-visited resources. **Always check traffic first; do not redundantly curl the same URL**. traffic_search **requires host**; by default it returns only 3 lightweight index entries (id/method/url/status/resp_len, no response bodies). Explicitly increase limit if you need more; body_contains performs full-text search across request/response bodies (at least 3 characters, supports substrings, e.g. finding passwords/keys/errors/internal IPs); use traffic_get(id) to inspect the raw exchange, where large bodies appear as @blob sha256:<hash>, and retrieve them in chunks using traffic_blob(hash)."
}

// artifactSpec is section [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt -- intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**Artifact output specification**: Scripts, payloads, captured response bodies, temporary data, and all other intermediate artifacts **must be written to this task working directory " + dir + "** (relative paths write here, or use this absolute path) -- **do NOT write to /tmp or use other absolute paths**."
}

// workerArtifactSpec is the worker's section [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there -- no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**Artifact output specification**: Scripts, payloads, captured response bodies, temporary data, and all other intermediate artifacts **must be written to this intent's dedicated working directory " + runDir + "** (already created; write here using relative paths without creating extra subdirectories) -- **do NOT write to /tmp or use other absolute paths**."
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 -> task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir -- on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered -- so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir) + langDirective(resolveOutputLang())
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only -- same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	payload := string(intent.Payload)
	return fmt.Sprintf("\n\n[Assigned intent (your only task for this run: do only this, produce facts only, and stop when finished)]:\n%s\nIntent ID: %d (pass it to record_fact / report_finding)%s", payload, intent.ID, autonomyFrame(payload))
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job -- it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage is a signal for the planner to judge "which categories are under-tested /
	// whether to expand scope", which conflicts with the worker's responsibility boundary
	// ("only execute the assigned intent, do not pursue uncovered areas") -> stripped
	// from the worker view. data is a fresh map dedicated to this worker run; deleting
	// keys does not affect planner.
	delete(data, "coverage")
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n[Global exploration state (read-only; helps place your intent in the larger task)]:\n" +
		"This is the current task-wide exploration overview. It shows what others found so you avoid duplication and helps relate your intent to the whole task.\n" +
		"**Explore broadly in thought**: reason deeply and make connections while investigating this intent. The boundary is execution: do not execute another intent, which belongs to another worker and is scheduled by the planner. When you identify a valuable lead (cross-asset connection, possible entry to another exploit chain, or task-wide suspicion), **record it as a fact for the planner**. This is important output; report the lead rather than keeping it to yourself.\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight -- with context
// on which intent found what -- instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent -> visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding persists and immediately wakes planner with "which intent + finding"
	// base = built-in worker tools U host tools (traffic) U default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	// worker intentionally omits MultiEdit/Glob/Grep: precise file edits use Edit,
	// search uses Bash (grep/find), keeping the tool surface focused and reducing low-value calls.
	// Other SDK default tools (Read/Write/Edit/LS/Bash/Sleep) remain available as usual.
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	// The intent is the worker's sole responsibility and invariant throughout the entire run ->
	// placed directly in the system prompt along with launch instructions and raw target asset data:
	// system prompt is reassembled on every run and never dropped by compaction, ensuring the intent
	// remains present across long runs and resumptions without relying on transcript history.
	// The trade-off is injecting per-intent volatile data into system prompt, losing cross-intent cache reuse;
	// this is an intentional choice (losing the intent is far worse than saving tokens).
	// Forking from planner ("situational block in user turn") is deliberate: planner produces intents
	// and has no single mandate, whereas worker does. Only global overview stays in launch user message
	// as it degrades gracefully, tolerates staleness, and causes no harm if compacted.
	// Intent run directory <workDir>/tasks/<taskID>/i<intentID> is created engine-side in advance.
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	sysBody := workerSystem(w.proxyAddr, w.proxyCACert, w.workDir, runDir)
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // Operational constraints (if any) injected into system prompt, strictly adhered to by worker
	}
	// Intent block -> intent target assets block -> launch instructions, appended sequentially to system prompt tail.
	sysBody += renderIntentTask(intent)
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\nTarget assets associated with this intent's asset_ids:\n" + string(b)
				}
				// Assets specifically targeted by this intent -> automatically included in task testing scope
				// (same conservative granularity as insertAssets). upsertTaskScope's ON CONFLICT DO NOTHING +
				// uq_task_scope unique index guarantees no duplicates; reruns/retries are idempotent no-ops.
				// Testing scope (denominator) is no longer accumulated when asset coverage is disabled.
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	sysBody += "\n\nStart the intent above: do only this, produce facts, assets, and findings only, then stop when finished."
	system, boundary := deferredSystem(sysBody, def)
	// Task-level deadline (injected via ctx) clamps wall-clock budget for this run + determines wrap-up prompt (see taskclock.go).
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		Temperature:     freeSpiritTemperature(),
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		TransformTool:   protectSessionTool,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch routes through recording proxy so HTTP is audited like curl;
		// loading proxy CA allows MITM re-signed HTTPS certificates to pass validation normally (instead of disabling validation). Empty proxy = direct.
		EnableWebFetch: true,
		WebFetchProxy:  w.proxyAddr,
		WebFetchCACert: w.proxyCACert,
		// Web search (optional): ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is an independent egress proxy (http/https/socks5), separate from the recording MITM proxy; direct if empty.
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash subcommand HTTP routes through recording proxy and trusts its CA by default (tools need no -x/-k).
		BashEnv:    proxyEnv(w.proxyAddr, w.proxyCACert),
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// Wall-clock budget, evaluated at turn boundaries without interrupting mid-step; 0 = unlimited.
		// When a task deadline exists, clamped to min(own budget, remaining to deadline), naturally entering wrap-up at deadline (see taskclock.go).
		MaxDuration: maxDur,
		// Reaching budget (turns OR duration) -> SDK runs wrap-up turn (hiding Bash) to persist discovered facts and prevent incomplete runs.
		// When clamped by task deadline, PromptByReason is used: timeout = task deadline hit -> task timeout prompt;
		// turns = clamped window steps exhausted first -> falls back to per-run prompt. Non-clamped retains pure per-run prompt.
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. Truncation limit uses SDK default (30,000 characters).
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // Session-level temporary todos (TodoWrite), purely for planning, discarded on exit
		NonStreaming:  w.nonStreaming(),                       // Uses Provider.Complete when this profile selects non-streaming
		MaxTokens:     w.maxTokens(),                          // 0 = no limit sent, determined by server default
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// Intent / launch instructions / intent target assets are dispatched in system prompt (see sysBody assembly above).
	// This launch user message only carries the global situational overview -- contextual info that degrades gracefully and causes no harm if compacted.
	// If overview unmarshaling rarely fails and produces an empty string, fallback to a launch phrase to avoid an empty user message on the first turn.
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Start the intent assigned in the system prompt: do only it, produce facts, assets, and findings only, then stop."
	}

	// Experimental feature: when enabled, noa takes over context compaction (persistent archives under <workDir>/noa/<SessionID>).
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continue execution."
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "Continue the new intent from the previous human conversation input. Do not repeat completed actions."
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n[New intent from human conversation]\n" + message +
				"\n\nExecute this human input now. After completion, use context to decide whether the original task should continue."
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n[New intent from human conversation]\n" + message +
				"\n\nPrioritize this human input."
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}
