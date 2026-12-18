// Package cli implements the explicit CLI provider category (work package C)
// as a plug-in llm.Provider backend (norma FR-03.7):
// a locally installed coding-agent CLI drives model calls, in the first
// instance OpenAI Codex CLI via its non-interactive `codex exec` JSONL path.
//
// Process discipline (the C contract): argv-only spawning (no shell
// interpolation), hard byte bounds on stdin/stdout/stderr, full process-tree
// teardown on cancellation, an allowlist-built child environment that never
// forwards operator secrets or DB credentials, and a three-state readiness
// probe that treats command presence, adapter support and account readiness
// as independent facts. Device credentials stay inside the CLI's own store;
// FORGE never reads or persists them (audit section 9).
package cli

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"forge/internal/norma/llm"
	"forge/internal/norma/transcript"
)

// AdapterCodex identifies the Codex CLI adapter.
const AdapterCodex = "codex"

// Hard bounds from the C contract (section 5.1 of the design record). These also act
// as the compile-time constant forms of the Options defaults.
const (
	defaultMaxPromptBytes = 4 << 20  // prompt <= 4MB
	defaultMaxStdoutBytes = 16 << 20 // stdout <= 16MB
	defaultMaxStderrBytes = 4 << 20  // stderr <= 4MB
	streamChunkBytes      = 1 << 10  // synthetic stream: ~1KB content chunks
	defaultSpawnAttempts  = 3        // mirrors llm.Config.MaxRetries default
	defaultSpawnInterval  = 500 * time.Millisecond
	spawnReapGrace        = 15 * time.Second // after stdout EOF, kill if the process lingers
	defaultTurnTimeout    = 120 * time.Second
)

// Failure taxonomy (design record section 7). Every terminal adapter failure maps to
// one of these sentinels so the pool can decide pause/score/failover per class
// without string matching against CLI output at the orchestration layer. The
// concrete errors carry a short excerpt of *our own* classification input
// (stderr tail or a declared CLI error message) for diagnostics; probe results
// never persist any CLI output (section 3).
var (
	// ErrCapabilityUnsupported: the request needs a surface the adapter does
	// not have (non-empty tool schemas today). Pool must fail over to an
	// HTTP profile -- native tool-calling stays HTTP-bound.
	ErrCapabilityUnsupported = errors.New("cli: capability not supported (no function-calling surface)")
	// ErrAuthFailed: CLI reported not logged in / unauthorized. Profile pause
	// class; credentials live in the CLI's own store, never here.
	ErrAuthFailed = errors.New("cli: authentication failed (CLI not logged in)")
	// ErrQuotaExhausted: usage-limit / quota exhaustion reported by the CLI.
	ErrQuotaExhausted = errors.New("cli: usage limit or quota exhausted")
	// ErrAdapterIncompatible: argv drift or unparseable version -- the installed
	// CLI does not honor the documented exec interface. Never retried silently.
	ErrAdapterIncompatible = errors.New("cli: adapter incompatible with installed CLI")
	// ErrOutputMalformed: broken JSONL, missing thread.started, or an
	// incomplete turn on a clean process exit.
	ErrOutputMalformed = errors.New("cli: malformed or incomplete CLI output")
	// ErrEmptyResponse: turn completed with no assistant text.
	ErrEmptyResponse = errors.New("cli: empty response")
	// ErrOverflow: any bound breach (prompt/stdout/stderr).
	ErrOverflow = errors.New("cli: bound exceeded")
	// ErrProcessFailed: spawn failures and unclassifiable process errors.
	ErrProcessFailed = errors.New("cli: process failure")
	// ErrCLINotReady: the installed CLI is not configured/verified, so a run
	// is refused up front with its remediation instead of failing mid-turn.
	ErrCLINotReady = errors.New("cli: CLI is not ready for dispatch")
)

// Options configures one CLI provider instance (one CLI profile). All byte
// bounds are hard caps; a value <= 0 falls back to the default (the process
// interface must stay bounded per the C contract).
type Options struct {
	// ProfileID keys the DB thread anchors. 0 disables DB persistence
	// (anchors fall back to the in-process cache only).
	ProfileID int64
	// Adapter selects the CLI backend; only "codex" exists today. The server
	// wiring owns the "cli:<adapter>" provider marker; this package only
	// refuses adapters it does not implement.
	Adapter string
	// Model is passed via -m on the fresh path; codex exec has no per-request
	// sampling knobs, so Temperature/Stop/MaxTokens are not representable.
	Model string
	// ReasoningEffort, when set, is appended verbatim as
	// -c model_reasoning_effort="<effort>" on the fresh path.
	ReasoningEffort string
	// ThinkingType acts as fallback effort mapping: "enabled" with an empty
	// ReasoningEffort sends "medium". "disabled" sends nothing (absence is
	// the provider default; there is no effort value that disables reasoning).
	ThinkingType string
	// ExePath optionally overrides PATH resolution of the codex executable.
	ExePath string
	// Proxy optionally configures HTTP/HTTPS proxy for child processes.
	Proxy string
	// CodexHome optionally sets CODEX_HOME for the child; this is the only
	// legacy test-only override. Runtime profiles use CredentialSourceEnv,
	// resolved from a deployment manifest, rather than storing a home path.
	CodexHome string
	// CredentialSourceEnv is produced only by ResolveCredentialSource. Keeping
	// it as a slice avoids profiles ever carrying a path or arbitrary env map.
	CredentialSourceEnv []string
	// CredentialSourceRef names the manifest source this profile is bound to,
	// so readiness probes the same account as dispatch.
	CredentialSourceRef string
	// RootDir is the base for per-turn scratch directories. Empty falls back
	// to os.TempDir(). Each turn gets its own subdirectory, removed on return.
	RootDir string
	// RatePerSecond / RatePerMinute bound call starts shared by every caller
	// of this provider (same semantics as llm.RateLimit; retries don't count).
	RatePerSecond float64
	RatePerMinute float64
	// SpawnAttempts bounds spawn retries, mapping llm retry "connect"
	// semantics: 0 = default (3), negative = disabled. Only a failed process
	// Start is retried -- classified failures never re-run.
	SpawnAttempts int
	// SpawnInterval, when > 0, becomes the fixed wait between spawn retries;
	// 0 keeps the default 500ms.
	SpawnInterval time.Duration
	// TurnTimeout bounds a CLI turn when the caller provides no earlier
	// deadline. Zero uses the safe default; a negative value disables only
	// this additional bound.
	TurnTimeout time.Duration
	// Threads persists thread anchors. nil keeps anchors in memory only.
	Threads ThreadStore
	// MaxPromptBytes / MaxStdoutBytes / MaxStderrBytes override the hard
	// bounds; <= 0 keeps the defaults (bounds can never be disabled).
	MaxPromptBytes int
	MaxStdoutBytes int
	MaxStderrBytes int
	// ModelPool rotates across a provider's free models when set; InstanceKey
	// scopes the pool to one provider instance.
	ModelPool   ModelPool
	InstanceKey string
}

// Codex implements llm.Provider by driving `codex exec` subprocesses.
type Codex struct {
	opts Options
	env  []string
	exe  string
	lead []string

	limiter *rateLimiter

	// mu guards the per-session anchor cache. DB persistence is keyed by
	// (ProfileID, session-key); memory state additionally caches the last
	// full projection so resume eligibility is decidable without a DB hit.
	mu       sync.Mutex
	sessions map[string]*sessionState
}

// Compile-time interface conformance check (norma FR-03.7 plug-in).
var _ llm.Provider = (*Codex)(nil)

// New resolves the executable and child environment up front so construction
// failures are deterministic.
func New(opts Options) (*Codex, error) {
	if opts.Adapter != AdapterCodex {
		return nil, fmt.Errorf("%w: unknown adapter %q (supported: %q)", ErrAdapterIncompatible, opts.Adapter, AdapterCodex)
	}
	if strings.TrimSpace(opts.Model) == "" {
		return nil, fmt.Errorf("cli: model is required for adapter %q", AdapterCodex)
	}
	var exe string
	var lead []string
	if brokerSocketFor(AdapterCodex) == "" {
		var err error
		exe, lead, err = opts.resolveLaunch()
		if err != nil {
			return nil, err
		}
	}
	return &Codex{
		opts:     opts,
		env:      buildChildEnv(opts),
		exe:      exe,
		lead:     lead,
		limiter:  newRateLimiter(opts),
		sessions: make(map[string]*sessionState),
	}, nil
}

// Complete drives one codex turn and returns the assembled assistant message.
func (p *Codex) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.turn(ctx, req, nil)
}

// Stream yields a synthetic event sequence per the design record (section 4): the
// CLI has no token stream, so text is emitted in a few ~1KB chunks exactly
// once, when the process finishes. No per-token cadence is simulated.
// Iteration semantics match norma: a terminal error is delivered as
// (zero, err); abandoning the iterator cancels the backing turn.
func (p *Codex) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		// The turn keeps running while the consumer processes events; a
		// derived context lets us tear it down if the consumer stops early.
		sctx, cancel := context.WithCancel(ctx)
		defer cancel()
		events := make(chan llm.StreamEvent, 16)
		failed := make(chan error, 1)
		consumed := make(chan struct{})
		go func() {
			defer close(events)
			_, _, _, err := p.turn(sctx, req, func(ev llm.StreamEvent) {
				select {
				case events <- ev:
				case <-consumed:
				}
			})
			if err != nil {
				select {
				case failed <- err:
				case <-consumed:
				}
			}
		}()
		for ev := range events {
			if !yield(ev, nil) {
				close(consumed)
				return
			}
		}
		select {
		case err := <-failed:
			var zero llm.StreamEvent
			_ = yield(zero, err)
		default:
		}
	}
}

func (p *Codex) turn(ctx context.Context, req llm.CompletionRequest, emit func(llm.StreamEvent)) (llm.Message, string, llm.Usage, error) {
	ctx, cancel := boundedTurnContext(ctx, p.opts.TurnTimeout)
	defer cancel()
	if sock := brokerSocketFor(AdapterCodex); sock != "" {
		prompt, _ := freshPrompt(joinSystem(req.System), req.Messages)
		prompt, err := toolPrompt(prompt, req.Tools)
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if strings.TrimSpace(prompt) == "" {
			return llm.Message{}, "", llm.Usage{}, ErrEmptyResponse
		}
		text, err := brokerTurn(ctx, sock, prompt)
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if emit != nil {
			if err := emitToolAware(emit, text, req.Tools, llm.Usage{}); err != nil {
				return llm.Message{}, "", llm.Usage{}, err
			}
		}
		msg, isTool, err := parseToolResponse(text, req.Tools)
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if isTool {
			return msg, "tool_use", llm.Usage{}, nil
		}
		return msg, "stop", llm.Usage{}, nil
	}
	// Per-request sampling knobs (Temperature/Stop/MaxTokens/request-level
	// Thinking) have no argv representation in codex exec and are ignored;
	// the noted-ignored-params marker is added by the llmrec layer.

	sys := joinSystem(req.System)
	sid := transcript.SessionIDFrom(ctx)
	state := p.stateFor(sid)
	if state == nil {
		// Stateless call: the context carries no session identity, so
		// stateFor returns nil. Run the turn on throwaway state -- it keeps
		// attemptLoop's threadID deref valid while staying invisible:
		// commitState mutates only this object, so nothing is cached and
		// no session anchor is reused; every stateless turn projects fresh.
		state = &sessionState{}
	}

	prompt, resumeMode, err := buildPrompt(state, sys, req.Messages, p.opts.maxPromptBytes())
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	prompt, err = toolPrompt(prompt, req.Tools)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}

	dir, err := p.newTurnDir()
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w: creating turn workdir: %v", ErrProcessFailed, err)
	}
	defer os.RemoveAll(dir) // best-effort scratch cleanup; never blocks teardown

	tp, turnErr := p.attemptLoop(ctx, dir, sys, req.Messages, state, prompt, resumeMode, req.Tools, emit)
	if turnErr != nil {
		return llm.Message{}, "", llm.Usage{}, turnErr
	}
	msg, isTool, err := parseToolResponse(tp.text, req.Tools)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if isTool {
		return msg, "tool_use", tp.usage, nil
	}
	return msg, "stop", tp.usage, nil
}

// attemptLoop runs the spawn-retry ladder for one mode, then downgrades a
// stale-resume miss to a fresh full projection exactly once (spawn budget
// preserved -- the downgrade is a context fix, not a retry).
func (p *Codex) attemptLoop(
	ctx context.Context,
	dir, sys string,
	msgs []llm.Message,
	state *sessionState,
	prompt string,
	resumeMode bool,
	tools []llm.ToolSchema,
	emit func(llm.StreamEvent),
) (*turnParse, error) {
	downgraded := false
	for {
		tp, _, runErr := p.attemptWithRetries(ctx, dir, resumeMode, state.threadID, prompt, state)
		if runErr == nil {
			p.commitState(state, tp, sys, msgs)
			if emit != nil {
				if err := emitToolAware(emit, tp.text, tools, tp.usage); err != nil {
					return tp, err
				}
			}
			return tp, nil
		}
		rr := tp.lastRun // outcome of the terminal attempt (never zero when runErr != nil)
		if resumeMode && !downgraded && !rr.cancelObserved && isResumeMiss(rr, tp) {
			downgraded = true
			resumeMode = false
			prompt, _ = freshPrompt(sys, msgs)
			var err error
			prompt, err = toolPrompt(prompt, tools)
			if err != nil {
				return tp, err
			}
			// Drop the stale anchor in memory; the fresh run's thread.started
			// overwrites the DB row via upsert, so no delete path is needed.
			p.mu.Lock()
			state.threadID = ""
			state.msgs = nil
			p.mu.Unlock()
			continue
		}
		return tp, runErr
	}
}

// attemptWithRetries maps the HTTP "connect" retry semantics onto the spawn
// layer: only a failed process Start is retried, classified failures are
// terminal, and only the first attempt pays the rate limiter.
func (p *Codex) attemptWithRetries(
	ctx context.Context,
	dir string,
	resumeMode bool,
	threadID string,
	prompt string,
	state *sessionState,
) (*turnParse, []string, error) {
	effort := effortFor(p.opts)
	attempts := p.opts.spawnAttempts()
	interval := p.opts.spawnIntervalMillis()
	for attempt := 0; ; attempt++ {
		if attempt == 0 {
			if err := p.limiter.wait(ctx); err != nil {
				return &turnParse{}, nil, err
			}
		}
		argv := append(append([]string{}, p.lead...), codexExecArgs(resumeMode, threadID, p.opts.Model, effort, dir)...)
		tp := newTurnParse()
		turnEnv := ensureWritableRuntime(dir, p.env)
		ec := execCmd{
			exe:       p.exe,
			argv:      argv,
			dir:       dir,
			env:       turnEnv,
			prompt:    prompt,
			maxPrompt: p.opts.maxPromptBytes(),
			maxStdout: p.opts.maxStdoutBytes(),
			maxStderr: p.opts.maxStderrBytes(),
			onLine:    p.lineHandler(tp, state, resumeMode),
		}
		rr := runProcess(ctx, ec)
		tp.lastRun = rr
		if err := ctx.Err(); err != nil {
			return tp, argv, fmt.Errorf("cli: turn canceled: %w", err)
		}
		if rr.startErr != nil {
			if attempt < attempts {
				if !sleepCtx(ctx, interval) {
					return tp, nil, fmt.Errorf("cli: turn canceled: %w", ctx.Err())
				}
				continue
			}
			return tp, argv, fmt.Errorf("%w: spawn failed: %v", ErrProcessFailed, rr.startErr)
		}
		if runErr := classifyOutcome(rr, tp); runErr != nil {
			return tp, argv, runErr
		}
		return tp, argv, nil
	}
}

// emitSynthetic maps a finished turn onto norma's event vocabulary. Message
// start opens the sequence, the full text is chunked once (CLI text arrives
// at process end -- never per-token), then the delta carries the stop reason
// and honest usage (zero when the CLI supplied none).
func (p *Codex) emitSynthetic(emit func(llm.StreamEvent), text string, usage llm.Usage, usageSeen bool) {
	if emit == nil {
		return
	}
	activation := "stop"
	if !usageSeen {
		usage = llm.Usage{} // honest zero: the CLI did not report token counts
	}
	emit(llm.StreamEvent{Type: llm.SEMessageStart})
	for _, chunk := range chunkText(text, streamChunkBytes) {
		emit(llm.StreamEvent{Type: llm.SETextDelta, Text: chunk})
	}
	emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: activation, Usage: usage})
	emit(llm.StreamEvent{Type: llm.SEMessageStop})
}

func (o Options) maxPromptBytes() int {
	if o.MaxPromptBytes > 0 {
		return o.MaxPromptBytes
	}
	return defaultMaxPromptBytes
}

func (o Options) maxStdoutBytes() int {
	if o.MaxStdoutBytes > 0 {
		return o.MaxStdoutBytes
	}
	return defaultMaxStdoutBytes
}

func (o Options) maxStderrBytes() int {
	if o.MaxStderrBytes > 0 {
		return o.MaxStderrBytes
	}
	return defaultMaxStderrBytes
}

// spawnAttempts follows llm.Config.MaxRetries semantics: 0 = default 3,
// negative = none.
func (o Options) spawnAttempts() int {
	if o.SpawnAttempts == 0 {
		return defaultSpawnAttempts
	}
	if o.SpawnAttempts < 0 {
		return 0
	}
	return o.SpawnAttempts
}

func (o Options) spawnIntervalMillis() time.Duration {
	if o.SpawnInterval > 0 {
		return o.SpawnInterval
	}
	return defaultSpawnInterval
}

// rootDir keeps cross-attempt scratch state contained: empty RootDir falls
// back to os.TempDir -- never the agent's working tree.
func (o Options) rootDir() string {
	if d := strings.TrimSpace(o.RootDir); d != "" {
		return d
	}
	return os.TempDir()
}

// newTurnDir creates the isolated per-turn workdir (C contract: %5.1 cwd is
// explicit and independent; nothing touches a user repository).
func (p *Codex) newTurnDir() (string, error) {
	base := filepath.Join(p.opts.rootDir(), "cli-codex")
	if err := os.MkdirAll(base, 0o755); err == nil {
		if dir, err := os.MkdirTemp(base, "turn-"); err == nil {
			return dir, nil
		}
	}
	return os.MkdirTemp("", "forge-cli-turn-")
}

// sleepCtx waits for d or until ctx ends; false means cancellation won.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// chunkText splits s into subjects of at most size bytes on rune boundaries,
// so a multi-byte rune is never torn across chunks.
func chunkText(s string, size int) []string {
	if size <= 0 {
		size = streamChunkBytes
	}
	var chunks []string
	for i := 0; i < len(s); {
		end := i + size
		if end >= len(s) {
			end = len(s)
		} else {
			for end > i && !utf8.RuneStart(s[end]) {
				end--
			}
		}
		chunks = append(chunks, s[i:end])
		i = end
	}
	return chunks
}
