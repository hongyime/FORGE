package cli

import (
	"context"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"

	"forge/internal/norma/llm"
)

// Text drives the extended CLI adapters. Every turn is a fresh, stateless
// process: no thread anchors, no resume, no session reuse -- those semantics
// belong to codex alone and are deliberately not approximated here.
type Text struct {
	opts    Options
	spec    AdapterSpec
	exe     string
	lead    []string
	env     []string
	limiter *rateLimiter
}

var _ llm.Provider = (*Text)(nil)

// NewText validates the adapter and resolves the executable up front so
// construction failures are deterministic (mirrors New for codex).
func NewText(opts Options) (*Text, error) {
	spec, ok := LookupAdapter(opts.Adapter)
	if !ok {
		return nil, fmt.Errorf("%w: unknown adapter %q (supported: %v)", ErrAdapterIncompatible, opts.Adapter, AdapterNames())
	}
	if strings.TrimSpace(opts.Model) == "" {
		return nil, fmt.Errorf("cli: model is required for adapter %q", opts.Adapter)
	}
	var exe string
	var lead []string
	if brokerSocketFor(opts.Adapter) == "" {
		var err error
		exe, lead, err = resolveAdapterLaunch(opts.ExePath, spec.Bin)
		if err != nil {
			return nil, err
		}
	}
	return &Text{
		opts:    opts,
		spec:    spec,
		exe:     exe,
		lead:    lead,
		env:     buildChildEnv(opts),
		limiter: newRateLimiter(opts),
	}, nil
}

// Complete runs one text turn and returns the assembled assistant message.
func (p *Text) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	text, err := p.turn(ctx, req, nil)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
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

// Stream emits the same synthetic sequence as the codex adapter: the CLI
// produces no token stream, so the finished text is chunked exactly once.
func (p *Text) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		sctx, cancel := context.WithCancel(ctx)
		defer cancel()
		events := make(chan llm.StreamEvent, 16)
		failed := make(chan error, 1)
		consumed := make(chan struct{})
		go func() {
			defer close(events)
			_, err := p.turn(sctx, req, func(ev llm.StreamEvent) {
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

func (p *Text) turn(ctx context.Context, req llm.CompletionRequest, emit func(llm.StreamEvent)) (string, error) {
	ctx, cancel := boundedTurnContext(ctx, p.opts.TurnTimeout)
	defer cancel()
	prompt, _ := freshPrompt(joinSystem(req.System), req.Messages)
	prompt, err := toolPrompt(prompt, req.Tools)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(prompt) == "" {
		return "", ErrEmptyResponse
	}
	if sock := brokerSocketFor(p.spec.Name); sock != "" {
		text, err := brokerTurn(ctx, sock, prompt)
		if err != nil {
			return "", err
		}
		if emit != nil {
			if err := emitToolAware(emit, text, req.Tools, llm.Usage{}); err != nil {
				return "", err
			}
		}
		return text, nil
	}
	dir, err := p.newTurnDir()
	if err != nil {
		return "", fmt.Errorf("%w: creating turn workdir: %v", ErrProcessFailed, err)
	}
	defer os.RemoveAll(dir) // best-effort scratch cleanup; never blocks teardown

	model, lease, err := p.acquirePoolModel(ctx)
	if err != nil {
		return "", err
	}
	text, err := p.attempt(ctx, dir, prompt, model)
	p.releasePoolModel(lease, err)
	if err != nil {
		return "", err
	}
	if emit != nil {
		if err := emitToolAware(emit, text, req.Tools, llm.Usage{}); err != nil {
			return "", err
		}
	}
	return text, nil
}

// attempt runs the spawn-retry ladder: only a failed Start is retried, and
// classified process failures are terminal (same policy as codex turns).
func (p *Text) attempt(ctx context.Context, dir, prompt, model string) (string, error) {
	argv := turnArgv(p.spec, p.lead, model, prompt)
	stdinPrompt := ""
	if p.spec.Prompt == PromptStdin {
		stdinPrompt = prompt
	}
	attempts := p.opts.spawnAttempts()
	interval := p.opts.spawnIntervalMillis()
	for attempt := 0; ; attempt++ {
		if attempt == 0 {
			if err := p.limiter.wait(ctx); err != nil {
				return "", err
			}
		}
		var b strings.Builder
		turnEnv := ensureWritableRuntime(dir, p.env)
		ec := execCmd{
			exe:       p.exe,
			argv:      argv,
			dir:       dir,
			env:       turnEnv,
			prompt:    stdinPrompt,
			maxPrompt: p.opts.maxPromptBytes(),
			maxStdout: p.opts.maxStdoutBytes(),
			maxStderr: p.opts.maxStderrBytes(),
			onLine: func(line string) error {
				if p.spec.Strip != nil && p.spec.Strip.MatchString(strings.TrimSpace(line)) {
					return nil
				}
				b.WriteString(line)
				b.WriteByte('\n')
				return nil
			},
		}
		rr := runProcess(ctx, ec)
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("cli: turn canceled: %w", err)
		}
		if rr.startErr != nil {
			if attempt < attempts {
				if !sleepCtx(ctx, interval) {
					return "", fmt.Errorf("cli: turn canceled: %w", ctx.Err())
				}
				continue
			}
			return "", fmt.Errorf("%w: spawn failed: %v", ErrProcessFailed, rr.startErr)
		}
		if rr.stdoutOverflow || rr.stderrOverflow {
			return "", fmt.Errorf("%w: process output exceeded its byte bound", ErrOverflow)
		}
		if rr.exitErr != nil {
			return "", classifyFailure(rr.stderrTail)
		}
		out := strings.TrimSpace(b.String())
		if out == "" {
			return "", ErrEmptyResponse
		}
		return out, nil
	}
}

func (p *Text) newTurnDir() (string, error) {
	base := filepath.Join(p.opts.rootDir(), "cli-"+p.spec.Name)
	if err := os.MkdirAll(base, 0o755); err == nil {
		if dir, err := os.MkdirTemp(base, "turn-"); err == nil {
			return dir, nil
		}
	}
	return os.MkdirTemp("", "forge-cli-turn-")
}

func (p *Text) emitText(emit func(llm.StreamEvent), text string) {
	if emit == nil {
		return
	}
	emit(llm.StreamEvent{Type: llm.SEMessageStart})
	for _, chunk := range chunkText(text, streamChunkBytes) {
		emit(llm.StreamEvent{Type: llm.SETextDelta, Text: chunk})
	}
	emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop"})
	emit(llm.StreamEvent{Type: llm.SEMessageStop})
}
