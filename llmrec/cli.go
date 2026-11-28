package llmrec

import (
	"context"
	"errors"
	"iter"
	"log"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"forge/agent/cli"
	"forge/db"
	"forge/internal/norma/llm"
	"forge/internal/norma/transcript"
)

// CLIRecorder is intentionally separate from Recorder: the HTTP recorder may
// retain wire diagnostics, while a CLI child must never put its raw I/O in PG.
type CLIRecorder struct {
	inner                  llm.Provider
	pg                     *db.DB
	profileID              int64
	source, adapter, model string
}

func WrapCLI(inner llm.Provider, pg *db.DB, profileID int64, source, adapter, model string) *CLIRecorder {
	return &CLIRecorder{inner: inner, pg: pg, profileID: profileID, source: source, adapter: adapter, model: model}
}

func (r *CLIRecorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	start := time.Now()
	msg, reason, usage, err := r.inner.Complete(ctx, req)
	r.record(ctx, req, msg.Text(), usage, time.Since(start), err)
	return msg, reason, usage, err
}

func (r *CLIRecorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	start := time.Now()
	return func(yield func(llm.StreamEvent, error) bool) {
		var text strings.Builder
		var usage llm.Usage
		var streamErr error
		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				_ = yield(ev, err)
				break
			}
			if ev.Type == llm.SETextDelta {
				text.WriteString(ev.Text)
			}
			if ev.Type == llm.SEMessageStart || ev.Type == llm.SEMessageDelta {
				usage.Add(ev.Usage)
			}
			if !yield(ev, nil) {
				break
			}
		}
		r.record(ctx, req, text.String(), usage, time.Since(start), streamErr)
	}
}

func (r *CLIRecorder) record(ctx context.Context, req llm.CompletionRequest, response string, usage llm.Usage, elapsed time.Duration, err error) {
	if r.pg == nil || r.profileID <= 0 {
		return
	}
	session := transcript.SessionIDFrom(ctx)
	parsedTask, worker := parseSession(session)
	if w := workerFrom(ctx); w != "" {
		worker = w
	}
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedTask
	}
	result, class := cliAttemptOutcome(err)
	known := usage.InputTokens != 0 || usage.OutputTokens != 0 || usage.CacheReadTokens != 0 || usage.CacheWriteTokens != 0
	a := &db.CLIAttempt{
		ProfileID: r.profileID, CredentialSource: r.source, Adapter: r.adapter, Model: r.model,
		SessionID: session, TaskID: taskID, Worker: worker, DurationMs: int(elapsed.Milliseconds()),
		Result: result, ErrorClass: class, UsageKnown: known,
		RequestPreview: cliPreview(requestText(req)), ResponsePreview: cliPreview(response),
	}
	if known {
		in, out := usage.InputTokens, usage.OutputTokens
		a.InputTokens, a.OutputTokens = &in, &out
	}
	if err := r.pg.InsertCLIAttempt(a); err != nil {
		log.Printf("[cli-attempt] insert: %v", err)
	}
}

func requestText(req llm.CompletionRequest) string {
	parts := append([]string{}, req.System...)
	for _, m := range req.Messages {
		parts = append(parts, m.Text())
	}
	return strings.Join(parts, "\n")
}

var (
	cliSecret = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password)\b\s*[:=]\s*[^\s,;]+`)
	cliPath   = regexp.MustCompile(`/+(?:run/forge-cli|home/[^/]+)/[^\s"']+`)
)

func cliPreview(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
	s = cliSecret.ReplaceAllString(s, "$1=[redacted]")
	s = cliPath.ReplaceAllString(s, "[credential-path]")
	if len(s) > 512 {
		end := 512
		for end > 0 && !utf8.ValidString(s[:end]) {
			end--
		}
		s = s[:end]
	}
	return strings.TrimSpace(s)
}

func cliAttemptOutcome(err error) (string, string) {
	if err == nil {
		return "success", ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled", "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "failure", "timeout"
	case errors.Is(err, cli.ErrAuthFailed):
		return "failure", "auth"
	case errors.Is(err, cli.ErrQuotaExhausted):
		return "failure", "quota"
	case errors.Is(err, cli.ErrAdapterIncompatible):
		return "failure", "adapter_incompatible"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "rate limit"):
		return "failure", "rate_limit"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "failure", "timeout"
	case strings.Contains(msg, "signal") || strings.Contains(msg, "resource"):
		return "failure", "host_resource"
	default:
		return "failure", "host_resource"
	}
}
