package recipes

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxOutputBytes bounds every recorded step output. A recipe must never be able
// to flood an activity row or the UI, regardless of what a tool returns.
const MaxOutputBytes = 8 << 10

// ToolInvoker is the narrow execution seam the runner needs. The engine passes
// an implementation backed by its real tool assembly + guard; tests pass fakes.
type ToolInvoker interface {
	Call(ctx context.Context, tool string, params map[string]any) (output string, err error)
}

// TargetTransport executes a command on the target host, for example an agent
// shell or an SSH channel. It is deliberately separate from ToolInvoker so a
// target step can never silently degrade into a command on the worker.
type TargetTransport interface {
	Run(ctx context.Context, command string) (output string, err error)
}

// StepRecord is the per-step evidence the runner returns (and the engine stores
// as one activity row).
type StepRecord struct {
	Index      int    `json:"index"`
	Tool       string `json:"tool"`
	OK         bool   `json:"ok"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Result is the outcome of one recipe run.
type Result struct {
	RecipeID      string       `json:"recipe_id"`
	Steps         []StepRecord `json:"steps"`
	Handoff       bool         `json:"handoff"`
	StepIndex     int          `json:"step_index"`
	HandoffReason string       `json:"handoff_reason,omitempty"`
	Err           error        `json:"-"`
	// LLMCalls is always 0: the runner has no LLM dependency. It is carried on
	// the result so callers can record the deterministic path's cost explicitly.
	LLMCalls int `json:"llm_calls"`
}

// Run executes a recipe's steps strictly in order through inv. It never calls an
// LLM. A needs_llm step stops the run and returns a handoff; a failing step
// aborts unless continue_on_error is set; ctx cancellation aborts between and
// during steps. It provides no target transport, so a target step fails closed.
func Run(ctx context.Context, inv ToolInvoker, r Recipe, vars map[string]any) (Result, error) {
	return RunWithTransport(ctx, inv, nil, r, vars)
}

// StepStartHook observes a step immediately before it executes. It runs after
// the handoff check, so a needs_llm step never fires it. It must not mutate
// params.
type StepStartHook func(index int, step Step, params map[string]any)

// RunWithTransport is Run with a target-execution seam. Target steps are
// dispatched only to transport; proxy steps reach the target from the worker
// over the network through inv; local steps run through inv.
func RunWithTransport(ctx context.Context, inv ToolInvoker, transport TargetTransport, r Recipe, vars map[string]any) (Result, error) {
	return RunWithTransportHook(ctx, inv, transport, r, vars, nil)
}

// RunWithTransportHook is RunWithTransport with an optional per-step start
// observer, used to emit a progress row just before a step runs.
func RunWithTransportHook(ctx context.Context, inv ToolInvoker, transport TargetTransport, r Recipe, vars map[string]any, before StepStartHook) (Result, error) {
	res := Result{RecipeID: r.ID}
	if inv == nil {
		err := errors.New("recipes: nil tool invoker")
		res.Err = err
		return res, err
	}
	// Resolve every step's params BEFORE running anything: a missing variable
	// must fail the run without a single tool call.
	resolved := make([]map[string]any, len(r.Steps))
	for i, step := range r.Steps {
		params, err := substituteParams(step.Params, vars)
		if err != nil {
			wrapped := fmt.Errorf("recipe %s step %d: %w", r.ID, i+1, err)
			res.Err = wrapped
			return res, wrapped
		}
		resolved[i] = params
	}
	// Fail closed before any call when a target step has nowhere to run. A
	// handoff step executes nothing, so it needs no transport.
	for i, step := range r.Steps {
		if step.Transport != TransportTarget || isHandoff(step) || transport != nil {
			continue
		}
		err := fmt.Errorf("recipe step %d requires a target transport", i+1)
		res.Err = err
		return res, err
	}

	for i, step := range r.Steps {
		if err := ctx.Err(); err != nil {
			res.Err = err
			res.Steps = append(res.Steps, StepRecord{Index: i, Tool: step.Tool, Error: err.Error()})
			return res, err
		}
		if isHandoff(step) {
			res.Handoff = true
			res.StepIndex = i
			res.HandoffReason = handoffReason(i, step, resolved[i])
			return res, nil
		}
		if before != nil {
			before(i, step, resolved[i])
		}

		stepCtx, cancel := context.WithTimeout(ctx, time.Duration(step.TimeoutSeconds)*time.Second)
		start := time.Now()
		out, err := callStep(stepCtx, inv, transport, step, resolved[i])
		duration := time.Since(start)
		cancel()

		if err == nil {
			// A shell pipeline can mask a missing binary behind the final
			// command's exit status (e.g. `nuclei ... | head`), so the invoker
			// sees success while the scanner never ran. Treat the signature as
			// a failed step.
			err = missingBinaryError(out)
		}
		rec := StepRecord{Index: i, Tool: step.Tool, OK: err == nil, Output: boundOutput(out), DurationMS: duration.Milliseconds()}
		if err == nil {
			res.Steps = append(res.Steps, rec)
			continue
		}
		rec.OK = false
		rec.Error = boundOutput(err.Error())
		if ctxErr := ctx.Err(); ctxErr != nil {
			// The caller's context was cancelled: this is not a recipe failure
			// to retry or to continue past, it is a stop.
			rec.Error = ctxErr.Error()
			res.Steps = append(res.Steps, rec)
			res.Err = ctxErr
			return res, ctxErr
		}
		res.Steps = append(res.Steps, rec)
		if !step.ContinueOnError {
			res.Err = err
			return res, err
		}
	}
	return res, nil
}

func isHandoff(step Step) bool {
	return step.NeedsLLM != nil && *step.NeedsLLM
}

func callStep(ctx context.Context, inv ToolInvoker, transport TargetTransport, step Step, params map[string]any) (string, error) {
	if step.Transport != TransportTarget {
		return inv.Call(ctx, step.Tool, params)
	}
	command, _ := params["command"].(string)
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("target step has no command")
	}
	return transport.Run(ctx, command)
}

func handoffReason(index int, step Step, params map[string]any) string {
	for _, key := range []string{"objective", "handoff"} {
		if v, ok := params[key].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fmt.Sprintf("step %d (%s) requires an LLM", index+1, step.Tool)
}

// substituteParams deep-copies params, replacing {name} in every string.
func substituteParams(in map[string]any, vars map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(in))
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var (
			v   any
			err error
		)
		if command, ok := in[k].(string); k == "command" && ok {
			v, err = substituteCommand(command, vars)
		} else {
			v, err = substituteValue(in[k], vars)
		}
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func substituteValue(v any, vars map[string]any) (any, error) {
	switch x := v.(type) {
	case string:
		spans := placeholderSpans(x)
		if len(spans) == 0 {
			return x, nil
		}
		var b strings.Builder
		last := 0
		for _, idx := range spans {
			name := x[idx[2]:idx[3]]
			val, ok := vars[name]
			if !ok || val == nil {
				return nil, fmt.Errorf("missing var %q", name)
			}
			b.WriteString(x[last:idx[0]])
			b.WriteString(fmt.Sprint(val))
			last = idx[1]
		}
		b.WriteString(x[last:])
		return b.String(), nil
	case map[string]any:
		return substituteParams(x, vars)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			val, err := substituteValue(e, vars)
			if err != nil {
				return nil, err
			}
			out[i] = val
		}
		return out, nil
	default:
		return v, nil
	}
}

// substituteCommand replaces URL placeholders with shell-safe text. Other
// placeholders retain the recipe runner's existing literal substitution.
func substituteCommand(command string, vars map[string]any) (string, error) {
	spans := placeholderSpans(command)
	if len(spans) == 0 {
		return command, nil
	}
	var b strings.Builder
	last := 0
	for _, idx := range spans {
		name := command[idx[2]:idx[3]]
		val, ok := vars[name]
		if !ok || val == nil {
			return "", fmt.Errorf("missing var %q", name)
		}
		b.WriteString(command[last:idx[0]])
		value := fmt.Sprint(val)
		if name == "url" {
			value = quoteURLForShell(value, command[:idx[0]])
		}
		b.WriteString(value)
		last = idx[1]
	}
	b.WriteString(command[last:])
	return b.String(), nil
}

func quoteURLForShell(value, prefix string) string {
	switch commandQuote(prefix) {
	case '\'':
		return strings.ReplaceAll(value, "'", `'\''`)
	case '"':
		return strings.NewReplacer(`\`, `\\`, `$`, `\$`, "`", "\\`", `"`, `\"`).Replace(value)
	default:
		return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
	}
}

func commandQuote(s string) byte {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote == 0 {
			if s[i] == '\'' || s[i] == '"' {
				quote = s[i]
			}
			continue
		}
		if s[i] == quote {
			quote = 0
		}
	}
	return quote
}

const binaryMissingMarker = "binary_missing: "

// BinaryMissingName reports the absent external command a step failed on.
func BinaryMissingName(rec StepRecord) (string, bool) {
	i := strings.Index(rec.Error, binaryMissingMarker)
	if i < 0 {
		return "", false
	}
	name := strings.TrimSpace(rec.Error[i+len(binaryMissingMarker):])
	return name, name != ""
}

// missingBinaryError turns a shell's missing-command output into a step error
// even when the command's exit status was masked (a pipeline reports only the
// last command's status).
func missingBinaryError(output string) error {
	lower := strings.ToLower(output)
	for _, sig := range []string{"command not found", "executable file not found", "no such file or directory"} {
		if idx := strings.Index(lower, sig); idx >= 0 {
			name := trailingCommandName(output[:idx])
			return fmt.Errorf("%s%s", binaryMissingMarker, name)
		}
	}
	if strings.Contains(lower, "exit status 127") {
		return fmt.Errorf("%sunknown", binaryMissingMarker)
	}
	return nil
}

// trailingCommandName extracts the command word before a shell diagnostic such
// as "bash: line 1: nuclei: command not found".
func trailingCommandName(head string) string {
	head = strings.TrimRight(strings.TrimSpace(head), ":")
	if i := strings.LastIndexAny(head, "\n:"); i >= 0 {
		head = head[i+1:]
	}
	head = strings.TrimSpace(head)
	if base := filepath.Base(head); base != "." && base != string(filepath.Separator) {
		return base
	}
	return "unknown"
}

// boundOutput truncates to MaxOutputBytes on a UTF-8 boundary and leaves a
// marker so a reader knows the record is incomplete.
func boundOutput(s string) string {
	if len(s) <= MaxOutputBytes {
		return s
	}
	cut := s[:MaxOutputBytes]
	for cut != "" && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + fmt.Sprintf("\n... [%d bytes truncated]", len(s)-len(cut))
}
