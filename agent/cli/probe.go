package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// ProbeResult is the three-state readiness report (C contract section 3): presence,
// adapter support and account readiness are independent facts. Hint states
// only what FORGE itself concluded -- CLI output is never persisted or echoed.
type ProbeResult struct {
	Present   bool
	Supported bool
	Ready     bool
	Version   string
	Adapter   string
	Hint      string
}

var versionRe = regexp.MustCompile(`(?i)codex[-_ ]?cli\s+v?(\d+\.\d+(?:\.\d+)?)`)
var opencodeCredentialRe = regexp.MustCompile(`(?mi)^\s*(?:[||]\s*)?(?:[**]\s+)?[[:alnum:]][^\r\n]*\s+(oauth|api)\s*$`)

// probeTimeout bounds each probe child run.
const probeTimeout = 30 * time.Second

// Probe dispatches to the adapter's probe. It never mutates CLI state, never
// reads the CLI's credential store, and returns no child output.
func Probe(ctx context.Context, opts Options) ProbeResult {
	if opts.Adapter == "" {
		opts.Adapter = AdapterCodex
	}
	if hint, ok := unsupportedProbes[opts.Adapter]; ok {
		return ProbeResult{Adapter: opts.Adapter, Present: true, Hint: hint}
	}
	if len(opts.CredentialSourceEnv) == 0 {
		if m, err := LoadCredentialManifest(""); err == nil {
			if src, ok := m.SourceForAdapter(opts.Adapter); ok {
				if pathExists(src.Path) {
					if _, env, err := m.ResolveCredentialSource(src.ID, opts.Adapter); err == nil {
						opts.CredentialSourceEnv = env
					}
				}
			}
		}
	}
	if opts.Adapter == AdapterCodex {
		return probeCodex(ctx, opts)
	}
	spec, ok := LookupAdapter(opts.Adapter)
	if !ok {
		return ProbeResult{Adapter: opts.Adapter, Hint: "unknown CLI adapter; supported: codex, " + strings.Join(AdapterNames(), ", ")}
	}
	return probeText(ctx, opts, spec)
}

// probeCodex inspects the installed codex CLI with two read-only runs
// (--version and login status) -- no model turn, no account mutation.
func probeCodex(ctx context.Context, opts Options) ProbeResult {
	res := ProbeResult{Adapter: AdapterCodex}
	exe, lead, err := opts.resolveLaunch()
	if err != nil {
		if errors.Is(err, ErrAdapterIncompatible) {
			res.Present = true
			res.Hint = "codex resolves to a shell shim with no resolvable target; install the native codex binary (or point cli_exe_path at it) -- shims are never executed"
			return res
		}
		res.Hint = "codex not found in PATH; install the CLI or set cli_exe_path on the profile"
		return res
	}
	res.Present = true

	env := buildChildEnv(opts)
	collect := func() (func(string) error, func() string) {
		var b strings.Builder
		return func(line string) error {
			b.WriteString(line)
			b.WriteByte('\n')
			return nil
		}, func() string { return b.String() }
	}

	onVersion, versionOut := collect()
	vctx, vcancel := context.WithTimeout(ctx, statusTimeout)
	vrr := runProcess(vctx, execCmd{
		exe:       exe,
		argv:      append(append([]string{}, lead...), "--version"),
		env:       env,
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine:    onVersion,
	})
	vcancel()
	if vrr.startErr != nil {
		res.Hint = "probe failed (server log has details)"
		return res
	}
	if m := versionRe.FindStringSubmatch(versionOut() + "\n" + vrr.stderrTail); m != nil {
		res.Version = "codex-cli " + m[1]
	} else {
		res.Supported = false
		res.Hint = "codex version output not parseable; adapter stays unavailable until codex-cli reports its version"
		return res
	}
	res.Supported = true

	onLogin, loginOut := collect()
	lctx, lcancel := context.WithTimeout(ctx, statusTimeout)
	lrr := runProcess(lctx, execCmd{
		exe:       exe,
		argv:      append(append([]string{}, lead...), "login", "status"),
		env:       env,
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine:    onLogin,
	})
	lcancel()
	if lrr.startErr != nil {
		res.Hint = "probe failed (server log has details)"
		return res
	}
	if lrr.exitErr == nil && containsAny(strings.ToLower(loginOut()+" "+lrr.stderrTail), "logged in") {
		res.Ready = true
		return res
	}
	res.Hint = "codex not logged in (run: codex login)"
	return res
}

// probeText checks an extended adapter: a --version gate, then one tiny real
// turn, except opencode's read-only auth status. The output is discarded.
func probeText(ctx context.Context, opts Options, spec AdapterSpec) ProbeResult {
	res := ProbeResult{Adapter: spec.Name}
	exe, lead, err := resolveAdapterLaunch(opts.ExePath, spec.Bin)
	if err != nil {
		if errors.Is(err, ErrAdapterIncompatible) {
			res.Present = true
			res.Hint = fmt.Sprintf("%s resolves to a shell shim with no resolvable target; install the native binary (or point cli_exe_path at it) -- shims are never executed", spec.Name)
			return res
		}
		res.Hint = fmt.Sprintf("%s not found in PATH; install the CLI or set cli_exe_path on the profile", spec.Name)
		return res
	}
	res.Present = true
	env := buildChildEnv(opts)
	tempDir, err := os.MkdirTemp("", "forge-cli-probe-")
	if err == nil {
		defer os.RemoveAll(tempDir)
		env = ensureWritableRuntime(tempDir, env)
	}

	var vb strings.Builder
	vctx, vcancel := context.WithTimeout(ctx, probeTimeout)
	vrr := runProcess(vctx, execCmd{
		exe:       exe,
		argv:      append(append([]string{}, lead...), "--version"),
		env:       env,
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine: func(line string) error {
			vb.WriteString(line)
			vb.WriteByte('\n')
			return nil
		},
	})
	vcancel()
	if vrr.startErr != nil {
		res.Hint = "probe failed (server log has details)"
		return res
	}
	v := versionFromOutput(vb.String()+"\n"+vrr.stderrTail, spec)
	if v == "" {
		res.Hint = fmt.Sprintf("%s version output not parseable; adapter stays unavailable until it reports its version", spec.Name)
		return res
	}
	res.Version = spec.Name + " " + v
	res.Supported = true
	if spec.Name == "opencode" {
		var authOut strings.Builder
		actx, acancel := context.WithTimeout(ctx, statusTimeout)
		arr := runProcess(actx, execCmd{
			exe:       exe,
			argv:      append(append([]string{}, lead...), "auth", "list"),
			env:       env,
			maxPrompt: 1 << 20,
			maxStdout: 1 << 16,
			maxStderr: 1 << 16,
			onLine: func(line string) error {
				authOut.WriteString(line)
				authOut.WriteByte('\n')
				return nil
			},
		})
		acancel()
		if arr.exitErr == nil && opencodeAuthReady(authOut.String()) {
			res.Ready = true
			return res
		}
		res.Hint = "opencode auth list reported no usable auth"
		return res
	}

	const ping = "Reply with the single word OK."
	stdinPrompt := ""
	if spec.Prompt == PromptStdin {
		stdinPrompt = ping
	}
	var tb strings.Builder
	tctx, tcancel := context.WithTimeout(ctx, ModelTurnTimeout(spec.Name))
	trr := runProcess(tctx, execCmd{
		exe:       exe,
		argv:      turnArgv(spec, lead, opts.Model, ping),
		env:       env,
		prompt:    stdinPrompt,
		maxPrompt: 1 << 20,
		maxStdout: 1 << 16,
		maxStderr: 1 << 16,
		onLine: func(line string) error {
			tb.WriteString(line)
			tb.WriteByte('\n')
			return nil
		},
	})
	tcancel()
	if trr.startErr != nil {
		res.Hint = "probe failed (server log has details)"
		return res
	}
	if trr.exitErr == nil && containsAny(strings.ToLower(tb.String()), "ok") {
		res.Ready = true
		return res
	}
	failure := classifyFailure(trr.stderrTail)
	switch {
	case errors.Is(failure, ErrAuthFailed):
		res.Hint = fmt.Sprintf("%s reports it is not logged in (run: %s login)", spec.Name, spec.Name)
	case errors.Is(failure, ErrQuotaExhausted):
		res.Hint = fmt.Sprintf("%s reports a usage limit or quota problem", spec.Name)
	default:
		res.Hint = fmt.Sprintf("%s did not complete a test turn; check the CLI login state and model", spec.Name)
	}
	return res
}

func opencodeAuthReady(output string) bool {
	return opencodeCredentialRe.MatchString(output)
}
