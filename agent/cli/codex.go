package cli

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// codexExecArgs builds the exact argv for one turn. Quotes inside -c values
// are data: the slice goes straight into execve (never a shell), so no
// reference-escaping pass is needed or performed. Fresh runs carry the model,
// sandbox mode, optional reasoning effort and the explicit workdir; resume
// runs re-attach to the persisted thread anchor and inherit its model and
// settings (design record section 4).
func codexExecArgs(resumeMode bool, threadID, model, effort, workdir string) []string {
	if resumeMode && threadID != "" {
		return []string{"exec", "resume", threadID, "--json", "-c", `sandbox_mode="read-only"`}
	}
	argv := []string{"exec", "--json", "--skip-git-repo-check"}
	// "default" is the profile placeholder used for auto-enrolled CLIs. Let
	// Codex use its authenticated account's configured model instead of sending
	// the literal model name "default", which triggers a slow/invalid startup
	// path in current Codex CLI releases.
	if strings.TrimSpace(model) != "" && !strings.EqualFold(strings.TrimSpace(model), "default") {
		argv = append(argv, "-m", model)
	}
	argv = append(argv, "-s", "read-only")
	if effort != "" {
		argv = append(argv, "-c", fmt.Sprintf("model_reasoning_effort=%q", effort))
	}
	if workdir != "" {
		argv = append(argv, "-C", workdir)
	}
	return append(argv, "-")
}

// effortFor maps options onto the adapter's single effort knob. An explicit
// reasoning effort is forwarded verbatim; "enabled" thinking falls back to
// "medium"; anything else sends nothing (absence = provider default; codex
// has no effort value that disables reasoning).
func effortFor(o Options) string {
	if e := strings.TrimSpace(o.ReasoningEffort); e != "" {
		return e
	}
	if o.ThinkingType == "enabled" {
		return "medium"
	}
	return ""
}

// resolveLaunch turns ExePath/PATH into a runnable target plus leading argv.
// A shim resolves to its embedded node entry (node + script) or bundled exe;
// an unresolvable PowerShell shim falls back to `pwsh -File` (argv-only), so a
// shim-installed codex is no longer mistaken for a missing CLI.
func (o Options) resolveLaunch() (string, []string, error) {
	if p := strings.TrimSpace(o.ExePath); p != "" {
		st, err := os.Stat(p)
		if err != nil {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q: %v", ErrProcessFailed, p, err)
		}
		if st.IsDir() {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q is a directory", ErrProcessFailed, p)
		}
		if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
			return "", nil, fmt.Errorf("%w: cli_exe_path %q is not executable", ErrProcessFailed, p)
		}
		return launchTarget(p)
	}
	path, err := exec.LookPath("codex")
	if err != nil {
		// PATH lookup failed -- try user-local install paths before giving up.
		if p := lookupUserLocalBin("codex"); p != "" {
			return launchTarget(p)
		}
		return "", nil, fmt.Errorf("%w: codex not found in PATH (install the CLI or set cli_exe_path)", ErrProcessFailed)
	}
	return launchTarget(path)
}

// resolveExe keeps the executable-only view for callers that built argv before
// shim resolution existed.
func (o Options) resolveExe() (string, error) {
	exe, _, err := o.resolveLaunch()
	return exe, err
}

// childEnvAllow lists the variables a child CLI may inherit. Everything else
// -- operator API keys, FORGE runtime state, database credentials -- is
// stripped: the child talks to the device's own credential store, never to
// our environment (C contract; audit section 9).
var childEnvAllow = map[string]bool{
	"PATH": true, "PATHEXT": true,
	"HOME": true, "USERPROFILE": true, "HOMEDRIVE": true, "HOMEPATH": true,
	"TEMP": true, "TMP": true, "TMPDIR": true,
	"SystemRoot": true, "SystemDrive": true, "WINDIR": true,
	"APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true, "COMSPEC": true,
	"SHELL": true, "TERM": true, "COLORTERM": true, "LANG": true,
	"LC_ALL": true, "LC_CTYPE": true, "TZ": true, "USERNAME": true,
	"NO_COLOR":        true,
	"XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true, "XDG_DATA_HOME": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
}

// buildChildEnv assembles the child environment plus fixed, adapter-owned
// source resolution. It never contains *_API_KEY, *_TOKEN or FORGE_* values.
func buildChildEnv(o Options) []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if childEnvAllow[k] {
			out = append(out, kv)
		}
	}
	if proxy := strings.TrimSpace(o.Proxy); proxy != "" {
		out = append(out, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy)
	}
	if home := strings.TrimSpace(o.CodexHome); home != "" {
		out = append(out, "CODEX_HOME="+home)
	}
	// This is resolved from the deployment manifest, not request/profile JSON.
	// Replace inherited values so a source always wins deterministically.
	for _, sourceKV := range o.CredentialSourceEnv {
		key, _, ok := strings.Cut(sourceKV, "=")
		if !ok || key == "" {
			continue
		}
		for i := len(out) - 1; i >= 0; i-- {
			if k, _, _ := strings.Cut(out[i], "="); k == key {
				out = append(out[:i], out[i+1:]...)
			}
		}
		out = append(out, sourceKV)
	}
	if o.Adapter == "agy" && nativeHostMode() {
		out = appendAgyNativeSessionEnv(out, os.Environ())
	}
	return out
}

// appendAgyNativeSessionEnv passes only the desktop-session handles AgY needs
// to reach its native login on a host. Docker keeps using the broker socket.
func appendAgyNativeSessionEnv(out, environ []string) []string {
	for _, want := range []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} {
		for _, kv := range environ {
			if key, _, ok := strings.Cut(kv, "="); ok && key == want {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}

// joinSystem merges the norma system segments with blank lines, the same
// joining rule the HTTP adapters use. The CLI receives one prompt, so the
// segment structure exists only on our side.
func joinSystem(segments []string) string {
	keep := make([]string, 0, len(segments))
	for _, s := range segments {
		if t := strings.TrimSpace(s); t != "" {
			keep = append(keep, t)
		}
	}
	return strings.Join(keep, "\n\n")
}

// containsAny reports whether the evidence string (lowercased by callers)
// contains any of the classification needles.
func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// classifyOutcome decides the terminal outcome for one finished process
// (design record section 7). Streaming-side aborts (onLine errors set by the runner)
// carry their own classification; bounds, process exits and structural
// completeness are decided here. Empty answer text on an otherwise complete
// turn is ErrEmptyResponse -- the pool treats diff/summary style turns as
// successes-with-zero-output, never as instant retries.
func classifyOutcome(rr runResult, tp *turnParse) error {
	if rr.cancelObserved {
		return fmt.Errorf("cli: turn canceled (process torn down)")
	}
	if rr.abortErr != nil {
		return rr.abortErr
	}
	if rr.stdoutOverflow || rr.stderrOverflow {
		return fmt.Errorf("%w: process output exceeded its byte bound", ErrOverflow)
	}
	if rr.exitErr != nil {
		return classifyFailure(rr.stderrTail + "\n" + tp.declaredErr)
	}
	if !tp.sawThread {
		return fmt.Errorf("%w: missing thread.started", ErrOutputMalformed)
	}
	if !tp.sawTurnCompleted {
		return fmt.Errorf("%w: turn ended without turn.completed", ErrOutputMalformed)
	}
	if strings.TrimSpace(tp.text) == "" {
		return ErrEmptyResponse
	}
	return nil
}

// classifyFailure maps exit evidence (our 2KB stderr tail plus the CLI's
// declared error message, lowercased) onto the pool taxonomy.
func classifyFailure(evidence string) error {
	e := strings.ToLower(trimExcerpt(evidence))
	switch {
	case containsAny(e, "unexpected argument", "unknown option", "unrecognized", "invalid value", "unknown subcommand"):
		return fmt.Errorf("%w: CLI rejected an argument (codex exec interface changed)", ErrAdapterIncompatible)
	case containsAny(e, "not logged in", "please log in", "unauthorized", "login required", "unauthenticated", "api key required"):
		return ErrAuthFailed
	case containsAny(e, "usage limit", "quota", "rate limit", "limit reached", "credits"):
		return ErrQuotaExhausted
	}
	e = strings.TrimSpace(e)
	if e == "" {
		return fmt.Errorf("%w: process exited with an error (no diagnostic captured)", ErrProcessFailed)
	}
	return fmt.Errorf("%w: process exited with an error: %s", ErrProcessFailed, e)
}

// lineHandler turns raw stdout lines into event semantics on one attempt's
// accumulator. The thread anchor is adopted on fresh runs only: in resume
// mode the anchored thread id is the invocation target, not a discovery.
func (p *Codex) lineHandler(tp *turnParse, state *sessionState, resumeMode bool) func(string) error {
	return func(line string) error {
		var adopt func(string)
		if !resumeMode {
			adopt = func(threadID string) { p.adoptThread(state, threadID) }
		}
		return tp.feed(line, adopt)
	}
}

// adoptThread records the anchor in memory and, best-effort, in the DB --
// before the turn ends, so an interrupted process still leaves a resumable
// record. Persistence failure never fails the turn: the next successful run
// re-anchors at thread.started.
func (p *Codex) adoptThread(state *sessionState, threadID string) {
	if state == nil {
		return
	}
	p.mu.Lock()
	state.threadID = threadID
	sessionID := state.sessionID
	p.mu.Unlock()
	if p.opts.Threads != nil && p.opts.ProfileID != 0 && sessionID != "" {
		// Deliberately best-effort: a lost anchor only costs one resume
		// downgrade later, never correctness.
		_ = p.opts.Threads.SaveCLIThread(p.opts.ProfileID, sessionID, threadID)
	}
}
