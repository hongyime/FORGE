package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The integration tests turn this test binary itself into the fake codex CLI.
// Dispatch keys on the child argv's first token (fixed by codexExecArgs:
// "--version", "login", "exec") because the allowlisted child environment
// would strip any marker variable anyway -- that stripping is separately
// asserted by the child-env test. The runner spawns us without a shell, so
// these tokens always land in os.Args[1] verbatim.

const (
	fakeModeVersion    = "--version"
	fakeModeProbe      = "login"
	fakeModeExec       = "exec"
	fakeThreadID       = "fake-thread-1"
	fakeLoggedOutMark  = "fake-logged-out.txt"
	fakeResumeMissMark = "fail-resume.txt"
	fakeLogName        = "calls.log"
	fakeDiscoverLog    = "discover.log"
	fakeTurnLog        = "turns.log"
	fakeHangStatusMark = "hang-status.txt"
	fakeClaudeUnknown  = "claude-auth-status-unknown.txt"
	fakeGHModeMark     = "fake-gh-mode.txt"
)

// fakeExitAudit / fakeExitArgv are the fake-CLI exit codes for environment
// audit and argv parse failures; turn-level failures use CLI-like codes (0/1).
const (
	fakeExitAudit = 3
	fakeExitArgv  = 4
)

// fakeForbiddenEnv lists the keys the runner must NEVER forward to the child.
// Every fake invocation audits these; a leak exits 3 and fails every test
// that reached the child (C contract / audit section 9).
var fakeForbiddenEnv = []string{"FORGE_TEST_SECRET", "OPENAI_API_KEY", "CODEX_AUTH_TOKEN"}

// TestMain dispatches: when the test binary is re-executed as the fake CLI,
// the first argv token is one of the fake subcommands fixed by codexExecArgs.
// A normal `go test` invocation starts with "-test.*" flags or the bare binary
// path, so the two entry paths cannot collide.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		if isFakeSubcommand(os.Args[1]) {
			os.Exit(fakeEntry(os.Args[1:]))
		}
		if isTextFakeSubcommand(os.Args[1]) {
			os.Exit(textFakeEntry(os.Args[1:]))
		}
		if os.Args[1] == "auth" || os.Args[1] == "gh" || os.Args[1] == "models" {
			os.Exit(statusFakeEntry(os.Args[1:]))
		}
		if os.Args[1] == "acp" {
			os.Exit(kiroFakeEntry(os.Args[1:]))
		}

	}
	os.Exit(m.Run())
}

func isFakeSubcommand(arg string) bool {
	return arg == fakeModeVersion || arg == fakeModeProbe || arg == fakeModeExec
}

// fakeEntry runs inside the re-executed test binary serving as the fake codex
// CLI. It never touches real codex state: CODEX_HOME is a temp dir handed
// over by the tests, and the child environment was built by buildChildEnv.
func fakeEntry(a []string) int {
	if err := fakeAuditEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "fake-codex: forbidden environment leak: %v\n", err)
		return fakeExitAudit
	}
	sc, err := parseFakeArgv(a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-codex: unexpected argv: %v\n", err)
		return fakeExitArgv
	}
	switch sc.mode {
	case fakeModeVersion:
		return runFakeVersion(a)
	case fakeModeProbe:
		return runFakeLoginStatus(a)
	default: // fakeModeExec (validated by the parser)
		fakeAppendCall(sc)
		return runFakeExecTurn(sc)
	}
}

// fakeAuditEnv proves the adapter builds the child environment from the
// allowlist (buildChildEnv): none of fakeForbiddenEnv may appear inside the
// fake CLI process. If stripping ever breaks, this audit fails every test
// that reached the child, surfacing the leak as a loud test failure.
func fakeAuditEnv() error {
	for _, k := range fakeForbiddenEnv {
		if _, ok := os.LookupEnv(k); ok {
			return fmt.Errorf("key %s present", k)
		}
	}
	return nil
}

func codeHome() string { return os.Getenv("CODEX_HOME") }

func fakeMarkExists(name string) bool {
	if codeHome() == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(codeHome(), name))
	return err == nil
}

// fakeInvocation is the parsed child argv. mode is one of the fakeMode*
// constants; parse errors mark adapter argv drift and are terminal (exit 4).
type fakeInvocation struct {
	mode     string
	resume   bool
	threadID string
	model    string
	effort   string
	workdir  string
}

// parseFakeArgv mirrors codexExecArgs: fresh runs must carry the full shape
// (`exec --json --skip-git-repo-check -m <model> -s read-only
// [-c model_reasoning_effort="x"] [-C <dir>] -`), resume runs exactly
// `exec resume <id> --json -c sandbox_mode="read-only"`. Flag order inside a
// command is tolerated; a missing or wrong flag is not.
func parseFakeArgv(a []string) (fakeInvocation, error) {
	inv := fakeInvocation{}
	if len(a) == 0 {
		return inv, fmt.Errorf("empty argv")
	}
	switch a[0] {
	case fakeModeVersion:
		if len(a) != 1 {
			return inv, fmt.Errorf("bad --version argv %q", a)
		}
		inv.mode = fakeModeVersion
		return inv, nil
	case fakeModeProbe:
		if len(a) != 2 || a[1] != "status" {
			return inv, fmt.Errorf("bad login argv %q", a)
		}
		inv.mode = fakeModeProbe
		return inv, nil
	case fakeModeExec:
	default:
		return inv, fmt.Errorf("unknown subcommand %q", a[0])
	}
	inv.mode = fakeModeExec
	if len(a) > 1 && a[1] == "resume" {
		if len(a) != 6 || a[3] != "--json" || a[4] != "-c" || a[5] != `sandbox_mode="read-only"` {
			return inv, fmt.Errorf("bad resume argv %q", a)
		}
		inv.resume = true
		inv.threadID = a[2]
		return inv, nil
	}
	var (
		sawJSON, sawSkip, sawSandbox, sawPrompt bool
		model                                   string
	)
	i := 1
	for i < len(a) {
		switch a[i] {
		case "--json":
			sawJSON = true
			i++
		case "--skip-git-repo-check":
			sawSkip = true
			i++
		case "-m":
			if i+1 >= len(a) || model != "" {
				return inv, fmt.Errorf("bad -m in %q", a)
			}
			i++
			model = a[i]
			if strings.HasPrefix(model, "-") {
				return inv, fmt.Errorf("bad -m value %q", model)
			}
			i++
		case "-s":
			if i+1 >= len(a) || a[i+1] != "read-only" {
				return inv, fmt.Errorf("bad -s in %q", a)
			}
			sawSandbox = true
			i += 2
		case "-c":
			if i+1 >= len(a) {
				return inv, fmt.Errorf("bad -c in %q", a)
			}
			kv := a[i+1]
			key, val, ok := strings.Cut(kv, "=")
			if !ok || key == "" {
				return inv, fmt.Errorf("bad -c value %q", kv)
			}
			if key == "model_reasoning_effort" {
				if inv.effort != "" {
					return inv, fmt.Errorf("duplicate effort in %q", a)
				}
				inv.effort = strings.Trim(val, `"`)
			}
			i += 2
		case "-C":
			if i+1 >= len(a) || inv.workdir != "" {
				return inv, fmt.Errorf("bad -C in %q", a)
			}
			i++
			inv.workdir = a[i]
			i++
		case "-":
			// The prompt arrives on stdin; the trailing dash is the marker.
			sawPrompt = true
			i++
		default:
			return inv, fmt.Errorf("unexpected token %q in %q", a[i], a)
		}
	}
	if !sawJSON || !sawSkip || !sawSandbox || !sawPrompt || model == "" {
		return inv, fmt.Errorf("bad exec argv %q", a)
	}
	inv.model = model
	return inv, nil
}

func fakeAppendCall(sc fakeInvocation) {
	home := codeHome()
	if home == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(home, fakeLogName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	if sc.resume {
		fmt.Fprintf(f, "resume %s\n", sc.threadID)
		return
	}
	fmt.Fprintf(f, "fresh %s\n", sc.model)
}

func fakeAppendDiscover(a []string) {
	home := codeHome()
	if home == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(home, fakeDiscoverLog), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, strings.Join(a, " "))
}

func emitJSONLine(w *bufio.Writer, obj any) {
	b, err := json.Marshal(obj)
	if err != nil {
		return
	}
	w.Write(b)
	w.WriteByte('\n')
	_ = w.Flush()
}

func emitThreadStarted(w *bufio.Writer, id string) {
	emitJSONLine(w, map[string]string{"type": "thread.started", "thread_id": id})
}

func emitAgentMessage(w *bufio.Writer, text string) {
	emitJSONLine(w, map[string]any{
		"type": "item.completed",
		"item": map[string]string{"type": "agent_message", "text": text},
	})
}

func emitTurnCompleted(w *bufio.Writer, withUsage bool) {
	obj := map[string]any{"type": "turn.completed"}
	if withUsage {
		obj["usage"] = map[string]int{"input_tokens": 11, "output_tokens": 7, "cached_input_tokens": 4}
	}
	emitJSONLine(w, obj)
}

func emitTurnFailed(w *bufio.Writer, msg string) {
	emitJSONLine(w, map[string]any{
		"type":  "turn.failed",
		"error": map[string]string{"message": msg},
	})
}

// runFakeExecTurn mirrors one `codex exec` invocation. In resume mode the
// marker file turns the run into a resume-miss (exit 1, "no thread")
// matching codex's real stale-anchor wording; otherwise it replays the flat
// JSONL schema from jsonl.go. Fresh-mode scenarios are selected by the -m
// model token (the resume argv carries no -m, so fresh-only knob).
func runFakeExecTurn(sc fakeInvocation) int {
	w := bufio.NewWriter(os.Stdout)
	stdin, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-codex: stdin: %v\n", err)
		return 4
	}
	prompt := string(stdin)
	if sc.resume {
		if fakeMarkExists(fakeResumeMissMark) {
			fmt.Fprintln(os.Stderr, "fake-codex: error: no thread with the given ID was found")
			return 1
		}
		emitThreadStarted(w, sc.threadID)
		emitAgentMessage(w, fmt.Sprintf("RESUME|%s|%s", sc.threadID, prompt))
		emitTurnCompleted(w, true)
		return 0
	}
	switch sc.model {
	case "fake-huge":
		// Valid but tolerated-unknown JSON lines (section 11): only the cumulative
		// stdout bound can stop this flood, never a parse abort.
		for i := 0; i < 64; i++ {
			emitJSONLine(w, map[string]any{"type": "debug-note", "data": strings.Repeat("x", 1000)})
		}
		emitThreadStarted(w, fakeThreadID)
		emitAgentMessage(w, "answer despite the flood")
		emitTurnCompleted(w, false)
		return 0
	case "fake-malformed":
		w.WriteString("not-json at all{\n")
		_ = w.Flush()
		return 0
	case "fake-auth":
		fmt.Fprintln(os.Stderr, "Not logged in, please log in using codex login")
		return 1
	case "fake-quota":
		emitThreadStarted(w, fakeThreadID)
		emitTurnFailed(w, "usage limit reached; quota exhausted for this account")
		return 1
	case "fake-args":
		fmt.Fprintln(os.Stderr, "error: unexpected argument '--sketchy' found")
		return 1
	case "fake-nothread":
		emitAgentMessage(w, "orphan answer without an anchor")
		emitTurnCompleted(w, false)
		return 0
	case "fake-nocomp":
		emitThreadStarted(w, fakeThreadID)
		emitAgentMessage(w, "answer without turn.completed")
		return 0
	case "fake-empty":
		emitThreadStarted(w, fakeThreadID)
		emitTurnCompleted(w, false)
		return 0
	case "fake-stuck":
		time.Sleep(60 * time.Second)
		emitThreadStarted(w, fakeThreadID)
		return 0
	}
	echo := fmt.Sprintf("ECHO|%s|%s|%s|effort=%s|%s", sc.model, codeHome(), sc.workdir, sc.effort, prompt)
	emitThreadStarted(w, fakeThreadID)
	emitAgentMessage(w, echo)
	emitTurnCompleted(w, true)
	return 0
}

func runFakeLoginStatus(a []string) int {
	fakeAppendDiscover(a)
	if fakeMarkExists(fakeHangStatusMark) {
		time.Sleep(60 * time.Second)
		return 0
	}
	if fakeMarkExists(fakeLoggedOutMark) {
		fmt.Fprintln(os.Stdout, "Not logged in")
		return 1
	}
	fmt.Fprintln(os.Stdout, "Logged in")
	return 0
}

// statusFakeEntry serves the cheap status commands of the non-codex CLIs. It
// keys on the argv shape, and the gh variant is selected by a marker because
// `gh auth status` and `claude auth status` share the same argv tail.
func statusFakeEntry(a []string) int {
	fakeAppendDiscover(a)
	if fakeMarkExists(fakeHangStatusMark) {
		time.Sleep(60 * time.Second)
		return 0
	}
	joined := strings.Join(a, " ")
	if fakeMarkExists(fakeGHModeMark) {
		if fakeMarkExists(fakeLoggedOutMark) {
			fmt.Fprintln(os.Stderr, "not logged in to any GitHub hosts")
			return 1
		}
		fmt.Fprintln(os.Stdout, "Logged in to github.com")
		return 0
	}
	switch joined {
	case "auth status":
		if fakeMarkExists(fakeClaudeUnknown) {
			fmt.Fprintln(os.Stderr, "unknown command: auth")
			return 2
		}
		if fakeMarkExists(fakeLoggedOutMark) {
			fmt.Fprintln(os.Stdout, `{"loggedIn": false, "authMethod": "none"}`)
			return 1
		}
		fmt.Fprintln(os.Stdout, `{"loggedIn": true, "authMethod": "claude.ai"}`)
		return 0
	case "auth list":
		if fakeMarkExists(fakeLoggedOutMark) {
			fmt.Fprintln(os.Stdout, "No credentials found")
			return 0
		}
		fmt.Fprintln(os.Stdout, "anthropic  oauth")
		return 0
	case "models":
		if fakeMarkExists(fakeLoggedOutMark) {
			fmt.Fprintln(os.Stderr, "Not logged in. Run agy to sign in.")
			return 1
		}
		fmt.Fprintln(os.Stdout, "Fetching available models...")
		fmt.Fprintln(os.Stdout, "gemini-3.8-flash-high\tGemini 3.8 Flash (High)")
		fmt.Fprintln(os.Stdout, "opencode/big-pickle")
		return 0
	}
	return 0
}

// runFakeVersion prints one line per vendor: every adapter spec's VersionRe
// matches its own line, so a single fake serves all version gates even though
// argv[1] is "--version" for every adapter.
func runFakeVersion(a []string) int {
	fakeAppendDiscover(a)
	for _, line := range []string{
		"codex-cli 0.42.1",
		"claude 2.0.14",
		"gemini 0.21.1",
		"opencode 1.1.0",
		"pi 0.9.3",
		"agy 1.0.0",
		"copilot 0.0.330",
	} {
		fmt.Fprintln(os.Stdout, line)
	}
	return 0
}
