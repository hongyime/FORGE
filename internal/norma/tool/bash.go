package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"forge/internal/norma/permission"
)

// catastrophicBash matches a small set of irreversibly destructive commands
// that are hard-denied regardless of mode (NFR-10). This is a safety floor, not
// a full sandbox -- hosts should still gate Bash via CanUseTool.
var catastrophicBash = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`), // rm -rf /
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),                               // fork bomb
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),                                                      // format a device
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),                                       // overwrite a disk
}

// disallowedAutoBackground lists commands that must never be silently moved to
// the background on timeout.
var disallowedAutoBackground = []string{"sleep"}

// NewBash builds the Bash tool: run a shell command with a timeout, optionally in
// the background.
func NewBash() CoreTool {
	props := map[string]any{
		"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
		"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
	}
	desc := "Executes a shell command in the working directory and returns combined stdout and stderr. Use for running tests, builds, package managers, and git. Prefer the dedicated file tools for file work."
	prompt := "The command runs through the shell, so you are not limited to one command: chain steps with && or ;, use pipes, and pass multi-line scripts or heredocs. For anything beyond a simple one-liner -- loops, parsing, string/JSON handling, HTTP logic, computation -- prefer writing a short script (Python, Node, shell, etc.) and executing it (e.g. via a heredoc or by writing a file then running it) rather than forcing everything into a single command. A timeout (default 120s, max 600s) applies. Avoid commands needing interactive input."
	if !BackgroundTasksDisabled() {
		props["run_in_background"] = map[string]any{
			"type":        "boolean",
			"description": "Run in the background and return immediately; read its output later with TaskOutput or Read, and you are notified when it completes. A foreground command that exceeds its timeout is also moved to the background automatically.",
		}
		desc += " Set run_in_background to return immediately and read the output later."
	}
	return Build(Spec{
		Name:        "Bash",
		Description: desc,
		Prompt:      prompt,
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"command"},
		},
		Permissions: bashPermissions,
		Run:         runBash,
	})
}

func bashPermissions(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(input, &in)
	for _, re := range catastrophicBash {
		if re.MatchString(in.Command) {
			return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
		}
	}
	return permission.Allowed()
}

func runBash(ctx context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return Errorf("Error: command is required"), nil
	}
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}

	// Background-capable path: requires a task manager on the context.
	if tc != nil && tc.Tasks != nil && !BackgroundTasksDisabled() {
		foreground := timeout
		if auto := currentShellLimits().autoBackground; auto > 0 && foreground > auto && autoBackgroundAllowed(in.Command) {
			foreground = auto
		}
		return runBashManaged(ctx, tc, in.Command, foreground, in.RunInBackground)
	}
	// Fallback: synchronous execution (unchanged legacy behavior).
	return runBashSync(ctx, tc, in.Command, timeout)
}

// runBashManaged runs the command through the task manager, supporting explicit
// background launch and timeout auto-backgrounding.
func runBashManaged(ctx context.Context, tc *ToolContext, command string, timeout time.Duration, explicitBG bool) (Result, error) {
	spec := SpawnSpec{Command: command, Kind: KindBash, WorkingDir: tc.WorkingDir, Description: short(command), Env: tc.Env}
	t, err := tc.Tasks.Spawn(spec)
	if err != nil {
		return Errorf("Error: failed to start background command: " + err.Error()), nil
	}
	stopWatch, hardHit := watchBashOutputLimit(tc.Tasks, t, currentShellLimits().hardBytes)
	if explicitBG {
		tc.Tasks.Background(t.ID)
		return Text(fmt.Sprintf(
			"Running in background as %s. Output file: %s\nUse TaskOutput{task_id:%q} or Read to read its output; you are notified when it completes.",
			t.ID, t.OutputPath, t.ID)), nil
	}

	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-t.done:
		stopWatch()
		output, oversized := readBashOutput(t.OutputPath, currentShellLimits().hardBytes)
		if oversized && !hardHit.Load() {
			hardHit.Store(true)
			shellCounters.hardKilled.Add(1)
		}
		info, _ := tc.Tasks.Get(t.ID)
		tc.Tasks.Forget(t.ID)
		if hardHit.Load() {
			return Errorf(shellOutput(tc, output) + fmt.Sprintf("\n\n[output killed after %d bytes]", currentShellLimits().hardBytes)), nil
		}
		if info.Status == TaskFailed {
			if strings.TrimSpace(output) == "" {
				output = "(no output)"
			}
			return Errorf(fmt.Sprintf("%s\n\n[exit code %d]", shellOutput(tc, output), info.ExitCode)), nil
		}
		if strings.TrimSpace(output) == "" {
			output = "(command produced no output)"
		}
		return Text(shellOutput(tc, output)), nil
	case <-timer.C:
		if autoBackgroundAllowed(command) {
			tc.Tasks.Background(t.ID)
			shellCounters.autoBackgrounded.Add(1)
			return Text(fmt.Sprintf(
				"Command still running after %s; moved to background as %s. Output file: %s\nUse TaskOutput{task_id:%q} to read its output; you are notified when it completes.",
				timeout, t.ID, t.OutputPath, t.ID)), nil
		}
		output, _ := readBashOutput(t.OutputPath, currentShellLimits().hardBytes)
		tc.Tasks.Kill(t.ID)
		<-t.done
		stopWatch()
		tc.Tasks.Forget(t.ID)
		return Errorf(shellOutput(tc, output) + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	case <-ctx.Done():
		tc.Tasks.Kill(t.ID)
		<-t.done
		stopWatch()
		tc.Tasks.Forget(t.ID)
		return Errorf("Error: " + ctx.Err().Error()), nil
	}
}

func watchBashOutputLimit(m *Manager, t *Task, limit int) (func(), *atomic.Bool) {
	stop := make(chan struct{})
	var hit atomic.Bool
	go func() {
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.done:
				return
			case <-ticker.C:
				if info, err := os.Stat(t.OutputPath); err == nil && info.Size() > int64(limit) {
					if m.Kill(t.ID) {
						hit.Store(true)
						shellCounters.hardKilled.Add(1)
					}
					return
				}
			}
		}
	}()
	return func() { close(stop) }, &hit
}

func readBashOutput(path string, limit int) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	return string(b[:minInt(len(b), limit)]), len(b) > limit
}

type hardOutputBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	limit   int
	hit     chan struct{}
	tripped bool
}

func newHardOutputBuffer(limit int) *hardOutputBuffer {
	return &hardOutputBuffer{limit: limit, hit: make(chan struct{}, 1)}
}

func (b *hardOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		b.buf.Write(p[:minInt(len(p), remaining)])
	}
	if len(p) > remaining && !b.tripped {
		b.tripped = true
		select {
		case b.hit <- struct{}{}:
		default:
		}
	}
	b.mu.Unlock()
	return len(p), nil
}

func (b *hardOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// runBashSync is the original blocking implementation, used when no task manager
// is available (background execution disabled).
func runBashSync(ctx context.Context, tc *ToolContext, command string, timeout time.Duration) (Result, error) {
	limits := currentShellLimits()
	shell, flags := shellCmd()
	cmd := exec.Command(shell, append(flags, command)...)
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		if env := withEnv(tc.Env); env != nil {
			cmd.Env = env
		}
	}
	buf := newHardOutputBuffer(limits.hardBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		return Errorf("Error: " + err.Error()), nil
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var err error
	hardKilled := false
	select {
	case err = <-done:
	case <-buf.hit:
		hardKilled = true
		shellCounters.hardKilled.Add(1)
		treeKill(cmd.Process)
		err = <-done
	case <-timer.C:
		treeKill(cmd.Process)
		err = <-done
	case <-ctx.Done():
		treeKill(cmd.Process)
		err = <-done
	}

	out := shellOutput(tc, buf.String())
	if hardKilled {
		return Errorf(out + fmt.Sprintf("\n\n[output killed after %d bytes]", limits.hardBytes)), nil
	}
	if ctx.Err() != nil {
		return Errorf(out + "\n\n[command cancelled]"), nil
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if out == "" {
				out = "(no output)"
			}
			return Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, ee.ExitCode())), nil
		}
		return Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return Text(out), nil
}

// autoBackgroundAllowed reports whether a timed-out command may be moved to the
// background instead of being killed.
func autoBackgroundAllowed(command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return false
	}
	base := fields[0]
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	for _, d := range disallowedAutoBackground {
		if base == d {
			return false
		}
	}
	return true
}
