package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"forge/config"
	"forge/internal/norma/permission"
)

const shellScratchTTL = time.Hour

var (
	shellOutputSeq atomic.Int64
	ansiEscape     = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\a]*(?:\a|\x1b\\)|[()][0-2AB])`)
	shellCounters  struct {
		autoBackgrounded atomic.Int64
		inlineOffloaded  atomic.Int64
		hardKilled       atomic.Int64
		staleWarned      atomic.Int64
		ansiBytesSaved   atomic.Int64
	}
)

type shellLimits struct {
	autoBackground time.Duration
	inlineBytes    int
	previewBytes   int
	hardBytes      int
	staleReads     int
}

// ShellLimitCounterSnapshot is a read-only record of deterministic shell
// limit actions. It is intentionally independent of model usage.
type ShellLimitCounterSnapshot struct {
	AutoBackgrounded int64
	InlineOffloaded  int64
	HardKilled       int64
	StaleWarned      int64
	ANSIBytesSaved   int64
}

// ShellLimitCounters returns the process-local deterministic shell counters.
func ShellLimitCounters() ShellLimitCounterSnapshot {
	return ShellLimitCounterSnapshot{
		AutoBackgrounded: shellCounters.autoBackgrounded.Load(),
		InlineOffloaded:  shellCounters.inlineOffloaded.Load(),
		HardKilled:       shellCounters.hardKilled.Load(),
		StaleWarned:      shellCounters.staleWarned.Load(),
		ANSIBytesSaved:   shellCounters.ansiBytesSaved.Load(),
	}
}

func resetShellLimitCounters() {
	shellCounters.autoBackgrounded.Store(0)
	shellCounters.inlineOffloaded.Store(0)
	shellCounters.hardKilled.Store(0)
	shellCounters.staleWarned.Store(0)
	shellCounters.ansiBytesSaved.Store(0)
}

func currentShellLimits() shellLimits {
	e := config.LoadEnv()
	return shellLimits{
		autoBackground: time.Duration(e.ShellAutoBackgroundSeconds) * time.Second,
		inlineBytes:    e.ShellInlineOutputBytes,
		previewBytes:   e.ShellScratchPreviewBytes,
		hardBytes:      e.ShellHardOutputBytes,
		staleReads:     e.ShellStaleReadThreshold,
	}
}

func shellOutput(tc *ToolContext, output string) string {
	output = strings.ToValidUTF8(output, "\uFFFD")
	withoutANSI := ansiEscape.ReplaceAllString(output, "")
	if saved := len(output) - len(withoutANSI); saved > 0 {
		shellCounters.ansiBytesSaved.Add(int64(saved))
	}
	output = compressScanLines(withoutANSI)
	limits := currentShellLimits()
	if len(output) <= limits.inlineBytes {
		return output
	}
	dir := shellScratchDir(tc)
	if dir == "" {
		return truncate(output, limits.inlineBytes) + "\n[output truncated; scratch directory unavailable]"
	}
	path, err := spillShellOutput(dir, output)
	if err != nil {
		return truncate(output, limits.inlineBytes) + "\n[output truncated; scratch write failed]"
	}
	shellCounters.inlineOffloaded.Add(1)
	preview := limits.inlineBytes / 2
	if preview > limits.previewBytes {
		preview = limits.previewBytes
	}
	if preview > len(output) {
		preview = len(output)
	}
	ref := path
	if tc != nil && tc.WorkingDir != "" {
		if rel, err := filepath.Rel(tc.WorkingDir, path); err == nil && !strings.HasPrefix(rel, "..") {
			ref = rel
		}
	}
	return fmt.Sprintf("%s\n\n[output offloaded: %d bytes; full output saved to %s; preview %d bytes]", output[:preview], len(output), ref, preview)
}

func shellScratchDir(tc *ToolContext) string {
	if tc == nil {
		return ""
	}
	if tc.WorkingDir != "" {
		return filepath.Join(tc.WorkingDir, ".scratch")
	}
	if tc.OutputDir != "" {
		return filepath.Join(filepath.Dir(tc.OutputDir), ".scratch")
	}
	return ""
}

func spillShellOutput(dir, output string) (string, error) {
	if info, err := os.Lstat(dir); err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return "", fmt.Errorf("scratch path is not a directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	pruneShellScratch(dir, time.Now())
	path := filepath.Join(dir, fmt.Sprintf("shell-output-%d-%d.txt", time.Now().UnixNano(), shellOutputSeq.Add(1)))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(output); err != nil {
		return "", err
	}
	return path, nil
}

func pruneShellScratch(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), "shell-output-") {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.ModTime().Before(now.Add(-shellScratchTTL)) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func compressScanLines(output string) string {
	lines := strings.Split(output, "\n")
	var kept []string
	for start := 0; start < len(lines); {
		end := start + 1
		sig := scanLineSignature(lines[start])
		for end < len(lines) && sig != "" && scanLineSignature(lines[end]) == sig {
			end++
		}
		count := end - start
		if sig != "" && count > 6 {
			kept = append(kept, lines[start], lines[start+1], lines[start+2])
			kept = append(kept, fmt.Sprintf("[... %d similar lines omitted ...]", count-6))
			kept = append(kept, lines[end-3], lines[end-2], lines[end-1])
		} else {
			kept = append(kept, lines[start:end]...)
		}
		start = end
	}
	return strings.Join(kept, "\n")
}

func scanLineSignature(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	if len(line) > 40 {
		line = line[:40]
	}
	return line
}

// The interactive-shell tool family (opt-in; NOT in DefaultTools). ShellSessionTools
// returns all five. They require a task Manager on the ToolContext (tc.Tasks) -- that is
// where the PTY sessions live and get cleaned up. See the interactive-shell design.

// ShellSessionTools returns the five interactive-shell tools. Callers add them to
// Options.Tools only when interactive shell is enabled for the agent.
func ShellSessionTools() []CoreTool {
	return []CoreTool{NewShellOpen(), NewShellSend(), NewShellRead(), NewShellClose(), NewShellList()}
}

func sessTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage, *ToolContext) (Result, error)) CoreTool {
	return Build(Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func strProp(d string) map[string]any  { return map[string]any{"type": "string", "description": d} }
func boolProp(d string) map[string]any { return map[string]any{"type": "boolean", "description": d} }
func intProp(d string) map[string]any  { return map[string]any{"type": "integer", "description": d} }
func arrStr(d string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": d}
}

func jsonResult(v any) (Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Errorf("marshal: " + err.Error()), nil
	}
	return Text(string(b)), nil
}

func sessManager(tc *ToolContext) (*Manager, *Result) {
	if InteractiveShellDisabled() {
		r := Errorf("interactive shell is globally disabled (AGENT_CORE_DISABLE_INTERACTIVE_SHELL)")
		return nil, &r
	}
	if tc == nil || tc.Tasks == nil {
		r := Errorf("interactive shell requires the background task manager (not enabled)")
		return nil, &r
	}
	return tc.Tasks, nil
}

func ms(v int, def int) time.Duration {
	if v <= 0 {
		v = def
	}
	return time.Duration(v) * time.Millisecond
}

func shellForegroundWait(command string, requested time.Duration) (time.Duration, bool) {
	if !autoBackgroundAllowed(command) {
		return requested, false
	}
	if auto := currentShellLimits().autoBackground; auto > 0 && requested > auto {
		return auto, true
	}
	return requested, false
}

// NewShellOpen starts an interactive session.
func NewShellOpen() CoreTool {
	desc := "Start a persistent PTY session for an interactive or real-TTY program (msfconsole, interactive SSH, mysql, Python REPL, password prompts, or nc); returns session_id. Use Bash for one-shot, non-interactive commands. mode: interactive waits for the first prompt or quiet period before returning startup output; hands-free (default) returns immediately and use shell_read to poll; dispatch returns immediately and notifies on completion; monitor returns immediately and watches the configured keywords, notifying on a match (the session stays alive for this run). prompt_regex (for example 'msf6? >\\s*$') can identify completion precisely. Always call shell_close when finished."
	schema := obj(map[string]any{
		"command":          strProp("interactive program to run, such as 'msfconsole -q', 'ssh user@host', or 'python3'"),
		"mode":             strProp("interactive | hands-free (default) | dispatch | monitor"),
		"watch":            arrStr("required for monitor: keywords or regular expressions to watch; each match notifies once"),
		"prompt_regex":     strProp("optional regular expression that identifies command completion at the end of output"),
		"rows":             intProp("optional PTY row count (default 24)"),
		"cols":             intProp("optional PTY column count (default 80)"),
		"quiet_ms":         intProp("optional quiet-period completion threshold in milliseconds (default 8000)"),
		"startup_grace_ms": intProp("optional startup grace period in milliseconds; quiet detection is disabled during it (default 15000)"),
	}, "command")
	return sessTool("shell_open", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
		m, errR := sessManager(tc)
		if errR != nil {
			return *errR, nil
		}
		var a struct {
			Command        string   `json:"command"`
			Mode           string   `json:"mode"`
			PromptRegex    string   `json:"prompt_regex"`
			Watch          []string `json:"watch"`
			Rows           int      `json:"rows"`
			Cols           int      `json:"cols"`
			QuietMs        int      `json:"quiet_ms"`
			StartupGraceMs int      `json:"startup_grace_ms"`
		}
		_ = json.Unmarshal(in, &a)
		if a.Command == "" {
			return Errorf("command is required"), nil
		}
		mode := a.Mode
		if mode == "" {
			mode = "hands-free"
		}
		switch mode {
		case "hands-free", "interactive", "dispatch", "monitor":
		default:
			return Errorf("mode must be interactive, hands-free, dispatch, or monitor"), nil
		}
		var watch []*regexp.Regexp
		if mode == "monitor" {
			if len(a.Watch) == 0 {
				return Errorf("monitor mode requires watch keywords or regular expressions"), nil
			}
			for _, w := range a.Watch {
				re, err := regexp.Compile(w)
				if err != nil {
					return Errorf("invalid watch regular expression " + w + ": " + err.Error()), nil
				}
				watch = append(watch, re)
			}
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, err := regexp.Compile(a.PromptRegex)
			if err != nil {
				return Errorf("invalid prompt_regex: " + err.Error()), nil
			}
			pr = re
		}
		workDir := ""
		var env []string
		if tc != nil {
			workDir, env = tc.WorkingDir, tc.Env
		}
		s, err := m.openSession(a.Command, workDir, env, a.Rows, a.Cols, mode, pr)
		if err != nil {
			return Errorf("start session: " + err.Error()), nil
		}
		quiet, grace := ms(a.QuietMs, sessDefQuietMs), ms(a.StartupGraceMs, sessDefGraceMs)
		switch mode {
		case "interactive":
			wait, auto := shellForegroundWait(a.Command, ms(0, sessWaitCapMs))
			by := s.waitComplete(ctx, quiet, grace, wait, pr, "")
			out, cur, _ := s.readSince(0, 0, sessDefReadByte*4, false)
			res := map[string]any{"session_id": s.id, "state": "running", "done_by": by, "output": shellOutput(tc, out), "cursor": cur, "running": s.running()}
			if auto && by == "timeout" && s.running() {
				go m.dispatchWaiter(s, quiet, 0, ms(0, sessWaitCapMs))
				shellCounters.autoBackgrounded.Add(1)
				res["auto_backgrounded"] = true
				res["reminder"] = "Session continues in the background; you will be notified when it completes."
			}
			return jsonResult(res)
		case "dispatch":
			go m.dispatchWaiter(s, quiet, grace, ms(0, sessWaitCapMs))
			return jsonResult(map[string]any{"session_id": s.id, "state": "running", "dispatched": true})
		case "monitor":
			go m.monitorWaiter(s, watch)
			return jsonResult(map[string]any{"session_id": s.id, "state": "running", "monitoring": len(watch)})
		default: // hands-free
			return jsonResult(map[string]any{"session_id": s.id, "state": "running"})
		}
	})
}

// NewShellSend sends input or keystrokes to a session.
func NewShellSend() CoreTool {
	desc := "Send input to an interactive session. text, submit, keys, hex, and paste may be combined and are sent in the order supplied. wait=true (default) waits for command completion and returns incremental output."
	schema := obj(map[string]any{
		"session_id":   strProp("session ID returned by shell_open"),
		"text":         strProp("text to send without an automatic newline"),
		"submit":       boolProp("append a newline after text to execute it"),
		"keys":         arrStr("named keys: ctrl+c, ctrl+d, tab, enter, esc, up, down, left, right, ..."),
		"hex":          arrStr("raw bytes in hexadecimal, for example ['0x1b','0x5b','0x41']"),
		"paste":        strProp("multi-line bracketed paste that does not execute each line"),
		"wait":         boolProp("wait synchronously for command completion (default true)"),
		"prompt_regex": strProp("optional replacement completion prompt expression for this session"),
		"quiet_ms":     intProp("optional quiet-period completion threshold in milliseconds (default 8000)"),
		"timeout_ms":   intProp("optional hard wait timeout in milliseconds (default 120000)"),
	}, "session_id")
	return sessTool("shell_send", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
		m, errR := sessManager(tc)
		if errR != nil {
			return *errR, nil
		}
		var a struct {
			SessionID   string   `json:"session_id"`
			Text        string   `json:"text"`
			Paste       string   `json:"paste"`
			PromptRegex string   `json:"prompt_regex"`
			Submit      bool     `json:"submit"`
			Keys        []string `json:"keys"`
			Hex         []string `json:"hex"`
			Wait        *bool    `json:"wait"`
			QuietMs     int      `json:"quiet_ms"`
			TimeoutMs   int      `json:"timeout_ms"`
		}
		_ = json.Unmarshal(in, &a)
		s, ok := m.session(a.SessionID)
		if !ok {
			return Errorf("session not found: " + a.SessionID), nil
		}
		if !s.running() {
			return Errorf("session has ended (exit " + fmtExit(s.exit()) + "); use shell_read for trailing output or shell_close"), nil
		}
		before := s.total
		// build & write input in order: text, submit(\r), keys, hex, paste
		var payload []byte
		if a.Text != "" {
			payload = append(payload, a.Text...)
		}
		if a.Submit {
			payload = append(payload, '\r')
		}
		for _, k := range a.Keys {
			if b, ok := keyToBytes(k); ok {
				payload = append(payload, b...)
			} else {
				return Errorf("unknown key: " + k), nil
			}
		}
		if len(a.Hex) > 0 {
			payload = append(payload, hexToBytes(a.Hex)...)
		}
		if a.Paste != "" {
			payload = append(payload, "\x1b[200~"...)
			payload = append(payload, a.Paste...)
			payload = append(payload, "\x1b[201~"...)
		}
		if len(payload) == 0 {
			return Errorf("no input to send (provide at least one of text, submit, keys, hex, or paste)"), nil
		}
		if _, err := s.ptmx.Write(payload); err != nil {
			return Errorf("write input: " + err.Error()), nil
		}
		s.resetStale()
		wait := a.Wait == nil || *a.Wait
		if !wait {
			return jsonResult(map[string]any{"session_id": s.id, "sent": len(payload), "running": s.running()})
		}
		pr := s.prompt
		if a.PromptRegex != "" {
			if re, err := regexp.Compile(a.PromptRegex); err == nil {
				pr = re
			}
		}
		quiet := ms(a.QuietMs, sessDefQuietMs)
		waitFor, auto := shellForegroundWait(s.command, ms(a.TimeoutMs, sessWaitCapMs))
		by := s.waitComplete(ctx, quiet, 0, waitFor, pr, "")
		out, cur, omitted := s.readSince(before, 0, sessDefReadByte, false)
		res := map[string]any{"session_id": s.id, "output": shellOutput(tc, out), "done_by": by, "cursor": cur, "running": s.running(), "omitted": omitted}
		if auto && by == "timeout" && s.running() {
			go m.dispatchWaiter(s, quiet, 0, ms(0, sessWaitCapMs))
			shellCounters.autoBackgrounded.Add(1)
			res["auto_backgrounded"] = true
			res["reminder"] = "Session continues in the background; you will be notified when it completes."
		}
		return jsonResult(res)
	})
}

// NewShellRead reads incremental output or a full-screen snapshot.
func NewShellRead() CoreTool {
	desc := "Read output from an interactive session without sending input. view=stream (default) returns incremental raw output (best for continued reads; drain returns all output); view=screen returns a full VT screen snapshot for full-screen programs such as vim or htop."
	schema := obj(map[string]any{
		"session_id":   strProp("session ID"),
		"view":         strProp("stream (default) | screen"),
		"since_cursor": intProp("stream: read after this cursor; omit to continue from the session cursor"),
		"max_lines":    intProp("stream: maximum returned lines (default 200)"),
		"max_bytes":    intProp("stream: maximum returned bytes (default 8192)"),
		"drain":        boolProp("stream: true returns all raw output since the previous read, ignoring limits"),
	}, "session_id")
	// per-session read cursor kept here (tool-side) so unspecified reads continue.
	return sessTool("shell_read", desc, schema, true, func(_ context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
		m, errR := sessManager(tc)
		if errR != nil {
			return *errR, nil
		}
		var a struct {
			SessionID   string `json:"session_id"`
			View        string `json:"view"`
			SinceCursor *int64 `json:"since_cursor"`
			MaxLines    int    `json:"max_lines"`
			MaxBytes    int    `json:"max_bytes"`
			Drain       bool   `json:"drain"`
		}
		_ = json.Unmarshal(in, &a)
		s, ok := m.session(a.SessionID)
		if !ok {
			return Errorf("session not found: " + a.SessionID), nil
		}
		if a.View == "screen" {
			grid, rows, cols, cx, cy := s.screen()
			grid += s.staleHint(grid)
			return jsonResult(map[string]any{"view": "screen", "screen": shellOutput(tc, grid), "rows": rows, "cols": cols,
				"cursor": map[string]int{"row": cy, "col": cx}, "running": s.running()})
		}
		var from int64
		if a.SinceCursor != nil {
			from = *a.SinceCursor
		} else {
			from = s.readCursor()
		}
		maxLines, maxBytes := a.MaxLines, a.MaxBytes
		if maxLines == 0 {
			maxLines = sessDefReadLine
		}
		if maxBytes == 0 {
			maxBytes = sessDefReadByte
		}
		out, cur, omitted := s.readSince(from, maxLines, maxBytes, a.Drain)
		s.setReadCursor(cur)
		out += s.staleHint(out)
		res := map[string]any{"view": "stream", "output": shellOutput(tc, out), "cursor": cur, "running": s.running(), "omitted": omitted}
		if ec := s.exit(); ec != nil {
			res["exit_code"] = *ec
		}
		return jsonResult(res)
	})
}

// NewShellClose closes a session.
func NewShellClose() CoreTool {
	schema := obj(map[string]any{"session_id": strProp("session ID")}, "session_id")
	return sessTool("shell_close", "Close an interactive session, terminate its process, and release its PTY.", schema, false, func(_ context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
		m, errR := sessManager(tc)
		if errR != nil {
			return *errR, nil
		}
		var a struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(in, &a)
		s, ok := m.session(a.SessionID)
		if !ok {
			return Errorf("session not found: " + a.SessionID), nil
		}
		ec := s.exit()
		s.kill()
		m.sessMu.Lock()
		delete(m.sessions, a.SessionID)
		m.sessMu.Unlock()
		return jsonResult(map[string]any{"closed": a.SessionID, "exit_code": exitOrNil(ec)})
	})
}

// NewShellList lists sessions.
func NewShellList() CoreTool {
	return sessTool("shell_list", "List all current interactive sessions and their state.", obj(map[string]any{}), true, func(_ context.Context, _ json.RawMessage, tc *ToolContext) (Result, error) {
		m, errR := sessManager(tc)
		if errR != nil {
			return *errR, nil
		}
		m.reapSessions()
		m.sessMu.Lock()
		defer m.sessMu.Unlock()
		out := make([]map[string]any, 0, len(m.sessions))
		for _, s := range m.sessions {
			s.mu.Lock()
			out = append(out, map[string]any{"session_id": s.id, "command": s.command, "state": s.state,
				"mode": s.mode, "idle_ms": time.Since(s.lastOut).Milliseconds()})
			s.mu.Unlock()
		}
		return jsonResult(map[string]any{"sessions": out, "limits": ShellLimitCounters()})
	})
}

// --- small helpers ---

func fmtExit(ec *int) string {
	if ec == nil {
		return "?"
	}
	return fmt.Sprintf("%d", *ec)
}
func exitOrNil(ec *int) any {
	if ec == nil {
		return nil
	}
	return *ec
}
