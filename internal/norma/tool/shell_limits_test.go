package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func callToolText(t *testing.T, tool CoreTool, input string, tc *ToolContext) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), tc)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func TestShellLimitsOffloadANSICompressionAndCounters(t *testing.T) {
	resetShellLimitCounters()
	workDir := t.TempDir()
	tc := &ToolContext{WorkingDir: workDir}
	large := callToolText(t, NewBash(), `{"command":"for i in $(seq 1 2000); do printf '%08d\\n' \"$i\"; done"}`, tc)
	if !strings.Contains(large, ".scratch") || !strings.Contains(large, "full output saved") {
		t.Fatalf("large output=%q, want .scratch artifact metadata", large)
	}

	clean := callToolText(t, NewBash(), `{"command":"printf '\\033[31mred\\033[0m\\n'; for i in 1 2 3 4 5 6 7 8 9; do echo 'Nmap scan report for target'; done"}`, tc)
	if strings.Contains(clean, "\x1b") || !strings.Contains(clean, "similar lines omitted") {
		t.Fatalf("sanitized output=%q, want ANSI removal and scan compression", clean)
	}

	counters := ShellLimitCounters()
	if counters.InlineOffloaded == 0 || counters.ANSIBytesSaved == 0 {
		t.Fatalf("counters=%+v, want offload and ANSI savings", counters)
	}
}

func TestBashHardOutputLimitAndAutoBackground(t *testing.T) {
	resetShellLimitCounters()
	m, err := NewManager("shell-limits-" + strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Cleanup)
	tc := &ToolContext{WorkingDir: t.TempDir(), Tasks: m}

	killed := callToolText(t, NewBash(), `{"command":"yes x"}`, tc)
	if !strings.Contains(killed, "[output killed") {
		t.Fatalf("hard-limited output=%q, want kill marker", killed)
	}

	t.Setenv("FORGE_SHELL_AUTO_BACKGROUND_SECONDS", "1")
	backgrounded := callToolText(t, NewBash(), `{"command":"tail -f /dev/null"}`, tc)
	if !strings.Contains(backgrounded, "moved to background") || !strings.Contains(backgrounded, "notified when it completes") {
		t.Fatalf("auto-background result=%q", backgrounded)
	}
	counters := ShellLimitCounters()
	if counters.HardKilled == 0 || counters.AutoBackgrounded == 0 {
		t.Fatalf("counters=%+v, want hard kill and auto background", counters)
	}

	notBackgrounded := callToolText(t, NewBash(), `{"command":"sleep 1"}`, tc)
	if strings.Contains(notBackgrounded, "moved to background") {
		t.Fatalf("disallowed command was auto-backgrounded: %q", notBackgrounded)
	}
}

func TestShellReadStaleWarningResetsAndPreservesCursor(t *testing.T) {
	resetShellLimitCounters()
	m, err := NewManager("shell-stale-" + strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Cleanup)
	s := &ptySession{id: "sh_42", state: "running", rows: 24, cols: 80, notifyCh: make(chan struct{}, 1), done: make(chan struct{})}
	m.sessions[s.id] = s
	tc := &ToolContext{Tasks: m}

	for i := 0; i < 3; i++ {
		out := callToolText(t, NewShellRead(), `{"session_id":"sh_42","since_cursor":0}`, tc)
		if i < 2 && strings.Contains(out, "[STALE]") {
			t.Fatalf("read %d warned early: %s", i+1, out)
		}
		if i == 2 && !strings.Contains(out, "[STALE]") {
			t.Fatalf("third identical read=%s, want stale warning", out)
		}
	}

	s.append([]byte("changed\n"))
	out := callToolText(t, NewShellRead(), `{"session_id":"sh_42","since_cursor":0}`, tc)
	if strings.Contains(out, "[STALE]") || !strings.Contains(out, "changed") || !strings.Contains(out, `"cursor":8`) {
		t.Fatalf("changed read=%s, want reset and raw cursor preservation", out)
	}
	if got := ShellLimitCounters().StaleWarned; got != 1 {
		t.Fatalf("stale warnings=%d, want 1", got)
	}
}

func TestShellPTYOutputLimitAndInteractiveAutoBackground(t *testing.T) {
	resetShellLimitCounters()
	workDir := t.TempDir()
	m, err := NewManager("shell-pty-limits-" + strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Cleanup)
	tc := &ToolContext{WorkingDir: workDir, Tasks: m}

	s := &ptySession{id: "sh_43", state: "running", rows: 24, cols: 80, notifyCh: make(chan struct{}, 1), done: make(chan struct{})}
	m.sessions[s.id] = s
	s.append([]byte(strings.Repeat("abcdefgh", 2049)))
	offloaded := callToolText(t, NewShellRead(), `{"session_id":"sh_43","since_cursor":0,"drain":true}`, tc)
	if !strings.Contains(offloaded, ".scratch") {
		t.Fatalf("PTY output=%q, want scratch offload", offloaded)
	}

	kill := &ptySession{id: "sh_44", state: "running", hardCap: 1024, notifyCh: make(chan struct{}, 1), done: make(chan struct{})}
	kill.append([]byte(strings.Repeat("x", 1025)))
	deadline := time.Now().Add(time.Second)
	for kill.running() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if kill.running() || ShellLimitCounters().HardKilled == 0 {
		t.Fatalf("PTY runaway was not killed; counters=%+v", ShellLimitCounters())
	}

	if !ptySupported() {
		t.Skip("PTY unavailable on this platform")
	}
	t.Setenv("FORGE_SHELL_AUTO_BACKGROUND_SECONDS", "1")
	res, err := NewShellOpen().Call(context.Background(), json.RawMessage(`{"command":"tail -f /dev/null","mode":"interactive"}`), tc)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), `"auto_backgrounded":true`) || !strings.Contains(res.Flatten(), "notified when it completes") {
		t.Fatalf("interactive auto-background=%q", res.Flatten())
	}
}
