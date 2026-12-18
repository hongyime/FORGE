package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/internal/norma/llm"
)

func TestBrokerSocketEnvFor(t *testing.T) {
	cases := map[string]string{
		"agy":      "FORGE_AGY_BROKER_SOCKET",
		"claude":   "FORGE_CLAUDE_BROKER_SOCKET",
		"copilot":  "FORGE_COPILOT_BROKER_SOCKET",
		"opencode": "FORGE_OPENCODE_BROKER_SOCKET",
		"kiro-cli": "FORGE_KIRO_CLI_BROKER_SOCKET",
		" Claude ": "FORGE_CLAUDE_BROKER_SOCKET",
	}
	for in, want := range cases {
		if got := BrokerSocketEnvFor(in); got != want {
			t.Errorf("BrokerSocketEnvFor(%q)=%q want %q", in, got, want)
		}
	}
}

func TestBrokerSocketForGating(t *testing.T) {
	t.Setenv("FORGE_CLAUDE_BROKER_SOCKET", "/tmp/claude.sock")
	t.Setenv("FORGE_CODEX_BROKER_SOCKET", "/tmp/codex.sock")
	if got := brokerSocketFor("claude"); got != "/tmp/claude.sock" {
		t.Fatalf("brokerSocketFor(claude)=%q want socket path", got)
	}
	if got := brokerSocketFor("opencode"); got != "" {
		t.Fatalf("unset env must disable brokering, got %q", got)
	}
	if got := brokerSocketFor("codex"); got != "/tmp/codex.sock" {
		t.Fatalf("brokerSocketFor(codex)=%q want socket path", got)
	}
	t.Setenv("FORGE_GEMINI_BROKER_SOCKET", "/tmp/gemini.sock")
	if got := brokerSocketFor("gemini"); got != "" {
		t.Fatalf("gemini is not a broker adapter, got %q", got)
	}
}

func startTestBroker(t *testing.T, name string, complete brokerComplete) (string, func()) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "broker.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveBroker(ctx, socket, name, complete) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(socket); err != nil {
		cancel()
		t.Fatalf("broker socket never appeared: %v (serve err: %v)", err, <-done)
	}
	return socket, func() {
		cancel()
		<-done
	}
}

func TestServeBrokerRoundTrip(t *testing.T) {
	socket, stop := startTestBroker(t, "claude", func(_ context.Context, prompt string) (string, error) {
		return "ok:" + prompt, nil
	})
	defer stop()

	got, err := brokerTurn(context.Background(), socket, "ping")
	if err != nil {
		t.Fatalf("brokerTurn: %v", err)
	}
	if got != "ok:ping" {
		t.Fatalf("brokerTurn=%q want ok:ping", got)
	}
	if _, err := brokerTurn(context.Background(), socket, strings.Repeat("x", brokerMaxPrompt+1)); !errors.Is(err, ErrOverflow) {
		t.Fatalf("oversized prompt err=%v want ErrOverflow", err)
	}
}

func TestServeBrokerClassifiesProviderErrors(t *testing.T) {
	socket, stop := startTestBroker(t, "copilot", func(context.Context, string) (string, error) {
		return "", ErrAuthFailed
	})
	defer stop()

	if _, err := brokerTurn(context.Background(), socket, "ping"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("auth failure err=%v want ErrAuthFailed", err)
	}
}

func TestServeBrokerRejectsUnsupportedAdapter(t *testing.T) {
	err := ServeBroker(context.Background(), filepath.Join(t.TempDir(), "b.sock"), "gemini", "")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("ServeBroker(gemini) err=%v want not-supported", err)
	}
}

func TestCodexTurnViaBroker(t *testing.T) {
	socket, stop := startTestBroker(t, "codex", func(_ context.Context, prompt string) (string, error) {
		return "brokered-ok", nil
	})
	defer stop()
	t.Setenv("FORGE_CODEX_BROKER_SOCKET", socket)

	p, err := New(Options{Adapter: AdapterCodex, Model: "default", ExePath: "/bin/true"})
	if err != nil {
		t.Fatalf("New codex: %v", err)
	}
	msg, finish, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}})
	if err != nil {
		t.Fatalf("Complete via broker: %v", err)
	}
	if finish != "stop" {
		t.Fatalf("finish=%q want stop", finish)
	}
	if !strings.Contains(msg.Text(), "brokered-ok") {
		t.Fatalf("msg=%q want brokered-ok", msg.Text())
	}
}

func testBrokerSocket(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "broker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return sock
}

func TestCheckStatusBrokerGate(t *testing.T) {
	sock := testBrokerSocket(t)
	t.Setenv("FORGE_CLAUDE_BROKER_SOCKET", sock)
	out := checkStatus(context.Background(), "claude", "claude", nil, discoverySeam{})
	if !out.definitive || !out.loggedIn {
		t.Fatalf("live broker socket must verify: %+v", out)
	}
	t.Setenv("FORGE_CLAUDE_BROKER_SOCKET", sock+"-missing")
	out = checkStatus(context.Background(), "claude", "claude", nil, discoverySeam{})
	if !out.definitive || out.loggedIn || !strings.Contains(out.note, "cli-broker") {
		t.Fatalf("missing broker socket must fail closed with remediation: %+v", out)
	}
	regular := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "socket-link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{regular, link} {
		t.Setenv("FORGE_CLAUDE_BROKER_SOCKET", bad)
		out = checkStatus(context.Background(), "claude", "claude", nil, discoverySeam{})
		if out.loggedIn {
			t.Fatalf("non-socket %q must never verify a broker: %+v", bad, out)
		}
	}
}

func TestNewTextBrokerSkipsExeResolution(t *testing.T) {
	t.Setenv("FORGE_OPENCODE_BROKER_SOCKET", "")
	if _, err := NewText(Options{Adapter: "opencode", Model: "default", ExePath: "/nonexistent/opencode"}); err == nil {
		t.Fatal("unbrokered NewText with missing exe must fail")
	}
	t.Setenv("FORGE_OPENCODE_BROKER_SOCKET", "/tmp/opencode.sock")
	p, err := NewText(Options{Adapter: "opencode", Model: "default", ExePath: "/nonexistent/opencode"})
	if err != nil {
		t.Fatalf("brokered NewText must skip exe resolution: %v", err)
	}
	if p == nil {
		t.Fatal("brokered NewText returned nil provider")
	}
}

func TestCodexNewBrokerSkipsExeResolution(t *testing.T) {
	t.Setenv("FORGE_CODEX_BROKER_SOCKET", "")
	if _, err := New(Options{Adapter: AdapterCodex, Model: "default", ExePath: "/nonexistent/codex"}); err == nil {
		t.Fatal("unbrokered Codex New with missing exe must fail")
	}
	t.Setenv("FORGE_CODEX_BROKER_SOCKET", "/tmp/codex.sock")
	p, err := New(Options{Adapter: AdapterCodex, Model: "default", ExePath: "/nonexistent/codex"})
	if err != nil {
		t.Fatalf("brokered Codex New must skip exe resolution: %v", err)
	}
	if p == nil {
		t.Fatal("brokered Codex New returned nil provider")
	}
}
