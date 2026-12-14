package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if got := brokerSocketFor("codex"); got != "" {
		t.Fatalf("codex is not a broker adapter in BRK-0, got %q", got)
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
	err := ServeBroker(context.Background(), filepath.Join(t.TempDir(), "b.sock"), "codex", "")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("ServeBroker(codex) err=%v want not-supported", err)
	}
}
