package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"forge/internal/norma/llm"
)

func TestAgyBrokerServesTextAdapter(t *testing.T) {
	socket, stop := startAgyBroker(t, func(_ context.Context, prompt string) (string, error) {
		if prompt != "Reply with OK." {
			t.Fatalf("prompt = %q", prompt)
		}
		return "OK", nil
	})
	defer stop()
	t.Setenv(AgyBrokerSocketEnv, socket)
	provider, err := NewText(Options{Adapter: "agy", Model: "default", ExePath: os.Args[0]})
	if err != nil {
		t.Fatal(err)
	}
	message, _, _, err := provider.Complete(t.Context(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("Reply with OK.")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := message.Text(); got != "OK" {
		t.Fatalf("reply = %q, want OK", got)
	}
}

func TestAgyBrokerMapsAuthFailure(t *testing.T) {
	socket, stop := startAgyBroker(t, func(context.Context, string) (string, error) { return "", ErrAuthFailed })
	defer stop()
	_, err := agyBrokerTurn(t.Context(), socket, "ping")
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want authentication failure", err)
	}
}

func startAgyBroker(t *testing.T, complete agyBrokerComplete) (string, func()) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "agy.sock")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serveAgyBroker(ctx, socket, complete) }()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("broker exited before listening: %v", err)
		case <-deadline.C:
			t.Fatal("broker did not listen")
		case <-time.After(time.Millisecond):
		}
	}
	return socket, func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("broker exit: %v", err)
		}
	}
}
