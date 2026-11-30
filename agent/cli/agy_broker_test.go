package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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

func TestAgyBrokerRejectsInvalidSocketAndPrompt(t *testing.T) {
	if err := serveAgyBroker(t.Context(), "", func(context.Context, string) (string, error) { return "", nil }); err == nil {
		t.Fatal("empty socket was accepted")
	}
	path := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(path, []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := serveAgyBroker(t.Context(), path, func(context.Context, string) (string, error) { return "", nil }); err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("regular file socket error = %v", err)
	}
	if _, err := agyBrokerTurn(t.Context(), path, ""); !errors.Is(err, ErrOverflow) {
		t.Fatalf("empty prompt error = %v", err)
	}
	if _, err := agyBrokerTurn(t.Context(), path, strings.Repeat("x", agyBrokerMaxPrompt+1)); !errors.Is(err, ErrOverflow) {
		t.Fatalf("oversized prompt error = %v", err)
	}
}

func TestAgyBrokerResponseContracts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		complete agyBrokerComplete
		want     error
	}{
		{"empty", func(context.Context, string) (string, error) { return " ", nil }, ErrEmptyResponse},
		{"oversized", func(context.Context, string) (string, error) { return strings.Repeat("x", agyBrokerMaxReply+1), nil }, ErrOverflow},
		{"quota", func(context.Context, string) (string, error) { return "", ErrQuotaExhausted }, ErrQuotaExhausted},
		{"timeout", func(context.Context, string) (string, error) { return "", context.DeadlineExceeded }, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket, stop := startAgyBroker(t, tc.complete)
			defer stop()
			_, err := agyBrokerTurn(t.Context(), socket, "ping")
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
	for _, class := range []string{"auth_failed", "quota_exhausted", "empty_response", "overflow", "timeout", "unknown"} {
		if agyBrokerFailureClass(agyBrokerClassError(class)) == "" {
			t.Fatalf("class %q did not map", class)
		}
	}
}

func TestAgyBrokerRejectsNonPost(t *testing.T) {
	socket, stop := startAgyBroker(t, func(context.Context, string) (string, error) { return "unexpected", nil })
	defer stop()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://agy-broker"+agyBrokerPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", response.StatusCode)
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
