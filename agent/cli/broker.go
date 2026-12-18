package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"forge/internal/norma/llm"
)

const (
	brokerPath      = "/v1/complete"
	brokerMaxPrompt = 32 << 10
	brokerMaxReply  = 1 << 20
	brokerTurnLimit = 90 * time.Second
)

type brokerRequest struct {
	Prompt string `json:"prompt"`
}

type brokerResponse struct {
	Text  string `json:"text,omitempty"`
	Class string `json:"class,omitempty"`
}

type brokerComplete func(context.Context, string) (string, error)

// brokerAdapters are the adapters a host broker can serve: text-turn
// adapters via NewText, plus codex via its bespoke provider.
var brokerAdapters = []string{"agy", "claude", "codex", "copilot", "opencode", "kiro-cli"}

// BrokerAdapters returns the adapter names ServeBroker can host.
func BrokerAdapters() []string {
	out := make([]string, len(brokerAdapters))
	copy(out, brokerAdapters)
	return out
}

// IsBrokerAdapter reports whether adapter can be served by a host broker.
func IsBrokerAdapter(adapter string) bool {
	name := strings.ToLower(strings.TrimSpace(adapter))
	for _, a := range brokerAdapters {
		if a == name {
			return true
		}
	}
	return false
}

// BrokerSocketEnvFor returns the env var selecting an adapter's broker
// socket, e.g. FORGE_AGY_BROKER_SOCKET or FORGE_KIRO_CLI_BROKER_SOCKET.
func BrokerSocketEnvFor(adapter string) string {
	name := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(adapter), "-", "_"))
	return "FORGE_" + name + "_BROKER_SOCKET"
}

// brokerSocketFor returns the configured broker socket for adapter, or ""
// when the adapter is not brokerable or no socket is configured. A brokered
// adapter never falls back to a local credential file or binary.
func brokerSocketFor(adapter string) string {
	if !IsBrokerAdapter(adapter) {
		return ""
	}
	return strings.TrimSpace(os.Getenv(BrokerSocketEnvFor(adapter)))
}

// ServeBroker provides the one narrow operation a container needs from a
// host CLI: a bounded text completion. It deliberately accepts no model,
// executable-path, environment, or working-directory input from the caller;
// the host operator chooses the executable at broker startup.
func ServeBroker(ctx context.Context, socket, adapter, exe string) error {
	if !IsBrokerAdapter(adapter) {
		return fmt.Errorf("cli: broker not supported for adapter %q (supported: %v)", adapter, brokerAdapters)
	}
	if strings.EqualFold(strings.TrimSpace(adapter), AdapterCodex) {
		if strings.TrimSpace(exe) == "" {
			exe = "codex"
		}
		// Host side only: the broker process must not inherit the container's
		// FORGE_CODEX_BROKER_SOCKET, or Codex.turn would broker to itself.
		cp, err := New(Options{Adapter: AdapterCodex, Model: "default", ExePath: exe, TurnTimeout: brokerTurnLimit})
		if err != nil {
			return err
		}
		return serveBroker(ctx, socket, adapter, func(ctx context.Context, prompt string) (string, error) {
			msg, _, _, err := cp.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(prompt)}})
			if err != nil {
				return "", err
			}
			return msg.Text(), nil
		})
	}
	spec, _ := LookupAdapter(adapter)
	if strings.TrimSpace(exe) == "" {
		exe = spec.Bin
	}
	if strings.EqualFold(strings.TrimSpace(adapter), "kiro-cli") {
		return serveBroker(ctx, socket, adapter, func(ctx context.Context, prompt string) (string, error) {
			text, err := kiroACPComplete(ctx, exe, prompt)
			if err == nil {
				return text, nil
			}
			if !errors.Is(err, errACPStart) {
				return "", err
			}
			// kiro-cli without a usable ACP engine keeps the chat transport.
			chat, cerr := NewText(Options{Adapter: adapter, Model: "default", ExePath: exe, TurnTimeout: brokerTurnLimit})
			if cerr != nil {
				return "", err
			}
			msg, _, _, cerr := chat.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(prompt)}})
			if cerr != nil {
				return "", cerr
			}
			return msg.Text(), nil
		})
	}
	provider, err := NewText(Options{Adapter: adapter, Model: "default", ExePath: exe, TurnTimeout: brokerTurnLimit})
	if err != nil {
		return err
	}
	return serveBroker(ctx, socket, adapter, func(ctx context.Context, prompt string) (string, error) {
		msg, _, _, err := provider.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(prompt)}})
		if err != nil {
			return "", err
		}
		return msg.Text(), nil
	})
}

func serveBroker(ctx context.Context, socket, name string, complete brokerComplete) error {
	if strings.TrimSpace(socket) == "" {
		return fmt.Errorf("%s broker socket is required", name)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return fmt.Errorf("create %s broker socket directory: %w", name, err)
	}
	if st, err := os.Lstat(socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket %q", socket)
		}
		if err := os.Remove(socket); err != nil {
			return fmt.Errorf("remove stale %s broker socket: %w", name, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s broker socket: %w", name, err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on %s broker socket: %w", name, err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socket)
	}()
	if err := os.Chmod(socket, 0o600); err != nil {
		return fmt.Errorf("restrict %s broker socket: %w", name, err)
	}

	var oneAtATime sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc(brokerPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()
		var request brokerRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, brokerMaxPrompt+1)).Decode(&request); err != nil || len(request.Prompt) == 0 || len(request.Prompt) > brokerMaxPrompt {
			writeBroker(w, http.StatusBadRequest, brokerResponse{Class: "invalid_request"})
			return
		}
		if !oneAtATime.TryLock() {
			writeBroker(w, http.StatusTooManyRequests, brokerResponse{Class: "busy"})
			return
		}
		defer oneAtATime.Unlock()
		turnCtx, cancel := context.WithTimeout(r.Context(), brokerTurnLimit)
		defer cancel()
		text, err := complete(turnCtx, request.Prompt)
		if err != nil {
			writeBroker(w, http.StatusBadGateway, brokerResponse{Class: brokerFailureClass(err)})
			return
		}
		text = strings.TrimSpace(text)
		if text == "" {
			writeBroker(w, http.StatusBadGateway, brokerResponse{Class: "empty_response"})
			return
		}
		if len(text) > brokerMaxReply {
			writeBroker(w, http.StatusBadGateway, brokerResponse{Class: "overflow"})
			return
		}
		writeBroker(w, http.StatusOK, brokerResponse{Text: text})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func brokerTurn(ctx context.Context, socket, prompt string) (string, error) {
	if len(prompt) == 0 || len(prompt) > brokerMaxPrompt {
		return "", fmt.Errorf("%w: broker prompt exceeds limit", ErrOverflow)
	}
	body, err := json.Marshal(brokerRequest{Prompt: prompt})
	if err != nil {
		return "", fmt.Errorf("%w: broker request: %v", ErrProcessFailed, err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://broker"+brokerPath, strings.NewReader(string(body)))
	if err != nil {
		return "", fmt.Errorf("%w: broker request: %v", ErrProcessFailed, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return "", fmt.Errorf("%w: broker unavailable: %v", ErrProcessFailed, err)
	}
	defer response.Body.Close()
	var result brokerResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, brokerMaxReply+1024)).Decode(&result); err != nil {
		return "", fmt.Errorf("%w: broker response: %v", ErrProcessFailed, err)
	}
	if response.StatusCode != http.StatusOK {
		return "", brokerClassError(result.Class)
	}
	if strings.TrimSpace(result.Text) == "" {
		return "", ErrEmptyResponse
	}
	return result.Text, nil
}

func writeBroker(w http.ResponseWriter, status int, response brokerResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func brokerFailureClass(err error) string {
	switch {
	case errors.Is(err, ErrAuthFailed):
		return "auth_failed"
	case errors.Is(err, ErrQuotaExhausted):
		return "quota_exhausted"
	case errors.Is(err, ErrEmptyResponse):
		return "empty_response"
	case errors.Is(err, ErrOverflow):
		return "overflow"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "process_failed"
	}
}

func brokerClassError(class string) error {
	switch class {
	case "auth_failed":
		return ErrAuthFailed
	case "quota_exhausted":
		return ErrQuotaExhausted
	case "empty_response":
		return ErrEmptyResponse
	case "overflow":
		return ErrOverflow
	case "timeout":
		return fmt.Errorf("cli: broker turn canceled: %w", context.DeadlineExceeded)
	default:
		return ErrProcessFailed
	}
}
