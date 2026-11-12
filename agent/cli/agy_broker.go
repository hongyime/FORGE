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

// AgyBrokerSocketEnv selects the deployment-owned host broker. The broker
// retains the host's AgY session; the container receives no desktop session,
// credential file, or arbitrary command surface.
const AgyBrokerSocketEnv = "FORGE_AGY_BROKER_SOCKET"

const (
	agyBrokerPath      = "/v1/complete"
	agyBrokerMaxPrompt = 32 << 10
	agyBrokerMaxReply  = 1 << 20
	agyBrokerTurnLimit = 90 * time.Second
)

type agyBrokerRequest struct {
	Prompt string `json:"prompt"`
}

type agyBrokerResponse struct {
	Text  string `json:"text,omitempty"`
	Class string `json:"class,omitempty"`
}

type agyBrokerComplete func(context.Context, string) (string, error)

// ServeAgyBroker provides the one narrow operation a container needs from the
// host's signed-in AgY CLI. It deliberately accepts no model, executable,
// environment, or working-directory input.
func ServeAgyBroker(ctx context.Context, socket, exe string) error {
	if strings.TrimSpace(exe) == "" {
		exe = "agy"
	}
	provider, err := NewText(Options{Adapter: "agy", Model: "default", ExePath: exe, TurnTimeout: agyBrokerTurnLimit})
	if err != nil {
		return err
	}
	return serveAgyBroker(ctx, socket, func(ctx context.Context, prompt string) (string, error) {
		msg, _, _, err := provider.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(prompt)}})
		if err != nil {
			return "", err
		}
		return msg.Text(), nil
	})
}

func serveAgyBroker(ctx context.Context, socket string, complete agyBrokerComplete) error {
	if strings.TrimSpace(socket) == "" {
		return fmt.Errorf("agy broker socket is required")
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return fmt.Errorf("create agy broker socket directory: %w", err)
	}
	if st, err := os.Lstat(socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket %q", socket)
		}
		if err := os.Remove(socket); err != nil {
			return fmt.Errorf("remove stale agy broker socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect agy broker socket: %w", err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on agy broker socket: %w", err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socket)
	}()
	if err := os.Chmod(socket, 0o600); err != nil {
		return fmt.Errorf("restrict agy broker socket: %w", err)
	}

	var oneAtATime sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc(agyBrokerPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()
		var request agyBrokerRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, agyBrokerMaxPrompt+1)).Decode(&request); err != nil || len(request.Prompt) == 0 || len(request.Prompt) > agyBrokerMaxPrompt {
			writeAgyBroker(w, http.StatusBadRequest, agyBrokerResponse{Class: "invalid_request"})
			return
		}
		if !oneAtATime.TryLock() {
			writeAgyBroker(w, http.StatusTooManyRequests, agyBrokerResponse{Class: "busy"})
			return
		}
		defer oneAtATime.Unlock()
		turnCtx, cancel := context.WithTimeout(r.Context(), agyBrokerTurnLimit)
		defer cancel()
		text, err := complete(turnCtx, request.Prompt)
		if err != nil {
			writeAgyBroker(w, http.StatusBadGateway, agyBrokerResponse{Class: agyBrokerFailureClass(err)})
			return
		}
		text = strings.TrimSpace(text)
		if text == "" {
			writeAgyBroker(w, http.StatusBadGateway, agyBrokerResponse{Class: "empty_response"})
			return
		}
		if len(text) > agyBrokerMaxReply {
			writeAgyBroker(w, http.StatusBadGateway, agyBrokerResponse{Class: "overflow"})
			return
		}
		writeAgyBroker(w, http.StatusOK, agyBrokerResponse{Text: text})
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

func agyBrokerTurn(ctx context.Context, socket, prompt string) (string, error) {
	if len(prompt) == 0 || len(prompt) > agyBrokerMaxPrompt {
		return "", fmt.Errorf("%w: broker prompt exceeds limit", ErrOverflow)
	}
	body, err := json.Marshal(agyBrokerRequest{Prompt: prompt})
	if err != nil {
		return "", fmt.Errorf("%w: broker request: %v", ErrProcessFailed, err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agy-broker"+agyBrokerPath, strings.NewReader(string(body)))
	if err != nil {
		return "", fmt.Errorf("%w: broker request: %v", ErrProcessFailed, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return "", fmt.Errorf("%w: broker unavailable: %v", ErrProcessFailed, err)
	}
	defer response.Body.Close()
	var result agyBrokerResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, agyBrokerMaxReply+1024)).Decode(&result); err != nil {
		return "", fmt.Errorf("%w: broker response: %v", ErrProcessFailed, err)
	}
	if response.StatusCode != http.StatusOK {
		return "", agyBrokerClassError(result.Class)
	}
	if strings.TrimSpace(result.Text) == "" {
		return "", ErrEmptyResponse
	}
	return result.Text, nil
}

func writeAgyBroker(w http.ResponseWriter, status int, response agyBrokerResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func agyBrokerFailureClass(err error) string {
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

func agyBrokerClassError(class string) error {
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
