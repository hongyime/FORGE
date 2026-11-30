package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestHeaderAndSSEEndpointValidation(t *testing.T) {
	headers, err := normalizeHeaders(map[string]string{" Authorization ": "Bearer token"})
	if err != nil || headers["Authorization"] != "Bearer token" {
		t.Fatalf("normalized headers = %#v, %v", headers, err)
	}
	for _, invalid := range []string{"", "X-Test\r\nInjected: yes"} {
		if _, err := normalizeHeaders(map[string]string{invalid: "value"}); err == nil {
			t.Fatalf("invalid header %q accepted", invalid)
		}
	}

	endpoint, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("event: endpoint\ndata: /message?session=one\n\n")), "https://mcp.example/sse")
	if err != nil || endpoint != "https://mcp.example/message?session=one" {
		t.Fatalf("relative endpoint = %q, %v", endpoint, err)
	}
	endpoint, err = readSSEEndpoint(bufio.NewReader(bytes.NewBufferString("data: https://other.example/message\n")), "https://mcp.example/sse")
	if err != nil || endpoint != "https://other.example/message" {
		t.Fatalf("absolute endpoint = %q, %v", endpoint, err)
	}
	if _, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("event: endpoint\n")), "https://mcp.example/sse"); err == nil {
		t.Fatal("truncated SSE stream accepted")
	}
}

func TestStreamableHTTPClientSessionLifecycle(t *testing.T) {
	var methods []string
	var sessionHeaders []string
	var deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = r.Header.Get("Mcp-Session-Id") == "session-1"
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		methods = append(methods, req.Method)
		sessionHeaders = append(sessionHeaders, r.Header.Get("Mcp-Session-Id"))
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "session-1")
		}
		result := json.RawMessage(`{"content":[{"type":"text","text":"pong"}]}`)
		response, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	defer srv.Close()

	client, err := New(context.Background(), "remote", srv.URL, map[string]string{"Authorization": "Bearer token"}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := client.Call(context.Background(), "ping", map[string]any{"value": 1})
	if err != nil || got != "pong" {
		t.Fatalf("Call = %q, %v", got, err)
	}
	if err := client.Close(); err != nil || !deleted {
		t.Fatalf("Close = %v, deleted=%v", err, deleted)
	}
	if got := strings.Join(methods, ","); got != "initialize,notifications/initialized,tools/call" || sessionHeaders[0] != "" || sessionHeaders[1] != "session-1" || sessionHeaders[2] != "session-1" {
		t.Fatalf("methods=%q sessions=%#v", got, sessionHeaders)
	}
}

func TestStreamableResponseFailuresAndSSESelection(t *testing.T) {
	response, err := parseSSE(strings.NewReader("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}\n\n"), 2)
	if err != nil || response == nil || response.ID != 2 || string(response.Result) != `{"ok":true}` {
		t.Fatalf("SSE response = %#v, %v", response, err)
	}
	if _, err := parseSSE(strings.NewReader("data: not-json\n\n"), 1); err == nil {
		t.Fatal("invalid SSE response accepted")
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	client, err := New(context.Background(), "remote", failing.URL, nil, false)
	if err == nil || client != nil || !strings.Contains(err.Error(), "mcp http 503: upstream unavailable") {
		t.Fatalf("failed initialize = client=%v err=%v", client, err)
	}
}

func TestProgrammaticCallPreservesMCPErrorText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{"content":[{"type":"text","text":"denied by server"}],"isError":true}`)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	c := &Client{url: srv.URL, http: srv.Client(), protocol: protocolVersion}
	got, err := c.Call(context.Background(), "dangerous", map[string]any{})
	if got != "denied by server" || err == nil || !strings.Contains(err.Error(), `mcp tool "dangerous" error: denied by server`) {
		t.Fatalf("Call error = %q, %v", got, err)
	}
}

func TestToolsRejectsMalformedRemotePayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`[]`)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	c := &Client{url: srv.URL, http: srv.Client(), protocol: protocolVersion}
	if tools, err := c.Tools(context.Background()); err == nil || tools != nil {
		t.Fatalf("malformed tools response = %#v, %v", tools, err)
	}
}

func TestWrappedRemoteToolContracts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{"content":[{"type":"text","text":"one"},{"type":"text","text":" two"}]}`)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	c := &Client{server: "remote", url: srv.URL, http: srv.Client(), protocol: protocolVersion}
	w := c.wrap(remoteTool{Name: "echo"})
	if got := w.InputSchema()["type"]; got != "object" {
		t.Fatalf("default schema = %#v", w.InputSchema())
	}
	if d := w.CheckPermissions(context.Background(), nil, permission.Context{}); d.Behavior != permission.Ask || d.Message != "call MCP tool mcp__remote__echo?" {
		t.Fatalf("permission = %#v", d)
	}
	result, err := w.Call(context.Background(), json.RawMessage(`{"x":1}`), &actool.ToolContext{})
	if err != nil || result.IsError || result.Flatten() != "one two" {
		t.Fatalf("wrapped result = %#v, %v", result, err)
	}
}
