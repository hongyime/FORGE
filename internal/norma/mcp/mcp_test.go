package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/internal/norma/permission"
	"forge/internal/norma/tool"
)

type scriptedTransport struct {
	mu       sync.Mutex
	requests []rpcRequest
	writer   *io.PipeWriter
	respond  func(rpcRequest) rpcResponse
}

func (s *scriptedTransport) Write(data []byte) (int, error) {
	var req rpcRequest
	if err := json.Unmarshal(bytes.TrimSpace(data), &req); err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.mu.Unlock()
	if req.ID != 0 && s.respond != nil {
		resp := s.respond(req)
		data, err := json.Marshal(resp)
		if err != nil {
			return 0, err
		}
		if _, err := s.writer.Write(append(data, '\n')); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}

func (s *scriptedTransport) methods() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.requests))
	for i, req := range s.requests {
		out[i] = req.Method
	}
	return out
}

type closeProbe struct{ closed bool }

func (c *closeProbe) Close() error { c.closed = true; return nil }

// TestMCPStdioHelper is executed in a child copy of this test binary. It is a
// hermetic JSON-RPC server used only to exercise the subprocess transport.
func TestMCPStdioHelper(t *testing.T) {
	mode := os.Getenv("MCP_TEST_MODE")
	if mode == "" {
		return
	}
	if mode == "close" {
		return
	}
	if mode == "hold" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if mode != "serve" || os.Getenv("MCP_TEST_MARKER") != "present" {
		os.Exit(7)
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var req rpcRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			os.Exit(8)
		}
		if req.ID == 0 {
			continue
		}
		response, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{}`)})
		_, _ = os.Stdout.Write(append(response, '\n'))
	}
}

func mcpHelperCommand() []string {
	return []string{"-test.run=TestMCPStdioHelper", "--"}
}

func TestInProcessTools(t *testing.T) {
	tools := InProcessServer("files", []InProcessTool{
		{Name: "read", Description: "read", Schema: map[string]any{"type": "object"}, Handler: func(_ context.Context, args json.RawMessage) (string, error) {
			return "ok:" + string(args), nil
		}},
		{Name: "fail", Handler: func(context.Context, json.RawMessage) (string, error) { return "", errors.New("boom") }},
	})
	if len(tools) != 2 || tools[0].Name() != "mcp__files__read" || ToolName("x", "y") != "mcp__x__y" {
		t.Fatalf("MCP tool names = %q / %q", tools[0].Name(), ToolName("x", "y"))
	}
	if decision := tools[0].CheckPermissions(context.Background(), nil, permission.Context{}); decision.Behavior != permission.Ask || decision.Message != "call MCP tool mcp__files__read?" {
		t.Fatalf("in-process permission = %#v", decision)
	}
	res, err := tools[0].Call(context.Background(), json.RawMessage(`{"path":"a"}`), &tool.ToolContext{})
	if err != nil || res.IsError || res.Flatten() != `ok:{"path":"a"}` {
		t.Fatalf("success result = %#v, %v", res, err)
	}
	res, err = tools[1].Call(context.Background(), json.RawMessage(`{}`), &tool.ToolContext{})
	if err != nil || !res.IsError || res.Flatten() != "Error: boom" {
		t.Fatalf("error result = %#v, %v", res, err)
	}
}

func TestClientProtocolAndRemoteTool(t *testing.T) {
	read, write := io.Pipe()
	defer read.Close()
	tx := &scriptedTransport{writer: write, respond: func(req rpcRequest) rpcResponse {
		switch req.Method {
		case "initialize":
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{}`)}
		case "tools/list":
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{"tools":[{"name":"echo","description":"echoes","inputSchema":{"type":"object"}}]}`)}
		case "tools/call":
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{"content":[{"type":"text","text":"hello "},{"type":"text","text":"world"}]}`)}
		default:
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -1, Message: "unexpected"}}
		}
	}}
	closer := &closeProbe{}
	c, err := newClientWithConn(context.Background(), "demo", read, tx, closer)
	if err != nil {
		t.Fatalf("newClientWithConn: %v", err)
	}
	tools, err := c.Tools(context.Background())
	if err != nil || len(tools) != 1 || tools[0].Name() != "mcp__demo__echo" {
		t.Fatalf("Tools() = %#v, %v", tools, err)
	}
	if decision := tools[0].CheckPermissions(context.Background(), nil, permission.Context{}); decision.Behavior != permission.Ask || decision.Message != "call MCP tool mcp__demo__echo?" {
		t.Fatalf("remote permission = %#v", decision)
	}
	res, err := tools[0].Call(context.Background(), json.RawMessage(`{"value":1}`), &tool.ToolContext{})
	if err != nil || res.IsError || res.Flatten() != "hello world" {
		t.Fatalf("remote result = %#v, %v", res, err)
	}
	if got := strings.Join(tx.methods(), ","); got != "initialize,notifications/initialized,tools/list,tools/call" {
		t.Fatalf("methods = %q", got)
	}
	if err := c.Close(); err != nil || !closer.closed {
		t.Fatalf("Close() = %v, closed=%v", err, closer.closed)
	}
}

func TestRemoteToolReportsProtocolFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		respond func(rpcRequest) rpcResponse
		want    string
	}{
		{
			name: "rpc error",
			respond: func(req rpcRequest) rpcResponse {
				if req.Method == "initialize" {
					return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{}`)}
				}
				return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32000, Message: "offline"}}
			},
			want: "Error: mcp rpc error -32000: offline",
		},
		{
			name: "malformed tool response",
			respond: func(req rpcRequest) rpcResponse {
				if req.Method == "initialize" {
					return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`{}`)}
				}
				return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(`[]`)}
			},
			want: "Error: bad MCP response:",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, write := io.Pipe()
			defer read.Close()
			client, err := newClientWithConn(context.Background(), "demo", read, &scriptedTransport{writer: write, respond: tc.respond}, nil)
			if err != nil {
				t.Fatalf("newClientWithConn: %v", err)
			}
			result, err := client.wrap(remoteTool{Name: "broken"}).Call(context.Background(), json.RawMessage(`{}`), &tool.ToolContext{})
			if err != nil || !result.IsError || !strings.Contains(result.Flatten(), tc.want) {
				t.Fatalf("result = %#v, err=%v", result, err)
			}
		})
	}
}

func TestConnectionErrors(t *testing.T) {
	if got := (&rpcError{Code: -32601, Message: "missing"}).Error(); got != "mcp rpc error -32601: missing" {
		t.Fatalf("rpc error = %q", got)
	}
	read, write := io.Pipe()
	c := newConn(read, io.Discard)
	write.Close()
	if _, err := c.call(context.Background(), "x", nil); err == nil || !strings.Contains(err.Error(), "connection closed") {
		t.Fatalf("closed connection error = %v", err)
	}
}

func TestStdioClientLifecycleContracts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := NewStdioClient(ctx, "stdio", os.Args[0], map[string]string{
		"MCP_TEST_MODE":   "serve",
		"MCP_TEST_MARKER": "present",
	}, mcpHelperCommand()...)
	if err != nil {
		t.Fatalf("NewStdioClient handshake: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}

	if client, err := NewStdioClient(ctx, "stdio", "/definitely/not/an/mcp-command", nil); err == nil || client != nil {
		t.Fatalf("missing command = client %v, err %v", client, err)
	}

	failedCtx, failedCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer failedCancel()
	client, err = NewStdioClient(failedCtx, "stdio", os.Args[0], map[string]string{"MCP_TEST_MODE": "close"}, mcpHelperCommand()...)
	if err == nil || client != nil {
		t.Fatalf("closed handshake = client %v, err %v", client, err)
	}

	cmd := exec.Command(os.Args[0], mcpHelperCommand()...)
	cmd.Env = append(os.Environ(), "MCP_TEST_MODE=hold")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("helper start: %v", err)
	}
	if err := (&stdioCloser{cmd: cmd, stdin: stdin}).Close(); err != nil || cmd.ProcessState == nil {
		t.Fatalf("stdio closer = %v, state=%v", err, cmd.ProcessState)
	}
	if err := (&stdioCloser{}).Close(); err != nil {
		t.Fatalf("empty stdio closer = %v", err)
	}
}
