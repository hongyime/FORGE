package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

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
