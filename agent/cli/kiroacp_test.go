package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// kiroFakeEntry serves as the fake kiro-cli ACP agent when the test binary is
// re-executed with the "acp" argv token. The prompt text selects the mode so
// no extra environment has to cross the child-env allowlist.
func kiroFakeEntry(a []string) int {
	if strings.Join(a, " ") != "acp --agent-engine=v3 --auth-method=cli" {
		fmt.Fprintf(os.Stderr, "fake-kiro-acp: unexpected argv %v\n", a)
		return 4
	}
	enc := json.NewEncoder(os.Stdout)
	chunk := func(text string) map[string]any {
		return map[string]any{"jsonrpc": "2.0", "method": "session/update", "params": map[string]any{
			"sessionId": "sess-1",
			"update":    map[string]any{"sessionUpdate": "agent_message_chunk", "content": map[string]any{"type": "text", "text": text}},
		}}
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var permPromptID json.RawMessage
	for sc.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			continue
		}
		if msg.Method == "" && permPromptID != nil {
			var res struct {
				Result struct {
					Outcome struct {
						Outcome string `json:"outcome"`
					} `json:"outcome"`
				} `json:"result"`
			}
			_ = json.Unmarshal(sc.Bytes(), &res)
			_ = enc.Encode(chunk("perm:" + res.Result.Outcome.Outcome))
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": permPromptID, "result": map[string]any{"stopReason": "end_turn"}})
			permPromptID = nil
			continue
		}
		switch msg.Method {
		case "initialize":
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"protocolVersion": 1, "agentCapabilities": map[string]any{}}})
		case "session/new":
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"sessionId": "sess-1"}})
		case "session/prompt":
			var p struct {
				Prompt []struct {
					Text string `json:"text"`
				} `json:"prompt"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			text := ""
			if len(p.Prompt) > 0 {
				text = p.Prompt[0].Text
			}
			switch {
			case strings.Contains(text, "HANG"):
				// No response: the client's deadline must end the turn.
			case strings.Contains(text, "AUTHERR"):
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32000, "message": "credential expired: SECRET-MARKER"}})
			case strings.Contains(text, "PERM"):
				permPromptID = append(json.RawMessage(nil), msg.ID...)
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": 900, "method": "session/request_permission", "params": map[string]any{
					"sessionId": "sess-1",
					"toolCall":  map[string]any{"toolCallId": "t1"},
					"options":   []any{map[string]any{"optionId": "allow", "name": "Allow", "kind": "allow_once"}},
				}})
			default:
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "session/update", "params": map[string]any{
					"sessionId": "sess-1",
					"update":    map[string]any{"sessionUpdate": "tool_call", "title": "read"},
				}})
				_ = enc.Encode(chunk("hello "))
				_ = enc.Encode(chunk("world"))
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"stopReason": "end_turn"}})
			}
		}
	}
	return 0
}

func kiroTestExe(t *testing.T) string {
	t.Helper()
	exe, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestKiroACPTurn(t *testing.T) {
	text, err := kiroACPComplete(context.Background(), kiroTestExe(t), "hello")
	if err != nil || text != "hello world" {
		t.Fatalf("kiroACPComplete = %q, %v", text, err)
	}
}

func TestKiroACPPermissionRefused(t *testing.T) {
	text, err := kiroACPComplete(context.Background(), kiroTestExe(t), "PERM run a tool")
	if err != nil {
		t.Fatalf("kiroACPComplete: %v", err)
	}
	if text != "perm:cancelled" {
		t.Fatalf("permission outcome = %q, want cancelled", text)
	}
}

func TestKiroACPAuthErrorClassified(t *testing.T) {
	_, err := kiroACPComplete(context.Background(), kiroTestExe(t), "AUTHERR")
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("auth error = %v, want ErrAuthFailed", err)
	}
	if strings.Contains(err.Error(), "SECRET-MARKER") {
		t.Fatalf("agent error text leaked: %v", err)
	}
}

func TestKiroACPTurnTimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := kiroACPComplete(ctx, kiroTestExe(t), "HANG")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("teardown took %v", elapsed)
	}
}

func TestKiroACPStartFailureIsFallbackable(t *testing.T) {
	_, err := kiroACPComplete(context.Background(), "/nonexistent/kiro-cli", "hello")
	if !errors.Is(err, errACPStart) {
		t.Fatalf("missing binary error = %v, want errACPStart", err)
	}
}
