package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// errACPStart marks a failure before the prompt was sent, so the broker may
// fall back to the chat transport without running the model twice.
var errACPStart = errors.New("kiro acp engine unavailable")

var errACPClosed = errors.New("kiro acp process ended")

const (
	acpMaxLine    = 4 << 20
	acpGraceful   = 5 * time.Second
	acpProtocolV1 = 1
)

type acpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type acpMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *acpError       `json:"error,omitempty"`
}

// acpRemoteError never exposes the agent's message text; it is only inspected
// locally to classify auth and quota failures.
type acpRemoteError struct {
	method  string
	code    int
	message string
}

func (e acpRemoteError) Error() string {
	return fmt.Sprintf("acp %s failed (code %d)", e.method, e.code)
}

// acpConn is one JSON-RPC connection over the child's stdio. A single pump
// goroutine owns reads; writes are mutex-guarded.
type acpConn struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	scanner *bufio.Scanner
	pumpEnd chan struct{}

	writeMu  sync.Mutex
	mu       sync.Mutex
	nextID   int
	pending  map[string]chan acpMessage
	text     strings.Builder
	overflow bool
}

func newACPConn(cmd *exec.Cmd, stdin io.WriteCloser, stdout io.Reader) *acpConn {
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64<<10), acpMaxLine)
	return &acpConn{cmd: cmd, stdin: stdin, scanner: scanner, pumpEnd: make(chan struct{}), pending: map[string]chan acpMessage{}}
}

// pump routes agent messages until the pipe ends, then fails pending requests.
func (c *acpConn) pump() {
	defer close(c.pumpEnd)
	defer func() {
		c.mu.Lock()
		for key, ch := range c.pending {
			close(ch)
			delete(c.pending, key)
		}
		c.mu.Unlock()
	}()
	for c.scanner.Scan() {
		var msg acpMessage
		if json.Unmarshal(c.scanner.Bytes(), &msg) != nil {
			continue
		}
		c.dispatch(msg)
	}
}

func (c *acpConn) dispatch(msg acpMessage) {
	switch {
	case msg.Method == "" && len(msg.ID) > 0:
		c.mu.Lock()
		ch := c.pending[string(msg.ID)]
		delete(c.pending, string(msg.ID))
		c.mu.Unlock()
		if ch != nil {
			ch <- msg
		}
	case msg.Method == "session/update":
		c.collectText(msg.Params)
	case msg.Method == "session/request_permission" && len(msg.ID) > 0:
		// The broker has no approval channel and must never let the host CLI
		// run tools unattended on FORGE's behalf, so every request is refused.
		c.reply(msg.ID, map[string]any{"outcome": map[string]any{"outcome": "cancelled"}})
	case len(msg.ID) > 0 && msg.Method != "":
		c.replyError(msg.ID, -32601, "method not supported by the forge broker")
	}
}

func (c *acpConn) collectText(params json.RawMessage) {
	var note struct {
		Update struct {
			SessionUpdate string `json:"sessionUpdate"`
			Content       struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"update"`
	}
	if json.Unmarshal(params, &note) != nil {
		return
	}
	if note.Update.SessionUpdate != "agent_message_chunk" || note.Update.Content.Type != "text" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.text.Len()+len(note.Update.Content.Text) > brokerMaxReply {
		c.overflow = true
		return
	}
	c.text.WriteString(note.Update.Content.Text)
}

func (c *acpConn) collectedText() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.overflow {
		return "", fmt.Errorf("%w: kiro acp reply exceeds limit", ErrOverflow)
	}
	return strings.TrimSpace(c.text.String()), nil
}

func (c *acpConn) writeLine(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.stdin.Write(append(payload, '\n')); err != nil {
		return fmt.Errorf("%w: kiro acp write: %v", ErrProcessFailed, err)
	}
	return nil
}

func (c *acpConn) reply(id json.RawMessage, result any) {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	if err != nil {
		return
	}
	_ = c.writeLine(payload)
}

func (c *acpConn) replyError(id json.RawMessage, code int, message string) {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
	if err != nil {
		return
	}
	_ = c.writeLine(payload)
}

// request sends one request and waits for its response or the context.
func (c *acpConn) request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan acpMessage, 1)
	c.pending[strconv.Itoa(id)] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, strconv.Itoa(id))
		c.mu.Unlock()
	}()
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	if err := c.writeLine(payload); err != nil {
		return nil, err
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errACPClosed
		}
		if resp.Error != nil {
			return nil, acpRemoteError{method: method, code: resp.Error.Code, message: resp.Error.Message}
		}
		return resp.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// notify sends a notification (no id, no response).
func (c *acpConn) notify(method string, params any) {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		return
	}
	_ = c.writeLine(payload)
}

// terminate closes stdin, gives the child a grace period, then kills its tree.
func (c *acpConn) terminate(grace time.Duration) {
	_ = c.stdin.Close()
	if grace <= 0 {
		killTree(c.cmd)
	} else {
		select {
		case <-c.pumpEnd:
		case <-time.After(grace):
			killTree(c.cmd)
		}
	}
	select {
	case <-c.pumpEnd:
	case <-time.After(acpGraceful):
	}
	_ = c.cmd.Wait()
}

func classifyACPError(err error) error {
	var remote acpRemoteError
	if !errors.As(err, &remote) {
		return err
	}
	low := strings.ToLower(remote.message)
	switch {
	case strings.Contains(low, "quota"), strings.Contains(low, "rate limit"), strings.Contains(low, "throttl"):
		return ErrQuotaExhausted
	case strings.Contains(low, "auth"), strings.Contains(low, "login"), strings.Contains(low, "logged"),
		strings.Contains(low, "credential"), strings.Contains(low, "token"), strings.Contains(low, "sign in"), strings.Contains(low, "signin"):
		return ErrAuthFailed
	default:
		return err
	}
}

// kiroACPComplete runs one bounded turn through kiro-cli's ACP engine (v3,
// auth owned by the CLI). Tool permission requests are always refused.
func kiroACPComplete(ctx context.Context, exe, prompt string) (string, error) {
	if strings.TrimSpace(prompt) == "" {
		return "", fmt.Errorf("%w: empty prompt", ErrProcessFailed)
	}
	dir, err := os.MkdirTemp("", "forge-kiro-acp-")
	if err != nil {
		return "", fmt.Errorf("%w: kiro acp temp dir: %v", ErrProcessFailed, err)
	}
	defer os.RemoveAll(dir)

	cmd := exec.Command(exe, "acp", "--agent-engine=v3", "--auth-method=cli")
	cmd.Dir = dir
	cmd.Env = buildChildEnv(Options{Adapter: "kiro-cli", ExePath: exe})
	cmd.SysProcAttr = childProcAttr()
	cmd.Stderr = io.Discard
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("%w: kiro acp stdin: %v", ErrProcessFailed, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("%w: kiro acp stdout: %v", ErrProcessFailed, err)
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("%w: kiro acp start: %v", errACPStart, err)
	}
	conn := newACPConn(cmd, stdin, stdout)
	go conn.pump()
	promptSent := false
	defer func() {
		grace := acpGraceful
		if !promptSent {
			grace = 0
		}
		conn.terminate(grace)
	}()

	initParams := map[string]any{
		"protocolVersion": acpProtocolV1,
		"clientCapabilities": map[string]any{
			"fs":       map[string]any{"readTextFile": false, "writeTextFile": false},
			"terminal": false,
		},
		"clientInfo": map[string]any{"name": "forge", "version": "1"},
	}
	if _, err := conn.request(ctx, "initialize", initParams); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("%w: %v", errACPStart, classifyACPError(err))
	}
	raw, err := conn.request(ctx, "session/new", map[string]any{"cwd": dir, "mcpServers": []any{}})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		classified := classifyACPError(err)
		if errors.Is(classified, ErrAuthFailed) || errors.Is(classified, ErrQuotaExhausted) {
			return "", classified
		}
		return "", fmt.Errorf("%w: %v", errACPStart, classified)
	}
	var session struct {
		SessionID string `json:"sessionId"`
	}
	if json.Unmarshal(raw, &session) != nil || session.SessionID == "" {
		return "", fmt.Errorf("%w: kiro acp session/new returned no session id", errACPStart)
	}

	promptSent = true
	if _, err := conn.request(ctx, "session/prompt", map[string]any{
		"sessionId": session.SessionID,
		"prompt":    []map[string]string{{"type": "text", "text": prompt}},
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			conn.notify("session/cancel", map[string]any{"sessionId": session.SessionID})
			return "", ctxErr
		}
		return "", classifyACPError(err)
	}
	text, err := conn.collectedText()
	if err != nil {
		return "", err
	}
	if text == "" {
		return "", ErrEmptyResponse
	}
	return text, nil
}
