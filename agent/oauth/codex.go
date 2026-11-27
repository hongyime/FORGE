package oauth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"
	"time"

	"forge/internal/norma/llm"
)

// CodexConfig configures the direct ChatGPT Codex Responses adapter.
type CodexConfig struct {
	Model           string
	ReasoningEffort string
	APIBase         string
	TokenURL        string
	HTTPClient      *http.Client
	Store           BundleStore
}

// Codex reads and refreshes the standard Codex auth.json token shape.
type Codex struct{ cfg CodexConfig }

func (p *Codex) probe(ctx context.Context) ProbeResult {
	body, endpoint, _, err := probeRequest("codex", p.cfg.APIBase, p.cfg.Model, "", true)
	if err != nil {
		return probeFailure(err)
	}
	return probeOAuthRequest(ctx, p.cfg.HTTPClient, endpoint, body, func(access string) http.Header {
		h := make(http.Header)
		h.Set("authorization", "Bearer "+access)
		h.Set("content-type", "application/json")
		h.Set("originator", "codex_cli_rs")
		return h
	}, func(force bool) (string, error) {
		t, err := p.tokens(ctx, force)
		return t.AccessToken, err
	})
}

func NewCodex(cfg CodexConfig) (*Codex, error) {
	if cfg.Store == nil {
		return nil, errors.New("OAuth token store is required")
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-5"
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://chatgpt.com/backend-api/codex"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = "https://auth.openai.com/oauth/token"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Codex{cfg: cfg}, nil
}

// ValidateCodexAuthJSON checks the Codex auth.json shape without returning its
// token fields.
func ValidateCodexAuthJSON(raw []byte) error {
	var auth struct {
		Tokens codexTokens `json:"tokens"`
	}
	if json.Unmarshal(raw, &auth) != nil || auth.Tokens.AccessToken == "" || auth.Tokens.RefreshToken == "" || auth.Tokens.IDToken == "" {
		return ErrReLoginRequired
	}
	return nil
}

func (*Codex) String() string { return "oauth.Codex(redacted)" }

type codexTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	AccountID    string `json:"account_id"`
}

func (p *Codex) tokens(ctx context.Context, force bool) (codexTokens, error) {
	raw, err := p.cfg.Store.Load()
	if err != nil {
		return codexTokens{}, ErrReLoginRequired
	}
	var auth struct {
		Tokens codexTokens `json:"tokens"`
	}
	if json.Unmarshal(raw, &auth) != nil || auth.Tokens.AccessToken == "" || auth.Tokens.RefreshToken == "" || auth.Tokens.IDToken == "" {
		return codexTokens{}, ErrReLoginRequired
	}
	if !force && !IsJWTExpired(auth.Tokens.AccessToken, 60*time.Second) {
		return auth.Tokens, nil
	}
	return p.refresh(ctx, auth, raw)
}

func (p *Codex) refresh(ctx context.Context, auth struct {
	Tokens codexTokens `json:"tokens"`
}, raw []byte) (codexTokens, error) {
	form := "client_id=app_EMoamEEZ73f0CkXaXp7hrann&grant_type=refresh_token&refresh_token=" + urlQueryEscape(auth.Tokens.RefreshToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form))
	if err != nil {
		return codexTokens{}, ErrReLoginRequired
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return codexTokens{}, ctx.Err()
		}
		return codexTokens{}, errors.New("Codex OAuth token refresh failed")
	}
	if resp.StatusCode/100 != 2 {
		resp.Body.Close()
		return codexTokens{}, ErrReLoginRequired
	}
	defer resp.Body.Close()
	var out codexTokens
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil || out.AccessToken == "" || out.IDToken == "" {
		return codexTokens{}, ErrReLoginRequired
	}
	if out.RefreshToken == "" {
		out.RefreshToken = auth.Tokens.RefreshToken
	}
	if out.AccountID == "" {
		out.AccountID = auth.Tokens.AccountID
	}
	var wrapper map[string]any
	if json.Unmarshal(raw, &wrapper) != nil {
		return codexTokens{}, ErrReLoginRequired
	}
	wrapper["tokens"] = out
	encoded, _ := json.Marshal(wrapper)
	if p.cfg.Store.Save(encoded) != nil {
		return codexTokens{}, ErrReLoginRequired
	}
	return out, nil
}

func (p *Codex) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		resp, err := p.send(ctx, request, true)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer resp.Body.Close()
		scan := newOAuthSSEReader(resp.Body)
		for {
			event, data, err := scan.next()
			if err == io.EOF {
				return
			}
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			ev, ok, err := parseCodexEvent(event, data)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			if ok && !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *Codex) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	resp, err := p.send(ctx, request, false)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Output []struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out) != nil {
		return llm.Message{}, "", llm.Usage{}, errors.New("Codex OAuth response was malformed")
	}
	var blocks []llm.ContentBlock
	for _, item := range out.Output {
		for _, content := range item.Content {
			if content.Type == "output_text" {
				blocks = append(blocks, llm.TextBlock(content.Text))
			}
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}, "end_turn", llm.Usage{}, nil
}

func (p *Codex) send(ctx context.Context, request llm.CompletionRequest, stream bool) (*http.Response, error) {
	body, err := codexBody(p.cfg.Model, p.cfg.ReasoningEffort, request, stream)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		t, err := p.tokens(ctx, attempt == 1)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.cfg.APIBase, "/")+"/responses", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("authorization", "Bearer "+t.AccessToken)
		req.Header.Set("content-type", "application/json")
		req.Header.Set("originator", "codex_cli_rs")
		if t.AccountID != "" {
			req.Header.Set("ChatGPT-Account-Id", t.AccountID)
		}
		if stream {
			req.Header.Set("accept", "text/event-stream")
		}
		resp, err := p.cfg.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized {
			resp.Body.Close()
			continue
		}
		if resp.StatusCode/100 != 2 {
			resp.Body.Close()
			return nil, fmt.Errorf("Codex OAuth request failed (%d)", resp.StatusCode)
		}
		return resp, nil
	}
	return nil, ErrReLoginRequired
}

func codexBody(model, reasoningEffort string, request llm.CompletionRequest, stream bool) ([]byte, error) {
	var input []map[string]any
	for _, m := range request.Messages {
		var text strings.Builder
		flushText := func() {
			if text.Len() > 0 {
				input = append(input, map[string]any{"role": m.Role, "content": text.String()})
				text.Reset()
			}
		}
		for _, block := range m.Content {
			switch block.Type {
			case llm.BlockText:
				text.WriteString(block.Text)
			case llm.BlockToolUse:
				flushText()
				arguments := string(block.Input)
				if strings.TrimSpace(arguments) == "" {
					arguments = "{}"
				}
				input = append(input, map[string]any{"type": "function_call", "call_id": block.ID, "name": block.Name, "arguments": arguments})
			case llm.BlockToolResult:
				flushText()
				input = append(input, map[string]any{"type": "function_call_output", "call_id": block.ToolUseID, "output": contentText(block.Content)})
			}
		}
		flushText()
	}
	body := map[string]any{"model": model, "input": input, "instructions": strings.Join(request.System, "\n\n"), "stream": stream, "store": false, "include": []string{"reasoning.encrypted_content"}}
	if request.MaxTokens > 0 {
		body["max_output_tokens"] = request.MaxTokens
	}
	if body["instructions"] == "" {
		body["instructions"] = "You are Codex, a coding assistant for the terminal."
	}
	if len(request.Tools) > 0 {
		tools := make([]map[string]any, 0, len(request.Tools))
		for _, tool := range request.Tools {
			tools = append(tools, map[string]any{"type": "function", "name": tool.Name, "description": tool.Description, "parameters": tool.InputSchema})
		}
		body["tools"] = tools
	}
	if request.Thinking != "disabled" && reasoningEffort != "" {
		body["reasoning"] = map[string]string{"effort": reasoningEffort}
	}
	return json.Marshal(body)
}

func contentText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, c := range blocks {
		if c.Type == llm.BlockText {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

func parseCodexEvent(event, data string) (llm.StreamEvent, bool, error) {
	var f struct {
		Type     string `json:"type"`
		Delta    string `json:"delta"`
		Response struct {
			IncompleteDetails *struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
		} `json:"response"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(data), &f) != nil {
		return llm.StreamEvent{}, false, nil
	}
	if event == "" {
		event = f.Type
	}
	switch event {
	case "response.output_text.delta":
		return llm.StreamEvent{Type: llm.SETextDelta, Text: f.Delta}, f.Delta != "", nil
	case "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		return llm.StreamEvent{Type: llm.SEThinkingDelta, Text: f.Delta}, f.Delta != "", nil
	case "response.completed", "response.incomplete":
		stop := "end_turn"
		if f.Response.IncompleteDetails != nil && f.Response.IncompleteDetails.Reason == "max_output_tokens" {
			stop = "max_tokens"
		}
		return llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, true, nil
	case "response.failed", "error":
		return llm.StreamEvent{}, false, errors.New("Codex OAuth stream failed")
	}
	return llm.StreamEvent{}, false, nil
}

type oauthSSEReader struct{ r *bufio.Reader }

func newOAuthSSEReader(body io.Reader) *oauthSSEReader {
	return &oauthSSEReader{r: bufio.NewReader(body)}
}

func (s *oauthSSEReader) next() (string, string, error) {
	var event string
	var data strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			if err == io.EOF && data.Len() > 0 {
				return event, strings.TrimSpace(data.String()), nil
			}
			return "", "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if data.Len() > 0 || event != "" {
				return event, strings.TrimSpace(data.String()), nil
			}
			continue
		}
		if strings.HasPrefix(line, "event:") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		}
		if strings.HasPrefix(line, "data:") {
			data.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			data.WriteByte('\n')
		}
	}
}
