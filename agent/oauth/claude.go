package oauth

import (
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

// BundleStore is the narrow persistence seam used by OAuth adapters. Server
// code supplies its encrypted database store; adapters never own vault keys.
type BundleStore interface {
	Load() ([]byte, error)
	Save([]byte) error
}

// ClaudeConfig contains only endpoint and transport controls. Token material is
// deliberately supplied through Store, never a profile field or a config value.
type ClaudeConfig struct {
	Model           string
	ThinkingType    string
	ReasoningEffort string
	APIBase         string
	TokenURL        string
	HTTPClient      *http.Client
	Store           BundleStore
}

// Claude is a direct Anthropic Messages OAuth provider.
type Claude struct{ cfg ClaudeConfig }

func (p *Claude) probe(ctx context.Context) ProbeResult {
	body, endpoint, _, err := probeRequest("claude", p.cfg.APIBase, p.cfg.Model, "", true)
	if err != nil {
		return probeFailure(err)
	}
	return probeOAuthRequest(ctx, p.cfg.HTTPClient, endpoint, body, func(access string) http.Header {
		h := make(http.Header)
		h.Set("authorization", "Bearer "+access)
		h.Set("anthropic-version", "2023-06-01")
		h.Set("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
		h.Set("content-type", "application/json")
		return h
	}, func(force bool) (string, error) {
		t, err := p.tokens(ctx, force)
		return t.AccessToken, err
	})
}

func NewClaude(cfg ClaudeConfig) (*Claude, error) {
	if cfg.Store == nil {
		return nil, errors.New("OAuth token store is required")
	}
	if cfg.Model == "" {
		cfg.Model = "claude-sonnet-4-5"
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://api.anthropic.com"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = "https://platform.claude.com/v1/oauth/token"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Claude{cfg: cfg}, nil
}

// ValidateClaudeBundle checks an imported credential document without exposing
// or returning any credential field.
func ValidateClaudeBundle(raw []byte) error {
	t, err := parseClaudeTokens(raw)
	if err != nil {
		return ErrReLoginRequired
	}
	if IsTimestampExpired(t.ExpiresAt, 60*time.Second) && t.RefreshToken == "" {
		return ErrReLoginRequired
	}
	return nil
}

func (*Claude) String() string { return "oauth.Claude(redacted)" }

type claudeTokens struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresAt    int64  `json:"expiresAt"`
}

func (p *Claude) tokens(ctx context.Context, force bool) (claudeTokens, error) {
	raw, err := p.cfg.Store.Load()
	if err != nil {
		return claudeTokens{}, ErrReLoginRequired
	}
	t, err := parseClaudeTokens(raw)
	if err != nil {
		return claudeTokens{}, ErrReLoginRequired
	}
	if !force && !IsTimestampExpired(t.ExpiresAt, 60*time.Second) {
		return t, nil
	}
	if t.RefreshToken == "" {
		return claudeTokens{}, ErrReLoginRequired
	}
	return p.refresh(ctx, t, raw)
}

func parseClaudeTokens(raw []byte) (claudeTokens, error) {
	var wrapper struct {
		ClaudeAiOauth claudeTokens `json:"claudeAiOauth"`
		AccessToken   string       `json:"accessToken"`
		OAuthToken    string       `json:"oauthToken"`
		RefreshToken  string       `json:"refreshToken"`
		ExpiresAt     int64        `json:"expiresAt"`
	}
	if json.Unmarshal(raw, &wrapper) != nil {
		return claudeTokens{}, ErrReLoginRequired
	}
	if wrapper.ClaudeAiOauth.AccessToken != "" {
		return wrapper.ClaudeAiOauth, nil
	}
	if wrapper.AccessToken == "" {
		wrapper.AccessToken = wrapper.OAuthToken
	}
	if wrapper.AccessToken == "" {
		return claudeTokens{}, ErrReLoginRequired
	}
	return claudeTokens{AccessToken: wrapper.AccessToken, RefreshToken: wrapper.RefreshToken, ExpiresAt: wrapper.ExpiresAt}, nil
}

func (p *Claude) refresh(ctx context.Context, current claudeTokens, raw []byte) (claudeTokens, error) {
	form := "grant_type=refresh_token&refresh_token=" + urlQueryEscape(current.RefreshToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form))
	if err != nil {
		return claudeTokens{}, ErrReLoginRequired
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return claudeTokens{}, ctx.Err()
		}
		return claudeTokens{}, errors.New("Claude OAuth token refresh failed")
	}
	if resp.StatusCode/100 != 2 {
		resp.Body.Close()
		return claudeTokens{}, ErrReLoginRequired
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil || out.AccessToken == "" {
		return claudeTokens{}, ErrReLoginRequired
	}
	if out.RefreshToken == "" {
		out.RefreshToken = current.RefreshToken
	}
	if out.ExpiresAt == 0 && out.ExpiresIn > 0 {
		out.ExpiresAt = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second).Unix()
	}
	next := claudeTokens{AccessToken: out.AccessToken, RefreshToken: out.RefreshToken, ExpiresAt: out.ExpiresAt}
	var wrapper map[string]any
	if json.Unmarshal(raw, &wrapper) != nil {
		wrapper = map[string]any{}
	}
	wrapper["claudeAiOauth"] = next
	encoded, _ := json.Marshal(wrapper)
	if p.cfg.Store.Save(encoded) != nil {
		return claudeTokens{}, ErrReLoginRequired
	}
	return next, nil
}

func (p *Claude) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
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
			ev, ok, err := parseClaudeEvent(event, data)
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

func (p *Claude) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	resp, err := p.send(ctx, request, false)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out) != nil {
		return llm.Message{}, "", llm.Usage{}, errors.New("Claude OAuth response was malformed")
	}
	var blocks []llm.ContentBlock
	for _, b := range out.Content {
		if b.Type == "text" {
			blocks = append(blocks, llm.TextBlock(b.Text))
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}, out.StopReason, llm.Usage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}, nil
}

func (p *Claude) send(ctx context.Context, request llm.CompletionRequest, stream bool) (*http.Response, error) {
	body, err := claudeBody(p.cfg.Model, p.cfg.ThinkingType, p.cfg.ReasoningEffort, request, stream)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		t, err := p.tokens(ctx, attempt == 1)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.cfg.APIBase, "/")+"/v1/messages", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("authorization", "Bearer "+t.AccessToken)
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
		req.Header.Set("content-type", "application/json")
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
			return nil, fmt.Errorf("Claude OAuth request failed (%d)", resp.StatusCode)
		}
		return resp, nil
	}
	return nil, ErrReLoginRequired
}

func claudeBody(model, thinkingType, reasoningEffort string, request llm.CompletionRequest, stream bool) ([]byte, error) {
	messages := make([]map[string]any, 0, len(request.Messages))
	for _, m := range request.Messages {
		messages = append(messages, map[string]any{"role": m.Role, "content": m.Content})
	}
	body := map[string]any{"model": model, "messages": messages, "stream": stream, "max_tokens": request.MaxTokens}
	if body["max_tokens"].(int) == 0 {
		body["max_tokens"] = 8192
	}
	if len(request.System) > 0 {
		body["system"] = strings.Join(request.System, "\n\n")
	}
	if len(request.Tools) > 0 {
		body["tools"] = request.Tools
	}
	if request.Thinking != "" {
		thinkingType = request.Thinking
	}
	if thinkingType != "" {
		body["thinking"] = map[string]string{"type": thinkingType}
	}
	if reasoningEffort != "" {
		body["output_config"] = map[string]string{"effort": reasoningEffort}
	}
	return json.Marshal(body)
}

func parseClaudeEvent(_ string, data string) (llm.StreamEvent, bool, error) {
	var f struct {
		Type  string `json:"type"`
		Delta struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			Thinking    string `json:"thinking"`
			Signature   string `json:"signature"`
			PartialJSON string `json:"partial_json"`
			StopReason  string `json:"stop_reason"`
		} `json:"delta"`
		ContentBlock struct {
			Type string `json:"type"`
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"content_block"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal([]byte(data), &f) != nil {
		return llm.StreamEvent{}, false, nil
	}
	switch f.Type {
	case "content_block_start":
		if f.ContentBlock.Type == "tool_use" {
			return llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: f.ContentBlock.ID, ToolName: f.ContentBlock.Name}, true, nil
		}
	case "content_block_delta":
		switch f.Delta.Type {
		case "text_delta":
			return llm.StreamEvent{Type: llm.SETextDelta, Text: f.Delta.Text}, true, nil
		case "thinking_delta":
			return llm.StreamEvent{Type: llm.SEThinkingDelta, Text: f.Delta.Thinking}, true, nil
		case "input_json_delta":
			return llm.StreamEvent{Type: llm.SEToolInputJSON, Text: f.Delta.PartialJSON}, true, nil
		}
	case "message_delta":
		return llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: f.Delta.StopReason, Usage: llm.Usage{OutputTokens: f.Usage.OutputTokens}}, true, nil
	case "message_stop":
		return llm.StreamEvent{Type: llm.SEMessageStop}, true, nil
	}
	return llm.StreamEvent{}, false, nil
}

func urlQueryEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "+", "%2B"), " ", "+")
}
