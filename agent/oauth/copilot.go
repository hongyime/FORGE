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

type CopilotConfig struct {
	Model      string
	MintURL    string
	APIBase    string
	HTTPClient *http.Client
	Store      BundleStore
}
type Copilot struct{ cfg CopilotConfig }

func (p *Copilot) probe(ctx context.Context) ProbeResult {
	body, endpoint, _, err := probeRequest("copilot", p.cfg.APIBase, p.cfg.Model, "", true)
	if err != nil {
		return probeFailure(err)
	}
	return probeOAuthRequest(ctx, p.cfg.HTTPClient, endpoint, body, func(access string) http.Header {
		h := make(http.Header)
		h.Set("authorization", "Bearer "+access)
		h.Set("content-type", "application/json")
		h.Set("editor-version", "vscode/1.95.0")
		return h
	}, func(force bool) (string, error) { return p.bearer(ctx, force) })
}

func NewCopilot(cfg CopilotConfig) (*Copilot, error) {
	if cfg.Store == nil {
		return nil, errors.New("OAuth token store is required")
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-5"
	}
	if cfg.MintURL == "" {
		cfg.MintURL = "https://api.github.com/copilot_internal/v2/token"
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://api.githubcopilot.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Copilot{cfg}, nil
}
func (*Copilot) String() string { return "oauth.Copilot(redacted)" }

type copilotBundleState struct {
	GitHubToken  string `json:"githubToken"`
	OAuthToken   string `json:"oauth_token"`
	RefreshToken string `json:"refreshToken"`
	AccessToken  string `json:"access_token"`
	CopilotToken string `json:"copilotToken"`
	ExpiresAt    int64  `json:"expiresAt"`
}

func ValidateCopilotBundle(raw []byte) error {
	var b copilotBundleState
	if json.Unmarshal(raw, &b) != nil || (b.GitHubToken == "" && b.OAuthToken == "" && b.RefreshToken == "" && b.AccessToken == "" && b.CopilotToken == "") {
		return ErrReLoginRequired
	}
	return nil
}
func (p *Copilot) bearer(ctx context.Context, force bool) (string, error) {
	raw, err := p.cfg.Store.Load()
	if err != nil {
		return "", ErrReLoginRequired
	}
	var b copilotBundleState
	if json.Unmarshal(raw, &b) != nil {
		return "", ErrReLoginRequired
	}
	if b.CopilotToken != "" && !force && !IsTimestampExpired(b.ExpiresAt, 60*time.Second) {
		return b.CopilotToken, nil
	}
	source := b.GitHubToken
	if source == "" {
		source = b.OAuthToken
	}
	if source == "" {
		source = b.RefreshToken
	}
	if source == "" {
		source = b.AccessToken
	}
	if source == "" {
		return "", ErrReLoginRequired
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.MintURL, nil)
	req.Header.Set("authorization", "Bearer "+source)
	req.Header.Set("accept", "application/json")
	req.Header.Set("editor-version", "vscode/1.95.0")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("Copilot token mint failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", ErrReLoginRequired
	}
	var minted struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&minted) != nil || minted.Token == "" {
		return "", ErrReLoginRequired
	}
	b.CopilotToken, b.ExpiresAt = minted.Token, minted.ExpiresAt
	encoded, _ := json.Marshal(b)
	if p.cfg.Store.Save(encoded) != nil {
		return "", ErrReLoginRequired
	}
	return b.CopilotToken, nil
}

func (p *Copilot) Stream(ctx context.Context, r llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		resp, err := p.send(ctx, r, true)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer resp.Body.Close()
		scan := newOAuthSSEReader(resp.Body)
		for {
			_, data, err := scan.next()
			if err == io.EOF {
				return
			}
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			ev, ok := parseCopilot(data)
			if ok && !yield(ev, nil) {
				return
			}
		}
	}
}
func (p *Copilot) Complete(ctx context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	resp, err := p.send(ctx, r, false)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Finish string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out) != nil || len(out.Choices) == 0 {
		return llm.Message{}, "", llm.Usage{}, errors.New("Copilot OAuth response was malformed")
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(out.Choices[0].Message.Content)}}, out.Choices[0].Finish, llm.Usage{InputTokens: out.Usage.Prompt, OutputTokens: out.Usage.Completion}, nil
}
func (p *Copilot) send(ctx context.Context, r llm.CompletionRequest, stream bool) (*http.Response, error) {
	body, _ := copilotBody(p.cfg.Model, r, stream)
	for attempt := 0; attempt < 2; attempt++ {
		bearer, err := p.bearer(ctx, attempt == 1)
		if err != nil {
			return nil, err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.cfg.APIBase, "/")+"/chat/completions", bytes.NewReader(body))
		req.Header.Set("authorization", "Bearer "+bearer)
		req.Header.Set("content-type", "application/json")
		req.Header.Set("editor-version", "vscode/1.95.0")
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
			return nil, fmt.Errorf("Copilot OAuth request failed (%d)", resp.StatusCode)
		}
		return resp, nil
	}
	return nil, ErrReLoginRequired
}
func copilotBody(model string, r llm.CompletionRequest, stream bool) ([]byte, error) {
	messages := []map[string]string{}
	if len(r.System) > 0 {
		messages = append(messages, map[string]string{"role": "system", "content": strings.Join(r.System, "\n\n")})
	}
	for _, m := range r.Messages {
		messages = append(messages, map[string]string{"role": string(m.Role), "content": contentText(m.Content)})
	}
	return json.Marshal(map[string]any{"model": strings.TrimPrefix(model, "oauth-"), "messages": messages, "stream": stream, "max_tokens": r.MaxTokens})
}
func parseCopilot(raw string) (llm.StreamEvent, bool) {
	var f struct {
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
			} `json:"delta"`
			Finish string `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal([]byte(raw), &f) != nil || len(f.Choices) == 0 {
		return llm.StreamEvent{}, false
	}
	if f.Choices[0].Delta.Content != "" {
		return llm.StreamEvent{Type: llm.SETextDelta, Text: f.Choices[0].Delta.Content}, true
	}
	if f.Choices[0].Finish != "" {
		return llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, true
	}
	return llm.StreamEvent{}, false
}
