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

// GeminiConfig configures the Google OAuth subscription adapter. Tokens remain
// exclusively in Store.
type GeminiConfig struct {
	Model      string
	APIBase    string
	TokenURL   string
	HTTPClient *http.Client
	Store      BundleStore
}

type Gemini struct{ cfg GeminiConfig }

func (p *Gemini) probe(ctx context.Context) ProbeResult {
	body, endpoint, _, err := probeRequest("gemini", p.cfg.APIBase, p.cfg.Model, "", true)
	if err != nil {
		return probeFailure(err)
	}
	return probeOAuthRequest(ctx, p.cfg.HTTPClient, endpoint, body, func(access string) http.Header {
		h := make(http.Header)
		h.Set("authorization", "Bearer "+access)
		h.Set("content-type", "application/json")
		return h
	}, func(force bool) (string, error) {
		t, err := p.token(ctx, force)
		return t.AccessToken, err
	})
}

func NewGemini(cfg GeminiConfig) (*Gemini, error) {
	if cfg.Store == nil {
		return nil, errors.New("OAuth token store is required")
	}
	if cfg.Model == "" {
		cfg.Model = "gemini-2.5-pro"
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://generativelanguage.googleapis.com"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = "https://oauth2.googleapis.com/token"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Gemini{cfg: cfg}, nil
}

func (*Gemini) String() string { return "oauth.Gemini(redacted)" }

type geminiTokens struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	ExpiresAt    int64  `json:"expiresAt"`
}

func ValidateGeminiBundle(raw []byte) error { _, err := parseGemini(raw); return err }

func parseGemini(raw []byte) (geminiTokens, error) {
	var t geminiTokens
	if json.Unmarshal(raw, &t) != nil || t.AccessToken == "" || (IsTimestampExpired(t.ExpiresAt, 60*time.Second) && t.RefreshToken == "") {
		return geminiTokens{}, ErrReLoginRequired
	}
	return t, nil
}

func (p *Gemini) token(ctx context.Context, force bool) (geminiTokens, error) {
	raw, err := p.cfg.Store.Load()
	if err != nil {
		return geminiTokens{}, ErrReLoginRequired
	}
	t, err := parseGemini(raw)
	if err != nil {
		return geminiTokens{}, err
	}
	if !force && !IsTimestampExpired(t.ExpiresAt, 60*time.Second) {
		return t, nil
	}
	form := "grant_type=refresh_token&refresh_token=" + urlQueryEscape(t.RefreshToken) + "&client_id=" + urlQueryEscape(t.ClientID)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return geminiTokens{}, ctx.Err()
		}
		return geminiTokens{}, errors.New("Gemini OAuth token refresh failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return geminiTokens{}, ErrReLoginRequired
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil || out.AccessToken == "" {
		return geminiTokens{}, ErrReLoginRequired
	}
	t.AccessToken = out.AccessToken
	if out.RefreshToken != "" {
		t.RefreshToken = out.RefreshToken
	}
	if out.ExpiresIn > 0 {
		t.ExpiresAt = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second).Unix()
	}
	encoded, _ := json.Marshal(t)
	if p.cfg.Store.Save(encoded) != nil {
		return geminiTokens{}, ErrReLoginRequired
	}
	return t, nil
}

func (p *Gemini) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		resp, err := p.send(ctx, request, true)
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
			ev, ok := parseGeminiResponse(data)
			if ok && !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *Gemini) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	resp, err := p.send(ctx, request, false)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	ev, ok := parseGeminiResponse(string(raw))
	if !ok {
		return llm.Message{}, "", llm.Usage{}, errors.New("Gemini OAuth response was malformed")
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(ev.Text)}}, ev.StopReason, ev.Usage, nil
}

func (p *Gemini) send(ctx context.Context, request llm.CompletionRequest, stream bool) (*http.Response, error) {
	body, _ := geminiBody(request)
	for attempt := 0; attempt < 2; attempt++ {
		t, err := p.token(ctx, attempt == 1)
		if err != nil {
			return nil, err
		}
		action := ":generateContent"
		if stream {
			action = ":streamGenerateContent?alt=sse"
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.cfg.APIBase, "/")+"/v1beta/models/"+p.cfg.Model+action, bytes.NewReader(body))
		req.Header.Set("authorization", "Bearer "+t.AccessToken)
		req.Header.Set("content-type", "application/json")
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
			return nil, fmt.Errorf("Gemini OAuth request failed (%d)", resp.StatusCode)
		}
		return resp, nil
	}
	return nil, ErrReLoginRequired
}

func geminiBody(r llm.CompletionRequest) ([]byte, error) {
	contents := []map[string]any{}
	for _, m := range r.Messages {
		contents = append(contents, map[string]any{"role": map[bool]string{true: "model", false: "user"}[m.Role == llm.RoleAssistant], "parts": []map[string]string{{"text": contentText(m.Content)}}})
	}
	body := map[string]any{"contents": contents}
	if len(r.System) > 0 {
		body["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": strings.Join(r.System, "\n\n")}}}
	}
	if r.MaxTokens > 0 {
		body["generationConfig"] = map[string]int{"maxOutputTokens": r.MaxTokens}
	}
	return json.Marshal(body)
}

func parseGeminiResponse(raw string) (llm.StreamEvent, bool) {
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		Usage struct {
			Prompt int `json:"promptTokenCount"`
			Output int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	if json.Unmarshal([]byte(raw), &out) != nil || len(out.Candidates) == 0 {
		return llm.StreamEvent{}, false
	}
	var text strings.Builder
	for _, part := range out.Candidates[0].Content.Parts {
		text.WriteString(part.Text)
	}
	stop := "end_turn"
	if out.Candidates[0].FinishReason == "MAX_TOKENS" {
		stop = "max_tokens"
	}
	return llm.StreamEvent{Type: llm.SETextDelta, Text: text.String(), StopReason: stop, Usage: llm.Usage{InputTokens: out.Usage.Prompt, OutputTokens: out.Usage.Output}}, text.Len() > 0
}
