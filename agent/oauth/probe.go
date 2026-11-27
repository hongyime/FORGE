package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"forge/internal/norma/llm"
)

const probeDetailLimit = 200

// ProbeConfig contains the non-secret routing data for one bounded health check.
// Store, when set, selects a direct OAuth adapter; otherwise APIKey is used.
type ProbeConfig struct {
	Provider, BaseURL, Model, APIKey, Proxy string
	TokenURL, MintURL                       string
	Store                                   BundleStore
	HTTPClient                              *http.Client
	Timeout                                 time.Duration
}

// ProbeResult deliberately contains only status and a safe operator detail.
type ProbeResult struct {
	Healthy bool
	Status  int
	Detail  string
	Err     error
}

// Probe sends exactly one ten-token request (or a single 401 refresh replay).
// Endpoint response bodies are intentionally not surfaced: they can contain
// credentials echoed by a gateway and are not needed for a status health check.
func Probe(ctx context.Context, cfg ProbeConfig) ProbeResult {
	if cfg.Store != nil {
		return probeOAuth(ctx, cfg)
	}
	return probeHTTP(ctx, cfg, cfg.APIKey, false)
}

func probeOAuth(ctx context.Context, cfg ProbeConfig) ProbeResult {
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = probeHTTPClient(cfg.Proxy, cfg.Timeout)
		if err != nil {
			return probeFailure(err)
		}
	}
	switch cfg.Provider {
	case "claude":
		p, err := NewClaude(ClaudeConfig{Model: cfg.Model, APIBase: cfg.BaseURL, TokenURL: cfg.TokenURL, HTTPClient: client, Store: cfg.Store})
		if err != nil {
			return probeFailure(err)
		}
		return p.probe(ctx)
	case "codex":
		p, err := NewCodex(CodexConfig{Model: cfg.Model, APIBase: cfg.BaseURL, TokenURL: cfg.TokenURL, HTTPClient: client, Store: cfg.Store})
		if err != nil {
			return probeFailure(err)
		}
		return p.probe(ctx)
	case "gemini":
		p, err := NewGemini(GeminiConfig{Model: cfg.Model, APIBase: cfg.BaseURL, TokenURL: cfg.TokenURL, HTTPClient: client, Store: cfg.Store})
		if err != nil {
			return probeFailure(err)
		}
		return p.probe(ctx)
	case "copilot":
		p, err := NewCopilot(CopilotConfig{Model: cfg.Model, APIBase: cfg.BaseURL, MintURL: cfg.MintURL, HTTPClient: client, Store: cfg.Store})
		if err != nil {
			return probeFailure(err)
		}
		return p.probe(ctx)
	default:
		return ProbeResult{Detail: "OAuth profile requires re-login", Err: ErrReLoginRequired}
	}
}

func probeHTTP(ctx context.Context, cfg ProbeConfig, token string, oauth bool) ProbeResult {
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = probeHTTPClient(cfg.Proxy, cfg.Timeout)
		if err != nil {
			return probeFailure(err)
		}
	}
	body, endpoint, headers, err := probeRequest(cfg.Provider, cfg.BaseURL, cfg.Model, token, oauth)
	if err != nil {
		return probeFailure(err)
	}
	return doProbe(ctx, client, endpoint, body, headers)
}

func probeHTTPClient(proxy string, timeout time.Duration) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxy) == "" {
		transport.Proxy = http.ProxyFromEnvironment
	} else {
		u, err := url.Parse(proxy)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, errors.New("invalid proxy")
		}
		transport.Proxy = http.ProxyURL(u)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func probeRequest(provider, baseURL, model, token string, oauth bool) ([]byte, string, http.Header, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, "", nil, errors.New("LLM endpoint is required")
	}
	if model == "" {
		return nil, "", nil, errors.New("LLM model is required")
	}
	r := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}, MaxTokens: 10}
	headers := make(http.Header)
	headers.Set("content-type", "application/json")
	switch provider {
	case "anthropic", "claude":
		body, err := claudeBody(model, "", "", r, false)
		if oauth {
			headers.Set("authorization", "Bearer "+token)
		} else {
			headers.Set("x-api-key", token)
		}
		headers.Set("anthropic-version", "2023-06-01")
		return body, baseURL + "/v1/messages", headers, err
	case "openai-responses", "codex":
		body, err := codexBody(model, "", r, false)
		headers.Set("authorization", "Bearer "+token)
		return body, baseURL + "/responses", headers, err
	case "gemini":
		body, err := geminiBody(r)
		headers.Set("authorization", "Bearer "+token)
		return body, baseURL + "/v1beta/models/" + model + ":generateContent", headers, err
	case "openai", "copilot":
		body, err := copilotBody(model, r, false)
		headers.Set("authorization", "Bearer "+token)
		return body, baseURL + "/chat/completions", headers, err
	default:
		return nil, "", nil, fmt.Errorf("unsupported probe format")
	}
}

func doProbe(ctx context.Context, client *http.Client, endpoint string, body []byte, headers http.Header) ProbeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return probeFailure(err)
	}
	req.Header = headers
	resp, err := client.Do(req)
	if err != nil {
		return probeFailure(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return ProbeResult{Healthy: true, Status: resp.StatusCode}
	}
	return ProbeResult{Status: resp.StatusCode, Detail: probeDetail(resp.StatusCode), Err: fmt.Errorf("HTTP status %d", resp.StatusCode)}
}

func probeDetail(status int) string { return clipProbeDetail(fmt.Sprintf("HTTP status %d", status)) }

func probeFailure(err error) ProbeResult {
	if errors.Is(err, ErrReLoginRequired) {
		return ProbeResult{Detail: "OAuth profile requires re-login", Err: ErrReLoginRequired}
	}
	if errors.Is(err, context.Canceled) {
		return ProbeResult{Detail: "request canceled", Err: context.Canceled}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ProbeResult{Detail: "request timed out", Err: context.DeadlineExceeded}
	}
	return ProbeResult{Detail: "request failed", Err: errors.New("request failed")}
}

func clipProbeDetail(detail string) string {
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > probeDetailLimit {
		return detail[:probeDetailLimit]
	}
	return detail
}

func probeOAuthRequest(ctx context.Context, client *http.Client, endpoint string, body []byte, headers func(string) http.Header, token func(bool) (string, error)) ProbeResult {
	for attempt := 0; attempt < 2; attempt++ {
		access, err := token(attempt == 1)
		if err != nil {
			return probeFailure(err)
		}
		result := doProbe(ctx, client, endpoint, body, headers(access))
		if result.Status != http.StatusUnauthorized || attempt == 1 {
			if result.Status == http.StatusUnauthorized {
				result.Err = ErrReLoginRequired
			}
			return result
		}
	}
	return ProbeResult{Detail: "OAuth profile requires re-login", Err: ErrReLoginRequired}
}
