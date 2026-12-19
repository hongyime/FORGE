// Package agent wires real LLM-driven planner and work agents (on top of the

// section 4.3 (planner) and section 4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic- or OpenAI-format endpoint. If no key is configured, FromEnv
// returns ok=false and the exploration engine stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"forge/agent/cli"
	"forge/agent/oauth"
	"forge/internal/norma/compaction"
	"forge/internal/norma/llm"
	"forge/internal/norma/transcript"
	"forge/llmrec"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Kind selects the provider category (work package C): "" / "http" run the
	// norma HTTP adapters (zero value keeps legacy behavior); "cli" drives a
	// locally installed coding-agent CLI via the agent/cli package. The two
	// categories stay separate surfaces by design -- a CLI profile is never
	// disguised as an HTTP one.
	Kind string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct -- it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// MaxConcurrent bounds in-flight requests for this provider instance. Zero
	// leaves admission unlimited. The server shares this admission across roles.
	MaxConcurrent int
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int

	ThinkingType string

	ReasoningEffort string

	Stream bool

	MaxTokens int

	MaxTokensField string

	SessionHeaderKey string

	Retry RetryConfig

	// CLI fields apply only when Kind == "cli" (semantics live in the cli
	// package). Threads is satisfied by *db.DB so the agent package stays
	// independent of the db layer; ProfileID 0 keeps thread anchors
	// memory-only.
	CLIAdapter string
	CLIExePath string
	// CLITurnTimeout overrides the provider-specific model-turn verification
	// bound when non-zero. Zero uses FORGE_CLI_MODEL_TURN_TIMEOUT_SECONDS or
	// the adapter default.
	CLITurnTimeout time.Duration
	// CredentialSourceRef is an opaque deployment-managed ID. No profile ever
	// supplies a host path, CLI home, token, or arbitrary child environment.
	CredentialSourceRef string
	ProfileID           int64
	Threads             cli.ThreadStore
	// ModelPool rotates a CLI provider's free models; InstanceKey scopes it.
	ModelPool   cli.ModelPool
	InstanceKey string
}

// RoleOverride changes only the endpoint credentials for one runtime role. An
// empty field inherits the selected profile's value; it is deliberately not a
// second provider configuration.
type RoleOverride struct {
	BaseURL string
	APIKey  string
}

// WithRoleOverride returns a copy of c with the non-empty role fields applied.
// Endpoint normalization matches ConfigFrom so an override may use either an
// API base or the full provider endpoint.
func (c Config) WithRoleOverride(override RoleOverride) Config {
	if baseURL := strings.TrimSpace(override.BaseURL); baseURL != "" {
		c.BaseURL = normalizeProviderBaseURL(c.Format, baseURL)
	}
	if apiKey := strings.TrimSpace(override.APIKey); apiKey != "" {
		c.APIKey = apiKey
	}
	return c
}

func normalizeProviderBaseURL(format llm.Format, baseURL string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	switch format {
	case llm.FormatOpenAI:
		return strings.TrimRight(strings.TrimSuffix(baseURL, "/chat/completions"), "/")
	case llm.FormatOpenAIResponses:
		return strings.TrimRight(strings.TrimSuffix(baseURL, "/responses"), "/")
	default:
		return strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
	}
}

// ProviderAdmissions shares FIFO admission gates by opaque provider-instance
// key. It has no secret material and is owned by the server process.
type ProviderAdmissions struct {
	mu    sync.Mutex
	gates map[string]*providerAdmission
}

// NewProviderAdmissions creates an empty provider admission registry.
func NewProviderAdmissions() *ProviderAdmissions {
	return &ProviderAdmissions{gates: make(map[string]*providerAdmission)}
}

// Wrap applies the instance's shared FIFO bound. A blank key or a non-positive
// limit deliberately preserves the historical unlimited behavior.
func (a *ProviderAdmissions) Wrap(instanceKey string, limit int, p llm.Provider) llm.Provider {
	if a == nil || instanceKey == "" || limit <= 0 || p == nil {
		return p
	}
	a.mu.Lock()
	gate := a.gates[instanceKey]
	if gate == nil || gate.limit != limit {
		gate = &providerAdmission{limit: limit}
		a.gates[instanceKey] = gate
	}
	a.mu.Unlock()
	return admittedProvider{Provider: p, gate: gate}
}

type admissionWaiter struct{ ready chan struct{} }

// providerAdmission is a cancellation-safe FIFO semaphore. active includes a
// slot handed to a waiter but not yet observed by that waiter.
type providerAdmission struct {
	mu      sync.Mutex
	limit   int
	active  int
	waiters []*admissionWaiter
}

func (a *providerAdmission) acquire(ctx context.Context) (func(), error) {
	a.mu.Lock()
	if a.active < a.limit && len(a.waiters) == 0 {
		a.active++
		a.mu.Unlock()
		return a.release, nil
	}
	w := &admissionWaiter{ready: make(chan struct{})}
	a.waiters = append(a.waiters, w)
	a.mu.Unlock()

	select {
	case <-w.ready:
		return a.release, nil
	case <-ctx.Done():
		a.mu.Lock()
		for i, candidate := range a.waiters {
			if candidate == w {
				a.waiters = append(a.waiters[:i], a.waiters[i+1:]...)
				a.mu.Unlock()
				return nil, ctx.Err()
			}
		}
		// The slot was already transferred to this waiter. Return it before
		// reporting cancellation so a canceled caller cannot leak capacity.
		a.mu.Unlock()
		a.release()
		return nil, ctx.Err()
	}
}

func (a *providerAdmission) release() {
	a.mu.Lock()
	if len(a.waiters) > 0 {
		w := a.waiters[0]
		a.waiters = a.waiters[1:]
		close(w.ready)
		a.mu.Unlock()
		return
	}
	a.active--
	a.mu.Unlock()
}

type admittedProvider struct {
	llm.Provider
	gate *providerAdmission
}

func (p admittedProvider) Stream(ctx context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		release, err := p.gate.acquire(ctx)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer release()
		for event, err := range p.Provider.Stream(ctx, request) {
			if !yield(event, err) {
				return
			}
		}
	}
}

func (p admittedProvider) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	release, err := p.gate.acquire(ctx)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer release()
	return p.Provider.Complete(ctx, request)
}

// cliOptions maps the shared config onto the cli adapter surface. Spawn-retry
// semantics line up exactly with what cli.Options already implements:
// ConnectAttempts 0=default/negative=off, ConnectInterval 0=default/fixed>0.
func (c Config) cliOptions() (cli.Options, error) {
	opts := cli.Options{
		ProfileID:       c.ProfileID,
		Adapter:         c.CLIAdapter,
		Model:           c.Model,
		ReasoningEffort: c.ReasoningEffort,
		ThinkingType:    c.ThinkingType,
		ExePath:         c.CLIExePath,
		RatePerSecond:   c.RatePerSecond,
		RatePerMinute:   c.RatePerMinute,
		SpawnAttempts:   c.Retry.ConnectAttempts,
		SpawnInterval:   c.Retry.ConnectInterval,
		TurnTimeout:     120 * time.Second,
		Threads:         c.Threads,
		Proxy:           c.Proxy,
		ModelPool:       c.ModelPool,
		InstanceKey:     c.InstanceKey,
	}
	if c.ProfileID == 0 && strings.TrimSpace(c.CredentialSourceRef) == "" {
		return opts, nil // direct package users/tests have no persisted profile.
	}
	opts.CredentialSourceRef = c.CredentialSourceRef
	m, err := cli.LoadCredentialManifest("")
	if err != nil {
		return cli.Options{}, err
	}
	_, env, err := m.ResolveCredentialSource(c.CredentialSourceRef, c.CLIAdapter)
	if err != nil {
		return cli.Options{}, err
	}
	opts.CredentialSourceEnv = env
	return opts, nil
}

type RetryConfig struct {
	ConnectAttempts int
	ConnectInterval time.Duration

	EmptyAttempts int
	EmptyInterval time.Duration

	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window - summary reserve - buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset -> assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset ->
// a 200K default; otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// FromEnv resolves the LLM provider config:
//
//	FORGE_LLM_PROVIDER = anthropic|openai (default: inferred from keys)
//	FORGE_LLM_MODEL    = model id        (default: per provider)
//	FORGE_LLM_BASE_URL = endpoint        (optional)
//	FORGE_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials
func FromEnv() (Config, bool) {
	prov := os.Getenv("FORGE_LLM_PROVIDER")
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")
	vendor := DetectKeyVendor(oaiKey)
	if anthKey != "" {
		vendor = DetectKeyVendor(anthKey)
	}

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("FORGE_LLM_BASE_URL"),
		Model:   os.Getenv("FORGE_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("FORGE_LLM_PROXY")),

		Stream: !isFalsy(os.Getenv("FORGE_LLM_STREAM")),
	}
	if c.BaseURL == "" {
		c.BaseURL = vendor.BaseURL
	}
	if c.Model == "" && vendor.Model != "" {
		c.Model = vendor.Model
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	if c.APIKey == "" {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; caller overrides from profile
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	c.BaseURL = normalizeProviderBaseURL(c.Format, c.BaseURL)
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized -> false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name ("anthropic"/"openai").
func (c Config) Provider() string {
	if c.Kind == "cli" {
		return "cli:" + c.CLIAdapter
	}
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	}
	return "anthropic"
}

// cliReadinessCheck is the dispatch gate consulted before a CLI profile becomes
// a provider. Tests swap it to prove refusal without touching the host.
var cliReadinessCheck = cli.CheckUsable

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance -- so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	if c.Kind == "cli" {
		opts, err := c.cliOptions()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", cli.ErrCLINotReady, err)
		}
		// Persisted profiles are admitted by the server's profile-bound source
		// and verification gate. Direct package callers retain the legacy cheap
		// readiness check for safety and testability.
		if c.ProfileID == 0 {
			if row, ok := cliReadinessCheck(opts); !ok {
				hint := row.Remediation
				if hint == "" {
					hint = "install the CLI or configure its credentials"
				}
				name := strings.TrimSpace(opts.Adapter)
				if name == "" {
					name = cli.AdapterCodex
				}
				return nil, fmt.Errorf("%w: %s is not dispatch-ready; %s", cli.ErrCLINotReady, name, hint)
			}
		}
		if opts.Adapter == "" || opts.Adapter == cli.AdapterCodex {
			return cli.New(opts)
		}
		return cli.NewText(opts)
	}
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey)
	if err != nil {
		return nil, err
	}
	lc := llm.Config{
		Format:     c.Format,
		BaseURL:    c.BaseURL,
		APIKey:     c.APIKey,
		Model:      c.Model,
		HTTPClient: client,
	}

	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort

	lc.MaxTokensField = c.MaxTokensField

	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	return llm.NewProvider(lc)
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"insufficient balance", "quota exhausted", "quota used", "payment overdue",
		"\u8d26\u6237\u4f59\u989d\u4e0d\u8db3", // account balance is insufficient
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions -- exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(req))

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // empty means direct connection; do not fall back to HTTP_PROXY/HTTPS_PROXY
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: quotaAwareTransport{base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey)}}, nil
}

// TestConnection verifies an HTTP profile with one ten-token status probe. CLI
// profiles keep their explicit model-turn verification below.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	if c.Kind == "cli" {
		return testCLIConnection(ctx, c)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := time.Now()
	result := oauth.Probe(ctx, oauth.ProbeConfig{Provider: c.Provider(), BaseURL: c.BaseURL, Model: c.Model, APIKey: c.APIKey, Proxy: c.Proxy})
	lat := time.Since(start)
	if !result.Healthy {
		return lat, "", result.Err
	}
	return lat, "HTTP health probe succeeded", nil
}

// testCLIConnection is the explicit, bounded spending verification path. It
// does not retain the prompt or child output; background discovery uses Probe
// instead and never reaches this function.
func testCLIConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	start := time.Now()
	opts, err := c.cliOptions()
	if err != nil {
		return 0, "", err
	}
	var prov llm.Provider
	if opts.Adapter == "" || opts.Adapter == cli.AdapterCodex {
		prov, err = cli.New(opts)
	} else {
		prov, err = cli.NewText(opts)
	}
	if err != nil {
		return time.Since(start), "", err
	}
	ctx, cancel := context.WithTimeout(ctx, CLIConnectionTimeout(c))
	defer cancel()
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("Reply with OK.")}})
	if err != nil {
		return time.Since(start), "", err
	}
	if !validCLIVerificationReply(msg.Text()) {
		return time.Since(start), "", fmt.Errorf("CLI verification returned an unexpected response")
	}
	return time.Since(start), "CLI verification succeeded", nil
}

// validCLIVerificationReply is deliberately strict: readiness must prove that
// the CLI completed this exact non-mutating challenge, not merely emitted text.
func validCLIVerificationReply(reply string) bool {
	return strings.EqualFold(strings.TrimSpace(reply), "OK")
}

// CLIConnectionTimeout resolves the model-turn verification bound for one CLI
// profile. Cheap readiness/status probes use their separate shorter bound.
func CLIConnectionTimeout(c Config) time.Duration {
	if c.CLITurnTimeout > 0 {
		return c.CLITurnTimeout
	}
	return cli.ModelTurnTimeout(c.CLIAdapter)
}
