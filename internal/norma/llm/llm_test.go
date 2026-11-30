package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type countingProvider struct{ calls int }

func (p *countingProvider) Stream(_ context.Context, _ CompletionRequest) iter.Seq2[StreamEvent, error] {
	p.calls++
	return func(yield func(StreamEvent, error) bool) { yield(StreamEvent{Type: SETextDelta, Text: "ok"}, nil) }
}

func (p *countingProvider) Complete(_ context.Context, _ CompletionRequest) (Message, string, Usage, error) {
	p.calls++
	return Message{Role: RoleAssistant, Content: []ContentBlock{TextBlock("ok")}}, "end_turn", Usage{}, nil
}

func TestAccumulatorBuildsMessages(t *testing.T) {
	a := NewAccumulator()
	for _, ev := range []StreamEvent{
		{Type: SEMessageStart, Usage: Usage{InputTokens: 3}},
		{Type: SEThinkingDelta, Text: "think"},
		{Type: SEThinkingSignature, Text: "sig"},
		{Type: SETextDelta, Text: "hello"},
		{Type: SETextDelta, Text: " world"},
		{Type: SEToolUseStart, ToolID: "call-1", ToolName: "Bash"},
		{Type: SEToolInputJSON, Text: `{"command":`},
		{Type: SEToolInputJSON, Text: `"pwd"}`},
		{Type: SEMessageDelta, StopReason: "tool_use", Usage: Usage{OutputTokens: 4}},
		{Type: SEMessageStop},
	} {
		a.Add(ev)
	}
	got := a.Message()
	if got.Role != RoleAssistant || len(got.Content) != 3 || got.Content[0].Thinking != "think" || got.Content[0].Signature != "sig" || got.Content[1].Text != "hello world" || got.Content[2].Name != "Bash" || string(got.Content[2].Input) != `{"command":"pwd"}` || a.StopReason != "tool_use" || a.Usage != (Usage{InputTokens: 3, OutputTokens: 4}) {
		t.Fatalf("accumulator = %#v usage=%#v reason=%q", got, a.Usage, a.StopReason)
	}
	a = NewAccumulator()
	a.Add(StreamEvent{Type: SEToolUseStart, ToolID: "bad", ToolName: "Read"})
	a.Add(StreamEvent{Type: SEToolInputJSON, Text: "not json"})
	if got := a.Message(); string(got.Content[0].Input) != "{}" {
		t.Fatalf("invalid tool JSON = %s", got.Content[0].Input)
	}
}

func TestBoundariesAndToolPairs(t *testing.T) {
	meta := BoundaryMeta{Trigger: "auto", PreTokens: 50, MessagesSummarized: 2, ActiveSkills: []string{"deploy"}}
	b := BoundaryMessage(meta)
	if got, ok := ParseBoundaryMeta(b); !ok || !reflect.DeepEqual(got, meta) || !IsBoundaryMarker(b) {
		t.Fatalf("boundary parse = %#v, ok=%v", got, ok)
	}
	legacy := Message{Content: []ContentBlock{{Type: BlockCompactBoundary, Input: []byte("42")}}}
	if got, ok := ParseBoundaryMeta(legacy); !ok || got.PreTokens != 42 {
		t.Fatalf("legacy boundary = %#v, ok=%v", got, ok)
	}
	msgs := []Message{
		UserText("old"),
		{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockToolUse, ID: "old-call", Name: "Bash"}}},
		b,
		UserText("summary"),
		{Role: RoleUser, Content: []ContentBlock{ToolResultText("old-call", "orphan", false)}},
		{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockToolUse, ID: "new-call", Name: "Read"}}},
		{Role: RoleUser, Content: []ContentBlock{ToolResultText("new-call", "kept", false)}},
	}
	if LastBoundaryIndex(msgs) != 2 || len(MessagesAfterBoundary(msgs)) != 5 {
		t.Fatal("boundary indexes are wrong")
	}
	api := MessagesForAPI(msgs)
	if len(api) != 3 || api[0].Text() != "summary" || len(api[1].ToolUses()) != 1 || api[1].ToolUses()[0].ID != "new-call" || api[2].Content[0].ToolUseID != "new-call" {
		t.Fatalf("API messages = %#v", api)
	}
}

func TestSkillTodoAndSSEContracts(t *testing.T) {
	skill := SkillInvocationMessage("deploy", "/skills/deploy", strings.Repeat("x", 100))
	if name, ok := SkillInvocationName(skill); !ok || name != "deploy" {
		t.Fatalf("skill name = %q, %v", name, ok)
	}
	short := TruncateSkillMessage(skill, 20)
	if !strings.Contains(short.Text(), skillTruncNote) || !strings.Contains(short.Text(), skillFooter) {
		t.Fatalf("truncated skill = %q", short.Text())
	}
	if got := TruncateSkillMessage(skill, 0); got.Text() != skill.Text() {
		t.Fatal("zero max should preserve skill message")
	}
	todo := TodoReminderMessage("- [ ] ship")
	if !IsTodoReminder(todo) || IsTodoReminder(UserText("ordinary")) || !strings.Contains(todo.Text(), "ship") {
		t.Fatalf("todo reminder detection = %#v", todo)
	}

	s := newSSEScanner(strings.NewReader(": comment\nevent: content_block_delta\ndata: one\ndata: two\n\ndata: bare\n\n"))
	event, data, err := s.next()
	if err != nil || event != "content_block_delta" || data != "one\ntwo" {
		t.Fatalf("first SSE = %q %q %v", event, data, err)
	}
	event, data, err = s.next()
	if err != nil || event != "" || data != "bare" {
		t.Fatalf("second SSE = %q %q %v", event, data, err)
	}
	if _, _, err := s.next(); !errors.Is(err, io.EOF) {
		t.Fatalf("SSE EOF = %v", err)
	}
}

func TestProviderHelpers(t *testing.T) {
	if got := joinSystem([]string{"one", "two"}); got != "one\n\ntwo" {
		t.Fatalf("joinSystem = %q", got)
	}
	if _, err := NewProvider(Config{Format: "unknown"}); err == nil {
		t.Fatal("unknown provider format succeeded")
	}
	cfg := Config{}
	if cfg.retries() != 3 || cfg.retryDelay(1) != time.Second || (Config{MaxRetries: -1}).retries() != 0 || (Config{RetryInterval: 7 * time.Millisecond}).retryDelay(9) != 7*time.Millisecond {
		t.Fatal("retry defaults are wrong")
	}
	for _, code := range []int{408, 429, 500, 503} {
		if !isRetryableStatus(code) {
			t.Errorf("status %d should retry", code)
		}
	}
	if isRetryableStatus(400) || isRetryableStatus(501) || expBackoff(10) != 8*time.Second {
		t.Fatal("retryability/backoff is wrong")
	}
}

func TestNewProviderDefaultsAndProxyValidation(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "anthropic-key")
	t.Setenv("ANTHROPIC_BASE_URL", "https://anthropic.test")
	p, err := NewProvider(Config{Format: FormatAnthropic})
	if err != nil {
		t.Fatal(err)
	}
	a := p.(*anthropicProvider)
	if a.cfg.APIKey != "anthropic-key" || a.cfg.BaseURL != "https://anthropic.test" || a.cfg.APIVersion != "2023-06-01" || a.cfg.HTTPClient == nil {
		t.Fatalf("anthropic config = %#v", a.cfg)
	}
	t.Setenv("OPENAI_API_KEY", "openai-key")
	t.Setenv("OPENAI_BASE_URL", "https://openai.test")
	for _, format := range []Format{FormatOpenAI, FormatOpenAIResponses} {
		p, err = NewProvider(Config{Format: format, RateLimit: &RateLimit{PerSecond: 1}})
		if err != nil {
			t.Fatal(err)
		}
		switch v := p.(type) {
		case *openaiProvider:
			if v.cfg.APIKey != "openai-key" || v.cfg.limiter == nil {
				t.Fatalf("openai config = %#v", v.cfg)
			}
		case *openaiResponsesProvider:
			if v.cfg.BaseURL != "https://openai.test" || v.cfg.limiter == nil {
				t.Fatalf("responses config = %#v", v.cfg)
			}
		}
	}
	for _, proxy := range []string{"://bad", "ftp://bad"} {
		if _, err := defaultHTTPClient(proxy); err == nil {
			t.Errorf("proxy %q accepted", proxy)
		}
	}
	if client, err := defaultHTTPClient("http://proxy.test:8080"); err != nil || client == nil {
		t.Fatalf("valid proxy = %v, %v", client, err)
	}
}

func TestOpenAIStreamAndCompleteOverHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || r.Header.Get("authorization") != "Bearer key" {
			t.Errorf("request = %s %#v", r.URL, r.Header)
		}
		var body oaReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if body.Stream {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: {\"choices\":[{\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}))
	defer server.Close()
	p := &openaiProvider{cfg: Config{BaseURL: server.URL, APIKey: "key", HTTPClient: server.Client(), EmptyResponseRetries: -1}}
	var events []StreamEvent
	for ev, err := range p.Stream(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}}) {
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if len(events) != 3 || events[0].Text != "hello" || events[1].StopReason != "end_turn" || events[1].Usage != (Usage{InputTokens: 3, OutputTokens: 1}) || events[2].Type != SEMessageStop {
		t.Fatalf("stream events = %#v", events)
	}
	msg, stop, usage, err := p.Complete(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}})
	if err != nil || msg.Text() != "complete" || stop != "end_turn" || usage != (Usage{InputTokens: 2, OutputTokens: 1}) {
		t.Fatalf("complete = %#v %q %#v %v", msg, stop, usage, err)
	}
}

func TestAnthropicStreamAndCompleteOverHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "key" || r.Header.Get("anthropic-version") != "v" {
			t.Errorf("request = %s %#v", r.URL, r.Header)
		}
		var body anthropicReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if body.Stream {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"complete"}],"stop_reason":"end_turn","usage":{"input_tokens":2,"output_tokens":1}}`)
	}))
	defer server.Close()
	p := &anthropicProvider{cfg: Config{BaseURL: server.URL, APIKey: "key", APIVersion: "v", HTTPClient: server.Client()}}
	var events []StreamEvent
	for ev, err := range p.Stream(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}}) {
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if len(events) != 3 || events[0].Text != "hello" || events[1].StopReason != "end_turn" || events[1].Usage.OutputTokens != 1 || events[2].Type != SEMessageStop {
		t.Fatalf("stream events = %#v", events)
	}
	msg, stop, usage, err := p.Complete(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}})
	if err != nil || msg.Text() != "complete" || stop != "end_turn" || usage != (Usage{InputTokens: 2, OutputTokens: 1}) {
		t.Fatalf("complete = %#v %q %#v %v", msg, stop, usage, err)
	}
}

func TestResponsesStreamAndCompleteOverHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/responses" || r.Header.Get("authorization") != "Bearer key" {
			t.Errorf("request = %s %#v", r.URL, r.Header)
		}
		var body orReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if body.Stream {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"delta\":\"hello\"}\n\nevent: response.completed\ndata: {\"response\":{\"usage\":{\"input_tokens\":2,\"output_tokens\":1}}}\n\n")
			return
		}
		_, _ = io.WriteString(w, `{"output":[{"type":"message","content":[{"type":"output_text","text":"complete"}]}],"usage":{"input_tokens":2,"output_tokens":1}}`)
	}))
	defer server.Close()
	p := &openaiResponsesProvider{cfg: Config{BaseURL: server.URL, APIKey: "key", HTTPClient: server.Client()}}
	var events []StreamEvent
	for ev, err := range p.Stream(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}}) {
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if len(events) != 2 || events[0].Text != "hello" || events[1].StopReason != "end_turn" || events[1].Usage != (Usage{InputTokens: 2, OutputTokens: 1}) {
		t.Fatalf("stream events = %#v", events)
	}
	msg, stop, usage, err := p.Complete(t.Context(), CompletionRequest{Messages: []Message{UserText("hi")}})
	if err != nil || msg.Text() != "complete" || stop != "end_turn" || usage != (Usage{InputTokens: 2, OutputTokens: 1}) {
		t.Fatalf("complete = %#v %q %#v %v", msg, stop, usage, err)
	}
}

func TestOpenAIRequestAndResponseContracts(t *testing.T) {
	p := &openaiProvider{cfg: Config{Model: "model", ThinkingType: "enabled", ReasoningEffort: "high", MaxTokensField: MaxTokensFieldCompletion}}
	req := CompletionRequest{
		System:    []string{"system"},
		Messages:  []Message{{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockToolUse, ID: "call", Name: "Bash", Input: []byte(`{"cmd":"pwd"}`)}}}, {Role: RoleUser, Content: []ContentBlock{ToolResultText("call", "result", false)}}},
		MaxTokens: 99,
		Tools:     []ToolSchema{{Name: "Bash", Description: "shell", InputSchema: map[string]any{"type": "object"}}},
	}
	body, err := p.buildBody(req, true)
	if err != nil {
		t.Fatal(err)
	}
	var got oaReq
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "model" || got.MaxTokens != 0 || got.MaxCompletionTokens != 99 || got.StreamOptions == nil || !got.StreamOptions.IncludeUsage || got.Thinking == nil || got.Thinking.Type != "enabled" || got.ReasoningEffort != "high" || len(got.Messages) != 3 || got.Messages[1].ReasoningContent != reasoningElidedPlaceholder || len(got.Messages[1].ToolCalls) != 1 || len(got.Tools) != 1 {
		t.Fatalf("OpenAI body = %#v", got)
	}
	msg, stop, usage, err := parseOpenAIResponse([]byte(`{"choices":[{"message":{"content":"answer","reasoning":"thought","tool_calls":[{"id":"c","type":"function","function":{"name":"Read","arguments":""}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":3}}}`))
	if err != nil || stop != "tool_use" || usage != (Usage{InputTokens: 10, OutputTokens: 2, CacheReadTokens: 3}) || len(msg.Content) != 3 || msg.Content[0].Thinking != "thought" || string(msg.Content[2].Input) != "{}" {
		t.Fatalf("OpenAI response = %#v, %q, %#v, %v", msg, stop, usage, err)
	}
	evs, finish, streamed, hasUsage := parseOpenAIFrame(`{"choices":[{"delta":{"content":"x","reasoning_text":"r","tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"Read","arguments":"{"}}]},"finish_reason":"length"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, map[int]bool{})
	if len(evs) != 4 || evs[0].Type != SEThinkingDelta || evs[1].Type != SETextDelta || evs[2].Type != SEToolUseStart || evs[3].Type != SEToolInputJSON || finish != "max_tokens" || !hasUsage || streamed.OutputTokens != 2 {
		t.Fatalf("OpenAI frame = %#v %q %#v %v", evs, finish, streamed, hasUsage)
	}
}

func TestAnthropicAndResponsesParsers(t *testing.T) {
	msg, stop, usage, err := parseAnthropicResponse([]byte(`{"content":[{"type":"thinking","thinking":"plan","signature":"sig"},{"type":"text","text":"answer"},{"type":"tool_use","id":"c","name":"Read","input":{"path":"x"}}],"stop_reason":"tool_use","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":4,"output_tokens":5}}`))
	if err != nil || stop != "tool_use" || usage != (Usage{InputTokens: 9, OutputTokens: 5, CacheReadTokens: 3, CacheWriteTokens: 4}) || len(msg.Content) != 3 || msg.Content[0].Signature != "sig" {
		t.Fatalf("Anthropic response = %#v %q %#v %v", msg, stop, usage, err)
	}
	filtered := filterThinkingBlocks([]Message{{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "only"}}}, UserText("one"), UserText("two")}, false)
	if len(filtered) != 2 || len(mergeAdjacentSameRole(filtered)) != 1 || mergeAdjacentSameRole(filtered)[0].Text() != "onetwo" {
		t.Fatalf("Anthropic history filtering = %#v", filtered)
	}
	ev, ok, err := parseAnthropicFrame(`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"output_tokens":2}}`)
	if err != nil || !ok || ev.Type != SEMessageDelta || ev.Usage != (Usage{OutputTokens: 2}) {
		t.Fatalf("Anthropic frame = %#v %v %v", ev, ok, err)
	}

	input := toResponsesInput([]Message{{Role: RoleUser, Content: []ContentBlock{TextBlock("before"), {Type: BlockToolUse, ID: "c", Name: "Read", Input: []byte(`{"x":1}`)}, TextBlock("after")}}})
	if len(input) != 3 || input[0].Content != "before" || input[1].Type != "function_call" || input[2].Content != "after" {
		t.Fatalf("Responses input = %#v", input)
	}
	ev, ok, err = parseResponsesFrame("", `{"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":4,"input_tokens_details":{"cached_tokens":1}}}}`)
	if err != nil || !ok || ev.StopReason != "max_tokens" || ev.Usage != (Usage{InputTokens: 3, OutputTokens: 4, CacheReadTokens: 1}) {
		t.Fatalf("Responses frame = %#v %v %v", ev, ok, err)
	}
}

func TestAnthropicRequestConstruction(t *testing.T) {
	p := &anthropicProvider{cfg: Config{Model: "claude", ThinkingType: "enabled", ReasoningEffort: "high"}}
	body, err := p.buildBody(CompletionRequest{
		System:          []string{" static ", "dynamic"},
		DynamicBoundary: 1,
		Messages: []Message{
			{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "plan", Signature: "sig"}}},
			UserText("one"), UserText("two"),
		},
		MaxTokens: 0,
		Stop:      []string{"stop"},
		Tools:     []ToolSchema{{Name: "Read", Description: "read", InputSchema: map[string]any{"type": "object"}}},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var got anthropicReq
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "claude" || got.MaxTokens != 8192 || !got.Stream || len(got.System) != 2 || got.System[0].Text != "static" || got.System[0].CacheControl["type"] != "ephemeral" || len(got.Messages) != 2 || got.Messages[1].Text() != "onetwo" || got.Thinking == nil || got.OutputConfig == nil || len(got.Tools) != 1 {
		t.Fatalf("Anthropic body = %#v", got)
	}
	body, err = p.buildBody(CompletionRequest{System: []string{"all"}, DynamicBoundary: 9, Messages: []Message{{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "drop"}}}}, Thinking: "disabled"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Thinking == nil || got.Thinking.Type != "disabled" || len(got.Messages) != 0 || len(got.System) != 1 || got.System[0].CacheControl["type"] != "ephemeral" {
		t.Fatalf("disabled-thinking body = %#v", got)
	}
}

func TestDoStreamRetriesOnlyTransientFailures(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Method != http.MethodPost || r.Header.Get("x-test") != "yes" {
			t.Errorf("request = %s, header=%q", r.Method, r.Header.Get("x-test"))
		}
		if attempts == 1 {
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	cfg := Config{HTTPClient: server.Client(), MaxRetries: 1, RetryInterval: time.Nanosecond}
	resp, err := doStream(t.Context(), cfg, server.URL, []byte("body"), func(r *http.Request) { r.Header.Set("x-test", "yes") }, "test")
	if err != nil || attempts != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("retry response = %#v, attempts=%d, err=%v", resp, attempts, err)
	}
	resp.Body.Close()

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "bad", http.StatusBadRequest) }))
	defer bad.Close()
	_, err = doStream(t.Context(), Config{HTTPClient: bad.Client(), MaxRetries: 3}, bad.URL, nil, func(*http.Request) {}, "test")
	if err == nil || !strings.Contains(err.Error(), "status 400: bad") {
		t.Fatalf("non-retryable error = %v", err)
	}
}

func TestRateLimiterReservationAndCancellation(t *testing.T) {
	if newRateLimiter(RateLimit{}) != nil {
		t.Fatal("unlimited limiter should be nil")
	}
	b := newBucket(10, 1)
	if got := b.reserve(); got != 0 {
		t.Fatalf("first reservation = %v", got)
	}
	if got := b.reserve(); got <= 0 || got > 110*time.Millisecond {
		t.Fatalf("second reservation = %v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&rateLimiter{sec: newBucket(1, 0)}).Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait = %v", err)
	}
	var reported []time.Duration
	l := newRateLimiter(RateLimit{PerSecond: 100, Burst: 1, OnWait: func(d time.Duration) { reported = append(reported, d) }})
	if err := l.Wait(t.Context()); err != nil || len(reported) != 1 || reported[0] != 0 {
		t.Fatalf("immediate wait = %v, reports=%v", err, reported)
	}
	p := &countingProvider{}
	if got := RateLimited(p, RateLimit{}); got != p {
		t.Fatal("unlimited wrapper should preserve provider")
	}
	wrapped := RateLimited(p, RateLimit{PerSecond: 1000, Burst: 1})
	for ev, err := range wrapped.Stream(t.Context(), CompletionRequest{}) {
		if err != nil || ev.Text != "ok" {
			t.Fatalf("wrapped stream = %#v, %v", ev, err)
		}
	}
	if msg, _, _, err := wrapped.Complete(t.Context(), CompletionRequest{}); err != nil || msg.Text() != "ok" || p.calls != 2 {
		t.Fatalf("wrapped complete = %#v, calls=%d, err=%v", msg, p.calls, err)
	}
}

func TestResponsesRequestAndNonStreamingResponse(t *testing.T) {
	p := &openaiResponsesProvider{cfg: Config{Model: "responses-model", ReasoningEffort: "high", APIKey: "secret"}}
	body, err := p.buildBody(CompletionRequest{System: []string{"system"}, Messages: []Message{UserText("hi")}, MaxTokens: 17, Thinking: "disabled", Tools: []ToolSchema{{Name: "Read", Description: "read", InputSchema: map[string]any{"type": "object"}}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	var got orReq
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "responses-model" || got.Instructions != "system" || got.MaxOutputTokens != 17 || got.Stream || got.Store || got.Reasoning != nil || len(got.Input) != 1 || len(got.Tools) != 1 {
		t.Fatalf("Responses body = %#v", got)
	}
	request := httptest.NewRequest(http.MethodPost, "http://example.test", nil)
	p.setHeaders(request)
	if request.Header.Get("authorization") != "Bearer secret" || request.Header.Get("content-type") != "application/json" {
		t.Fatalf("Responses headers = %#v", request.Header)
	}
	msg, stop, usage, err := parseResponsesResponse([]byte(`{"output":[{"type":"message","content":[{"type":"output_text","text":"answer"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"summary"}],"content":[{"type":"reasoning_text","text":" detail"}]},{"type":"function_call","call_id":"call","name":"Read","arguments":""}],"usage":{"input_tokens":9,"output_tokens":2,"input_tokens_details":{"cached_tokens":4}}}`))
	if err != nil || stop != "tool_use" || usage != (Usage{InputTokens: 9, OutputTokens: 2, CacheReadTokens: 4}) || len(msg.Content) != 3 || msg.Content[0].Text != "answer" || msg.Content[1].Thinking != "summary detail" || string(msg.Content[2].Input) != "{}" {
		t.Fatalf("Responses response = %#v, %q, %#v, %v", msg, stop, usage, err)
	}
	_, stop, _, err = parseResponsesResponse([]byte(`{"incomplete_details":{"reason":"max_output_tokens"}}`))
	if err != nil || stop != "max_tokens" {
		t.Fatalf("incomplete Responses stop = %q, %v", stop, err)
	}
	if _, _, _, err := parseResponsesResponse([]byte(`{"error":{"message":"denied"}}`)); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("Responses error = %v", err)
	}
}
