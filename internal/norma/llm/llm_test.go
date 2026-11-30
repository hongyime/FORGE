package llm

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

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
