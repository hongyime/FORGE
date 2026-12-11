package compaction

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"forge/internal/norma/llm"
)

func TestCompactorConfigAndThresholds(t *testing.T) {
	c := New(Config{}, nil)
	if c.cfg.ContextWindow != 200000 {
		t.Errorf("ContextWindow default = %d, want 200000", c.cfg.ContextWindow)
	}
	if c.cfg.MaxOutputTokens != 8000 {
		t.Errorf("MaxOutputTokens default = %d, want 8000", c.cfg.MaxOutputTokens)
	}
	if c.cfg.KeepRecent != 8 {
		t.Errorf("KeepRecent default = %d, want 8", c.cfg.KeepRecent)
	}

	if r := c.reservedForSummary(); r != 8000 {
		t.Errorf("reservedForSummary = %d, want 8000", r)
	}
	if ew := c.effectiveWindow(); ew != 192000 {
		t.Errorf("effectiveWindow = %d, want 192000", ew)
	}
	if b := c.buffer(); b != 13000 {
		t.Errorf("buffer for 192k = %d, want 13000", b)
	}

	// Buffer tiers
	cLarge := New(Config{ContextWindow: 1000000, MaxOutputTokens: 20000}, nil)
	if b := cLarge.buffer(); b != 50000 {
		t.Errorf("buffer for 1M = %d, want 50000", b)
	}
	cMedium := New(Config{ContextWindow: 500000, MaxOutputTokens: 20000}, nil)
	if b := cMedium.buffer(); b != 30000 {
		t.Errorf("buffer for 500k = %d, want 30000", b)
	}

	if mt := c.microThreshold(); mt != 192000*6/10 {
		t.Errorf("microThreshold = %d, want %d", mt, 192000*6/10)
	}
	if at := c.autoThreshold(); at != 192000-13000 {
		t.Errorf("autoThreshold = %d, want %d", at, 192000-13000)
	}
}

func TestEstimateTokens(t *testing.T) {
	msgs := []llm.Message{
		{
			Role: llm.RoleUser,
			Content: []llm.ContentBlock{
				llm.TextBlock("12345678"), // 8 chars -> 2 tokens
			},
		},
		{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "1234"},                           // 4 chars -> 1 token
				{Type: llm.BlockToolUse, Name: "Bash", Input: []byte(`{"cmd":"ls"}`)}, // 4 + 12 = 16 chars -> 4 tokens
			},
		},
		{
			Role: llm.RoleUser,
			Content: []llm.ContentBlock{
				llm.ToolResultText("call_1", "12345678", false), // 8 chars -> 2 tokens
			},
		},
	}

	est := EstimateTokens(msgs)
	// Total chars = 8 + 4 + 16 + 8 = 36. 36 / 4 = 9 tokens.
	if est != 9 {
		t.Fatalf("EstimateTokens = %d, want 9", est)
	}
}

func TestIsOverflow(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("connection reset"), false},
		{errors.New("prompt is too long"), true},
		{errors.New("context length exceeded"), true},
		{errors.New("maximum context reached"), true},
		{errors.New("status 413: request entity too large"), true},
		{errors.New("context_length_exceeded"), true},
	}
	c := New(Config{}, nil)
	for _, tc := range cases {
		if got := IsOverflow(tc.err); got != tc.want {
			t.Errorf("IsOverflow(%v) = %v, want %v", tc.err, got, tc.want)
		}
		if got := c.IsOverflow(tc.err); got != tc.want {
			t.Errorf("Compactor.IsOverflow(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestMicroCompact(t *testing.T) {
	c := New(Config{ContextWindow: 200000}, nil)

	// Build 7 compactable tool calls and results
	var msgs []llm.Message
	for i := 1; i <= 7; i++ {
		id := fmt.Sprintf("call_%d", i)
		msgs = append(msgs,
			llm.Message{
				Role: llm.RoleAssistant,
				Content: []llm.ContentBlock{
					{Type: llm.BlockToolUse, ID: id, Name: "Read", Input: []byte(`{"path":"file.txt"}`)},
				},
			},
			llm.Message{
				Role: llm.RoleUser,
				Content: []llm.ContentBlock{
					llm.ToolResultText(id, fmt.Sprintf("content of file %d: lots of text", i), false),
				},
			},
		)
	}

	out, changed := c.microCompact(msgs)
	if !changed {
		t.Fatalf("expected microCompact to change history for 7 tool results")
	}

	// 7 tool calls, keepRecent = 5 -> first 2 should be cleared, last 5 intact
	for i := 1; i <= 2; i++ {
		resMsg := out[i*2-1]
		block := resMsg.Content[0]
		if len(block.Content) != 1 || block.Content[0].Text != microClearedMessage {
			t.Fatalf("expected call_%d to be cleared, got %+v", i, block.Content)
		}
	}
	for i := 3; i <= 7; i++ {
		resMsg := out[i*2-1]
		block := resMsg.Content[0]
		if len(block.Content) == 1 && block.Content[0].Text == microClearedMessage {
			t.Fatalf("expected call_%d to NOT be cleared, was cleared", i)
		}
	}
}

func TestAutoCompactAndReactive(t *testing.T) {
	ctx := context.Background()
	summarized := false
	mockSummary := "SUMMARY OF PRIOR TURNS"
	summarizer := func(ctx context.Context, msgs []llm.Message) (string, error) {
		summarized = true
		return mockSummary, nil
	}

	// Small context window so AutoCompact triggers
	c := New(Config{ContextWindow: 50, MaxOutputTokens: 10, KeepRecent: 2}, summarizer)

	var msgs []llm.Message
	for i := 1; i <= 6; i++ {
		msgs = append(msgs, llm.Message{
			Role:    llm.RoleUser,
			Content: []llm.ContentBlock{llm.TextBlock(fmt.Sprintf("User message turn %d with extra padding words to increase length", i))},
		})
	}

	// Test Pre: should trigger autoCompact because length exceeds threshold
	out := c.Pre(ctx, msgs, 0)
	if !summarized {
		t.Fatalf("expected AutoCompact to run during Pre()")
	}
	if len(out) == 0 {
		t.Fatalf("expected non-empty messages after Pre()")
	}

	// Test Reactive
	summarized = false
	cReactive := New(Config{ContextWindow: 1000, MaxOutputTokens: 100, KeepRecent: 2}, summarizer)
	reactiveOut, shrank := cReactive.Reactive(ctx, msgs)
	if !summarized {
		t.Fatalf("expected Reactive() to call summarizer")
	}
	if !shrank {
		t.Fatalf("expected Reactive() to report shrank=true")
	}
	if len(reactiveOut) == 0 {
		t.Fatalf("expected non-empty messages after Reactive()")
	}
}
