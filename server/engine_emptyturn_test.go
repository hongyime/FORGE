package server

import (
	"context"
	"sync/atomic"
	"testing"

	"forge/internal/norma/llm"
)

func assistantThinking(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: text, Signature: "sig"},
	}}
}

func TestIsThinkingOnlyTurn(t *testing.T) {
	toolUse := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "\u5148\u626B\u7AEF\u53E3"},
		{Type: llm.BlockToolUse, ID: "t1", Name: "run_nuclei"},
	}}
	cases := []struct {
		name string
		msgs []llm.Message
		want bool
	}{
		{"\u4EC5\u601D\u8003", []llm.Message{llm.UserText("\u5F00\u59CB"), assistantThinking("\u60F3\u60F3")}, true},
		{"\u601D\u8003+\u5DE5\u5177", []llm.Message{llm.UserText("\u5F00\u59CB"), toolUse}, false},
		{"\u601D\u8003+\u6B63\u6587", []llm.Message{assistantThinking("\u60F3\u60F3"), {
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("\u7ED3\u8BBA")},
		}}, false},
		{"\u6B63\u6587\u53EA\u6709\u7A7A\u767D\u5B57\u7B26", []llm.Message{{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("  \n ")},
		}}, true},
		{"\u5B8C\u5168\u7A7A\u7684 assistant \u56DE\u5408", []llm.Message{{Role: llm.RoleAssistant}}, true},

		{"\u6700\u540E\u4E00\u6761\u662F\u5DE5\u5177\u7ED3\u679C", []llm.Message{toolUse, {
			Role:    llm.RoleUser,
			Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "t1"}},
		}}, false},
		{"\u6CA1\u6709 assistant \u6D88\u606F", []llm.Message{llm.UserText("\u5F00\u59CB")}, false},
		{"\u7A7A\u5386\u53F2", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isThinkingOnlyTurn(c.msgs); got != c.want {
				t.Fatalf("isThinkingOnlyTurn = %v, want %v", got, c.want)
			}
		})
	}
}

type fakeHooks struct {
	prevent  bool
	blocking []string
	msg      string
}

func (f fakeHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (f fakeHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (f fakeHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return f.prevent, f.blocking, f.msg
}

func TestSteerHooksStopNudgesEmptyTurn(t *testing.T) {
	empty := []llm.Message{assistantThinking("\u6211\u5E94\u8BE5\u5148\u679A\u4E3E\u5B50\u57DF\u540D")}

	t.Run("\u7A7A\u8F6C\u56DE\u5408\u6CE8\u5165\u7EED\u8DD1\u6307\u4EE4", func(t *testing.T) {
		h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges, label: "worker-1 . #1"}
		prevent, blocking, _ := h.Stop(context.Background(), empty)
		if prevent {
			t.Fatal("\u7A7A\u8F6C\u56DE\u5408\u4E0D\u5E94\u786C\u505C")
		}
		if len(blocking) != 1 || blocking[0] != emptyTurnNudge {
			t.Fatalf("blocking = %v, want [emptyTurnNudge]", blocking)
		}
	})

	t.Run("\u6709\u6B63\u6587\u6216\u5DE5\u5177\u65F6\u4E0D\u4ECB\u5165", func(t *testing.T) {
		h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
		normal := []llm.Message{{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("\u5DF2\u5B8C\u6210\u626B\u63CF,\u672A\u53D1\u73B0\u5F00\u653E\u7AEF\u53E3")},
		}}
		if _, blocking, _ := h.Stop(context.Background(), normal); blocking != nil {
			t.Fatalf("\u6B63\u5E38\u6536\u573A\u88AB\u8BEF\u5224\u4E3A\u7A7A\u8F6C: %v", blocking)
		}
		if n := h.nudges.Load(); n != 0 {
			t.Fatalf("\u672A\u4ECB\u5165\u65F6\u4E0D\u5E94\u8BA1\u6570, got %d", n)
		}
	})

	t.Run("\u8FBE\u5230\u4E0A\u9650\u540E\u653E\u884C\u6536\u573A", func(t *testing.T) {
		const limit = 5 // \u7528\u6237\u628A\u300C\u7A7A\u54CD\u5E94\u91CD\u8BD5\u6B21\u6570\u300D\u914D\u6210 5
		h := steerHooks{nudges: &atomic.Int64{}, limit: limit}
		for i := 1; i <= limit; i++ {
			if _, blocking, _ := h.Stop(context.Background(), empty); len(blocking) != 1 {
				t.Fatalf("\u7B2C %d \u6B21\u5E94\u4ECD\u5728\u914D\u989D\u5185, blocking = %v", i, blocking)
			}
		}
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("\u8D85\u51FA\u4E0A\u9650\u4ECD\u5728\u6CE8\u5165: %v", blocking)
		}
	})

	t.Run("\u914D\u7F6E\u5173\u95ED\u65F6\u4E0D\u4ECB\u5165", func(t *testing.T) {
		h := steerHooks{nudges: &atomic.Int64{}, limit: 0}
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("\u5DF2\u5173\u95ED\u4ECD\u5728\u6CE8\u5165: %v", blocking)
		}
	})

	t.Run("inner \u51B3\u5B9A\u786C\u505C\u65F6\u4E0D\u53E0\u52A0", func(t *testing.T) {
		h := steerHooks{inner: fakeHooks{prevent: true, msg: "guard \u62D2\u7EDD\u6536\u573A"}, nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
		prevent, blocking, msg := h.Stop(context.Background(), empty)
		if !prevent || msg != "guard \u62D2\u7EDD\u6536\u573A" || blocking != nil {
			t.Fatalf("inner \u7684\u786C\u505C\u88AB\u6539\u5199: prevent=%v blocking=%v msg=%q", prevent, blocking, msg)
		}
		if n := h.nudges.Load(); n != 0 {
			t.Fatalf("\u8BA9\u4F4D\u7ED9 inner \u65F6\u4E0D\u5E94\u6D88\u8017\u914D\u989D, got %d", n)
		}
	})

	t.Run("inner \u5DF2\u8981\u7EED\u8DD1\u65F6\u4E0D\u53E0\u52A0", func(t *testing.T) {
		h := steerHooks{inner: fakeHooks{blocking: []string{"guard \u7684\u7EED\u8DD1\u7406\u7531"}}, nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
		_, blocking, _ := h.Stop(context.Background(), empty)
		if len(blocking) != 1 || blocking[0] != "guard \u7684\u7EED\u8DD1\u7406\u7531" {
			t.Fatalf("inner \u7684\u7EED\u8DD1\u6D88\u606F\u88AB\u6539\u5199: %v", blocking)
		}
	})

	t.Run("\u672A\u88C5\u8BA1\u6570\u5668\u65F6\u884C\u4E3A\u4E0D\u53D8", func(t *testing.T) {
		h := steerHooks{limit: defaultEmptyTurnNudges} // \u4F8B\u5982\u672A\u6765\u5176\u4ED6\u8C03\u7528\u70B9\u5FD8\u4E86\u4F20 nudges
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("\u65E0\u8BA1\u6570\u5668\u65F6\u4E0D\u5E94\u6CE8\u5165: %v", blocking)
		}
	})
}
