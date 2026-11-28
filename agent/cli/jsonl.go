package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"forge/internal/norma/llm"
)

// turnParse is the streaming accumulator for one `codex exec --json` turn.
// It is fed line by line as event semantics land (first thread.started wins
// the anchor; the last agent message is the final answer; usage is kept
// honest: whatever the CLI reports, zero otherwise).
type turnParse struct {
	sawThread        bool
	threadID         string
	text             string
	usage            llm.Usage
	usageSeen        bool
	sawTurnCompleted bool
	declaredErr      string
	lastRun          runResult
}

func newTurnParse() *turnParse {
	return &turnParse{}
}

// Codex JSONL event kinds we act on. Everything else is tolerated-ignored if
// it is valid JSON (field-level tolerance across versions, design record section 11;
// never guessed: an unparseable line is a hard failure class).
const (
	eventThread        = "thread"         // thread.started -> anchor
	eventAgentMessage  = "assistant"      // item.completed agent_message / legacy agent_message
	eventTurnCompleted = "turn_completed" // turn.completed (+usage) / legacy task_complete
	eventTurnFailed    = "turn_failed"    // turn.failed / event error / legacy error
)

type codexEvent struct {
	kind     string
	threadID string
	text     string
	errMsg   string
	usage    llm.Usage
	usageOK  bool
}

// Wire structs for the flat (0.2x) schema and the legacy nested wrapper.
// Fields mirror the observed schemas with tolerance for where the same datum
// appears across versions (item.text vs item.message; error.message vs
// top-level message; *token_count aliases for the usage keys).
type wireEvent struct {
	Type     string     `json:"type"`
	ThreadID string     `json:"thread_id"`
	Item     *wireItem  `json:"item"`
	Usage    *wireUsage `json:"usage"`
	Error    *wireErr   `json:"error"`
	Message  string     `json:"message"`
	Msg      *wireMsg   `json:"msg"`
}

type wireItem struct {
	Type    string          `json:"type"`
	Text    string          `json:"text"`
	Message string          `json:"message"`
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Input   json.RawMessage `json:"input"`
}

type wireUsage struct {
	InputTokens       int `json:"input_tokens"`
	CachedInputTokens int `json:"cached_input_tokens"`
	OutputTokens      int `json:"output_tokens"`
	InputTokenCount   int `json:"input_token_count,omitempty"`
	CachedTokenCount  int `json:"cached_input_token_count,omitempty"`
	OutputTokenCount  int `json:"output_token_count,omitempty"`
}

type wireErr struct {
	Message string `json:"message"`
}

// wireMsg is the legacy schema wrapper: {"msg":{"type":"...", ...}}.
type wireMsg struct {
	Type             string `json:"type"`
	SessionID        string `json:"session_id"`
	Message          string `json:"message"`
	LastAgentMessage string `json:"last_agent_message"`
}

// parseCodexLine converts one JSONL line. Blank lines are skipped upstream;
// invalid JSON is a hard ErrOutputMalformed (section 5.2: stdout JSONL is the only
// consumption path, so anything unparseable is a classifier-visible failure).
func parseCodexLine(line string) (codexEvent, error) {
	var we wireEvent
	if err := json.Unmarshal([]byte(line), &we); err != nil {
		return codexEvent{}, fmt.Errorf("invalid JSONL line: %w", err)
	}
	ev := codexEvent{}
	switch we.Type {
	case "thread.started":
		if we.ThreadID != "" {
			ev.kind = eventThread
			ev.threadID = we.ThreadID
		}
	case "turn.started", "item.started", "item.updated":
		// lifecycle noise; nothing to act on (updated may carry partial text
		// but the completed item is authoritative)
	case "item.completed":
		if it := we.Item; it != nil {
			switch it.Type {
			case "agent_message", "assistant_message":
				text := it.Text
				if text == "" {
					text = it.Message
				}
				if text != "" {
					ev.kind = eventAgentMessage
					ev.text = text
				}
			case "turn":
				// some versions finalize the turn as an item; treat usage on
				// it like turn.completed when present
				if u, ok := parseUsage(we.Usage); ok {
					ev.kind = eventTurnCompleted
					ev.usage = u
					ev.usageOK = true
				}
			}
		}
	case "turn.completed":
		if u, ok := parseUsage(we.Usage); ok {
			ev.kind = eventTurnCompleted
			ev.usage = u
			ev.usageOK = true
		} else {
			// completed without a usage object: honest zero
			ev.kind = eventTurnCompleted
		}
	case "turn.failed":
		msg := ""
		if we.Error != nil {
			msg = we.Error.Message
		}
		if msg == "" {
			msg = we.Message
		}
		ev.kind = eventTurnFailed
		ev.errMsg = msg
	case "error":
		msg := we.Message
		if msg == "" && we.Error != nil {
			msg = we.Error.Message
		}
		ev.kind = eventTurnFailed
		ev.errMsg = msg
	default:
		if we.Msg != nil {
			return parseLegacyMsg(we.Msg), nil
		}
		// unknown but valid JSON type -- tolerated (section 11)
	}
	return ev, nil
}

// parseLegacyMsg covers the pre-flat schema {"msg":{"type":...}} family.
func parseLegacyMsg(m *wireMsg) codexEvent {
	switch m.Type {
	case "session_configured":
		if m.SessionID != "" {
			return codexEvent{kind: eventThread, threadID: m.SessionID}
		}
	case "agent_message":
		if m.Message != "" {
			return codexEvent{kind: eventAgentMessage, text: m.Message}
		}
	case "task_complete":
		ev := codexEvent{kind: eventTurnCompleted}
		if m.LastAgentMessage != "" {
			ev.text = m.LastAgentMessage
		}
		return ev
	case "error":
		return codexEvent{kind: eventTurnFailed, errMsg: m.Message}
	}
	return codexEvent{}
}

func (u *wireUsage) llm() llm.Usage {
	in, out, cached := u.InputTokens, u.OutputTokens, u.CachedInputTokens
	if in == 0 {
		in = u.InputTokenCount
	}
	if out == 0 {
		out = u.OutputTokenCount
	}
	if cached == 0 {
		cached = u.CachedTokenCount
	}
	return llm.Usage{InputTokens: in, OutputTokens: out, CacheReadTokens: cached}
}

func parseUsage(u *wireUsage) (llm.Usage, bool) {
	if u == nil {
		return llm.Usage{}, false
	}
	return u.llm(), true
}

// feed processes one stdout line into the accumulator. thread.started wins
// immediately -- the anchor must persist before the turn ends so an
// interrupted process still leaves a resumable record (section 5.2). The last
// agent message wins (multi-item turns collapse to the final answer).
func (t *turnParse) feed(line string, adopt func(threadID string)) error {
	ev, err := parseCodexLine(line)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOutputMalformed, err)
	}
	switch ev.kind {
	case eventThread:
		if ev.threadID != "" {
			t.sawThread = true
			t.threadID = ev.threadID
			if adopt != nil {
				adopt(ev.threadID)
			}
		}
	case eventAgentMessage:
		t.text = ev.text
	case eventTurnCompleted:
		t.sawTurnCompleted = true
		if ev.usageOK {
			t.usage = ev.usage
			t.usageSeen = true
		}
		if ev.text != "" {
			t.text = ev.text
		}
	case eventTurnFailed:
		if ev.errMsg != "" {
			t.declaredErr = ev.errMsg
		}
	}
	return nil
}

func trimExcerpt(s string) string {
	s = strings.TrimSpace(s)
	const max = 300
	if len(s) > max {
		return s[:max]
	}
	return s
}
