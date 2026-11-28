package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"forge/internal/norma/llm"
)

// ThreadStore persists CLI thread anchors keyed by (profile, session). It is
// satisfied by *db.DB (SaveCLIThread / CLIThread) exactly -- the adapter stays
// free of the db package, the server wires the concrete store in.
type ThreadStore interface {
	SaveCLIThread(profileID int64, sessionKey, threadID string) error
	CLIThread(profileID int64, sessionKey string) (threadID string, ok bool, err error)
}

// sessionState is the single-layer projection record per session key
// (design record section 6): the thread id plus the exact context FORGE last fed
// through a fresh projection. Resume is allowed only against this record --
// never against the CLI's internal thread history, which is a second layer
// we do not trust.
type sessionState struct {
	sessionID string
	threadID  string
	system    string
	msgs      []llm.Message
}

// stateFor resolves the persistent session record for one session key.
// An empty key means the caller runs outside any tracked session
// (e.g. one-shot tests/utilities): the state stays ephemeral -- every call
// is a fresh full projection and nothing is anchored. Sharing one global
// key would couple unrelated turns, so empty keys never map to shared state.
func (p *Codex) stateFor(sid string) *sessionState {
	if sid == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if st, ok := p.sessions[sid]; ok {
		return st
	}
	st := &sessionState{sessionID: sid}
	// Hydrate from the DB store once per session: a restart leaves the
	// in-memory cache empty but the anchor row alive. A hydrated record has
	// no baseline message list, so the first turn is a fresh projection
	// that relearns the baseline; from turn two resume becomes decidable.
	if p.opts.Threads != nil && p.opts.ProfileID != 0 {
		if tid, ok, err := p.opts.Threads.CLIThread(p.opts.ProfileID, sid); err == nil && ok {
			st.threadID = tid
		}
		// Persistence read failure -> memory-only for this session; the next
		// run re-anchors on thread.started.
	}
	p.sessions[sid] = st
	return st
}

// commitState replaces the record with the context this turn fed. Called
// under p.mu (single-writer streams); assignment is total, not a diff.
func (p *Codex) commitState(state *sessionState, tp *turnParse, sys string, msgs []llm.Message) {
	if state == nil || tp == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if tp.threadID != "" {
		state.threadID = tp.threadID
	}
	state.system = sys
	state.msgs = msgs
}

func canResume(state *sessionState, sys string, msgs []llm.Message) bool {
	if state == nil || state.threadID == "" || state.msgs == nil {
		return false
	}
	if state.system != sys {
		return false
	}
	if len(msgs) != len(state.msgs)+1 {
		return false
	}
	for i := range state.msgs {
		if !messageEqual(state.msgs[i], msgs[i]) {
			return false
		}
	}
	return true
}

// buildPrompt renders the prompt for one attempt and decides the mode:
// resume ships only the delta message; fresh ships the full projection.
// The decision is deterministic from the stored record (design record section 6).
func buildPrompt(state *sessionState, sys string, msgs []llm.Message, maxPrompt int) (prompt string, resumeMode bool, err error) {
	if canResume(state, sys, msgs) && len(msgs) > 0 {
		if p := projectMessage(msgs[len(msgs)-1]); p != "" {
			if len(p) > maxPrompt {
				return "", false, fmt.Errorf("%w: prompt exceeds %d bytes", ErrOverflow, maxPrompt)
			}
			return p, true, nil
		}
		// Degenerate delta (empty projection) -- fall through to fresh full
		// projection instead of feeding nothing to the CLI.
	}
	prompt, _ = freshPrompt(sys, msgs)
	if len(prompt) > maxPrompt {
		return "", false, fmt.Errorf("%w: prompt exceeds %d bytes", ErrOverflow, maxPrompt)
	}
	return prompt, false, nil
}

func freshPrompt(sys string, msgs []llm.Message) (string, int) {
	var b strings.Builder
	if sys != "" {
		b.WriteString(sys)
	}
	parts := 0
	for _, m := range msgs {
		p := projectMessage(m)
		if p == "" {
			continue
		}
		parts++
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(p)
	}
	return b.String(), parts
}

// projectMessage renders one message deterministically. Text blocks are kept
// verbatim; tool blocks are rendered as fenced markers because CLI model
// calls are text-only; thinking blocks are skipped (single-layer context
// principle: the CLI thread needs the conversational record, not FORGE's
// internal reasoning replay). Unknown blocks fall back to their JSON form so
// the projection stays injective -- two different histories never collide.
func projectMessage(m llm.Message) string {
	var parts []string
	for _, blk := range m.Content {
		switch blk.Type {
		case llm.BlockText:
			if strings.TrimSpace(blk.Text) != "" {
				parts = append(parts, blk.Text)
			}
		case llm.BlockToolUse:
			input := string(blk.Input)
			if strings.TrimSpace(unquoteNull(input)) == "" {
				input = "{}"
			}
			parts = append(parts, fmt.Sprintf("[tool_use %s %s]", blk.Name, input))
		case llm.BlockToolResult:
			var inner []string
			for _, c := range blk.Content {
				if c.Type == llm.BlockText && strings.TrimSpace(c.Text) != "" {
					inner = append(inner, c.Text)
				}
			}
			text := strings.Join(inner, "\n")
			if strings.TrimSpace(text) == "" {
				text = "(empty result)"
			}
			if blk.IsError {
				text = "(tool error)\n" + text
			}
			parts = append(parts, fmt.Sprintf("[tool_result %s]\n%s", blk.ToolUseID, text))
		case llm.BlockThinking:
			// intentionally skipped: reasoning replay is an internal layer
		default:
			raw, err := json.Marshal(blk)
			if err != nil {
				continue
			}
			parts = append(parts, fmt.Sprintf("[block %s]", raw))
		}
	}
	return strings.Join(parts, "\n\n")
}

func unquoteNull(s string) string {
	if s == "null" {
		return ""
	}
	return s
}

// messageEqual is a deep, deterministic equality over the norma message
// union. RawMessage compares byte-wise (always compact on the wire path).
func messageEqual(a, b llm.Message) bool {
	if a.Role != b.Role || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !blockEqual(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func blockEqual(a, b llm.ContentBlock) bool {
	if a.Type != b.Type ||
		a.Text != b.Text ||
		a.Thinking != b.Thinking ||
		a.Signature != b.Signature ||
		a.ID != b.ID ||
		a.Name != b.Name ||
		a.ToolUseID != b.ToolUseID ||
		a.IsError != b.IsError {
		return false
	}
	if !bytes.Equal(a.Input, b.Input) {
		return false
	}
	if len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !blockEqual(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

// isResumeMiss recognizes the resume-target-not-found failure so the caller
// can downgrade to a fresh projection exactly once. Signatures are matched
// against our own classification evidence only (stderr tail + declared CLI
// error message) -- never against arbitrary model text.
func isResumeMiss(rr runResult, tp *turnParse) bool {
	if rr.exitErr == nil {
		return false
	}
	evidence := strings.ToLower(trimExcerpt(rr.stderrTail) + "\n" + trimExcerpt(tp.declaredErr))
	return containsAny(evidence, "not found", "no thread", "no session")
}
