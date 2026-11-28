package server

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestChatMentionErrorsLocalized guards F3b chat_mentions.go: every user-facing

// wire token labels (chatMentionPattern.chatMentionKinds), the agent-input
// snapshot header, and the truncation markers fed into that snapshot stay in the
// original language by design and are intentionally not checked here.
func TestChatMentionErrorsLocalized(t *testing.T) {
	// Fixed user-facing literals.
	for label, msg := range map[string]string{
		"badID":       errChatMentionBadID,
		"tooMany":     errChatMentionTooMany,
		"badSearch":   errChatMentionBadSearch,
		"dataUnavail": errChatMentionDataUnavail,
		"tooLarge":    errChatMentionTooLarge,
	} {
		assertEnglishOutput(t, label, msg)
	}

	// parseChatMentions -- a non-positive id inside a valid wire token.
	if _, err := parseChatMentions("@[\u6F0F\u6D1E#0]"); err == nil {
		t.Fatal("\uC798\uBABB\uB41C \uC778\uC6A9 ID \uAC00 \uD1B5\uACFC\uD574\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "parse.badID", err.Error())
	}

	// parseChatMentions -- exceeding the per-message mention cap (11 distinct ids).
	var b strings.Builder
	for i := 1; i <= 11; i++ {
		fmt.Fprintf(&b, "@[\u6F0F\u6D1E#%d] ", i)
	}
	if _, err := parseChatMentions(b.String()); err == nil {
		t.Fatal("\uC778\uC6A9 \uC0C1\uD55C \uCD08\uACFC\uAC00 \uD1B5\uACFC\uD574\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "parse.tooMany", err.Error())
	}

	// composeChatMentionMessage -- a mention is present but the database is nil.
	if _, err := composeChatMentionMessage(nil, "@[\u6F0F\u6D1E#1]"); err == nil {
		t.Fatal("DB \uC5C6\uC774 \uC778\uC6A9 \uD574\uC11D\uC774 \uD1B5\uACFC\uD574\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "compose.dataUnavail", err.Error())
	}

	// searchChatMentions -- invalid kind and over-long query are rejected before
	// the database handle is touched, so &Server{} is enough to reach the branch.
	for _, q := range []string{"kind=unsupported", "q=" + url.QueryEscape(strings.Repeat("\u5B57", 201))} {
		w := httptest.NewRecorder()
		(&Server{}).searchChatMentions(w, httptest.NewRequest("GET", "/api/chat/mentions?"+q, nil))
		if w.Code != 400 {
			t.Fatalf("\uAC80\uC99D \uC2E4\uD328(400)\uB97C \uAE30\uB300\uD588\uC73C\uB098 %d \uAC00 \uBC18\uD658\uB418\uC5C8\uC2B5\uB2C8\uB2E4 (%s)", w.Code, q)
		}
		assertEnglishOutput(t, "search."+q, decodeErrorField(t, w.Body.Bytes()))
	}

	// The display label map mirrors the UI mention kinds, and the not-found
	// template resolves to a fully English message for a known kind.
	for _, kind := range []string{"finding", "asset", "company", "endpoint", "ip", "app", "root_domain", "subdomain", "service"} {
		if chatMentionKindLabel(kind) == "" {
			t.Fatalf("\uC885\uB958 \uB77C\uBCA8\uC774 \uB204\uB77D\uB418\uC5C8\uC2B5\uB2C8\uB2E4: %s", kind)
		}
	}
	assertEnglishOutput(t, "notFound", fmt.Sprintf(errChatMentionNotFoundFmt, chatMentionKindLabel("finding"), 7))
}
