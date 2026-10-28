package intercept

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// hasHangul reports whether s contains any Hangul syllable.
func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			return true
		}
	}
	return false
}

// hasHan reports whether s contains any CJK Han ideograph.
func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// assertKorean fails if s lacks Hangul or still carries Han ideographs. Used only
// by the tests that pin the Korean locale explicitly (FORGE_LANG=ko).
func assertKorean(t *testing.T, label, s string) {
	t.Helper()
	if !hasHangul(s) {
		t.Errorf("%s: 한글이 없습니다: %q", label, s)
	}
	if hasHan(s) {
		t.Errorf("%s: 한자가 남아 있습니다: %q", label, s)
	}
}

// assertEnglishDefault fails if s still carries Korean or Chinese, or has no ASCII
// letters. Every intercept message renders in the product default language
// (English) when nothing is configured, so a revert to Korean/Chinese trips this.
func assertEnglishDefault(t *testing.T, label, s string) {
	t.Helper()
	if s == "" {
		t.Errorf("%s: empty message", label)
		return
	}
	if hasHangul(s) {
		t.Errorf("%s: Korean remains at the English default: %q", label, s)
	}
	if hasHan(s) {
		t.Errorf("%s: Chinese Han remains: %q", label, s)
	}
	hasLatin := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLatin = true
		}
	}
	if !hasLatin {
		t.Errorf("%s: no Latin text: %q", label, s)
	}
}

// TestInterceptMessagesLocalized pins the user-facing judge/approval messages to
// English, the product default. These surface in the approval record reason, the
// activity stream, and the 409 response for an already-decided request.
func TestInterceptMessagesLocalized(t *testing.T) {
	for _, c := range []struct{ name, s string }{
		{"msgReviewContextIncomplete", msgReviewContextIncomplete},
		{"msgModelApprovalFailed", msgModelApprovalFailed},
		{"msgModelOutputUnparsable", msgModelOutputUnparsable},
		{"reasonWorkCanceled", reasonWorkCanceled},
		{"reasonWorkCanceledPreExec", reasonWorkCanceledPreExec},
		{"reasonApprovalTimeout", reasonApprovalTimeout},
		{"reasonManualDeny", reasonManualDeny},
		{"reasonManualAllow", reasonManualAllow},
		{"ErrAlreadyDecided", ErrAlreadyDecided.Error()},
	} {
		assertEnglishDefault(t, c.name, c.s)
	}
}

// TestJudgeActionLabelLocalized checks the three judge verdict labels follow the
// active output language: English out of the box, and the Korean glossary terms
// (허용 / 차단 / 확인 요청) when Korean is selected explicitly. An unknown action
// still passes through untranslated.
func TestJudgeActionLabelLocalized(t *testing.T) {
	for _, action := range []string{"allow", "deny", "ask"} {
		got := judgeActionLabel(action)
		assertEnglishDefault(t, "judgeActionLabel("+action+")", got)
		if got != action {
			t.Errorf("judgeActionLabel(%s) = %q, want the English enum label", action, got)
		}
	}

	// The Korean locale must still work; pin it for this test only.
	t.Setenv("FORGE_LANG", "ko")
	for _, action := range []string{"allow", "deny", "ask"} {
		assertKorean(t, "judgeActionLabel(ko:"+action+")", judgeActionLabel(action))
	}

	t.Setenv("FORGE_LANG", "")
	if got := judgeActionLabel("weird"); got != "weird" {
		t.Errorf("judgeActionLabel(weird) = %q, want passthrough", got)
	}
}

// TestDefaultMessageLocalized checks the rule-derived deny/ask messages are English
// and still embed the rule name, while allow stays empty.
func TestDefaultMessageLocalized(t *testing.T) {
	for _, action := range []string{"deny", "ask"} {
		msg := defaultMessage(action, "R1")
		assertEnglishDefault(t, "defaultMessage("+action+")", msg)
		if !strings.Contains(msg, "R1") {
			t.Errorf("defaultMessage(%s) dropped rule name: %q", action, msg)
		}
	}
	if got := defaultMessage("allow", "R1"); got != "" {
		t.Errorf("defaultMessage(allow) = %q, want empty", got)
	}
}

// TestToolApprovalSummaryLocalized checks the activity summary is English and stays
// parseable by transcript.tsx, which extracts the pending id via /\(#(\d+)\)/ and
// the tool name from the "tool X (#N)" shape.
func TestToolApprovalSummaryLocalized(t *testing.T) {
	s := fmt.Sprintf(msgToolApprovalRequestFmt, "Bash", 42)
	assertEnglishDefault(t, "msgToolApprovalRequestFmt", s)
	if !strings.Contains(s, "(#42)") {
		t.Errorf("summary lost the (#N) marker (transcript.tsx pending_id regex): %q", s)
	}
	if !strings.Contains(s, "tool Bash") {
		t.Errorf("summary lost the 'tool X' shape (transcript.tsx toolName regex): %q", s)
	}
}
