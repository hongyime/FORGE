package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConversationErrorConstantsLocalized(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{"request_too_large", convErrRequestTooLarge},
		{"agent_key_empty", convErrAgentKeyEmpty},
		{"agent_key_too_long", fmt.Sprintf(convErrAgentKeyTooLong, maxConversationAgentKeyRunes)},
		{"agent_not_found", convErrAgentNotFound},
		{"llm_profile", convErrLLMProfile},
		{"title_too_long", fmt.Sprintf(convErrTitleTooLong, maxConversationTitleRunes)},
		{"title_or_pinned", convErrTitleOrPinned},
		{"title_empty", convErrTitleEmpty},
		{"bad_conv_id", convErrBadConvID},
		{"ids_count", fmt.Sprintf(convErrIDsCount, maxConversationDeleteBatch)},
		{"message_empty", convErrMessageEmpty},
		{"busy", convErrBusy},
	}
	for _, c := range cases {
		assertEnglishOutput(t, c.name, c.msg)
	}
}

func TestDecodeConversationRequestTooLargeLocalized(t *testing.T) {

	body := `{"title":"` + strings.Repeat("a", maxConversationRequestBytes+1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/conversations", strings.NewReader(body))
	rec := httptest.NewRecorder()
	var dst struct {
		Title string `json:"title"`
	}
	if decodeConversationRequest(rec, req, &dst) {
		t.Fatal("\uBCF8\uBB38\uC774 \uD55C\uB3C4\uB97C \uB118\uC5C8\uB294\uB370 decodeConversationRequest \uAC00 true \uB97C \uB3CC\uB824\uC92C\uB2E4")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 = %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("\uC751\uB2F5 JSON \uD30C\uC2F1 \uC2E4\uD328: %v (\uBCF8\uBB38=%q)", err, rec.Body.String())
	}
	if resp.Error != convErrRequestTooLarge {
		t.Fatalf("\uC751\uB2F5 error = %q, \uAE30\uB300 = %q", resp.Error, convErrRequestTooLarge)
	}
	assertEnglishOutput(t, "decode.too_large.response", resp.Error)
}

func TestConversationDefaultTitlesLocalized(t *testing.T) {
	assertEnglishOutput(t, "default_title", convDefaultTitle)
	assertEnglishOutput(t, "attachment_title", convAttachmentTitle)
	if convDefaultTitle == convAttachmentTitle {
		t.Fatal("\uAE30\uBCF8 \uC81C\uBAA9\uACFC \uCCA8\uBD80 \uAE30\uBCF8 \uC81C\uBAA9\uC774 \uAC19\uC73C\uBA74 \uC548 \uB41C\uB2E4")
	}
}

func TestIsDefaultConversationTitle(t *testing.T) {
	if !isDefaultConversationTitle("") {
		t.Fatal("\uBE48 \uC81C\uBAA9\uC740 \uC790\uB3D9 \uC81C\uBAA9 \uB300\uC0C1\uC774\uC5B4\uC57C \uD55C\uB2E4")
	}
	if !isDefaultConversationTitle(convDefaultTitle) {
		t.Fatalf("\uC0DD\uC131 \uAE30\uBCF8\uAC12 %q \uB294 \uC790\uB3D9 \uC81C\uBAA9 \uB300\uC0C1\uC774\uC5B4\uC57C \uD55C\uB2E4", convDefaultTitle)
	}
	if isDefaultConversationTitle("\uC0AC\uC6A9\uC790\uAC00 \uC9C0\uC740 \uC81C\uBAA9") {
		t.Fatal("\uC0AC\uC6A9\uC790\uAC00 \uC9C0\uC740 \uC81C\uBAA9\uC740 \uC790\uB3D9 \uC81C\uBAA9 \uB300\uC0C1\uC774 \uC544\uB2C8\uC5B4\uC57C \uD55C\uB2E4")
	}
}

func TestConversationRetestReasonsLocalized(t *testing.T) {
	assertEnglishOutput(t, "retest_failed_to_start", convRetestFailedToStart)
	assertEnglishOutput(t, "retest_status_read_failed", convRetestStatusReadFailed)
	assertEnglishOutput(t, "retest_stopped_or_closed", convRetestStoppedOrClosed)
}

func TestTranscriptErrorSummaryLocalized(t *testing.T) {
	cases := []struct {
		name  string
		label string
		errm  string
		want  string
	}{
		{"chat_turn", "", "connection reset", "(error: connection reset)"},
		{"main_agent", "Main agent", "connection reset", "(Main agent error: connection reset)"},
	}
	for _, c := range cases {
		got := transcriptErrorSummary(c.label, c.errm)
		if got != c.want {
			t.Fatalf("%s: transcriptErrorSummary = %q, \uAE30\uB300 = %q", c.name, got, c.want)
		}
		if !strings.Contains(got, c.errm) {
			t.Fatalf("%s: err \uC6D0\uBB38\uC774 \uBCF4\uC874\uB418\uC9C0 \uC54A\uC558\uC2B5\uB2C8\uB2E4: %q", c.name, got)
		}

		if strings.ContainsAny(got, "\uff08\uff09\uff1a") {
			t.Fatalf("%s: \uC804\uAC01 \uBD80\uD638\uAC00 \uB0A8\uC544 \uC788\uC2B5\uB2C8\uB2E4: %q", c.name, got)
		}

		wrapper := strings.ReplaceAll(got, c.errm, "")
		assertEnglishOutput(t, c.name+".wrapper", wrapper)
	}
}
