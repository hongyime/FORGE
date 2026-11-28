package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeepenFindingBodyTooLargeLocalized(t *testing.T) {
	s := &Server{}
	body := `{"description":"` + strings.Repeat("a", 33<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/deepen", strings.NewReader(body))
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 = %d (\uBCF8\uBB38 %q)", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("\uC751\uB2F5 JSON \uD30C\uC2F1 \uC2E4\uD328: %v (\uBCF8\uBB38 %q)", err, rec.Body.String())
	}
	want := "The request body is too large"
	if resp.Error != want {
		t.Fatalf("\uC751\uB2F5 \uBB38\uAD6C = %q, \uAE30\uB300 = %q", resp.Error, want)
	}
	assertEnglishOutput(t, "body_too_large", resp.Error)
}

func TestFindingFollowUpAuditSummaryLocalized(t *testing.T) {
	assertEnglishOutput(t, "follow_up_summary", auditFindingFollowUpSummary)
}
