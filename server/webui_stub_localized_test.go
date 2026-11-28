//go:build !embedui

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWebUIStubErrorLocalized guards the no-embed stub's HTTP response: a request
// served by the default (!embedui) build must get a Korean 404 body, not the old
// Chinese one. This is the last user-facing HTTP error response in server/ that the
// earlier `writeErr(`-only sweeps missed (it uses http.Error, not writeErr). If an
// upstream re-sync reintroduces the Chinese literal, this test fails.
func TestWebUIStubErrorLocalized(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	(&Server{}).webuiHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC\uAC00 404 \uAC00 \uC544\uB2D9\uB2C8\uB2E4: %d", rec.Code)
	}
	body := strings.TrimSpace(rec.Body.String())
	assertEnglishOutput(t, "webui.stub", body)

	for _, want := range []string{"next dev", "-tags embedui"} {
		if !strings.Contains(body, want) {
			t.Fatalf("\uBA85\uB839 \uCC38\uC870 %q \uAC00 \uC751\uB2F5\uC5D0 \uC5C6\uC2B5\uB2C8\uB2E4: %q", want, body)
		}
	}
}
