package server

import (
	"net/http"
	"testing"

	"forge/agent/providererr"
)

func TestProviderErrorClassification(t *testing.T) {
	resp := func(status int) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}}
	}
	auth := providererr.FromResponse(resp(http.StatusUnauthorized), "claude")
	quota := providererr.FromResponse(resp(http.StatusTooManyRequests), "opencode")
	transient := providererr.FromResponse(resp(http.StatusServiceUnavailable), "codex")
	terminal := providererr.FromResponse(resp(http.StatusBadRequest), "gemini")

	if !isQuotaExhaustedError(quota) {
		t.Error("429 must classify as quota")
	}
	if isQuotaExhaustedError(auth) {
		t.Error("401 must not classify as quota")
	}
	if !isTaskFailoverTransientError(transient) {
		t.Error("503 must classify as transient")
	}
	if isTaskFailoverTransientError(auth) {
		t.Error("401 must not classify as transient")
	}
	if isRetryableStreamError(auth) || isRetryableStreamError(terminal) {
		t.Error("auth/terminal errors must not be retried")
	}
	if !isRetryableStreamError(transient) {
		t.Error("503 should stay retryable")
	}
}
