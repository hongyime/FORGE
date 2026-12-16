package providererr

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	cases := map[int]Class{
		401: ClassAuth, 403: ClassAuth,
		429: ClassQuota, 402: ClassQuota,
		408: ClassTransient, 500: ClassTransient, 502: ClassTransient, 503: ClassTransient, 504: ClassTransient,
		400: ClassTerminal, 404: ClassTerminal, 422: ClassTerminal,
	}
	for status, want := range cases {
		if got := Classify(status); got != want {
			t.Errorf("Classify(%d) = %q, want %q", status, got, want)
		}
	}
}

func TestRetryAfterParsing(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Retry-After", "30")
	if got := RetryAfter(resp); got != 30*time.Second {
		t.Fatalf("delta-seconds = %v", got)
	}
	resp.Header.Set("Retry-After", time.Now().Add(90*time.Second).UTC().Format(http.TimeFormat))
	if got := RetryAfter(resp); got < 80*time.Second || got > 90*time.Second {
		t.Fatalf("http-date = %v", got)
	}
	resp.Header.Set("Retry-After", "not-a-date")
	if got := RetryAfter(resp); got != 0 {
		t.Fatalf("malformed = %v, want 0", got)
	}
	resp.Header.Set("Retry-After", "999999")
	if got := RetryAfter(resp); got != maxRetryAfter {
		t.Fatalf("cap = %v, want %v", got, maxRetryAfter)
	}
	if got := RetryAfter(nil); got != 0 {
		t.Fatalf("nil response = %v", got)
	}
}

func TestFromResponseCarriesStatusAndRetryAfter(t *testing.T) {
	resp := &http.Response{StatusCode: 429, Header: http.Header{}}
	resp.Header.Set("Retry-After", "12")
	err := FromResponse(resp, "opencode")
	if err.Class != ClassQuota || err.Status != 429 || err.RetryAfter != 12*time.Second {
		t.Fatalf("err = %+v", err)
	}
	if class, ok := ClassOf(fmt.Errorf("task 1 LLM failed: %w", err)); !ok || class != ClassQuota {
		t.Fatalf("wrapped class = %q %v", class, ok)
	}
	if wait, ok := RetryAfterOf(err); !ok || wait != 12*time.Second {
		t.Fatalf("retry after = %v %v", wait, ok)
	}
}

func TestErrorTextCarriesNoResponseDetails(t *testing.T) {
	resp := &http.Response{StatusCode: 401, Header: http.Header{}}
	resp.Header.Set("Set-Cookie", "session=secret-cookie")
	err := FromResponse(resp, "claude")
	msg := err.Error()
	for _, leak := range []string{"secret-cookie", "Set-Cookie", "Bearer"} {
		if strings.Contains(msg, leak) {
			t.Fatalf("error text leaks %q: %s", leak, msg)
		}
	}
	if !strings.Contains(msg, "claude") || !strings.Contains(msg, "401") || !strings.Contains(msg, "auth") {
		t.Fatalf("error text lost its classification: %s", msg)
	}
	if _, ok := ClassOf(errors.New("plain")); ok {
		t.Fatal("untyped error reported a class")
	}
}
