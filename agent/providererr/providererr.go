// Package providererr carries typed provider failures so fallback decisions
// never string-match an error message.
package providererr

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Class is the fallback decision for one failure.
type Class string

const (
	// ClassAuth: the credential was rejected; do not fall back, ask for re-login.
	ClassAuth Class = "auth"
	// ClassQuota: rate or usage limit; cool the provider down and try the next.
	ClassQuota Class = "quota"
	// ClassTransient: transport or 5xx; bounded retry then the next provider.
	ClassTransient Class = "transient"
	// ClassTerminal: anything else; no automatic fallback.
	ClassTerminal Class = "terminal"
)

// maxRetryAfter bounds a hostile or absurd Retry-After header.
const maxRetryAfter = 24 * time.Hour

// Error is one typed provider failure. It carries only the status and the
// parsed Retry-After - never a response body, header dump or token.
type Error struct {
	Provider   string
	Status     int
	Class      Class
	RetryAfter time.Duration
	Err        error
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("%s provider failure", e.Provider)
	if e.Status != 0 {
		msg += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	msg += ": " + string(e.Class)
	if e.RetryAfter > 0 {
		msg += fmt.Sprintf(" (retry after %s)", e.RetryAfter)
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *Error) Unwrap() error { return e.Err }

// Classify maps an HTTP status to a fallback class.
func Classify(status int) Class {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ClassAuth
	case status == http.StatusTooManyRequests || status == http.StatusPaymentRequired:
		return ClassQuota
	case status == http.StatusRequestTimeout || status >= 500:
		return ClassTransient
	default:
		return ClassTerminal
	}
}

// RetryAfter parses a Retry-After header (delta seconds or HTTP date), clamped
// to [0, 24h]. A missing or malformed header is zero.
func RetryAfter(resp *http.Response) time.Duration {
	if resp == nil {
		return 0
	}
	raw := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	var wait time.Duration
	if secs, err := strconv.Atoi(raw); err == nil {
		wait = time.Duration(secs) * time.Second
	} else if at, err := http.ParseTime(raw); err == nil {
		wait = time.Until(at)
	}
	if wait < 0 {
		return 0
	}
	if wait > maxRetryAfter {
		return maxRetryAfter
	}
	return wait
}

// FromResponse builds the typed error for a non-2xx response.
func FromResponse(resp *http.Response, providerName string) *Error {
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	return &Error{Provider: providerName, Status: status, Class: Classify(status), RetryAfter: RetryAfter(resp)}
}

// ClassOf reports the class carried by err, if any.
func ClassOf(err error) (Class, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target.Class, true
	}
	return "", false
}

// RetryAfterOf reports the parsed Retry-After carried by err, if any.
func RetryAfterOf(err error) (time.Duration, bool) {
	var target *Error
	if errors.As(err, &target) && target.RetryAfter > 0 {
		return target.RetryAfter, true
	}
	return 0, false
}
