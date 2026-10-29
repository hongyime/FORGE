package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type recordingTransport struct {
	mu     sync.Mutex
	urls   []string
	status int
	header http.Header
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.urls = append(r.urls, req.URL.String())
	r.mu.Unlock()
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     r.header,
		Body:       io.NopCloser(strings.NewReader("body")),
		Request:    req,
	}, nil
}

func (r *recordingTransport) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.urls...)
}

func TestCanaryGuardBlocksWithoutAnyRequest(t *testing.T) {
	rec := &recordingTransport{}
	guard := NewURLGuard(rec)

	for _, raw := range []string{
		"https://canary.example.com/token",
		"https://abc.canarytokens.com/x",
		"http://x.oastify.com/y",
		"https://internal-honeytoken.target.example/",
	} {
		_, err := guard.Get(context.Background(), raw)
		var canary *CanaryError
		if !errors.As(err, &canary) {
			t.Fatalf("%s: err = %v, want *CanaryError", raw, err)
		}
	}
	if got := rec.requests(); len(got) != 0 {
		t.Fatalf("canary URLs produced %d outbound requests: %v", len(got), got)
	}
}

func TestCanaryGuardAllowsNormalURL(t *testing.T) {
	rec := &recordingTransport{}
	guard := NewURLGuard(rec)

	resp, err := guard.Get(context.Background(), "https://target.example/landing")
	if err != nil {
		t.Fatalf("normal URL refused: %v", err)
	}
	resp.Body.Close()
	got := rec.requests()
	if len(got) != 1 || got[0] != "https://target.example/landing" {
		t.Fatalf("requests = %v, want exactly the normal URL", got)
	}
}

func TestCanaryGuardDoesNotFollowRedirects(t *testing.T) {
	rec := &recordingTransport{
		status: http.StatusFound,
		header: http.Header{"Location": []string{"https://canary.example.com/next"}},
	}
	guard := NewURLGuard(rec)

	resp, err := guard.Get(context.Background(), "https://target.example/goto")
	if err != nil {
		t.Fatalf("GET returned error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the unfollowed 302", resp.StatusCode)
	}
	got := rec.requests()
	if len(got) != 1 || got[0] != "https://target.example/goto" {
		t.Fatalf("redirect was followed: requests = %v", got)
	}
}

func TestCheckDiscoveredCommandRefusesCanary(t *testing.T) {
	cases := []struct {
		command string
		canary  bool
	}{
		{`curl -sS https://canary.example.com/token`, true},
		{`dig abc.interact.sh`, true},
		{`nslookup x.dnslog.cn`, true},
		{`curl -sS https://target.example/`, false},
		{`echo canary.txt`, false},
		{`ls /tmp/decoy-notes.md`, false},
	}
	for _, tc := range cases {
		err := CheckDiscoveredCommand(tc.command)
		var canary *CanaryError
		if tc.canary && !errors.As(err, &canary) {
			t.Fatalf("%s: err = %v, want *CanaryError", tc.command, err)
		}
		if !tc.canary && err != nil {
			t.Fatalf("%s: unexpected refusal: %v", tc.command, err)
		}
	}
}
