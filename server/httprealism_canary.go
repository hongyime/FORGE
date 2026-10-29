package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Canary discipline (OPSEC doctrine H6): URLs, tokens and links discovered on a
// target are observations. Resolving them can fire a DNS canarytoken, so a
// discovered URL is only ever used through URLGuard, which refuses canary-looking
// hosts and never follows redirects. The decision is purely local: no DNS
// lookup, no allow-list probe, no network call of any kind.

const urlGuardTimeout = 30 * time.Second

// canaryHostPatterns match hostname labels and known canary/oast domains. They
// are matched against the parsed host only, so a canary-looking path segment
// does not trip the guard.
var canaryHostPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(^|[.\-])(canary|honeytoken|honeypot|tripwire|decoy)([.\-]|$)`),
	regexp.MustCompile(`(?i)(canarytokens\.|dnslog\.|burpcollaborator\.|oastify\.|interact\.sh|requestbin\.|webhook\.site|oast\.)`),
}

// urlToken matches an absolute URL inside a shell command.
var urlToken = regexp.MustCompile(`(?i)https?://[^\s'"|;&<>()]+`)

// dnsHostToken matches the hostname argument of a DNS-resolving client, so a
// canary hostname is refused even when no URL scheme is present.
var dnsHostToken = regexp.MustCompile(`(?i)\b(?:dig|nslookup|host|drill)\b[^\n;&|]*?\s([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})`)

// CanaryError reports a discovered URL whose host matches a canary pattern.
type CanaryError struct {
	URL  string
	Host string
}

func (e *CanaryError) Error() string {
	return fmt.Sprintf("canary guard: refusing to resolve or follow discovered URL %q (host %q matches a canary pattern)", e.URL, e.Host)
}

// URLGuard fetches only discovered URLs that pass the local canary check. It
// never follows redirects: a redirect is somebody else choosing the next host.
type URLGuard struct {
	client   *http.Client
	patterns []*regexp.Regexp
}

// NewURLGuard builds a guard over transport. A nil transport uses the default;
// tests inject a recording transport so any outbound attempt is observable.
func NewURLGuard(transport http.RoundTripper) *URLGuard {
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &URLGuard{
		client: &http.Client{
			Transport: transport,
			Timeout:   urlGuardTimeout,
			// Return the 3xx to the caller instead of fetching the target.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		patterns: canaryHostPatterns,
	}
}

// Allow decides locally whether rawURL may be fetched. It returns a *CanaryError
// for a canary-looking host and a plain error for a malformed or non-HTTP URL.
func (g *URLGuard) Allow(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("refusing malformed discovered URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return fmt.Errorf("refusing discovered URL with scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("refusing discovered URL without a host")
	}
	if g.matches(host) {
		return &CanaryError{URL: rawURL, Host: host}
	}
	return nil
}

// Get fetches rawURL only after Allow passes. Redirects are returned unfollowed.
func (g *URLGuard) Get(ctx context.Context, rawURL string) (*http.Response, error) {
	if err := g.Allow(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", defaultHTTPProfile.UserAgent)
	return g.client.Do(req)
}

func (g *URLGuard) matches(host string) bool {
	patterns := g.patterns
	if len(patterns) == 0 {
		patterns = canaryHostPatterns
	}
	for _, re := range patterns {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// CheckDiscoveredCommand refuses a shell command that would resolve a
// canary-looking URL or DNS name. It is the shell-side arm of the guard: the
// recipe boundary calls it before the command runs, and it makes no network
// call, so a canary is never touched even in the check itself.
func CheckDiscoveredCommand(command string) error {
	for _, token := range urlToken.FindAllString(command, -1) {
		host := hostFromURLToken(token)
		if host != "" && isCanaryHost(host) {
			return &CanaryError{URL: token, Host: host}
		}
	}
	for _, match := range dnsHostToken.FindAllStringSubmatch(command, -1) {
		if len(match) > 1 && isCanaryHost(match[1]) {
			return &CanaryError{URL: match[1], Host: match[1]}
		}
	}
	return nil
}

// isCanaryHost reports whether a hostname matches any canary pattern. It is a
// pure string check; there is deliberately no resolution here.
func isCanaryHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, re := range canaryHostPatterns {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// hostFromURLToken extracts the host from a shell URL token without failing on
// a small malformed token: if url.Parse rejects it, the authority is taken
// textually so the canary check still runs.
func hostFromURLToken(token string) string {
	if u, err := url.Parse(token); err == nil && u.Host != "" {
		return u.Hostname()
	}
	rest := token
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	return rest
}
