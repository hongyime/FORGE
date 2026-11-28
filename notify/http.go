package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets controls whether delivery to loopback / link-local addresses is permitted.
//
// Denied by default. These address ranges never host IM bots or public mail servers, but they
// do reach sensitive targets: admin ports of co-located services and cloud metadata endpoints
// (169.254.169.254, which can yield instance credentials). Delivery addresses are admin-configured,
// but an admin session hijacked via XSS/CSRF, or a second person sharing the same JWT, could
// redirect responses back to themselves -- doJSON writes the first 200 bytes of a 4xx/5xx body
// into last_error, and the delivery history endpoint echoes that back, forming a semi-blind read
// primitive.
//
// However, "localhost SMTP relay" (postfix on 127.0.0.1:25) is common for self-hosted mail,
// so a hard block would break legitimate deployments. An explicit escape hatch is provided
// instead: set FORGE_NOTIFY_ALLOW_LOCAL=1 to allow local targets.
//
// Exported as AllowLocalTargetsEnv so tests can explicitly enable it -- this package and the
// server package use httptest receivers on 127.0.0.1 heavily, and all of those would be blocked
// without this.
const AllowLocalTargetsEnv = "FORGE_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether the target IP belongs to an address range disallowed by default.
//
// Only loopback, link-local (including cloud metadata 169.254.169.254), unspecified, and multicast
// are refused. RFC1918 private ranges are intentionally NOT blocked: internal Mattermost instances
// and SMTP relays are legitimate and common; blocking them would make the feature unusable in real
// deployments. This tradeoff is deliberate -- guard against truly sensitive targets without
// breaking normal use.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 (::ffff:127.0.0.1) must be converted to IPv4 first, otherwise the check is bypassed.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial is the http.Transport dialer's Control hook, checked at connection time.
//
// Why enforce at dial time rather than only at config-save time: this is the final enforcement
// point. It covers two bypass paths that config validation cannot: DNS rebinding (resolves to a
// public IP at validation time, then to an internal IP at connect time) and redirects (same-host
// redirects can still change the path to reach something else, even though cross-host redirects
// are already refused).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse target address: %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("refusing to send to local or link-local address %s (set %s=1 to allow local services)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport adds only a dial guard on top of the default Transport.
// Clone preserves default tuning, but notifications must never use an HTTP proxy:
// a proxy connection would otherwise evade the destination dial guard.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	clone := t.Clone()
	clone.Proxy = nil
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient is the shared HTTP client for all channel deliveries.
//
// Deliberately does NOT reuse the project's global egress proxy (server-side GlobalProxy):
// that proxy is for traffic to pentest targets, often an unstable tunnel, and notification
// availability should not be tied to target-network jitter. IM pushes connect directly.
// Timeout is 15 seconds -- a peer slower than this is effectively in a fault state.
//
// Cross-host redirects are rejected: delivery addresses are "one fixed endpoint" by nature
// and should not redirect to another host. Credentials (DingTalk access_token, WeCom key,
// Telegram bot token) are embedded in the URL, so following a cross-host redirect hands
// them to the redirect target. Same-host redirects (e.g. trailing slash appended) are allowed.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("redirects to a different host are not allowed (%s -> %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit caps how much of a response body is read. A misbehaving peer may return
// very large bodies; we only need an error code and a short description for delivery history.
const respBodyLimit = 8 << 10

// doJSON sends one request and returns the (size-limited) response body.
//
// payload nil sends an empty body (for GET or platforms that don't require a body).
// headers key-value pairs are appended as-is, for generic Webhook custom headers.
//
// Error classification is this function's core responsibility: network failures, 5xx, 408,
// and 429 are "retryable"; other 4xx are "permanent" -- retrying a 403 just logs the
// same error three times.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// Serialization failure is a local bug (wrong config field type); retrying won't help.
			return nil, Permanent(fmt.Errorf("failed to build request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// Invalid URL -- most likely the user typed a bad address; permanent failure.
		// Do not pass err through: url.Parse error text includes the full address.
		return nil, Permanent(fmt.Errorf("request URL is invalid: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// Connection refused, DNS failure, timeout -- usually transient; let backoff-retry handle it.
		//
		// The error text must be redacted before propagating. http.Client.Do returns *url.Error
		// whose Error() is "Op \"full-URL\": underlying error". For this feature, credentials
		// are embedded in the URL (DingTalk access_token, WeCom key, Feishu hook id,
		// Telegram /bot<token>/). Without redaction, credentials flow to four places:
		// notification_deliveries.last_error (stored in plaintext), the delivery history
		// API response (bypassing channel config masking), server logs, and the 502 body
		// returned by the test-send endpoint to the browser.
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("failed to read response: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429 (rate-limited) and 408 (timeout) are worth retrying; other 4xx are config/permission
	// errors that won't self-heal.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("remote server rate-limited the request or was slow to respond (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("remote server error (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("remote server refused the request (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet collapses a response body into a single short string for error messages.
// Responses may contain newlines and large amounts of whitespace that would break
// delivery history page layout if inserted raw into last_error.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget collapses a delivery address to "scheme://host/..." for error messages.
//
// This is the only address redaction point in this package, and it is intentionally blunt:
// everything except scheme and host is dropped. There is no universal safe way to determine
// which URL segment holds credentials:
//
//	DingTalk  credentials in query       /robot/send?access_token=xxx
//	WeCom     credentials in query       /cgi-bin/webhook/send?key=xxx
//	Feishu    credentials in path tail   /open-apis/bot/v2/hook/<hook_id>
//	Telegram  credentials in path mid    /bot<token>/sendMessage
//
// Preserving "only the useful part" requires per-platform patches; missing any one is a
// credential leak. The host alone is enough for debugging (DNS, connectivity, TLS errors),
// and the specific bot is identifiable from the masked tail shown in channel config.
//
// On parse failure, returns a fixed placeholder -- never echoes the raw string.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(cannot parse address)"
	}
	return u.Scheme + "://" + u.Host + "/..."
}

// redactTransportError strips the address from a transport-layer error, keeping only the
// underlying cause.
//
// *url.Error has the structure {Op, URL, Err}; its Error() includes the URL.
// Explicitly taking the Err field bypasses Error() -- more reliable than post-hoc string
// replacement, which must handle URL encoding and escaping variants correctly.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	// Non-*url.Error errors (e.g. from redirect policy) may also contain addresses; redact them too.
	return redactURLsInText(err.Error())
}

// redactURLsInText replaces any http(s) URLs in a text string with their redacted form.
//
// Used as a fallback for errors where no structured field is available (redirect policy errors,
// third-party custom errors). Only recognises http/https prefixes, splitting on whitespace and
// quotes -- valid URLs never contain those characters.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
