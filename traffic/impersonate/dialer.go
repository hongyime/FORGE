// Package impersonate provides a TLS dialer that performs the ClientHello of a
// real browser (via uTLS) instead of Go's default handshake. It is the upstream
// leg of the recording proxy: terminating the client side with the MITM CA and
// re-originating to the target with a Chrome/Firefox/Safari ClientHello closes
// the UA/TLS mismatch (JA3/JA4) that any modern WAF fingerprints (plan L2-1).
//
// This package has no dependency on the proxy library or the server package, so
// it is swap-safe: whichever MITM core wires it in, the impersonation lives
// here, with its own tests against a JA3-echo fixture.
package impersonate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	utls "github.com/bogdanfinn/utls"
)

// Target names the browser ClientHello to impersonate. It mirrors the persona
// TLSTarget labels in the server package, passed as a string to avoid an import
// cycle (traffic must never import server).
type Target string

const (
	Chrome  Target = "chrome"
	Firefox Target = "firefox"
	Safari  Target = "safari"
)

// ErrUnknownTarget prevents an unrecognised persona from silently using a
// different wire fingerprint.
var ErrUnknownTarget = errors.New("unknown TLS impersonation target")

// helloID maps a Target to a uTLS ClientHelloID. Callers select Chrome before
// reaching this package when no persona was configured; an unknown configured
// persona is an error rather than a silent fallback.
func helloID(t Target) (utls.ClientHelloID, error) {
	switch t {
	case Firefox:
		// Pin profiles because this fork's Auto aliases change fingerprints across releases.
		return utls.HelloFirefox_120, nil
	case Safari:
		return utls.HelloSafari_16_0, nil
	case Chrome:
		return utls.HelloChrome_Auto, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("%w: %q", ErrUnknownTarget, t)
	}
}

// Dialer dials upstream TLS connections with a browser ClientHello.
type Dialer struct {
	// Target selects which browser fingerprint to present.
	Target Target
	// Timeout bounds the TCP dial. Zero means a sane default.
	Timeout time.Duration
	// InsecureSkipVerify disables upstream certificate verification. The
	// recording proxy already runs with SslInsecure for MITM against arbitrary
	// targets; this mirrors that so impersonation does not change trust policy.
	InsecureSkipVerify bool
	// NetDial, when set, dials the raw TCP connection (e.g. through an egress
	// proxy). Nil uses a direct net.Dialer. This is how the global egress proxy
	// chains: the proxy supplies the already-CONNECTed conn and we only do TLS.
	NetDial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// DialTLSContext dials addr ("host:port") and completes a uTLS handshake using
// the Target's ClientHello, with SNI/verification derived from the host. It
// returns a *utls.UConn, which satisfies net.Conn. The signature matches
// http.Transport.DialTLSContext so a transport can use it directly.
func (d *Dialer) DialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// No port: treat the whole string as host and default to 443.
		host = addr
		addr = net.JoinHostPort(addr, "443")
	}
	raw, err := d.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("impersonate dial %s: %w", addr, err)
	}
	cfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: d.InsecureSkipVerify,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	id, err := helloID(d.Target)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	uconn := utls.UClient(raw, cfg, id, false, false, false)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("impersonate handshake %s: %w", host, err)
	}
	return uconn, nil
}

// dialRaw opens the TCP connection, through NetDial when set.
func (d *Dialer) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.NetDial != nil {
		return d.NetDial(ctx, network, addr)
	}
	to := d.Timeout
	if to <= 0 {
		to = 15 * time.Second
	}
	return (&net.Dialer{Timeout: to}).DialContext(ctx, network, addr)
}

// NegotiatedProtocol reports the ALPN protocol a UConn negotiated ("h2",
// "http/1.1"), so a caller can decide whether to speak HTTP/2 upstream. A nil or
// non-uTLS conn reports "".
func NegotiatedProtocol(c net.Conn) string {
	if uconn, ok := c.(*utls.UConn); ok {
		return uconn.ConnectionState().NegotiatedProtocol
	}
	return ""
}
