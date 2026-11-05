package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/elazarl/goproxy"

	"forge/traffic/impersonate"
)

// mitmProxy is the recording MITM proxy, built on goproxy so the upstream TLS
// leg can present a real browser ClientHello (uTLS) instead of Go's default
// handshake — closing the UA/TLS (JA3/JA4) mismatch that any modern WAF
// fingerprints (plan L2). go-mitmproxy owned upstream TLS with hardcoded stdlib
// crypto/tls and exposed no hook, which is why the library was swapped.
type mitmProxy struct {
	server *goproxy.ProxyHttpServer
	ln     net.Listener
	addr   string
	t      *Traffic
}

// newMITMProxy builds the proxy: loads the existing MITM CA (so already-trusting
// clients keep working), wires the uTLS upstream dialer, installs the recording
// hook, and honors the fail-open passthrough set + the global egress proxy.
func newMITMProxy(t *Traffic, dir, addr string) (*mitmProxy, error) {
	ca, err := loadMITMCA(dir)
	if err != nil {
		return nil, fmt.Errorf("load MITM CA: %w", err)
	}
	p := goproxy.NewProxyHttpServer()
	p.Verbose = false

	// MITM every CONNECT with our CA, EXCEPT hosts a prior request proved we
	// cannot intercept (fail-open passthrough): those are tunneled transparently
	// so the request still reaches the target, unrecorded, instead of dying.
	tlsConfig := goproxy.TLSConfigFromCA(ca)
	p.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if _, tunnel := t.pass.Load(hostOnly(host)); tunnel {
			return goproxy.OkConnect, host // plain tunnel, no MITM, no record
		}
		return &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: tlsConfig}, host
	})

	// Upstream transport. DialTLSContext performs the browser ClientHello via
	// uTLS; the NetDial hook routes the raw TCP through the global egress proxy
	// when one is set, so no host leaks the real source IP. HTTP (non-TLS)
	// upstream uses DialContext with the same egress routing.
	//
	// HTTP/2 upstream is deliberately NOT forced: the client-facing MITM leg is
	// HTTP/1.1 (goproxy's default), and an upstream h2 stream error would be a
	// "protocol error" the fail-open path below demotes to passthrough — keeping
	// both legs h1 avoids that whole failure class. The uTLS ClientHello still
	// advertises h2 in ALPN (so the handshake looks like a real browser); the Go
	// transport simply speaks h1 over it.
	tr := &http.Transport{
		Proxy:                 nil, // egress handled by our dialers, not env
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		TLSHandshakeTimeout:   15_000_000_000,
		ExpectContinueTimeout: 1_000_000_000,
		DialContext:           t.egressDialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &impersonate.Dialer{
				Target:             t.impersonateTargetForHost(addr),
				InsecureSkipVerify: true, // MITM against arbitrary targets, mirrors prior SslInsecure
				NetDial:            t.egressDialContext,
			}
			return d.DialTLSContext(ctx, network, addr)
		},
	}
	p.Tr = tr
	// Fail-open at the RoundTrip seam. goproxy does NOT call ConnectionErrHandler
	// when a MITM'd request's upstream RoundTrip fails, so wrapping the round
	// tripper (per request, via ctx.RoundTripper) is the only place that observes
	// those errors. A proxy/protocol error (h2/HEAD/malformed — see
	// proxyCausedErr) demotes the host to transparent passthrough, exactly as the
	// old go-mitmproxy RequestError hook did; a plain target-down error is
	// returned unchanged (fails loudly, stays MITM'd+recorded on retry).
	rt := goproxy.RoundTripperFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Response, error) {
		return t.failOpenRoundTrip(tr, req)
	})
	p.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		ctx.RoundTripper = rt
		return req, nil
	})
	// CONNECT tunnels for passthrough hosts also honor the egress proxy.
	p.ConnectDial = func(network, addr string) (net.Conn, error) {
		return t.egressDialContext(context.Background(), network, addr)
	}

	// Record every completed exchange. OnResponse fires after the upstream
	// response is read; we reconstruct a capFlow from the paired request/response
	// and hand it to the existing recording layer unchanged.
	p.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || ctx == nil || ctx.Req == nil {
			return resp
		}
		if cf := flowFromGoproxy(ctx.Req, resp); cf != nil {
			t.enqueueCapture(cf)
		}
		return resp
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	mp := &mitmProxy{server: p, ln: ln, addr: ln.Addr().String(), t: t}
	// Fail-open: when the upstream connection fails for a reason the interception
	// layer caused (not a plain target-down), flag the host so the next CONNECT
	// tunnels it transparently instead of MITM'ing — the request still reaches
	// the target, unrecorded, rather than dying.
	p.ConnectionErrHandler = func(w io.Writer, ctx *goproxy.ProxyCtx, err error) {
		if ctx != nil && ctx.Req != nil && ctx.Req.URL != nil {
			t.maybePassthrough(&capFlow{URL: ctx.Req.URL}, err)
		}
	}
	return mp, nil
}

// serve runs the proxy on its listener (blocking).
func (m *mitmProxy) serve() error { return http.Serve(m.ln, m.server) }

// close stops the listener.
func (m *mitmProxy) close() error {
	if m.ln != nil {
		return m.ln.Close()
	}
	return nil
}

// failOpenRoundTrip runs the upstream request and, on error, demotes the host to
// transparent passthrough when the failure is proxy/protocol-caused (not a plain
// target-down). This is the RoundTrip seam goproxy's ConnectionErrHandler misses
// for MITM'd requests. roundTripper is an interface so tests can inject a failing
// transport without a live server.
func (t *Traffic) failOpenRoundTrip(rt interface {
	RoundTrip(*http.Request) (*http.Response, error)
}, req *http.Request) (*http.Response, error) {
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.maybePassthrough(&capFlow{URL: req.URL}, err)
	}
	return resp, err
}

// egressDialContext dials a raw TCP connection, through the global egress proxy
// (CONNECT for http/https, direct otherwise) when one is set, else directly. A
// nil upstream means direct — never http.ProxyFromEnvironment, so a system
// HTTP_PROXY cannot silently reroute (and break) target traffic.
func (t *Traffic) egressDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	up := t.upstream.Load()
	if up == nil {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	switch up.Scheme {
	case "http", "https":
		return dialViaHTTPProxy(ctx, up, addr)
	case "socks5":
		return dialViaSOCKS5(ctx, up, addr)
	default:
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}

// dialViaHTTPProxy opens a CONNECT tunnel through an http/https proxy to addr.
func dialViaHTTPProxy(ctx context.Context, proxyURL *url.URL, addr string) (net.Conn, error) {
	d := &net.Dialer{}
	var raw net.Conn
	var err error
	if proxyURL.Scheme == "https" {
		raw, err = (&tls.Dialer{Config: &tls.Config{ServerName: hostOnly(proxyURL.Host)}}).DialContext(ctx, "tcp", proxyURL.Host)
	} else {
		raw, err = d.DialContext(ctx, "tcp", proxyURL.Host)
	}
	if err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: make(http.Header),
	}
	if u := proxyURL.User; u != nil {
		pw, _ := u.Password()
		req.SetBasicAuth(u.Username(), pw)
	}
	if err := req.Write(raw); err != nil {
		_ = raw.Close()
		return nil, err
	}
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = raw.Close()
		return nil, fmt.Errorf("egress proxy CONNECT %s: %s", addr, resp.Status)
	}
	return raw, nil
}

// flowFromGoproxy builds a capFlow from a goproxy request/response pair, reading
// the request and response bodies without consuming them downstream. It is the
// single seam that reads goproxy types (mirrors the old flowFromMproxy).
func flowFromGoproxy(req *http.Request, resp *http.Response) *capFlow {
	if req == nil || req.URL == nil {
		return nil
	}
	var reqHeader, respHeader http.Header
	if req.Header != nil {
		reqHeader = req.Header.Clone()
	}
	if resp != nil && resp.Header != nil {
		respHeader = resp.Header.Clone()
	}
	cf := &capFlow{
		Method:       req.Method,
		URL:          req.URL,
		Proto:        req.Proto,
		ReqHeader:    reqHeader,
		HostOverride: strings.TrimSpace(req.Host),
		Status:       resp.StatusCode,
		RespHeader:   respHeader,
	}
	cf.ReqBody = drainAndRestore(&req.Body)
	cf.RespBody = drainAndRestore(&resp.Body)
	return cf
}

// drainAndRestore reads a body fully and replaces it with a fresh reader so the
// caller (and goproxy's downstream write to the client) still sees the bytes. A
// nil body yields nil.
//
// shortcut: the whole body is buffered in memory before the client write
// continues (the recording layer's spill/clip bounds storage, not this read).
// Matches the prior go-mitmproxy behaviour. Upgrade to a streaming tee with a
// read-time cap if large-artifact targets OOM the recorder.
func drainAndRestore(body *io.ReadCloser) []byte {
	if body == nil || *body == nil {
		return nil
	}
	data, err := io.ReadAll(*body)
	_ = (*body).Close()
	if err != nil {
		*body = io.NopCloser(bytes.NewReader(nil))
		return nil
	}
	*body = io.NopCloser(bytes.NewReader(data))
	return data
}

// loadMITMCA loads the CA cert+key the proxy signs leaf certs with. It reuses
// the combined pem go-mitmproxy wrote (_ca/mitmproxy-ca.pem) so every client
// that already trusts the CA keeps working across the library swap. On a fresh
// install with no CA yet, it generates one and writes both the combined pem and
// the cert-only pem (CACertPath) clients fetch.
func loadMITMCA(dir string) (*tls.Certificate, error) {
	caDir := filepath.Join(dir, "_ca")
	combined := filepath.Join(caDir, "mitmproxy-ca.pem")
	certOnly := filepath.Join(caDir, "mitmproxy-ca-cert.pem")
	if pem, err := os.ReadFile(combined); err == nil {
		cert, err := tls.X509KeyPair(pem, pem)
		if err != nil {
			return nil, fmt.Errorf("parse existing CA %s: %w", combined, err)
		}
		if err := ensureLeafParsed(&cert); err != nil {
			return nil, err
		}
		return &cert, nil
	}
	// No CA yet: generate, persist combined + cert-only, return it. Use O_EXCL so
	// a concurrent first-start on a shared dir cannot have two processes both
	// generate and overwrite each other; the loser reloads the winner's CA.
	cert, certPEM, keyPEM, err := generateMITMCA()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(combined, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			// Another starter won the race; reload its CA.
			if pem, rerr := os.ReadFile(combined); rerr == nil {
				if c, perr := tls.X509KeyPair(pem, pem); perr == nil {
					if lerr := ensureLeafParsed(&c); lerr == nil {
						return &c, nil
					}
				}
			}
		}
		return nil, err
	}
	if _, err := f.Write(append(append([]byte{}, keyPEM...), certPEM...)); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certOnly, certPEM, 0o644); err != nil {
		return nil, err
	}
	return cert, nil
}
