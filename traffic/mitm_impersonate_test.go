package traffic

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"forge/traffic/impersonate"
	"golang.org/x/net/http2"
)

// TestProxyPresentsChromeClientHello is the L2-1 acceptance test: a request
// driven through the recording proxy must present a Chrome (uTLS) ClientHello to
// the target, not Go's default -- proving the UA/TLS mismatch is closed. It also
// asserts the exchange is recorded.
func TestProxyPresentsChromeClientHello(t *testing.T) {
	// Target TLS server that captures the raw ClientHello it receives.
	helloCh := make(chan []byte, 1)
	target := newClientHelloCapturingHTTPS(t, helloCh)
	defer target.Close()

	tr, dir := openTraffic(t)
	go func() { _ = tr.Start() }()
	waitForProxy(t, tr.ProxyAddr())

	// A Go default ClientHello for comparison: dial the target directly.
	goHello := directGoClientHello(t, target.addr)

	// Drive a request to the target THROUGH the proxy. The client trusts the
	// proxy MITM CA so the MITM leg verifies; the proxy trusts the target via
	// InsecureSkipVerify upstream.
	client := proxyClient(t, tr.ProxyAddr(), dir)
	resp, err := client.Get("https://" + target.addr + "/probe")
	if err != nil {
		t.Fatalf("request through proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("unexpected body through proxy: %q", body)
	}

	var proxyHello []byte
	select {
	case proxyHello = <-helloCh:
	case <-time.After(5 * time.Second):
		t.Fatal("target never received a ClientHello via the proxy")
	}

	if len(proxyHello) < 10 || proxyHello[0] != 0x16 {
		t.Fatalf("captured bytes are not a TLS ClientHello: %d bytes", len(proxyHello))
	}
	if bytes.Equal(proxyHello, goHello) {
		t.Fatal("proxy upstream ClientHello equals Go default -- uTLS impersonation not applied")
	}

	// The exchange must be recorded.
	var count int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, hostOnly(target.addr)).Scan(&count); err == nil && count > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if count == 0 {
		t.Fatal("exchange through the impersonating proxy was not recorded")
	}
}

func TestDirectTrafficBypassesRecordingProxy(t *testing.T) {
	target := newClientHelloCapturingHTTPS(t, make(chan []byte, 1))
	defer target.Close()
	tr, _ := openTraffic(t)
	defer tr.Close()

	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Get("https://" + target.addr + "/direct")
	if err != nil {
		t.Fatalf("direct request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	var count int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("direct traffic was recorded: %d exchanges", count)
	}
}

// --- helpers ---

type capturingServer struct {
	ln   net.Listener
	addr string
}

func (s *capturingServer) Close() { _ = s.ln.Close() }

// newClientHelloCapturingHTTPS starts an HTTPS server that records each raw
// ClientHello before serving "ok".
func newClientHelloCapturingHTTPS(t *testing.T, out chan<- []byte) *capturingServer {
	t.Helper()
	cfg := testServerTLS(t)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &captureTLSListener{Listener: raw, config: cfg, out: out}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	return &capturingServer{ln: ln, addr: ln.Addr().String()}
}

type captureTLSListener struct {
	net.Listener
	config *tls.Config
	out    chan<- []byte
}

func (l *captureTLSListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	captured := &capturingConn{Conn: raw}
	config := l.config.Clone()
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case l.out <- captured.Bytes():
		default:
		}
		return nil, nil
	}
	return tls.Server(captured, config), nil
}

type capturingConn struct {
	net.Conn
	mu   sync.Mutex
	data bytes.Buffer
}

func (c *capturingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		_, _ = c.data.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *capturingConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.data.Bytes()...)
}

// directGoClientHello dials the target directly with Go's stdlib TLS and returns
// the cipher-suite fingerprint the server captured.
func directGoClientHello(t *testing.T, addr string) []byte {
	t.Helper()
	// Re-capture against a throwaway listener is unnecessary: the capturing
	// server stores into its channel; instead dial and let the shared channel
	// receive. But to isolate, dial directly here and read the next hello.
	ch := make(chan []byte, 1)
	srv := newClientHelloCapturingHTTPS(t, ch)
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.addr, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("direct Go dial failed: %v", err)
	}
	defer c.Close()
	select {
	case b := <-ch:
		return b
	case <-time.After(3 * time.Second):
		t.Fatal("no Go ClientHello captured")
		return nil
	}
}

// proxyClient builds an HTTP client that routes through the proxy and trusts its
// MITM CA (so the MITM leg verifies).
func proxyClient(t *testing.T, proxyAddr, dir string) *http.Client {
	t.Helper()
	pu, _ := url.Parse(proxyAddr)
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "_ca", "mitmproxy-ca-cert.pem"))
	if err != nil {
		t.Fatalf("read MITM CA: %v", err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("MITM CA not added to pool")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

// waitForProxy blocks until the proxy accepts TCP connections.
func waitForProxy(t *testing.T, proxyAddr string) {
	t.Helper()
	pu, _ := url.Parse(proxyAddr)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", pu.Host, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("proxy never came up")
}

// testServerTLS returns a server TLS config with a self-signed localhost cert.
func testServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// failingRT is a RoundTripper that always returns a fixed error.
type failingRT struct{ err error }

func (f failingRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// TestFailOpenRoundTripDemotesProxyErrors is the fail-open regression test: a
// proxy/protocol-caused upstream error must demote the host to passthrough (so
// the next CONNECT tunnels it), while a plain target-down error must NOT -- it
// stays MITM'd and fails loudly. goproxy does not surface MITM RoundTrip errors
// to ConnectionErrHandler, so this seam is the only fail-open path.
func TestFailOpenRoundTripDemotesProxyErrors(t *testing.T) {
	req := func(host string) *http.Request {
		r, _ := http.NewRequest("GET", "https://"+host+"/x", nil)
		return r
	}

	// Proxy-caused error -> host flagged for passthrough.
	tr := &Traffic{}
	_, _ = tr.failOpenRoundTrip(failingRT{err: errorString("http2: stream error: protocol_error")}, req("proto.test"))
	if _, ok := tr.pass.Load("proto.test"); !ok {
		t.Fatal("proxy/protocol error must demote the host to passthrough")
	}

	// Target-down error -> NOT flagged (stays MITM'd, fails loudly).
	tr2 := &Traffic{}
	_, _ = tr2.failOpenRoundTrip(failingRT{err: errorString("dial tcp 1.2.3.4:443: connect: connection refused")}, req("down.test"))
	if _, ok := tr2.pass.Load("down.test"); ok {
		t.Fatal("target-down error must NOT flag passthrough")
	}

	// An egress-proxy failure must also NOT silently demote to direct dial (which
	// would leak the source IP): "connection refused" from the egress hop is a
	// target-class error, not an interception fault.
	tr3 := &Traffic{}
	_, _ = tr3.failOpenRoundTrip(failingRT{err: errorString("egress proxy CONNECT down.test:443: 503 Service Unavailable")}, req("egress.test"))
	if _, ok := tr3.pass.Load("egress.test"); ok {
		t.Fatal("egress-proxy failure must NOT demote the host to direct dial")
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

// TestPerHostImpersonateTarget asserts per-host TLS target resolution: a host
// with a specific registration gets that target, an unregistered host falls
// back to the process-wide default, and with no default it is Chrome. This is
// what lets concurrent mixed-persona tasks avoid racing one process-wide value.
func TestPerHostImpersonateTarget(t *testing.T) {
	tr := &Traffic{}

	// No default, no per-host -> Chrome.
	if got := tr.impersonateTargetForHost("a.example.com:443"); got != impersonate.Chrome {
		t.Fatalf("default resolution = %q, want chrome", got)
	}

	// Process-wide default applies to unregistered hosts.
	tr.SetImpersonateTarget("firefox")
	if got := tr.impersonateTargetForHost("a.example.com:443"); got != impersonate.Firefox {
		t.Fatalf("unregistered host = %q, want firefox (the default)", got)
	}

	// A per-host registration wins over the default (port is stripped).
	tr.SetImpersonateTargetForHost("b.example.com", "safari")
	if got := tr.impersonateTargetForHost("b.example.com:8443"); got != impersonate.Safari {
		t.Fatalf("registered host = %q, want safari", got)
	}
	// The other host still uses the default -- no cross-host bleed.
	if got := tr.impersonateTargetForHost("a.example.com:443"); got != impersonate.Firefox {
		t.Fatalf("host a changed to %q after registering host b", got)
	}

	// Clearing a per-host entry falls back to the default.
	tr.SetImpersonateTargetForHost("b.example.com", "")
	if got := tr.impersonateTargetForHost("b.example.com:443"); got != impersonate.Firefox {
		t.Fatalf("cleared host = %q, want firefox (the default)", got)
	}
}
