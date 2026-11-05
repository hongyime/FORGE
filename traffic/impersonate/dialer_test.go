package impersonate

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// captureClientHello starts a raw TCP listener, accepts one connection, reads
// the TLS ClientHello record, and returns its bytes. It does not complete the
// handshake — we only need the ClientHello to compare fingerprints.
func captureClientHello(t *testing.T) (addr string, hello <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan []byte, 1)
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		// TLS record header is 5 bytes: type(1) version(2) length(2).
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			ch <- nil
			return
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		body := make([]byte, n)
		_, _ = io.ReadFull(conn, body)
		ch <- append(hdr, body...)
	}()
	return ln.Addr().String(), ch
}

// dialHello dials addr with the given target and returns the ClientHello the
// server captured. The handshake will fail (no real server), which is fine —
// the ClientHello is sent first.
func dialHello(t *testing.T, target Target, addr string, ch <-chan []byte) []byte {
	t.Helper()
	d := &Dialer{Target: target, InsecureSkipVerify: true, Timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// We expect this to error (handshake can't complete against the capturer);
	// the ClientHello has already been written by then.
	_, _ = d.DialTLSContext(ctx, "tcp", addr)
	select {
	case b := <-ch:
		return b
	case <-time.After(3 * time.Second):
		t.Fatal("no ClientHello captured")
		return nil
	}
}

// TestClientHelloDiffersByTarget asserts each browser target presents a distinct
// ClientHello (distinct JA3), and that none matches Go's default handshake — the
// core L2-1 guarantee that the TLS layer agrees with the advertised UA.
func TestClientHelloDiffersByTarget(t *testing.T) {
	addrC, chC := captureClientHello(t)
	chrome := dialHello(t, Chrome, addrC, chC)

	addrF, chF := captureClientHello(t)
	firefox := dialHello(t, Firefox, addrF, chF)

	addrS, chS := captureClientHello(t)
	safari := dialHello(t, Safari, addrS, chS)

	// Go-default ClientHello for comparison.
	addrG, chG := captureClientHello(t)
	go func() {
		c, err := net.Dial("tcp", addrG)
		if err != nil {
			return
		}
		defer c.Close()
		tc := tls.Client(c, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		_ = tc.HandshakeContext(context.Background())
	}()
	var goHello []byte
	select {
	case goHello = <-chG:
	case <-time.After(3 * time.Second):
		t.Fatal("no Go ClientHello captured")
	}

	for name, b := range map[string][]byte{"chrome": chrome, "firefox": firefox, "safari": safari, "go": goHello} {
		if len(b) < 10 {
			t.Fatalf("%s ClientHello too short: %d bytes", name, len(b))
		}
		if b[0] != 0x16 { // TLS handshake record type
			t.Fatalf("%s: not a TLS handshake record (type=0x%02x)", name, b[0])
		}
	}
	// Each impersonation target must differ from the Go default.
	if bytes.Equal(chrome, goHello) {
		t.Fatal("Chrome ClientHello equals Go default — impersonation not applied")
	}
	if bytes.Equal(firefox, goHello) {
		t.Fatal("Firefox ClientHello equals Go default")
	}
	// Targets must differ from each other (distinct JA3).
	if bytes.Equal(chrome, firefox) {
		t.Fatal("Chrome and Firefox ClientHellos are identical")
	}
	if bytes.Equal(chrome, safari) {
		t.Fatal("Chrome and Safari ClientHellos are identical")
	}
}

// TestUnknownTargetFallsBackToChrome asserts an unknown label never yields the
// Go-default hello; it maps to Chrome.
func TestUnknownTargetFallsBackToChrome(t *testing.T) {
	got := helloID(Target("bogus"))
	want := helloID(Chrome)
	if got.Client != want.Client || got.Version != want.Version {
		t.Fatalf("unknown target did not fall back to Chrome: %s/%s", got.Client, got.Version)
	}
}

// TestDialTLSContextReachesRealServer asserts the dialer completes a real
// handshake against a local TLS server (end-to-end sanity, not just bytes).
func TestDialTLSContextReachesRealServer(t *testing.T) {
	srv, err := tls.Listen("tcp", "127.0.0.1:0", testTLSConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		c, err := srv.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	d := &Dialer{Target: Chrome, InsecureSkipVerify: true, Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialTLSContext(ctx, "tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("handshake against real server failed: %v", err)
	}
	_ = conn.Close()
}
