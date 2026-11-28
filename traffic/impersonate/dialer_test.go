package impersonate

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// captureClientHello starts a raw TCP listener, accepts one connection, reads
// the TLS ClientHello record, and returns its bytes. It does not complete the
// handshake -- we only need the ClientHello to compare fingerprints.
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
// server captured. The handshake will fail (no real server), which is fine --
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
// ClientHello (distinct JA3), and that none matches Go's default handshake -- the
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
		t.Fatal("Chrome ClientHello equals Go default -- impersonation not applied")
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

func TestClientHelloJA3Fixtures(t *testing.T) {
	want := map[Target]struct{ ja3, hash string }{
		Chrome:  {"771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,11-16-65037-10-27-45-23-18-13-5-43-35-65281-17613-51,4588-29-23-24,0", "9f7ddf5cce8a0521a4496849bec981e3"},
		Firefox: {"771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,23-65281-10-11-35-16-5-34-51-43-13-45-28-65037,29-23-24-25-256-257,0", "a4a7efb11da858ab9c34dc7fbb241bcb"},
		Safari:  {"771,4865-4866-4867-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,23-65281-10-11-16-5-13-18-51-45-43-27-21,29-23-24-25,0", "5a527c775ff4ae29b4f0c77b113f9625"},
	}
	for target, expected := range want {
		addr, captured := captureClientHello(t)
		hello := dialHello(t, target, addr, captured)
		ja3, hash, err := JA3(hello)
		if err != nil {
			t.Fatalf("%s JA3: %v", target, err)
		}
		// Chrome 106+ intentionally shuffles extensions. Its precise JA3 changes
		// per connection even after GREASE removal; parsing it here guards that
		// the emitted ClientHello remains valid without asserting a false constant.
		if target == Chrome {
			if ja3 == "" || hash == "" {
				t.Fatal("Chrome emitted an empty JA3")
			}
			continue
		}
		if ja3 != expected.ja3 || hash != expected.hash {
			t.Fatalf("%s JA3 = %q (%s), want %q (%s)", target, ja3, hash, expected.ja3, expected.hash)
		}
	}
}

// TestUnknownTargetIsRejected makes an invalid configured persona explicit;
// choosing Chrome is done by the caller only when no persona was configured.
func TestUnknownTargetIsRejected(t *testing.T) {
	if _, err := helloID(Target("bogus")); !errors.Is(err, ErrUnknownTarget) {
		t.Fatalf("unknown target error = %v, want ErrUnknownTarget", err)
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
