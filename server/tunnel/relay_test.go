package tunnel

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func tunnelURL(ts *httptest.Server) string {
	return "ws" + strings.TrimPrefix(ts.URL, "http")
}

func echoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func serverIdle(tun *Server) bool {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	return tun.active == 0 && len(tun.taskOpen) == 0
}

func runRelay(t *testing.T, ctx context.Context, r *Relay) <-chan RelayStats {
	t.Helper()
	done := make(chan RelayStats, 1)
	go func() {
		stats, err := r.Run(ctx)
		if err != nil {
			t.Errorf("relay run: %v", err)
		}
		done <- stats
	}()
	return done
}

func TestRelayTCPRoundTripAndTeardown(t *testing.T) {
	tun, store, ts := newTunnel(t, enabledConfig())
	echo := echoTCP(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cl, err := NewConnector(ClientConfig{URL: tunnelURL(ts), Token: "operator-secret"}).Dial(ctx)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer cl.Close()
	r := NewRelay(cl, RelayConfig{Network: "tcp", Listen: "127.0.0.1:0", Target: echo, TaskID: 1})
	local, err := r.Listen()
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := runRelay(t, ctx, r)

	conn, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("hello tunnel")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("hello tunnel"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "hello tunnel" {
		t.Fatalf("echo = %q", got)
	}
	_ = conn.Close()

	select {
	case stats := <-done:
		if stats.Sessions != 1 || stats.BytesUp == 0 || stats.BytesDown == 0 {
			t.Fatalf("stats = %+v", stats)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not stop after the session limit")
	}

	if _, err := net.DialTimeout("tcp", local, 300*time.Millisecond); err == nil {
		t.Fatal("local listener still accepting after teardown")
	}
	_ = cl.Close()
	waitFor(t, "server teardown", func() bool { return serverIdle(tun) })
	waitFor(t, "activity audit", func() bool {
		acts := strings.Join(store.activity(), "\n")
		return strings.Contains(acts, "tunnel open task=1 target=tcp:") &&
			strings.Contains(acts, "tunnel close task=1 target=tcp:")
	})
}

func TestRelayUDPRoundTrip(t *testing.T) {
	tun, _, ts := newTunnel(t, enabledConfig())
	echo := echoUDP(t)

	ctx, cancel := context.WithCancel(context.Background())
	cl, err := NewConnector(ClientConfig{URL: tunnelURL(ts), Token: "operator-secret"}).Dial(ctx)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer cl.Close()
	r := NewRelay(cl, RelayConfig{Network: "udp", Listen: "127.0.0.1:0", Target: echo, TaskID: 1})
	local, err := r.Listen()
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := runRelay(t, ctx, r)

	conn, err := net.Dial("udp", local)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("datagram")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:n]) != "datagram" {
		t.Fatalf("echo = %q", buf[:n])
	}

	cancel()
	select {
	case stats := <-done:
		if stats.Sessions != 1 || stats.BytesUp == 0 || stats.BytesDown == 0 {
			t.Fatalf("stats = %+v", stats)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not stop on cancellation")
	}
	_ = cl.Close()
	waitFor(t, "server teardown", func() bool { return serverIdle(tun) })
}

func TestRelayCancelClosesLiveConnection(t *testing.T) {
	tun, _, ts := newTunnel(t, enabledConfig())
	echo := echoTCP(t)

	ctx, cancel := context.WithCancel(context.Background())
	cl, err := NewConnector(ClientConfig{URL: tunnelURL(ts), Token: "operator-secret"}).Dial(ctx)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer cl.Close()
	r := NewRelay(cl, RelayConfig{Network: "tcp", Listen: "127.0.0.1:0", Target: echo, TaskID: 1, MaxSessions: 4})
	local, err := r.Listen()
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := runRelay(t, ctx, r)

	conn, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(conn, one); err != nil {
		t.Fatalf("read: %v", err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay survived cancellation")
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(one); err == nil {
		t.Fatal("live local connection survived cancellation")
	}
	if _, err := net.DialTimeout("tcp", local, 300*time.Millisecond); err == nil {
		t.Fatal("listener still accepting after cancellation")
	}
	_ = cl.Close()
	waitFor(t, "server teardown", func() bool { return serverIdle(tun) })
}

func TestConnectorRejectsMissingTokenAndLeaksNothing(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	if _, err := NewConnector(ClientConfig{URL: tunnelURL(ts)}).Dial(context.Background()); err == nil {
		t.Fatal("dial succeeded without an operator token")
	}

	_, _, disabled := newTunnel(t, DefaultConfig()) // upgrade refused
	token := "super-secret-operator-token"
	cfg := ClientConfig{URL: tunnelURL(disabled), Token: token}
	cl, err := NewConnector(cfg).Dial(context.Background())
	if err == nil {
		_ = cl.Close()
		t.Fatal("disabled tunnel connected")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("dial error leaked the token: %q", err)
	}
}

func TestRelayRejectsBadInput(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl, err := NewConnector(ClientConfig{URL: tunnelURL(ts), Token: "t"}).Dial(context.Background())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cl.Close()
	cases := []RelayConfig{
		{Network: "tcp", Listen: "127.0.0.1:0", Target: "not-a-target", TaskID: 1},
		{Network: "tcp", Listen: "not-an-address", Target: "127.0.0.1:1", TaskID: 1},
		{Network: "sctp", Listen: "127.0.0.1:0", Target: "127.0.0.1:1", TaskID: 1},
		{Network: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:1", TaskID: 0},
	}
	for _, cfg := range cases {
		if _, err := NewRelay(cl, cfg).Listen(); err == nil {
			t.Errorf("relay accepted %+v", cfg)
		}
	}
}
