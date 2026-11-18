package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type fakeStore struct {
	mu           sync.Mutex
	tasks        map[int64]string
	acts         []string
	scopeAllowed bool
	scopes       []string
}

func (f *fakeStore) ScopeDecision(_ int64, target string) (bool, error) {
	f.mu.Lock()
	f.scopes = append(f.scopes, target)
	allowed := f.scopeAllowed
	f.mu.Unlock()
	return allowed, nil
}

func (f *fakeStore) TaskRunnable(id int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	status, ok := f.tasks[id]
	if !ok {
		return false, nil
	}
	switch status {
	case "done", "failed", "timeout":
		return false, nil
	}
	return true, nil
}

func (f *fakeStore) RecordActivity(taskID int64, summary string) error {
	f.mu.Lock()
	f.acts = append(f.acts, summary)
	f.mu.Unlock()
	return nil
}

func (f *fakeStore) activity() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acts...)
}

func (f *fakeStore) scopeDecisions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.scopes...)
}

func newTunnel(t *testing.T, cfg Config) (*Server, *fakeStore, *httptest.Server) {
	t.Helper()
	store := &fakeStore{tasks: map[int64]string{1: "running"}, scopeAllowed: true}
	tun := New(cfg, store)
	ts := httptest.NewServer(tun)
	t.Cleanup(ts.Close)
	return tun, store, ts
}

// dialClient opens a connector to the test server with the standard token.
func dialClient(t *testing.T, ts *httptest.Server) *Client {
	t.Helper()
	cl, err := NewConnector(ClientConfig{URL: tunnelURL(ts), Token: "operator-secret"}).Dial(context.Background())
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

// readN reads exactly n bytes and fails the test on error or timeout.
func readN(t *testing.T, st *Stream, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	errs := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(st, buf)
		errs <- err
	}()
	select {
	case err := <-errs:
		if err != nil {
			t.Fatalf("read %d bytes: %v", n, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out reading %d bytes", n)
	}
	return buf
}

// waitActivity polls until n audit rows exist.
func waitActivity(t *testing.T, store *fakeStore, n int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if acts := store.activity(); len(acts) >= n {
			return acts
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("only %d activities recorded: %v", len(store.activity()), store.activity())
	return nil
}

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// holdTCP accepts and keeps connections open without sending anything.
func holdTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String()
}

func enabledConfig() Config {
	cfg := DefaultConfig()
	cfg.Enabled = true
	return cfg
}

func TestTunnelDisabledReturns404WithoutUpgrade(t *testing.T) {
	_, _, ts := newTunnel(t, DefaultConfig())
	url := "ws" + strings.TrimPrefix(ts.URL, "http")
	_, resp, err := websocket.DefaultDialer.Dial(url, nil)
	if err == nil {
		t.Fatal("disabled tunnel upgraded a connection")
	}
	if resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %v, want 404", resp)
	}
}

func TestTunnelRejectsCrossOriginWebSocket(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	dialer := *websocket.DefaultDialer
	dialer.Subprotocols = []string{"chisel-v3"}
	dialer.Jar = nil
	dialer.Proxy = nil
	dialer.HandshakeTimeout = 5 * time.Second
	_, resp, err := dialer.Dial(tunnelURL(ts), http.Header{"Origin": []string{"http://attacker.invalid"}})
	if err == nil {
		t.Fatal("cross-origin WebSocket was accepted")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin response = %v, want 403", resp)
	}
}

func TestTunnelOpenValidatesTask(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	addr := echoTCP(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		task    int64
		network string
		addr    string
		want    string
	}{
		{"missing task", 0, "tcp", addr, "task id is required"},
		{"unknown task", 99, "tcp", addr, "unknown or terminal task"},
		{"bad target", 1, "http", addr, "unsupported network"},
	}
	for _, tc := range cases {
		if _, err := cl.Open(ctx, tc.task, tc.network, tc.addr); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestTunnelBlocksOutOfScopeTargetBeforeDial(t *testing.T) {
	tun, store, ts := newTunnel(t, enabledConfig())
	store.scopeAllowed = false
	dialed := false
	tun.dial = func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}

	cl := dialClient(t, ts)
	if _, err := cl.Open(context.Background(), 1, "tcp", "127.0.0.1:443"); err == nil || !strings.Contains(err.Error(), "outside authorized feed") {
		t.Fatalf("open error = %v, want scope rejection", err)
	}
	if dialed {
		t.Fatal("out-of-scope target reached the dialer")
	}
	if got := store.scopeDecisions(); len(got) != 1 || got[0] != "127.0.0.1:443" {
		t.Fatalf("scope decisions = %v, want blocked target logged", got)
	}
}

func TestTunnelAllowsInScopeTarget(t *testing.T) {
	_, store, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	addr := echoTCP(t)
	st, err := cl.Open(context.Background(), 1, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := store.scopeDecisions(); len(got) != 1 || got[0] != addr {
		t.Fatalf("scope decisions = %v, want allowed target logged", got)
	}
}

func TestTunnelTCPRoundTrip(t *testing.T) {
	_, store, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	st, err := cl.Open(context.Background(), 1, "tcp", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, st, 4)); got != "ping" {
		t.Fatalf("echo = %q", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	acts := waitActivity(t, store, 2)
	if !strings.Contains(acts[0], "tunnel open task=1") || !strings.Contains(acts[1], "tunnel close task=1") {
		t.Fatalf("activities = %v", acts)
	}
	if !strings.Contains(acts[1], "bytes_in=4") || !strings.Contains(acts[1], "bytes_out=4") {
		t.Fatalf("close activity missing byte counts: %q", acts[1])
	}
}

func TestTunnelUDPRoundTrip(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	st, err := cl.Open(context.Background(), 1, "udp", echoUDP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("udp-ping")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, st, len("udp-ping"))); got != "udp-ping" {
		t.Fatalf("echo = %q", got)
	}
}

func TestTunnelConcurrentStreamsMultiplex(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	addr := echoTCP(t)
	ctx := context.Background()

	one, err := cl.Open(ctx, 1, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	two, err := cl.Open(ctx, 1, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer two.Close()

	if _, err := one.Write([]byte("stream-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := two.Write([]byte("stream-2")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, one, len("stream-1"))); got != "stream-1" {
		t.Fatalf("first stream = %q", got)
	}
	if got := string(readN(t, two, len("stream-2"))); got != "stream-2" {
		t.Fatalf("second stream = %q", got)
	}
}

// TestTunnelLargePayloadRoundTrip proves the chisel transport carries payloads
// past the old 64 KiB application frame size; the wire bound is now chisel's
// WebSocket read limit (Config.MaxFrameBytes) and the SSH packet size.
func TestTunnelLargePayloadRoundTrip(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)
	st, err := cl.Open(context.Background(), 1, "tcp", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	payload := make([]byte, 200<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, st, len(payload)); !reflect.DeepEqual(got, payload) {
		t.Fatal("large payload did not round-trip intact")
	}
}

func TestTunnelIdleStreamClosed(t *testing.T) {
	cfg := enabledConfig()
	cfg.StreamIdleTimeout = 150 * time.Millisecond
	_, store, ts := newTunnel(t, cfg)
	cl := dialClient(t, ts)
	st, err := cl.Open(context.Background(), 1, "tcp", holdTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	errs := make(chan error, 1)
	go func() {
		_, rerr := st.Read(make([]byte, 1))
		errs <- rerr
	}()
	select {
	case err := <-errs:
		if err == nil {
			t.Fatal("idle stream returned data instead of closing")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle stream was not closed")
	}
	acts := waitActivity(t, store, 1)
	if !strings.Contains(strings.Join(acts, "\n"), "tunnel open task=1") {
		t.Fatalf("activities = %v", acts)
	}
}

func TestTunnelPerTaskStreamCapRefusesFifth(t *testing.T) {
	cfg := enabledConfig()
	cfg.MaxStreamsPerTask = 4
	_, _, ts := newTunnel(t, cfg)
	cl := dialClient(t, ts)
	addr := echoTCP(t)
	ctx := context.Background()

	var streams []*Stream
	for i := 0; i < 4; i++ {
		st, err := cl.Open(ctx, 1, "tcp", addr)
		if err != nil {
			t.Fatalf("stream %d: %v", i+1, err)
		}
		defer st.Close()
		streams = append(streams, st)
		if _, err := st.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if got := string(readN(t, st, 1)); got != "x" {
			t.Fatalf("stream %d echo = %q", i+1, got)
		}
	}

	if _, err := cl.Open(ctx, 1, "tcp", addr); err == nil || !strings.Contains(err.Error(), "task stream limit") {
		t.Fatalf("fifth stream error = %v, want the task stream limit", err)
	}
}

func TestTunnelClosePropagatesToTarget(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	cl := dialClient(t, ts)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 7)
		n, _ := io.ReadFull(conn, buf)
		_, _ = conn.Write(buf[:n]) // ack so the client knows the stream is live
		if _, err := conn.Read(make([]byte, 1)); err == io.EOF {
			close(closed)
		}
	}()

	st, err := cl.Open(context.Background(), 1, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("trigger")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, st, 7)); got != "trigger" {
		t.Fatalf("ack = %q", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("closing the stream did not close the target connection")
	}
}

func TestTunnelDisconnectCancelsDial(t *testing.T) {
	tun, _, ts := newTunnel(t, enabledConfig())
	started := make(chan struct{})
	cancelled := make(chan struct{})
	var once sync.Once
	tun.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}

	cl := dialClient(t, ts)
	go func() { _, _ = cl.Open(context.Background(), 1, "tcp", "127.0.0.1:9") }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("server never started the dial")
	}
	_ = cl.Close()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect did not cancel the in-flight dial")
	}
}

// TestTunnelZeroApprovalContract locks the operator's decision that tunnel
// streams never consult an approval store. The automatic feed-scope decision,
// authentication, the per-task cap and the activity record are the controls;
// no production source may grow approval plumbing.
func TestTunnelZeroApprovalContract(t *testing.T) {
	t.Run("store surface", func(t *testing.T) {
		st := reflect.TypeOf((*Store)(nil)).Elem()
		var got []string
		for i := 0; i < st.NumMethod(); i++ {
			got = append(got, st.Method(i).Name)
		}
		want := []string{"RecordActivity", "ScopeDecision", "TaskRunnable"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Store methods = %v, want exactly %v (no approval lookup)", got, want)
		}
	})

	t.Run("no approval code", func(t *testing.T) {
		entries, err := os.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		forbidden := []string{
			"tunnel_approvals", "tunnel_approval", "TunnelApproval",
			"tunnelApproval", "RequireApproval", "ApprovalKind", "approvalReq",
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range forbidden {
				if strings.Contains(string(src), bad) {
					t.Errorf("%s contains %q: tunnels must stay approval-free", name, bad)
				}
			}
		}
	})

	t.Run("open below cap accepted", func(t *testing.T) {
		_, store, ts := newTunnel(t, enabledConfig())
		cl := dialClient(t, ts)
		st, err := cl.Open(context.Background(), 1, "tcp", echoTCP(t))
		if err != nil {
			t.Fatalf("open below cap rejected: %v", err)
		}
		if _, err := st.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if got := string(readN(t, st, 2)); got != "hi" {
			t.Fatalf("open below cap rejected: %q", got)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		waitActivity(t, store, 2)
	})
}

func TestConfigFromEnvReadsSharedFlag(t *testing.T) {
	t.Setenv("FORGE_TUNNEL_ENABLED", "yes")
	if !ConfigFromEnv().Enabled {
		t.Fatal("ConfigFromEnv did not enable the tunnel for FORGE_TUNNEL_ENABLED=yes")
	}
	t.Setenv("FORGE_TUNNEL_ENABLED", "false")
	if ConfigFromEnv().Enabled {
		t.Fatal("ConfigFromEnv enabled the tunnel for FORGE_TUNNEL_ENABLED=false")
	}
}
