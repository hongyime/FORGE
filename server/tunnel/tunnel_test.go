package tunnel

import (
	"context"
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
	mu    sync.Mutex
	tasks map[int64]string
	acts  []string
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

func newTunnel(t *testing.T, cfg Config) (*Server, *fakeStore, *httptest.Server) {
	t.Helper()
	store := &fakeStore{tasks: map[int64]string{1: "running"}}
	tun := New(cfg, store)
	ts := httptest.NewServer(tun)
	t.Cleanup(ts.Close)
	return tun, store, ts
}

func dial(t *testing.T, ts *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws" + strings.TrimPrefix(ts.URL, "http")
	c, resp, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		if resp != nil {
			t.Fatalf("dial: %v (status %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func readFrame(t *testing.T, c *websocket.Conn) Frame {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var f Frame
	if err := c.ReadJSON(&f); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return f
}

// readClose waits for the close frame of a specific stream, skipping data.
func readClose(t *testing.T, c *websocket.Conn, stream uint32) Frame {
	t.Helper()
	for i := 0; i < 20; i++ {
		f := readFrame(t, c)
		if f.Kind == KindClose && f.Stream == stream {
			return f
		}
	}
	t.Fatalf("no close frame for stream %d", stream)
	return Frame{}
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

func TestTunnelOpenValidatesTask(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)
	addr := echoTCP(t)

	cases := []struct {
		name string
		f    Frame
		want string
	}{
		{"missing task", Frame{Stream: 1, Kind: KindOpen, Target: "tcp:" + addr}, "task is required"},
		{"unknown task", Frame{Stream: 2, Kind: KindOpen, Task: 99, Target: "tcp:" + addr}, "unknown or terminal task"},
		{"bad target", Frame{Stream: 3, Kind: KindOpen, Task: 1, Target: "http:example.com:80"}, "unsupported target"},
	}
	for _, tc := range cases {
		if err := c.WriteJSON(tc.f); err != nil {
			t.Fatal(err)
		}
		got := readClose(t, c, tc.f.Stream)
		if !strings.Contains(string(got.Payload), tc.want) {
			t.Errorf("%s: close payload %q, want %q", tc.name, got.Payload, tc.want)
		}
	}
}

func TestTunnelTCPRoundTrip(t *testing.T) {
	_, store, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)
	addr := echoTCP(t)

	if err := c.WriteJSON(Frame{Stream: 1, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteJSON(Frame{Stream: 1, Kind: KindData, Payload: []byte("ping")}); err != nil {
		t.Fatal(err)
	}
	got := readFrame(t, c)
	if got.Kind != KindData || got.Stream != 1 || string(got.Payload) != "ping" {
		t.Fatalf("got %+v, want data/ping on stream 1", got)
	}

	if err := c.WriteJSON(Frame{Stream: 1, Kind: KindClose}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		acts := store.activity()
		if len(acts) >= 2 {
			if !strings.Contains(acts[0], "tunnel open task=1") || !strings.Contains(acts[1], "tunnel close task=1") {
				t.Fatalf("activities = %v", acts)
			}
			if !strings.Contains(acts[1], "bytes_in=4") || !strings.Contains(acts[1], "bytes_out=4") {
				t.Fatalf("close activity missing byte counts: %q", acts[1])
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("open/close activities not recorded: %v", store.activity())
}

func TestTunnelUDPRoundTrip(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)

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

	if err := c.WriteJSON(Frame{Stream: 7, Kind: KindOpen, Task: 1, Target: "udp:" + pc.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteJSON(Frame{Stream: 7, Kind: KindData, Payload: []byte("udp-ping")}); err != nil {
		t.Fatal(err)
	}
	got := readFrame(t, c)
	if got.Kind != KindData || got.Stream != 7 || string(got.Payload) != "udp-ping" {
		t.Fatalf("got %+v, want udp echo", got)
	}
}

func TestTunnelConcurrentStreamsMultiplex(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)
	addr := echoTCP(t)

	for i := uint32(1); i <= 2; i++ {
		if err := c.WriteJSON(Frame{Stream: i, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
			t.Fatal(err)
		}
	}
	for i := uint32(1); i <= 2; i++ {
		msg := "stream-" + string(rune('0'+i))
		if err := c.WriteJSON(Frame{Stream: i, Kind: KindData, Payload: []byte(msg)}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[uint32]string{}
	for i := 0; i < 2; i++ {
		f := readFrame(t, c)
		if f.Kind != KindData {
			t.Fatalf("got %+v, want data", f)
		}
		seen[f.Stream] = string(f.Payload)
	}
	if seen[1] != "stream-1" || seen[2] != "stream-2" {
		t.Fatalf("multiplexing mixed streams: %v", seen)
	}
}

func TestTunnelOversizedFrameRejected(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)

	big := make([]byte, 80<<10)
	if err := c.WriteJSON(Frame{Stream: 1, Kind: KindData, Payload: big}); err != nil {
		return // server already closed the read side; that is the rejection
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var f Frame
	if err := c.ReadJSON(&f); err == nil {
		t.Fatalf("oversized frame accepted: %+v", f)
	}
}

func TestTunnelIdleStreamClosed(t *testing.T) {
	cfg := enabledConfig()
	cfg.StreamIdleTimeout = 150 * time.Millisecond
	_, _, ts := newTunnel(t, cfg)
	c := dial(t, ts)

	addr := holdTCP(t)
	if err := c.WriteJSON(Frame{Stream: 3, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
		t.Fatal(err)
	}
	got := readClose(t, c, 3)
	if !strings.Contains(string(got.Payload), "closed") {
		t.Fatalf("close payload = %q", got.Payload)
	}
}

// holdTCP accepts and keeps the connection open without sending anything.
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

func TestTunnelPerTaskStreamCapRefusesFifth(t *testing.T) {
	cfg := enabledConfig()
	cfg.MaxStreamsPerTask = 4
	_, _, ts := newTunnel(t, cfg)
	c := dial(t, ts)
	addr := echoTCP(t)

	for i := uint32(1); i <= 4; i++ {
		if err := c.WriteJSON(Frame{Stream: i, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
			t.Fatal(err)
		}
	}
	// Confirm all four are live before asking for a fifth.
	for i := uint32(1); i <= 4; i++ {
		if err := c.WriteJSON(Frame{Stream: i, Kind: KindData, Payload: []byte("x")}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4; i++ {
		if f := readFrame(t, c); f.Kind != KindData {
			t.Fatalf("stream setup failed: %+v", f)
		}
	}

	if err := c.WriteJSON(Frame{Stream: 5, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
		t.Fatal(err)
	}
	got := readClose(t, c, 5)
	if !strings.Contains(string(got.Payload), "task stream limit") {
		t.Fatalf("fifth stream close payload = %q", got.Payload)
	}
}

func TestTunnelClosePropagatesToTarget(t *testing.T) {
	_, _, ts := newTunnel(t, enabledConfig())
	c := dial(t, ts)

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
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(buf[:n]) // ack so the client knows the stream is live
		if _, err := conn.Read(buf); err == io.EOF {
			close(closed)
		}
	}()

	if err := c.WriteJSON(Frame{Stream: 9, Kind: KindOpen, Task: 1, Target: "tcp:" + ln.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteJSON(Frame{Stream: 9, Kind: KindData, Payload: []byte("trigger")}); err != nil {
		t.Fatal(err)
	}
	if got := readFrame(t, c); got.Kind != KindData || string(got.Payload) != "trigger" {
		t.Fatalf("ack = %+v", got)
	}
	if err := c.WriteJSON(Frame{Stream: 9, Kind: KindClose}); err != nil {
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
	cancelled := make(chan struct{})
	var once sync.Once
	tun.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		<-ctx.Done()
		once.Do(func() { close(cancelled) })
		return nil, ctx.Err()
	}

	c := dial(t, ts)
	if err := c.WriteJSON(Frame{Stream: 1, Kind: KindOpen, Task: 1, Target: "tcp:127.0.0.1:9"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let the pending dial start
	_ = c.Close()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect did not cancel the in-flight dial")
	}
}

// TestTunnelZeroApprovalContract locks the operator's decision that tunnel
// streams never consult an approval store. Authentication, the per-task cap and
// the activity record are the only controls, so the Store surface must stay
// free of approval methods and no production source may grow approval plumbing.
func TestTunnelZeroApprovalContract(t *testing.T) {
	t.Run("store surface", func(t *testing.T) {
		st := reflect.TypeOf((*Store)(nil)).Elem()
		var got []string
		for i := 0; i < st.NumMethod(); i++ {
			got = append(got, st.Method(i).Name)
		}
		want := []string{"RecordActivity", "TaskRunnable"}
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
		c := dial(t, ts)
		addr := echoTCP(t)

		if err := c.WriteJSON(Frame{Stream: 1, Kind: KindOpen, Task: 1, Target: "tcp:" + addr}); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteJSON(Frame{Stream: 1, Kind: KindData, Payload: []byte("hi")}); err != nil {
			t.Fatal(err)
		}
		if got := readFrame(t, c); got.Kind != KindData || string(got.Payload) != "hi" {
			t.Fatalf("open below cap rejected: %+v", got)
		}
		if err := c.WriteJSON(Frame{Stream: 1, Kind: KindClose}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if len(store.activity()) >= 2 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("open/close not audited: %v", store.activity())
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
