// Package tunnel implements the FORGE side of the operator tunnel: a
// JWT-authenticated WebSocket endpoint that multiplexes TCP and UDP streams to
// pre-authorized targets. The transport and multiplexing are chisel's: the
// WebSocket is wrapped with chisel's cnet.WebSocketConn and the streams are
// SSH channels on the chisel protocol version, exactly as chisel's own server
// and client do. Authentication is the only gate -- there is no approval lookup
// before a dial. That is deliberate: the operator decided tunnels never require
// approval, so the controls are authentication, an automatic feed-scope
// decision, the per-task stream cap, and the activity record. Do not add an
// approval lookup, table or kind here.
// The package is inert unless FORGE_TUNNEL_ENABLED is set, and it reuses the
// existing HTTP server (no extra listen port).
package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"forge/config"

	"github.com/gorilla/websocket"
	chshare "github.com/jpillora/chisel/share"
	"github.com/jpillora/chisel/share/cnet"
	"golang.org/x/crypto/ssh"
)

// Store is the persistence the tunnel needs. Implementations must not leak
// payloads or credentials through RecordActivity.
type Store interface {
	// TaskRunnable reports whether id exists and is not in a terminal state.
	TaskRunnable(id int64) (bool, error)
	// ScopeDecision records whether target is in the pre-authorized target feed.
	ScopeDecision(taskID int64, target string) (bool, error)
	// RecordActivity appends a tunnel audit row.
	RecordActivity(taskID int64, summary string) error
}

// Config bounds one tunnel endpoint. Zero values fall back to the defaults.
type Config struct {
	Enabled           bool
	MaxStreamsPerConn int
	MaxFrameBytes     int64
	StreamIdleTimeout time.Duration
	MaxConns          int
	MaxStreamsPerTask int
	DialTimeout       time.Duration
}

// DefaultConfig returns the production bounds. MaxFrameBytes is the WebSocket
// message ceiling; it must stay above the SSH transport packet size chisel
// negotiates (a 256 KiB packet plus framing), so it defaults to chisel's own
// 512 KiB WebSocket read limit.
func DefaultConfig() Config {
	return Config{
		MaxStreamsPerConn: 16,
		MaxFrameBytes:     512 << 10,
		StreamIdleTimeout: 5 * time.Minute,
		MaxConns:          32,
		MaxStreamsPerTask: 4,
		DialTimeout:       15 * time.Second,
	}
}

// ConfigFromEnv reads the feature gate from the shared config contract.
func ConfigFromEnv() Config {
	cfg := DefaultConfig()
	cfg.Enabled = config.LoadEnv().TunnelEnabled
	return cfg
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.MaxStreamsPerConn <= 0 {
		c.MaxStreamsPerConn = d.MaxStreamsPerConn
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = d.MaxFrameBytes
	}
	if c.StreamIdleTimeout <= 0 {
		c.StreamIdleTimeout = d.StreamIdleTimeout
	}
	if c.MaxConns <= 0 {
		c.MaxConns = d.MaxConns
	}
	if c.MaxStreamsPerTask <= 0 {
		c.MaxStreamsPerTask = d.MaxStreamsPerTask
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = d.DialTimeout
	}
	return c
}

// SSHRole is the setup for one tunnel endpoint. The JWT gate is HTTP-level, so
// the SSH layer trusts any password that reached it; it exists to multiplex the
// streams, not to authenticate.
const sshUser = "forge"

func newServerSSHConfig() (*ssh.ServerConfig, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-forge-tunnel",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)
	return cfg, nil
}

// Server serves GET /api/tunnel/ws. Mount it behind the existing auth middleware.
type Server struct {
	cfg   Config
	store Store
	up    websocket.Upgrader
	dial  func(ctx context.Context, network, address string) (net.Conn, error)

	sshCfg *ssh.ServerConfig
	sshErr error

	mu       sync.Mutex
	active   int           // live WebSocket connections
	taskOpen map[int64]int // open streams per task, across connections
}

// New builds a tunnel server. A nil store rejects every open (task validation
// is impossible), which keeps the endpoint safe on misconfigured nodes.
func New(cfg Config, store Store) *Server {
	cfg = cfg.withDefaults()
	s := &Server{
		cfg:      cfg,
		store:    store,
		taskOpen: map[int64]int{},
		up: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			// Match chisel's protocol negotiation so a chisel-era client and
			// this server agree on the wire version.
			Subprotocols: []string{chshare.ProtocolVersion},
		},
	}
	s.sshCfg, s.sshErr = newServerSSHConfig()
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: cfg.DialTimeout}
		return d.DialContext(ctx, network, address)
	}
	return s
}

// ServeHTTP upgrades an authenticated request. Disabled deployments return 404
// and never attempt an upgrade.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Enabled {
		http.NotFound(w, r)
		return
	}
	if s.sshErr != nil {
		http.Error(w, "tunnel: server unavailable", http.StatusInternalServerError)
		return
	}
	if got := r.Header.Get("Sec-WebSocket-Protocol"); got != chshare.ProtocolVersion {
		http.Error(w, "tunnel: unsupported protocol", http.StatusBadRequest)
		return
	}
	if !s.acquire() {
		http.Error(w, "tunnel: too many connections", http.StatusServiceUnavailable)
		return
	}
	ws, err := s.up.Upgrade(w, r, nil)
	if err != nil {
		s.release()
		return
	}
	defer s.release()
	defer ws.Close()
	s.serve(ws, r)
}

func (s *Server) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.cfg.MaxConns {
		return false
	}
	s.active++
	return true
}

func (s *Server) release() {
	s.mu.Lock()
	if s.active > 0 {
		s.active--
	}
	s.mu.Unlock()
}

func (s *Server) reserveTask(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taskOpen[id] >= s.cfg.MaxStreamsPerTask {
		return false
	}
	s.taskOpen[id]++
	return true
}

func (s *Server) releaseTask(id int64) {
	s.mu.Lock()
	if n := s.taskOpen[id]; n > 1 {
		s.taskOpen[id] = n - 1
	} else {
		delete(s.taskOpen, id)
	}
	s.mu.Unlock()
}

func (s *Server) record(taskID int64, summary string) {
	if s.store == nil {
		return
	}
	if err := s.store.RecordActivity(taskID, summary); err != nil {
		log.Printf("[tunnel] activity: %v", err)
	}
}

// serve performs the chisel SSH handshake over the authenticated WebSocket and
// hands every stream channel to handleChannel. Streams are capped per
// connection before a handler (and therefore a dial) starts.
func (s *Server) serve(ws *websocket.Conn, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	nc := cnet.NewWebSocketConn(ws)
	if s.cfg.MaxFrameBytes > 0 {
		// Override cnet's default with the configured WebSocket message bound.
		ws.SetReadLimit(s.cfg.MaxFrameBytes)
	}
	sshConn, chans, reqs, err := ssh.NewServerConn(nc, s.sshCfg)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go handleRequests(reqs)

	var wg sync.WaitGroup
	var open atomic.Int64
	for ch := range chans {
		if int(open.Add(1)) > s.cfg.MaxStreamsPerConn {
			open.Add(-1)
			_ = ch.Reject(ssh.ResourceShortage, "connection stream limit reached")
			continue
		}
		wg.Add(1)
		go func(ch ssh.NewChannel) {
			defer wg.Done()
			defer open.Add(-1)
			s.handleChannel(ctx, ch)
		}(ch)
	}
	cancel() // abort in-flight dials once the client goes away
	wg.Wait()
}

func handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.Type == "ping" {
			_ = req.Reply(true, []byte("pong"))
			continue
		}
		_ = req.Reply(false, nil)
	}
}

// parseChannelPayload splits the task id and target from a chisel channel's
// extra data. The task id travels with every stream so caps and the audit row
// stay correct even when one connection serves several tasks.
func parseChannelPayload(data []byte) (int64, string, error) {
	id, target, ok := strings.Cut(string(data), " ")
	if !ok {
		return 0, "", errors.New("task and target are required")
	}
	taskID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || taskID <= 0 {
		return 0, "", errors.New("task is required")
	}
	return taskID, target, nil
}

func (s *Server) handleChannel(ctx context.Context, ch ssh.NewChannel) {
	taskID, target, err := parseChannelPayload(ch.ExtraData())
	if err != nil {
		_ = ch.Reject(ssh.Prohibited, err.Error())
		return
	}
	network, addr, err := parseTarget(target)
	if err != nil {
		_ = ch.Reject(ssh.Prohibited, err.Error())
		return
	}
	// Task validation comes before any cap or dial.
	if s.store == nil {
		_ = ch.Reject(ssh.Prohibited, "task store unavailable")
		return
	}
	ok, err := s.store.TaskRunnable(taskID)
	if err != nil {
		_ = ch.Reject(ssh.Prohibited, "task lookup failed")
		return
	}
	if !ok {
		_ = ch.Reject(ssh.Prohibited, "unknown or terminal task")
		return
	}
	allowed, err := s.store.ScopeDecision(taskID, addr)
	if err != nil {
		_ = ch.Reject(ssh.Prohibited, "scope check failed")
		return
	}
	if !allowed {
		_ = ch.Reject(ssh.Prohibited, "target outside authorized feed")
		return
	}
	if !s.reserveTask(taskID) {
		_ = ch.Reject(ssh.ResourceShortage, "task stream limit reached")
		return
	}
	defer s.releaseTask(taskID)

	dctx, dcancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer dcancel()
	nc, err := s.dial(dctx, network, addr)
	if err != nil {
		_ = ch.Reject(ssh.ConnectionFailed, "dial failed")
		return
	}
	defer nc.Close()

	stream, reqs, err := ch.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	defer stream.Close()

	s.record(taskID, fmt.Sprintf("tunnel open task=%d target=%s", taskID, target))
	in, out := pipeStreams(stream, nc, s.cfg.StreamIdleTimeout)
	s.record(taskID, fmt.Sprintf("tunnel close task=%d target=%s bytes_in=%d bytes_out=%d",
		taskID, target, in, out))
}

// pipeStreams copies between a tunnel channel and the target connection. in is
// target -> client, out is client -> target. A stalled stream is closed after
// idle so a silent target cannot pin a tunnel stream (and its task slot) open.
func pipeStreams(stream, target io.ReadWriteCloser, idle time.Duration) (in, out int64) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = stream.Close()
			_ = target.Close()
		})
	}
	var received, sent atomic.Int64
	var wg sync.WaitGroup
	pipe := func(src, dst io.ReadWriteCloser, n *atomic.Int64) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			r, err := src.Read(buf)
			if r > 0 {
				last.Store(time.Now().UnixNano())
				if _, werr := dst.Write(buf[:r]); werr != nil {
					break
				}
				n.Add(int64(r))
			}
			if err != nil {
				break
			}
		}
		closeBoth()
	}
	wg.Add(2)
	go pipe(target, stream, &received) // target -> client
	go pipe(stream, target, &sent)     // client -> target

	stop := make(chan struct{})
	defer close(stop)
	if idle > 0 {
		interval := idle / 4
		if interval < 50*time.Millisecond {
			interval = 50 * time.Millisecond
		}
		go func() {
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if time.Since(time.Unix(0, last.Load())) > idle {
						closeBoth()
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	return received.Load(), sent.Load()
}

// parseTarget accepts exactly tcp:host:port or udp:host:port so the audit
// summary can never carry arbitrary credentials or payload-derived text.
func parseTarget(target string) (network, addr string, err error) {
	scheme, rest, ok := strings.Cut(target, ":")
	if !ok {
		return "", "", fmt.Errorf("target must be tcp:host:port or udp:host:port")
	}
	switch scheme {
	case "tcp":
		network = "tcp"
	case "udp":
		network = "udp"
	default:
		return "", "", fmt.Errorf("unsupported target scheme %q", scheme)
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return "", "", fmt.Errorf("invalid target address")
	}
	return network, rest, nil
}
